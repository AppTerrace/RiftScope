"""The second factor of a person's own sign-in: a code from an authenticator
app (app/totp.py), or one of ten recovery codes.

Who has one. An account that has a password — a local account — may set one
up from its own settings, and must when the installation requires it
(``RS_REQUIRE_SECOND_FACTOR``): until then such an account can do nothing but
set it up (app/deps.py). An account that signs in only through an identity
provider has no password here and is left to that provider's own second
factor.

The factor belongs to the account, not to the way in. An account can have a
password and be linked to an identity provider too (a single sign-on links to
an existing account by its address), so an account that has a factor is asked
for a code after its identity provider as well as after its password:
neither way goes around it.

The sign-in in two steps. The first step (a password, or an identity
provider's answer) gives no session: only a signed note, good for a few
minutes, that the first step passed — a cookie the browser sends back to the
sign-in routes and nowhere else, signed for that purpose alone, so it is never
a session. The second step takes a code and starts the session. Wrong codes
count towards the same lock as wrong passwords (app/routers/auth.py), and the
count is cleared only when both steps have passed.

The secret is encrypted at rest as target credentials are (app/crypto.py);
recovery codes are kept as hashes. Nothing here writes a code or the secret
to the audit log.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from fastapi import Request, Response
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.orm import Session

from app import crypto, keys, totp
from app.config import get_settings
from app.models import RecoveryCode, User

# Set as ``__Host-rs_second_step`` with ``Path=/`` over https (app/config.py,
# ``cookie_name``).
PENDING_COOKIE = "rs_second_step"
PENDING_MINUTES = 5
# Only the sign-in routes need the note.
PENDING_PATH = "/api/auth"
# A note signed for this purpose alone: a session token has no audience and
# this one has, so neither is ever taken for the other (app/security.py).
_PENDING_AUDIENCE = "riftscope:second-step"

RECOVERY_CODE_COUNT = 10
# Letters and digits that cannot be read as one another (no 0/o, 1/l/i).
_READABLE = "abcdefghjkmnpqrstuvwxyz23456789"
# Four groups of four: about 79 bits, so a fast hash is enough to keep them.
_GROUPS, _GROUP_LEN = 4, 4

# How the first step was passed, as the audit log names it.
METHODS = frozenset({"password", "sso", "saml"})


# ── Who has one ─────────────────────────────────────────────────────────────


def is_local(user: User) -> bool:
    """The account has a password of its own here."""
    return user.password_hash is not None


def enrolled(user: User) -> bool:
    return user.totp_enabled_at is not None and user.totp_secret_enc is not None


# The roles a new installation requires a second factor of (roadmap decision
# 4): the people who run scans, approve them and manage the installation.
STAFF_ROLES = ("Admin", "Lead", "Tester")


def required_of(user: User) -> bool:
    """The installation requires a second factor of this account: of every
    account (``RS_REQUIRE_SECOND_FACTOR``), or of its role
    (``RS_SECOND_FACTOR_ROLES``)."""
    settings = get_settings()
    return settings.require_second_factor or user.role.value in settings.second_factor_role_names


def must_enrol(user: User) -> bool:
    """The installation requires a second factor of this account, which has
    a password, and it has not set one up yet."""
    return required_of(user) and is_local(user) and not enrolled(user)


def suggested(user: User) -> bool:
    """Not required, and worth setting up all the same: an Admin, Lead or
    Tester with a password and no factor, on an installation that does not
    require one of them. The web app says so once per session; nothing is
    refused."""
    return (
        user.role.value in STAFF_ROLES
        and is_local(user)
        and not enrolled(user)
        and not required_of(user)
    )


def encrypt_secret(secret: str) -> bytes:
    return crypto.encrypt_bytes(secret.encode("ascii"))


def _decrypt(token: bytes | None) -> str | None:
    if not token:
        return None
    try:
        return crypto.decrypt_bytes(bytes(token)).decode("ascii")
    except (crypto.SecretDecryptError, UnicodeDecodeError):
        # The data key changed since: the factor cannot be read, so no code
        # matches it. A recovery code still does, or an administrator resets it.
        return None


def secret_of(user: User) -> str | None:
    return _decrypt(user.totp_secret_enc)


def pending_secret_of(user: User) -> str | None:
    return _decrypt(user.totp_pending_enc)


# ── Recovery codes ──────────────────────────────────────────────────────────


def new_recovery_code() -> str:
    """``k7qm-2xrt-pa9f-3ncv``: easy to read out and type."""
    return "-".join(
        "".join(secrets.choice(_READABLE) for _ in range(_GROUP_LEN)) for _ in range(_GROUPS)
    )


def _normal(code: str) -> str:
    return "".join(c for c in (code or "").lower() if c.isalnum())


def _code_hash(user_id: uuid.UUID, code: str) -> str:
    # The account's id is in the hash, so a guess is tried against one
    # account's codes at a time, never against everybody's at once.
    return hashlib.sha256(f"{user_id}:{_normal(code)}".encode()).hexdigest()


def replace_recovery_codes(db: Session, user: User) -> list[str]:
    """Ten new codes in place of whatever the account had; the codes are
    returned this once and only their hashes are kept."""
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    codes: list[str] = []
    while len(codes) < RECOVERY_CODE_COUNT:
        code = new_recovery_code()
        if code not in codes:
            codes.append(code)
    db.add_all(RecoveryCode(user_id=user.id, code_hash=_code_hash(user.id, c)) for c in codes)
    db.flush()
    return codes


def recovery_codes_left(db: Session, user: User) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(RecoveryCode)
            .where(RecoveryCode.user_id == user.id, RecoveryCode.used_at.is_(None))
        )
        or 0
    )


def _use_recovery_code(db: Session, user: User, code: str) -> bool:
    """Spend one recovery code. One UPDATE: two requests with the same code
    cannot both get in."""
    normal = _normal(code)
    if len(normal) != _GROUPS * _GROUP_LEN:
        return False
    spent = db.execute(
        update(RecoveryCode)
        .where(
            RecoveryCode.user_id == user.id,
            RecoveryCode.code_hash == _code_hash(user.id, normal),
            RecoveryCode.used_at.is_(None),
        )
        .values(used_at=datetime.now(UTC))
        .returning(RecoveryCode.id)
        .execution_options(synchronize_session=False)
    ).first()
    return spent is not None


# ── Checking a code ─────────────────────────────────────────────────────────


def check_code(db: Session, user: User, code: str, at: float | None = None) -> str | None:
    """``"totp"`` or ``"recovery_code"`` when ``code`` passes for ``user``
    (and is spent: the step is taken, the recovery code used), else None.

    A six-digit code is the app's; anything else is tried as a recovery
    code. The app's code is taken once: the step it belongs to must be later
    than the last one taken, and taking it is one UPDATE that a second
    request with the same code loses."""
    if not enrolled(user):
        return None
    if totp.looks_like_code(code):
        secret = secret_of(user)
        if secret is None:
            return None
        step = totp.match(secret, code, user.totp_last_step, at)
        if step is None:
            return None
        claimed = db.execute(
            update(User)
            .where(
                User.id == user.id,
                or_(User.totp_last_step.is_(None), User.totp_last_step < step),
            )
            .values(totp_last_step=step)
            .returning(User.id)
            .execution_options(synchronize_session=False)
        ).first()
        if claimed is None:
            return None
        user.totp_last_step = step
        return "totp"
    return "recovery_code" if _use_recovery_code(db, user, code) else None


def turn_off(db: Session, user: User) -> None:
    """Remove the factor, an enrolment in progress and the recovery codes."""
    user.totp_secret_enc = None
    user.totp_pending_enc = None
    user.totp_enabled_at = None
    user.totp_last_step = None
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))


# ── The note between the two steps ──────────────────────────────────────────


@dataclass(frozen=True)
class Pending:
    user_id: uuid.UUID
    session_version: int
    method: str
    # An identity provider's identity to link to the account once the code
    # is right (app/federation.py, ``link_note``); None when there is none.
    link: dict[str, str] | None = None


def issue_pending(
    response: Response, user: User, method: str, link: dict[str, str] | None = None
) -> None:
    """Note that ``user`` passed the first step by ``method``: no session."""
    settings = get_settings()
    now = datetime.now(UTC)
    claims: dict[str, object] = {
        "sub": str(user.id),
        # A password change, a reset or a sign-out everywhere in between ends
        # the note as it ends sessions.
        "ver": user.session_version,
        "method": method,
        "aud": _PENDING_AUDIENCE,
        "iat": now,
        "exp": now + timedelta(minutes=PENDING_MINUTES),
    }
    if link is not None:
        claims["link"] = link
    token = keys.sign_note(claims)
    response.set_cookie(
        settings.cookie_name(PENDING_COOKIE),
        token,
        max_age=PENDING_MINUTES * 60,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="lax",
        path=settings.cookie_path(PENDING_PATH),
    )


def read_pending(request: Request) -> Pending | None:
    from app.federation import valid_note

    token = request.cookies.get(get_settings().cookie_name(PENDING_COOKIE))
    if not token or len(token) > 4000:
        return None
    try:
        payload = keys.read_note(
            token,
            audience=_PENDING_AUDIENCE,
            options={"require": ["exp", "sub", "aud"]},
        )
        method = str(payload["method"])
        if method not in METHODS:
            return None
        link = None
        if "link" in payload:
            link = valid_note(payload["link"])
            if link is None:
                return None
        return Pending(uuid.UUID(payload["sub"]), int(payload["ver"]), method, link)
    except (jwt.PyJWTError, KeyError, ValueError, TypeError):
        return None


def clear_pending(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(
        settings.cookie_name(PENDING_COOKIE),
        path=settings.cookie_path(PENDING_PATH),
        secure=settings.secure_cookies,
        httponly=True,
        samesite="lax",
    )


# ── From the server's shell ─────────────────────────────────────────────────


def main(argv: list[str] | None = None) -> int:
    """``python -m app.second_factor reset EMAIL``: take an account's second
    factor away from the server's shell. For the last administrator, who has
    nobody to reset theirs, when both the phone and the recovery codes are
    lost. Whoever runs it holds the server already; it is written to the
    audit log all the same."""
    import argparse
    import sys

    from app import audit
    from app.db import get_sessionmaker

    parser = argparse.ArgumentParser(prog="python -m app.second_factor")
    commands = parser.add_subparsers(dest="command", required=True)
    reset = commands.add_parser("reset", help="take an account's second factor away")
    reset.add_argument("email")
    args = parser.parse_args(argv)

    address = args.email.strip().lower()
    with get_sessionmaker()() as db:
        user = db.scalar(select(User).where(func.lower(User.email) == address))
        if user is None:
            print(f"No account has the address {address}", file=sys.stderr)
            return 1
        if not enrolled(user) and user.totp_pending_enc is None:
            print(f"{user.email} has no second factor", file=sys.stderr)
            return 1
        turn_off(db, user)
        user.failed_logins = 0
        user.locked_until = None
        user.session_version += 1
        audit.record(
            db,
            action="user.second_factor_reset",
            entity_type="user",
            entity_id=user.id,
            details={"via": "command_line"},
        )
        db.commit()
    print(f"The second factor of {address} is reset: sign in with the password, set up a new one")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
