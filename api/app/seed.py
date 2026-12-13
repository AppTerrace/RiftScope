"""Create the first administrator if there is none. Idempotent.

Two ways, and neither writes a password to a log.

Started with the stack (``python -m app.seed``, the API's start command):
the administrator is created only where ``RS_ADMIN_PASSWORD`` gives the
password. Where it does not, nothing is created, and the log says how to do
it by hand.

By hand (``python -m app.seed first-admin``, in the API's container): the
administrator is created with a generated password, which is printed once to
the terminal of whoever ran the command and is kept nowhere. A command run
with ``docker compose exec`` prints to that terminal, not to the container's
log.

From the server's shell too (``python -m app.seed temporary-password EMAIL``):
a new temporary password for an account that has one, shown the same way,
for when nobody is left who could reset it in the application.
"""

import logging
import secrets
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import password_policy, temporary_passwords
from app.config import get_settings
from app.db import get_sessionmaker
from app.models import User
from app.rbac import Role
from app.security import MIN_PASSWORD_LENGTH, hash_password

log = logging.getLogger("riftscope.seed")

BY_HAND = "docker compose exec api python -m app.seed first-admin"


def has_admin(db: Session) -> bool:
    return db.scalar(select(User).where(User.role == Role.ADMIN).limit(1)) is not None


def _create(db: Session, password: str) -> User:
    s = get_settings()
    user = User(
        email=s.admin_email.lower(),
        name=s.admin_name,
        role=Role.ADMIN,
        password_hash=hash_password(password),
        # A generated password was shown on a terminal; one from
        # RS_ADMIN_PASSWORD stands in a file, or in the screen of the platform
        # that generated it (Coolify). Either way its owner chooses another at
        # the first sign-in.
        must_change_password=True,
    )
    db.add(user)
    db.commit()
    return user


def given_password() -> str | None:
    """``RS_ADMIN_PASSWORD`` where it can be used; None where it is unset,
    a placeholder or too short. Blank counts as unset: compose passes "" when
    .env leaves it empty."""
    password = get_settings().admin_password or None
    if password is not None and (
        password.lower().startswith("change-me") or len(password) < MIN_PASSWORD_LENGTH
    ):
        # The placeholder from an example file, or shorter than any user may
        # choose: an administrator must not start out on a guessable password.
        log.warning(
            "RS_ADMIN_PASSWORD is a placeholder or shorter than %d characters; it was not used",
            MIN_PASSWORD_LENGTH,
        )
        return None
    if password is not None and password_policy.problem(
        password, email=get_settings().admin_email, name=get_settings().admin_name
    ):
        # Long enough and still one an attacker tries early: on the list of
        # common passwords, a pattern, or built from the account's own name.
        log.warning(
            "RS_ADMIN_PASSWORD is a common password, a pattern, or built from the "
            "administrator's own address; it was not used"
        )
        return None
    return password


def seed_admin(db: Session) -> User | None:
    """At start-up: the administrator ``RS_ADMIN_PASSWORD`` asks for. None
    where there is one already, or where no usable password was given."""
    if has_admin(db):
        return None
    password = given_password()
    if password is None:
        log.warning(
            "There is no administrator yet, and RS_ADMIN_PASSWORD gives no password to "
            "create one with. Create the first administrator by hand: %s",
            BY_HAND,
        )
        return None
    user = _create(db, password)
    log.warning(
        "Seeded admin %s with the password from RS_ADMIN_PASSWORD. Remove that setting "
        "from the environment now; a new password is asked for at the first sign-in",
        user.email,
    )
    return user


def first_admin(db: Session) -> tuple[User, str] | None:
    """By hand: the first administrator, with a generated password that the
    caller shows once. None where there is an administrator already."""
    if has_admin(db):
        return None
    password = secrets.token_urlsafe(18)
    return _create(db, password), password


def temporary_password(db: Session, email: str) -> tuple[User, str] | str:
    """From the server's shell: a new temporary password for an account that
    has one, for when nobody is left who could reset it in the application
    (the only administrator forgot theirs, or let the first one expire). The
    account and the password, or the reason there is none."""
    from sqlalchemy import func

    from app import audit

    address = email.strip().lower()
    user = db.scalar(select(User).where(func.lower(User.email) == address))
    if user is None:
        return f"No account has the address {address}"
    if user.erased_at is not None:
        return f"{address} was erased and cannot be given a password"
    if user.password_hash is None:
        return f"{address} has no password here: it signs in through the identity provider"
    password = secrets.token_urlsafe(18)
    user.password_hash = hash_password(password)
    user.must_change_password = True
    user.failed_logins = 0
    user.locked_until = None
    user.session_version += 1
    audit.record(
        db,
        action="user.password_reset",
        entity_type="user",
        entity_id=user.id,
        # That it happened and from where, never the password.
        details={"via": "command_line"},
    )
    db.commit()
    return user, password


def _show(user: User, password: str) -> None:
    # To the terminal, once. Not through the log.
    print(f"Account:  {user.email}")
    print(f"Password: {password}")
    print(
        "This is shown once and kept nowhere. It is temporary: sign in within "
        f"{temporary_passwords.valid_hours()} hours, and you are asked for a new password "
        "before anything else."
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if len(args) == 2 and args[0] == "temporary-password":
        with get_sessionmaker()() as db:
            made_for = temporary_password(db, args[1])
            if isinstance(made_for, str):
                print(made_for, file=sys.stderr)
                return 1
            _show(*made_for)
        return 0
    if args not in ([], ["first-admin"]):
        print("usage: python -m app.seed [first-admin | temporary-password EMAIL]", file=sys.stderr)
        return 2
    with get_sessionmaker()() as db:
        if not args:
            if seed_admin(db) is None and has_admin(db):
                log.info("Admin already present; nothing to seed")
            return 0
        made = first_admin(db)
    if made is None:
        print("There is an administrator already: nothing was created.", file=sys.stderr)
        return 1
    _show(*made)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
