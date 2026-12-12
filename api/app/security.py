import uuid
from datetime import UTC, datetime, timedelta
from typing import NamedTuple

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app import keys
from app.config import get_settings

_hasher = PasswordHasher()
# Used to equalise timing when the account does not exist.
_DUMMY_HASH = _hasher.hash("riftscope-timing-equaliser")

MIN_PASSWORD_LENGTH = 12


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


class SessionClaims(NamedTuple):
    """What a session token says: whose it is, the account's session version
    when it was issued, and which session record it names."""

    user_id: uuid.UUID
    version: int
    session_id: uuid.UUID


def create_session_token(user_id: uuid.UUID, session_version: int, session_id: uuid.UUID) -> str:
    settings = get_settings()
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "ver": session_version,
        # The session's record (app/sessions.py): a token is good only while
        # its record is.
        "sid": str(session_id),
        "iat": now,
        "exp": now + timedelta(minutes=settings.session_ttl_minutes),
    }
    return keys.sign_note(keys.SESSION_NOTE, payload)


def session_issued_at(token: str) -> datetime | None:
    """When a session token was issued, which is when its holder last proved
    who they are: a session is issued at a sign-in, at a change of one's own
    password or second factor, and at a confirmation (POST /auth/step-up),
    and never renewed otherwise. None for a token that is not ours."""
    try:
        issued = keys.read_note(keys.SESSION_NOTE, token).get("iat")
    except jwt.PyJWTError:
        return None
    if isinstance(issued, int | float):
        return datetime.fromtimestamp(issued, UTC)
    return None


def decode_session_token(token: str) -> SessionClaims | None:
    """The claims of a session token of ours, or None. A note of another
    kind is not one (its type and audience say what it is, app/keys.py), nor
    is a token that does not name its account, its version and its record."""
    try:
        payload = keys.read_note(keys.SESSION_NOTE, token, require=("sub", "ver", "sid"))
        return SessionClaims(
            uuid.UUID(payload["sub"]), int(payload["ver"]), uuid.UUID(payload["sid"])
        )
    except (jwt.PyJWTError, KeyError, ValueError, TypeError):
        return None
