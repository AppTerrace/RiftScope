"""Personal API tokens, for CI.

A token is ``rs_`` followed by 43 random URL-safe characters (256 bits). It is
shown once, when created; the database holds only its SHA-256 hash and a short
prefix for telling tokens apart. (A fast hash is right here: the token is
high-entropy random data, not a human-chosen password.)

``Authorization: Bearer rs_…`` authenticates as the token's user with that
user's *current* role — a role change applies at once, and deactivating the
user revokes every token that still works (``revoke_all``), so enabling the
account again does not bring them back. A read-only token may only make
GET/HEAD/OPTIONS requests. Tokens never approve or grant anything: see
``deps.require_human``.

What does and does not turn a token off:
  - revoking it, its expiry date, or deactivating its user (which revokes it) — off;
  - ``RS_PASSWORD_LOGIN_ENABLED=false`` — still works: a token is not a
    password, and an SSO-only install needs CI access too;
  - a password change or a login lockout — still works: neither is evidence the
    token leaked, and a lockout must not be a way to stop someone's pipeline.
    Revoke the token to turn it off.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, Request, status
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from app.db import get_sessionmaker
from app.models import ApiToken, User

TOKEN_PREFIX = "rs_"  # noqa: S105 — a format marker, not a secret
DISPLAY_PREFIX_LEN = len(TOKEN_PREFIX) + 8
DEFAULT_EXPIRY_DAYS = 90
MAX_EXPIRY_DAYS = 365
MAX_ACTIVE_PER_USER = 25
# last_used_at is refreshed at most this often, so a busy pipeline does not
# turn every request into a write.
LAST_USED_RESOLUTION = timedelta(minutes=1)
READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# Set on the authenticated User object so audit.record can note the token.
VIA_TOKEN_ATTR = "_rs_via_token"  # noqa: S105 — an attribute name, not a secret


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate() -> tuple[str, str, str]:
    """A new token: (the token itself, its hash, its display prefix)."""
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    return token, hash_token(token), token[:DISPLAY_PREFIX_LEN]


def bearer_token(request: Request) -> str | None:
    """The ``rs_…`` token in the Authorization header, if this request carries one."""
    header = request.headers.get("authorization") or ""
    scheme, _, value = header.partition(" ")
    value = value.strip()
    if scheme.lower() != "bearer" or not value.startswith(TOKEN_PREFIX):
        return None
    return value


def is_active(token: ApiToken, now: datetime | None = None) -> bool:
    now = now or datetime.now(UTC)
    return token.revoked_at is None and token.expires_at > now


def revoke_all(db: Session, user: User, now: datetime | None = None) -> list[ApiToken]:
    """Revoke every token of ``user`` that still works, and return them; the
    caller audits and commits. Used when the account is disabled, and again
    when it is enabled (for tokens an account disabled by an earlier build
    kept): a token left alive would work again with the account. Expired
    tokens stay as they are, since nothing extends an expiry."""
    now = now or datetime.now(UTC)
    tokens = list(
        db.scalars(
            select(ApiToken).where(
                ApiToken.user_id == user.id,
                ApiToken.revoked_at.is_(None),
                ApiToken.expires_at > now,
            )
        )
    )
    for token in tokens:
        token.revoked_at = now
    return tokens


def _touch(token: ApiToken, now: datetime) -> None:
    """Record use, at most once a minute, in a transaction of its own (a GET
    never commits the request's session)."""
    if token.last_used_at is not None and now - token.last_used_at < LAST_USED_RESOLUTION:
        return
    with get_sessionmaker()() as own:
        own.execute(
            update(ApiToken)
            .where(
                ApiToken.id == token.id,
                or_(
                    ApiToken.last_used_at.is_(None),
                    ApiToken.last_used_at < now - LAST_USED_RESOLUTION,
                ),
            )
            .values(last_used_at=now)
        )
        own.commit()


def authenticate(request: Request, db: Session, raw: str) -> User:
    """Resolve a bearer token to its user, or raise 401/403.

    A request that presents a token is judged by the token alone — a bad token
    is refused even if a valid session cookie rides along."""
    unauthorized = HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        "Invalid, expired or revoked API token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if len(raw) > 200:
        raise unauthorized
    token = db.scalar(select(ApiToken).where(ApiToken.token_hash == hash_token(raw)))
    now = datetime.now(UTC)
    if token is None or not is_active(token, now):
        raise unauthorized
    user = token.user
    if user is None or not user.is_active:
        raise unauthorized
    if token.read_only and request.method.upper() not in READ_ONLY_METHODS:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "This API token is read-only: it can only make GET requests",
        )
    _touch(token, now)
    request.state.api_token = token
    setattr(user, VIA_TOKEN_ATTR, token.prefix)
    return user


def request_token(request: Request) -> ApiToken | None:
    """The API token this request was authenticated with, if any."""
    return getattr(request.state, "api_token", None)


def via_token(user: User | None) -> str | None:
    """The display prefix of the token ``user`` was authenticated with, if any."""
    return getattr(user, VIA_TOKEN_ATTR, None) if user is not None else None
