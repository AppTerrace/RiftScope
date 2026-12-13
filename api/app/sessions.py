"""Sessions: the cookie a browser holds, and the record the server keeps.

A session is a signed token in a cookie and a row of ``user_sessions`` that
the token names (its ``sid``). The token alone proves nothing: it is good
while its record is open, belongs to the account, carries the account's
current session version, has not reached its end, and was used within the
inactivity limit. That is what lets one session be listed and ended by
itself, and end for want of use (ASVS 5.0.0 V7.3.1, V7.4.1, V7.5.2).

- **Absolute lifetime**: ``RS_SESSION_TTL_MINUTES`` from the moment it is
  issued, used or not.
- **Inactivity**: ``RS_SESSION_IDLE_MINUTES`` without a request a person
  caused. A page that is open refreshes itself; the web application marks
  those requests (``X-RiftScope-Background: 1``) and they do not count as
  use.
- A session is issued when its holder proves who they are (a sign-in, a
  confirmation, a change of password or second factor). The one the request
  came with ends then: there is one session a browser.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import Request, Response
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from app.config import get_settings
from app.db import get_sessionmaker
from app.models import User, UserSession
from app.security import create_session_token, decode_session_token

# A request the page made by itself, not its user.
BACKGROUND_HEADER = "x-riftscope-background"
# Use is written down at most this often.
_SEEN_RESOLUTION = timedelta(minutes=1)
# A record is kept this long after its session ended, then removed.
KEPT_AFTER_END = timedelta(days=30)

# Why a session ended, as the record keeps it.
SIGNED_OUT = "signed_out"
REPLACED = "replaced"
IDLE = "idle"
ENDED_BY_OWNER = "ended_by_owner"
ENDED_BY_ADMIN = "ended_by_admin"
FACTOR_CHANGED = "second_factor_changed"


def cookie_names() -> tuple[str, ...]:
    """The name the session cookie is set and read under
    (``__Host-rs_session`` over https, app/config.py ``cookie_name``), then
    the bare name it had before the prefix where that differs. The bare one
    is never read as a session there: a cookie another host of the domain
    could plant must not sign anyone in. It is only cleared away."""
    settings = get_settings()
    current = settings.cookie_name(settings.session_cookie)
    return tuple(dict.fromkeys((current, settings.session_cookie)))


def session_token(request: Request) -> str | None:
    """The session token a request carries, or None."""
    return request.cookies.get(cookie_names()[0]) or None


def has_session_cookie(request: Request) -> bool:
    return any(name in request.cookies for name in cookie_names())


def _delete(response: Response, name: str) -> None:
    # A browser takes a change to a ``__Host-`` cookie, its removal too, only
    # with the attributes the prefix asks for.
    response.delete_cookie(
        name,
        path="/",
        secure=get_settings().secure_cookies,
        httponly=True,
        samesite="lax",
    )


def clear_session(response: Response) -> None:
    for name in cookie_names():
        _delete(response, name)


# ---------------------------------------------------------------- the record


def _open(now: datetime) -> tuple[ColumnElement[bool], ...]:
    """What makes a record an open session, for a query."""
    idle = timedelta(minutes=get_settings().session_idle_minutes)
    return (
        UserSession.ended_at.is_(None),
        UserSession.expires_at > now,
        UserSession.last_seen_at > now - idle,
    )


def find(
    db: Session, user: User, session_id: uuid.UUID, now: datetime | None = None
) -> UserSession | None:
    """The account's open session of this id, or None: not there, another
    account's, ended, past its end, unused for too long, or from before the
    account's sessions were all ended."""
    now = now or datetime.now(UTC)
    return db.scalar(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user.id,
            UserSession.session_version == user.session_version,
            *_open(now),
        )
    )


def of_request(db: Session, request: Request, user: User) -> UserSession | None:
    """The open session this request came with, if it is this account's."""
    token = session_token(request)
    claims = decode_session_token(token) if token else None
    if claims is None or claims.user_id != user.id or claims.version != user.session_version:
        return None
    return find(db, user, claims.session_id)


def seen(record: UserSession, request: Request, now: datetime | None = None) -> None:
    """Write down that the session was used, at most once a minute, in a
    transaction of its own (a GET never commits the request's). A request
    the page made by itself is not use."""
    now = now or datetime.now(UTC)
    if request.headers.get(BACKGROUND_HEADER) == "1":
        return
    if now - record.last_seen_at < _SEEN_RESOLUTION:
        return
    with get_sessionmaker()() as own:
        own.execute(
            update(UserSession)
            .where(UserSession.id == record.id, UserSession.last_seen_at < now - _SEEN_RESOLUTION)
            .values(last_seen_at=now)
        )
        own.commit()


def lapse(session_id: uuid.UUID, now: datetime | None = None) -> None:
    """Close the record of a session that went unused past the limit, in a
    transaction of its own, so that it stays ended whatever the limit is set
    to afterwards. Does nothing to a session that is open or already ended."""
    now = now or datetime.now(UTC)
    idle = timedelta(minutes=get_settings().session_idle_minutes)
    with get_sessionmaker()() as own:
        own.execute(
            update(UserSession)
            .where(
                UserSession.id == session_id,
                UserSession.ended_at.is_(None),
                UserSession.last_seen_at <= now - idle,
            )
            .values(ended_at=now, ended_reason=IDLE)
        )
        own.commit()


def active(db: Session, user: User, now: datetime | None = None) -> list[UserSession]:
    """The account's open sessions, the most recently used first."""
    now = now or datetime.now(UTC)
    return list(
        db.scalars(
            select(UserSession)
            .where(
                UserSession.user_id == user.id,
                UserSession.session_version == user.session_version,
                *_open(now),
            )
            .order_by(UserSession.last_seen_at.desc(), UserSession.created_at.desc())
        )
    )


def end(db: Session, record: UserSession, reason: str, now: datetime | None = None) -> None:
    """End one session. The caller commits."""
    if record.ended_at is None:
        record.ended_at = now or datetime.now(UTC)
        record.ended_reason = reason


def end_all(
    db: Session,
    reason: str,
    *,
    user: User | None = None,
    keep: uuid.UUID | None = None,
    now: datetime | None = None,
) -> int:
    """End every open session of one account, or of every account where none
    is named, but the one to keep. How many were ended. The caller commits.

    A session that went unused past the limit and whose token nobody has
    presented since still has a record without an end (``lapse`` closes one
    only when it is presented). It is closed here too, as lapsed, and not
    counted, for it was not open: an end that was asked for is final, and a
    longer limit set afterwards must not make such a session good again."""
    now = now or datetime.now(UTC)
    idle = timedelta(minutes=get_settings().session_idle_minutes)
    which: list[ColumnElement[bool]] = []
    if user is not None:
        which.append(UserSession.user_id == user.id)
    if keep is not None:
        which.append(UserSession.id != keep)
    db.execute(
        update(UserSession)
        .where(*which, UserSession.ended_at.is_(None), UserSession.last_seen_at <= now - idle)
        .values(ended_at=now, ended_reason=IDLE)
        .execution_options(synchronize_session=False)
    )
    result = db.execute(
        update(UserSession)
        .where(*which, *_open(now))
        .values(ended_at=now, ended_reason=reason)
        .execution_options(synchronize_session=False)
    )
    return int(getattr(result, "rowcount", 0) or 0)


def _past_retention(now: datetime) -> ColumnElement[bool]:
    return func.coalesce(UserSession.ended_at, UserSession.expires_at) < now - KEPT_AFTER_END


def prune_expired(db: Session, *, limit: int = 5000) -> int:
    """Remove a bounded batch, including accounts that never sign in again."""
    old = (
        select(UserSession.id)
        .where(_past_retention(datetime.now(UTC)))
        .order_by(func.coalesce(UserSession.ended_at, UserSession.expires_at), UserSession.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    removed = db.scalars(
        delete(UserSession).where(UserSession.id.in_(old)).returning(UserSession.id)
    ).all()
    return len(removed)


def issue_session(
    response: Response,
    user: User,
    db: Session,
    request: Request | None = None,
    *,
    method: str,
) -> UserSession:
    """Begin a session for someone who has just proved who they are: its
    record, and its cookie. The session the request came with ends, if it
    was this account's. The caller commits."""
    from app.deps import client_ip

    settings = get_settings()
    now = datetime.now(UTC)
    user.last_login_at = now
    if request is not None:
        earlier = of_request(db, request, user)
        if earlier is not None:
            end(db, earlier, REPLACED, now)
    # Records of sessions that ended long ago are not kept.
    db.execute(
        delete(UserSession).where(
            UserSession.user_id == user.id,
            _past_retention(now),
        )
    )
    record = UserSession(
        id=uuid.uuid4(),
        user_id=user.id,
        session_version=user.session_version,
        method=method[:20],
        ip=client_ip(request) if request is not None else "",
        user_agent=(request.headers.get("user-agent") or "")[:300] if request is not None else "",
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(minutes=settings.session_ttl_minutes),
    )
    db.add(record)
    db.flush()
    current, *earlier_names = cookie_names()
    response.set_cookie(
        current,
        create_session_token(user.id, user.session_version, record.id),
        max_age=settings.session_ttl_minutes * 60,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="lax",
        path="/",
    )
    for name in earlier_names:
        # One session cookie, under the current name.
        _delete(response, name)
    return record
