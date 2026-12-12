from datetime import UTC, datetime

from fastapi import Request, Response

from app.config import get_settings
from app.models import User
from app.security import create_session_token


def cookie_names() -> tuple[str, ...]:
    """The names a session cookie is read under: the one it is set under
    (``__Host-rs_session`` over https, app/config.py ``cookie_name``), then
    the bare name it had before the prefix, so that a session from before
    the upgrade is still read until it ends."""
    settings = get_settings()
    current = settings.cookie_name(settings.session_cookie)
    return tuple(dict.fromkeys((current, settings.session_cookie)))


def session_token(request: Request) -> str | None:
    """The session token a request carries, or None."""
    for name in cookie_names():
        token = request.cookies.get(name)
        if token:
            return token
    return None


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


def issue_session(response: Response, user: User) -> None:
    settings = get_settings()
    user.last_login_at = datetime.now(UTC)
    current, *earlier = cookie_names()
    response.set_cookie(
        current,
        create_session_token(user.id, user.session_version),
        max_age=settings.session_ttl_minutes * 60,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="lax",
        path="/",
    )
    for name in earlier:
        # One session cookie, under the current name.
        _delete(response, name)


def clear_session(response: Response) -> None:
    for name in cookie_names():
        _delete(response, name)
