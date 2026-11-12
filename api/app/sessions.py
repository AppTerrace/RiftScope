from datetime import UTC, datetime

from fastapi import Response

from app.config import get_settings
from app.models import User
from app.security import create_session_token


def issue_session(response: Response, user: User) -> None:
    settings = get_settings()
    user.last_login_at = datetime.now(UTC)
    response.set_cookie(
        settings.session_cookie,
        create_session_token(user.id, user.session_version),
        max_age=settings.session_ttl_minutes * 60,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="lax",
        path="/",
    )


def clear_session(response: Response) -> None:
    response.delete_cookie(get_settings().session_cookie, path="/")
