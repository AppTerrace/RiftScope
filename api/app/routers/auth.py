from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Response, status
from sqlalchemy import func, select

from app.config import get_settings
from app.deps import CurrentUser, DbSession
from app.models import User
from app.schemas import AuthConfigOut, LoginIn, MeOut, PasswordChangeIn
from app.security import hash_password, verify_password
from app.serializers import me_out
from app.sessions import clear_session, issue_session

router = APIRouter(prefix="/auth", tags=["auth"])

_INVALID = "Invalid email or password"


@router.get("/config", response_model=AuthConfigOut)
def auth_config() -> AuthConfigOut:
    s = get_settings()
    return AuthConfigOut(
        password_login_enabled=s.password_login_enabled,
        oidc_enabled=s.oidc_enabled,
        oidc_provider_name=s.oidc_provider_name,
    )


@router.post("/login", response_model=MeOut)
def login(body: LoginIn, response: Response, db: DbSession) -> MeOut:
    settings = get_settings()
    if not settings.password_login_enabled:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Password login is disabled")

    user = db.scalar(select(User).where(func.lower(User.email) == body.email))
    now = datetime.now(UTC)

    if user is not None and user.locked_until is not None and user.locked_until > now:
        raise HTTPException(status.HTTP_423_LOCKED, "Account temporarily locked")

    if user is None or not verify_password(body.password, user.password_hash):
        if user is not None:
            user.failed_logins += 1
            if user.failed_logins >= settings.max_failed_logins:
                user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
                user.failed_logins = 0
            db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, _INVALID)

    if not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, _INVALID)

    user.failed_logins = 0
    user.locked_until = None
    issue_session(response, user)
    db.commit()
    return me_out(user)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(response: Response) -> None:
    clear_session(response)


@router.get("/me", response_model=MeOut)
def me(user: CurrentUser) -> MeOut:
    return me_out(user)


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(
    body: PasswordChangeIn, response: Response, user: CurrentUser, db: DbSession
) -> None:
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect")
    user.password_hash = hash_password(body.new_password)
    # Revoke every other session, then re-issue this one.
    user.session_version += 1
    issue_session(response, user)
    db.commit()
