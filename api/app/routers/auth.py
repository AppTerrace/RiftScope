from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import case, func, or_, select, update

from app import audit
from app.config import get_settings
from app.deps import CurrentUser, DbSession, HumanOnly, client_ip
from app.models import User
from app.schemas import AuthConfigOut, LoginIn, MeOut, PasswordChangeIn
from app.security import decode_session_token, hash_password, verify_password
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


def _record_failed_login(
    db: DbSession, user: User, now: datetime, ip: str = "", during: str = "login"
) -> None:
    """Count one failed attempt, lock the account at the threshold, and leave
    an audit entry.

    One UPDATE computed in the database: concurrent failures each add one (a
    read-modify-write in Python lets parallel guesses share a single count and
    so never reach the threshold). The audit entries are bounded by the lock
    itself: a locked account is refused before it gets here.
    """
    settings = get_settings()
    reached = User.failed_logins + 1 >= settings.max_failed_logins
    locked_until = db.execute(
        update(User)
        .where(User.id == user.id)
        .values(
            failed_logins=case((reached, 0), else_=User.failed_logins + 1),
            locked_until=case(
                (reached, now + timedelta(minutes=settings.lockout_minutes)),
                else_=User.locked_until,
            ),
        )
        .returning(User.locked_until)
        .execution_options(synchronize_session=False)
    ).scalar()
    locked = locked_until is not None and locked_until > now
    audit.record(
        db,
        action="auth.lockout" if locked else "auth.login_failed",
        entity_type="user",
        entity_id=user.id,
        ip=ip,
        # Never the password that was tried.
        details={"email": user.email, "during": during},
    )
    db.commit()


@router.post("/login", response_model=MeOut)
def login(body: LoginIn, request: Request, response: Response, db: DbSession) -> MeOut:
    settings = get_settings()
    if not settings.password_login_enabled:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Password login is disabled")

    # Every refusal below is the same 401: an unknown address, a wrong password,
    # a disabled account and a locked account must not be told apart, or the
    # response reveals which accounts exist and when a lock has taken hold.
    invalid = HTTPException(status.HTTP_401_UNAUTHORIZED, _INVALID)
    user = db.scalar(select(User).where(func.lower(User.email) == body.email))
    now = datetime.now(UTC)
    locked = user is not None and user.locked_until is not None and user.locked_until > now

    # Always spend the hash time, locked or not, so timing says nothing either.
    password_ok = verify_password(body.password, user.password_hash if user else None)
    if user is None or locked:
        raise invalid
    if not password_ok:
        _record_failed_login(db, user, now, client_ip(request))
        raise invalid
    if not user.is_active:
        raise invalid

    # Clear the counter only if the account is still unlocked at this instant: a
    # correct guess racing the attempt that tripped the lock must not get in.
    cleared = db.execute(
        update(User)
        .where(User.id == user.id, or_(User.locked_until.is_(None), User.locked_until <= now))
        .values(failed_logins=0, locked_until=None)
        .returning(User.id)
        .execution_options(synchronize_session=False)
    ).first()
    if cleared is None:
        db.rollback()
        raise invalid
    db.refresh(user)
    issue_session(response, user)
    audit.record(
        db,
        actor=user,
        action="auth.login",
        entity_type="user",
        entity_id=user.id,
        ip=client_ip(request),
        details={"email": user.email, "method": "password"},
    )
    db.commit()
    return me_out(user)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, response: Response, db: DbSession) -> None:
    """Sign out, and end the session on the server as well.

    The session is a signed cookie with no per-session record, so dropping the
    cookie alone leaves a copied token valid until it expires. Bumping the
    user's session version revokes it; that signs the user out on their other
    devices too, which is the safe reading of "sign out".
    """
    token = request.cookies.get(get_settings().session_cookie)
    decoded = decode_session_token(token) if token else None
    if decoded is not None:
        user_id, version = decoded
        # Only a token that is still current may revoke; a stale or forged one
        # cannot be used to sign somebody out.
        ended = db.execute(
            update(User)
            .where(User.id == user_id, User.session_version == version)
            .values(session_version=User.session_version + 1)
            .returning(User.id)
            .execution_options(synchronize_session=False)
        ).first()
        if ended is not None:
            user = db.get(User, user_id)
            audit.record(
                db,
                actor=user,
                action="auth.logout",
                entity_type="user",
                entity_id=user_id,
                ip=client_ip(request),
                details={"email": user.email if user else ""},
            )
        db.commit()
    clear_session(response)


@router.get("/me", response_model=MeOut)
def me(user: CurrentUser) -> MeOut:
    return me_out(user)


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT, dependencies=[HumanOnly])
def change_password(
    body: PasswordChangeIn,
    request: Request,
    response: Response,
    user: CurrentUser,
    db: DbSession,
) -> None:
    """Change the signed-in person's own password.

    A person only: an API token is not a session, and this route answers with
    one. Wrong guesses of the current password count towards the same lock as
    wrong sign-ins, so a borrowed session cannot be used to guess it."""
    now = datetime.now(UTC)
    if user.locked_until is not None and user.locked_until > now:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many wrong attempts. Try again later.",
        )
    if not verify_password(body.current_password, user.password_hash):
        _record_failed_login(db, user, now, client_ip(request), during="password_change")
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect")
    user.password_hash = hash_password(body.new_password)
    user.failed_logins = 0
    user.locked_until = None
    # Revoke every other session, then re-issue this one.
    user.session_version += 1
    issue_session(response, user)
    # The fact of the change only: neither password is ever written to the log.
    audit.record(
        db,
        actor=user,
        action="user.password_change",
        entity_type="user",
        entity_id=user.id,
        ip=client_ip(request),
        details={"email": user.email},
    )
    db.commit()
