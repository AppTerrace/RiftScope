import logging
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import case, func, or_, select, update

from app import (
    audit,
    federation,
    password_policy,
    second_factor,
    sessions,
    sign_in_throttle,
    temporary_passwords,
    totp,
)
from app.config import get_settings
from app.deps import (
    CurrentUser,
    DbSession,
    EnrolledUser,
    HumanOnly,
    SignedInUser,
    StepUp,
    client_ip,
)
from app.models import User, UserSession
from app.schemas import (
    AuthConfigOut,
    CodeIn,
    LoginIn,
    MeOut,
    PasswordChangeIn,
    RecoveryCodesOut,
    SecondFactorChangeIn,
    SecondFactorStartIn,
    SecondFactorStartOut,
    SecondStepOut,
    SessionOut,
    SessionsEndedOut,
    StepUpIn,
)
from app.security import decode_session_token, hash_password, verify_password
from app.serializers import me_out
from app.sessions import clear_session, issue_session, session_token

router = APIRouter(prefix="/auth", tags=["auth"])
log = logging.getLogger("riftscope.auth")

_INVALID = "Invalid email or password"
_INVALID_CODE = "That code is not right, or it was used already"
# The web app goes back to the first step when it sees this code.
_STEP_EXPIRED = {
    "code": "second_step_expired",
    "message": "The sign-in has expired. Start again.",
}
_TOO_MANY = "Too many wrong attempts. Try again later."
_CLIENT_REFUSED = "Too many failed sign-ins from this network. Try again in {minutes} min."


@router.get("/config", response_model=AuthConfigOut)
def auth_config() -> AuthConfigOut:
    s = get_settings()
    return AuthConfigOut(
        password_login_enabled=s.password_login_enabled,
        oidc_enabled=s.oidc_enabled,
        oidc_provider_name=s.oidc_provider_name,
        saml_enabled=s.saml_enabled,
        saml_provider_name=s.saml_provider_name,
    )


def _record_failed_login(
    db: DbSession,
    user: User,
    now: datetime,
    ip: str = "",
    during: str = "login",
    action: str = "auth.login_failed",
) -> None:
    """Count one failed attempt, lock the account at the threshold, and leave
    an audit entry.

    One UPDATE computed in the database: concurrent failures each add one (a
    read-modify-write in Python lets parallel guesses share a single count and
    so never reach the threshold). The audit entries are bounded by the lock
    itself: a locked account is refused before it gets here. A wrong password
    and a wrong second-factor code count towards the same lock.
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
        action="auth.lockout" if locked else action,
        entity_type="user",
        entity_id=user.id,
        ip=ip,
        # Never the password (or the code) that was tried.
        details={"during": during},
    )
    db.commit()


def _hold_client(ip: str) -> None:
    """Refuse a client that has had too many failed sign-ins (app/
    sign_in_throttle.py), before anything is looked up or any password is
    checked. The answer depends on the client alone, so it says nothing of
    any account."""
    wait = sign_in_throttle.wait_seconds(ip)
    if wait:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            _CLIENT_REFUSED.format(minutes=(wait + 59) // 60),
            headers={"Retry-After": str(wait)},
        )


def _count_for_client(db: DbSession, ip: str) -> None:
    """Count a failed sign-in against the client it came from. The failure
    that reaches the limit leaves one audit entry; the client is refused
    after it and counted no further, so there is one entry for each time a
    client is held."""
    if sign_in_throttle.failed(ip):
        settings = get_settings()
        audit.record(
            db,
            action="auth.client_throttled",
            entity_type="client",
            ip=ip,
            details={
                "failures": settings.sign_in_client_failures,
                "window_minutes": settings.sign_in_client_window_minutes,
            },
        )
        db.commit()


def _note_refused_login(db: DbSession, user: User | None, ip: str) -> None:
    """A failed sign-in that counts towards no account's lock: the address
    has no account, or the account is locked or disabled. It is counted
    against the client, and it goes to the server's log with the client's
    address: never the address or the password that was typed, which may be
    each other. It is not written to the audit log, where anyone who can
    reach the sign-in page could add entries without end; the entry made
    when a client is held is the one that says a client is guessing."""
    log.warning(
        "sign-in refused: %s, client %s",
        "the account is locked or disabled" if user else "no account has that address",
        ip or "unknown",
    )
    _count_for_client(db, ip)


def _is_locked(user: User, now: datetime) -> bool:
    return user.locked_until is not None and user.locked_until > now


def _clear_failures(db: DbSession, user: User, now: datetime) -> bool:
    """Reset the failure count, but only if the account is still unlocked at
    this instant: a correct guess racing the attempt that tripped the lock must
    not get in."""
    cleared = db.execute(
        update(User)
        .where(User.id == user.id, or_(User.locked_until.is_(None), User.locked_until <= now))
        .values(failed_logins=0, locked_until=None)
        .returning(User.id)
        .execution_options(synchronize_session=False)
    ).first()
    return cleared is not None


def _still_unlocked(db: DbSession, user: User, now: datetime) -> bool:
    """The lock as the database has it now, without touching the count."""
    row = db.execute(
        select(User.id).where(
            User.id == user.id, or_(User.locked_until.is_(None), User.locked_until <= now)
        )
    ).first()
    return row is not None


@router.post("/login", response_model=MeOut | SecondStepOut)
def login(
    body: LoginIn, request: Request, response: Response, db: DbSession
) -> MeOut | SecondStepOut:
    """Sign in with an e-mail address and a password.

    An account with a second factor gets no session here: the answer is 202
    with ``{"second_step": "code"}`` and a short-lived cookie for the second
    step (POST /auth/login/second-factor), and the count of failed attempts is
    left as it is until that step passes too."""
    settings = get_settings()
    if not settings.password_login_enabled:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Password login is disabled")

    # Every refusal below is the same 401: an unknown address, a wrong password,
    # a disabled account and a locked account must not be told apart, or the
    # response reveals which accounts exist and when a lock has taken hold.
    invalid = HTTPException(status.HTTP_401_UNAUTHORIZED, _INVALID)
    ip = client_ip(request)
    _hold_client(ip)
    user = db.scalar(select(User).where(func.lower(User.email) == body.email))
    now = datetime.now(UTC)
    locked = user is not None and _is_locked(user, now)

    # Always spend the hash time, locked or not, so timing says nothing either.
    password_ok = verify_password(body.password, user.password_hash if user else None)
    if user is None or locked:
        _note_refused_login(db, user, ip)
        raise invalid
    if not password_ok:
        _record_failed_login(db, user, now, ip)
        _count_for_client(db, ip)
        raise invalid
    if not user.is_active:
        _note_refused_login(db, user, ip)
        raise invalid
    if temporary_passwords.expired(db, user, now):
        # The password was right, so saying why gives nothing away to anyone
        # who does not hold it; and it cannot be used either way.
        audit.record(
            db,
            action="auth.login_failed",
            entity_type="user",
            entity_id=user.id,
            ip=ip,
            details={"during": "login", "reason": "temporary_password_expired"},
        )
        db.commit()
        _count_for_client(db, ip)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, temporary_passwords.EXPIRED)

    if second_factor.enrolled(user):
        # The password was right; the code is still to come. The count of
        # failures is not cleared here, or a person who knows the password
        # could sign in again before each tenth wrong code and never be locked.
        if not _still_unlocked(db, user, now):
            raise invalid
        second_factor.issue_pending(response, user, "password")
        clear_session(response)
        response.status_code = status.HTTP_202_ACCEPTED
        return SecondStepOut()

    if not _clear_failures(db, user, now):
        db.rollback()
        raise invalid
    db.refresh(user)
    issue_session(response, user, db, request, method="password")
    audit.record(
        db,
        actor=user,
        action="auth.login",
        entity_type="user",
        entity_id=user.id,
        ip=ip,
        details={"method": "password"},
    )
    db.commit()
    return me_out(user)


def _link_after_code(db: DbSession, user: User, note: dict[str, str], ip: str) -> User:
    """The identity provider's identity becomes the account's own now that the
    account's code was right too (app/federation.py): linked, and given the
    role its mapped group gives. A refusal now (the mapping or the license
    changed in the meantime, or the identity went to another account) leaves
    everything as it was, the code unspent."""
    identity = federation.identity_from_note(db, note)
    try:
        linked = federation.resolve(db, identity, ip, second_factor_passed=True)
    except federation.SsoRejected as e:
        db.rollback()
        federation.record_refusal(db, e, identity, ip)
        db.commit()
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            {"code": e.code, "message": "The sign-in through the identity provider was refused"},
        ) from e
    if linked.id != user.id:
        db.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            {"code": "sso_account_conflict", "message": "This identity belongs to another account"},
        )
    return linked


@router.post("/login/second-factor", response_model=MeOut)
def login_second_factor(body: CodeIn, request: Request, response: Response, db: DbSession) -> MeOut:
    """The second step of a sign-in: a code from the authenticator app, or a
    recovery code, after the first step (a password, or an identity
    provider) left its note. Wrong codes count towards the account's lock."""
    ip = client_ip(request)
    _hold_client(ip)
    pending = second_factor.read_pending(request)
    expired = HTTPException(status.HTTP_401_UNAUTHORIZED, _STEP_EXPIRED)
    if pending is None:
        raise expired
    if pending.method == "password" and not get_settings().password_login_enabled:
        # Switched off since the password was taken: that first step no longer counts.
        raise expired
    user = db.get(User, pending.user_id)
    if (
        user is None
        or not user.is_active
        or user.session_version != pending.session_version
        or not second_factor.enrolled(user)
    ):
        second_factor.clear_pending(response)
        raise expired
    now = datetime.now(UTC)
    if _is_locked(user, now):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, _TOO_MANY)

    kind = second_factor.check_code(db, user, body.code)
    if kind is None:
        db.rollback()
        _record_failed_login(
            db, user, now, ip, during="second_factor", action="auth.second_factor_failed"
        )
        _count_for_client(db, ip)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, _INVALID_CODE)
    if not _clear_failures(db, user, now):
        # The lock took hold while this code was checked: nothing is spent.
        db.rollback()
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, _TOO_MANY)
    db.refresh(user)
    if pending.link is not None:
        user = _link_after_code(db, user, pending.link, ip)
    issue_session(response, user, db, request, method=pending.method)
    second_factor.clear_pending(response)
    details: dict[str, object] = {
        "method": pending.method,
        # The second step passed, and with what (never the code itself).
        "second_factor": kind,
    }
    if kind == "recovery_code":
        details["recovery_codes_left"] = second_factor.recovery_codes_left(db, user)
    audit.record(
        db,
        actor=user,
        action="auth.login",
        entity_type="user",
        entity_id=user.id,
        ip=ip,
        details=details,
    )
    db.commit()
    return me_out(user)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, response: Response, db: DbSession) -> None:
    """Sign out: end this session on the server as well, so that a copy of
    its token is worth nothing. The account's other sessions stay; they are
    ended from the list of sessions (``/auth/sessions``)."""
    token = session_token(request)
    claims = decode_session_token(token) if token else None
    if claims is not None:
        user = db.get(User, claims.user_id)
        # Only a token that is still current ends anything; a stale or forged
        # one cannot be used to sign somebody out.
        record = (
            sessions.find(db, user, claims.session_id)
            if user is not None and user.session_version == claims.version
            else None
        )
        if user is not None and record is not None:
            sessions.end(db, record, sessions.SIGNED_OUT)
            audit.record(
                db,
                actor=user,
                action="auth.logout",
                entity_type="user",
                entity_id=user.id,
                ip=client_ip(request),
            )
            db.commit()
    clear_session(response)
    second_factor.clear_pending(response)


def _this_session(request: Request) -> uuid.UUID | None:
    """The record of the session this request is signed in with (set by
    app/deps.py when it checked it)."""
    found = getattr(request.state, "session_id", None)
    return found if isinstance(found, uuid.UUID) else None


def _session_out(record: UserSession, current: uuid.UUID | None) -> SessionOut:
    return SessionOut(
        id=record.id,
        method=record.method,
        ip=record.ip,
        user_agent=record.user_agent,
        created_at=record.created_at,
        last_seen_at=record.last_seen_at,
        expires_at=record.expires_at,
        current=record.id == current,
    )


@router.get("/sessions", response_model=list[SessionOut], dependencies=[HumanOnly])
def my_sessions(request: Request, user: CurrentUser, db: DbSession) -> list[SessionOut]:
    """The sessions of the person asking that are open: where each began,
    from which address and browser, and when it was last used."""
    current = _this_session(request)
    return [_session_out(record, current) for record in sessions.active(db, user)]


@router.post(
    "/sessions/end-others",
    response_model=SessionsEndedOut,
    dependencies=[HumanOnly, StepUp],
)
def end_my_other_sessions(request: Request, user: CurrentUser, db: DbSession) -> SessionsEndedOut:
    """End every session of the person asking but this one. Asked for with a
    recent sign-in (a confirmation, where it is older)."""
    ended = sessions.end_all(db, sessions.ENDED_BY_OWNER, user=user, keep=_this_session(request))
    if ended:
        audit.record(
            db,
            actor=user,
            action="auth.sessions_end",
            entity_type="user",
            entity_id=user.id,
            ip=client_ip(request),
            details={"ended": ended, "which": "others"},
        )
    db.commit()
    return SessionsEndedOut(ended=ended)


@router.post(
    "/sessions/{session_id}/end",
    response_model=SessionsEndedOut,
    dependencies=[HumanOnly, StepUp],
)
def end_my_session(
    session_id: uuid.UUID, request: Request, user: CurrentUser, db: DbSession
) -> SessionsEndedOut:
    """End one other session of the person asking. (This one ends by signing
    out.) Asked for with a recent sign-in."""
    if session_id == _this_session(request):
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This is the session you are in: sign out to end it"
        )
    record = sessions.find(db, user, session_id)
    if record is None:
        # Not there, another account's or ended already: all the same answer.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Session not found")
    sessions.end(db, record, sessions.ENDED_BY_OWNER)
    audit.record(
        db,
        actor=user,
        action="auth.sessions_end",
        entity_type="user",
        entity_id=user.id,
        ip=client_ip(request),
        details={"ended": 1, "which": "one"},
    )
    db.commit()
    return SessionsEndedOut(ended=1)


@router.get("/me", response_model=MeOut)
def me(user: SignedInUser) -> MeOut:
    # Answered also while the account must set up a second factor: the web
    # app reads ``must_enrol_second_factor`` here to show the enrolment.
    return me_out(user)


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT, dependencies=[HumanOnly])
def change_password(
    body: PasswordChangeIn,
    request: Request,
    response: Response,
    user: EnrolledUser,
    db: DbSession,
) -> None:
    """Change the signed-in person's own password.

    The one thing an account can do while its password is one that was made
    for it (``must_change_password``); the change lifts that. The new password
    must then be another one: the same again would leave the password someone
    else knows in place.

    A person only: an API token is not a session, and this route answers with
    one. Wrong guesses of the current password count towards the same lock as
    wrong sign-ins, so a borrowed session cannot be used to guess it."""
    now = datetime.now(UTC)
    if _is_locked(user, now):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, _TOO_MANY)
    if not verify_password(body.current_password, user.password_hash):
        _record_failed_login(db, user, now, client_ip(request), during="password_change")
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect")
    if body.new_password == body.current_password:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "The new password must differ from the current one"
        )
    if weak := password_policy.problem(body.new_password, email=user.email, name=user.name):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, weak)
    user.password_hash = hash_password(body.new_password)
    user.must_change_password = False
    user.failed_logins = 0
    user.locked_until = None
    # Revoke every other session, then re-issue this one.
    user.session_version += 1
    issue_session(response, user, db, request, method="confirmed")
    # The fact of the change only: neither password is ever written to the log.
    audit.record(
        db,
        actor=user,
        action="user.password_change",
        entity_type="user",
        entity_id=user.id,
        ip=client_ip(request),
    )
    db.commit()


@router.post("/step-up", status_code=status.HTTP_204_NO_CONTENT, dependencies=[HumanOnly])
def step_up(
    body: StepUpIn, request: Request, response: Response, user: CurrentUser, db: DbSession
) -> None:
    """Confirm who is signed in, for an action that asks for a recent proof
    of it (app/deps.py ``require_recent_sign_in``): deleting a project,
    granting destructive testing, making an API token.

    With a second factor: a code from the app, or a recovery code. Without
    one: the password. An account that has neither here signs in through an
    identity provider, and confirms by signing in again. A wrong answer
    counts towards the account's lock, as at sign-in.

    Answers with a new session, issued now; nothing else about the account
    changes, and its other sessions stay."""
    now = datetime.now(UTC)
    if second_factor.enrolled(user):
        if not body.code:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY, "Give a code from your authenticator app"
            )
        if _is_locked(user, now):
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, _TOO_MANY)
        how = _check_code(db, user, body.code, request, during="step_up")
    elif second_factor.is_local(user):
        if not body.password:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Give your password")
        _check_password(db, user, body.password, request, during="step_up")
        how = "password"
    else:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This account signs in through an identity provider: sign out and in again to confirm",
        )
    # A confirmation is not a sign-in: when the person last signed in stays.
    signed_in_at = user.last_login_at
    issue_session(response, user, db, request, method="confirmed")
    user.last_login_at = signed_in_at
    audit.record(
        db,
        actor=user,
        action="auth.step_up",
        entity_type="user",
        entity_id=user.id,
        ip=client_ip(request),
        # How it was confirmed, never the code or the password.
        details={"method": how},
    )
    db.commit()


# ── The second factor, from the account's own settings ──────────────────────


def _check_password(
    db: DbSession, user: User, password: str, request: Request, during: str
) -> None:
    """The person's own password, held to the account's lock as a sign-in is."""
    now = datetime.now(UTC)
    if _is_locked(user, now):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, _TOO_MANY)
    if not verify_password(password, user.password_hash):
        _record_failed_login(db, user, now, client_ip(request), during=during)
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect")


def _check_code(db: DbSession, user: User, code: str, request: Request, during: str) -> str:
    """A code from the app or a recovery code (spent if right); a wrong one
    counts towards the lock, as at sign-in."""
    kind = second_factor.check_code(db, user, code)
    if kind is None:
        db.rollback()
        _record_failed_login(
            db,
            user,
            datetime.now(UTC),
            client_ip(request),
            during=during,
            action="auth.second_factor_failed",
        )
        raise HTTPException(status.HTTP_400_BAD_REQUEST, _INVALID_CODE)
    return kind


def _local_only(user: User) -> None:
    if not second_factor.is_local(user):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This account signs in through an identity provider; its second factor is the "
            "provider's",
        )


@router.post("/second-factor/enrol", response_model=SecondFactorStartOut, dependencies=[HumanOnly])
def start_enrolment(
    body: SecondFactorStartIn, request: Request, user: SignedInUser, db: DbSession
) -> SecondFactorStartOut:
    """Start setting up a second factor: a new secret, shown this once, for the
    authenticator app. Asks for the password, so a session left open cannot be
    used to tie someone's account to another person's phone. Nothing counts
    until a code from the app is confirmed."""
    _local_only(user)
    if second_factor.enrolled(user):
        raise HTTPException(
            status.HTTP_409_CONFLICT, "A second factor is set up already. Turn it off first."
        )
    _check_password(db, user, body.password, request, during="second_factor_enrol")
    secret = totp.new_secret()
    user.totp_pending_enc = second_factor.encrypt_secret(secret)
    db.commit()
    return SecondFactorStartOut(
        secret=secret,
        secret_grouped=totp.grouped(secret),
        uri=totp.provisioning_uri(secret, user.email),
    )


@router.post("/second-factor/confirm", response_model=RecoveryCodesOut, dependencies=[HumanOnly])
def confirm_enrolment(
    body: CodeIn, request: Request, response: Response, user: SignedInUser, db: DbSession
) -> RecoveryCodesOut:
    """Confirm the enrolment with a code from the app. From now on every
    sign-in asks for a code. Answers with ten recovery codes, shown this once;
    every other session of the account ends and this one is re-issued."""
    _local_only(user)
    secret = second_factor.pending_secret_of(user)
    if second_factor.enrolled(user) or secret is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Start setting up the second factor first")
    step = totp.match(secret, body.code, None)
    if step is None:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "The code does not match. Check that the phone's clock is right, then try the "
            "next code.",
        )
    user.totp_secret_enc = user.totp_pending_enc
    user.totp_pending_enc = None
    user.totp_enabled_at = datetime.now(UTC)
    # The code just shown is spent: it cannot also sign in.
    user.totp_last_step = step
    codes = second_factor.replace_recovery_codes(db, user)
    user.session_version += 1
    issue_session(response, user, db, request, method="confirmed")
    audit.record(
        db,
        actor=user,
        action="user.second_factor_enrol",
        entity_type="user",
        entity_id=user.id,
        ip=client_ip(request),
        # That it happened, never the secret or a code.
        details={"recovery_codes": len(codes)},
    )
    db.commit()
    return RecoveryCodesOut(recovery_codes=codes)


@router.post(
    "/second-factor/recovery-codes", response_model=RecoveryCodesOut, dependencies=[HumanOnly]
)
def renew_recovery_codes(
    body: SecondFactorChangeIn, request: Request, user: CurrentUser, db: DbSession
) -> RecoveryCodesOut:
    """Ten new recovery codes in place of the old ones (which stop working).
    Asks for the password and a code, as turning the factor off does."""
    _local_only(user)
    if not second_factor.enrolled(user):
        raise HTTPException(status.HTTP_409_CONFLICT, "No second factor is set up")
    _check_password(db, user, body.password, request, during="recovery_codes")
    kind = _check_code(db, user, body.code, request, during="recovery_codes")
    codes = second_factor.replace_recovery_codes(db, user)
    # Whoever else holds a session of this account loses it with the codes.
    sessions.end_all(db, sessions.FACTOR_CHANGED, user=user, keep=_this_session(request))
    audit.record(
        db,
        actor=user,
        action="user.recovery_codes_renew",
        entity_type="user",
        entity_id=user.id,
        ip=client_ip(request),
        details={"second_factor": kind, "recovery_codes": len(codes)},
    )
    db.commit()
    return RecoveryCodesOut(recovery_codes=codes)


@router.post(
    "/second-factor/disable", status_code=status.HTTP_204_NO_CONTENT, dependencies=[HumanOnly]
)
def disable_second_factor(
    body: SecondFactorChangeIn, request: Request, user: CurrentUser, db: DbSession
) -> None:
    """Turn the second factor off: the password and a code (from the app, or a
    recovery code). Where the installation requires a factor, the account is
    asked to set up a new one at once."""
    _local_only(user)
    if not second_factor.enrolled(user):
        raise HTTPException(status.HTTP_409_CONFLICT, "No second factor is set up")
    _check_password(db, user, body.password, request, during="second_factor_disable")
    kind = _check_code(db, user, body.code, request, during="second_factor_disable")
    second_factor.turn_off(db, user)
    sessions.end_all(db, sessions.FACTOR_CHANGED, user=user, keep=_this_session(request))
    audit.record(
        db,
        actor=user,
        action="user.second_factor_disable",
        entity_type="user",
        entity_id=user.id,
        ip=client_ip(request),
        details={"second_factor": kind},
    )
    db.commit()
