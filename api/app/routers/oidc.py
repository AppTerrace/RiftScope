"""OpenID Connect SSO (authorization code flow with PKCE)."""

from functools import lru_cache
from typing import Any
from urllib.parse import urlencode

from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app import audit, entitlements
from app.config import get_settings
from app.db import get_sessionmaker
from app.deps import client_ip
from app.models import User
from app.offline.service import LicenseBlock
from app.rbac import Role
from app.sessions import issue_session

router = APIRouter(prefix="/auth/oidc", tags=["auth"])


@lru_cache
def _oauth() -> OAuth:
    s = get_settings()
    oauth = OAuth()
    oauth.register(
        "oidc",
        client_id=s.oidc_client_id,
        client_secret=s.oidc_client_secret,
        server_metadata_url=f"{(s.oidc_issuer or '').rstrip('/')}/.well-known/openid-configuration",
        client_kwargs={"scope": s.oidc_scopes, "code_challenge_method": "S256"},
    )
    return oauth


def _login_error(code: str) -> RedirectResponse:
    url = f"{get_settings().public_url}/login?{urlencode({'error': code})}"
    return RedirectResponse(url, status_code=status.HTTP_303_SEE_OTHER)


class SsoRejected(Exception):
    def __init__(self, code: str) -> None:
        self.code = code


def resolve_sso_user(db: Session, issuer: str, claims: dict[str, Any], ip: str = "") -> User:
    """Map verified ID-token claims to a local user. Never elevates privileges."""
    settings = get_settings()
    subject = claims.get("sub")
    if not subject:
        raise SsoRejected("sso_invalid_token")

    user = db.scalar(select(User).where(User.oidc_issuer == issuer, User.oidc_subject == subject))
    email = (claims.get("email") or "").strip()

    if user is None and email:
        # Link to an existing account only when the IdP vouches for the address.
        if claims.get("email_verified") is not True:
            raise SsoRejected("sso_email_unverified")
        user = db.scalar(select(User).where(func.lower(User.email) == email.lower()))
        if user is not None:
            if user.oidc_subject is not None:
                raise SsoRejected("sso_account_conflict")
            user.oidc_issuer, user.oidc_subject = issuer, subject
            # From now on this identity signs in as that account: say so.
            audit.record(
                db,
                actor=user,
                action="user.sso_link",
                entity_type="user",
                entity_id=user.id,
                ip=ip,
                details={"email": user.email, "issuer": issuer},
            )

    if user is None:
        if not settings.oidc_auto_provision or not email:
            raise SsoRejected("sso_not_provisioned")
        role = Role(settings.oidc_default_role)
        if role == Role.CLIENT_VIEWER:
            # A client viewer is pinned to one organization, and nothing in the
            # ID token says which. An administrator must create the account
            # (with its organization) first; SSO then links to it by email.
            raise SsoRejected("sso_not_provisioned")
        # Creating users at their first sign-in is a licensed feature, and the
        # new user takes a tester seat when the default role is a testing one.
        # Signing in to an account that exists is never gated.
        if not entitlements.current(db).has(entitlements.Feature.SSO_PROVISIONING):
            raise SsoRejected("sso_not_provisioned")
        try:
            entitlements.assert_user_change(db, role=role, active=True)
        except LicenseBlock as e:
            raise SsoRejected("sso_seat_limit") from e
        user = User(
            email=email.lower(),
            name=claims.get("name") or "",
            role=role,
            is_active=True,
            oidc_issuer=issuer,
            oidc_subject=subject,
        )
        db.add(user)
        # Assign the id and column defaults now: the session token is built from
        # user.id and user.session_version, which are unset until the INSERT.
        db.flush()
        audit.record(
            db,
            action="user.create",
            entity_type="user",
            entity_id=user.id,
            ip=ip,
            details={"email": user.email, "role": user.role.value, "via": "sso_auto_provision"},
        )

    if not user.is_active:
        raise SsoRejected("account_disabled")
    return user


@router.get("/login")
async def oidc_login(request: Request) -> RedirectResponse:
    s = get_settings()
    if not s.oidc_enabled:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "SSO is not configured")
    redirect_uri = f"{s.public_url}/api/auth/oidc/callback"
    return await _oauth().oidc.authorize_redirect(request, redirect_uri)


@router.get("/callback")
async def oidc_callback(request: Request) -> RedirectResponse:
    s = get_settings()
    if not s.oidc_enabled:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "SSO is not configured")
    try:
        token = await _oauth().oidc.authorize_access_token(request)
    except OAuthError:
        return _login_error("sso_failed")
    claims = token.get("userinfo") or {}
    issuer = claims.get("iss") or s.oidc_issuer or ""
    ip = client_ip(request)

    def finish() -> RedirectResponse:
        with get_sessionmaker()() as db:
            try:
                user = resolve_sso_user(db, issuer, dict(claims), ip)
            except SsoRejected as e:
                db.rollback()
                return _login_error(e.code)
            response = RedirectResponse(f"{s.public_url}/", status_code=status.HTTP_303_SEE_OTHER)
            issue_session(response, user)
            audit.record(
                db,
                actor=user,
                action="auth.login",
                entity_type="user",
                entity_id=user.id,
                ip=ip,
                details={"email": user.email, "method": "sso"},
            )
            db.commit()
            return response

    return await run_in_threadpool(finish)
