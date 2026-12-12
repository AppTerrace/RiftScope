"""OpenID Connect SSO (authorization code flow with PKCE)."""

import logging
from functools import lru_cache
from typing import Any
from urllib.parse import urlencode

from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app import audit, federation, second_factor
from app.config import get_settings
from app.db import get_sessionmaker
from app.deps import client_ip
from app.federation import FederatedIdentity, SsoRejected
from app.models import User
from app.sessions import issue_session

router = APIRouter(prefix="/auth/oidc", tags=["auth"])
log = logging.getLogger("riftscope.auth")

__all__ = ["SsoRejected", "finish_federated_sign_in", "resolve_sso_user", "router"]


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


def id_token_problem(claims: dict[str, Any]) -> str | None:
    """Why the claims of an ID token are not a sign-in at this installation
    (None: they are). The library has checked the signature, the times and
    the nonce by now; who issued the token and whom it is for are asked
    again here, so that neither rests on a default of the library's.

    - the issuer is the configured one (a trailing slash apart);
    - this client is among the audiences;
    - where there are several audiences, the authorized party is this client
      (OpenID Connect Core 1.0, 3.1.3.7)."""
    s = get_settings()
    issuer = str(claims.get("iss") or "")
    if not issuer or issuer.rstrip("/") != (s.oidc_issuer or "").rstrip("/"):
        return "issuer"
    audience = claims.get("aud")
    audiences = [audience] if isinstance(audience, str) else list(audience or [])
    if not s.oidc_client_id or s.oidc_client_id not in audiences:
        return "audience"
    if len(audiences) > 1 and claims.get("azp") != s.oidc_client_id:
        return "authorized party"
    return None


def identity_from_claims(issuer: str, claims: dict[str, Any]) -> FederatedIdentity:
    return FederatedIdentity(
        provider="oidc",
        issuer=issuer,
        subject=str(claims.get("sub") or ""),
        email=str(claims.get("email") or ""),
        email_verified=claims.get("email_verified") is True,
        name=str(claims.get("name") or ""),
        claims=claims,
    )


def resolve_sso_user(db: Session, issuer: str, claims: dict[str, Any], ip: str = "") -> User:
    """Map verified ID-token claims to a local user (app/federation.py). Never
    elevates privileges, unless the administrator's group mapping says so."""
    return federation.resolve(db, identity_from_claims(issuer, claims), ip)


def finish_federated_sign_in(
    db: Session, identity: FederatedIdentity, ip: str, request: Request | None = None
) -> RedirectResponse:
    """The end of a sign-in through a provider: the account, then a session —
    or, for an account with a second factor, a note for the second step and
    the sign-in page that asks for the code. The caller holds ``db``."""
    s = get_settings()
    method = "saml" if identity.provider == "saml" else "sso"
    ask_for_code = RedirectResponse(
        f"{s.public_url}/login?{urlencode({'step': 'code'})}",
        status_code=status.HTTP_303_SEE_OTHER,
    )
    try:
        user = federation.resolve(db, identity, ip)
    except federation.SecondStepFirst as first:
        # Not linked yet, and the account has a second factor: the identity
        # is linked only when the account's code is right too.
        db.rollback()
        link = federation.link_note(identity, first.group)
        second_factor.issue_pending(ask_for_code, first.user, method, link)
        return ask_for_code
    except SsoRejected as e:
        db.rollback()
        federation.record_refusal(db, e, identity, ip)
        db.commit()
        return _login_error(e.code)
    if second_factor.enrolled(user):
        # The provider vouched for the person; the account's own factor is
        # still asked, so the provider is not a way around it.
        second_factor.issue_pending(ask_for_code, user, method)
        db.commit()
        return ask_for_code
    response = RedirectResponse(f"{s.public_url}/", status_code=status.HTTP_303_SEE_OTHER)
    issue_session(response, user, db, request, method=method)
    audit.record(
        db,
        actor=user,
        action="auth.login",
        entity_type="user",
        entity_id=user.id,
        ip=ip,
        details={"method": method},
    )
    db.commit()
    return response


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
    ip = client_ip(request)
    if problem := id_token_problem(dict(claims)):
        # No account is named by a token that is not for this installation,
        # so there is nobody to write an audit entry about.
        log.warning(
            "OpenID Connect sign-in refused: the ID token's %s is not ours (%s)", problem, ip
        )
        return _login_error("sso_invalid_token")
    issuer = str(claims["iss"])
    identity = identity_from_claims(issuer, dict(claims))

    def finish() -> RedirectResponse:
        with get_sessionmaker()() as db:
            return finish_federated_sign_in(db, identity, ip, request)

    return await run_in_threadpool(finish)
