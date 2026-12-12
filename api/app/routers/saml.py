"""SAML 2.0 single sign-on: the request, the answer, and RiftScope's metadata
(app/saml.py says what an answer must be to be taken)."""

from datetime import UTC, datetime
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from starlette.concurrency import run_in_threadpool

from app import saml
from app.config import get_settings
from app.db import get_sessionmaker
from app.deps import client_ip
from app.federation import FederatedIdentity
from app.routers.oidc import finish_federated_sign_in

router = APIRouter(prefix="/auth/saml", tags=["auth"])


def _enabled() -> None:
    if not get_settings().saml_enabled:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "SAML is not configured")


def _failed() -> RedirectResponse:
    url = f"{get_settings().public_url}/login?{urlencode({'error': 'saml_failed'})}"
    return RedirectResponse(url, status_code=status.HTTP_303_SEE_OTHER)


@router.get("/metadata")
def saml_metadata() -> Response:
    """RiftScope as a service provider: its entity id and the address answers
    are posted to. Served whether or not the provider is configured yet, since
    the provider's administrator needs it first."""
    return Response(content=saml.metadata_xml(), media_type="application/samlmetadata+xml")


@router.get("/login")
def saml_login() -> RedirectResponse:
    _enabled()
    url, request_id = saml.authn_request_url()
    response = RedirectResponse(url, status_code=status.HTTP_303_SEE_OTHER)
    saml.issue_state(response, request_id)
    return response


@router.post("/acs")
async def saml_acs(request: Request) -> RedirectResponse:
    """The provider's answer, posted by the browser from the provider's page.
    No CSRF header can come with it (app/main.py lets this one route go
    without); what stands in for it is the request id this browser's cookie
    holds, which the answer must name."""
    _enabled()
    form = await request.form()
    posted = form.get("SAMLResponse")
    request_id = saml.read_state(request)
    ip = client_ip(request)

    def finish() -> RedirectResponse:
        try:
            assertion = saml.read_response(posted, request_id, datetime.now(UTC))
        except saml.SamlError as e:
            saml.log.warning("SAML answer refused: %s", e)
            response = _failed()
            saml.clear_state(response)
            return response
        identity = FederatedIdentity(
            provider="saml",
            issuer=assertion.issuer,
            subject=assertion.name_id,
            email=assertion.email,
            # The one provider the installation trusts signed the address.
            email_verified=True,
            name=assertion.name,
            claims=assertion.attributes,
        )
        with get_sessionmaker()() as db:
            try:
                saml.remember(db, assertion)
                db.commit()
            except saml.SamlError as e:
                db.rollback()
                saml.log.warning("SAML answer refused: %s", e)
                response = _failed()
                saml.clear_state(response)
                return response
            response = finish_federated_sign_in(db, identity, ip, request)
        saml.clear_state(response)
        return response

    return await run_in_threadpool(finish)
