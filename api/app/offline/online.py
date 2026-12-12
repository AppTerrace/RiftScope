"""Talking to the vendor's Update Server, when an administrator asked for it.

RiftScope does not phone home. It calls the vendor only on an install that is
not air-gapped and has ``RS_UPDATE_SERVER_URL`` set, and only because an
administrator asked: by pressing **Activate online** (here) or **Check for
updates** (``offline/updates.py``), or by switching automatic updates on,
after which that check is also made on a schedule (``offline/agent.py``).
Activating does what the offline exchange
of an activation request and key does (docs/licensing.md §8), in two requests:

1. ``POST /v1/registrations`` with the installed license, this installation's
   id and the RiftScope version. The server takes a seat against the license's
   ``max_instances`` and answers with an instance token.
2. ``GET /v1/license`` with that token. The server answers with the license
   bound to this installation.

What comes back is installed like any license: verified against the trusted
vendor key, here, offline. The server is believed about nothing — a document it
sends that does not verify, or is bound elsewhere, is refused. Nothing about
targets, scans, findings or users is sent.

The instance token is kept encrypted (app/crypto.py): every later call, and
registering again for a renewed license, needs it.
"""

from __future__ import annotations

from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app import APP_VERSION, crypto
from app.config import Settings, get_settings
from app.models import SystemState, User
from app.offline import license as lic_mod
from app.offline import service

TIMEOUT_SECONDS = 20.0
MAX_ANSWER_BYTES = lic_mod.MAX_LICENSE_BYTES


class OnlineError(Exception):
    """Online activation could not be done; the message says why, plainly.

    ``retry_after`` is how many seconds the server asked to be left alone for
    (its ``Retry-After`` header), when it said so: an automatic check waits at
    least that long before it asks again (app/offline/agent.py)."""

    def __init__(self, message: str, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


def base_url(settings: Settings | None = None) -> str | None:
    """The Update Server's address, or None when online activation is off: not
    configured, or this install is air-gapped."""
    s = settings or get_settings()
    url = (s.update_server_url or "").strip().rstrip("/")
    if not url or s.air_gapped:
        return None
    return url


def problem(settings: Settings | None = None) -> str | None:
    """Why the configured address cannot be used (None = it can)."""
    s = settings or get_settings()
    url = (s.update_server_url or "").strip()
    if not url:
        return None
    if url.startswith("https://"):
        return None
    if url.startswith("http://") and s.is_development:
        return None
    return "RS_UPDATE_SERVER_URL must be an https:// address"


def _client() -> httpx.Client:
    # No redirects: the address an administrator configured is the one asked.
    return httpx.Client(timeout=TIMEOUT_SECONDS, follow_redirects=False)


def _stored_token(db: Session) -> str | None:
    row = db.get(SystemState, 1)
    if row is None or not row.update_token_enc:
        return None
    try:
        return crypto.decrypt_bytes(row.update_token_enc).decode("utf-8")
    except (crypto.SecretDecryptError, UnicodeDecodeError):
        return None  # the secret key changed: register as a new installation would


def _store_token(db: Session, token: str) -> None:
    row = db.get(SystemState, 1)
    if row is None:
        row = SystemState(id=1, scanning_halted=False, halt_reason="")
        db.add(row)
    row.update_token_enc = crypto.encrypt_bytes(token.encode("utf-8"))
    db.flush()


def _refusal(response: httpx.Response) -> str:
    """What the server said, as a sentence for the administrator."""
    code, detail = "", ""
    try:
        body: Any = response.json()
        if isinstance(body, dict):
            code = str(body.get("code") or "")
            detail = str(body.get("detail") or "")
    except ValueError:
        pass
    known = {
        "registration_limit": "Every installation this license allows is in use. Ask your "
        "vendor to release one, or to raise the limit.",
        "registration_exists": "This installation is already registered with the vendor, and "
        "its token is not held here any more. Ask your vendor to release it, then try again.",
        "instance_revoked": "The vendor revoked this installation's registration.",
        "instance_mismatch": "The license is bound to another installation.",
        "revoked": "The vendor revoked this license.",
        "license_unknown": "The vendor's server did not issue this license.",
        "license_invalid": "The vendor's server does not accept this license.",
    }
    if code in known:
        return known[code]
    return (
        f"The vendor's server refused ({response.status_code}): {detail[:200] or 'no reason given'}"
    )


def retry_after(response: httpx.Response, now: datetime | None = None) -> float | None:
    """The response's ``Retry-After`` in seconds, from either form the header
    takes (a number of seconds, or a date). None when it has none that reads."""
    value = response.headers.get("retry-after", "").strip()
    if not value:
        return None
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - (now or datetime.now(UTC))).total_seconds())


def refused(response: httpx.Response) -> OnlineError:
    """The server's refusal as an error, with how long it asked to be left alone."""
    return OnlineError(_refusal(response), retry_after(response))


def register(http: httpx.Client, db: Session, url: str) -> str:
    """Register this installation for the installed license (or again, with
    the token held, which renews it) and keep the instance token the server
    answers with. Raises OnlineError."""
    rec = service.active_license(db)
    if rec is None:
        raise OnlineError("Install the license first")
    token = _stored_token(db)
    r = http.post(
        f"{url}/v1/registrations",
        json={
            "license": service.license_raw(db, rec).decode("utf-8"),
            "instance_id": service.installation_id(db),
            "engine_version": APP_VERSION,
        },
        headers={"Authorization": f"Bearer {token}"} if token else {},
    )
    if r.status_code != 201:
        raise refused(r)
    try:
        token = str(r.json()["instance_token"])
    except (ValueError, KeyError, TypeError) as e:
        raise OnlineError("The vendor's server answered in a form not understood") from e
    _store_token(db, token)
    db.commit()  # the seat is taken: keep its token whatever follows
    return token


def unreachable(e: httpx.HTTPError) -> OnlineError:
    return OnlineError(
        f"The vendor's server could not be reached ({type(e).__name__}). Check the "
        "address and the network, or work from files: the activation request and key, "
        "and bundles."
    )


def activate(db: Session, actor: User) -> lic_mod.LicenseStatus:
    """Register this installation with the Update Server and install the bound
    license it answers with. Raises OnlineError, or service.OfflineError when
    what came back does not install."""
    settings = get_settings()
    url = base_url(settings)
    if url is None:
        raise OnlineError(
            "Online activation is not set up here (RS_UPDATE_SERVER_URL), or this install is "
            "air-gapped. Use the activation request and key."
        )
    if why := problem(settings):
        raise OnlineError(why)
    rec = service.active_license(db)
    if rec is None:
        raise OnlineError("Install the license first, then activate it")
    raw = service.license_raw(db, rec)
    try:
        with _client() as http:
            token = register(http, db, url)
            r = http.get(f"{url}/v1/license", headers={"Authorization": f"Bearer {token}"})
            if r.status_code != 200:
                raise refused(r)
            document = r.content
    except httpx.HTTPError as e:
        raise unreachable(e) from e
    if len(document) > MAX_ANSWER_BYTES:
        raise OnlineError("The vendor's server answered with something that is not a license")
    if lic_mod.same_license(document, raw):
        # The license needs no binding: registered, and nothing to install.
        # The same license signed anew (an ML-DSA-65 signature differs at
        # every signing) is not installed either while the one installed is
        # accepted; where it is not, the new file is tried.
        status = service.license_status(db)
        if status is None:  # it was read a moment ago
            raise OnlineError("The license is no longer installed")
        if document.strip() == raw.strip() or status.state != lic_mod.LicenseState.INVALID:
            return status
    return service.install_license(db, document, actor)
