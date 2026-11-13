"""Checking the vendor's Update Server for definitions: one check.

The online way in for what a v2 bundle brings by file. When a check is made
(an administrator asks, or automatic mode's schedule), that one runs at a
time, and what is remembered of it are ``offline/agent.py``'s. One check, on an
install that is not air-gapped and has ``RS_UPDATE_SERVER_URL`` set:

1. registers this installation if it holds no instance token yet (the same
   registration **Activate online** makes, ``offline/online.py``);
2. asks for the license again (``GET /v1/license``): a renewal the vendor made
   arrives without anyone handling a file;
3. fetches the signed catalog (``GET /v1/catalog``): the newest release of each
   package this license and this engine may have, and the releases the vendor
   has withdrawn;
4. downloads the releases that are new here (``GET /v1/packages/…``), each held
   to the size and hash the catalog lists;
5. applies the revocations and installs each package exactly as a bundle
   import does (``offline/packages.py``): signature, engine, entitlement,
   anti-rollback and validation, each package on its own;
6. reports what is installed (``POST /v1/status``).

The server is believed about nothing. The catalog must verify against a trusted
vendor key and name this license and this installation; every package carries
its own signature; the license it sends is verified like any license. A request
carries the license ID, the installation ID and its token, the RiftScope
version, the installed package versions, refusal codes and whether the check
was automatic — never targets, hosts, scans, findings or users.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app import APP_VERSION, entitlements
from app.models import User
from app.offline import online, packages, service, signing, trust
from app.offline import package as package_mod

MAX_CATALOG_BYTES = 2 * 1024 * 1024
# A package is no larger than a bundle upload may be (app/uploads.py).
MAX_PACKAGE_BYTES = 2 * 1024 * 1024 * 1024
# The whole check is one request; the web container's proxy waits 300 s.
DOWNLOAD_BUDGET_SECONDS = 240.0
_CHUNK = 256 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

UpdateError = online.OnlineError


@dataclass
class Checked:
    """What one check did."""

    license_id: str
    channel: str
    issued_at: str
    # Whether the license still receives new releases ("active"), or only
    # those from before its update subscription ended ("ended").
    updates_state: str
    updates_until: str | None
    results: list[packages.Result]
    withdrawn: list[packages.Withdrawn]
    # A newer document of the license came with the check and was installed.
    license_refreshed: bool = False
    # Why the license the server sent was not installed ("" = it was, or it
    # was the one already installed).
    license_note: str = ""
    errors: list[dict] = field(default_factory=list)


def _trusted_signature(payload: bytes, signature: bytes, hint: str | None) -> bool:
    keys = trust.ordered(trust.trusted(), hint)
    if not keys:
        raise UpdateError(service.NO_TRUSTED_KEY)
    return any(signing.verify(k.pem, payload, signature) for k in keys)


def _is_int(value: object, minimum: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def read_catalog(document: object, license_id: str, installation: str) -> dict:
    """The catalog a signed ``{payload, signature, key_id}`` answer holds, once
    it verifies and is this installation's. Raises UpdateError."""
    wrong = UpdateError("The vendor's server answered with something that is not a catalog")
    if not isinstance(document, dict):
        raise wrong
    payload, signature, key_id = (document.get(k) for k in ("payload", "signature", "key_id"))
    if not isinstance(payload, str) or not isinstance(signature, str):
        raise wrong
    try:
        sig = base64.b64decode(signature, validate=True)
    except (binascii.Error, ValueError) as e:
        raise wrong from e
    body = payload.encode("utf-8")
    if not _trusted_signature(body, sig, key_id if isinstance(key_id, str) else None):
        raise UpdateError(
            "The catalog's signature does not verify against a trusted vendor key; nothing "
            "was installed"
        )
    try:
        catalog = json.loads(body)
    except (ValueError, RecursionError) as e:
        raise wrong from e
    if not isinstance(catalog, dict):
        raise wrong
    if catalog.get("catalog_version") != 1:
        raise UpdateError(
            "The vendor's catalog is in a newer form than this RiftScope reads; upgrade "
            "RiftScope first"
        )
    if catalog.get("license_id") != license_id or catalog.get("instance_id") != installation:
        raise UpdateError("The catalog was made for another license or installation")
    try:
        expires = datetime.fromisoformat(str(catalog.get("expires_at")))
        datetime.fromisoformat(str(catalog.get("issued_at")))
    except ValueError as e:
        raise wrong from e
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=UTC)
    if expires < datetime.now(UTC):
        # A catalog replayed from before, or this host's clock is far ahead.
        raise UpdateError(
            f"The catalog expired on {expires.date().isoformat()}; check this server's clock "
            "and try again"
        )
    listed = catalog.get("packages", [])
    revoked = catalog.get("revoked", [])
    if not isinstance(listed, list) or not isinstance(revoked, list):
        raise wrong
    if len(listed) > package_mod.MAX_PACKAGES or len(revoked) > 10_000:
        raise wrong
    names: set[str] = set()
    for p in listed:
        if (
            not isinstance(p, dict)
            or not isinstance(p.get("name"), str)
            or not package_mod._PACKAGE_NAME_RE.match(p["name"])
            or p["name"] in names
            or not isinstance(p.get("version"), str)
            or not package_mod._RELEASE_VERSION_RE.match(p["version"])
            or not _is_int(p.get("sequence"), 1)
            or not _is_int(p.get("size"), 0)
            or not isinstance(p.get("sha256"), str)
            or not _SHA256_RE.match(p["sha256"])
        ):
            raise wrong
        names.add(p["name"])
    for r in revoked:
        if (
            not isinstance(r, dict)
            or not isinstance(r.get("package"), str)
            or not package_mod._PACKAGE_NAME_RE.match(r["package"])
            or not _is_int(r.get("sequence"), 1)
            or not isinstance(r.get("reason", ""), str)
        ):
            raise wrong
    return catalog


def _download(
    http: httpx.Client, url: str, token: str, entry: dict, dest: str, deadline: float
) -> packages.Result | None:
    """Fetch one package to ``dest``, held to the size and hash the signed
    catalog lists. A Result when it could not be had; None when it is there."""
    name, version, sequence = entry["name"], entry["version"], entry["sequence"]

    def failed(code: str, message: str) -> packages.Result:
        return packages.Result(name, version, sequence, "refused", code, message)

    size = entry["size"]
    if size > MAX_PACKAGE_BYTES:
        return failed("download", "The package is larger than this RiftScope takes")
    digest = hashlib.sha256()
    got = 0
    with http.stream(
        "GET",
        f"{url}/v1/packages/{name}/{sequence}",
        headers={"Authorization": f"Bearer {token}"},
    ) as r:
        if r.status_code != 200:
            r.read()
            code, detail = _error_of(r)
            # The server's own refusal codes where it gives one (entitlement, revoked).
            return failed(
                code if code in ("entitlement", "revoked") else "download",
                detail or f"The vendor's server answered {r.status_code}",
            )
        with open(dest, "wb") as out:
            for chunk in r.iter_bytes(_CHUNK):
                got += len(chunk)
                if got > size:
                    return failed("hash", "The download is larger than the catalog lists")
                if time.monotonic() > deadline:
                    return failed(
                        "download",
                        "The download took too long and was stopped; check again to go on, "
                        "or import a bundle",
                    )
                digest.update(chunk)
                out.write(chunk)
    if got != size or digest.hexdigest() != entry["sha256"]:
        return failed("hash", "The download is not the file the catalog lists")
    return None


def _error_of(r: httpx.Response) -> tuple[str, str]:
    try:
        body: Any = r.json()
    except ValueError:
        return "", ""
    if not isinstance(body, dict):
        return "", ""
    return str(body.get("code") or ""), str(body.get("detail") or "")[:300]


def _authorized(http: httpx.Client, db: Session, url: str, path: str, token: str, **kw):
    """GET ``path`` with the instance token; when the server no longer knows
    the token (the vendor released the seat), register again and ask once more."""
    r = http.get(f"{url}{path}", headers={"Authorization": f"Bearer {token}", **kw})
    if r.status_code == 401:
        token = online.register(http, db, url)
        r = http.get(f"{url}{path}", headers={"Authorization": f"Bearer {token}", **kw})
    return r, token


def _refresh_license(db: Session, actor: User | None, document: bytes) -> tuple[bool, str]:
    """Install the license the server sent when it is not the one installed.
    (installed, why not): a document that does not install changes nothing."""
    rec = service.active_license(db)
    raw = service.license_raw(db, rec) if rec is not None else b""
    if len(document) > online.MAX_ANSWER_BYTES:
        return False, "The vendor's server answered with something that is not a license"
    if document.strip() == raw.strip():
        return False, ""
    try:
        with db.begin_nested():
            service.install_license(db, document, actor)
    except service.OfflineError as e:
        return False, str(e)
    return True, ""


def check(db: Session, actor: User | None, *, budget: float = DOWNLOAD_BUDGET_SECONDS) -> Checked:
    """Ask the Update Server what is new and install it. Raises UpdateError
    when the check could not be made at all, service.LicenseBlock when the
    license includes no definition updates.

    ``actor`` is the administrator who asked; None for an automatic check
    (app/offline/agent.py), which also has longer to download: ``budget``."""
    url = online.base_url()
    if url is None:
        raise UpdateError(
            "Online updates are not set up here (RS_UPDATE_SERVER_URL), or this install is "
            "air-gapped. Import a bundle instead."
        )
    if why := online.problem():
        raise UpdateError(why)
    ent = _entitled(db)
    installation = service.installation_id(db)
    deadline = time.monotonic() + budget
    refreshed, note = False, ""
    with tempfile.TemporaryDirectory(prefix="riftupdate-") as tmp:
        try:
            with online._client() as http:
                token = online._stored_token(db) or online.register(http, db, url)
                r, token = _authorized(http, db, url, "/v1/license", token)
                if r.status_code == 200:
                    refreshed, note = _refresh_license(db, actor, r.content)
                    if refreshed:
                        ent = _entitled(db)
                elif _error_of(r)[0] == "revoked":
                    raise UpdateError(
                        "The vendor revoked this license: it receives no more definitions. "
                        "What is installed stays in use."
                    )
                else:
                    raise online.refused(r)
                r, token = _authorized(
                    http, db, url, "/v1/catalog", token, **{"X-RiftScope-Engine": APP_VERSION}
                )
                if r.status_code != 200:
                    raise online.refused(r)
                if len(r.content) > MAX_CATALOG_BYTES:
                    raise UpdateError("The vendor's catalog is larger than expected")
                try:
                    answer = r.json()
                except ValueError as e:
                    raise UpdateError(
                        "The vendor's server answered with something that is not a catalog"
                    ) from e
                catalog = read_catalog(answer, ent.license_id or "", installation)
                if catalog.get("license_status") == "revoked":
                    raise UpdateError(
                        "The vendor revoked this license: it receives no more definitions. "
                        "What is installed stays in use."
                    )
                # The revocations first: with a release withdrawn, the newest
                # one left is no downgrade. Then what is not worth fetching is
                # decided, the rest is downloaded, and it is installed. All of
                # it under the import lock, held until the caller commits.
                withdrawn = packages.withdraw(db, catalog["revoked"])
                decided: dict[str, packages.Result] = {}
                fetched: list[tuple[dict, str]] = []
                for p in catalog["packages"]:
                    name, version, sequence = p["name"], p["version"], p["sequence"]
                    known = packages.standing(db, name, version, sequence)
                    if known is None:
                        path = os.path.join(tmp, f"{name}-{sequence}.riftdef")
                        known = _download(http, url, token, p, path, deadline)
                        if known is None:
                            entry = {"package": name, "version": version, "sequence": sequence}
                            fetched.append((entry, path))
                            continue
                    decided[name] = known
        except httpx.HTTPError as e:
            raise online.unreachable(e) from e
        installed, _ = packages.apply(db, actor, catalog["revoked"], fetched, ent.updates_until)
    decided.update({r.package: r for r in installed})
    results = [decided[p["name"]] for p in catalog["packages"]]
    return Checked(
        license_id=catalog["license_id"],
        channel=str(catalog.get("channel") or ""),
        issued_at=str(catalog["issued_at"]),
        updates_state=str(catalog.get("updates_state") or ""),
        updates_until=_iso_date(catalog.get("updates_until")),
        results=results,
        withdrawn=withdrawn,
        license_refreshed=refreshed,
        license_note=note,
        errors=[
            {"package": r.package, "sequence": r.sequence, "code": r.code}
            for r in results
            if r.outcome == "refused" and r.code != "unsupported"
        ],
    )


def _entitled(db: Session) -> entitlements.Entitlements:
    ent = entitlements.current(db)
    if not ent.has(entitlements.Feature.CONTENT_UPDATES):
        raise service.LicenseBlock(
            "Definition updates need a license (Standard edition or above); this install "
            "keeps using the definitions it has",
            "entitlement",
        )
    return ent


def _iso_date(value: object) -> str | None:
    try:
        return date.fromisoformat(str(value)).isoformat()
    except ValueError:
        return None


def definition_set_id(installed: dict[str, int]) -> str:
    """The set of releases in use, as one id: a hash of the sorted
    ``package@sequence`` list."""
    listing = ",".join(f"{name}@{seq}" for name, seq in sorted(installed.items()))
    return hashlib.sha256(listing.encode("utf-8")).hexdigest()[:32]


def report(db: Session, checked: Checked, mode: str = "manual") -> bool:
    """Tell the Update Server which releases are in use after a check, and what
    was refused. Best effort: a report that does not arrive changes nothing.
    ``mode`` says whether an administrator asked (``manual``) or the check was
    scheduled (``automatic``)."""
    url = online.base_url()
    token = online._stored_token(db)
    if url is None or token is None:
        return False
    installed = {name: row.sequence for name, row in packages.active(db).items()}
    try:
        with online._client() as http:
            r = http.post(
                f"{url}/v1/status",
                headers={"Authorization": f"Bearer {token}", "X-RiftScope-Engine": APP_VERSION},
                json={
                    "installed": installed,
                    "definition_set_id": definition_set_id(installed),
                    "errors": checked.errors[:200],
                    "mode": mode,
                },
            )
    except httpx.HTTPError:
        return False
    return r.status_code == 204
