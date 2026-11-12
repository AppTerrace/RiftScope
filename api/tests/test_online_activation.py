"""Activating a license online (app/offline/online.py, docs/licensing.md §8).

The vendor's server here is a stand-in that answers as the Update Server does."""

import json
import uuid

import httpx
import pytest

from app.config import get_settings
from app.models import AuditLog
from app.offline import license as lic_mod
from app.offline import online
from app.rbac import Role
from tests.test_offline import _dev_signer, _future

SERVER = "https://updates.vendor.test"


def _document(license_id: str, **kw) -> bytes:
    lic = lic_mod.License(
        license_id,
        "Acme Corp",
        0,
        [],
        "2026-01-01",
        _future(365),
        edition="professional",
        activation="required",
        **kw,
    )
    return lic_mod.issue(lic, _dev_signer())


class Vendor:
    """Registers an installation and answers with its license, bound to it."""

    def __init__(self, license_id: str, *, sign=_document, refuse: tuple[int, str] | None = None):
        self.license_id, self.sign, self.refuse = license_id, sign, refuse
        self.requests: list[httpx.Request] = []
        self.tokens: dict[str, str] = {}  # instance id -> current token

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        bearer = request.headers.get("authorization", "").removeprefix("Bearer ")
        if request.url.path == "/v1/registrations":
            if self.refuse:
                return httpx.Response(self.refuse[0], json={"detail": "no", "code": self.refuse[1]})
            body = json.loads(request.content)
            held = self.tokens.get(body["instance_id"])
            if held is not None and bearer != held:
                return httpx.Response(409, json={"detail": "x", "code": "registration_exists"})
            token = uuid.uuid4().hex
            self.tokens[body["instance_id"]] = token
            return httpx.Response(
                201, json={"instance_token": token, "license_id": self.license_id}
            )
        if request.url.path == "/v1/license":
            instance = next((i for i, t in self.tokens.items() if t == bearer), None)
            if instance is None:
                return httpx.Response(401, json={"detail": "x", "code": "token"})
            return httpx.Response(200, content=self.sign(self.license_id, instance=instance))
        return httpx.Response(404)


@pytest.fixture
def online_on(monkeypatch):
    def use(vendor) -> None:
        settings = get_settings()
        monkeypatch.setattr(settings, "update_server_url", SERVER + "/")
        monkeypatch.setattr(settings, "air_gapped", False)
        monkeypatch.setattr(
            online, "_client", lambda: httpx.Client(transport=httpx.MockTransport(vendor))
        )

    return use


def _install(client, document: bytes):
    return client.post(
        "/api/system/license", files={"file": ("l.riftlicense", document, "application/json")}
    )


def test_activate_online(client, make_user, login, db, online_on, community) -> None:
    login(make_user(Role.ADMIN))
    vendor = Vendor("RS-ONLINE000001")
    online_on(vendor)
    assert _install(client, _document("RS-ONLINE000001")).status_code == 200
    act = client.get("/api/system/license/activation").json()
    assert act["status"] == "pending" and act["online"] is True

    r = client.post("/api/system/license/activate-online")
    assert r.status_code == 200, r.text
    assert r.json()["activation"] == "activated" and r.json()["instance"] == act["installation_id"]
    # What was sent: the license, this installation and the version. Nothing else.
    register = vendor.requests[0]
    assert str(register.url) == SERVER + "/v1/registrations"
    sent = json.loads(register.content)
    assert set(sent) == {"license", "instance_id", "engine_version"}
    assert sent["instance_id"] == act["installation_id"]
    assert db.query(AuditLog).filter(AuditLog.action == "license.activate_online").count() == 1

    # Again, for a renewal: the stored token proves it is the same installation.
    r = client.post("/api/system/license/activate-online")
    assert r.status_code == 200, r.text
    assert vendor.requests[-2].headers["authorization"].startswith("Bearer ")


def test_what_the_server_sends_is_verified_here(
    client, make_user, login, online_on, community
) -> None:
    """A server that answers with a license signed by someone else, or bound
    to another installation, changes nothing."""
    from app.offline import signing

    login(make_user(Role.ADMIN))
    stranger = signing.LocalSigner.generate()

    def forged(license_id: str, instance: str) -> bytes:
        lic = lic_mod.License(
            license_id,
            "Acme",
            0,
            [],
            "2026-01-01",
            _future(365),
            edition="enterprise",
            instance=instance,
        )
        return lic_mod.issue(lic, stranger)

    online_on(Vendor("RS-ONLINE000002", sign=forged))
    assert _install(client, _document("RS-ONLINE000002")).status_code == 200
    r = client.post("/api/system/license/activate-online")
    assert r.status_code == 502 and "does not verify" in r.json()["detail"]
    assert client.get("/api/system/offline").json()["license"]["edition"] == "professional"

    online_on(
        Vendor(
            "RS-ONLINE000002", sign=lambda lid, instance: _document(lid, instance="rsi_" + "0" * 32)
        )
    )
    r = client.post("/api/system/license/activate-online")
    assert r.status_code == 502 and "bound to installation" in r.json()["detail"]
    assert client.get("/api/system/license/activation").json()["status"] == "pending"


@pytest.mark.parametrize(
    "code, said",
    [
        ("registration_limit", "Every installation this license allows is in use"),
        ("instance_revoked", "revoked this installation"),
        ("license_unknown", "did not issue this license"),
    ],
)
def test_refusals_are_said_plainly(
    client, make_user, login, online_on, community, code, said
) -> None:
    login(make_user(Role.ADMIN))
    online_on(Vendor("RS-ONLINE000003", refuse=(409, code)))
    assert _install(client, _document("RS-ONLINE000003")).status_code == 200
    r = client.post("/api/system/license/activate-online")
    assert r.status_code == 502 and said in r.json()["detail"]


def test_a_server_that_cannot_be_reached(client, make_user, login, online_on, community) -> None:
    login(make_user(Role.ADMIN))

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route", request=request)

    online_on(down)
    assert _install(client, _document("RS-ONLINE000004")).status_code == 200
    r = client.post("/api/system/license/activate-online")
    assert r.status_code == 502 and "could not be reached" in r.json()["detail"]
    assert "activation request and key" in r.json()["detail"]


def test_off_when_not_configured_or_air_gapped(
    client, make_user, login, monkeypatch, community
) -> None:
    login(make_user(Role.ADMIN))
    assert client.get("/api/system/license/activation").json()["online"] is False
    assert client.post("/api/system/license/activate-online").status_code == 409
    settings = get_settings()
    monkeypatch.setattr(settings, "update_server_url", SERVER)
    monkeypatch.setattr(settings, "air_gapped", True)
    assert client.get("/api/system/license/activation").json()["online"] is False
    assert client.post("/api/system/license/activate-online").status_code == 409


def test_only_an_admin_activates(client, make_user, login, online_on) -> None:
    online_on(Vendor("RS-ONLINE000005"))
    login(make_user(Role.LEAD))
    assert client.post("/api/system/license/activate-online").status_code == 403


def test_the_address_must_be_https_outside_development() -> None:
    from app.config import Settings

    def s(**kw) -> Settings:
        return Settings(secret_key="k9" * 32, _env_file=None, **kw)

    assert online.problem(s(env="production", update_server_url="http://updates.test"))
    assert online.problem(s(env="production", update_server_url="https://updates.test")) is None
    assert online.problem(s(env="development", update_server_url="http://localhost:8000")) is None
    assert online.problem(s(env="production")) is None
