"""License keys and offline activation (docs/licensing.md §8)."""

import uuid

from app.offline import license as lic_mod
from app.offline import licensekey
from app.rbac import Role
from tests.test_offline import _days_pass, _dev_signer, _future


def _document(*, activation: str | None = None, instance: str | None = None, **kw) -> bytes:
    lic = lic_mod.License(
        license_id=kw.pop("license_id", f"RS-{uuid.uuid4().hex[:12].upper()}"),
        org="Acme Corp",
        target_cap=0,
        modules=[],
        issued_at=kw.pop("issued", "2026-01-01"),
        expires_at=kw.pop("expires", _future(365)),
        edition=kw.pop("edition", "standard"),
        activation=activation,
        instance=instance,
        **kw,
    )
    return lic_mod.issue(lic, _dev_signer())


def _install_key(client, key: str):
    return client.post("/api/system/license", data={"key": key})


def _install_file(client, document: bytes):
    return client.post(
        "/api/system/license", files={"file": ("l.riftlicense", document, "application/json")}
    )


def test_a_license_key_installs_like_the_file(client, make_user, login, community) -> None:
    login(make_user(Role.ADMIN))
    key = licensekey.encode_license(_document())
    r = _install_key(client, key.lower().replace("-", " "))  # however it was pasted
    assert r.status_code == 200, r.text
    assert r.json()["edition"] == "standard" and r.json()["activation"] == "not_required"


def test_a_bad_key_is_refused_plainly(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    key = licensekey.encode_license(_document())
    r = _install_key(client, key[:-8])
    assert r.status_code == 422 and "incomplete or mistyped" in r.text
    r = _install_key(client, "hello")
    assert r.status_code == 422 and "should start with RSK1" in r.text
    # A key signed by someone else verifies like a file signed by someone else: not at all.
    from app.offline import signing

    foreign = lic_mod.issue(
        lic_mod.License("RS-X", "Evil", 0, [], "2026-01-01", "2099-01-01"),
        signing.LocalSigner.generate(),
    )
    r = _install_key(client, licensekey.encode_license(foreign))
    assert r.status_code == 422 and "does not verify" in r.text


def test_one_of_file_or_key(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    assert client.post("/api/system/license").status_code == 422
    document = _document()
    r = client.post(
        "/api/system/license",
        data={"key": licensekey.encode_license(document)},
        files={"file": ("l.riftlicense", document, "application/json")},
    )
    assert r.status_code == 422 and "file or as a key" in r.text


def test_offline_activation_end_to_end(client, make_user, login, db, community) -> None:
    login(make_user(Role.ADMIN))
    license_id = "RS-ACTIVATE0001"
    unbound = _document(activation="required", license_id=license_id, edition="professional")
    assert _install_file(client, unbound).status_code == 200

    # Not yet bound: it works, for 30 days, and says so.
    act = client.get("/api/system/license/activation").json()
    assert act["status"] == "pending" and act["days_left"] == 30
    ent = client.get("/api/system/entitlements").json()
    assert ent["edition"] == "professional" and ent["activation"] == "pending"

    # The request carries what the vendor needs, and nothing else.
    request = licensekey.decode_request(act["request"])
    assert request["license_id"] == license_id
    assert request["instance"] == act["installation_id"]
    assert request["org"] == "Acme Corp" and request["engine"]

    # The window runs out: Community, until the activation key is in.
    _days_pass(db, 30)
    act = client.get("/api/system/license/activation").json()
    assert act["status"] == "overdue" and act["request"]
    ent = client.get("/api/system/entitlements").json()
    assert ent["state"] == "unactivated" and ent["edition"] == "community"
    assert "must be activated" in ent["message"]
    assert client.post("/api/tokens", json={"name": "ci"}).status_code == 403

    # The vendor binds the same license to this installation and sends a key.
    bound = _document(
        activation="required",
        license_id=license_id,
        edition="professional",
        instance=request["instance"],
    )
    r = _install_key(client, licensekey.encode_license(bound))
    assert r.status_code == 200, r.text
    assert r.json()["activation"] == "activated" and r.json()["instance"] == request["instance"]
    act = client.get("/api/system/license/activation").json()
    assert act["status"] == "activated" and act["request"] is None
    ent = client.get("/api/system/entitlements").json()
    assert ent["edition"] == "professional" and ent["state"] == "valid"


def test_the_window_counts_from_the_first_install(client, make_user, login, db, community):
    """Reinstalling the license, or a renewal of it, does not restart the window."""
    login(make_user(Role.ADMIN))
    license_id = "RS-ACTIVATE0002"
    first = _document(activation="required", license_id=license_id)
    assert _install_file(client, first).status_code == 200
    _days_pass(db, 20)
    renewed = _document(activation="required", license_id=license_id, issued="2026-02-01")
    assert _install_file(client, renewed).status_code == 200
    assert client.get("/api/system/license/activation").json()["days_left"] == 10


def test_a_license_issued_for_this_installation_needs_nothing(
    client, make_user, login, community
) -> None:
    login(make_user(Role.ADMIN))
    mine = client.get("/api/system/offline").json()["installation_id"]
    r = _install_file(client, _document(activation="required", instance=mine))
    assert r.status_code == 200 and r.json()["activation"] == "activated"
    act = client.get("/api/system/license/activation").json()
    assert act["status"] == "activated" and act["request"] is None


def test_no_license_no_request(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    act = client.get("/api/system/license/activation").json()
    assert act["status"] == "none" and act["request"] is None and act["license_id"] is None
    assert act["installation_id"].startswith("rsi_")


def test_only_an_admin_sees_the_activation(client, make_user, login) -> None:
    login(make_user(Role.LEAD))
    assert client.get("/api/system/license/activation").status_code == 403
