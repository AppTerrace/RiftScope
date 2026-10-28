"""Phase 7: on-prem & offline — Ed25519 bundles, air-gapped import, licenses.

Signs with the development vendor key (its public half is the config default), so
these exercise the same verification path a real deployment uses.
"""

import json
import os
import tarfile
import tempfile
from datetime import date, timedelta

from app.offline import bundle, signing
from app.offline import license as lic_mod
from app.rbac import Role

_DEV_PRIV = os.path.join(
    os.path.dirname(__file__), "..", "..", "deploy", "dev-keys", "vendor-dev-private.pem"
)


def _dev_signer() -> signing.LocalSigner:
    with open(_DEV_PRIV, "rb") as fh:
        return signing.LocalSigner.from_pem(fh.read())


def _write(path: str, data: bytes) -> str:
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def _make_bundle(tmp: str, version: str, signer=None) -> str:
    signer = signer or _dev_signer()
    nvd = _write(
        os.path.join(tmp, "nvd.json"),
        json.dumps(
            {"vulnerabilities": [{"id": "CVE-2021-41773"}, {"id": "CVE-2014-0160"}]}
        ).encode(),
    )
    cwe = _write(
        os.path.join(tmp, "cwe.json"),
        json.dumps({"mappings": [{"cwe": "CWE-79", "owasp": "A03:2021"}]}).encode(),
    )
    out = os.path.join(tmp, f"bundle-{version}.riftbundle")
    bundle.pack({"nvd_cve": nvd, "cwe_owasp": cwe}, version, signer, out, created_at="2026-10-27")
    return out


# ── signing ──────────────────────────────────────────────────────────────────


def test_signing_roundtrip_and_tamper() -> None:
    s = signing.LocalSigner.generate()
    sig = s.sign(b"payload")
    assert signing.verify(s.public_key_pem(), b"payload", sig)
    assert not signing.verify(s.public_key_pem(), b"tampered", sig)
    other = signing.LocalSigner.generate()
    assert not signing.verify(other.public_key_pem(), b"payload", sig)


# ── bundle pack / verify ──────────────────────────────────────────────────────


def test_bundle_pack_and_verify() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        signer = _dev_signer()
        path = _make_bundle(tmp, "2026.10.27", signer)
        vb = bundle.verify(path, signer.public_key_pem())
        assert vb.bundle_version == "2026.10.27"
        assert vb.manifest["counts"]["nvd_cve"] == 2
        assert set(c["kind"] for c in vb.manifest["contents"]) == {"nvd_cve", "cwe_owasp"}
        vb.close()


def test_bundle_bad_signature() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = _make_bundle(tmp, "2026.10.27", _dev_signer())
        wrong = signing.LocalSigner.generate()
        try:
            bundle.verify(path, wrong.public_key_pem())
            raise AssertionError("expected BadSignature")
        except bundle.BadSignature:
            pass


def test_bundle_downgrade_rejected() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        signer = _dev_signer()
        path = _make_bundle(tmp, "2026.10.27", signer)
        try:
            bundle.verify(path, signer.public_key_pem(), installed_version="2026.11.01")
            raise AssertionError("expected DowngradeError")
        except bundle.DowngradeError:
            pass
        # same-or-newer is fine
        bundle.verify(path, signer.public_key_pem(), installed_version="2026.09.01").close()


def test_bundle_content_tamper_detected() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        signer = _dev_signer()
        path = _make_bundle(tmp, "2026.10.27", signer)
        # Rebuild the archive with the signed manifest but altered content.
        work = os.path.join(tmp, "x")
        with tarfile.open(path, "r:gz") as tar:
            tar.extractall(work, filter="data")
        _write(os.path.join(work, "content", "nvd.json"), b'{"vulnerabilities": []}')  # tampered
        with tarfile.open(path, "w:gz") as tar:
            tar.add(os.path.join(work, "manifest.json"), arcname="manifest.json")
            tar.add(os.path.join(work, "manifest.sig"), arcname="manifest.sig")
            tar.add(os.path.join(work, "content"), arcname="content")
        try:
            bundle.verify(path, signer.public_key_pem())
            raise AssertionError("expected ContentTampered")
        except bundle.ContentTampered:
            pass


# ── license verify / grace ─────────────────────────────────────────────────────


def _license(signer, *, cap=0, modules=None, expires, grace=14):
    lic = lic_mod.License(
        license_id="RS-TEST",
        org="Acme Corp",
        target_cap=cap,
        modules=modules or [],
        issued_at="2026-01-01",
        expires_at=expires,
        grace_days=grace,
    )
    return lic_mod.issue(lic, signer)


def test_license_states() -> None:
    s = _dev_signer()
    pub = s.public_key_pem()
    today = date(2026, 10, 27)

    valid = _license(s, expires="2027-01-01")
    assert lic_mod.verify(valid, pub, today).state == lic_mod.LicenseState.VALID

    grace = _license(s, expires="2026-10-20")  # 7 days ago, 14-day grace
    gs = lic_mod.verify(grace, pub, today)
    assert gs.state == lic_mod.LicenseState.GRACE and gs.grace_days_left == 7

    expired = _license(s, expires="2026-09-01")  # well past grace
    assert lic_mod.verify(expired, pub, today).state == lic_mod.LicenseState.EXPIRED

    # wrong key / tampered payload -> INVALID
    assert (
        lic_mod.verify(valid, signing.LocalSigner.generate().public_key_pem(), today).state
        == lic_mod.LicenseState.INVALID
    )
    wrapper = json.loads(valid)
    wrapper["payload"] = wrapper["payload"].replace("Acme Corp", "Evil Corp")
    assert (
        lic_mod.verify(json.dumps(wrapper).encode(), pub, today).state
        == lic_mod.LicenseState.INVALID
    )


def test_license_helpers() -> None:
    lic = lic_mod.License("id", "Acme", 2, ["scanning"], "2026-01-01", "2027-01-01")
    assert lic_mod.cap_reached(2, lic) and not lic_mod.cap_reached(1, lic)
    assert lic_mod.has_module(lic, "scanning") and not lic_mod.has_module(lic, "focus")
    unlimited = lic_mod.License("id", "Acme", 0, [], "2026-01-01", "2027-01-01")
    assert not lic_mod.cap_reached(999, unlimited)
    assert lic_mod.has_module(unlimited, "anything")  # empty modules = all


# ── API: status, install, enforcement ────────────────────────────────────────


def _future(days: int) -> str:
    return (date.today() + timedelta(days=days)).isoformat()


def _past(days: int) -> str:
    return (date.today() - timedelta(days=days)).isoformat()


def _install_license(client, *, cap=0, modules=None, expires=None):
    data = _license(_dev_signer(), cap=cap, modules=modules, expires=expires or _future(365))
    return client.post(
        "/api/system/license", files={"file": ("acme.riftlicense", data, "application/json")}
    )


def test_offline_status_unlicensed(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    s = client.get("/api/system/offline").json()
    assert s["license"]["installed"] is False
    assert s["license"]["state"] == "unlicensed"
    assert s["dev_vendor_key"] is True
    assert s["vendor_key_id"]


def test_install_license_and_status(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    r = _install_license(client, cap=50, modules=["scanning", "focus", "reporting"])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["installed"] and body["state"] == "valid" and body["org"] == "Acme Corp"
    assert body["target_cap"] == 50
    status = client.get("/api/system/offline").json()
    assert status["license"]["org"] == "Acme Corp"


def test_license_rbac_admin_only(client, make_user, login) -> None:
    login(make_user(Role.LEAD))  # Lead lacks system:manage
    assert _install_license(client).status_code == 403


def test_target_cap_enforced(client, make_user, login, make_engagement) -> None:
    login(make_user(Role.ADMIN))
    eng = make_engagement()
    assert _install_license(client, cap=1).status_code == 200

    def add(host):
        return client.post(
            f"/api/engagements/{eng.id}/targets",
            json={"type": "web_app", "base_url": f"https://{host}.example.test"},
        )

    assert add("a").status_code == 201
    blocked = add("b")
    assert blocked.status_code == 403
    assert blocked.json()["detail"]["code"] == "cap"


def test_module_gate_blocks_reporting(client, make_user, login, make_engagement) -> None:
    login(make_user(Role.ADMIN))
    eng = make_engagement()
    assert _install_license(client, modules=["scanning"]).status_code == 200  # no "reporting"
    r = client.post(
        f"/api/engagements/{eng.id}/reports", json={"kind": "executive", "format": "json"}
    )
    assert r.status_code == 403 and r.json()["detail"]["code"] == "module"


def test_expired_license_blocks_mutations(client, make_user, login, make_engagement) -> None:
    login(make_user(Role.ADMIN))
    eng = make_engagement()
    assert _install_license(client, expires=_past(30)).status_code == 200  # past grace
    r = client.post(
        f"/api/engagements/{eng.id}/targets",
        json={"type": "web_app", "base_url": "https://z.example.test"},
    )
    assert r.status_code == 403 and r.json()["detail"]["code"] == "expired"


def test_grace_period_still_allows(client, make_user, login, make_engagement) -> None:
    login(make_user(Role.ADMIN))
    eng = make_engagement()
    assert _install_license(client, expires=_past(3)).status_code == 200  # within 14-day grace
    r = client.post(
        f"/api/engagements/{eng.id}/targets",
        json={"type": "web_app", "base_url": "https://g.example.test"},
    )
    assert r.status_code == 201  # grace still permits


# ── API: bundle import ────────────────────────────────────────────────────────


def _post_bundle(client, data):
    return client.post(
        "/api/system/bundles", files={"file": ("b.riftbundle", data, "application/gzip")}
    )


def test_import_bundle_and_downgrade(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    with tempfile.TemporaryDirectory() as tmp:
        with open(_make_bundle(tmp, "2026.10.27"), "rb") as fh:
            data = fh.read()
        r = _post_bundle(client, data)
        assert r.status_code == 201, r.text
        assert r.json()["bundle_version"] == "2026.10.27" and r.json()["active"]

        status = client.get("/api/system/offline").json()
        assert status["active_bundle"]["bundle_version"] == "2026.10.27"

        # An older bundle is refused.
        with open(_make_bundle(tmp, "2026.09.01"), "rb") as fh:
            old = fh.read()
        down = _post_bundle(client, old)
        assert down.status_code == 422 and "downgrade" in down.json()["detail"].lower()


def test_import_rejects_bad_signature(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    with tempfile.TemporaryDirectory() as tmp:
        # Signed with a non-vendor key -> verification against the vendor key fails.
        with open(_make_bundle(tmp, "2026.10.27", signing.LocalSigner.generate()), "rb") as fh:
            data = fh.read()
        r = _post_bundle(client, data)
        assert r.status_code == 422
        assert "signature" in r.json()["detail"].lower()
