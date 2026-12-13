"""Checking the Update Server for definitions (app/offline/updates.py).

The vendor's server here is a stand-in that answers as the Update Server's
instance API does: a registration, the license, a signed catalog, the packages
it lists, and a status report."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from datetime import UTC, date, datetime, timedelta

import httpx
import pytest

from app.config import get_settings
from app.models import AuditLog
from app.offline import license as lic_mod
from app.offline import online, packages, schemes, service, signing
from app.rbac import Role
from app.scanning import cve_feed, header_rules
from tests import defpack

SERVER = "https://updates.vendor.test"
CSP = "content-security-policy"


def _web_rules(description: str, sequence: int, **kw) -> bytes:
    return defpack.package(
        "web-rules",
        {
            "security-headers.yaml": defpack.header_rules(
                {"header": CSP, "description": description}
            )
        },
        sequence=sequence,
        **kw,
    )


def _cve_db(cve: str, sequence: int = 1) -> bytes:
    line = json.dumps({"cve": cve, "product": "nginx", "affected": ["1.0"]}) + "\n"
    return defpack.package("cve-db", {"cve-db.jsonl": line}, sequence=sequence)


class Vendor:
    """An Update Server holding some releases for one license."""

    def __init__(self, *releases: bytes, signer=None) -> None:
        self.releases: dict[tuple[str, int], bytes] = {}
        self.deltas: dict[tuple[str, int, int], bytes] = {}  # (name, base, to)
        self.revoked: list[dict] = []
        self.signer = signer or defpack.dev_signer()
        self.requests: list[httpx.Request] = []
        self.tokens: dict[str, str] = {}  # instance id -> current token
        self.license_raw: bytes | None = None  # what /v1/license answers; None = as registered
        self.registered_license = ""
        self.reports: list[dict] = []
        self.catalog_changes: dict = {}
        self.tamper: set[str] = set()  # packages served with other bytes
        self.tamper_deltas: set[str] = set()  # packages whose deltas are served with other bytes
        self.license_status = "active"
        for data in releases:
            self.publish(data)

    def publish(self, data: bytes) -> None:
        m = defpack._manifest(data)
        self.releases[(m["package"], m["sequence"])] = data

    def publish_delta(self, base: bytes, target: bytes) -> None:
        """Store the delta between two published releases, as the Update
        Server does when it publishes the target (PKG-04)."""
        b, t = defpack._manifest(base), defpack._manifest(target)
        self.deltas[(t["package"], b["sequence"], t["sequence"])] = defpack.delta(base, target)

    def downloads(self) -> list[str]:
        return [r.url.path for r in self.requests if r.url.path.startswith("/v1/packages/")]

    def _catalog(self, instance: str, engine: str) -> dict:
        newest: dict[str, tuple[int, bytes]] = {}
        withdrawn = {(r["package"], r["sequence"]) for r in self.revoked}
        for (name, seq), data in self.releases.items():
            if (name, seq) not in withdrawn and seq > newest.get(name, (0, b""))[0]:
                newest[name] = (seq, data)
        now = datetime.now(UTC).replace(microsecond=0)
        payload = {
            "catalog_version": 1,
            "issued_at": now.isoformat(),
            "expires_at": (now + timedelta(days=7)).isoformat(),
            "license_id": json.loads(json.loads(self.registered_license)["payload"])["license_id"],
            "instance_id": instance,
            "channel": "stable",
            "engine": engine,
            "license_status": self.license_status,
            "updates_until": "2099-12-31",
            "updates_state": "active",
            "packages": [
                {
                    "name": name,
                    "version": defpack._manifest(data)["version"],
                    "sequence": seq,
                    "released_at": defpack._manifest(data)["released_at"],
                    "min_engine": "0.1.0",
                    "max_engine": None,
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "key_id": self.signer.key_id(),
                    **({"deltas": d} if (d := self._delta_entries(name, seq)) else {}),
                }
                for name, (seq, data) in sorted(newest.items())
            ],
            "revoked": self.revoked,
        }
        payload.update(self.catalog_changes)
        body = defpack.canonical(payload)
        return {
            "payload": body.decode(),
            "signature": base64.b64encode(self.signer.sign(body)).decode(),
            "key_id": self.signer.key_id(),
        }

    def _delta_entries(self, name: str, to_seq: int) -> list[dict]:
        return [
            {"base_sequence": base, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for (n, base, t), data in sorted(self.deltas.items(), key=lambda kv: -kv[0][1])
            if n == name and t == to_seq
        ]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        bearer = request.headers.get("authorization", "").removeprefix("Bearer ")
        if path == "/v1/registrations":
            body = json.loads(request.content)
            held = self.tokens.get(body["instance_id"])
            if held is not None and bearer != held:
                return httpx.Response(409, json={"detail": "x", "code": "registration_exists"})
            self.registered_license = body["license"]
            token = uuid.uuid4().hex
            self.tokens[body["instance_id"]] = token
            return httpx.Response(201, json={"instance_token": token})
        instance = next((i for i, t in self.tokens.items() if t == bearer), None)
        if instance is None:
            return httpx.Response(401, json={"detail": "Unknown token", "code": "token"})
        if path == "/v1/license":
            return httpx.Response(200, content=self.license_raw or self.registered_license.encode())
        if path == "/v1/catalog":
            return httpx.Response(
                200, json=self._catalog(instance, request.headers["x-riftscope-engine"])
            )
        if path.startswith("/v1/packages/") and "/delta/" in path:
            name, seq, _, base = path.split("/")[3:7]
            delta = self.deltas.get((name, int(base), int(seq)))
            if delta is None:
                return httpx.Response(404, json={"detail": "No delta", "code": "not_found"})
            tampered = name in self.tamper_deltas
            return httpx.Response(200, content=b"x" * len(delta) if tampered else delta)
        if path.startswith("/v1/packages/"):
            name, seq = path.split("/")[3:5]
            data = self.releases.get((name, int(seq)))
            if data is None:
                return httpx.Response(404, json={"detail": "No such release", "code": "not_found"})
            return httpx.Response(200, content=b"x" * len(data) if name in self.tamper else data)
        if path == "/v1/status":
            self.reports.append(json.loads(request.content))
            return httpx.Response(204)
        return httpx.Response(404)


@pytest.fixture(autouse=True)
def _data_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path / "offline"))
    packages.forget_parsed()


def _license_document(license_id="RS-TEST", **kw) -> bytes:
    lic = lic_mod.License(
        license_id=license_id,
        org="Acme Corp",
        target_cap=0,
        modules=[],
        issued_at="2026-01-01",
        expires_at=(date.today() + timedelta(days=365)).isoformat(),
        **kw,
    )
    return lic_mod.issue(lic, defpack.dev_signer())


@pytest.fixture
def admin(client, make_user, login):
    login(make_user(Role.ADMIN))
    r = client.post(
        "/api/system/license",
        files={"file": ("a.riftlicense", _license_document(), "application/json")},
    )
    assert r.status_code == 200, r.text
    return client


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


def _check(client) -> dict[str, dict]:
    r = client.post("/api/system/definitions/check")
    assert r.status_code == 200, r.text
    return {p["package"]: p for p in r.json()["packages"]}


def test_a_check_installs_what_the_catalog_offers_and_reports_back(admin, db, online_on) -> None:
    vendor = Vendor(
        _web_rules("from the vendor", 3),
        _cve_db("CVE-2099-0001"),
        defpack.package("remediation-kb", {"t.yaml": "apiVersion: defs.riftscope/v1\n"}),
    )
    online_on(vendor)
    assert admin.get("/api/system/offline").json()["online_updates"] is True
    r = admin.post("/api/system/definitions/check")
    assert r.status_code == 200, r.text
    body = r.json()
    got = {p["package"]: p for p in body["packages"]}
    assert got["web-rules"]["outcome"] == got["cve-db"]["outcome"] == "installed"
    # A package this engine does not read is said so, and never downloaded.
    assert (got["remediation-kb"]["outcome"], got["remediation-kb"]["code"]) == (
        "refused",
        "unsupported",
    )
    assert sorted(vendor.downloads()) == ["/v1/packages/cve-db/1", "/v1/packages/web-rules/3"]
    assert (body["source"], body["channel"], body["reported"]) == ("online", "stable", True)
    db.expire_all()
    assert header_rules.load(db)[0].description == "from the vendor"
    assert cve_feed.load_active(db).entries[0]["cve"] == "CVE-2099-0001"

    # What the vendor is told: versions and refusal codes, nothing else.
    sent = vendor.reports[-1]
    assert sent["installed"] == {"cve-db": 1, "web-rules": 3} and sent["errors"] == []
    assert set(sent) == {"installed", "definition_set_id", "errors", "mode"}
    registration = json.loads(vendor.requests[0].content)
    assert set(registration) == {"license", "instance_id", "engine_version"}
    actions = {a.action for a in db.query(AuditLog)}
    assert {"definitions.check", "definitions.install"} <= actions

    # Asked again, nothing is fetched: what the catalog lists is in use.
    before = len(vendor.downloads())
    again = _check(admin)
    assert again["web-rules"]["outcome"] == again["cve-db"]["outcome"] == "unchanged"
    assert len(vendor.downloads()) == before
    # One registration serves every check.
    assert sum(r.url.path == "/v1/registrations" for r in vendor.requests) == 1


def test_a_check_applies_the_vendors_revocations(admin, db, online_on) -> None:
    vendor = Vendor(_web_rules("two", 2), _web_rules("four", 4))
    online_on(vendor)
    assert _check(admin)["web-rules"]["version"] == "2026.11.01.4"
    # Release 4 is withdrawn; 3, which this install never took, is the newest left.
    vendor.revoked = [{"package": "web-rules", "sequence": 4, "reason": "Wrong CVSS vector"}]
    vendor.publish(_web_rules("three", 3))
    r = admin.post("/api/system/definitions/check")
    assert r.json()["withdrawn"] == [
        {
            "package": "web-rules",
            "version": "2026.11.01.4",
            "reason": "Wrong CVSS vector",
            "now": None,
        }
    ]
    assert {p["package"]: p for p in r.json()["packages"]}["web-rules"]["outcome"] == "installed"
    db.expire_all()
    assert header_rules.load(db)[0].description == "three"


def test_a_catalog_that_is_not_the_vendors_or_not_ours_installs_nothing(
    admin, db, online_on
) -> None:
    from app.offline import signing

    stranger = Vendor(_web_rules("forged", 1), signer=signing.LocalSigner.generate())
    online_on(stranger)
    r = admin.post("/api/system/definitions/check")
    assert r.status_code == 502 and "signature" in r.json()["detail"]
    assert stranger.downloads() == []

    for changes, said in (
        ({"instance_id": "rsi_" + "0" * 32}, "another license or installation"),
        ({"license_id": "RS-OTHER"}, "another license or installation"),
        ({"expires_at": "2020-01-01T00:00:00+00:00"}, "expired"),
        ({"catalog_version": 2}, "upgrade RiftScope"),
        ({"license_status": "revoked"}, "revoked this license"),
    ):
        vendor = Vendor(_web_rules("x", 1))
        vendor.catalog_changes = changes
        online_on(vendor)
        r = admin.post("/api/system/definitions/check")
        assert r.status_code == 502 and said in r.json()["detail"], r.text
        assert vendor.downloads() == []
    db.expire_all()
    assert header_rules.load(db) == header_rules.DEFAULT_HEADER_RULES


def test_a_download_that_is_not_the_listed_file_is_refused_on_its_own(admin, db, online_on) -> None:
    vendor = Vendor(_web_rules("ok", 1), _cve_db("CVE-2099-0001"))
    vendor.tamper = {"cve-db"}
    online_on(vendor)
    got = _check(admin)
    assert (got["cve-db"]["outcome"], got["cve-db"]["code"]) == ("refused", "hash")
    assert got["web-rules"]["outcome"] == "installed"
    assert vendor.reports[-1]["errors"] == [{"package": "cve-db", "sequence": 1, "code": "hash"}]
    db.expire_all()
    assert cve_feed.load_active(db) is None


def test_a_package_signed_with_another_key_is_refused_even_when_the_catalog_lists_it(
    admin, db, online_on
) -> None:
    from app.offline import signing

    forged = _web_rules("forged", 1, signer=signing.LocalSigner.generate())
    online_on(Vendor(forged))  # the catalog itself is the vendor's
    got = _check(admin)["web-rules"]
    assert (got["outcome"], got["code"]) == ("refused", "signature")
    db.expire_all()
    assert header_rules.load(db) == header_rules.DEFAULT_HEADER_RULES


def test_a_release_from_after_the_update_subscription_is_refused(
    client, make_user, login, db, online_on
) -> None:
    login(make_user(Role.ADMIN))
    document = _license_document(updates_until="2026-06-30")
    r = client.post("/api/system/license", files={"file": ("a", document, "application/json")})
    assert r.status_code == 200, r.text
    online_on(Vendor(_web_rules("late", 2, released="2026-11-01"), _cve_db("CVE-2099-0001")))
    got = _check(client)
    # The server is not believed about entitlement either: the package's own
    # signed release date decides.
    assert (got["web-rules"]["outcome"], got["web-rules"]["code"]) == ("refused", "entitlement")


def test_a_renewed_license_arrives_with_the_check(admin, db, online_on) -> None:
    vendor = Vendor(_web_rules("x", 1))
    renewed = lic_mod.License(
        license_id="RS-TEST",
        org="Acme Corp",
        target_cap=0,
        modules=[],
        issued_at=date.today().isoformat(),
        expires_at=(date.today() + timedelta(days=730)).isoformat(),
    )
    vendor.license_raw = lic_mod.issue(renewed, defpack.dev_signer())
    online_on(vendor)
    r = admin.post("/api/system/definitions/check")
    assert r.status_code == 200 and r.json()["license_refreshed"] is True
    status = service.license_status(db)
    assert status.license.expires_at == renewed.expires_at
    assert any(
        a.action == "license.install" and a.details.get("via") == "update_check"
        for a in db.query(AuditLog)
    )
    # The same document again is not installed again.
    assert admin.post("/api/system/definitions/check").json()["license_refreshed"] is False

    # A document that does not verify changes nothing, and the check goes on.
    from app.offline import signing

    vendor.license_raw = lic_mod.issue(renewed, signing.LocalSigner.generate())
    r = admin.post("/api/system/definitions/check")
    assert r.status_code == 200 and r.json()["license_refreshed"] is False
    assert r.json()["license_note"]


def test_one_license_signed_anew_by_a_randomized_scheme_is_one_license() -> None:
    ed, ml = defpack.dev_signer(), signing.LocalSigner.generate(schemes.ML_DSA_65)
    lic = lic_mod.License("RS-SAME01", "Acme Corp", 0, [], "2026-01-01", "2027-01-01")
    first = lic_mod.issue(lic, signing.MultiSigner([ed, ml]))
    second = lic_mod.issue(lic, signing.MultiSigner([ed, ml]))
    # ML-DSA-65 signs differently each time; the Ed25519 signature is the same.
    assert first != second
    assert json.loads(first)["signature"] == json.loads(second)["signature"]
    assert lic_mod.same_license(first, second)
    assert lic_mod.same_license(lic_mod.issue(lic, ed), lic_mod.issue(lic, ed))
    # Anything else that differs makes two licenses: one scheme fewer, another
    # Ed25519 key, another payload, or an Ed25519 signature changed.
    assert not lic_mod.same_license(first, lic_mod.issue(lic, ed))
    other_ed = signing.LocalSigner.generate(schemes.ED25519)
    assert not lic_mod.same_license(first, lic_mod.issue(lic, signing.MultiSigner([other_ed, ml])))
    later = lic_mod.License("RS-SAME01", "Acme Corp", 0, [], "2026-01-01", "2027-06-01")
    assert not lic_mod.same_license(first, lic_mod.issue(later, signing.MultiSigner([ed, ml])))
    changed = json.loads(first)
    sig = bytearray(base64.b64decode(changed["signature"]))
    sig[0] ^= 1
    changed["signature"] = base64.b64encode(bytes(sig)).decode()
    assert not lic_mod.same_license(first, json.dumps(changed).encode())
    assert not lic_mod.same_license(first, b"not a license")
    assert not lic_mod.same_license(b"[]", b"[1]")


def test_a_license_the_server_signs_anew_at_each_check_is_installed_once(
    admin, db, online_on
) -> None:
    # With a second key of a randomized scheme the vendor's server answers
    # each check with another file of the same license (ADR 0030).
    signer = signing.MultiSigner(
        [defpack.dev_signer(), signing.LocalSigner.generate(schemes.ML_DSA_65)]
    )
    renewed = lic_mod.License(
        license_id="RS-TEST",
        org="Acme Corp",
        target_cap=0,
        modules=[],
        issued_at=date.today().isoformat(),
        expires_at=(date.today() + timedelta(days=730)).isoformat(),
    )
    vendor = Vendor(_web_rules("x", 1))
    vendor.license_raw = lic_mod.issue(renewed, signer)
    online_on(vendor)
    assert admin.post("/api/system/definitions/check").json()["license_refreshed"] is True
    again = lic_mod.issue(renewed, signer)
    assert again != vendor.license_raw
    vendor.license_raw = again
    r = admin.post("/api/system/definitions/check")
    assert r.status_code == 200 and r.json()["license_refreshed"] is False
    assert not r.json()["license_note"]

    def installs() -> int:
        return sum(
            a.action == "license.install" and a.details.get("via") == "update_check"
            for a in db.query(AuditLog)
        )

    assert installs() == 1
    # The same payload signed by one key fewer is another license.
    vendor.license_raw = lic_mod.issue(renewed, defpack.dev_signer())
    assert admin.post("/api/system/definitions/check").json()["license_refreshed"] is True
    assert installs() == 2


def test_a_token_the_vendor_no_longer_knows_is_replaced(admin, db, online_on) -> None:
    vendor = Vendor(_web_rules("x", 1))
    online_on(vendor)
    _check(admin)
    vendor.tokens.clear()  # the vendor released the seat
    vendor.publish(_web_rules("y", 2))
    assert _check(admin)["web-rules"]["outcome"] == "installed"
    assert sum(r.url.path == "/v1/registrations" for r in vendor.requests) == 2


def test_no_check_when_online_is_off(admin, monkeypatch, online_on) -> None:
    vendor = Vendor(_web_rules("x", 1))
    online_on(vendor)
    settings = get_settings()
    monkeypatch.setattr(settings, "air_gapped", True)
    assert admin.get("/api/system/offline").json()["online_updates"] is False
    assert admin.post("/api/system/definitions/check").status_code == 409
    monkeypatch.setattr(settings, "air_gapped", False)
    monkeypatch.setattr(settings, "update_server_url", "ftp://updates.vendor.test")
    r = admin.post("/api/system/definitions/check")
    assert r.status_code == 502 and "https://" in r.json()["detail"]
    monkeypatch.setattr(settings, "update_server_url", "")
    assert admin.post("/api/system/definitions/check").status_code == 409
    assert vendor.requests == []


def test_only_an_admin_with_a_license_for_updates_checks(
    client, make_user, login, online_on, community
) -> None:
    vendor = Vendor(_web_rules("x", 1))
    online_on(vendor)
    login(make_user(Role.ADMIN))  # no license: Community
    assert client.post("/api/system/definitions/check").status_code == 403
    login(make_user(Role.TESTER))
    assert client.post("/api/system/definitions/check").status_code == 403
    assert vendor.requests == []


def test_a_vendor_that_cannot_be_reached_changes_nothing(admin, db, online_on) -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route", request=request)

    online_on(down)
    r = admin.post("/api/system/definitions/check")
    assert r.status_code == 502 and "could not be reached" in r.json()["detail"]


# ── Deltas (PKG-04) ──────────────────────────────────────────────────────────


def _cve_db_seq(ns: range, sequence: int) -> bytes:
    lines = "".join(
        json.dumps({"cve": f"CVE-2099-{n:04}", "product": "nginx", "affected": ["1.0"]}) + "\n"
        for n in ns
    )
    return defpack.package("cve-db", {"cve-db.jsonl": lines}, sequence=sequence)


def test_an_install_that_holds_the_base_takes_the_delta(admin, db, online_on) -> None:
    one = _cve_db_seq(range(1, 60), 1)
    vendor = Vendor(one)
    online_on(vendor)
    assert _check(admin)["cve-db"]["outcome"] == "installed"

    two = _cve_db_seq(range(1, 61), 2)
    vendor.publish(two)
    vendor.publish_delta(one, two)
    before = len(vendor.downloads())
    got = _check(admin)["cve-db"]
    assert (got["outcome"], got["version"]) == ("installed", "2026.11.01.2")
    assert "delta from release #1" in got["message"]
    assert vendor.downloads()[before:] == ["/v1/packages/cve-db/2/delta/1"]
    db.expire_all()
    assert len(cve_feed.load_active(db)) == 60
    assert vendor.reports[-1]["installed"]["cve-db"] == 2


def test_a_delta_tampered_in_transit_falls_back_to_the_full_package(admin, db, online_on) -> None:
    one = _cve_db_seq(range(1, 60), 1)
    vendor = Vendor(one)
    online_on(vendor)
    _check(admin)
    two = _cve_db_seq(range(1, 61), 2)
    vendor.publish(two)
    vendor.publish_delta(one, two)
    vendor.tamper_deltas.add("cve-db")
    before = len(vendor.downloads())
    got = _check(admin)["cve-db"]
    assert (got["outcome"], got["message"]) == ("installed", "")
    assert vendor.downloads()[before:] == [
        "/v1/packages/cve-db/2/delta/1",
        "/v1/packages/cve-db/2",
    ]
    db.expire_all()
    assert len(cve_feed.load_active(db)) == 60


def test_a_delta_over_a_damaged_base_falls_back_to_the_full_package(admin, db, online_on) -> None:
    one = _cve_db_seq(range(1, 60), 1)
    vendor = Vendor(one)
    online_on(vendor)
    _check(admin)
    # The installed base loses a line on disk: the delta applies but cannot
    # produce the hashes the signed manifest lists.
    base_file = os.path.join(packages.release_dir("cve-db", 1), "cve-db.jsonl")
    with open(base_file, "rb") as fh:
        damaged = fh.read().splitlines(keepends=True)[1:]
    with open(base_file, "wb") as fh:
        fh.writelines(damaged)
    two = _cve_db_seq(range(1, 61), 2)
    vendor.publish(two)
    vendor.publish_delta(one, two)
    before = len(vendor.downloads())
    got = _check(admin)["cve-db"]
    assert (got["outcome"], got["message"]) == ("installed", "")
    assert vendor.downloads()[before:] == [
        "/v1/packages/cve-db/2/delta/1",
        "/v1/packages/cve-db/2",
    ]
    db.expire_all()
    assert len(cve_feed.load_active(db)) == 60


def test_a_delta_that_carries_more_than_its_manifest_falls_back_to_the_full_package(
    admin, db, online_on
) -> None:
    """A delta the catalog lists, with a file its manifest does not: it is not
    applied, nothing of it is read as content, and the release still installs
    — from the full package."""
    one = _cve_db_seq(range(1, 60), 1)
    vendor = Vendor(one)
    online_on(vendor)
    assert _check(admin)["cve-db"]["outcome"] == "installed"

    two = _cve_db_seq(range(1, 61), 2)
    vendor.publish(two)
    vendor.deltas[("cve-db", 1, 2)] = defpack.delta(
        one, two, also={"extra.yaml": b"apiVersion: other\n"}
    )
    before = len(vendor.downloads())
    got = _check(admin)["cve-db"]
    assert (got["outcome"], got["version"]) == ("installed", "2026.11.01.2")
    assert vendor.downloads()[before:] == [
        "/v1/packages/cve-db/2/delta/1",
        "/v1/packages/cve-db/2",
    ]
    db.expire_all()
    assert len(cve_feed.load_active(db)) == 60


def test_without_the_base_no_delta_is_asked_for(admin, db, online_on) -> None:
    one = _cve_db_seq(range(1, 60), 1)
    two = _cve_db_seq(range(1, 61), 2)
    vendor = Vendor(two)
    vendor.publish_delta(one, two)
    online_on(vendor)
    assert _check(admin)["cve-db"]["outcome"] == "installed"
    assert vendor.downloads() == ["/v1/packages/cve-db/2"]


def test_a_catalog_with_malformed_deltas_installs_nothing(admin, db, online_on) -> None:
    # A delta from a sequence at or past the release's own is not a delta;
    # such a catalog is refused whole, like any other malformed one.
    vendor = Vendor(_cve_db_seq(range(1, 10), 3))
    vendor.deltas[("cve-db", 3, 3)] = b"x"
    online_on(vendor)
    r = admin.post("/api/system/definitions/check")
    assert r.status_code == 502 and "not a catalog" in r.json()["detail"]
    assert vendor.downloads() == []
