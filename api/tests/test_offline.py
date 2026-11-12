"""Phase 7: on-prem & offline — Ed25519 bundles, air-gapped import, licenses.

Signs with the development vendor key (its public half is the config default), so
these exercise the same verification path a real deployment uses.
"""

import base64
import io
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
            {
                "vulnerabilities": [
                    {"product": "apache httpd", "cve": "CVE-2021-41773", "affected": ["2.4.49"]},
                    {"product": "openssl", "cve": "CVE-2014-0160", "affected": ["1.0.1f"]},
                ]
            }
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


def _license(signer, *, cap=0, modules=None, expires, grace=14, issued="2026-01-01"):
    lic = lic_mod.License(
        license_id="RS-TEST",
        org="Acme Corp",
        target_cap=cap,
        modules=modules or [],
        issued_at=issued,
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


def test_license_v2_fields_round_trip_and_unknown_values_are_kept() -> None:
    """A newer build's term, limit or add-on still installs here; the entitlement
    layer ignores what it does not know."""
    s = _dev_signer()
    lic = lic_mod.License(
        "RS-1",
        "Acme",
        50,
        ["scanning"],
        "2026-01-01",
        "2027-01-01",
        edition="professional",
        term="lease",
        limits={"seats": 3, "gpus": 1},
        add_ons=["mobile", "quantum"],
        instance="rsi_" + "a" * 32,
        updates_until="2026-12-31",
    )
    parsed = lic_mod.verify(lic_mod.issue(lic, s), s.public_key_pem(), date(2026, 6, 1)).license
    assert parsed is not None
    assert (parsed.edition, parsed.term, parsed.limits) == (
        "professional",
        "lease",
        {"gpus": 1, "seats": 3},
    )
    assert parsed.add_ons == ["mobile", "quantum"] and parsed.updates_until == "2026-12-31"

    def signed(payload: dict) -> bytes:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return json.dumps(
            {
                "payload": body,
                "signature": base64.b64encode(s.sign(body.encode())).decode(),
                "key_id": s.key_id(),
            }
        ).encode()

    base = lic.payload()
    # null reads as absent; a value with a trailing newline is not an id.
    assert lic_mod.verify(signed({**base, "term": None}), s.public_key_pem()).license.term == (
        "subscription"
    )
    for field, value in (("instance", "rsi_" + "a" * 32 + "\n"), ("add_ons", ["mobile\n"])):
        status = lic_mod.verify(signed({**base, field: value}), s.public_key_pem())
        assert status.state == lic_mod.LicenseState.INVALID, field
    bad = lic_mod.License("RS-2", "Acme", 0, [], "2026-01-01", "2027-01-01", instance="rsi_x")
    assert lic_mod.verify(lic_mod.issue(bad, s), s.public_key_pem()).state == (
        lic_mod.LicenseState.INVALID
    )


# ── API: status, install, enforcement ────────────────────────────────────────


def _future(days: int) -> str:
    return (date.today() + timedelta(days=days)).isoformat()


def _past(days: int) -> str:
    return (date.today() - timedelta(days=days)).isoformat()


def _install_license(client, *, cap=0, modules=None, expires=None, issued="2026-01-01"):
    data = _license(
        _dev_signer(), cap=cap, modules=modules, expires=expires or _future(365), issued=issued
    )
    return _post_license(client, data)


def _post_license(client, data: bytes):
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


def test_target_cap_enforced(client, make_user, login, make_project) -> None:
    login(make_user(Role.ADMIN))
    eng = make_project()
    assert _install_license(client, cap=1).status_code == 200

    def add(host):
        return client.post(
            f"/api/projects/{eng.id}/targets",
            json={"type": "web_app", "base_url": f"https://{host}.example.test"},
        )

    assert add("a").status_code == 201
    blocked = add("b")
    assert blocked.status_code == 403
    detail = blocked.json()["detail"]
    assert detail["code"] == "limit" and detail["limit"] == "active_targets"
    assert detail["max"] == 1 and detail["used"] == 1


def test_module_gate_blocks_reporting(client, make_user, login, make_project) -> None:
    login(make_user(Role.ADMIN))
    eng = make_project()
    assert _install_license(client, modules=["scanning"]).status_code == 200  # no "reporting"
    r = client.post(f"/api/projects/{eng.id}/reports", json={"kind": "executive", "format": "json"})
    assert r.status_code == 403
    assert r.json()["detail"]["code"] == "feature" and r.json()["detail"]["feature"] == "reports"


def _days_pass(db, days: int) -> None:
    """Let the install observe a date `days` from now, as it would by running
    until then. The real clock then reads earlier than the latest date seen —
    exactly the state a clock set back leaves behind."""
    from app.offline import service

    service.observe_date(db, date.today() + timedelta(days=days))


def test_expired_license_falls_back_to_community(
    client, make_user, login, make_project, db, community
) -> None:
    """Past its grace period a license is never worse than none: the install
    runs as Community (docs/licensing.md §5), not read-only."""
    login(make_user(Role.ADMIN))
    eng = make_project()
    assert _install_license(client, expires=_future(10)).status_code == 200
    _days_pass(db, 40)  # 30 days past expiry: beyond the 14-day grace
    status = client.get("/api/system/offline").json()["license"]
    assert status["state"] == "expired" and status["edition"] == "community"
    r = client.post(
        f"/api/projects/{eng.id}/targets",
        json={"type": "web_app", "base_url": "https://z.example.test"},
    )
    assert r.status_code == 201  # Community allows a few targets
    r = client.post("/api/tokens", json={"name": "ci"})
    assert r.status_code == 403 and r.json()["detail"]["feature"] == "api_tokens"


def test_grace_period_still_allows(client, make_user, login, make_project, db) -> None:
    login(make_user(Role.ADMIN))
    eng = make_project()
    assert _install_license(client, expires=_future(10)).status_code == 200
    _days_pass(db, 13)  # 3 days past expiry: within the 14-day grace
    assert client.get("/api/system/offline").json()["license"]["state"] == "grace"
    r = client.post(
        f"/api/projects/{eng.id}/targets",
        json={"type": "web_app", "base_url": "https://g.example.test"},
    )
    assert r.status_code == 201  # grace still permits


def test_clock_set_back_does_not_revive_a_license(client, make_user, login, db) -> None:
    """Expiry is judged against the latest date the install has ever seen, and
    that date is kept even though the request that observed it changed nothing."""
    from app.models import SystemState
    from app.offline import service

    login(make_user(Role.ADMIN))
    assert _install_license(client, expires=_future(10)).status_code == 200
    assert client.get("/api/system/offline").json()["license"]["state"] == "valid"

    # The service runs on a day long after expiry (a read-only status check)...
    later = date.today() + timedelta(days=60)
    assert service.license_status(db, today=later).state == lic_mod.LicenseState.EXPIRED
    db.rollback()

    # ...and then the clock is put back to today. The license stays expired.
    lic = client.get("/api/system/offline").json()["license"]
    assert lic["state"] == "expired"
    assert "system clock" in lic["message"] and later.isoformat() in lic["message"]
    db.expire_all()
    assert db.get(SystemState, 1).clock_high_water == later
    # An earlier date never lowers the mark.
    assert service.observe_date(db, date.today()) == later


def test_date_is_observed_even_while_the_caller_holds_the_state_row(make_user, db) -> None:
    """The kill switch writes the same single row. A request that has it locked
    and then checks the license must not wait on itself: the date is recorded
    in its own transaction instead."""
    from app.models import SystemState
    from app.offline import service
    from app.scanning import killswitch

    admin = make_user(Role.ADMIN)
    try:
        killswitch.halt(db, admin, "maintenance")  # row written, not yet committed
        later = date.today() + timedelta(days=5)
        assert service.observe_date(db, later) == later
        db.commit()
        db.expire_all()
        state = db.get(SystemState, 1)
        assert state.clock_high_water == later and state.scanning_halted is True
    finally:
        killswitch.resume(db, admin)
        db.commit()


def test_install_refuses_expired_license(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    for expires in (_past(3), _past(30)):  # in grace, and past it
        r = _install_license(client, expires=expires)
        assert r.status_code == 422 and "expired" in r.json()["detail"]
    assert client.get("/api/system/offline").json()["license"]["installed"] is False


def test_install_refuses_older_license_than_the_active_one(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    assert _install_license(client, cap=50, issued="2026-06-01").status_code == 200
    # Validly signed and unexpired, but issued earlier: it must not replace the newer one.
    older = _install_license(client, cap=0, issued="2026-01-01")
    assert older.status_code == 422 and "older license" in older.json()["detail"]
    assert client.get("/api/system/offline").json()["license"]["target_cap"] == 50
    # The same issue date (a re-install) and a later one are both accepted.
    assert _install_license(client, cap=50, issued="2026-06-01").status_code == 200
    assert _install_license(client, cap=75, issued="2026-07-01").status_code == 200
    assert client.get("/api/system/offline").json()["license"]["target_cap"] == 75


def test_malformed_license_is_a_clean_422(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    good = json.loads(_license(_dev_signer(), expires=_future(30)))
    wrappers = [
        {**good, "payload": {"org": "Acme Corp"}},  # payload must be a string
        {**good, "payload": None},
        {**good, "payload": 7},
        {**good, "signature": ["x"]},
        {**good, "signature": "not base64 !!"},
        ["payload", "signature"],
        "just a string",
    ]
    for wrapper in wrappers:
        r = _post_license(client, json.dumps(wrapper).encode())
        assert r.status_code == 422, (wrapper, r.text)
    for raw in (b"", b"\xff\xfe{", b"{not json", json.dumps(good).encode("utf-16")):
        assert _post_license(client, raw).status_code == 422, raw
    assert client.get("/api/system/offline").json()["license"]["installed"] is False


def test_signed_license_with_bad_fields_is_rejected() -> None:
    """A payload that verifies but would not fit the license table (wrong types,
    oversized or NUL-bearing strings, an impossible date) is invalid, not a crash."""
    s = _dev_signer()
    base = {
        "license_id": "RS-TEST",
        "org": "Acme Corp",
        "target_cap": 5,
        "modules": ["scanning"],
        "issued_at": "2026-01-01",
        "expires_at": "2099-01-01",
        "grace_days": 14,
    }

    def signed(**override) -> bytes:
        payload = json.dumps({**base, **override}, sort_keys=True)
        sig = s.sign(payload.encode())
        import base64

        return json.dumps(
            {"payload": payload, "signature": base64.b64encode(sig).decode(), "key_id": s.key_id()}
        ).encode()

    pub = s.public_key_pem()
    assert lic_mod.verify(signed(), pub).state == lic_mod.LicenseState.VALID
    for bad in (
        {"org": "x" * 201},
        {"org": "Acme\x00Corp"},
        {"license_id": 12},
        {"target_cap": "many"},
        {"target_cap": -1},
        {"modules": "scanning"},
        {"modules": [1, 2]},
        {"issued_at": "yesterday"},
        {"expires_at": "2099-13-45"},
        {"grace_days": True},
    ):
        st = lic_mod.verify(signed(**bad), pub)
        assert st.state == lic_mod.LicenseState.INVALID, bad
        assert st.message == "License payload is invalid"


def test_oversized_license_upload_is_refused(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    r = _post_license(client, b" " * (lic_mod.MAX_LICENSE_BYTES + 1))
    assert r.status_code == 413


# ── API: bundle import ────────────────────────────────────────────────────────


def _post_bundle(client, data):
    return client.post(
        "/api/system/bundles", files={"file": ("b.riftbundle", data, "application/gzip")}
    )


def test_a_bundle_sent_in_pieces_is_imported_like_one_sent_whole(
    client, make_user, login, staging_dir
) -> None:
    from tests.pieces import send_in_pieces

    login(make_user(Role.ADMIN))
    with tempfile.TemporaryDirectory() as tmp, open(_make_bundle(tmp, "2026.10.27"), "rb") as fh:
        data = fh.read()
    upload_id = send_in_pieces(client, "bundle", data, "b.riftbundle", size=len(data) // 3 + 1)
    r = client.post("/api/system/bundles", data={"upload": upload_id})
    assert r.status_code == 201, r.text
    assert r.json()["bundle_version"] == "2026.10.27" and r.json()["active"]
    assert list(staging_dir.iterdir()) == []  # the bundle file is not kept

    # A bundle that does not verify is refused, and it is not kept either.
    upload_id = send_in_pieces(client, "bundle", b"not a bundle", "b.riftbundle")
    assert client.post("/api/system/bundles", data={"upload": upload_id}).status_code == 422
    assert list(staging_dir.iterdir()) == []
    # Neither a file nor an upload; an upload begun as another kind of file.
    assert client.post("/api/system/bundles").status_code == 422
    upload_id = send_in_pieces(client, "nuclei_templates", data, "t.zip")
    assert client.post("/api/system/bundles", data={"upload": upload_id}).status_code == 404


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


# ── bundles: nothing is trusted before the signature, nothing unlisted after ──


def _parts(tmp: str, version: str = "2026.10.27", signer=None) -> tuple[bytes, bytes, dict]:
    """A packed bundle's signed manifest, its signature and its content files."""
    path = _make_bundle(tmp, version, signer)
    files: dict[str, bytes] = {}
    with tarfile.open(path, "r:gz") as tar:
        for m in tar.getmembers():
            if m.isreg():
                files[m.name] = tar.extractfile(m).read()
    manifest, sig = files.pop("manifest.json"), files.pop("manifest.sig")
    return manifest, sig, files


def _tar(out: str, members: list) -> str:
    """Write a .tar.gz from (name, bytes) files, (name, None) directories and
    (name, ("link", target)) symlinks, in the order given."""
    with tarfile.open(out, "w:gz") as tar:
        for name, body in members:
            info = tarfile.TarInfo(name)
            if body is None:
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(info)
            elif isinstance(body, tuple):
                info.type, info.linkname = tarfile.SYMTYPE, body[1]
                tar.addfile(info)
            else:
                info.size = len(body)
                tar.addfile(info, io.BytesIO(body))
    return out


def _signed_members(tmp: str, **kw) -> list:
    manifest, sig, files = _parts(tmp, **kw)
    return [
        ("manifest.json", manifest),
        ("manifest.sig", sig),
        ("content", None),
        *sorted(files.items()),
    ]


def _expect(exc, path: str, match: str = "") -> None:
    try:
        bundle.verify(path, _dev_signer().public_key_pem()).close()
    except exc as e:
        assert match.lower() in str(e).lower(), str(e)
    else:
        raise AssertionError(f"expected {exc.__name__}")


def test_bundle_built_member_by_member_still_verifies() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = _tar(os.path.join(tmp, "ok.riftbundle"), _signed_members(tmp))
        with bundle.verify(path, _dev_signer().public_key_pem()) as vb:
            assert sorted(os.listdir(vb.content_dir)) == ["cwe.json", "nvd.json"]


def test_bundle_rejects_files_the_manifest_does_not_list() -> None:
    """The signature covers the manifest, and the manifest covers only the files
    it names. An archive that carries anything more is not what was signed."""
    template = b"id: planted\ninfo:\n  name: planted\n"
    extras = {
        "unlisted directory of templates": [
            ("content/nuclei-templates", None),
            ("content/nuclei-templates/.extracted", b"ok"),
            ("content/nuclei-templates/evil.yaml", template),
        ],
        "unlisted file beside the content": [("content/evil.yaml", template)],
        "unlisted file at the top level": [("extra.txt", b"hello")],
        "second copy of the manifest": [("content/_manifest.json", b"{}")],
        "symlink": [("content/link", ("link", "/etc/passwd"))],
        "path that climbs out": [("content/../../escape.yaml", template)],
    }
    for label, extra in extras.items():
        with tempfile.TemporaryDirectory() as tmp:
            path = _tar(os.path.join(tmp, "x.riftbundle"), _signed_members(tmp) + extra)
            try:
                bundle.verify(path, _dev_signer().public_key_pem()).close()
            except bundle.ContentTampered:
                continue
            raise AssertionError(f"accepted a bundle with an {label}")


def test_bundle_rejects_repeated_missing_and_resized_content() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        members = _signed_members(tmp)
        nvd = next(m for m in members if m[0] == "content/nvd.json")
        out = os.path.join(tmp, "x.riftbundle")
        _expect(bundle.ContentTampered, _tar(out, [*members, nvd]), "more than once")
        _expect(bundle.ContentTampered, _tar(out, [m for m in members if m != nvd]), "missing")
        # Declared sizes are enforced member by member, before the data is read.
        grown = [(n, b + b" " * 4096 if n == nvd[0] else b) for n, b in members]
        _expect(bundle.ContentTampered, _tar(out, grown), "size mismatch")
        # Same size, different bytes: caught by the hash.
        flipped = [(n, b[:-1] + b"X" if n == nvd[0] else b) for n, b in members]
        _expect(bundle.ContentTampered, _tar(out, flipped), "hash mismatch")


def test_bundle_manifest_and_signature_must_come_first_and_be_small() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        members = _signed_members(tmp)
        out = os.path.join(tmp, "x.riftbundle")
        late = [*members[2:], *members[:2]]  # content first, manifest after
        _expect(bundle.InvalidBundle, _tar(out, late), "first two entries")
        _expect(bundle.InvalidBundle, _tar(out, members[:1]), "manifest or signature")
        huge = [("manifest.json", b" " * (bundle.MAX_MANIFEST_BYTES + 1)), *members[1:]]
        _expect(bundle.InvalidBundle, _tar(out, huge), "larger than")
        fat_sig = [members[0], ("manifest.sig", b"s" * (bundle.MAX_SIGNATURE_BYTES + 1))]
        _expect(bundle.InvalidBundle, _tar(out, fat_sig), "larger than")
        linked = [("manifest.json", ("link", "/etc/hostname")), *members[1:]]
        _expect(bundle.InvalidBundle, _tar(out, linked), "regular file")
        with open(out, "wb") as fh:
            fh.write(b"this is not a gzip archive")
        _expect(bundle.InvalidBundle, out, "readable")


def test_bundle_signature_is_checked_before_content_is_read(monkeypatch) -> None:
    """A bundle that does not verify is refused after reading its manifest and
    signature only: its (here, 30 MB) payload is never decompressed or written."""
    readers = []
    real_init = bundle._BoundedReader.__init__

    def tracking_init(self, raw, limit):
        real_init(self, raw, limit)
        readers.append(self)

    def must_not_extract(*args, **kwargs):
        raise AssertionError("content was read before the signature verified")

    monkeypatch.setattr(bundle._BoundedReader, "__init__", tracking_init)
    monkeypatch.setattr(bundle, "_extract_listed", must_not_extract)
    with tempfile.TemporaryDirectory() as tmp:
        members = _signed_members(tmp, signer=signing.LocalSigner.generate())
        members.append(("content/payload.bin", b"\0" * (30 * 1024 * 1024)))
        path = _tar(os.path.join(tmp, "x.riftbundle"), members)
        _expect(bundle.BadSignature, path, "signature")
    assert readers and readers[0]._consumed < 64 * 1024


def test_bundle_cannot_expand_beyond_what_its_manifest_declares() -> None:
    """Padding hidden in the archive (here, ~30 MB of repeated directory entries
    after valid content) hits the read ceiling the signed manifest sets."""
    with tempfile.TemporaryDirectory() as tmp:
        members = _signed_members(tmp)
        members += [("content", None)] * 60_000  # ~30 MB of tar headers, tiny once gzipped
        path = _tar(os.path.join(tmp, "x.riftbundle"), members)
        assert os.path.getsize(path) < 1024 * 1024
        _expect(bundle.InvalidBundle, path, "larger than its manifest declares")


def test_manifest_shape_is_validated() -> None:
    entry = {"path": "nvd.json", "kind": "nvd_cve", "sha256": "0" * 64, "size": 3}
    good = {
        "schema_version": 1,
        "bundle_version": "2026.10.27",
        "created_at": "2026-10-27",
        "key_id": "abc",
        "contents": [entry],
        "counts": {"nvd_cve": 1},
    }
    assert list(bundle.check_manifest(good)) == ["nvd.json"]
    bad = [
        [],
        {**good, "schema_version": "one"},
        {**good, "bundle_version": "../../etc"},
        {**good, "bundle_version": ".hidden"},
        {**good, "bundle_version": 20261027},
        {**good, "created_at": "soon"},
        {**good, "created_at": None},
        {**good, "key_id": "k" * 33},
        {**good, "contents": "nvd.json"},
        {**good, "contents": [entry, entry]},
        {**good, "contents": [{**entry, "path": "../nvd.json"}]},
        {**good, "contents": [{**entry, "path": "/abs/nvd.json"}]},
        {**good, "contents": [{**entry, "path": "_manifest.json"}]},
        {**good, "contents": [{**entry, "kind": "shell_scripts"}]},
        {**good, "contents": [{**entry, "size": -1}]},
        {**good, "contents": [{**entry, "size": "3"}]},
        {**good, "contents": [{**entry, "sha256": "xyz"}]},
        {**good, "counts": [1]},
    ]
    for manifest in bad:
        try:
            bundle.check_manifest(manifest)
        except bundle.InvalidBundle:
            continue
        raise AssertionError(f"accepted {manifest!r}")
    try:
        bundle.check_manifest({**good, "schema_version": bundle.SCHEMA_VERSION + 1})
        raise AssertionError("expected SchemaIncompatible")
    except bundle.SchemaIncompatible:
        pass


def test_import_installs_only_what_the_manifest_lists(
    client, make_user, login, monkeypatch, tmp_path
) -> None:
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path))
    login(make_user(Role.ADMIN))
    with tempfile.TemporaryDirectory() as tmp:
        # A validly signed manifest, repacked with a templates directory added.
        tampered = _signed_members(tmp, version="2026.11.01") + [
            ("content/nuclei-templates", None),
            ("content/nuclei-templates/.extracted", b"ok"),
            ("content/nuclei-templates/evil.yaml", b"id: planted\n"),
        ]
        with open(_tar(os.path.join(tmp, "t.riftbundle"), tampered), "rb") as fh:
            r = _post_bundle(client, fh.read())
        assert r.status_code == 422 and "does not list" in r.json()["detail"]
        assert os.listdir(tmp_path) == []  # nothing reached the data dir
        assert client.get("/api/system/offline").json()["active_bundle"] is None

        with open(_make_bundle(tmp, "2026.11.01"), "rb") as fh:
            ok = _post_bundle(client, fh.read())
        assert ok.status_code == 201, ok.text
    assert os.listdir(tmp_path) == ["2026.11.01"]
    installed = sorted(os.listdir(tmp_path / "2026.11.01"))
    assert installed == ["_manifest.json", "cwe.json", "nvd.json"]


def test_oversized_bundle_upload_is_refused(client, make_user, login, monkeypatch) -> None:
    from app import uploads

    monkeypatch.setattr(uploads, "MAX_BUNDLE_BYTES", 1024)
    login(make_user(Role.ADMIN))
    assert _post_bundle(client, b"\0" * 4096).status_code == 413
    # Sent in pieces, it is refused before the first piece.
    r = client.post("/api/uploads", json={"kind": "bundle", "size": 4096})
    assert r.status_code == 413


# ── What the November 2026 review found the license not holding ──────────────


def test_a_license_that_never_expires_in_practice_can_be_installed(
    client, make_user, login
) -> None:
    """Written "9999-12-31": the day after it, with any grace, is past the end
    of the calendar, and installing it was an unhandled error."""
    s = _dev_signer()
    status = lic_mod.verify(_license(s, expires="9999-12-31"), s.public_key_pem(), date.today())
    assert status.state == lic_mod.LicenseState.VALID
    login(make_user(Role.ADMIN))
    r = _install_license(client, expires="9999-12-31")
    assert r.status_code == 200, r.text
    assert client.get("/api/system/offline").json()["license"]["state"] == "valid"


def test_a_license_without_the_scanning_module_does_not_scan(
    client, make_user, login, make_target
) -> None:
    """deploy/README.md lists three modules. One of them was never asked about."""
    target = make_target(ready=True)
    login(make_user(Role.ADMIN))
    assert _install_license(client, modules=["reporting"]).status_code == 200
    r = client.post(f"/api/targets/{target.id}/scans", json={})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "feature"
    assert r.json()["detail"]["feature"] == "scan"
    assert "Scanning is not included in this license" in r.json()["detail"]["message"]
    # With it — or with no module list at all, which means every module — it does.
    assert _install_license(client, modules=["scanning"], issued="2026-02-01").status_code == 200
    assert client.post(f"/api/targets/{target.id}/scans", json={}).status_code == 201


def test_a_plan_made_under_a_good_license_does_not_outlive_it(
    client, make_user, login, make_target, db, community
) -> None:
    """Past its grace a license falls back to Community (docs/licensing.md §5): a
    plan that needs more than Community, here an authenticated scan, is refused
    when it is approved and when it would start."""
    from app.enums import ScanStatus, TargetAuthKind
    from app.models import Scan
    from app.scanning import dispatch

    target = make_target(ready=True)
    target.auth_kind = TargetAuthKind.HEADER
    db.commit()
    login(make_user(Role.ADMIN))
    assert _install_license(client, expires=_future(10)).status_code == 200
    planned = client.post(f"/api/targets/{target.id}/scans", json={}).json()
    waiting = client.post(f"/api/targets/{target.id}/scans", json={}).json()
    row = db.get(Scan, waiting["id"])
    row.status = ScanStatus.QUEUED  # approved earlier, still in the queue
    db.commit()

    _days_pass(db, 40)  # past expiry and past grace
    r = client.post(f"/api/scans/{planned['id']}/approve", json={})
    assert r.status_code == 403 and r.json()["detail"]["feature"] == "scan.authenticated"
    assert client.get(f"/api/scans/{planned['id']}").json()["status"] == "awaiting_approval"
    # The one that was already approved does not start either.
    db.refresh(row)
    assert "authenticated scanning" in " ".join(dispatch._start_refusal(row)).lower()


def test_a_retest_sends_traffic_and_so_needs_the_license(
    client, make_user, login, make_target, db, community
) -> None:
    from app.enums import Confidence, ScanEngine, Severity, TargetAuthKind
    from app.models import Finding

    target = make_target(ready=True)
    target.auth_kind = TargetAuthKind.HEADER  # its retest would log in
    db.commit()
    finding = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint="c" * 64,
        title="Missing security header: x-frame-options",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        engine=ScanEngine.BASELINE,
        test_class="security_headers",
        endpoint="/",
        param="x-frame-options",
    )
    db.add(finding)
    db.commit()
    login(make_user(Role.ADMIN))
    assert _install_license(client, expires=_future(10)).status_code == 200
    _days_pass(db, 40)
    r = client.post(f"/api/findings/{finding.id}/retest", json={})
    assert r.status_code == 403 and r.json()["detail"]["feature"] == "scan.authenticated"
    assert client.get(f"/api/findings/{finding.id}").json()["status"] == "open"
