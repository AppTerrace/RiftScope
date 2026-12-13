"""The key hierarchy, bundle expiry and revocation (docs/adr/0024, roadmap P1-12).

Every key here is made when the test runs. The "old way" tests build their
documents the way every release before this one did: signed directly by the
vendor key, with the bare 64-byte signature and none of the newer fields.
"""

import base64
import json
import os
import subprocess
import sys
from datetime import date, timedelta

import pytest
from sqlalchemy import select

from app.config import get_settings
from app.models import AuditLog
from app.offline import bundle, hierarchy, licensekey, service, signing, trust, updates
from app.offline import license as lic_mod
from app.rbac import Role
from tests import defpack

API_DIR = os.path.join(os.path.dirname(__file__), "..")
TODAY = date.today()


def _day(offset: int) -> str:
    return (TODAY + timedelta(days=offset)).isoformat()


@pytest.fixture(autouse=True)
def _data_dir(tmp_path, monkeypatch):
    """Lists and certificates go in a directory of the test's own."""
    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path / "offline"))
    hierarchy.forget()
    yield
    hierarchy.forget()


def _built_in(monkeypatch, tmp_path, *signers: signing.Signer) -> None:
    d = tmp_path / "vendor-keys"
    d.mkdir(exist_ok=True)
    for n, s in enumerate(signers):
        (d / f"vendor-{n}.pem").write_bytes(s.public_key_pem())
    monkeypatch.setattr(trust, "BUILT_IN_DIR", str(d))


@pytest.fixture
def root(monkeypatch, tmp_path) -> signing.LocalSigner:
    """The one vendor key this installation trusts, as a release has it built in."""
    signer = signing.LocalSigner.generate()
    _built_in(monkeypatch, tmp_path, signer)
    return signer


def _role_key(root: signing.Signer, *roles: str, **kw) -> signing.LocalSigner:
    signer = signing.LocalSigner.generate()
    signer.certificate = hierarchy.issue_certificate(
        root, signer.public_key_pem(), list(roles), **kw
    )
    return signer


def _revocations(root: signing.Signer, number: int, **kw) -> dict:
    return json.loads(hierarchy.issue_revocations(root, number, **kw))


def _refused(role: str, data: bytes, signature: bytes, **kw) -> signing.SignatureRefused:
    with pytest.raises(signing.SignatureRefused) as e:
        hierarchy.verify(role, data, signature, **kw)
    return e.value


# ── The hierarchy ────────────────────────────────────────────────────────────


def test_a_vendor_key_still_signs_everything_with_a_bare_signature(root) -> None:
    for role in hierarchy.ROLES:
        assert hierarchy.verify(role, b"doc", root.sign(b"doc")) == root.key_id()
    stranger = signing.LocalSigner.generate()
    assert _refused(hierarchy.BUNDLE, b"doc", stranger.sign(b"doc")).code == "signature"


def test_a_bare_signature_that_starts_like_an_envelope_is_still_a_signature(root) -> None:
    """One Ed25519 signature in 256 begins with the byte a JSON envelope
    begins with. It is told from an envelope by its length."""
    for n in range(20000):
        doc = b"doc %d" % n
        sig = root.sign(doc)
        if sig.startswith(b"{"):
            assert hierarchy.verify(hierarchy.LICENSE, doc, sig) == root.key_id()
            break
    else:
        raise AssertionError("no signature began with a brace in 20000 tries")


def test_a_role_key_signs_what_it_was_endorsed_for_and_nothing_else(root) -> None:
    content = _role_key(root, hierarchy.BUNDLE, hierarchy.PACKAGE)
    sealed = content.seal(b"doc")
    assert sealed.startswith(b"{")  # an envelope: the signature and the certificate
    assert hierarchy.verify(hierarchy.BUNDLE, b"doc", sealed) == content.key_id()
    assert hierarchy.verify(hierarchy.PACKAGE, b"doc", sealed) == content.key_id()
    refusal = _refused(hierarchy.LICENSE, b"doc", sealed)
    assert refusal.code == "role" and "not for license" in refusal.reason
    assert _refused(hierarchy.BUNDLE, b"other", sealed).code == "signature"


def test_a_certificate_is_a_roots_to_give(root) -> None:
    content = _role_key(root, hierarchy.BUNDLE)
    # A role key certifies nobody.
    below = _role_key(content, hierarchy.BUNDLE)
    assert _refused(hierarchy.BUNDLE, b"doc", below.seal(b"doc")).code == "certificate"
    # Nor does a key nobody trusts.
    stranger = _role_key(signing.LocalSigner.generate(), hierarchy.BUNDLE)
    assert _refused(hierarchy.BUNDLE, b"doc", stranger.seal(b"doc")).code == "certificate"
    # A certificate widened after it was signed is no longer the root's.
    body = json.loads(content.certificate["certificate"])
    body["roles"] = [hierarchy.BUNDLE, hierarchy.LICENSE]
    content.certificate = {**content.certificate, "certificate": json.dumps(body, sort_keys=True)}
    assert _refused(hierarchy.LICENSE, b"doc", content.seal(b"doc")).code == "certificate"
    # And a certificate does not make another key's signature this key's.
    honest = _role_key(root, hierarchy.BUNDLE)
    thief = signing.LocalSigner.generate()
    thief.certificate = honest.certificate
    assert _refused(hierarchy.BUNDLE, b"doc", thief.seal(b"doc")).code == "signature"


def test_a_signature_on_a_certificate_or_a_list_is_not_one_on_a_document(root) -> None:
    """A root signs licenses and bundles too. What it signs for a certificate
    or a list starts with a line naming the kind, so neither can be passed off
    as the other, or as a license."""
    content = _role_key(root, hierarchy.BUNDLE)
    text = content.certificate["certificate"].encode()
    sig = base64.b64decode(content.certificate["signature"])
    assert _refused(hierarchy.LICENSE, text, sig).code == "signature"
    wrapper = _revocations(root, 1, keys={content.key_id(): "test"})
    as_cert = {"certificate": wrapper["list"], "signature": wrapper["signature"]}
    with pytest.raises(signing.SignatureRefused):
        hierarchy.read_certificate(as_cert, trust.trusted())
    as_list = {"list": content.certificate["certificate"], **content.certificate}
    with pytest.raises(hierarchy.RevocationListError):
        hierarchy.read_revocations(as_list, trust.trusted())


def test_a_certificate_past_its_end_takes_nothing_new(root) -> None:
    key = _role_key(root, hierarchy.LICENSE, issued_at=TODAY - timedelta(days=30), not_after=TODAY)
    sealed = key.seal(b"doc")
    assert hierarchy.verify(hierarchy.LICENSE, b"doc", sealed, at=TODAY) == key.key_id()
    late = _refused(hierarchy.LICENSE, b"doc", sealed, at=TODAY + timedelta(days=1))
    assert late.code == "certificate" and "ended on" in late.reason
    # What was installed while the certificate ran is not undone by its end.
    assert hierarchy.verify(hierarchy.LICENSE, b"doc", sealed) == key.key_id()
    with pytest.raises(ValueError):
        hierarchy.issue_certificate(
            root, key.public_key_pem(), [hierarchy.LICENSE], not_after=TODAY - timedelta(days=1)
        )
    with pytest.raises(ValueError):
        hierarchy.issue_certificate(root, key.public_key_pem(), ["everything"])


def test_a_certificate_seen_once_serves_a_signature_that_travels_without_one(root) -> None:
    key = _role_key(root, hierarchy.PACKAGE)
    bare = key.sign(b"doc")
    assert _refused(hierarchy.PACKAGE, b"doc", bare).code == "signature"
    hierarchy.verify(hierarchy.PACKAGE, b"doc", key.seal(b"doc"))
    hierarchy.forget()  # as after a restart: it is read back from the data directory
    assert hierarchy.verify(hierarchy.PACKAGE, b"doc", bare) == key.key_id()
    assert _refused(hierarchy.LICENSE, b"doc", bare).code == "role"
    assert not hierarchy.accepts(hierarchy.CATALOG, b"doc", bare)


# ── Revocation ───────────────────────────────────────────────────────────────


def test_a_revoked_role_key_is_refused_and_the_refusal_says_why(root) -> None:
    key = _role_key(root, hierarchy.BUNDLE)
    sealed = key.seal(b"doc")
    assert hierarchy.verify(hierarchy.BUNDLE, b"doc", sealed) == key.key_id()
    taken = hierarchy.take_revocations(_revocations(root, 1, keys={key.key_id(): "laptop lost"}))
    assert taken.keys == [key.key_id()] and taken.changed
    refusal = _refused(hierarchy.BUNDLE, b"doc", sealed)
    assert refusal.code == "revoked" and "laptop lost" in refusal.reason
    assert _refused(hierarchy.BUNDLE, b"doc", key.sign(b"doc")).code == "revoked"
    # The same list again changes nothing and is not an error.
    again = hierarchy.take_revocations(_revocations(root, 1, keys={key.key_id(): "laptop lost"}))
    assert not again.changed


def test_only_a_root_revokes_and_a_file_nobody_signed_changes_nothing(root, tmp_path) -> None:
    key = _role_key(root, hierarchy.BUNDLE, hierarchy.LICENSE)
    victim = _role_key(root, hierarchy.BUNDLE)
    for forger in (key, signing.LocalSigner.generate()):
        with pytest.raises(hierarchy.RevocationListError, match="not signed by a vendor key"):
            hierarchy.take_revocations(_revocations(forger, 1, keys={victim.key_id(): "x"}))
    # Written straight into the data directory, such a list is read past.
    lists = tmp_path / "offline" / "trust" / "revocations"
    lists.mkdir(parents=True)
    forged = hierarchy.issue_revocations(key, 9, keys={victim.key_id(): "x"})
    (lists / "00000009-0000000000000000.json").write_bytes(forged)
    (lists / "00000010-1111111111111111.json").write_bytes(b"not json")
    hierarchy.forget()
    assert hierarchy.state().revoked_keys == {}
    assert hierarchy.verify(hierarchy.BUNDLE, b"d", victim.seal(b"d")) == victim.key_id()


def test_lists_only_add_and_survive_a_restart(root) -> None:
    a, b = _role_key(root, hierarchy.BUNDLE), _role_key(root, hierarchy.BUNDLE)
    hierarchy.take_revocations(_revocations(root, 2, keys={a.key_id(): "first"}))
    # A later list that leaves the key out, and an older one arriving late.
    hierarchy.take_revocations(_revocations(root, 3, licenses={"RS-GONE": "refund"}))
    hierarchy.take_revocations(_revocations(root, 1, keys={b.key_id(): "older list"}))
    hierarchy.forget()
    st = hierarchy.state()
    assert set(st.revoked_keys) == {a.key_id(), b.key_id()}
    assert set(st.revoked_licenses) == {"RS-GONE"} and st.sequence == 3
    assert hierarchy.license_revoked("RS-GONE").reason == "refund"
    assert hierarchy.license_revoked("RS-KEPT") is None


def test_a_root_can_be_revoked_and_what_it_endorsed_falls_with_it(monkeypatch, tmp_path) -> None:
    old, new = signing.LocalSigner.generate(), signing.LocalSigner.generate()
    _built_in(monkeypatch, tmp_path, old, new)
    under_old = _role_key(old, hierarchy.BUNDLE)
    under_new = _role_key(new, hierarchy.BUNDLE)
    hierarchy.take_revocations(_revocations(new, 5, keys={old.key_id(): "rotated out"}))
    assert _refused(hierarchy.LICENSE, b"d", old.sign(b"d")).code == "revoked"
    fallen = _refused(hierarchy.BUNDLE, b"d", under_old.seal(b"d"))
    assert fallen.code == "revoked" and old.key_id() in fallen.reason
    assert hierarchy.verify(hierarchy.BUNDLE, b"d", under_new.seal(b"d")) == under_new.key_id()
    assert hierarchy.verify(hierarchy.LICENSE, b"d", new.sign(b"d")) == new.key_id()
    # The revoked root revokes nothing from here on ...
    with pytest.raises(hierarchy.RevocationListError, match="revoked"):
        hierarchy.take_revocations(_revocations(old, 6, keys={new.key_id(): "revenge"}))
    assert hierarchy.key_revoked(new.key_id()) is None
    # ... but a list it signed before it was revoked still counts.
    hierarchy.take_revocations(_revocations(old, 4, keys={under_new.key_id(): "said earlier"}))
    assert hierarchy.key_revoked(under_new.key_id()) is not None


def test_a_malformed_or_newer_list_is_refused_whole(root) -> None:
    with pytest.raises(hierarchy.RevocationListError):
        hierarchy.take_revocations(b"{}")
    with pytest.raises(hierarchy.RevocationListError, match="too large"):
        hierarchy.take_revocations(b" " * (hierarchy.MAX_LIST_BYTES + 1))
    for number in (0, -1):
        with pytest.raises(ValueError):
            hierarchy.issue_revocations(root, number)
    with pytest.raises(ValueError):
        hierarchy.issue_revocations(root, 1, keys={"not-a-key-id": ""})
    # A list in a form this build does not read says so; nothing is half-applied.
    body = json.dumps({"format": "riftrevocations/2", "sequence": 1}).encode()
    signed = root.sign(b"riftscope:riftrevocations/1\n" + body)
    newer = {"list": body.decode(), "signature": base64.b64encode(signed).decode()}
    with pytest.raises(hierarchy.RevocationListError, match="newer form"):
        hierarchy.take_revocations(newer)
    assert hierarchy.state().sequence == 0


def test_the_operator_can_ask_and_can_take_a_list_sent_as_a_file(root, tmp_path, capsys) -> None:
    key = _role_key(root, hierarchy.RELEASE)
    path = tmp_path / "vendor.riftrevocations"
    path.write_bytes(hierarchy.issue_revocations(root, 7, keys={key.key_id(): "release key"}))
    assert hierarchy.main(["key", key.key_id()]) == 0
    assert hierarchy.main(["take", str(path)]) == 0
    assert hierarchy.main(["key", key.key_id()]) == 1
    assert hierarchy.main(["status"]) == 0
    out = capsys.readouterr().out
    assert "revocation list 7 taken" in out and f"root {root.key_id()}" in out
    path.write_bytes(b"junk")
    assert hierarchy.main(["take", str(path)]) == 1


# ── Bundles: the old way still verifies ──────────────────────────────────────


NVD = json.dumps(
    {"vulnerabilities": [{"product": "openssl", "cve": "CVE-2014-0160", "affected": ["1.0.1f"]}]}
).encode()


def _v1(tmp_path, version: str, signer: signing.Signer, **kw) -> bytes:
    src = tmp_path / "nvd.json"
    src.write_bytes(NVD)
    out = tmp_path / f"b-{version}.riftbundle"
    bundle.pack({"nvd_cve": str(src)}, version, signer, str(out), created_at=_day(-1), **kw)
    return out.read_bytes()


def _probe_list(signer: signing.Signer) -> bytes:
    return defpack.package(
        "probe-lists", {"dirs.yaml": defpack.probe_list("dir", "/vendor/")}, signer=signer
    )


def _post_bundle(client, data: bytes):
    return client.post(
        "/api/system/bundles", files={"file": ("b.riftbundle", data, "application/gzip")}
    )


def _post_license(client, data: bytes):
    return client.post(
        "/api/system/license", files={"file": ("a.riftlicense", data, "application/json")}
    )


def _old_license(signer: signing.Signer, license_id: str = "RS-OLDWAY01", **kw) -> bytes:
    """A license as every release before the hierarchy issued one."""
    lic = lic_mod.License(license_id, "Acme Corp", 0, [], "2026-01-01", _day(365), **kw)
    payload = json.dumps(lic.payload(), sort_keys=True, separators=(",", ":"))
    wrapper = {
        "payload": payload,
        "signature": base64.b64encode(signer.sign(payload.encode())).decode(),
        "key_id": signer.key_id(),
    }
    return json.dumps(wrapper, indent=2).encode()


def test_bundles_signed_the_old_way_still_import(client, make_user, login, root, tmp_path) -> None:
    """v1 and v2 bundles built as the Update Server builds them today: signed
    by the vendor key itself, bare signature, no expiry, no list."""
    login(make_user(Role.ADMIN))
    old_v1 = defpack.v1_bundle(
        [("nvd_cve", "nvd.json", NVD, None)],
        version="2026.11.01",
        created="2026-11-01",
        signer=root,
    )
    r = _post_bundle(client, old_v1)
    assert r.status_code == 201, r.text
    assert r.json()["key_id"] == root.key_id()
    assert (
        _post_license(client, _old_license(root, "RS-TEST", edition="standard")).status_code == 200
    )
    rules = _probe_list(root)
    r = _post_bundle(client, defpack.bundle([rules], signer=root))
    assert r.status_code == 201, r.text
    assert [p["outcome"] for p in r.json()["packages"]] == ["installed"]
    # And the readers called with one public key, as the tools call them.
    path = tmp_path / "old.riftbundle"
    path.write_bytes(old_v1)
    with bundle.verify(str(path), root.public_key_pem()) as vb:
        assert vb.signed_by == root.key_id() and "not_after" not in vb.manifest


def test_a_license_signed_the_old_way_still_installs(client, make_user, login, root) -> None:
    login(make_user(Role.ADMIN))
    data = _old_license(root, edition="professional")
    assert lic_mod.verify(data, root.public_key_pem()).state is lic_mod.LicenseState.VALID
    r = _post_license(client, data)
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "valid" and r.json()["edition"] == "professional"
    # As a key to paste, which has never carried more than the key's id.
    status, signed_by = service.verify_license(
        licensekey.decode_license(licensekey.encode_license(data)), TODAY, None
    )
    assert status.state is lic_mod.LicenseState.VALID and signed_by == root.key_id()


# ── Bundles: expiry ──────────────────────────────────────────────────────────


def test_an_expired_bundle_is_refused(client, make_user, login, root, tmp_path) -> None:
    login(make_user(Role.ADMIN))
    expired = _post_bundle(client, _v1(tmp_path, "2026.12.01", root, not_after=_day(-1)))
    assert expired.status_code == 422 and "expired on" in expired.json()["detail"]
    assert client.get("/api/system/offline").json()["active_bundle"] is None
    assert not os.path.exists(tmp_path / "offline" / "2026.12.01")
    # On its last day it still imports.
    current = _post_bundle(client, _v1(tmp_path, "2026.12.02", root, not_after=_day(0)))
    assert current.status_code == 201, current.text


def test_expiry_is_part_of_what_is_signed(root, tmp_path) -> None:
    path = tmp_path / "b.riftbundle"
    path.write_bytes(_v1(tmp_path, "2026.12.01", root, not_after=_day(5)))
    with bundle.verify(str(path), root.public_key_pem()) as vb:
        assert vb.manifest["not_after"] == _day(5)
    with pytest.raises(bundle.BundleExpired):
        bundle.verify(str(path), root.public_key_pem(), today=TODAY + timedelta(days=6))
    # A bundle cannot be made to end before it starts, and a date that is not
    # one is refused, not read as "no expiry".
    with pytest.raises(bundle.InvalidBundle):
        _v1(tmp_path, "2026.12.02", root, not_after=_day(-2))
    with pytest.raises(bundle.InvalidBundle):
        bundle.check_expiry({"not_after": "soon"}, TODAY, TODAY)
    with pytest.raises(bundle.InvalidBundle):
        bundle.check_expiry({"not_after": 20270101}, TODAY, TODAY)


def test_setting_the_clock_back_does_not_revive_an_expired_bundle(
    client, make_user, login, root, tmp_path, db
) -> None:
    login(make_user(Role.ADMIN))
    # This installation has already seen a day a month from now.
    service.observe_date(db, TODAY + timedelta(days=30))
    db.commit()
    r = _post_bundle(client, _v1(tmp_path, "2026.12.01", root, not_after=_day(10)))
    assert r.status_code == 422 and "expired on" in r.json()["detail"]


def test_an_expired_v2_bundle_is_refused_before_anything_is_installed(
    client, make_user, login, root
) -> None:
    login(make_user(Role.ADMIN))
    assert (
        _post_license(client, _old_license(root, "RS-TEST", edition="standard")).status_code == 200
    )
    rules = _probe_list(root)
    late = _post_bundle(client, defpack.bundle([rules], signer=root, not_after="2026-11-20"))
    assert late.status_code == 422 and "expired on 2026-11-20" in late.json()["detail"]
    ok = _post_bundle(client, defpack.bundle([rules], signer=root, not_after=_day(30)))
    assert ok.status_code == 201, ok.text


# ── Bundles: role keys and revocation ────────────────────────────────────────


def test_a_bundle_signed_by_a_revoked_key_is_refused(
    client, make_user, login, root, tmp_path, db
) -> None:
    login(make_user(Role.ADMIN))
    content = _role_key(root, hierarchy.BUNDLE)
    first = _post_bundle(client, _v1(tmp_path, "2026.12.01", content, not_after=_day(90)))
    assert first.status_code == 201, first.text
    assert first.json()["key_id"] == content.key_id()
    assert service.active_content_path(db, "nvd_cve") is not None

    # The vendor revokes that key. The list travels in the next bundle, which
    # the vendor key signs.
    revoking = _v1(
        tmp_path,
        "2026.12.02",
        root,
        revocations=_revocations(root, 1, keys={content.key_id(): "server compromised"}),
    )
    assert _post_bundle(client, revoking).status_code == 201

    refused = _post_bundle(client, _v1(tmp_path, "2026.12.03", content))
    assert refused.status_code == 422
    assert (
        "revoked" in refused.json()["detail"] and "server compromised" in refused.json()["detail"]
    )
    status = client.get("/api/system/offline").json()
    assert status["active_bundle"]["bundle_version"] == "2026.12.02"
    assert status["revocation_list"] == 1 and status["revoked_keys"] == [content.key_id()]
    assert [k["revoked"] for k in status["role_keys"]] == [True]
    assert [k["revoked"] for k in status["vendor_keys"]] == [False]

    db.expire_all()
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "trust.revocations"))
    assert entry is not None and entry.details["keys"] == [content.key_id()]
    assert entry.details["sequence"] == 1 and entry.details["signed_by"] == root.key_id()


def test_content_from_a_key_revoked_later_stops_being_used(
    client, make_user, login, root, tmp_path, db
) -> None:
    login(make_user(Role.ADMIN))
    content = _role_key(root, hierarchy.BUNDLE)
    assert _post_bundle(client, _v1(tmp_path, "2026.12.01", content)).status_code == 201
    assert service.active_content_path(db, "nvd_cve") is not None
    hierarchy.take_revocations(_revocations(root, 1, keys={content.key_id(): "stolen"}))
    assert service.active_content_path(db, "nvd_cve") is None


def test_a_bundle_cannot_carry_the_revocation_of_its_own_key_and_install(
    client, make_user, login, root, tmp_path
) -> None:
    login(make_user(Role.ADMIN))
    content = _role_key(root, hierarchy.BUNDLE)
    own = _revocations(root, 1, keys={content.key_id(): "found out"})
    r = _post_bundle(client, _v1(tmp_path, "2026.12.01", content, revocations=own))
    assert r.status_code == 422 and "revoked" in r.json()["detail"]
    assert client.get("/api/system/offline").json()["active_bundle"] is None
    assert hierarchy.key_revoked(content.key_id()) is not None  # the list itself stands


def test_a_bundle_with_a_list_nobody_trusted_signed_is_refused(
    client, make_user, login, root, tmp_path
) -> None:
    login(make_user(Role.ADMIN))
    content = _role_key(root, hierarchy.BUNDLE)
    forged = _revocations(content, 1, licenses={"RS-RIVAL": "made up"})
    r = _post_bundle(client, _v1(tmp_path, "2026.12.01", content, revocations=forged))
    assert r.status_code == 422 and "nothing was imported" in r.json()["detail"]
    assert hierarchy.license_revoked("RS-RIVAL") is None


def test_a_v2_bundle_may_carry_a_list_and_nothing_else(client, make_user, login, root) -> None:
    login(make_user(Role.ADMIN))
    lic = lic_mod.License(
        "RS-TEST", "Acme Corp", 0, [], "2026-01-01", _day(365), edition="standard"
    )
    assert _post_license(client, lic_mod.issue(lic, root)).status_code == 200
    stolen = signing.LocalSigner.generate()
    only_a_list = defpack.bundle(
        [],
        signer=root,
        trust_revocations=_revocations(root, 4, keys={stolen.key_id(): "never ours"}),
    )
    r = _post_bundle(client, only_a_list)
    assert r.status_code == 201 and r.json()["packages"] == [], r.text
    assert hierarchy.key_revoked(stolen.key_id()) is not None
    # With neither a package, a withdrawn release nor a list there is no bundle.
    assert _post_bundle(client, defpack.bundle([], signer=root)).status_code == 422


def test_a_key_for_one_role_does_not_serve_another(
    client, make_user, login, root, tmp_path
) -> None:
    login(make_user(Role.ADMIN))
    license_key = _role_key(root, hierarchy.LICENSE)
    bundle_key = _role_key(root, hierarchy.BUNDLE)
    package_key = _role_key(root, hierarchy.PACKAGE)
    # A license key signs no bundle; a bundle key signs no license.
    r = _post_bundle(client, _v1(tmp_path, "2026.12.01", license_key))
    assert r.status_code == 422 and "not for bundle" in r.json()["detail"]
    lic = lic_mod.License(
        "RS-TEST", "Acme Corp", 0, [], "2026-01-01", _day(365), edition="standard"
    )
    wrong = _post_license(client, lic_mod.issue(lic, bundle_key))
    assert wrong.status_code == 422 and "not for license" in wrong.json()["detail"]
    right = _post_license(client, lic_mod.issue(lic, license_key))
    assert right.status_code == 200, right.text

    # In a v2 bundle the index is a bundle key's and each package a package key's.
    good = _probe_list(package_key)
    bad = defpack.package("web-rules", {"rules/h.yaml": defpack.header_rules()}, signer=bundle_key)
    r = _post_bundle(client, defpack.bundle([good, bad], signer=bundle_key))
    assert r.status_code == 201, r.text
    by_name = {p["package"]: p for p in r.json()["packages"]}
    assert by_name["probe-lists"]["outcome"] == "installed"
    assert by_name["web-rules"]["outcome"] == "refused"
    assert by_name["web-rules"]["code"] == "signature"
    assert "not for package" in by_name["web-rules"]["message"]
    r = _post_bundle(client, defpack.bundle([good], signer=package_key))
    assert r.status_code == 422 and "not for bundle" in r.json()["detail"]


# ── Licenses ─────────────────────────────────────────────────────────────────


def test_a_withdrawn_license_falls_back_to_community_and_data_stays_readable(
    client, make_user, login, root, tmp_path, db, community, org
) -> None:
    login(make_user(Role.ADMIN))
    lic = lic_mod.License(
        "RS-WITHDRAWN1", "Acme Corp", 0, [], "2026-01-01", _day(365), edition="professional"
    )
    data = lic_mod.issue(lic, root)
    assert _post_license(client, data).status_code == 200
    assert client.get("/api/system/entitlements").json()["edition"] == "professional"

    # The withdrawal arrives in a bundle. The list is taken; the bundle is not
    # installed, because the license it came for no longer allows updates.
    carrying = _v1(
        tmp_path,
        "2026.12.01",
        root,
        revocations=_revocations(root, 3, licenses={"RS-WITHDRAWN1": "payment reversed"}),
    )
    r = _post_bundle(client, carrying)
    assert r.status_code in (402, 403, 422), r.text
    ent = client.get("/api/system/entitlements").json()
    assert ent["edition"] == "community" and ent["state"] == "invalid"
    assert "withdrew license RS-WITHDRAWN1" in ent["message"]
    assert "payment reversed" in ent["message"]
    status = client.get("/api/system/offline").json()
    assert status["license"]["state"] == "invalid"
    assert status["revoked_licenses"] == ["RS-WITHDRAWN1"]
    # What the installation holds stays readable.
    assert client.get("/api/organizations").status_code == 200
    # Installing the same license again does not bring it back.
    again = _post_license(client, data)
    assert again.status_code == 422 and "withdrew" in again.json()["detail"]
    db.expire_all()
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "trust.revocations"))
    assert entry is not None and entry.details["licenses"] == ["RS-WITHDRAWN1"]


def test_a_license_from_a_revoked_key_stops_being_valid(client, make_user, login, root) -> None:
    login(make_user(Role.ADMIN))
    license_key = _role_key(root, hierarchy.LICENSE)
    lic = lic_mod.License(
        "RS-ROLEKEY001", "Acme Corp", 0, [], "2026-01-01", _day(365), edition="standard"
    )
    data = lic_mod.issue(lic, license_key)
    assert json.loads(data)["certificate"] == license_key.certificate
    r = _post_license(client, data)
    assert r.status_code == 200 and r.json()["state"] == "valid", r.text
    # Pasted as a key it carries no certificate; the one seen with the file serves.
    as_key, signed_by = service.verify_license(
        licensekey.decode_license(licensekey.encode_license(data)), TODAY, None
    )
    assert as_key.state is lic_mod.LicenseState.VALID and signed_by == license_key.key_id()

    hierarchy.take_revocations(
        _revocations(root, 1, keys={license_key.key_id(): "issuer breached"})
    )
    now = client.get("/api/system/offline").json()["license"]
    assert now["state"] == "invalid" and "issuer breached" in now["message"]


def test_a_license_whose_issuing_certificate_ended_is_not_installed_but_one_in_use_stays(
    client, make_user, login, root
) -> None:
    login(make_user(Role.ADMIN))
    ended = _role_key(
        root,
        hierarchy.LICENSE,
        issued_at=TODAY - timedelta(days=60),
        not_after=TODAY - timedelta(days=1),
    )
    lic = lic_mod.License(
        "RS-LATECERT01", "Acme Corp", 0, [], "2026-01-01", _day(365), edition="standard"
    )
    data = lic_mod.issue(lic, ended)
    r = _post_license(client, data)
    assert r.status_code == 422 and "certificate ended" in r.json()["detail"]
    # Already installed, it is judged without the certificate's end.
    in_use, _ = service.verify_license(data, TODAY, None)
    assert in_use.state is lic_mod.LicenseState.VALID


# ── The catalog ──────────────────────────────────────────────────────────────


def test_the_catalog_takes_a_catalog_key_and_no_other(root) -> None:
    catalog_key = _role_key(root, hierarchy.CATALOG)
    content_key = _role_key(root, hierarchy.BUNDLE, hierarchy.PACKAGE)
    body = b'{"catalog_version":1}'
    assert updates._trusted_signature(body, root.sign(body), root.key_id())
    assert updates._trusted_signature(
        body, catalog_key.sign(body), catalog_key.key_id(), catalog_key.certificate
    )
    assert not updates._trusted_signature(
        body, content_key.sign(body), content_key.key_id(), content_key.certificate
    )
    hierarchy.take_revocations(_revocations(root, 1, keys={catalog_key.key_id(): "rotated"}))
    assert not updates._trusted_signature(
        body, catalog_key.sign(body), catalog_key.key_id(), catalog_key.certificate
    )


# ── The vendor's tools, with the key behind a signing program ────────────────


SIGNING_PROGRAM = """
import sys
from cryptography.hazmat.primitives import serialization
key = serialization.load_pem_private_key(open(sys.argv[1], "rb").read(), None)
sys.stdout.buffer.write(key.sign(sys.stdin.buffer.read()))
"""


def _tool(name: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603 - this repository's own tool, with the test's arguments
        [sys.executable, os.path.join(API_DIR, "tools", name), *args],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _kms(tmp_path, name: str) -> tuple[signing.LocalSigner, list[str]]:
    """A key that only a program holds, standing in for a KMS or an HSM: the
    tools get the program and the public key, never the private key."""
    signer = signing.LocalSigner.generate()
    vault = tmp_path / f"{name}-vault"
    vault.mkdir()
    (vault / "private.pem").write_bytes(signer.private_key_pem())
    program = tmp_path / "sign.py"
    program.write_text(SIGNING_PROGRAM)
    public = tmp_path / f"{name}-pub.pem"
    public.write_bytes(signer.public_key_pem())
    command = f"{sys.executable} {program} {vault / 'private.pem'}"
    return signer, ["--sign-command", command, "--public-key", str(public)]


def test_the_tools_sign_through_a_program_that_holds_the_key(monkeypatch, tmp_path) -> None:
    root, root_args = _kms(tmp_path, "root")
    content, content_args = _kms(tmp_path, "content")
    _built_in(monkeypatch, tmp_path, root)
    cert = tmp_path / "content-cert.json"
    done = _tool(
        "rifttrust.py", "certify", *root_args, "--role-key", str(tmp_path / "content-pub.pem"),
        "--roles", "bundle,license", "--not-after", _day(365), "-o", str(cert),
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    shown = _tool("rifttrust.py", "show", "--pub", str(tmp_path / "root-pub.pem"), str(cert))
    assert shown.returncode == 0 and content.key_id() in shown.stdout

    listed = tmp_path / "vendor.riftrevocations"
    done = _tool(
        "rifttrust.py", "revoke", *root_args, "--number", "2",
        "--revoke-license", "RS-GONE0001=refund", "-o", str(listed),
    )  # fmt: skip
    assert done.returncode == 0, done.stderr

    nvd = tmp_path / "nvd.json"
    nvd.write_bytes(NVD)
    out = tmp_path / "kms.riftbundle"
    done = _tool(
        "riftbundle.py", "pack", "--version", "2026.12.05", *content_args,
        "--certificate", str(cert), "--nvd", str(nvd), "--valid-days", "30",
        "--revocations", str(listed), "-o", str(out),
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    with bundle.verify(str(out), hierarchy.checker(hierarchy.BUNDLE, at=TODAY)) as vb:
        assert vb.signed_by == content.key_id()
        assert vb.manifest["not_after"] == _day(30)
        assert hierarchy.take_revocations(vb.manifest["trust_revocations"]).licenses == [
            "RS-GONE0001"
        ]

    lic = tmp_path / "acme.riftlicense"
    done = _tool(
        "riftlicense.py", "issue", *content_args, "--certificate", str(cert), "--org", "Acme",
        "--edition", "standard", "--expires", _day(365), "--id", "RS-KMS00001", "-o", str(lic),
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    status, signed_by = service.verify_license(lic.read_bytes(), TODAY, None, taking=True)
    assert status.state is lic_mod.LicenseState.VALID and signed_by == content.key_id()

    # The tools' own verify reads a role key's signature against the root.
    root_pub = str(tmp_path / "root-pub.pem")
    seen = _tool("riftbundle.py", "verify", "--pub", root_pub, str(out))
    assert seen.returncode == 0 and f"signed_by={content.key_id()}" in seen.stdout, seen.stderr
    seen = _tool("riftlicense.py", "verify", "--pub", root_pub, str(lic))
    assert seen.returncode == 0 and "state=valid" in seen.stdout, seen.stderr
    other_pub = str(tmp_path / "content-pub.pem")  # a role key is no root
    assert _tool("riftbundle.py", "verify", "--pub", other_pub, str(out)).returncode == 1

    # The next list starts from the last one and must carry a higher number.
    again = tmp_path / "next.riftrevocations"
    low = _tool(
        "rifttrust.py", "revoke", *root_args, "--number", "2", "--from", str(listed),
        "-o", str(again),
    )  # fmt: skip
    assert low.returncode == 1 and not again.exists()
    done = _tool(
        "rifttrust.py", "revoke", *root_args, "--number", "3", "--from", str(listed),
        "--revoke-key", f"{content.key_id()}=retired", "-o", str(again),
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    taken = hierarchy.take_revocations(again.read_bytes())
    assert taken.keys == [content.key_id()] and hierarchy.license_revoked("RS-GONE0001")


def test_a_signing_program_bound_to_another_key_signs_nothing(tmp_path) -> None:
    _, args = _kms(tmp_path, "root")
    other = signing.LocalSigner.generate()
    (tmp_path / "root-pub.pem").write_bytes(other.public_key_pem())  # not the program's key
    role = tmp_path / "role-pub.pem"
    role.write_bytes(signing.LocalSigner.generate().public_key_pem())
    out = tmp_path / "cert.json"
    done = _tool(
        "rifttrust.py", "certify", *args, "--role-key", str(role), "--roles", "bundle",
        "-o", str(out),
    )  # fmt: skip
    assert done.returncode == 2 and "did not answer with this public key's signature" in done.stderr
    assert not out.exists()
    # Neither key nor program named: the tool says how to name one.
    done = _tool(
        "rifttrust.py", "certify", "--role-key", str(role), "--roles", "bundle", "-o", str(out)
    )
    assert done.returncode == 2 and "--sign-command" in done.stderr
