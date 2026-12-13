"""Signature schemes have identifiers, and which are required is configuration
(docs/adr/0030-crypto-agility.md, roadmap P2-1, matrix row F2).

Every key here is made when the test runs. What the roadmap asks to be shown:

(a) with the default configuration, what was signed before schemes had
    identifiers verifies as it did, and a ``riftsig/2`` envelope holding only
    an Ed25519 signature verifies;
(b) with ``ml-dsa-65`` added in configuration, data signed with both
    verifies, data with one of the two is refused with the reason, and old
    data is refused only because the configuration now asks for more;
(c) a scheme identifier this build does not know is refused;
(d) an ML-DSA signature that was changed is refused;
(e) a role certificate and a revocation work for an ML-DSA key.
"""

import base64
import io
import json
import pathlib
import tarfile
from datetime import UTC, date, datetime, timedelta

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import ed448

from app.config import get_settings
from app.offline import (
    bundle,
    delta,
    hierarchy,
    licensekey,
    packages,
    schemes,
    service,
    signing,
    trust,
    updates,
)
from app.offline import license as lic_mod
from app.rbac import Role
from tests import defpack

TODAY = date.today()
ED, ML = schemes.ED25519, schemes.ML_DSA_65
BOTH = f"{ED},{ML}"
DOC = b'{"a signed":"document"}'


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
    for old in d.iterdir():
        old.unlink()
    for n, s in enumerate(signers):
        (d / f"vendor-{n}.pem").write_bytes(s.public_key_pem())
    monkeypatch.setattr(trust, "BUILT_IN_DIR", str(d))
    hierarchy.forget()


@pytest.fixture
def ed_root(monkeypatch, tmp_path) -> signing.LocalSigner:
    """An installation as every one is today: one Ed25519 vendor key."""
    signer = signing.LocalSigner.generate()
    _built_in(monkeypatch, tmp_path, signer)
    return signer


@pytest.fixture
def roots(monkeypatch, tmp_path) -> dict[str, signing.LocalSigner]:
    """An installation that trusts a vendor key of each scheme."""
    made = {name: signing.LocalSigner.generate(name) for name in (ED, ML)}
    _built_in(monkeypatch, tmp_path, *made.values())
    return made


def _require(monkeypatch, value: str) -> None:
    monkeypatch.setattr(get_settings(), "signature_schemes", value)


def _both(roots: dict[str, signing.LocalSigner]) -> signing.MultiSigner:
    return signing.MultiSigner([roots[ED], roots[ML]])


def _role_key(root: signing.Signer, *roles: str, **kw) -> signing.LocalSigner:
    signer = signing.LocalSigner.generate(root.scheme)
    signer.certificate = hierarchy.issue_certificate(
        root, signer.public_key_pem(), list(roles), **kw
    )
    return signer


def _refused(role: str, data: bytes, signature: bytes, **kw) -> signing.SignatureRefused:
    with pytest.raises(signing.SignatureRefused) as e:
        hierarchy.verify(role, data, signature, **kw)
    return e.value


def _envelope(*entries: dict) -> bytes:
    return json.dumps({"format": "riftsig/2", "signatures": list(entries)}).encode()


def _entry(alg: str, signature: bytes, certificate: dict | None = None) -> dict:
    out: dict = {"alg": alg, "signature": base64.b64encode(signature).decode()}
    if certificate is not None:
        out["certificate"] = certificate
    return out


# ── The registry ─────────────────────────────────────────────────────────────


def test_the_registry_reads_a_keys_scheme_from_the_key() -> None:
    assert schemes.known() == (ED, ML)
    for name in schemes.known():
        signer = signing.LocalSigner.generate(name)
        assert signer.scheme == name
        assert schemes.read_public_key(signer.public_key_pem()) == (name, signer.public_key_pem())
        again = signing.LocalSigner.from_pem(signer.private_key_pem())
        assert again.scheme == name and again.key_id() == signer.key_id()
        signature = signer.sign(DOC)
        assert len(signature) == schemes.get(name).signature_bytes
        assert schemes.verify(signer.public_key_pem(), DOC, signature)
        assert schemes.verify(signer.public_key_pem(), DOC, signature, name)
    with pytest.raises(schemes.UnknownScheme, match="knows: ed25519, ml-dsa-65"):
        schemes.get("rsa-pss")
    with pytest.raises(ValueError, match="not a public key of a scheme"):
        schemes.read_public_key(
            ed448.Ed448PrivateKey.generate()
            .public_key()
            .public_bytes(
                signing.serialization.Encoding.PEM,
                signing.serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )


def test_the_sizes_of_ml_dsa_65_are_those_of_fips_204_table_2() -> None:
    signer = signing.LocalSigner.generate(ML)
    assert len(signer.sign(DOC)) == 3309 == schemes.get(ML).signature_bytes
    raw = signer._key.public_key().public_bytes_raw()
    assert len(raw) == 1952


def test_a_signature_is_checked_only_under_a_key_of_its_own_scheme() -> None:
    ed, ml = signing.LocalSigner.generate(ED), signing.LocalSigner.generate(ML)
    ed_sig, ml_sig = ed.sign(DOC), ml.sign(DOC)
    # The name a signature travels with has to agree with the key.
    assert not schemes.verify(ed.public_key_pem(), DOC, ed_sig, ML)
    assert not schemes.verify(ml.public_key_pem(), DOC, ml_sig, ED)
    # A signature of the other kind, or of the wrong length, is not one.
    assert not schemes.verify(ed.public_key_pem(), DOC, ml_sig)
    assert not schemes.verify(ml.public_key_pem(), DOC, ed_sig)
    assert not schemes.verify(ml.public_key_pem(), DOC, ml_sig[:-1])
    assert not schemes.verify(ml.public_key_pem(), DOC, b"")
    assert not schemes.verify(b"not a key", DOC, ed_sig)
    assert not schemes.verify(ed.public_key_pem(), DOC, ed_sig, "unheard-of")


def test_the_setting_is_read_strictly() -> None:
    assert schemes.parse_required("ed25519") == (ED,)
    assert schemes.parse_required(" ML-DSA-65 , ed25519,ed25519 ") == (ML, ED)
    with pytest.raises(ValueError, match="names no signature scheme"):
        schemes.parse_required(" , ")
    with pytest.raises(ValueError, match="'falcon-512', which is not a signature scheme"):
        schemes.parse_required("ed25519,falcon-512")


def test_a_setting_that_cannot_be_read_stops_the_start_and_refuses_everything(
    monkeypatch, ed_root
) -> None:
    s = get_settings()
    assert s.signature_schemes == "ed25519"  # the default is what every release did
    assert trust.problem(s) is None
    _require(monkeypatch, "ed25519,falcon-512")
    said = trust.problem(s)
    assert said is not None and said.startswith("RS_SIGNATURE_SCHEMES cannot be used")
    assert "falcon-512" in said and "ed25519, ml-dsa-65" in said
    refusal = _refused(hierarchy.BUNDLE, DOC, ed_root.sign(DOC))
    assert refusal.code == "scheme" and "RS_SIGNATURE_SCHEMES cannot be used" in refusal.reason
    _require(monkeypatch, "")
    assert "names no signature scheme" in (trust.problem(s) or "")


def test_a_required_scheme_without_a_trusted_key_is_said(monkeypatch, ed_root) -> None:
    assert trust.scheme_gaps() == []
    _require(monkeypatch, BOTH)
    assert trust.scheme_gaps() == [ML]
    refusal = _refused(hierarchy.BUNDLE, DOC, ed_root.sign(DOC))
    assert refusal.code == "scheme"
    assert "trusts no ml-dsa-65 vendor key" in refusal.reason


# ── The envelope ─────────────────────────────────────────────────────────────


def test_one_ed25519_signature_is_sealed_as_it_always_was() -> None:
    root = signing.LocalSigner.generate()
    assert root.seal(DOC) == root.sign(DOC) and len(root.seal(DOC)) == 64
    role = _role_key(root, hierarchy.BUNDLE)
    sealed = json.loads(role.seal(DOC))
    assert sealed["format"] == "riftsig/1" and set(sealed) == {
        "format",
        "signature",
        "certificate",
    }
    assert signing.open_signature(root.seal(DOC)) == [signing.Part(ED, root.sign(DOC))]
    assert [(p.alg, p.certificate) for p in signing.open_signature(role.seal(DOC))] == [
        (ED, role.certificate)
    ]


def test_another_scheme_or_two_signatures_are_sealed_with_their_names() -> None:
    ed, ml = signing.LocalSigner.generate(ED), signing.LocalSigner.generate(ML)
    alone = json.loads(ml.seal(DOC))
    assert alone["format"] == "riftsig/2"
    assert [e["alg"] for e in alone["signatures"]] == [ML]
    both = signing.MultiSigner([ml, ed])
    sealed = both.seal(DOC)
    assert [p.alg for p in signing.open_signature(sealed)] == [ML, ED]
    # Where one key has to stand for both, it is the Ed25519 one.
    assert both.key_id() == ed.key_id() and both.scheme == ED
    assert both.for_scheme(ML) is ml and both.for_scheme("other") is None
    # Each public key, held alone, finds its own signature in the envelope.
    assert signing.verify_sealed(ed.public_key_pem(), DOC, sealed)
    assert signing.verify_sealed(ml.public_key_pem(), DOC, sealed)
    assert not signing.verify_sealed(ml.public_key_pem(), b"other", sealed)
    with pytest.raises(ValueError, match="One signing key per scheme"):
        signing.MultiSigner([ed, signing.LocalSigner.generate(ED)])


def test_a_json_document_keeps_the_field_older_builds_read() -> None:
    ed, ml = signing.LocalSigner.generate(ED), signing.LocalSigner.generate(ML)
    lic = lic_mod.License("RS-FIELDS01", "Acme Corp", 0, [], "2026-01-01", _day(365))
    old = json.loads(lic_mod.issue(lic, ed))
    assert set(old) == {"payload", "signature", "key_id"}  # as before this change
    dual = json.loads(lic_mod.issue(lic, signing.MultiSigner([ed, ml])))
    assert set(dual) == {"payload", "signature", "key_id", "riftsig"}
    assert dual["key_id"] == ed.key_id()
    # ``signature`` is the Ed25519 one, so a build that reads only it verifies.
    assert signing.verify(
        ed.public_key_pem(), dual["payload"].encode(), base64.b64decode(dual["signature"])
    )
    only_ml = json.loads(lic_mod.issue(lic, ml))
    assert set(only_ml) == {"payload", "key_id", "riftsig"}


def test_the_largest_envelope_fits_the_cap_on_a_sig_file(roots) -> None:
    """Both schemes, each a role key with a certificate for every role and an
    end date: the most a ``.sig`` file holds. The arithmetic is beside
    ``bundle.MAX_SIGNATURE_BYTES``."""
    keys = [
        _role_key(root, *hierarchy.ROLES, not_after=TODAY + timedelta(days=3650))
        for root in roots.values()
    ]
    sealed = signing.MultiSigner(keys).seal(DOC)
    assert 12_000 < len(sealed) <= bundle.MAX_SIGNATURE_BYTES == 14 * 1024
    for key in keys:
        assert len(key.certificate["certificate"]) <= hierarchy.MAX_CERT_BYTES
        assert len(hierarchy._canon(key.certificate)) <= hierarchy.MAX_CERT_FILE_BYTES
    assert hierarchy.verify(hierarchy.BUNDLE, DOC, sealed) == keys[0].key_id()


# ── (a) The default configuration ────────────────────────────────────────────


def test_default_what_was_signed_before_identifiers_verifies_as_before(ed_root) -> None:
    for role in hierarchy.ROLES:
        assert hierarchy.verify(role, DOC, ed_root.sign(DOC)) == ed_root.key_id()
    role_key = _role_key(ed_root, hierarchy.BUNDLE)
    v1 = role_key.seal(DOC)
    assert json.loads(v1)["format"] == "riftsig/1"
    assert hierarchy.verify(hierarchy.BUNDLE, DOC, v1) == role_key.key_id()
    # And the words of a refusal are the ones every release has used.
    stranger = signing.LocalSigner.generate()
    refusal = _refused(hierarchy.BUNDLE, DOC, stranger.sign(DOC))
    assert (refusal.code, refusal.reason) == ("signature", hierarchy.NOT_TRUSTED)
    assert _refused(hierarchy.LICENSE, DOC, v1).code == "role"


def test_default_a_riftsig_2_envelope_with_only_ed25519_verifies(ed_root) -> None:
    by_root = _envelope(_entry(ED, ed_root.sign(DOC)))
    assert hierarchy.verify(hierarchy.BUNDLE, DOC, by_root) == ed_root.key_id()
    role_key = _role_key(ed_root, hierarchy.PACKAGE)
    by_role = _envelope(_entry(ED, role_key.sign(DOC), role_key.certificate))
    accepted = hierarchy.verify_all(hierarchy.PACKAGE, DOC, by_role)
    assert accepted.key_id == role_key.key_id() and accepted.signers == {ED: role_key.key_id()}
    assert _refused(hierarchy.BUNDLE, DOC, by_role).code == "role"
    assert _refused(hierarchy.PACKAGE, b"other", by_role).code == "signature"


def test_default_fixtures_built_the_old_way_import_and_install(
    client, make_user, login, ed_root, tmp_path
) -> None:
    """A v1 bundle with a bare signature, a v2 bundle whose packages a role
    key signed (``riftsig/1``), and a license with nothing but ``signature``."""
    login(make_user(Role.ADMIN))
    r = _post_bundle(client, _v1(tmp_path, "2026.12.01", ed_root))
    assert r.status_code == 201 and r.json()["key_id"] == ed_root.key_id()
    r = _post_license(client, _old_license(ed_root, "RS-TEST", edition="standard"))
    assert r.status_code == 200 and r.json()["state"] == "valid"
    content = _role_key(ed_root, hierarchy.BUNDLE, hierarchy.PACKAGE)
    r = _post_bundle(client, defpack.bundle([_probe_list(content)], signer=content))
    assert r.status_code == 201, r.text
    assert [p["outcome"] for p in r.json()["packages"]] == ["installed"]


def test_default_a_second_signature_is_checked_when_its_key_is_trusted_and_never_counted(
    monkeypatch, tmp_path, roots
) -> None:
    sealed = _both(roots).seal(DOC)
    accepted = hierarchy.verify_all(hierarchy.BUNDLE, DOC, sealed)
    assert accepted.key_id == roots[ED].key_id()
    assert accepted.signers == {ED: roots[ED].key_id(), ML: roots[ML].key_id()}
    # ML-DSA alone does not stand in for the Ed25519 the default asks for.
    refusal = _refused(hierarchy.BUNDLE, DOC, roots[ML].seal(DOC))
    assert refusal.code == "scheme" and "no ed25519 signature" in refusal.reason
    # A signature that is present and can be judged has to hold.
    bad = signing.open_signature(sealed)
    broken = signing.seal([bad[0], signing.Part(ML, bytes(len(bad[1].signature)))])
    refusal = _refused(hierarchy.BUNDLE, DOC, broken)
    assert refusal.code == "signature"
    assert "a ml-dsa-65 signature that does not verify" in refusal.reason
    # Where no key of that scheme is trusted it cannot be judged: passed over.
    _built_in(monkeypatch, tmp_path, roots[ED])
    assert hierarchy.verify_all(hierarchy.BUNDLE, DOC, broken).signers == {ED: roots[ED].key_id()}


# ── (b) A second scheme required in configuration ────────────────────────────


def test_hybrid_data_signed_with_both_verifies(monkeypatch, roots) -> None:
    _require(monkeypatch, BOTH)
    accepted = hierarchy.verify_all(hierarchy.LICENSE, DOC, _both(roots).seal(DOC))
    assert accepted.key_id == roots[ED].key_id()
    assert accepted.signers == {ED: roots[ED].key_id(), ML: roots[ML].key_id()}
    # The order in the envelope does not matter; the order of the setting
    # decides which key stands for the document.
    swapped = signing.MultiSigner([roots[ML], roots[ED]]).seal(DOC)
    assert hierarchy.verify(hierarchy.LICENSE, DOC, swapped) == roots[ED].key_id()
    _require(monkeypatch, f"{ML},{ED}")
    assert hierarchy.verify(hierarchy.LICENSE, DOC, swapped) == roots[ML].key_id()


def test_hybrid_data_with_one_of_the_two_is_refused_with_the_reason(monkeypatch, roots) -> None:
    _require(monkeypatch, BOTH)
    only_ml = _refused(hierarchy.BUNDLE, DOC, roots[ML].seal(DOC))
    assert only_ml.code == "scheme"
    assert f"a valid ml-dsa-65 signature (key {roots[ML].key_id()})" in only_ml.reason
    assert "no ed25519 signature" in only_ml.reason
    only_ed = _refused(hierarchy.BUNDLE, DOC, _envelope(_entry(ED, roots[ED].sign(DOC))))
    assert only_ed.code == "scheme" and "no ml-dsa-65 signature" in only_ed.reason
    assert "RS_SIGNATURE_SCHEMES is ed25519,ml-dsa-65" in only_ed.reason


def test_hybrid_old_data_is_refused_only_because_more_is_now_required(monkeypatch, roots) -> None:
    bare = roots[ED].sign(DOC)
    v1 = _role_key(roots[ED], hierarchy.BUNDLE).seal(DOC)
    assert hierarchy.verify(hierarchy.BUNDLE, DOC, bare) == roots[ED].key_id()
    hierarchy.verify(hierarchy.BUNDLE, DOC, v1)
    _require(monkeypatch, BOTH)
    for old in (bare, v1):
        refusal = _refused(hierarchy.BUNDLE, DOC, old)
        assert refusal.code == "scheme"
        assert "has a valid ed25519 signature" in refusal.reason
        assert (
            "refused only because this installation's configuration now requires more than "
            "it was signed with (RS_SIGNATURE_SCHEMES is ed25519,ml-dsa-65)" in refusal.reason
        )
    # Old data that was never valid is still refused for that, not for the setting.
    forged = _refused(hierarchy.BUNDLE, DOC, signing.LocalSigner.generate().sign(DOC))
    assert forged.code == "signature"
    # Back at the default, the old data verifies again: nothing was lost.
    _require(monkeypatch, ED)
    assert hierarchy.verify(hierarchy.BUNDLE, DOC, bare) == roots[ED].key_id()


def test_hybrid_each_signature_needs_a_key_of_the_right_role(monkeypatch, roots) -> None:
    _require(monkeypatch, BOTH)
    ed_bundles = _role_key(roots[ED], hierarchy.BUNDLE)
    ml_licenses = _role_key(roots[ML], hierarchy.LICENSE)
    ml_bundles = _role_key(roots[ML], hierarchy.BUNDLE)
    good = signing.MultiSigner([ed_bundles, ml_bundles]).seal(DOC)
    assert hierarchy.verify_all(hierarchy.BUNDLE, DOC, good).signers == {
        ED: ed_bundles.key_id(),
        ML: ml_bundles.key_id(),
    }
    mixed = signing.MultiSigner([ed_bundles, ml_licenses]).seal(DOC)
    refusal = _refused(hierarchy.BUNDLE, DOC, mixed)
    assert refusal.code == "role" and ml_licenses.key_id() in refusal.reason


NVD = json.dumps(
    {"vulnerabilities": [{"product": "openssl", "cve": "CVE-2014-0160", "affected": ["1.0.1f"]}]}
).encode()


def _v1(tmp_path, version: str, signer: signing.Signer, **kw) -> bytes:
    src = tmp_path / "nvd.json"
    src.write_bytes(NVD)
    out = tmp_path / f"b-{version}.riftbundle"
    bundle.pack({"nvd_cve": str(src)}, version, signer, str(out), created_at=_day(-1), **kw)
    return out.read_bytes()


def _probe_list(signer: signing.Signer, *entries: str, sequence: int = 1) -> bytes:
    return defpack.package(
        "probe-lists",
        {"dirs.yaml": defpack.probe_list("dir", *(entries or ("/vendor/",)))},
        signer=signer,
        sequence=sequence,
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
    """A license as every release before schemes had identifiers issued one."""
    lic = lic_mod.License(license_id, "Acme Corp", 0, [], "2026-01-01", _day(365), **kw)
    payload = json.dumps(lic.payload(), sort_keys=True, separators=(",", ":"))
    wrapper = {
        "payload": payload,
        "signature": base64.b64encode(signer.sign(payload.encode())).decode(),
        "key_id": signer.key_id(),
    }
    return json.dumps(wrapper, indent=2).encode()


def _license(signer: signing.Signer, license_id: str, **kw) -> bytes:
    lic = lic_mod.License(license_id, "Acme Corp", 0, [], "2026-01-01", _day(365), **kw)
    return lic_mod.issue(lic, signer)


def test_hybrid_bundles_packages_and_licenses_through_the_api(
    client, make_user, login, roots, tmp_path, monkeypatch, db
) -> None:
    login(make_user(Role.ADMIN))
    # Installed while Ed25519 was all that was asked for.
    old_license = _old_license(roots[ED], "RS-TEST", edition="standard")
    assert _post_license(client, old_license).status_code == 200
    assert _post_bundle(client, _v1(tmp_path, "2026.12.01", roots[ED])).status_code == 201

    _require(monkeypatch, BOTH)
    # The installed license stops being valid, and the message says why.
    now = client.get("/api/system/offline").json()["license"]
    assert now["state"] == "invalid"
    assert (
        "refused only because this installation's configuration now requires more"
        in (now["message"])
    )
    # An old bundle and an old license are refused with the same reason.
    refused = _post_bundle(client, _v1(tmp_path, "2026.12.02", roots[ED]))
    assert refused.status_code == 422
    assert "no ml-dsa-65 signature" in refused.json()["detail"]
    assert "RS_SIGNATURE_SCHEMES is ed25519,ml-dsa-65" in refused.json()["detail"]
    again = _post_license(client, old_license)
    assert again.status_code == 422 and "no ml-dsa-65 signature" in again.json()["detail"]

    # Signed with both, each of them is taken.
    both = _both(roots)
    r = _post_license(client, _license(both, "RS-TEST", edition="standard"))
    assert r.status_code == 200 and r.json()["state"] == "valid", r.text
    r = _post_bundle(client, _v1(tmp_path, "2026.12.03", both))
    assert r.status_code == 201 and r.json()["key_id"] == roots[ED].key_id(), r.text
    r = _post_bundle(client, defpack.bundle([_probe_list(both)], signer=both))
    assert r.status_code == 201, r.text
    assert [p["outcome"] for p in r.json()["packages"]] == ["installed"]
    # A bundle signed with both whose package was signed with one: the bundle
    # is read, the package is refused.
    r = _post_bundle(
        client, defpack.bundle([_probe_list(roots[ED], "/x/", sequence=2)], signer=both)
    )
    assert [p["outcome"] for p in r.json()["packages"]] == ["refused"], r.text
    refused_package = r.json()["packages"][0]
    assert refused_package["code"] == "signature"
    assert "no ml-dsa-65 signature" in refused_package["message"]
    status, signed_by = service.verify_license(
        _license(both, "RS-TEST", edition="standard"), TODAY, None
    )
    assert status.state is lic_mod.LicenseState.VALID and signed_by == roots[ED].key_id()


def test_hybrid_a_pasted_license_key_carries_ed25519_only(monkeypatch, roots) -> None:
    """The compact key has room for one 64-byte signature. It still works at
    the default; where a second scheme is required it is refused, with the
    reason, and the license goes as a file."""
    data = _license(_both(roots), "RS-KEYFORM01", edition="standard")
    key = licensekey.encode_license(data)
    status, signed_by = service.verify_license(licensekey.decode_license(key), TODAY, None)
    assert status.state is lic_mod.LicenseState.VALID and signed_by == roots[ED].key_id()
    _require(monkeypatch, BOTH)
    status, _ = service.verify_license(licensekey.decode_license(key), TODAY, None)
    assert status.state is lic_mod.LicenseState.INVALID
    assert "no ml-dsa-65 signature" in status.message
    assert service.verify_license(data, TODAY, None)[0].state is lic_mod.LicenseState.VALID
    with pytest.raises(licensekey.LicenseKeyError, match="no Ed25519 signature"):
        licensekey.encode_license(_license(roots[ML], "RS-KEYFORM02"))


def _catalog(signer: signing.Signer, **wrapper_extra) -> dict:
    body = defpack.canonical(
        {
            "catalog_version": 1,
            "license_id": "RS-CAT01",
            "instance_id": "rsi_" + "0" * 32,
            "issued_at": datetime.now(UTC).isoformat(),
            "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            "packages": [],
            "revoked": [],
        }
    )
    return {
        "payload": body.decode(),
        "key_id": signer.key_id(),
        **signing.wrapper_fields(signer.signatures(body)),
        **wrapper_extra,
    }


def test_hybrid_the_catalog(monkeypatch, roots) -> None:
    args = ("RS-CAT01", "rsi_" + "0" * 32)
    old = _catalog(roots[ED])
    assert set(old) == {"payload", "key_id", "signature"}
    assert updates.read_catalog(old, *args)["catalog_version"] == 1
    dual = _catalog(_both(roots))
    assert updates.read_catalog(dual, *args)["catalog_version"] == 1
    _require(monkeypatch, BOTH)
    assert updates.read_catalog(dual, *args)["catalog_version"] == 1
    with pytest.raises(updates.UpdateError) as e:
        updates.read_catalog(old, *args)
    assert "The catalog has a valid ed25519 signature" in str(e.value)
    assert "RS_SIGNATURE_SCHEMES is ed25519,ml-dsa-65" in str(e.value)
    assert str(e.value).endswith("nothing was installed")
    # A catalog key of each scheme, with its certificate inside the envelope.
    keys = [_role_key(roots[name], hierarchy.CATALOG) for name in (ED, ML)]
    assert updates.read_catalog(_catalog(signing.MultiSigner(keys)), *args)
    content = [_role_key(roots[name], hierarchy.PACKAGE) for name in (ED, ML)]
    with pytest.raises(updates.UpdateError, match="does not verify against a trusted vendor key"):
        updates.read_catalog(_catalog(signing.MultiSigner(content)), *args)


def test_hybrid_a_delta_carries_the_envelope_byte_for_byte(monkeypatch, roots, tmp_path) -> None:
    """A delta holds the target's ``manifest.sig`` as it is: the largest
    envelope there is passes the delta's own cap and is held to the same rule."""
    _require(monkeypatch, BOTH)
    keys = [_role_key(roots[name], hierarchy.PACKAGE) for name in (ED, ML)]
    both = signing.MultiSigner(keys)
    base = _probe_list(both, "/a/")
    target = _probe_list(both, "/a/", "/b/", sequence=2)
    with tarfile.open(fileobj=io.BytesIO(target), mode="r:gz") as tar:
        body = tar.extractfile("manifest.json").read()
        sealed = tar.extractfile("manifest.sig").read()
    assert len(sealed) > 12_000
    assert packages.manifest_signed(body, sealed)
    base_dir = tmp_path / "base"
    (base_dir / "content").mkdir(parents=True)
    (base_dir / "content" / "dirs.yaml").write_bytes(defpack._package_files(base)["dirs.yaml"])
    path = tmp_path / "d.riftdelta"
    path.write_bytes(defpack.delta(base, target))
    dest = tmp_path / "rebuilt"
    manifest = delta.apply_file(
        str(path), str(base_dir / "content"), str(dest), signed=packages.manifest_signed
    )
    assert manifest["sequence"] == 2 and (dest / "manifest.sig").read_bytes() == sealed
    packages.preverify(str(dest))
    # The same delta of a target signed with Ed25519 alone is refused first.
    old_target = _probe_list(keys[0], "/a/", "/b/", sequence=2)
    path.write_bytes(defpack.delta(base, old_target))
    with pytest.raises(delta.DeltaError, match="not signed by a trusted key"):
        delta.apply_file(
            str(path),
            str(base_dir / "content"),
            str(tmp_path / "rebuilt2"),
            signed=packages.manifest_signed,
        )


def test_a_scheme_added_to_the_registry_needs_no_change_in_a_reader(
    monkeypatch, tmp_path, ed_root
) -> None:
    """The roadmap's proof in its own words: a test scheme, added in
    configuration, verifies new data while old data still verifies. Ed448 is
    a scheme the library has and this product does not register."""
    monkeypatch.setitem(
        schemes._REGISTRY,
        "ed448",
        schemes.Scheme(
            id="ed448",
            title="Ed448 (RFC 8032)",
            public_key_type=ed448.Ed448PublicKey,
            private_key_type=ed448.Ed448PrivateKey,
            signature_bytes=114,
            generate=ed448.Ed448PrivateKey.generate,
            verify=schemes._library_verify,
        ),
    )
    schemes._loaded.cache_clear()
    try:
        test_root = signing.LocalSigner.generate("ed448")
        assert test_root.scheme == "ed448"
        _built_in(monkeypatch, tmp_path, ed_root, test_root)
        old = ed_root.sign(DOC)
        new = signing.MultiSigner([ed_root, test_root]).seal(DOC)
        assert hierarchy.verify(hierarchy.BUNDLE, DOC, old) == ed_root.key_id()
        assert hierarchy.verify_all(hierarchy.BUNDLE, DOC, new).signers == {
            ED: ed_root.key_id(),
            "ed448": test_root.key_id(),
        }
        _require(monkeypatch, "ed25519,ed448")
        assert hierarchy.verify(hierarchy.BUNDLE, DOC, new) == ed_root.key_id()
        assert "no ed448 signature" in _refused(hierarchy.BUNDLE, DOC, old).reason
        role = _role_key(test_root, hierarchy.LICENSE)
        lic = _license(signing.MultiSigner([ed_root, role]), "RS-TESTSCHEME")
        assert service.verify_license(lic, TODAY, None)[0].state is lic_mod.LicenseState.VALID
    finally:
        schemes._loaded.cache_clear()


# ── (c) A scheme this build does not know ────────────────────────────────────


def test_an_unknown_scheme_identifier_is_refused(ed_root) -> None:
    good = _entry(ED, ed_root.sign(DOC))
    unknown = _envelope(good, _entry("slh-dsa-sha2-128s", b"\x01" * 7856))
    refusal = _refused(hierarchy.BUNDLE, DOC, unknown)
    assert refusal.code == "scheme"
    assert "a scheme this RiftScope does not know (slh-dsa-sha2-128s)" in refusal.reason
    assert "it knows ed25519, ml-dsa-65" in refusal.reason and "Upgrade" in refusal.reason
    # Alone, too; and the valid Ed25519 signature beside it did not save it.
    assert _refused(hierarchy.BUNDLE, DOC, _envelope(_entry("x25519", b"k"))).code == "scheme"
    assert hierarchy.verify(hierarchy.BUNDLE, DOC, _envelope(good)) == ed_root.key_id()


def test_an_envelope_that_cannot_be_read_is_refused(ed_root) -> None:
    good = _entry(ED, ed_root.sign(DOC))
    newer = json.dumps({"format": "riftsig/3", "signatures": [good]}).encode()
    assert "newer form (riftsig/3)" in _refused(hierarchy.BUNDLE, DOC, newer).reason
    twice = _refused(hierarchy.BUNDLE, DOC, _envelope(good, good))
    assert twice.code == "signature" and "more than one ed25519 signature" in twice.reason
    for broken in (
        _envelope(),
        _envelope(*[_entry(f"s{n}", b"x") for n in range(signing.MAX_SIGNATURES + 1)]),
        _envelope({"alg": ED}),
        _envelope({"alg": 7, "signature": good["signature"]}),
        _envelope({"alg": ED, "signature": "not base64!"}),
        _envelope("ed25519"),
        b'{"format":"riftsig/2","signatures":"all of them"}',
        b'{"format":"other"}',
        b"{not json",
    ):
        refusal = _refused(hierarchy.BUNDLE, DOC, broken)
        assert (refusal.code, refusal.reason) == ("signature", signing.UNREADABLE), broken


def test_an_unknown_scheme_in_a_license_a_catalog_and_a_bundle(
    client, make_user, login, ed_root, tmp_path
) -> None:
    login(make_user(Role.ADMIN))
    lic = json.loads(_old_license(ed_root, "RS-UNKNOWN01", edition="standard"))
    lic["riftsig"] = {
        "format": "riftsig/2",
        "signatures": [
            _entry(ED, base64.b64decode(lic["signature"])),
            _entry("falcon-512", b"\x00" * 666),
        ],
    }
    r = _post_license(client, json.dumps(lic).encode())
    assert r.status_code == 422
    assert (
        "This license carries a signature of a scheme this RiftScope does not know"
        in (r.json()["detail"])
    )
    catalog = _catalog(ed_root)
    catalog["riftsig"] = lic["riftsig"]
    with pytest.raises(updates.UpdateError, match="does not know .falcon-512."):
        updates.read_catalog(catalog, "RS-CAT01", "rsi_" + "0" * 32)
    # A bundle whose .sig names one.
    data = _v1(tmp_path, "2026.12.01", ed_root)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        members = [(m.name, tar.extractfile(m).read()) for m in tar.getmembers() if m.isreg()]
    sig = _envelope(_entry(ED, members[1][1]), _entry("falcon-512", b"\x00" * 666))
    r = _post_bundle(client, defpack.targz([members[0], ("manifest.sig", sig), *members[2:]]))
    assert r.status_code == 422 and "does not know (falcon-512)" in r.json()["detail"]


# ── (d) An ML-DSA signature that was changed ─────────────────────────────────


def test_a_tampered_ml_dsa_signature_is_refused(monkeypatch, roots) -> None:
    _require(monkeypatch, BOTH)
    ed_part, ml_part = signing.open_signature(_both(roots).seal(DOC))
    assert hierarchy.verify(hierarchy.BUNDLE, DOC, signing.seal([ed_part, ml_part]))

    def refused_with(signature: bytes) -> signing.SignatureRefused:
        return _refused(hierarchy.BUNDLE, DOC, signing.seal([ed_part, signing.Part(ML, signature)]))

    for at in (0, 1654, 3308):  # the first byte, the middle, the last
        changed = bytearray(ml_part.signature)
        changed[at] ^= 0x01
        refusal = refused_with(bytes(changed))
        assert refusal.code == "signature"
        assert "a ml-dsa-65 signature that does not verify" in refusal.reason
    assert refused_with(ml_part.signature[:-1]).code == "signature"  # cut short
    assert refused_with(ml_part.signature + b"\x00").code == "signature"  # padded
    assert refused_with(roots[ML].sign(b"another document")).code == "signature"
    assert refused_with(signing.LocalSigner.generate(ML).sign(DOC)).code == "signature"
    # The document changed under a signature that is itself untouched.
    whole = signing.seal([ed_part, ml_part])
    assert _refused(hierarchy.BUNDLE, DOC + b" ", whole).code == "signature"
    # A signature under the other scheme's name is not that scheme's.
    swapped = _envelope(_entry(ED, ml_part.signature), _entry(ML, ed_part.signature))
    assert _refused(hierarchy.BUNDLE, DOC, swapped).code == "signature"


def test_a_tampered_ml_dsa_signature_in_a_bundle_and_a_license(
    client, make_user, login, roots, tmp_path, monkeypatch
) -> None:
    login(make_user(Role.ADMIN))
    _require(monkeypatch, BOTH)
    both = _both(roots)
    lic = json.loads(_license(both, "RS-TAMPER01", edition="standard"))
    entry = next(e for e in lic["riftsig"]["signatures"] if e["alg"] == ML)
    raw = bytearray(base64.b64decode(entry["signature"]))
    raw[100] ^= 0xFF
    entry["signature"] = base64.b64encode(bytes(raw)).decode()
    r = _post_license(client, json.dumps(lic).encode())
    assert r.status_code == 422 and "does not verify" in r.json()["detail"]
    data = _v1(tmp_path, "2026.12.01", both)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        members = [(m.name, tar.extractfile(m).read()) for m in tar.getmembers() if m.isreg()]
    env = json.loads(members[1][1])
    ml_entry = next(e for e in env["signatures"] if e["alg"] == ML)
    raw = bytearray(base64.b64decode(ml_entry["signature"]))
    raw[-1] ^= 0x80
    ml_entry["signature"] = base64.b64encode(bytes(raw)).decode()
    changed = defpack.targz([members[0], ("manifest.sig", json.dumps(env).encode()), *members[2:]])
    r = _post_bundle(client, changed)
    assert r.status_code == 422 and "ml-dsa-65 signature that does not verify" in r.json()["detail"]
    assert _post_bundle(client, data).status_code == 201


# ── (e) A role certificate and a revocation, for an ML-DSA key ───────────────


def test_an_ml_dsa_root_endorses_an_ml_dsa_role_key(monkeypatch, roots) -> None:
    _require(monkeypatch, ML)
    content = _role_key(roots[ML], hierarchy.BUNDLE, hierarchy.PACKAGE)
    assert content.scheme == ML and content.certificate["alg"] == ML
    sealed = content.seal(DOC)
    assert json.loads(sealed)["format"] == "riftsig/2"
    assert hierarchy.verify(hierarchy.BUNDLE, DOC, sealed) == content.key_id()
    assert hierarchy.verify(hierarchy.PACKAGE, DOC, sealed) == content.key_id()
    refusal = _refused(hierarchy.LICENSE, DOC, sealed)
    assert refusal.code == "role" and "not for license" in refusal.reason
    # The certificate, seen once, is kept: a signature that travels without it
    # still finds its key, and the role still binds.
    known = hierarchy.state().role_keys[content.key_id()]
    assert known.scheme == ML and known.root_key_id == roots[ML].key_id()
    without = _envelope(_entry(ML, content.sign(DOC)))
    assert hierarchy.verify(hierarchy.BUNDLE, DOC, without) == content.key_id()
    assert _refused(hierarchy.LICENSE, DOC, without).code == "role"
    # A certificate past its end takes nothing new.
    ended = _role_key(
        roots[ML],
        hierarchy.BUNDLE,
        issued_at=TODAY - timedelta(days=30),
        not_after=TODAY - timedelta(days=1),
    )
    assert _refused(hierarchy.BUNDLE, DOC, ended.seal(DOC), at=TODAY).code == "certificate"


def test_a_certificate_is_altered_or_forged_for_an_ml_dsa_key(monkeypatch, roots) -> None:
    _require(monkeypatch, ML)
    content = _role_key(roots[ML], hierarchy.BUNDLE)
    body = json.loads(content.certificate["certificate"])
    body["roles"] = [hierarchy.BUNDLE, hierarchy.LICENSE]
    widened = signing.LocalSigner(content._key)
    widened.certificate = {**content.certificate, "certificate": json.dumps(body)}
    assert _refused(hierarchy.LICENSE, DOC, widened.seal(DOC)).code == "certificate"
    stranger = _role_key(signing.LocalSigner.generate(ML), hierarchy.BUNDLE)
    assert _refused(hierarchy.BUNDLE, DOC, stranger.seal(DOC)).code == "certificate"
    # A role key certifies nobody.
    below = signing.LocalSigner.generate(ML)
    below.certificate = hierarchy.issue_certificate(
        content, below.public_key_pem(), [hierarchy.BUNDLE]
    )
    assert _refused(hierarchy.BUNDLE, DOC, below.seal(DOC)).code == "certificate"
    # A scheme the certificate names and this build does not know.
    odd = signing.LocalSigner(content._key)
    odd.certificate = {**content.certificate, "alg": "ml-dsa-99"}
    assert _refused(hierarchy.BUNDLE, DOC, odd.seal(DOC)).code == "scheme"


def test_a_root_endorses_keys_of_its_own_scheme_only(roots) -> None:
    ml_key = signing.LocalSigner.generate(ML)
    # The vendor's side refuses to make such a certificate.
    with pytest.raises(ValueError, match="A root endorses keys of its own scheme"):
        hierarchy.issue_certificate(roots[ED], ml_key.public_key_pem(), [hierarchy.BUNDLE])
    # Both roots given: the one of the key's scheme signs.
    cert = hierarchy.issue_certificate(_both(roots), ml_key.public_key_pem(), [hierarchy.BUNDLE])
    assert cert["key_id"] == roots[ML].key_id() and cert["alg"] == ML
    # Made by hand all the same (an Ed25519 root's signature over a
    # certificate for an ML-DSA key), it is refused by the reader, under
    # either name for the signature.
    text = cert["certificate"]
    crossed = {
        "certificate": text,
        "signature": base64.b64encode(
            roots[ED].sign(hierarchy._signed_bytes(hierarchy.CERT_FORMAT, text.encode()))
        ).decode(),
        "key_id": roots[ED].key_id(),
    }
    ml_key.certificate = crossed
    refusal = _refused(hierarchy.BUNDLE, DOC, ml_key.seal(DOC))
    assert refusal.code == "certificate"
    assert "a ed25519 vendor key endorses a ml-dsa-65 key" in refusal.reason
    assert "of its own scheme only" in refusal.reason
    ml_key.certificate = {**crossed, "alg": ML}
    assert _refused(hierarchy.BUNDLE, DOC, ml_key.seal(DOC)).code == "certificate"


def test_a_revocation_works_for_an_ml_dsa_key(monkeypatch, roots) -> None:
    _require(monkeypatch, ML)
    content = _role_key(roots[ML], hierarchy.BUNDLE)
    sealed = content.seal(DOC)
    assert hierarchy.verify(hierarchy.BUNDLE, DOC, sealed) == content.key_id()
    raw = hierarchy.issue_revocations(roots[ML], 1, keys={content.key_id(): "server compromised"})
    wrapper = json.loads(raw)
    assert set(wrapper) == {"list", "key_id", "riftsig"}  # no Ed25519 ``signature`` to give
    taken = hierarchy.take_revocations(raw)
    assert taken.keys == [content.key_id()] and taken.signed_by == roots[ML].key_id()
    refusal = _refused(hierarchy.BUNDLE, DOC, sealed)
    assert refusal.code == "revoked" and "server compromised" in refusal.reason
    # It is kept and read again after a restart.
    hierarchy.forget()
    assert hierarchy.key_revoked(content.key_id()) is not None
    # A list a role key signed revokes nothing, and neither does a changed one.
    other = _role_key(roots[ML], hierarchy.BUNDLE)
    with pytest.raises(hierarchy.RevocationListError, match="Only a root key revokes"):
        hierarchy.take_revocations(hierarchy.issue_revocations(other, 2, keys={"0" * 16: "x"}))
    changed = json.loads(raw)
    changed["list"] = changed["list"].replace("server compromised", "nothing happened")
    with pytest.raises(hierarchy.RevocationListError):
        hierarchy.take_revocations(changed)


def test_an_ml_dsa_root_can_be_revoked_and_what_it_endorsed_falls(monkeypatch, tmp_path) -> None:
    first, second = signing.LocalSigner.generate(ML), signing.LocalSigner.generate(ML)
    _built_in(monkeypatch, tmp_path, first, second)
    _require(monkeypatch, ML)
    content = _role_key(first, hierarchy.BUNDLE)
    assert hierarchy.verify(hierarchy.BUNDLE, DOC, content.seal(DOC))
    hierarchy.take_revocations(
        hierarchy.issue_revocations(second, 1, keys={first.key_id(): "lost"})
    )
    assert _refused(hierarchy.BUNDLE, DOC, first.seal(DOC)).code == "revoked"
    assert _refused(hierarchy.BUNDLE, DOC, content.seal(DOC)).code == "revoked"
    assert hierarchy.verify(hierarchy.BUNDLE, DOC, second.seal(DOC)) == second.key_id()
    # A revoked root revokes nothing afterwards.
    with pytest.raises(hierarchy.RevocationListError, match="which the vendor revoked"):
        hierarchy.take_revocations(
            hierarchy.issue_revocations(first, 2, keys={second.key_id(): "revenge"})
        )


def test_hybrid_a_list_needs_a_root_of_each_required_scheme(monkeypatch, roots) -> None:
    _require(monkeypatch, BOTH)
    victim = _role_key(roots[ED], hierarchy.BUNDLE)
    by_one = hierarchy.issue_revocations(roots[ED], 1, keys={victim.key_id(): "by one root"})
    with pytest.raises(hierarchy.RevocationListError) as e:
        hierarchy.take_revocations(by_one)
    assert "no ml-dsa-65 signature" in str(e.value)
    assert "RS_SIGNATURE_SCHEMES is ed25519,ml-dsa-65" in str(e.value)
    assert hierarchy.state().sequence == 0
    by_both = hierarchy.issue_revocations(_both(roots), 1, keys={victim.key_id(): "by both"})
    wrapper = json.loads(by_both)
    assert set(wrapper) == {"list", "key_id", "signature", "riftsig"}
    taken = hierarchy.take_revocations(by_both)
    assert taken.keys == [victim.key_id()] and taken.signed_by == roots[ED].key_id()
    # One of the two signatures changed: not a list the vendor made.
    wrapper = json.loads(
        hierarchy.issue_revocations(_both(roots), 2, keys={"1" * 16: "second list"})
    )
    ml_entry = next(e for e in wrapper["riftsig"]["signatures"] if e["alg"] == ML)
    raw = bytearray(base64.b64decode(ml_entry["signature"]))
    raw[7] ^= 0x10
    ml_entry["signature"] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(hierarchy.RevocationListError, match="not signed by a vendor key"):
        hierarchy.take_revocations(wrapper)
    # A scheme the list names and this build does not know.
    wrapper["riftsig"]["signatures"].append(_entry("falcon-512", b"\x00" * 666))
    with pytest.raises(hierarchy.RevocationListError, match="does not know .falcon-512."):
        hierarchy.take_revocations(wrapper)


def test_requiring_more_later_does_not_give_back_what_a_list_took_away(monkeypatch, roots) -> None:
    """A list taken while Ed25519 was all that was asked for is signed with
    Ed25519 alone. Tightening the setting must not un-revoke what it revoked:
    a kept list is read with one root's signature, whatever the setting."""
    ed_key = _role_key(roots[ED], hierarchy.BUNDLE)
    ml_key = _role_key(roots[ML], hierarchy.BUNDLE)
    hierarchy.take_revocations(
        hierarchy.issue_revocations(
            roots[ED], 1, keys={ed_key.key_id(): "stolen"}, licenses={"RS-GONE01": "refunded"}
        )
    )
    _require(monkeypatch, BOTH)
    hierarchy.forget()
    assert hierarchy.key_revoked(ed_key.key_id()) is not None
    assert hierarchy.license_revoked("RS-GONE01") is not None
    refusal = _refused(hierarchy.BUNDLE, DOC, signing.MultiSigner([ed_key, ml_key]).seal(DOC))
    assert refusal.code == "revoked" and "stolen" in refusal.reason


def test_the_status_command_names_schemes(roots, monkeypatch, tmp_path, capsys) -> None:
    assert hierarchy.main(["status"]) == 0
    out = capsys.readouterr().out
    assert f"root {roots[ML].key_id()} (built_in, ml-dsa-65)" in out
    assert f"root {roots[ED].key_id()} (built_in, ed25519)" in out
    assert "signatures required: ed25519" in out
    _built_in(monkeypatch, tmp_path, roots[ED])
    _require(monkeypatch, BOTH)
    assert hierarchy.main(["status"]) == 0
    assert "no trusted vendor key is of the required scheme ml-dsa-65" in capsys.readouterr().out


def test_the_status_route_says_which_schemes_are_required_and_each_keys_scheme(
    client, make_user, login, roots, monkeypatch, tmp_path
) -> None:
    login(make_user(Role.ADMIN))
    content = _role_key(roots[ML], hierarchy.BUNDLE)
    # Seen with something it signed, the certificate is kept.
    hierarchy.verify(hierarchy.BUNDLE, DOC, signing.MultiSigner([roots[ED], content]).seal(DOC))
    status = client.get("/api/system/offline").json()
    assert status["signature_schemes"] == [ED]
    assert status["signature_schemes_without_key"] == []
    assert {k["key_id"]: k["scheme"] for k in status["vendor_keys"]} == {
        roots[ED].key_id(): ED,
        roots[ML].key_id(): ML,
    }
    assert [(k["key_id"], k["scheme"]) for k in status["role_keys"]] == [(content.key_id(), ML)]
    _built_in(monkeypatch, tmp_path, roots[ED])
    _require(monkeypatch, BOTH)
    status = client.get("/api/system/offline").json()
    assert status["signature_schemes"] == [ED, ML]
    assert status["signature_schemes_without_key"] == [ML]


def test_the_setting_reaches_every_service_that_is_given_the_vendor_key() -> None:
    """A service that verifies with ``RS_VENDOR_PUBLIC_KEY`` and never hears
    of ``RS_SIGNATURE_SCHEMES`` would go on asking for Ed25519 alone."""
    root = pathlib.Path(__file__).resolve().parents[2]
    for path in ("compose.yaml", "deploy/docker-compose.coolify.yml"):
        services = yaml.safe_load((root / path).read_text())["services"]
        given = [
            n for n, s in services.items() if "RS_VENDOR_PUBLIC_KEY" in s.get("environment", {})
        ]
        assert given, path
        for name in given:
            value = str(services[name]["environment"].get("RS_SIGNATURE_SCHEMES"))
            assert "${RS_SIGNATURE_SCHEMES:-ed25519}" in value, f"{path}: {name}"
    assert "\nRS_SIGNATURE_SCHEMES=ed25519\n" in (root / ".env.example").read_text()
    assert "RS_SIGNATURE_SCHEMES" in (root / "deploy" / "offline.env.example").read_text()
    assert "`RS_SIGNATURE_SCHEMES`" in (root / "deploy" / "README.md").read_text()
    from app.config import Settings

    assert Settings.model_fields["signature_schemes"].default == "ed25519"
