"""The vendor's tools sign with either scheme, and with both at once
(api/tools/signers.py, riftbundle.py, riftlicense.py, rifttrust.py;
docs/adr/0030-crypto-agility.md).

Each tool is run as the vendor runs it, in a process of its own, and what it
wrote is then read the way an installation reads it. Every key is made when
the test runs.
"""

import json
import os
import subprocess
import sys
from datetime import date, timedelta

import pytest

from app.config import get_settings
from app.offline import bundle, hierarchy, licensekey, schemes, service, signing, trust
from app.offline import license as lic_mod

API_DIR = os.path.join(os.path.dirname(__file__), "..")
TODAY = date.today()
ED, ML = schemes.ED25519, schemes.ML_DSA_65
BOTH = f"{ED},{ML}"
NVD = json.dumps(
    {"vulnerabilities": [{"product": "openssl", "cve": "CVE-2014-0160", "affected": ["1.0.1f"]}]}
).encode()

# Stands in for a KMS or an HSM: it holds the key, and answers with the bare
# signature of what it is given. 64 bytes for Ed25519, 3,309 for ML-DSA-65.
SIGNING_PROGRAM = """
import sys
from cryptography.hazmat.primitives import serialization
key = serialization.load_pem_private_key(open(sys.argv[1], "rb").read(), None)
sys.stdout.buffer.write(key.sign(sys.stdin.buffer.read()))
"""


def _day(offset: int) -> str:
    return (TODAY + timedelta(days=offset)).isoformat()


def _tool(name: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603 - this repository's own tool, with the test's arguments
        [sys.executable, os.path.join(API_DIR, "tools", name), *args],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


@pytest.fixture(autouse=True)
def _data_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path / "offline"))
    hierarchy.forget()
    yield
    hierarchy.forget()


def _trust(monkeypatch, tmp_path, *public_pems: bytes) -> None:
    d = tmp_path / "vendor-keys"
    d.mkdir(exist_ok=True)
    for old in d.iterdir():
        old.unlink()
    for n, pem in enumerate(public_pems):
        (d / f"vendor-{n}.pem").write_bytes(pem)
    monkeypatch.setattr(trust, "BUILT_IN_DIR", str(d))
    hierarchy.forget()


def _require(monkeypatch, value: str) -> None:
    monkeypatch.setattr(get_settings(), "signature_schemes", value)


def _kms(tmp_path, name: str, scheme: str) -> tuple[signing.LocalSigner, list[str]]:
    signer = signing.LocalSigner.generate(scheme)
    vault = tmp_path / f"{name}-vault"
    vault.mkdir()
    (vault / "private.pem").write_bytes(signer.private_key_pem())
    program = tmp_path / "sign.py"
    program.write_text(SIGNING_PROGRAM)
    public = tmp_path / f"{name}-pub.pem"
    public.write_bytes(signer.public_key_pem())
    command = f"{sys.executable} {program} {vault / 'private.pem'}"
    return signer, ["--sign-command", command, "--public-key", str(public)]


def _id(path) -> str:
    return signing.key_id(schemes.read_public_key(path.read_bytes())[1])


def test_keygen_makes_a_key_of_either_scheme_and_pack_signs_with_both(
    monkeypatch, tmp_path
) -> None:
    keys = tmp_path / "keys"
    made = _tool("riftbundle.py", "keygen", "--out-dir", str(keys))
    assert made.returncode == 0 and "scheme=ed25519" in made.stdout, made.stderr
    made = _tool("riftbundle.py", "keygen", "--scheme", ML, "--out-dir", str(keys))
    assert made.returncode == 0 and "scheme=ml-dsa-65" in made.stdout, made.stderr
    ed_priv, ed_pub = keys / "vendor-private.pem", keys / "vendor-public.pem"
    ml_priv, ml_pub = keys / "vendor-ml-dsa-65-private.pem", keys / "vendor-ml-dsa-65-public.pem"
    assert schemes.scheme_of(ed_pub.read_bytes()) == ED
    assert schemes.scheme_of(ml_pub.read_bytes()) == ML
    assert os.stat(ml_priv).st_mode & 0o777 == 0o600
    unknown = _tool("riftbundle.py", "keygen", "--scheme", "rsa-pss", "--out-dir", str(keys))
    assert unknown.returncode == 2 and "invalid choice" in unknown.stderr

    nvd = tmp_path / "nvd.json"
    nvd.write_bytes(NVD)
    out = tmp_path / "both.riftbundle"
    done = _tool(
        "riftbundle.py", "pack", "--version", "2026.12.12", "--key", str(ed_priv),
        "--key", str(ml_priv), "--nvd", str(nvd), "--valid-days", "30", "-o", str(out),
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert f"key_id={ED}:{_id(ed_pub)},{ML}:{_id(ml_pub)}" in done.stdout

    # An installation that requires both takes it; so does one as every
    # installation is today, which checks the second signature because it
    # trusts a key of that scheme.
    _trust(monkeypatch, tmp_path, ed_pub.read_bytes(), ml_pub.read_bytes())
    for setting in (BOTH, ED):
        _require(monkeypatch, setting)
        with bundle.verify(str(out), hierarchy.checker(hierarchy.BUNDLE, at=TODAY)) as vb:
            assert vb.signed_by == _id(ed_pub)

    # The tool's own verify: every signature against the keys given.
    both_pubs = tmp_path / "both-pubs.pem"
    both_pubs.write_bytes(ed_pub.read_bytes() + ml_pub.read_bytes())
    seen = _tool(
        "riftbundle.py", "verify", "--pub", str(both_pubs), "--schemes", BOTH, str(out)
    )  # fmt: skip
    assert seen.returncode == 0, seen.stderr
    assert f"signatures={ED}:{_id(ed_pub)},{ML}:{_id(ml_pub)}" in seen.stdout
    seen = _tool("riftbundle.py", "verify", "--pub", str(ed_pub), str(out))
    assert seen.returncode == 1 and "--pub holds no ml-dsa-65 key" in seen.stderr

    # One signed the way every bundle has been: fine by itself, and said to
    # fall short of what an installation that requires both would ask.
    old = tmp_path / "old.riftbundle"
    done = _tool(
        "riftbundle.py", "pack", "--version", "2026.12.12", "--key", str(ed_priv),
        "--nvd", str(nvd), "-o", str(old),
    )  # fmt: skip
    assert done.returncode == 0 and f"key_id={_id(ed_pub)} " in done.stdout, done.stderr
    assert _tool("riftbundle.py", "verify", "--pub", str(both_pubs), str(old)).returncode == 0
    short = _tool(
        "riftbundle.py", "verify", "--pub", str(both_pubs), "--schemes", BOTH, str(old)
    )  # fmt: skip
    assert short.returncode == 1 and "has no ml-dsa-65 signature" in short.stderr
    bad = _tool(
        "riftbundle.py", "verify", "--pub", str(both_pubs), "--schemes", "ed25519,sha1", str(old)
    )  # fmt: skip
    assert bad.returncode == 2 and "--schemes cannot be used" in bad.stderr

    # An ML-DSA-65 key alone signs too, and the file says which scheme.
    alone = tmp_path / "ml.riftbundle"
    done = _tool(
        "riftbundle.py", "pack", "--version", "2026.12.12", "--key", str(ml_priv),
        "--nvd", str(nvd), "-o", str(alone),
    )  # fmt: skip
    assert done.returncode == 0 and f"key_id={ML}:{_id(ml_pub)}" in done.stdout, done.stderr
    _require(monkeypatch, ML)
    with bundle.verify(str(alone), hierarchy.checker(hierarchy.BUNDLE, at=TODAY)) as vb:
        assert vb.signed_by == _id(ml_pub)

    # Two keys of one scheme are not two signatures.
    twice = _tool(
        "riftbundle.py", "pack", "--version", "2026.12.12", "--key", str(ed_priv),
        "--key", str(ed_priv), "--nvd", str(nvd), "-o", str(tmp_path / "x.riftbundle"),
    )  # fmt: skip
    assert twice.returncode == 2 and "One signing key per scheme" in twice.stderr


def test_roots_of_both_schemes_behind_a_program_certify_revoke_and_license(
    monkeypatch, tmp_path
) -> None:
    ed_root, ed_root_args = _kms(tmp_path, "ed-root", ED)
    ml_root, ml_root_args = _kms(tmp_path, "ml-root", ML)
    ed_role, ed_role_args = _kms(tmp_path, "ed-role", ED)
    ml_role, ml_role_args = _kms(tmp_path, "ml-role", ML)
    _trust(monkeypatch, tmp_path, ed_root.public_key_pem(), ml_root.public_key_pem())
    _require(monkeypatch, BOTH)
    roots_pub = tmp_path / "roots.pem"
    roots_pub.write_bytes(ed_root.public_key_pem() + ml_root.public_key_pem())

    # Given a root of each scheme, certify signs with the one of the role
    # key's scheme, and the certificate names that scheme.
    certs = {}
    for name, role in ((ED, ed_role), (ML, ml_role)):
        certs[name] = tmp_path / f"{name}-cert.json"
        done = _tool(
            "rifttrust.py", "certify", *ed_root_args, *ml_root_args,
            "--role-key", str(tmp_path / f"{name[:2]}-role-pub.pem"),
            "--roles", "bundle,license", "--not-after", _day(365), "-o", str(certs[name]),
        )  # fmt: skip
        assert done.returncode == 0, done.stderr
        assert role.key_id() in done.stdout and f"({name})" in done.stdout
        shown = _tool("rifttrust.py", "show", "--pub", str(roots_pub), str(certs[name]))
        assert shown.returncode == 0 and role.key_id() in shown.stdout, shown.stderr
    assert "alg" not in json.loads(certs[ED].read_text())
    assert json.loads(certs[ML].read_text())["alg"] == ML
    # A root of one scheme does not endorse a key of the other.
    crossed = _tool(
        "rifttrust.py", "certify", *ed_root_args,
        "--role-key", str(tmp_path / "ml-role-pub.pem"),
        "--roles", "bundle", "-o", str(tmp_path / "crossed.json"),
    )  # fmt: skip
    assert crossed.returncode == 1 and "endorses keys of its own scheme" in crossed.stderr
    assert not (tmp_path / "crossed.json").exists()

    # A license signed by both role keys; the certificates in the other
    # order, each going to the key it names.
    lic = tmp_path / "acme.riftlicense"
    done = _tool(
        "riftlicense.py", "issue", *ed_role_args, *ml_role_args,
        "--certificate", str(certs[ML]), "--certificate", str(certs[ED]),
        "--org", "Acme", "--edition", "standard", "--expires", _day(365),
        "--id", "RS-BOTH0001", "-o", str(lic),
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    wrapper = json.loads(lic.read_bytes())
    assert [e["alg"] for e in wrapper["riftsig"]["signatures"]] == [ED, ML]
    assert all("certificate" in e for e in wrapper["riftsig"]["signatures"])
    status, signed_by = service.verify_license(lic.read_bytes(), TODAY, None, taking=True)
    assert status.state is lic_mod.LicenseState.VALID and signed_by == ed_role.key_id()
    seen = _tool(
        "riftlicense.py", "verify", "--pub", str(roots_pub), "--schemes", BOTH, str(lic)
    )  # fmt: skip
    assert seen.returncode == 0 and "state=valid" in seen.stdout, seen.stderr
    assert f"signatures={ED}:{ed_role.key_id()},{ML}:{ml_role.key_id()}" in seen.stdout
    # A certificate for a key that is not signing is refused, not dropped.
    stray = _tool(
        "riftlicense.py", "issue", *ed_role_args, "--certificate", str(certs[ML]),
        "--org", "Acme", "--edition", "standard", "--expires", _day(365),
        "-o", str(tmp_path / "stray.riftlicense"),
    )  # fmt: skip
    assert stray.returncode == 2 and "not the signing key" in stray.stderr

    # Bound to an installation by hand, it is signed again by both.
    request = licensekey.encode_request(
        license_id="RS-BOTH0001",
        instance="rsi_" + "ab" * 16,
        org="Acme",
        engine="1.0.0",
        requested_at=TODAY,
    )
    bound = tmp_path / "bound.riftlicense"
    done = _tool(
        "riftlicense.py", "activate", *ed_role_args, *ml_role_args,
        "--certificate", str(certs[ED]), "--certificate", str(certs[ML]),
        "--license", str(lic), "--request", request, "-o", str(bound),
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    status, _ = service.verify_license(bound.read_bytes(), TODAY, "rsi_" + "ab" * 16, taking=True)
    assert status.state is lic_mod.LicenseState.VALID
    assert status.license is not None and status.license.instance == "rsi_" + "ab" * 16

    # A revocation list signed by both roots is the one an installation
    # that requires both takes; one root's is said to fall short.
    listed = tmp_path / "vendor.riftrevocations"
    done = _tool(
        "rifttrust.py", "revoke", *ed_root_args, *ml_root_args, "--number", "1",
        "--revoke-key", f"{ml_role.key_id()}=retired", "-o", str(listed),
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert f"{ED}:{ed_root.key_id()},{ML}:{ml_root.key_id()}" in done.stdout
    shown = _tool(
        "rifttrust.py", "show", "--pub", str(roots_pub), "--schemes", BOTH, str(listed)
    )  # fmt: skip
    assert shown.returncode == 0, shown.stderr
    assert f"{ML}:{ml_root.key_id()}" in shown.stdout and "retired" in shown.stdout
    one = tmp_path / "one.riftrevocations"
    done = _tool(
        "rifttrust.py", "revoke", *ed_root_args, "--number", "1",
        "--revoke-license", "RS-GONE0001", "-o", str(one),
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert _tool("rifttrust.py", "show", "--pub", str(roots_pub), str(one)).returncode == 0
    short = _tool("rifttrust.py", "show", "--pub", str(roots_pub), "--schemes", BOTH, str(one))
    assert short.returncode == 1 and "ml-dsa-65" in short.stderr
    with pytest.raises(hierarchy.RevocationListError, match="ml-dsa-65"):
        hierarchy.take_revocations(one.read_bytes())

    assert hierarchy.take_revocations(listed.read_bytes()).keys == [ml_role.key_id()]
    # The ML-DSA role key is revoked: what it signed with the other no
    # longer stands here, where both are required.
    status, _ = service.verify_license(lic.read_bytes(), TODAY, None, taking=True)
    assert status.state is lic_mod.LicenseState.INVALID and "revoked" in status.message

    # The next list starts from the last one, read with both roots.
    again = tmp_path / "next.riftrevocations"
    low = _tool(
        "rifttrust.py", "revoke", *ed_root_args, *ml_root_args, "--number", "1",
        "--from", str(listed), "-o", str(again),
    )  # fmt: skip
    assert low.returncode == 1 and not again.exists()
    done = _tool(
        "rifttrust.py", "revoke", *ed_root_args, *ml_root_args, "--number", "2",
        "--from", str(listed), "--revoke-license", "RS-GONE0001=refund", "-o", str(again),
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    taken = hierarchy.take_revocations(again.read_bytes())
    assert taken.licenses == ["RS-GONE0001"] and hierarchy.key_revoked(ml_role.key_id())


def test_a_program_bound_to_another_ml_dsa_key_signs_nothing(tmp_path) -> None:
    _, args = _kms(tmp_path, "root", ML)
    other = signing.LocalSigner.generate(ML)
    (tmp_path / "root-pub.pem").write_bytes(other.public_key_pem())  # not the program's key
    role = tmp_path / "role-pub.pem"
    role.write_bytes(signing.LocalSigner.generate(ML).public_key_pem())
    out = tmp_path / "cert.json"
    done = _tool(
        "rifttrust.py", "certify", *args, "--role-key", str(role), "--roles", "bundle",
        "-o", str(out),
    )  # fmt: skip
    assert done.returncode == 2 and not out.exists()
    assert "did not answer with this public key's ml-dsa-65 signature" in done.stderr
    # A program with no public key named, or one too many, is said.
    done = _tool(
        "rifttrust.py", "certify", "--sign-command", "true", "--role-key", str(role),
        "--roles", "bundle", "-o", str(out),
    )  # fmt: skip
    assert done.returncode == 2 and "--sign-command needs --public-key" in done.stderr
