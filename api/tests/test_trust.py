"""Which vendor keys are trusted (app/offline/trust.py)."""

import tempfile

import pytest

from app.config import DEV_VENDOR_PUBLIC_KEY, Settings
from app.offline import license as lic_mod
from app.offline import service, signing, trust
from app.rbac import Role
from tests.test_offline import _dev_signer, _future, _make_bundle, _post_license


def _settings(**kw) -> Settings:
    base = {"secret_key": "k9" * 32, "trust_dev_vendor_key": False, "_env_file": None}
    return Settings(**{**base, **kw})


def _pem(signer: signing.LocalSigner) -> str:
    return signer.public_key_pem().decode()


def _license(signer: signing.LocalSigner, **kw) -> bytes:
    lic = lic_mod.License(
        "RS-TRUST0000001", "Acme Corp", 0, [], "2026-01-01", _future(365), edition="standard", **kw
    )
    return lic_mod.issue(lic, signer)


@pytest.fixture
def no_built_in(monkeypatch, tmp_path):
    """A build from source: nothing under api/vendor-keys."""
    monkeypatch.setattr(trust, "BUILT_IN_DIR", str(tmp_path / "none"))


def test_nothing_is_trusted_by_default(no_built_in) -> None:
    assert trust.trusted(_settings()) == []
    assert trust.trusted(_settings(env="production")) == []
    assert trust.problem(_settings(env="production")) is None  # it starts, as Community


def test_the_development_key_must_be_asked_for_and_only_in_development(no_built_in) -> None:
    asked = trust.trusted(_settings(trust_dev_vendor_key=True))
    assert [k.source for k in asked] == [trust.DEVELOPMENT]
    assert trust.problem(_settings(env="production", trust_dev_vendor_key=True))
    assert trust.problem(_settings(env="production", vendor_public_key=DEV_VENDOR_PUBLIC_KEY))
    # Named in the configuration of a development install, it is the dev key still.
    named = trust.trusted(_settings(vendor_public_key=DEV_VENDOR_PUBLIC_KEY))
    assert [k.source for k in named] == [trust.DEVELOPMENT]


def test_configured_keys_one_or_several_however_pasted(no_built_in) -> None:
    old, new = signing.LocalSigner.generate(), signing.LocalSigner.generate()
    both = _pem(old).strip() + "\n\nnot a key\n" + _pem(new).replace("\n", "\r\n")
    keys = trust.trusted(_settings(env="production", vendor_public_key=both))
    assert [k.source for k in keys] == [trust.CONFIGURED, trust.CONFIGURED]
    # The id is the Update Server's, with or without the PEM's last newline.
    assert [k.key_id for k in keys] == [old.key_id(), new.key_id()]
    assert trust.ordered(keys, new.key_id())[0].key_id == new.key_id()


def test_built_in_keys_cannot_be_added_to_or_replaced(monkeypatch, tmp_path) -> None:
    vendor, intruder = signing.LocalSigner.generate(), signing.LocalSigner.generate()
    (tmp_path / "vendor.pem").write_text(_pem(vendor))
    (tmp_path / "dev.pem").write_text(DEV_VENDOR_PUBLIC_KEY)  # never a built-in key
    (tmp_path / "notes.txt").write_text(_pem(intruder))
    monkeypatch.setattr(trust, "BUILT_IN_DIR", str(tmp_path))
    for s in (
        _settings(env="production", vendor_public_key=_pem(intruder)),
        _settings(env="development", trust_dev_vendor_key=True),
        _settings(env="development", vendor_public_key=_pem(intruder)),
    ):
        keys = trust.trusted(s)
        assert [(k.key_id, k.source) for k in keys] == [(vendor.key_id(), trust.BUILT_IN)]


def test_a_build_with_the_vendor_key_refuses_a_license_signed_with_any_other(
    monkeypatch, tmp_path
) -> None:
    """What a released image is: the key in it is the only one, whatever the
    installation is configured with (matrix row E11b)."""
    from datetime import date

    vendor, operator = signing.LocalSigner.generate(), signing.LocalSigner.generate()
    (tmp_path / "vendor.pem").write_text(_pem(vendor))
    monkeypatch.setattr(trust, "BUILT_IN_DIR", str(tmp_path))
    for configured in (
        _settings(env="production", vendor_public_key=_pem(operator)),
        _settings(env="development", vendor_public_key=_pem(operator)),
        _settings(env="development", trust_dev_vendor_key=True),
    ):
        monkeypatch.setattr(trust, "get_settings", lambda s=configured: s)
        status, by = service.verify_license(_license(vendor), date.today(), None)
        assert status.state == lic_mod.LicenseState.VALID and by == vendor.key_id()
        for other in (operator, _dev_signer()):
            status, by = service.verify_license(_license(other), date.today(), None)
            assert status.state == lic_mod.LicenseState.INVALID and by == ""


# ── What may be released ─────────────────────────────────────────────────────


def _tree(tmp_path, **files: str):
    keys, tools = tmp_path / "vendor-keys", tmp_path / "tools"
    keys.mkdir()
    for name, text in files.items():
        (keys / name.replace("_pem", ".pem")).write_text(text)
    return str(keys), str(tools)


def test_a_release_carries_the_vendor_key_and_no_signing_tools(tmp_path) -> None:
    vendor = signing.LocalSigner.generate()
    keys_dir, tools_dir = _tree(tmp_path, vendor_pem=_pem(vendor))
    problems, keys = trust.release_problems(keys_dir, tools_dir)
    assert problems == [] and [k.key_id for k in keys] == [vendor.key_id()]


def test_a_tree_without_a_key_is_not_released(tmp_path) -> None:
    keys_dir, tools_dir = _tree(tmp_path)
    (tmp_path / "vendor-keys" / "README.md").write_text("no key here")
    problems, keys = trust.release_problems(keys_dir, tools_dir)
    assert keys == [] and len(problems) == 1 and "no vendor public key" in problems[0]
    # Nor one whose folder is missing altogether.
    problems, _ = trust.release_problems(str(tmp_path / "nowhere"), tools_dir)
    assert "no vendor public key" in problems[0]


def test_what_is_not_a_vendor_public_key_stops_a_release(tmp_path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

    private = (
        ed25519.Ed25519PrivateKey.generate()
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode()
    )
    rsa_public = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    keys_dir, tools_dir = _tree(
        tmp_path,
        a_private_pem=private,
        b_dev_pem=DEV_VENDOR_PUBLIC_KEY,
        c_rsa_pem=rsa_public,
        d_cut_short_pem="-----BEGIN PUBLIC KEY-----\nMCow",
    )
    problems, keys = trust.release_problems(keys_dir, tools_dir)
    assert keys == []
    said = " | ".join(problems)
    assert "a_private.pem holds a private key" in said
    assert "b_dev.pem is the development key" in said
    assert "c_rsa.pem holds no public key RiftScope verifies with (Ed25519" in said
    assert "d_cut_short.pem holds no public key RiftScope verifies with (Ed25519" in said
    assert len(problems) == 4


def test_the_signing_tools_stop_a_release(tmp_path) -> None:
    vendor = signing.LocalSigner.generate()
    keys_dir, tools_dir = _tree(tmp_path, vendor_pem=_pem(vendor))
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "riftlicense.py").write_text("# signs")
    problems, keys = trust.release_problems(keys_dir, tools_dir)
    assert len(problems) == 1 and "signing tools" in problems[0]
    assert [k.key_id for k in keys] == [vendor.key_id()]


def test_the_command_says_yes_or_why_not(monkeypatch, tmp_path, capsys) -> None:
    vendor = signing.LocalSigner.generate()
    keys_dir, tools_dir = _tree(tmp_path, vendor_pem=_pem(vendor))
    monkeypatch.setattr(trust, "BUILT_IN_DIR", keys_dir)
    monkeypatch.setattr(trust, "SIGNING_TOOLS_DIR", tools_dir)
    assert trust.main(["release-check"]) == 0
    assert vendor.key_id() in capsys.readouterr().out
    (tmp_path / "tools").mkdir()
    assert trust.main(["release-check"]) == 1
    assert "signing tools" in capsys.readouterr().err
    assert trust.main([]) == 2


def test_this_source_tree_is_not_a_release() -> None:
    """The repository holds no vendor key and does hold the tools: a build
    from it with RS_RELEASE=1 stops. The release job puts the key in and
    takes the tools out first (.github/workflows/release.yml)."""
    problems, keys = trust.release_problems()
    assert keys == []
    assert any("no vendor public key" in p for p in problems)
    assert any("signing tools" in p for p in problems)


def test_a_license_verifies_against_any_trusted_key(monkeypatch) -> None:
    from datetime import date

    old, new, stranger = (signing.LocalSigner.generate() for _ in range(3))
    keys = [trust.TrustedKey(s.public_key_pem(), s.key_id(), trust.CONFIGURED) for s in (old, new)]
    monkeypatch.setattr(trust, "trusted", lambda settings=None: keys)
    for signer in (old, new):
        status, by = service.verify_license(_license(signer), date.today(), None)
        assert status.state == lic_mod.LicenseState.VALID and by == signer.key_id()
    status, by = service.verify_license(_license(stranger), date.today(), None)
    assert status.state == lic_mod.LicenseState.INVALID and by == ""
    assert "does not verify" in status.message
    monkeypatch.setattr(trust, "trusted", lambda settings=None: [])
    status, _ = service.verify_license(_license(old), date.today(), None)
    assert status.state == lic_mod.LicenseState.INVALID and "trusts no vendor key" in status.message


def test_with_no_trusted_key_the_install_is_community(
    client, make_user, login, monkeypatch, community
) -> None:
    """A fresh build from source: the license signed with the key in the
    repository does not install, and neither does a bundle."""
    monkeypatch.setattr(trust, "trusted", lambda settings=None: [])
    login(make_user(Role.ADMIN))
    r = _post_license(client, _license(_dev_signer()))
    assert r.status_code == 422 and "trusts no vendor key" in r.text
    status = client.get("/api/system/offline").json()
    assert status["vendor_keys"] == [] and status["vendor_key_id"] == ""
    assert status["dev_vendor_key"] is False and status["license"]["edition"] == "community"
    from app import entitlements

    monkeypatch.setattr(entitlements, "_UNLICENSED", entitlements.Edition.ENTERPRISE)
    with tempfile.TemporaryDirectory() as tmp, open(_make_bundle(tmp, "2026.10.27"), "rb") as fh:
        r = client.post(
            "/api/system/bundles",
            files={"file": ("b.riftbundle", fh.read(), "application/octet-stream")},
        )
    assert r.status_code == 422 and "trusts no vendor key" in r.text


def test_the_status_says_where_trust_comes_from(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    status = client.get("/api/system/offline").json()
    assert status["dev_vendor_key"] is True  # asked for by the test environment
    assert status["vendor_keys"] == [
        {
            "key_id": _dev_signer().key_id(),
            "scheme": "ed25519",
            "source": "development",
            "revoked": False,
        }
    ]
    assert status["signature_schemes"] == ["ed25519"]
    assert status["signature_schemes_without_key"] == []
    # No revocation list has reached this installation (app/offline/hierarchy.py).
    assert status["revocation_list"] == 0 and status["revoked_keys"] == []
