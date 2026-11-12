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
    assert status["vendor_keys"] == [{"key_id": _dev_signer().key_id(), "source": "development"}]
