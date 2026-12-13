"""The encrypted and hashed formats name their form, and the readers go by the
name (app/crypto_formats.py, docs/adr/0030-crypto-agility.md).

Each format still has one form. What is shown here is the reader's half of
replacing one: a value under an identifier this version does not know is
refused, or left alone and counted, with a reason that says a later version
wrote it. Nothing is tried as the present form and reported as damaged, and
nothing is taken for a plain value and encrypted a second time.
"""

import base64
import importlib
import io
import os
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet

from app import atrest, crypto, crypto_formats, evidence_integrity, keys
from app import evidence_rotation as evidence
from app.config import get_settings
from app.offline import licensekey

KEY_A = "a" * 40


@pytest.fixture
def key_a(monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "data_key", KEY_A)
    monkeypatch.setattr(get_settings(), "data_key_previous", "")


# ── The table ───────────────────────────────────────────────────────────────


def test_every_row_names_a_reader_that_exists() -> None:
    assert len({f.name for f in crypto_formats.FORMATS}) == len(crypto_formats.FORMATS) >= 10
    for f in crypto_formats.FORMATS:
        reader = getattr(importlib.import_module(f.module), f.reader, None)
        assert callable(reader), f"{f.name}: {f.module}.{f.reader}"
        assert f.identifier and f.algorithms and f.unknown, f.name
        assert os.path.isfile(os.path.join(os.path.dirname(__file__), "..", f.where)), f.where


def test_the_identifiers_in_the_table_are_the_ones_the_code_writes(key_a) -> None:
    named = {f.name.split(" (")[0]: f.identifier for f in crypto_formats.FORMATS}
    assert crypto.encrypt_bytes(b"x").startswith(named["Stored secret"].encode() + b".")
    assert atrest.encrypt_bytes(b"x").startswith(named["Evidence value, bytes"].encode())
    assert atrest.encrypt_text("x").startswith(named["Evidence value, text"] + ".")
    out = io.BytesIO()
    atrest.encrypt_stream(io.BytesIO(b"x"), out)
    assert out.getvalue().startswith(named["Backup file"].encode())
    assert (
        evidence_integrity.sealed_picture(b"x")["digest_alg"]
        == (named["Digest of stored evidence"])
    )
    assert named["License key"] == "RSK1"
    assert named["Vendor signature"] == "riftsig/2"
    assert named["Statement signed by the installation"] == "ed25519/v1"


def test_the_table_prints_one_row_a_format() -> None:
    lines = crypto_formats.table().splitlines()
    assert len(lines) == 2 + len(crypto_formats.FORMATS)
    assert all(line.count("|") == lines[0].count("|") for line in lines)


def test_the_decision_record_prints_the_table_as_the_code_has_it() -> None:
    root = os.path.join(os.path.dirname(__file__), "..", "..")
    with open(os.path.join(root, "docs", "adr", "0030-crypto-agility.md"), encoding="utf-8") as fh:
        record = fh.read()
    for line in crypto_formats.table().splitlines():
        assert line in record, f"docs/adr/0030-crypto-agility.md lacks or differs in: {line}"


# ── Stored secrets: rsk1 ────────────────────────────────────────────────────


def test_a_stored_secret_in_a_later_form_is_refused_by_name(key_a) -> None:
    sealed = crypto.encrypt_bytes(b"the token")
    assert crypto.form_of(sealed) == "rsk1" and crypto.decrypt_bytes(sealed) == b"the token"
    # The same value as a later version would name it.
    later = b"rsk2." + sealed[len(b"rsk1.") :]
    assert crypto.form_of(later) == "rsk2"
    with pytest.raises(crypto.SecretDecryptError, match=r"in a form \(rsk2\).*later version"):
        crypto.decrypt_bytes(later)
    with pytest.raises(crypto.SecretDecryptError, match=r"\(rsk12\)"):
        crypto.decrypt_bytes(b"rsk12.0123456789ab.whatever")


def test_a_secret_from_before_keys_had_names_still_reads(key_a) -> None:
    bare = Fernet(keys.data_key().material).encrypt(b"an earlier secret")
    assert crypto.form_of(bare) == "" and bare.startswith(b"g")
    assert crypto.decrypt_bytes(bare) == b"an earlier secret"
    # And a damaged value of the present form is still called what it is.
    with pytest.raises(crypto.SecretDecryptError, match="could not be decrypted"):
        crypto.decrypt_bytes(crypto.encrypt_bytes(b"x")[:-4] + b"AAAA")


# ── Backups: RSB1 ───────────────────────────────────────────────────────────


def test_a_backup_in_a_later_form_is_refused_by_name(key_a) -> None:
    out = io.BytesIO()
    atrest.encrypt_stream(io.BytesIO(b"database dump"), out)
    stored = out.getvalue()
    with pytest.raises(atrest.AtRestError) as refused:
        atrest.decrypt_stream(io.BytesIO(b"RSB2" + stored[4:]), io.BytesIO())
    said = str(refused.value)
    assert "(RSB2)" in said and "a later version wrote it" in said and "reads RSB1" in said
    # Something that is no backup at all is still told so.
    with pytest.raises(atrest.AtRestError, match="not an encrypted RiftScope backup"):
        atrest.decrypt_stream(io.BytesIO(b"PGDMP" + stored[5:]), io.BytesIO())
    with pytest.raises(atrest.AtRestError, match="not an encrypted RiftScope backup"):
        atrest.decrypt_stream(io.BytesIO(b"RSBX" + stored[4:]), io.BytesIO())


def test_the_backup_command_says_so_too(key_a, monkeypatch, capsys) -> None:
    out = io.BytesIO()
    atrest.encrypt_stream(io.BytesIO(b"database dump"), out)
    given = SimpleNamespace(buffer=io.BytesIO(b"RSB3" + out.getvalue()[4:]))
    monkeypatch.setattr("sys.stdin", given)
    monkeypatch.setattr("sys.stdout", SimpleNamespace(buffer=io.BytesIO()))
    assert atrest.main(["decrypt"]) == 1
    assert "(RSB3)" in capsys.readouterr().err


# ── Evidence values: RSE1, rse1 ─────────────────────────────────────────────


def _later(stored: bytes | str) -> bytes | str:
    """An encrypted value as a later form would be headed."""
    if isinstance(stored, str):
        return "rse2" + stored[4:]
    return b"RSE2" + stored[4:]


def test_an_evidence_value_in_a_later_form_is_unreadable_not_plain(key_a) -> None:
    as_bytes, as_text = atrest.encrypt_bytes(b"a picture"), atrest.encrypt_text("an answer")
    for stored, state in ((as_bytes, atrest.state_of_bytes), (as_text, atrest.state_of_text)):
        assert state(stored) == atrest.CURRENT and atrest.later_form(stored) == ""
        later = _later(stored)
        assert atrest.later_form(later) in ("RSE2", "rse2")
        assert state(later) == atrest.UNREADABLE
    # It reads as it is stored, as a value under a key not held does.
    assert atrest.decrypt_bytes(_later(as_bytes)) == _later(as_bytes)
    assert atrest.decrypt_text(_later(as_text)) == _later(as_text)
    assert atrest.state_of_json(_later(as_text)) == atrest.UNREADABLE
    assert atrest.EncryptedJSON().process_result_value(_later(as_text), None) == []
    # Writing again leaves it: it is not encrypted a second time.
    for kind, stored in ((evidence.BYTES, as_bytes), (evidence.TEXT, as_text)):
        later = _later(stored)
        assert evidence._to_current(kind, later, evidence._STATE[kind](later)) is None
        assert evidence._to_plain(kind, later, evidence._STATE[kind](later)) is None


def test_a_plain_value_that_only_begins_like_a_later_form_is_plain(key_a) -> None:
    for lookalike in ("rse2.", "rse2.nothex.abc", "rse22.0123456789ab.x", "rsef.0123456789ab.x"):
        assert atrest.state_of_text(lookalike) == atrest.PLAIN, lookalike
        assert atrest.decrypt_text(lookalike) == lookalike
    for lookalike in (b"RSE2", b"RSE2" + b"\xff" * 60, b"RSEA" + b"0123456789ab" + b"x" * 40):
        assert atrest.state_of_bytes(lookalike) == atrest.PLAIN, lookalike
    # Its own form is not a later one.
    assert atrest.later_form(atrest.encrypt_bytes(b"x")) == ""
    assert atrest.later_form(atrest.encrypt_text("x")) == ""


# ── Digests of evidence: digest_alg ─────────────────────────────────────────


def test_a_digest_is_taken_again_by_the_algorithm_the_row_names() -> None:
    assert evidence_integrity.known_algs() == (evidence_integrity.ALG,) == ("sha-256/v1",)
    data = b"\x89PNG a picture"
    kept = evidence_integrity.sealed_picture(data)
    row = SimpleNamespace(data=data, **kept)
    intact = evidence_integrity.screenshot_intact(row)
    assert intact is True and evidence_integrity.standing(row, intact) == "intact"
    row.data = data + b"\x01"
    changed = evidence_integrity.screenshot_intact(row)
    assert changed is False and evidence_integrity.standing(row, changed) == "changed"

    # A digest of an algorithm this version does not know is not checked as
    # SHA-256, and is not passed off as a row without a digest.
    row = SimpleNamespace(data=data, digest=kept["digest"], digest_alg="sha3-256/v1")
    unknown = evidence_integrity.screenshot_intact(row)
    assert unknown is None
    assert evidence_integrity.standing(row, unknown) == "unknown-algorithm"
    row = SimpleNamespace(data=data, digest="", digest_alg="")
    assert evidence_integrity.standing(row, evidence_integrity.screenshot_intact(row)) == (
        "no-digest"
    )


# ── The license key: RSK1 ───────────────────────────────────────────────────


def test_a_license_key_of_a_later_form_is_called_newer_not_wrong() -> None:
    document = (
        b'{"payload": "{}", "signature": "' + base64.b64encode(bytes(64)) + b'", '
        b'"key_id": "0123456789abcdef"}'
    )
    key = licensekey.encode_license(document)
    assert key.startswith("RSK1-") and licensekey.is_license_key(key)
    later = "RSK2" + key[4:]
    assert licensekey.is_license_key(later)
    with pytest.raises(licensekey.LicenseKeyError) as refused:
        licensekey.decode_license(later)
    assert "RSK2 key is of a newer kind" in str(refused.value)
    assert "upgrade RiftScope first" in str(refused.value)
    assert not licensekey.is_license_key("RSKX-AAAAA") and not licensekey.is_license_key("hello")
    with pytest.raises(licensekey.LicenseKeyError, match="should start with RSK1-"):
        licensekey.decode_license("hello")
