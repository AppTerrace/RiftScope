"""The key-management policy and the cryptographic inventory
(docs/security/key-management.md, docs/security/crypto-inventory.md; ASVS
5.0.0 V11.1.1 and V11.1.2, roadmap package P1-10) say what the code does.

These tests hold the two documents to the code where a machine can: the
files and lines they name exist, every setting that holds a key or a secret
and every encrypted column is entered, and the constants they state are the
ones in the code."""

from __future__ import annotations

import re
from pathlib import Path

from app import atrest, installation_key, key_rotation, keys, security, totp
from app.config import MIN_SECRET_KEY_LENGTH, Settings
from app.oast import tokens

ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "docs" / "security" / "key-management.md"
INVENTORY = ROOT / "docs" / "security" / "crypto-inventory.md"
DOCUMENTS = (POLICY, INVENTORY)

# Settings whose name says "key", "password" or "token" and that hold no
# secret, each with what it is instead.
NOT_A_SECRET = {
    "password_login_enabled": "a switch",
    "password_context_words": "words a password must not be made of",
    "password_list_dir": "a directory of lists",
    "temporary_password_hours": "a number of hours",
    "trust_dev_vendor_key": "a switch",
    "ai_monthly_token_cap": "a number of model tokens",
    "ai_project_monthly_token_cap": "a number of model tokens",
}
# Settings that hold a credential without saying so in their name.
ALSO_A_SECRET = {"database_url", "migration_database_url", "audit_forward_url"}
# Files an operator makes on the host (deploy/make-certs.sh); never tracked.
MADE_ON_THE_HOST = {"deploy/tls/", "deploy/tls/privkey.pem", "deploy/tls/internal/ca.key"}
_SECRET_NAME = re.compile(r"key|secret|password|token|certificate|authorization|credential")


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_both_documents_are_there_and_name_each_other() -> None:
    assert "`crypto-inventory.md`" in _text(POLICY)
    assert "`key-management.md`" in _text(INVENTORY)
    for path in DOCUMENTS:
        text = _text(path)
        assert "OWASP ASVS 5.0.0" in text
        # Each says what the code does not do, and what is the owner's.
        assert "[OWNER TO FILL" in text or "For the owner to decide" in text


def test_every_file_and_line_they_name_exists() -> None:
    for path in DOCUMENTS:
        text = _text(path)
        lines = re.findall(r"`([A-Za-z0-9_.\-/]+\.[a-z]{1,7}):(\d+)`", text)
        assert len(lines) > 60, path.name
        for name, number in lines:
            source = ROOT / name
            assert source.is_file(), f"{path.name} names {name}, which is not in the repository"
            held = source.read_text(encoding="utf-8").splitlines()
            assert int(number) <= len(held), f"{path.name}: {name} has no line {number}"
            assert held[int(number) - 1].strip(), f"{path.name}: {name}:{number} is an empty line"
        named = set(re.findall(r"`([A-Za-z0-9_\-]+/[A-Za-z0-9_.\-/]+)`", text))
        absent = sorted(
            n
            for n in named - MADE_ON_THE_HOST
            if not (ROOT / n).exists() and not (path.parent / n).exists()
        )
        assert not absent, f"{path.name} names what is not in the repository: {absent}"


def test_every_setting_that_holds_a_key_or_a_secret_is_entered() -> None:
    text = _text(POLICY)
    fields = set(Settings.model_fields)
    assert fields >= set(NOT_A_SECRET) | ALSO_A_SECRET
    secret = {n for n in fields if _SECRET_NAME.search(n)} - set(NOT_A_SECRET) | ALSO_A_SECRET
    assert len(secret) > 15
    missing = sorted(n for n in secret if f"`{n}`" not in text)
    assert not missing, (
        "docs/security/key-management.md, section 2, does not enter these settings "
        f"(or say in this test why one holds no secret): {missing}"
    )


def test_a_setting_s_line_is_the_line_that_declares_it() -> None:
    """A line number goes stale when lines are added above it. Where the
    policy names a setting and the line of ``api/app/config.py`` it is
    declared on, that line declares it."""
    held = (ROOT / "api" / "app" / "config.py").read_text(encoding="utf-8").splitlines()
    pairs = re.findall(r"`(\w+)` \(`api/app/config\.py:(\d+)`", _text(POLICY))
    assert len(pairs) > 15
    stale = [(name, number) for name, number in pairs if name not in held[int(number) - 1]]
    assert not stale, f"docs/security/key-management.md: these lines moved: {stale}"


def test_every_encrypted_column_is_entered() -> None:
    text = _text(POLICY)
    columns = [f"{model.__table__.name}.{column}" for model, column in key_rotation.STORED]
    assert len(columns) >= 9
    missing = [c for c in columns if f"`{c}`" not in text]
    assert not missing, f"docs/security/key-management.md, section 2.3, lacks {missing}"


def test_the_constants_the_inventory_states_are_the_code_s() -> None:
    text = _text(INVENTORY)
    assert keys.NOTE_ALGORITHM == "HS256" and "(`HS256`)" in text
    assert (totp.DIGITS, totp.PERIOD, totp.WINDOW, totp.SECRET_BYTES) == (6, 30, 1, 20)
    assert "6 digits, a step of 30 seconds, the step before and after taken too" in text
    assert (atrest.NONCE, atrest.PIECE, atrest._STREAM_PREFIX, atrest._TAG) == (12, 2**20, 7, 16)
    assert "12-byte nonce" in text and "pieces of 1 MiB" in text and "7-byte random prefix" in text
    assert keys.ID_CHARS == 12
    assert "first 12 hexadecimal characters (48 bits) of HMAC-SHA-256" in text
    assert (tokens.RANDOM_CHARS, tokens.SIGNATURE_CHARS) == (20, 12)
    assert "20 random hexadecimal characters and the first 12 hexadecimal characters" in text
    assert MIN_SECRET_KEY_LENGTH == 32 and "fewer than 32 characters" in _text(POLICY)
    # The labels keys are derived under: changing one changes every key made with it.
    for label in (
        keys._DATA_INFO,
        keys._CALLBACK_LABEL,
        atrest._EVIDENCE_INFO,
        atrest._BACKUP_INFO,
        installation_key._INFO,
    ):
        assert f"`{label.decode()}`" in text, label


def test_the_password_hash_has_the_parameters_the_inventory_states() -> None:
    hasher = security._hasher
    assert hasher.type.name == "ID"
    assert (hasher.time_cost, hasher.memory_cost, hasher.parallelism) == (3, 65536, 4)
    assert (hasher.salt_len, hasher.hash_len) == (16, 32)
    assert "3 passes, 64 MiB, 4 lanes, a 16-byte salt and a 32-byte hash" in _text(INVENTORY)
