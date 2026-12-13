"""app/atrest.py: evidence and backups encrypted under the data key."""

import io
import os

import pytest

from app import atrest, keys
from app.config import get_settings

KEY_A = "a" * 40
KEY_B = "b" * 40


@pytest.fixture
def setting(monkeypatch):
    def _set(**values) -> None:
        for name, value in values.items():
            monkeypatch.setattr(get_settings(), name, value)

    return _set


@pytest.fixture
def key_a(setting):
    setting(data_key=KEY_A, data_key_previous="")


# ── Bytes and text ──────────────────────────────────────────────────────────


def test_encrypted_bytes_open_again_and_do_not_show_what_they_hold(key_a) -> None:
    plain = b"%PDF-1.7 the report of Example Bank" * 50
    stored = atrest.encrypt_bytes(plain)
    assert stored.startswith(b"RSE1" + keys.data_key().id.encode())
    assert b"Example Bank" not in stored
    assert atrest.decrypt_bytes(stored) == plain
    # Sealed twice, the same bytes are stored differently.
    assert atrest.encrypt_bytes(plain) != stored
    assert atrest.decrypt_bytes(atrest.encrypt_bytes(b"")) == b""


def test_encrypted_text_opens_again_and_is_printable(key_a) -> None:
    plain = "HTTP/1.1 200 OK\nSet-Cookie: [masked]\n\n{“nama”: “Sari”}\x00 and a NUL"
    stored = atrest.encrypt_text(plain)
    assert stored.startswith(f"rse1.{keys.data_key().id}.")
    assert stored.isascii() and "\x00" not in stored and "Sari" not in stored
    assert atrest.decrypt_text(stored) == plain
    assert atrest.decrypt_text(atrest.encrypt_text("")) == ""


def test_what_was_stored_before_reads_as_it_is(key_a) -> None:
    assert atrest.decrypt_bytes(b"\x89PNG\r\n\x1a\n...") == b"\x89PNG\r\n\x1a\n..."
    assert atrest.decrypt_bytes(b"") == b""
    assert atrest.decrypt_text("GET /a HTTP/1.1") == "GET /a HTTP/1.1"
    assert atrest.state_of_bytes(b"\x89PNG") == atrest.PLAIN
    assert atrest.state_of_text("GET /a HTTP/1.1") == atrest.PLAIN
    # A stored text that only begins like an encrypted one is not one.
    for lookalike in ("rse1.", "rse1.nothex.abc", "rse1.0123456789ab", "rse1.0123456789ab.!!"):
        assert atrest.decrypt_text(lookalike) == lookalike
        assert atrest.state_of_text(lookalike) == atrest.PLAIN
    assert atrest.state_of_bytes(b"RSE1" + b"\xff" * 60) == atrest.PLAIN


def test_a_value_names_its_key_and_is_read_with_an_earlier_one(setting) -> None:
    setting(data_key=KEY_A, data_key_previous="")
    text, blob = atrest.encrypt_text("proof"), atrest.encrypt_bytes(b"shot")
    assert atrest.state_of_text(text) == atrest.CURRENT
    assert atrest.state_of_bytes(blob) == atrest.CURRENT

    setting(data_key=KEY_B, data_key_previous=KEY_A)
    assert atrest.decrypt_text(text) == "proof" and atrest.decrypt_bytes(blob) == b"shot"
    assert atrest.state_of_text(text) == atrest.EARLIER
    assert atrest.state_of_bytes(blob) == atrest.EARLIER
    assert atrest.encrypt_text("proof").startswith(f"rse1.{keys.data_key().id}.")

    # Without the earlier key: not opened, and said to be unreadable. What
    # comes back is the stored value, never a guess at the plain one.
    setting(data_key=KEY_B, data_key_previous="")
    assert atrest.decrypt_text(text) == text and atrest.decrypt_bytes(blob) == blob
    assert atrest.state_of_text(text) == atrest.UNREADABLE
    assert atrest.state_of_bytes(blob) == atrest.UNREADABLE


def test_a_changed_value_does_not_open(key_a) -> None:
    blob = bytearray(atrest.encrypt_bytes(b"the response body"))
    blob[-1] ^= 1
    assert atrest.state_of_bytes(bytes(blob)) == atrest.UNREADABLE
    # The key's name is part of what is checked.
    text = atrest.encrypt_text("the response body")
    other = "rse1." + "0" * 12 + text[len("rse1.") + 12 :]
    assert atrest.decrypt_text(other) == other


def test_evidence_and_the_small_secrets_do_not_share_a_key(key_a) -> None:
    """One data key, two derived keys: an encrypted value is not a Fernet token
    and the Fernet key does not open it."""
    from cryptography.fernet import Fernet, InvalidToken

    stored = atrest.encrypt_bytes(b"x")
    with pytest.raises(InvalidToken):
        Fernet(keys.data_key().material).decrypt(stored[16:])


# ── A stream ────────────────────────────────────────────────────────────────


def _encrypted(plain: bytes) -> bytes:
    out = io.BytesIO()
    assert atrest.encrypt_stream(io.BytesIO(plain), out) == len(plain)
    return out.getvalue()


def _opened(stored: bytes) -> bytes:
    out = io.BytesIO()
    atrest.decrypt_stream(io.BytesIO(stored), out)
    return out.getvalue()


@pytest.mark.parametrize(
    "size", [0, 1, atrest.PIECE - 1, atrest.PIECE, atrest.PIECE + 1, 2 * atrest.PIECE, 2500000]
)
def test_a_stream_of_any_size_opens_again(key_a, size) -> None:
    plain = os.urandom(size)
    stored = _encrypted(plain)
    assert stored.startswith(b"RSB1" + keys.data_key().id.encode())
    assert atrest.stream_key(stored[:40]) == keys.data_key().id
    assert _opened(stored) == plain


def test_a_stream_does_not_show_what_it_holds(key_a) -> None:
    plain = b"PGDMP ... finding: SQL injection at /transfer ... " * 1000
    assert b"SQL injection" not in _encrypted(plain)


class _Dribble(io.BytesIO):
    """A pipe: it hands over less than was asked for."""

    def read(self, size: int | None = -1) -> bytes:
        return super().read(min(size or 0, 7001) if size and size > 0 else size)


def test_a_stream_read_from_a_pipe_is_whole(key_a) -> None:
    plain = os.urandom(atrest.PIECE + 12345)
    out = io.BytesIO()
    atrest.encrypt_stream(_Dribble(plain), out)
    back = io.BytesIO()
    atrest.decrypt_stream(_Dribble(out.getvalue()), back)
    assert back.getvalue() == plain


def test_a_stream_cut_short_or_changed_is_refused(key_a) -> None:
    plain = os.urandom(2 * atrest.PIECE + 500)
    stored = _encrypted(plain)
    first_piece_ends = 4 + 12 + 7 + 4 + atrest.PIECE + 16
    cases = {
        "cut short": stored[:first_piece_ends],  # at a boundary: a whole first piece
        "cut short ": stored[: first_piece_ends + 100],  # in the middle of a piece
        "cut short  ": stored[:-1],
        "changed": stored[:200] + bytes([stored[200] ^ 1]) + stored[201:],
        "after its last piece": stored + b"x",
        "not an encrypted": b"PGDMP" + stored[5:],
        "not an encrypted ": b"",
    }
    for says, damaged in cases.items():
        with pytest.raises(atrest.AtRestError, match=says.strip()):
            _opened(damaged)
    # Pieces in another order, or the last one left out and the one before
    # passed off as the last.
    header, body = stored[:23], stored[23:]
    size = 4 + atrest.PIECE + 16
    one, two, three = body[:size], body[size : 2 * size], body[2 * size :]
    for rearranged in (header + two + one + three, header + one + three, header + one + two):
        with pytest.raises(atrest.AtRestError):
            _opened(rearranged)


def test_a_stream_under_a_key_that_is_not_held_says_which(setting) -> None:
    setting(data_key=KEY_A, data_key_previous="")
    stored = _encrypted(b"backup")
    named = keys.data_key().id
    setting(data_key=KEY_B, data_key_previous="")
    with pytest.raises(atrest.AtRestError, match=named):
        _opened(stored)
    # Listed as an earlier key, it opens.
    setting(data_key=KEY_B, data_key_previous=KEY_A)
    assert _opened(stored) == b"backup"


def test_the_command_encrypts_and_decrypts_standard_input(key_a, monkeypatch, capsysbinary) -> None:
    class _Std:
        def __init__(self, data: bytes) -> None:
            self.buffer = io.BytesIO(data)

    plain = b"a database dump" * 1000
    monkeypatch.setattr("sys.stdin", _Std(plain))
    assert atrest.main(["encrypt"]) == 0
    stored = capsysbinary.readouterr().out
    assert stored.startswith(b"RSB1") and b"database dump" not in stored

    monkeypatch.setattr("sys.stdin", _Std(stored))
    assert atrest.main(["decrypt"]) == 0
    assert capsysbinary.readouterr().out == plain

    monkeypatch.setattr("sys.stdin", _Std(stored[:-3]))
    assert atrest.main(["decrypt"]) == 1
    said = capsysbinary.readouterr()
    assert b"cut short" in said.err

    assert atrest.main(["key"]) == 0
    assert capsysbinary.readouterr().out.strip() == keys.data_key().id.encode()
    assert atrest.main([]) == 2
