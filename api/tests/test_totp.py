"""The codes of a person's own second factor (app/totp.py), against the test
vectors of RFC 6238 and the rules for a window and for a code used twice."""

import base64
from urllib.parse import parse_qs, unquote, urlsplit

from app import totp

# RFC 6238, Appendix B: the SHA-1 seed is the ASCII "12345678901234567890".
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
# (time, the eight-digit value of the RFC); an app shows the last six digits.
RFC_VECTORS = [
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
    (20000000000, "65353130"),
]


def test_codes_are_those_of_rfc_6238() -> None:
    for at, eight in RFC_VECTORS:
        assert totp.code_for(RFC_SECRET, totp.step_at(at)) == eight[-6:], at


def test_a_code_is_taken_for_its_step_and_the_one_either_side_only() -> None:
    at = 1234567890.0
    now = totp.step_at(at)
    for offset in (-1, 0, 1):
        code = totp.code_for(RFC_SECRET, now + offset)
        assert totp.match(RFC_SECRET, code, None, at) == now + offset
    for offset in (-3, -2, 2, 3):
        assert totp.match(RFC_SECRET, totp.code_for(RFC_SECRET, now + offset), None, at) is None


def test_a_step_once_taken_is_not_taken_again() -> None:
    at = 1234567890.0
    now = totp.step_at(at)
    code = totp.code_for(RFC_SECRET, now)
    assert totp.match(RFC_SECRET, code, after_step=now - 1, at=at) == now
    # The same code again, and an older one still inside the window: refused.
    assert totp.match(RFC_SECRET, code, after_step=now, at=at) is None
    assert totp.match(RFC_SECRET, totp.code_for(RFC_SECRET, now - 1), after_step=now, at=at) is None
    # The next step's code is new.
    assert totp.match(RFC_SECRET, totp.code_for(RFC_SECRET, now + 1), now, at) == now + 1


def test_only_six_digits_are_a_code() -> None:
    at = 59.0
    code = totp.code_for(RFC_SECRET, totp.step_at(at))
    assert totp.match(RFC_SECRET, f"{code[:3]} {code[3:]}", None, at) is not None
    for wrong in ("", "12345", "1234567", "abcdef", "２８７０８２", code + "0"):
        assert totp.match(RFC_SECRET, wrong, None, at) is None, wrong


def test_a_new_secret_is_160_bits_of_base32() -> None:
    a, b = totp.new_secret(), totp.new_secret()
    assert a != b and len(a) == 32
    assert len(base64.b32decode(a)) == 20
    assert totp.grouped(a).replace(" ", "") == a and totp.grouped(a).count(" ") == 7


def test_the_address_an_app_takes() -> None:
    uri = totp.provisioning_uri("JBSWY3DPEHPK3PXP", "ana+test@example.test")
    parts = urlsplit(uri)
    assert parts.scheme == "otpauth" and parts.netloc == "totp"
    assert unquote(parts.path) == "/RiftScope:ana+test@example.test"
    query = parse_qs(parts.query)
    assert query == {
        "secret": ["JBSWY3DPEHPK3PXP"],
        "issuer": ["RiftScope"],
        "algorithm": ["SHA1"],
        "digits": ["6"],
        "period": ["30"],
    }
