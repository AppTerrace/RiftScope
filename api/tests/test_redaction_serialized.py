"""The redactor on serialized data, and the personal data a model is not
sent (app/redaction.py; docs/adr/0015-ai-data-boundary.md).

A rule that masks a header line to its end was written for raw text. Run
over a JSON document it dropped the rest of the document's line, which is the
rest of the document; the rule for credentials in a URL read two quoted
values as one address. Both are held here to what they mask and what they
keep. The three kinds of personal data added for model-bound text are held
to their shapes, and to staying in stored evidence.
"""

from __future__ import annotations

import json
import time

import pytest

from app import redaction

_PERSONAL = [
    ("phone", "call +62 812-3456-7890 after noon", "812-3456-7890"),
    ("phone", "WhatsApp 0812 3456 7890 ya", "0812 3456 7890"),
    ("phone", "kantor (021) 555-1234 ext", "555-1234"),
    ("phone", "US desk +1 (415) 555-2671", "555-2671"),
    ("national_id", "NIK 3174031502900004 atas nama", "3174031502900004"),
    ("national_id", '{"nik":"3578104107850002"}', "3578104107850002"),
    ("tax_id", "NPWP 01.234.567.8-901.000 terdaftar", "234.567.8-901"),
]


@pytest.mark.parametrize(("kind", "text", "private"), _PERSONAL)
def test_personal_numbers_are_masked_in_what_goes_to_a_model(kind, text, private) -> None:
    result = redaction.redact(text)
    assert private not in result.text and f"[REDACTED:{kind}]" in result.text
    assert result.hits == {kind: 1}
    # With personal data left in (a model inside the installation, where the
    # installation says so), the rule does not run.
    assert f"[REDACTED:{kind}]" not in redaction.redact(text, redact_pii=False).text


@pytest.mark.parametrize(
    "text",
    [
        "call +62 812-3456-7890 after noon",
        "kantor (021) 555-1234 ext",
        "NPWP 01.234.567.8-901.000 terdaftar",
    ],
)
def test_stored_evidence_keeps_them(text: str) -> None:
    """A finding may be about exactly such a value."""
    assert redaction.redact(text, skip=redaction.EVIDENCE_SKIP).text == text


def test_what_is_no_personal_number_is_left_alone() -> None:
    text = (
        "nginx 1.25.3 on 10.0.0.5:8443 answered at 2026-12-11T08:15:42Z in 0812 ms; "
        "build 20261211.4, order 1234567, HTTP/1.1 200, id=5, v2.0.0-rc.1, port 8080"
    )
    assert redaction.redact(text).text == text


def test_a_header_line_in_a_json_string_ends_where_the_string_ends_it() -> None:
    """A rule that masks a header line to its end used to drop the rest of
    the document's line, which in serialized data is the rest of the
    document."""
    document = json.dumps(
        {
            "log": "GET / HTTP/1.1\nAuthorization: Bearer abcdefgh12345678\n"
            "Cookie: basket=topsecretvalue; theme=dark\nHost: shop.example",
            "set": "Set-Cookie: sid=abc123def456; Path=/; HttpOnly",
            "digest": 'Authorization: Digest username="Mufasa", response="6629fae49393a053"',
            "user": "bob",
            "count": 3,
        },
        separators=(",", ":"),
    )
    for skip in (redaction.MODEL_SKIP, redaction.EVIDENCE_SKIP):
        result = redaction.redact(document, skip=skip)
        back = json.loads(result.text)  # still one document
        assert back["log"] == (
            "GET / HTTP/1.1\nAuthorization: [REDACTED:auth_header]\n"
            "Cookie: [REDACTED:cookie]\nHost: shop.example"
        )
        assert back["set"] == "Set-Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly"
        assert back["digest"] == "Authorization: [REDACTED:auth_header]"
        assert (back["user"], back["count"]) == ("bob", 3)
        assert result.hits == {"auth_header": 2, "cookie": 2}
        # Masked once: the same text again is left as it is.
        again = redaction.redact(result.text, skip=skip)
        assert again.text == result.text and again.hits == {}


def test_a_header_line_in_plain_text_is_masked_to_its_end_as_before() -> None:
    raw = (
        'GET / HTTP/1.1\r\nCookie: sid=abc; note="q", other=v\r\nHost: x\r\n'
        "Authorization: Basic dXNlcjpwYXNz trailing words\r\n"
        'He said "send Cookie: a=b; c=d\n'
    )
    assert redaction.redact(raw).text == (
        "GET / HTTP/1.1\r\nCookie: [REDACTED:cookie]\r\nHost: x\r\n"
        "Authorization: [REDACTED:auth_header]\r\n"
        'He said "send Cookie: [REDACTED:cookie]\n'
    )
    # A name that only ends like the header's is not the header.
    kept = "path C:\\newCookie: x=1 and MyCookie: y=2"
    assert redaction.redact(kept).text == kept


def test_an_address_and_the_value_after_it_are_not_read_as_one_address() -> None:
    document = '{"url":"https://shop.example","mail":"x@y.example","n":1}'
    assert json.loads(redaction.redact(document, redact_pii=False).text) == json.loads(document)
    with_credentials = '{"git":"https://deploy:Sup3rS3cret@git.example/r.git","n":1}'
    cleaned = redaction.redact(with_credentials).text
    assert "Sup3rS3cret" not in cleaned and json.loads(cleaned)["n"] == 1


def test_the_header_rules_read_hostile_input_once() -> None:
    hostile = [
        '"' + "Set-Cookie: a=b; Path=/\\n" * 15_000,
        '"' + "Cookie: a=b\\n" * 25_000,
        '"Authorization: x\\n' * 20_000,
        ('"' * 3 + "Cookie: a=b") * 15_000,
        "Cookie:" * 40_000,
        '"' * 200_000 + "Cookie: a",
        '"' + "\\" * 200_000 + "Cookie: a=b",
        "Cookie: a=b\r\n" * 20_000,
    ]
    started = time.monotonic()
    for text in hostile:
        assert len(text) >= 200_000
        redaction.redact(text)
    assert time.monotonic() - started < 20
