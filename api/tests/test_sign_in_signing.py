"""A request signed per call: a rule from a fixed menu, applied by the scan's
client to every request it sends to the target's own origin.

Held against the HMAC examples of RFC 4231, against a signature computed here
independently, and against a stand-in on a loopback socket that checks each
request's signature, its time and its nonce for itself.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
from datetime import UTC, datetime

import pytest

from app.enums import TargetAuthKind
from app.scanning import signing, transport
from app.scanning.auth import AuthSession, build_auth_spec
from app.scanning.transport import EgressDenied

from .sign_in_standins import Answer, Asked, Standin, client, context

SECRET = "k9-signing-secret-7f3a"
RULE = {
    "algorithm": "hmac-sha256",
    "parts": ["method", "path", "query", "body_hash", "timestamp", "nonce"],
    "separator": "newline",
    "header": "X-Signature",
    "encoding": "hex",
    "prefix": "v1=",
    "timestamp_header": "X-Timestamp",
    "nonce_header": "X-Nonce",
}


@pytest.fixture(autouse=True)
def _no_outbound_proxy(monkeypatch) -> None:
    monkeypatch.setattr(transport, "_outbound_proxy_applies", lambda url: False)


# ── the rule, by itself ──────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("algorithm", "expected"),
    [
        ("hmac-sha256", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        (
            "hmac-sha512",
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
            "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        ),
    ],
)
def test_the_first_example_of_rfc_4231(algorithm: str, expected: str) -> None:
    """Key: twenty bytes 0x0b. Data: "Hi There" — here, a request's query."""
    rule = signing.rule_from(
        {
            "algorithm": algorithm,
            "parts": ["query"],
            "separator": "none",
            "header": "X-Signature",
            "secret_encoding": "hex",
        },
        "0b" * 20,
    )
    assert signing.sign(rule, "GET", "https://app.example.test/?Hi There") == {
        "X-Signature": expected
    }


def test_the_signed_text_is_the_named_parts_in_their_order() -> None:
    rule = signing.rule_from(RULE, SECRET)
    at = datetime(2026, 11, 28, 10, 15, 0, tzinfo=UTC)
    headers = signing.sign(
        rule,
        "post",
        "https://app.example.test/api/items?b=2&a=1",
        b'{"n":1}',
        now=lambda: at,
        make_nonce=lambda: "0123456789abcdef0123456789abcdef",
    )
    stamp = str(int(at.timestamp()))
    text = "\n".join(
        [
            "POST",
            "/api/items",
            "b=2&a=1",  # as it is sent: not sorted, not decoded
            hashlib.sha256(b'{"n":1}').hexdigest(),
            stamp,
            "0123456789abcdef0123456789abcdef",
        ]
    )
    mac = hmac.new(SECRET.encode(), text.encode(), hashlib.sha256).hexdigest()
    assert headers == {
        "X-Signature": "v1=" + mac,
        "X-Timestamp": stamp,
        "X-Nonce": "0123456789abcdef0123456789abcdef",
    }
    assert signing.canonical(rule, "post", "https://h/api/items?b=2&a=1", b'{"n":1}', stamp, "n")
    # Nothing of what is sent is the secret, in any of its forms.
    sent = " ".join(headers.values())
    assert SECRET not in sent and SECRET.encode().hex() not in sent


def test_other_choices_of_the_menu() -> None:
    key = base64.b64encode(b"sixteen byte key").decode()
    rule = signing.rule_from(
        {
            "algorithm": "hmac-sha512",
            "parts": ["timestamp", "method", "path"],
            "separator": "pipe",
            "header": "Authorization",
            "encoding": "base64",
            "prefix": "HMAC-SHA512 Signature=",
            "timestamp_header": "Date-Ms",
            "timestamp_format": "unix_ms",
            "body_hash_header": "X-Content-SHA256",
            "secret_encoding": "base64",
        },
        key,
    )
    at = datetime(2026, 11, 28, 10, 15, 0, 250000, tzinfo=UTC)
    headers = signing.sign(rule, "GET", "https://h", None, now=lambda: at)
    stamp = str(int(at.timestamp() * 1000))
    mac = hmac.new(b"sixteen byte key", f"{stamp}|GET|/".encode(), hashlib.sha512).digest()
    assert headers == {
        "Authorization": "HMAC-SHA512 Signature=" + base64.b64encode(mac).decode(),
        "Date-Ms": stamp,
        "X-Content-SHA256": hashlib.sha256(b"").hexdigest(),
    }
    iso = signing.rule_from({**RULE, "timestamp_format": "iso8601"}, SECRET)
    assert signing.sign(iso, "GET", "https://h/", now=lambda: at)["X-Timestamp"] == (
        "2026-11-28T10:15:00Z"
    )


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"parts": []}, "at least one part"),
        ({"parts": ["method", "host"]}, "not a part"),
        ({"parts": ["method", "method"]}, "signed once"),
        ({"algorithm": "md5"}, "hmac-sha256 or hmac-sha512"),
        ({"separator": "tab"}, "joined by"),
        ({"encoding": "base32"}, "hex or base64"),
        ({"header": ""}, "names the header"),
        ({"header": "Host"}, "controls request routing"),
        ({"timestamp_header": ""}, "name the header it goes in"),
        ({"nonce_header": ""}, "name the header it goes in"),
        ({"nonce_header": "x-signature"}, "a header of their own"),
        ({"timestamp_format": "rfc822"}, "unix, unix_ms or iso8601"),
        ({"secret_encoding": "rot13"}, "text, hex or base64"),
        ({"prefix": "line\nbreak"}, "printable ASCII"),
        ({"script": "return secret"}, "no setting named 'script'"),
        ({"key": "abc"}, "no setting named 'key'"),
    ],
)
def test_what_is_not_on_the_menu_is_refused(change: dict, said: str) -> None:
    with pytest.raises(ValueError, match=said):
        signing.rule_from({**RULE, **change}, SECRET)


def test_a_rule_that_would_send_the_secret_itself_is_refused() -> None:
    for prefix in (f"Key {SECRET} ", SECRET.encode().hex(), base64.b64encode(SECRET.encode())):
        text = prefix.decode() if isinstance(prefix, bytes) else prefix
        with pytest.raises(ValueError, match="would send the signing secret itself"):
            signing.rule_from({**RULE, "prefix": text}, SECRET)
    # …a secret given as hex, written out as the bytes it stands for.
    with pytest.raises(ValueError, match="would send the signing secret itself"):
        signing.rule_from(
            {**RULE, "secret_encoding": "hex", "prefix": "open sesame!"},
            b"open sesame!".hex(),
        )
    # Twin: a prefix that is not the secret stands.
    assert signing.rule_from({**RULE, "prefix": "HMAC keyId=7,sig="}, SECRET).prefix
    with pytest.raises(ValueError, match="at least 8 bytes"):
        signing.rule_from(RULE, "short")
    with pytest.raises(ValueError, match="is not hex"):
        signing.rule_from({**RULE, "secret_encoding": "hex"}, "not hex at all")
    with pytest.raises(ValueError, match="signing secret is required"):
        signing.rule_from(RULE, "")


# ── a stand-in that checks every signature ───────────────────────────────────


class SignedApi:
    """Answers 200 to a request whose signature, time and nonce are right —
    a nonce once only — and 401 with what was wrong to any other."""

    def __init__(self, secret: str = SECRET) -> None:
        self.secret = secret
        self.nonces: set[str] = set()

    def __call__(self, asked: Asked) -> Answer:
        signature = asked.headers.get("x-signature", "")
        stamp, nonce = asked.headers.get("x-timestamp", ""), asked.headers.get("x-nonce", "")
        if not signature:
            return 401, {}, "unsigned"
        if not stamp.isdigit() or abs(time.time() - int(stamp)) > 30:
            return 401, {}, "stale"
        if nonce in self.nonces:
            return 401, {}, "replayed"
        path, _, query = asked.path.partition("?")
        text = "\n".join(
            [asked.method, path, query, hashlib.sha256(asked.body).hexdigest(), stamp, nonce]
        )
        mac = hmac.new(self.secret.encode(), text.encode(), hashlib.sha256).hexdigest()
        if signature != "v1=" + mac:
            return 401, {}, "wrong signature"
        self.nonces.add(nonce)
        return 200, {"Content-Type": "text/plain"}, f"signed {asked.method} {asked.path}"


def _session(base: str, rule: dict | None = RULE, secret: str = SECRET) -> AuthSession:
    spec = build_auth_spec(
        kind=TargetAuthKind.API_KEY,
        config={"name": "X-Key-Id", "location": "header", **({"signing": rule} if rule else {})},
        secret={"key": "key-id-0042", **({"signing_secret": secret} if rule else {})},
    )
    return AuthSession(spec, base)


@pytest.fixture
def api():
    standin = Standin(SignedApi())
    try:
        yield standin
    finally:
        standin.stop()


def test_every_request_to_the_targets_origin_is_signed_as_it_is_sent(api) -> None:
    scan = client(_session(api.base), ctx=context(allow_destructive=True))
    scan.prepare()
    assert scan.get(api.url("/api/items?page=2&q=a%20b")).text == (
        "signed GET /api/items?page=2&q=a%20b"
    )
    # A second request has a nonce of its own: it is not a replay.
    assert scan.get(api.url("/api/items?page=2&q=a%20b")).status == 200
    # A body is part of what is signed.
    sent = scan.request("POST", api.url("/api/items"), body=b'{"name":"x"}')
    assert sent.text == "signed POST /api/items"
    # What is kept as proof shows the request as it left, signature included…
    assert sent.exchange is not None
    assert sent.exchange.request_headers["X-Signature"].startswith("v1=")
    # …and the secret is in none of it, and is masked wherever it turns up.
    assert all(SECRET not in v for a in api.asked for v in a.headers.values())
    assert scan.masked(f"key={SECRET}") == "key=[REDACTED:credential]"


def test_without_a_rule_nothing_is_added(api) -> None:
    scan = client(_session(api.base, rule=None))
    scan.prepare()
    assert scan.get(api.url("/api/items")).text == "unsigned"
    assert not {"x-signature", "x-timestamp", "x-nonce"} & set(api.asked[-1].headers)


def test_a_wrong_secret_is_the_targets_to_refuse(api) -> None:
    scan = client(_session(api.base, secret="another-secret-entirely"))
    scan.prepare()
    assert scan.get(api.url("/api/items")).text == "wrong signature"


def test_a_request_as_nobody_and_one_to_another_origin_are_not_signed(api) -> None:
    scan = client(_session(api.base))
    scan.prepare()
    assert scan.request("GET", api.url("/api/items"), anonymous=True).text == "unsigned"
    assert "x-key-id" not in api.asked[-1].headers
    other = Standin(lambda asked: (200, {}, "elsewhere"))
    try:
        scan.get(f"http://app.example.test:{other.port}/x")
        assert "x-signature" not in other.asked[-1].headers
    finally:
        other.stop()


def test_a_request_the_scope_refuses_is_neither_signed_nor_sent(api) -> None:
    signed: list[str] = []
    original = signing.sign

    def counting(rule, method, url, body=None, **kw):
        signed.append(url)
        return original(rule, method, url, body, **kw)

    scan = client(_session(api.base))
    scan.prepare()
    before = len(api.asked)
    transport.request_signing.sign = counting  # type: ignore[assignment]
    try:
        with pytest.raises(EgressDenied):
            scan.get("http://other.example.test/x")
        assert signed == [] and len(api.asked) == before
        scan.get(api.url("/ok"))
        assert signed == [api.url("/ok")]
    finally:
        transport.request_signing.sign = original  # type: ignore[assignment]


def test_the_two_of_a_pair_are_each_signed_with_a_nonce_of_their_own(api) -> None:
    scan = client(_session(api.base), ctx=context(allow_destructive=True))
    scan.prepare()
    first, second = scan.request_pair("POST", api.url("/api/orders"), body=b"n=1")
    assert first is not None and second is not None
    assert (first.text, second.text) == ("signed POST /api/orders",) * 2
    nonces = [a.headers["x-nonce"] for a in api.asked[-2:]]
    assert len(set(nonces)) == 2


def test_what_the_scans_browser_is_let_send_is_signed_where_the_body_is_known(api) -> None:
    scan = client(_session(api.base), ctx=context(allow_destructive=True))
    scan.prepare()
    url, headers, _logged = scan.admit("GET", api.url("/page"))
    assert headers["X-Signature"].startswith("v1=") and headers["X-Key-Id"] == "key-id-0042"
    # A write of a recorded flow has a body the browser made: this rule signs
    # the body, so that request cannot be signed here, and is counted.
    _url, flow_headers, _logged = scan.admit_flow("POST", api.url("/api/orders"))
    assert "X-Signature" not in flow_headers and scan.not_signed == 1
    # Twin: a rule that does not sign the body signs it.
    plain = {**RULE, "parts": ["method", "path", "timestamp", "nonce"]}
    other = client(_session(api.base, rule=plain), ctx=context(allow_destructive=True))
    other.prepare()
    _url, flow_headers, _logged = other.admit_flow("POST", api.url("/api/orders"))
    assert "X-Signature" in flow_headers and other.not_signed == 0


def test_an_account_of_its_own_rule_signs_with_it_and_one_without_with_the_targets(api) -> None:
    scan = client(_session(api.base))
    scan.prepare()
    without = _session(api.base, rule=None)
    scan.sign_in(without, "auditor")
    assert scan.request("GET", api.url("/a"), session=without).status == 200
    own = _session(api.base, secret="the-auditors-own-secret")
    scan.sign_in(own, "clerk")
    assert scan.request("GET", api.url("/a"), session=own).text == "wrong signature"
    # Both secrets are masked for the run.
    assert "the-auditors-own-secret" not in scan.masked("x the-auditors-own-secret y")


def test_the_engines_are_said_to_run_without_the_signature(api) -> None:
    session = _session(api.base)
    assert "without the signature" in session.engine_credentials_note()
    assert _session(api.base, rule=None).engine_credentials_note() == ""
