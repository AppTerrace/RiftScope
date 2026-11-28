"""HTTP Digest: the answer to a challenge is computed here, per request.

Held against the examples the standards print (RFC 7616 section 3.9.1 for
MD5 and SHA-256, RFC 2617 section 3.5), and against a stand-in on a loopback
socket that checks every answer for itself.
"""

from __future__ import annotations

import hashlib
import re
import secrets

import pytest

from app.enums import TargetAuthKind
from app.scanning import digest, transport
from app.scanning.auth import AuthError, AuthSession, build_auth_spec

from .sign_in_standins import Answer, Asked, Standin, client


@pytest.fixture(autouse=True)
def _no_outbound_proxy(monkeypatch) -> None:
    monkeypatch.setattr(transport, "_outbound_proxy_applies", lambda url: False)


def _param(header: str, name: str) -> str:
    found = re.search(rf'\b{name}=(?:"([^"]*)"|([^,\s]+))', header)
    assert found is not None, (name, header)
    return found.group(1) if found.group(1) is not None else found.group(2)


# ── the standards' own examples ──────────────────────────────────────────────

_RFC7616 = (
    'Digest realm="http-auth@example.org", qop="auth, auth-int", algorithm={algorithm}, '
    'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", '
    'opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"'
)


@pytest.mark.parametrize(
    ("algorithm", "response"),
    [
        ("MD5", "8ca523f5e9506fed4657c9700eebdbec"),
        ("SHA-256", "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"),
    ],
)
def test_the_examples_of_rfc_7616(algorithm: str, response: str) -> None:
    (challenge,) = digest.challenges(_RFC7616.format(algorithm=algorithm))
    header = digest.answer(
        challenge,
        "Mufasa",
        "Circle of Life",
        "GET",
        "/dir/index.html",
        nc=1,
        cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
    )
    assert _param(header, "response") == response
    assert _param(header, "username") == "Mufasa"
    assert _param(header, "realm") == "http-auth@example.org"
    assert _param(header, "uri") == "/dir/index.html"
    assert _param(header, "algorithm") == algorithm
    assert _param(header, "qop") == "auth" and _param(header, "nc") == "00000001"
    assert _param(header, "opaque") == "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"


def test_the_example_of_rfc_2617() -> None:
    (challenge,) = digest.challenges(
        'Digest realm="testrealm@host.com", qop="auth,auth-int", '
        'nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41"'
    )
    header = digest.answer(
        challenge, "Mufasa", "Circle Of Life", "GET", "/dir/index.html", nc=1, cnonce="0a4f113b"
    )
    assert _param(header, "response") == "6629fae49393a05397450978507c4ef1"


def test_both_challenges_of_rfc_7616_are_read_and_the_stronger_is_answered() -> None:
    both = _RFC7616.format(algorithm="SHA-256") + ", " + _RFC7616.format(algorithm="MD5")
    offered = digest.challenges(both)
    assert [c.algorithm for c in offered] == ["SHA-256", "MD5"]
    # …in whichever order the target names them.
    other = _RFC7616.format(algorithm="MD5") + "\n" + _RFC7616.format(algorithm="SHA-256")
    assert [c.algorithm for c in digest.challenges(other)] == ["SHA-256", "MD5"]


def test_a_user_name_is_hashed_where_the_challenge_asks() -> None:
    (challenge,) = digest.challenges(
        'Digest realm="api@example.org", qop=auth, algorithm=SHA-512-256, nonce="abc", '
        "userhash=true"
    )
    header = digest.answer(challenge, "Jäsøn Doe", "pw", "GET", "/doc.json", cnonce="c")
    hashed = hashlib.new("sha512_256", "Jäsøn Doe:api@example.org".encode()).hexdigest()
    assert _param(header, "username") == hashed
    assert "userhash=true" in header and "Jäsøn" not in header


@pytest.mark.parametrize(
    "header",
    [
        "",
        'Basic realm="files"',
        "Negotiate",
        'Digest realm="x", nonce="n", qop="auth-int"',  # a hash over the body: not computed
        'Digest realm="x", nonce="n", algorithm=WHIRLPOOL',
        'Digest realm="x"',  # no nonce: nothing to answer
        'Digest realm="x", nonce="a\\"b"',  # nothing of a challenge may end the quoted string
    ],
)
def test_what_is_not_a_digest_challenge_this_can_answer_is_left(header: str) -> None:
    assert digest.challenges(header) == []


def test_a_digest_challenge_beside_another_scheme_is_found() -> None:
    (challenge,) = digest.challenges('Basic realm="files", Digest realm="vault", nonce="n1"')
    assert (challenge.realm, challenge.nonce, challenge.qop) == ("vault", "n1", "")
    # The oldest form: no qop, so no counter and no nonce of the client's.
    header = digest.answer(challenge, "mira", "pw", "GET", "/", cnonce="c")
    assert "qop=" not in header and "nc=" not in header and "algorithm" not in header


# ── a stand-in that checks every answer ──────────────────────────────────────


class Gate:
    """Serves ``/open`` to anybody and everything else to whoever answers
    its Digest challenge for ``user`` and ``password``."""

    def __init__(self, user: str, password: str, algorithm: str = "SHA-256") -> None:
        self.user, self.password, self.algorithm = user, password, algorithm
        self.realm = "vault"
        self.nonce = secrets.token_hex(8)
        self.counters: list[int] = []
        self.challenged = 0

    def retire_nonce(self) -> None:
        self.nonce = secrets.token_hex(8)

    def _h(self, text: str) -> str:
        name = {"MD5": "md5", "SHA-256": "sha256"}[self.algorithm]
        return hashlib.new(name, text.encode()).hexdigest()

    def _challenge(self, stale: bool = False) -> Answer:
        self.challenged += 1
        value = (
            f'Digest realm="{self.realm}", qop="auth", algorithm={self.algorithm}, '
            f'nonce="{self.nonce}"' + (", stale=true" if stale else "")
        )
        return 401, {"WWW-Authenticate": value}, "sign in"

    def __call__(self, asked: Asked) -> Answer:
        if asked.path.startswith("/open"):
            return 200, {}, "for anybody"
        header = asked.headers.get("authorization", "")
        if not header.startswith("Digest "):
            return self._challenge()
        if _param(header, "nonce") != self.nonce:
            return self._challenge(stale=True)
        a1 = self._h(f"{self.user}:{self.realm}:{self.password}")
        a2 = self._h(f"{asked.method}:{_param(header, 'uri')}")
        count, cnonce = _param(header, "nc"), _param(header, "cnonce")
        expected = self._h(f"{a1}:{self.nonce}:{count}:{cnonce}:auth:{a2}")
        if (
            _param(header, "response") != expected
            or _param(header, "uri") != asked.path
            or _param(header, "username") != self.user
        ):
            return self._challenge()
        self.counters.append(int(count, 16))
        return 200, {}, f"hello {self.user}"


def _session(base: str, password: str = "s3cret-passw0rd", **config: object) -> AuthSession:  # noqa: S107
    spec = build_auth_spec(
        kind=TargetAuthKind.DIGEST,
        config={"username": "mira", **config},
        secret={"password": password},
    )
    return AuthSession(spec, base)


@pytest.fixture
def gate():
    held = Gate("mira", "s3cret-passw0rd")
    standin = Standin(held)
    standin.gate = held  # type: ignore[attr-defined]
    try:
        yield standin
    finally:
        standin.stop()


@pytest.mark.parametrize("algorithm", ["SHA-256", "MD5"])
def test_a_challenge_is_answered_and_later_requests_are_answered_in_advance(algorithm) -> None:
    held = Gate("mira", "s3cret-passw0rd", algorithm)
    standin = Standin(held)
    try:
        session = _session(standin.base)
        scan = client(session)
        scan.prepare()
        # The login asked the target's own address: challenged once, answered.
        assert session.verified and scan.session_state == "verified"
        assert held.challenged == 1 and held.counters == [1]
        assert [r.status for r in scan.records] == [401, 200]
        assert scan.records[0].asked_again  # not a request that looked at nothing
        # From here on each request carries its answer: one request each, the
        # counter one higher, the address of each in its own hash.
        assert scan.get(standin.url("/accounts?id=7")).text == "hello mira"
        assert scan.get(standin.url("/reports")).status == 200
        assert held.challenged == 1 and held.counters == [1, 2, 3]
        assert len(scan.records) == 4
    finally:
        standin.stop()


def test_a_nonce_gone_stale_is_answered_again_with_the_new_one(gate) -> None:
    scan = client(_session(gate.base))
    scan.prepare()
    gate.gate.retire_nonce()
    assert scan.get(gate.url("/accounts")).text == "hello mira"
    assert gate.gate.challenged == 2 and gate.gate.counters == [1, 1]
    assert scan.session_state == "verified" and not scan.session_was_lost


def test_a_wrong_password_fails_the_login_and_is_not_tried_over_and_over(gate) -> None:
    session = _session(gate.base, password="not-the-passw0rd")
    scan = client(session)
    with pytest.raises(AuthError, match="did not take the Digest user name and password"):
        scan.prepare()
    # Asked, challenged, answered, refused: two requests, not a loop.
    assert [r.status for r in scan.records] == [401, 401]
    # The password is in no request: only what was hashed from it.
    sent = " ".join(v for a in gate.asked for v in a.headers.values())
    assert "not-the-passw0rd" not in sent


def test_an_address_that_never_asks_leaves_the_session_unverified() -> None:
    standin = Standin(lambda asked: (200, {}, "for anybody"))
    try:
        session = _session(standin.base)
        scan = client(session)
        scan.prepare()
        assert scan.session_state == "unverified"
        assert "did not ask for Digest credentials" in scan.session_note
        # Twin of the answered challenge: nothing was sent that nobody asked for.
        assert all("authorization" not in a.headers for a in standin.asked)
    finally:
        standin.stop()


def test_a_target_that_asks_for_basic_is_not_sent_a_digest_answer() -> None:
    standin = Standin(lambda asked: (401, {"WWW-Authenticate": 'Basic realm="files"'}, "no"))
    try:
        session = _session(standin.base)
        scan = client(session)
        scan.prepare()  # nothing here asks for Digest: unverified, not refused
        assert scan.get(standin.url("/files")).status == 401
        assert len(standin.asked) == 2  # each asked once: a Basic challenge is not answered
        assert all("authorization" not in a.headers for a in standin.asked)
    finally:
        standin.stop()


def test_a_request_as_nobody_carries_no_answer_and_another_host_port_neither(gate) -> None:
    scan = client(_session(gate.base))
    scan.prepare()
    assert scan.request("GET", gate.url("/accounts"), anonymous=True).status == 401
    assert "authorization" not in gate.asked[-1].headers
    # …and it was not taken for the session having been lost.
    assert scan.session_state == "verified" and scan.relogins == 0
    # The same name on another port is not the target's own origin.
    other = Standin(lambda asked: (200, {}, "elsewhere"))
    try:
        scan.get(f"http://app.example.test:{other.port}/x")
        assert "authorization" not in other.asked[-1].headers
    finally:
        other.stop()


def test_the_logged_in_check_decides_where_there_is_one(gate) -> None:
    session = _session(gate.base, logged_in_url=gate.url("/me"), logged_in_contains="hello mira")
    scan = client(session)
    scan.prepare()
    assert session.verified and gate.paths() == ["/me", "/me"]
    wrong = _session(gate.base, password="another-passw0rd", logged_in_url=gate.url("/me"))
    with pytest.raises(AuthError, match="did not take the Digest"):
        client(wrong).prepare()


def test_the_password_is_masked_and_part_of_what_a_scrubber_knows(gate) -> None:
    session = _session(gate.base)
    scan = client(session)
    scan.prepare()
    assert "s3cret-passw0rd" in session.secret_values()
    assert scan.masked("it said s3cret-passw0rd") == "it said [REDACTED:credential]"


def test_a_digest_login_needs_a_user_name_and_a_password() -> None:
    with pytest.raises(ValueError, match="user name is required"):
        build_auth_spec(kind=TargetAuthKind.DIGEST, config={}, secret={"password": "x"})
    with pytest.raises(ValueError, match="password is required"):
        build_auth_spec(kind=TargetAuthKind.DIGEST, config={"username": "mira"}, secret={})
    with pytest.raises(ValueError, match="no colon"):
        build_auth_spec(
            kind=TargetAuthKind.DIGEST, config={"username": "a:b"}, secret={"password": "x"}
        )
