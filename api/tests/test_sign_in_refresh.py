"""A session renewed through a refresh address before a whole sign-in is tried.

The stand-in is an API on a loopback socket that hands out access tokens with
an expiry of their own and a refresh token beside them, and forgets a token
when a test tells it to. The scan's client sends to it for real.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
from urllib.parse import parse_qs

import pytest

from app.enums import TargetAuthKind
from app.scanning import auth as auth_module
from app.scanning import transport
from app.scanning.auth import AuthError, AuthSession, build_auth_spec
from app.scanning.transport import ScopedHttpClient, SessionGone

from .sign_in_standins import Answer, Asked, Standin, client, context

PASSWORD = "correct-horse-battery"


@pytest.fixture(autouse=True)
def _no_outbound_proxy(monkeypatch) -> None:
    monkeypatch.setattr(transport, "_outbound_proxy_applies", lambda url: False)


def _jwt(lives: float) -> str:
    def part(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    claims = {"sub": "mira", "exp": int(time.time() + lives), "jti": secrets.token_hex(6)}
    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(claims)}.c2lnbmF0dXJl"


_JSON = {"Content-Type": "application/json"}


class TokenApi:
    """An API that signs in by JSON, serves ``/api/…`` to the bearer of a
    token it issued and still holds, and renews at ``/oauth/token``."""

    def __init__(self, lives: float = 3600.0, rotate: bool = True, json_refresh: bool = False):
        self.lives, self.rotate, self.json_refresh = lives, rotate, json_refresh
        self.tokens: set[str] = set()
        self.refresh_tokens: set[str] = set()
        self.logins = 0
        self.refreshes: list[dict] = []
        self.refuse_refresh = False

    def issue(self) -> dict:
        access, renew = _jwt(self.lives), "rt-" + secrets.token_hex(12)
        self.tokens.add(access)
        self.refresh_tokens.add(renew)
        return {"access_token": access, "refresh_token": renew, "token_type": "Bearer"}

    def forget_access_tokens(self) -> None:
        self.tokens.clear()

    def __call__(self, asked: Asked) -> Answer:
        if asked.path == "/api/login" and asked.method == "POST":
            sent = json.loads(asked.body or b"{}")
            if sent.get("password") != PASSWORD:
                return 401, _JSON, '{"error":"bad credentials"}'
            self.logins += 1
            return 200, _JSON, json.dumps(self.issue())
        if asked.path == "/oauth/token" and asked.method == "POST":
            if self.json_refresh:
                sent = json.loads(asked.body or b"{}")
                grant, given = sent.get("grant_type"), sent.get("refreshToken")
            else:
                fields = parse_qs(asked.body.decode())
                sent = {k: v[0] for k, v in fields.items()}
                grant, given = sent.get("grant_type"), sent.get("refresh_token")
            self.refreshes.append({**sent, "authorization": asked.headers.get("authorization")})
            if self.refuse_refresh or grant != "refresh_token" or given not in self.refresh_tokens:
                return 400, _JSON, '{"error":"invalid_grant"}'
            if self.rotate:
                self.refresh_tokens.discard(given)
                return 200, _JSON, json.dumps(self.issue())
            access = _jwt(self.lives)
            self.tokens.add(access)
            return 200, _JSON, json.dumps({"access_token": access})
        if asked.path == "/public":
            return 200, {}, "for anybody"
        if asked.path == "/always-401":
            return 401, {}, "not for you"
        token = asked.headers.get("authorization", "").removeprefix("Bearer ")
        if token not in self.tokens:
            return 401, _JSON, '{"error":"unauthorized"}'
        return 200, {}, f"hello mira at {asked.path}"


@pytest.fixture
def api():
    standin = Standin(TokenApi())
    standin.api = standin.handler  # type: ignore[attr-defined]
    try:
        yield standin
    finally:
        standin.stop()


def _login(standin: Standin, **config) -> AuthSession:
    spec = build_auth_spec(
        kind=TargetAuthKind.FORM,
        config={
            "login_url": standin.url("/api/login"),
            "login_format": "json",
            "username_field": "email",
            "username": "mira@example.test",
            "refresh_url": standin.url("/oauth/token"),
            **config,
        },
        secret={"password": PASSWORD},
    )
    return AuthSession(spec, standin.base)


def _pasted(standin: Standin, tokens: dict, **config) -> AuthSession:
    spec = build_auth_spec(
        kind=TargetAuthKind.HEADER,
        config={"refresh_url": standin.url("/oauth/token"), **config},
        secret={
            "header_value": f"Bearer {tokens['access_token']}",
            "refresh_token": tokens["refresh_token"],
        },
    )
    return AuthSession(spec, standin.base)


# ── a login's own refresh token ──────────────────────────────────────────────


def test_a_token_about_to_end_is_renewed_before_the_next_request(api) -> None:
    api.api.lives = 45.0  # each token says it ends within the minute
    session = _login(api)
    scan = client(session)
    scan.prepare()
    first = session.bearer_token()
    assert scan.get(api.url("/api/a")).text == "hello mira at /api/a"
    # Renewed first: one request to the refresh address, the standard OAuth2
    # form, without the token it replaces.
    assert api.paths() == ["/api/login", "/oauth/token", "/api/a"]
    (sent,) = api.api.refreshes
    assert sent["grant_type"] == "refresh_token" and sent["refresh_token"].startswith("rt-")
    assert sent["authorization"] is None
    assert session.bearer_token() != first and scan.refreshes == 1
    assert api.asked[-1].headers["authorization"] == f"Bearer {session.bearer_token()}"
    # Not a sign-in: the password was sent once, and the session was never lost.
    assert api.api.logins == 1 and scan.relogins == 0 and not scan.session_was_lost


def test_a_token_with_time_left_is_not_renewed(api) -> None:
    scan = client(_login(api))
    scan.prepare()
    for path in ("/api/a", "/api/b", "/api/c"):
        assert scan.get(api.url(path)).status == 200
    assert api.api.refreshes == [] and scan.refreshes == 0


def test_a_logged_out_answer_is_met_with_a_refresh_before_a_sign_in(api) -> None:
    session = _login(api)
    scan = client(session)
    scan.prepare()
    api.api.forget_access_tokens()  # the target no longer takes the token
    assert scan.get(api.url("/api/a")).text == "hello mira at /api/a"
    assert api.paths() == ["/api/login", "/api/a", "/oauth/token", "/api/a"]
    assert api.api.logins == 1 and scan.relogins == 0 and scan.refreshes == 1
    assert scan.session_state == "verified"


def test_a_refresh_that_fails_falls_back_to_signing_in(api) -> None:
    session = _login(api)
    scan = client(session)
    scan.prepare()
    api.api.forget_access_tokens()
    api.api.refuse_refresh = True
    assert scan.get(api.url("/api/a")).text == "hello mira at /api/a"
    assert api.paths() == ["/api/login", "/api/a", "/oauth/token", "/api/login", "/api/a"]
    assert api.api.logins == 2 and scan.relogins == 1 and scan.refreshes == 0
    assert "HTTP 400 without an access token" in session.refresh_note


def test_a_refresh_address_that_keeps_failing_is_not_asked_for_ever(api) -> None:
    session = _login(api)
    scan = client(session)
    scan.prepare()
    api.api.refuse_refresh = True
    for path in ("/api/a", "/api/b", "/api/c", "/api/d"):
        api.api.forget_access_tokens()
        assert scan.get(api.url(path)).status == 200
    # Each login brings a new refresh token and a new start; a refresh token
    # that failed is not offered again and again in between.
    asked = api.paths()
    assert asked.count("/oauth/token") <= asked.count("/api/login")
    assert scan.relogins == 4


def test_a_rotated_refresh_token_is_the_one_sent_next(api) -> None:
    api.api.lives = 45.0
    scan = client(_login(api))
    scan.prepare()
    scan.get(api.url("/api/a"))
    scan.get(api.url("/api/b"))
    first, second = api.api.refreshes
    assert first["refresh_token"] != second["refresh_token"]
    assert api.asked[-1].path == "/api/b" and len(api.asked) == 5


def test_the_json_form_of_a_refresh(api) -> None:
    api.api.json_refresh = True
    api.api.lives = 45.0
    session = _login(
        api,
        refresh_format="json",
        refresh_field="refreshToken",
        refresh_fields={"client_id": "web-app"},
    )
    scan = client(session)
    scan.prepare()
    assert scan.get(api.url("/api/a")).status == 200
    (sent,) = api.api.refreshes
    assert sent["client_id"] == "web-app" and sent["grant_type"] == "refresh_token"
    assert api.asked[1].headers["content-type"] == "application/json"


def test_every_token_old_and_new_is_masked(api) -> None:
    api.api.lives = 45.0
    session = _login(api)
    scan = client(session)
    scan.prepare()
    old_access = session.bearer_token()
    old_refresh = session._refresh_token
    scan.get(api.url("/api/a"))
    new_access, new_refresh = session.bearer_token(), session._refresh_token
    assert len({old_access, new_access, old_refresh, new_refresh}) == 4
    said = f"{old_access} {new_access} {old_refresh} {new_refresh}"
    assert scan.masked(said) == " ".join(["[REDACTED:credential]"] * 4)
    for secret in (new_access, new_refresh, old_access, old_refresh):
        assert secret in session.secret_values()
    # The refresh went through the request log like a request of the login:
    # one line, the address, nothing of the token.
    logged = [r for r in scan.records if r.url.endswith("/oauth/token")]
    assert len(logged) == 1 and logged[0].method == "POST" and logged[0].status == 200


# ── pasted credentials with a refresh token ──────────────────────────────────


def test_a_pasted_token_is_renewed_where_it_would_have_ended_the_scan(api) -> None:
    api.api.lives = 45.0
    tokens = api.api.issue()
    session = _pasted(api, tokens)
    scan = client(session)
    scan.prepare()
    assert scan.get(api.url("/api/a")).text == "hello mira at /api/a"
    renewed = api.asked[-1].headers["authorization"]
    assert renewed.startswith("Bearer ") and renewed != f"Bearer {tokens['access_token']}"
    assert session.bearer_token() == renewed.removeprefix("Bearer ")
    assert session.engine_headers() == {"Authorization": renewed}
    assert scan.masked(renewed) == "[REDACTED:credential]"


def test_a_pasted_token_that_has_ended_is_renewed_at_the_login(api) -> None:
    api.api.lives = -30.0  # it ended half a minute ago
    tokens = api.api.issue()
    api.api.lives = 3600.0
    scan = client(_pasted(api, tokens))
    scan.prepare()
    assert api.paths() == ["/oauth/token"]
    assert scan.get(api.url("/api/a")).status == 200
    # Twin: the same token with no way to renew it fails the login, as before.
    spec = build_auth_spec(
        kind=TargetAuthKind.HEADER,
        config={},
        secret={"header_value": f"Bearer {tokens['access_token']}"},
    )
    with pytest.raises(AuthError, match="says it expired on"):
        client(AuthSession(spec, api.base)).prepare()


def test_a_pasted_token_that_cannot_be_renewed_ends_the_asking_as_before(api, monkeypatch) -> None:
    tokens = api.api.issue()
    api.api.refuse_refresh = True
    scan = client(_pasted(api, tokens))
    scan.prepare()
    assert scan.get(api.url("/api/a")).status == 200
    later = time.time() + 7200
    monkeypatch.setattr(time, "time", lambda: later)
    with pytest.raises(SessionGone):
        scan.get(api.url("/api/b"))
    # The refresh was tried once for that expiry, not before every request.
    with pytest.raises(SessionGone):
        scan.get(api.url("/api/c"))
    assert api.paths().count("/oauth/token") == 1


def test_a_path_that_answers_401_to_everyone_is_not_renewed_for_twice(api) -> None:
    tokens = api.api.issue()
    scan = client(_pasted(api, tokens))
    scan.prepare()
    assert scan.get(api.url("/always-401")).status == 401
    assert scan.get(api.url("/always-401")).status == 401
    assert scan.get(api.url("/api/a")).status == 200
    assert api.paths().count("/oauth/token") == 1
    assert scan.session_state != "lost"


def test_a_header_other_than_authorization_is_renewed_in_place() -> None:
    held: dict = {"token": "first-token-123456"}

    def handler(asked: Asked) -> Answer:
        if asked.path == "/renew":
            held["token"] = "second-token-654321"
            return 200, _JSON, json.dumps({"token": held["token"]})
        ok = asked.headers.get("x-auth-token") == held["token"]
        return (200, {}, "in") if ok else (401, {}, "out")

    standin = Standin(handler)
    try:
        spec = build_auth_spec(
            kind=TargetAuthKind.HEADER,
            config={"header_name": "X-Auth-Token", "refresh_url": standin.url("/renew")},
            secret={"header_value": "first-token-123456", "refresh_token": "rt-abcdef123456"},
        )
        session = AuthSession(spec, standin.base)
        scan = client(session)
        scan.prepare()
        held["token"] = "revoked-meanwhile"
        assert scan.get(standin.url("/x")).text == "in"
        assert standin.asked[-1].headers["x-auth-token"] == "second-token-654321"
        assert "authorization" not in standin.asked[-1].headers
    finally:
        standin.stop()


# ── where a refresh may go ───────────────────────────────────────────────────


def _stubbed(session: AuthSession, answers: dict) -> tuple[ScopedHttpClient, list]:
    sent: list[tuple[str, str, dict, bytes | None]] = []

    def sender(method, url, timeout, headers, body):
        sent.append((method, url, dict(headers or {}), body))
        return answers.get(url, (200, {}, "ok"))

    scan = client(
        session,
        sender=sender,
        ctx=context(allowed_ports=frozenset({443})),
        extra_headers={"X-Scan": "riftscope"},
    )
    return scan, sent


def _at_provider(refresh_url: str, hosts: list[str]) -> AuthSession:
    spec = build_auth_spec(
        kind=TargetAuthKind.HEADER,
        config={"refresh_url": refresh_url, "sign_in_hosts": hosts},
        secret={"header_value": f"Bearer {_jwt(30)}", "refresh_token": "rt-abcdef123456"},
    )
    return AuthSession(spec, "https://app.example.test")


def test_a_refresh_may_go_to_a_named_sign_in_host_and_carries_nothing_of_the_targets() -> None:
    url = "https://login.example.test/oauth/token"
    answer = (200, {"content-type": "application/json"}, json.dumps({"access_token": _jwt(3600)}))
    scan, sent = _stubbed(_at_provider(url, ["login.example.test"]), {url: answer})
    scan.prepare()
    (method, asked, headers, body) = sent[0]
    assert (method, asked) == ("POST", url)
    assert b"grant_type=refresh_token" in body and b"refresh_token=rt-abcdef123456" in body
    # Not the target's extra headers, not its token, no cookie: the refresh
    # token and the fields of the refresh, and nothing else.
    assert not {"x-scan", "authorization", "cookie"} & {k.lower() for k in headers}
    assert scan.refreshes == 1
    # Logged like a request of the login, and the token it sent is masked.
    assert [(r.method, r.url, r.allowed) for r in scan.records] == [("POST", url, True)]


@pytest.mark.parametrize(
    ("url", "hosts"),
    [
        ("https://elsewhere.example.test/oauth/token", ["login.example.test"]),  # not named
        ("https://login.example.test:8443/oauth/token", ["login.example.test"]),  # another port
    ],
)
def test_a_refresh_goes_nowhere_else(url: str, hosts: list[str]) -> None:
    scan, sent = _stubbed(_at_provider(url, hosts), {})
    scan.prepare()  # the pasted token still has half a minute: the login stands
    assert sent == [] and scan.refreshes == 0
    refused = [r for r in scan.records if not r.allowed]
    assert len(refused) == 1 and refused[0].url == url


@pytest.mark.parametrize(
    ("url", "hosts"),
    [
        ("http://app.example.test/oauth/token", []),  # the target's own host
        ("http://login.example.test/oauth/token", ["login.example.test"]),  # a sign-in host
    ],
)
def test_a_refresh_token_is_not_sent_in_the_clear_for_a_target_reached_over_tls(
    url: str, hosts: list[str]
) -> None:
    session = _at_provider(url, hosts)
    scan, sent = _stubbed(session, {})
    scan.prepare()
    assert sent == [] and scan.records == []
    assert "not sent unencrypted" in session.refresh_note and not session.can_refresh


def test_only_the_refresh_address_itself_is_let_through_to_a_sign_in_host() -> None:
    url = "https://login.example.test/oauth/token"
    scan, sent = _stubbed(_at_provider(url, ["login.example.test"]), {})
    with pytest.raises(transport.EgressDenied):
        scan._login_send("GET", "https://login.example.test/userinfo", {}, None)
    with pytest.raises(transport.EgressDenied):
        scan.get("https://login.example.test/oauth/token")
    assert sent == []


# ── the settings ─────────────────────────────────────────────────────────────


def test_what_a_refresh_address_cannot_go_with_is_refused() -> None:
    with pytest.raises(ValueError, match="goes with a form or JSON login"):
        build_auth_spec(
            kind=TargetAuthKind.COOKIE,
            config={"refresh_url": "https://app.example.test/renew"},
            secret={"cookie": "sid=abcdefgh1234"},
        )
    with pytest.raises(ValueError, match="paste the one that was issued"):
        build_auth_spec(
            kind=TargetAuthKind.HEADER,
            config={"refresh_url": "https://app.example.test/renew"},
            secret={"header_value": "Bearer abcdefgh1234"},
        )
    with pytest.raises(ValueError, match="goes in its own setting"):
        build_auth_spec(
            kind=TargetAuthKind.HEADER,
            config={
                "refresh_url": "https://app.example.test/renew",
                "refresh_fields": {"token": "rt-abcdef123456"},
            },
            secret={"header_value": "Bearer abcdefgh1234", "refresh_token": "rt-abcdef123456"},
        )
    with pytest.raises(ValueError, match="'form' or 'json'"):
        build_auth_spec(
            kind=TargetAuthKind.HEADER,
            config={"refresh_url": "https://app.example.test/renew", "refresh_format": "xml"},
            secret={"header_value": "Bearer abcdefgh1234", "refresh_token": "rt-abcdef123456"},
        )
    with pytest.raises(ValueError, match="sign-in hosts go with"):
        build_auth_spec(
            kind=TargetAuthKind.HEADER,
            config={"sign_in_hosts": ["login.example.test"]},
            secret={"header_value": "Bearer abcdefgh1234"},
        )


def test_a_refresh_token_is_found_where_a_login_puts_it() -> None:
    headers = {"content-type": "application/json"}
    find = auth_module.find_refresh_token
    assert find(headers, '{"access_token":"a","refresh_token":"rt-12345678"}') == "rt-12345678"
    assert find(headers, '{"data":{"refreshToken":"rt-12345678"}}') == "rt-12345678"
    assert find(headers, '{"error":"x","refresh_token":"rt-12345678"}') == ""
    assert find(headers, '{"csrf":{"refresh_token":"rt-12345678"}}') == ""
    assert find({"content-type": "text/html"}, '{"refresh_token":"rt-12345678"}') == ""
