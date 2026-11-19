"""Logins that take more than one request (app/scanning/auth.py): a password
asked for on a second page, a one-time code (app/scanning/totp.py), and the
tokens an application expects a login to repeat in a header.

Each target here is a few lines that answer as such a login does; the session
is driven with a sender of the test's own, so nothing is on the network.
"""

import json
from types import SimpleNamespace
from urllib.parse import parse_qs

import pytest

from app.enums import TargetAuthKind
from app.rbac import Role
from app.scanning import totp
from app.scanning.auth import AuthError, AuthSession, build_auth_spec
from app.scanning.planner import login_requests

SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # RFC 6238's "12345678901234567890"
SITE = "https://t.test"


# ── The arithmetic ───────────────────────────────────────────────────────────


def test_codes_are_the_ones_the_rfc_gives() -> None:
    # RFC 6238, appendix B (SHA-1), eight digits; six are their last six.
    for at, eight in ((59, "94287082"), (1111111109, "07081804"), (2000000000, "69279037")):
        assert totp.code(SECRET, at, digits=8) == eight
        assert totp.code(SECRET, at) == eight[2:]
    assert totp.counter(59) == 1 and totp.seconds_left(59) == 1


def test_a_secret_is_read_as_an_enrolment_screen_shows_it() -> None:
    grouped = "gezd gnbv gy3t qojq gezd gnbv gy3t qojq"
    uri = f"otpauth://totp/Shop:scanner@example.test?secret={SECRET}&issuer=Shop"
    assert totp.normalize_secret(grouped) == totp.normalize_secret(uri) == SECRET
    for bad in ("", "not base32 !!", "otpauth://totp/x?issuer=y", "ABCD"):
        with pytest.raises(ValueError):
            totp.normalize_secret(bad)


# ── A scripted login ─────────────────────────────────────────────────────────


def _form(body: bytes | None) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs((body or b"").decode(), keep_blank_values=True).items()}


def _page(*inputs: str, action: str = "") -> str:
    fields = "".join(inputs)
    return f'<html><form method="post" action="{action}">{fields}</form></html>'


def _input(name: str, kind: str = "text", value: str = "") -> str:
    return f'<input type="{kind}" name="{name}" value="{value}">'


def _session(config: dict, secret: dict, at: float = 59.0):
    spec = build_auth_spec(kind=TargetAuthKind.FORM, config=config, secret=secret)
    session = AuthSession(spec)
    time = SimpleNamespace(now=at, slept=[])

    def sleep(seconds: float) -> None:
        time.slept.append(seconds)
        time.now += seconds

    session.clock = lambda: time.now
    session.sleep = sleep
    return session, time


def test_a_password_asked_for_on_a_second_page() -> None:
    seen: list[tuple[str, str, dict]] = []

    def send(method, url, headers, body):
        fields = _form(body)
        seen.append((method, url.replace(SITE, ""), fields))
        if url.endswith("/login") and method == "GET":
            return 200, {}, _page(_input("email"), _input("csrf", "hidden", "t1"))
        if url.endswith("/login"):
            ok = fields == {"email": "a@example.test", "csrf": "t1"}
            page = _page(
                _input("pass", "password"), _input("step", "hidden", "t2"), action="/login/password"
            )
            return (200, {}, page) if ok else (400, {}, "bad request")
        if url.endswith("/login/password"):
            if fields == {"pass": "pw", "step": "t2"}:
                return 302, {"location": "/home", "set-cookie": "sid=session-0123456789"}, ""
            return 200, {}, _page(_input("pass", "password"), _input("step", "hidden", "t2"))
        return 200, {}, "<html>home</html>"

    config = {
        "login_url": f"{SITE}/login",
        "username_field": "email",
        "password_field": "pass",
        "username": "a@example.test",
        "two_page_login": True,
    }
    session, _ = _session(config, {"password": "pw"})
    session.login(send)
    assert session.cookie_header() == "sid=session-0123456789"
    # The username alone first — the password never rides on the first request.
    assert seen[1] == ("POST", "/login", {"email": "a@example.test", "csrf": "t1"})
    assert seen[2] == ("POST", "/login/password", {"pass": "pw", "step": "t2"})

    wrong, _ = _session(config, {"password": "not-it"})
    with pytest.raises(AuthError, match="the password was not accepted"):
        wrong.login(send)

    # A first step that does not lead to the password's form says so.
    lost, _ = _session({**config, "password_field": "passwd"}, {"password": "pw"})
    with pytest.raises(AuthError, match="no field named 'passwd'"):
        lost.login(send)


def _mfa_site(seen: list, *, digits: int = 6):
    """Password at /login, then a code at /mfa — good once, for the step it
    was made in."""
    used: set[str] = set()

    def send(method, url, headers, body):
        fields = _form(body)
        seen.append((method, url.replace(SITE, ""), fields))
        if url.endswith("/login") and method == "GET":
            return 200, {}, _page(_input("username"), _input("password", "password"))
        if url.endswith("/login"):
            if fields.get("password") != "pw":
                return 200, {}, _page(_input("username"), _input("password", "password"))
            return 302, {"location": "/mfa", "set-cookie": "pre=half-way-0123456789"}, ""
        if url.endswith("/mfa") and method == "GET":
            return 200, {}, _page(_input("code"), _input("mfa_token", "hidden", "m1"))
        if url.endswith("/mfa"):
            right = totp.code(SECRET, send.now(), digits=digits)
            if (
                fields.get("code") == right
                and right not in used
                and fields.get("mfa_token") == "m1"
            ):
                used.add(right)
                return 302, {"location": "/home", "set-cookie": "sid=session-0123456789"}, ""
            return 200, {}, _page(_input("code"), _input("mfa_token", "hidden", "m1"))
        return 200, {}, "<html>home</html>"

    return send


_MFA = {"login_url": f"{SITE}/login", "username": "u", "totp_field": "code"}


def test_a_one_time_code_on_the_page_after_the_password() -> None:
    seen: list = []
    send = _mfa_site(seen)
    session, time = _session(_MFA, {"password": "pw", "totp_secret": SECRET})
    send.now = lambda: time.now
    session.login(send)
    assert "sid=session-0123456789" in session.cookie_header()
    # The code went into the form the login led to, with that form's hidden field.
    assert seen[-2] == ("POST", "/mfa", {"code": "287082", "mfa_token": "m1"})
    assert "287082" not in json.dumps(seen[:-2])

    # A code is good once: a login again in the same half-minute waits for the next.
    session.invalidate()
    session.login(send)
    assert time.slept and 0 < time.slept[0] <= 30.5
    assert seen[-2][2]["code"] == totp.code(SECRET, time.now) != "287082"


def test_a_code_that_is_not_taken_is_said_to_be() -> None:
    seen: list = []
    send = _mfa_site(seen)
    other = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    session, time = _session(_MFA, {"password": "pw", "totp_secret": other})
    send.now = lambda: time.now
    with pytest.raises(AuthError) as e:
        session.login(send)
    assert "the one-time code was not accepted" in str(e.value) and "clock" in str(e.value)


def test_a_one_time_code_sent_with_the_password() -> None:
    seen: list = []

    def send(method, url, headers, body):
        fields = _form(body)
        seen.append((method, fields))
        if method == "GET" and url.endswith("/home"):
            return 200, {}, "<html>home</html>"
        if method == "GET":
            return 200, {}, _page(_input("username"), _input("password", "password"), _input("otp"))
        ok = fields == {"username": "u", "password": "pw", "otp": "94287082"}
        return (
            (302, {"location": "/home", "set-cookie": "sid=session-0123456789"}, "")
            if ok
            else (
                200,
                {},
                _page(_input("username"), _input("password", "password"), _input("otp")),
            )
        )

    config = {**_MFA, "totp_field": "otp", "totp_step": "with_password", "totp_digits": 8}
    session, _ = _session(config, {"password": "pw", "totp_secret": SECRET})
    session.login(send)
    assert sum(1 for method, _ in seen if method == "POST") == 1


def test_a_json_login_with_a_code_carries_the_first_answer_s_token() -> None:
    calls: list[tuple[str, dict, dict]] = []

    def send(method, url, headers, body):
        sent = json.loads(body) if body else {}
        calls.append((url.replace(SITE, ""), dict(headers), sent))
        json_type = {"content-type": "application/json"}
        if url.endswith("/api/login"):
            return 200, json_type, json.dumps({"mfa_required": True, "token": "half-way-token"})
        if url.endswith("/api/login/otp"):
            if headers.get("Authorization") == "Bearer half-way-token" and sent == {
                "otp": "287082"
            }:
                return 200, json_type, json.dumps({"access_token": "the-real-session-token"})
            return 401, json_type, json.dumps({"error": "bad code"})
        return 200, {}, "{}"

    config = {
        "login_url": f"{SITE}/api/login",
        "login_format": "json",
        "username": "u",
        "totp_field": "otp",
        "totp_url": f"{SITE}/api/login/otp",
    }
    session, _ = _session(config, {"password": "pw", "totp_secret": SECRET})
    session.login(send)
    assert session.bearer_token() == "the-real-session-token"
    assert [c[0] for c in calls] == ["/api/login", "/api/login/otp"]
    assert calls[0][2] == {"username": "u", "password": "pw"}  # no code with the password


def test_a_login_repeats_the_token_an_application_reads_from_a_header() -> None:
    posts: list[dict] = []

    def send(method, url, headers, body):
        if method == "GET" and url.endswith("/home"):
            return 200, {}, "<html>home</html>"
        if method == "GET":
            page = (
                '<html><head><meta name="csrf-token" content="meta-token-0123"></head>'
                + _page(_input("username"), _input("password", "password"))
                + "</html>"
            )
            return 200, {"set-cookie": "XSRF-TOKEN=cookie%2Dtoken%2D0123; Path=/"}, page
        posts.append(dict(headers))
        return 302, {"location": "/home", "set-cookie": "sid=session-0123456789"}, ""

    session, _ = _session({"login_url": f"{SITE}/login", "username": "u"}, {"password": "pw"})
    session.login(send)
    # Double submit: the cookie's value, decoded, in the header its framework
    # reads; and the page's own token in the one Rails and Laravel read.
    assert posts[0]["X-XSRF-TOKEN"] == "cookie-token-0123"
    assert posts[0]["X-CSRF-Token"] == "meta-token-0123"


# ── What may be configured ───────────────────────────────────────────────────


def test_what_a_login_in_steps_needs_is_asked_for() -> None:
    base = {"login_url": f"{SITE}/login", "username": "u"}

    def build(config: dict, secret: dict | None = None):
        return build_auth_spec(
            kind=TargetAuthKind.FORM, config={**base, **config}, secret=secret or {"password": "pw"}
        )

    assert build({}).login_steps == 1
    both = build(
        {"two_page_login": True, "totp_field": "code"}, {"password": "pw", "totp_secret": SECRET}
    )
    assert both.login_steps == 3 and SECRET in both.secrets
    for config, secret, said in (
        ({"totp_field": "code"}, None, "one-time-code secret is required"),
        ({"totp_field": "code"}, {"password": "pw", "totp_secret": "!!"}, "not base32"),
        ({"totp_field": "password"}, {"password": "pw", "totp_secret": SECRET}, "already one of"),
        (
            {"totp_field": "code", "login_format": "json"},
            {"password": "pw", "totp_secret": SECRET},
            "enter the address",
        ),
        ({"two_page_login": True, "login_format": "json"}, None, "enter the address"),
        ({"two_page_login": True, "login_method": "GET"}, None, "sent with POST"),
        (
            {"totp_field": "code", "totp_digits": 7},
            {"password": "pw", "totp_secret": SECRET},
            "6 or 8",
        ),
    ):
        with pytest.raises(ValueError, match=said):
            build(config, secret)


def test_the_estimate_allows_for_each_step() -> None:
    from app.scanning.auth import MAX_LOGIN_REDIRECTS

    def target(**config):
        return SimpleNamespace(auth_kind=TargetAuthKind.FORM, auth_config=config)

    leg = MAX_LOGIN_REDIRECTS + 1
    plain = login_requests(target(login_url="x"))
    assert login_requests(target(login_url="x", two_page_login=True)) == plain + leg
    assert login_requests(target(login_url="x", totp_field="code")) == plain + leg
    # With the password: no request of its own.
    with_password = target(login_url="x", totp_field="code", totp_step="with_password")
    assert login_requests(with_password) == plain


def test_the_second_factor_s_secret_is_stored_and_never_shown(
    client, make_user, login, make_target
) -> None:
    login(make_user(Role.ADMIN, email="admin@example.test"))
    target = make_target(ready=True)
    body = {
        "kind": "form",
        "login_url": "https://x.test/login",
        "username": "a",
        "secret": "pw",
        "totp_field": "code",
        "totp_secret": f"otpauth://totp/x?secret={SECRET}",
    }
    r = client.put(f"/api/targets/{target.id}/auth", json=body)
    assert r.status_code == 200, r.text
    assert r.json()["config"]["totp_field"] == "code" and SECRET not in r.text
    # An edit that sends neither secret keeps both.
    edited = {k: v for k, v in body.items() if k not in ("secret", "totp_secret")}
    r = client.put(f"/api/targets/{target.id}/auth", json={**edited, "totp_step": "with_password"})
    assert r.status_code == 200, r.text
    assert r.json()["config"]["totp_step"] == "with_password"
    # Switched on without a secret, on a login that has none stored: refused.
    other = make_target(ready=True)
    r = client.put(
        f"/api/targets/{other.id}/auth",
        json={k: v for k, v in body.items() if k != "totp_secret"},
    )
    assert r.status_code in (400, 422) and "one-time-code secret" in r.text


def test_a_json_login_in_two_steps_sends_the_password_to_its_own_address() -> None:
    calls: list[tuple[str, dict, dict]] = []

    def send(method, url, headers, body):
        sent = json.loads(body) if body else {}
        calls.append((url.replace(SITE, ""), dict(headers), sent))
        json_type = {"content-type": "application/json"}
        if url.endswith("/api/login/identify"):
            return 200, json_type, json.dumps({"next": "password", "token": "flow-token-0123"})
        if url.endswith("/api/login/password"):
            ok = headers.get("Authorization") == "Bearer flow-token-0123" and sent == {
                "password": "pw"
            }
            if ok:
                return 200, json_type, json.dumps({"access_token": "the-real-session-token"})
            return 401, json_type, json.dumps({"error": "bad password"})
        return 200, {}, "{}"

    config = {
        "login_url": f"{SITE}/api/login/identify",
        "login_format": "json",
        "username": "u",
        "two_page_login": True,
        "password_url": f"{SITE}/api/login/password",
    }
    session, _ = _session(config, {"password": "pw"})
    session.login(send)
    assert session.bearer_token() == "the-real-session-token"
    # The username alone, then the password with the token the first answer gave.
    assert [(c[0], c[2]) for c in calls] == [
        ("/api/login/identify", {"username": "u"}),
        ("/api/login/password", {"password": "pw"}),
    ]
    wrong, _ = _session(config, {"password": "nope"})
    with pytest.raises(AuthError, match="the password was rejected"):
        wrong.login(send)
    # Without an address there is nowhere to send it.
    with pytest.raises(ValueError, match="enter the address the second step"):
        build_auth_spec(
            kind=TargetAuthKind.FORM,
            config={**config, "password_url": ""},
            secret={"password": "pw"},
        )
