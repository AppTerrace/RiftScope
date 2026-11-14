"""Where a scan's credentials go, what counts as logged in or logged out, and
what is masked (app/scanning/auth.py, the session side of transport.py)."""

from datetime import UTC, datetime, timedelta

import pytest

from app.enums import TargetAuthKind
from app.scanning.auth import AuthError, AuthSession, Scrubber, build_auth_spec
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import MAX_NEEDLESS_RELOGINS, ScopedHttpClient

BASE = "https://app.test"
PUBLIC_IP = "93.184.216.34"


def _ctx() -> EgressContext:
    now = datetime.now(UTC)
    return EgressContext(
        allowed_hosts=frozenset({"app.test"}),
        allowed_ports=frozenset({443, 80, 8443}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
    )


def _client(session: AuthSession, sender) -> ScopedHttpClient:
    return ScopedHttpClient(
        _ctx(),
        rate_limiter=RateLimiter(10_000),
        resolver=lambda host: [PUBLIC_IP],
        sender=sender,
        auth=session,
    )


def _spec(kind: TargetAuthKind, config: dict, secret: dict):
    return build_auth_spec(kind=kind, config=config, secret=secret)


# ── Where the credentials are sent ───────────────────────────────────────────


@pytest.mark.parametrize(
    "spec",
    [
        _spec(TargetAuthKind.COOKIE, {}, {"cookie": "sid=SESSION-SECRET-1"}),
        _spec(TargetAuthKind.HEADER, {}, {"header_value": "Bearer SESSION-SECRET-1"}),
        _spec(
            TargetAuthKind.API_KEY,
            {"name": "api_key", "location": "query"},
            {"key": "SESSION-SECRET-1"},
        ),
    ],
    ids=["cookie", "header", "query key"],
)
def test_credentials_go_to_the_targets_own_origin_only(spec) -> None:
    """The transport check asks an https target over plain http. That request,
    and one to another port, must not carry the session."""
    sent: list[tuple[str, dict]] = []

    def sender(method, url, timeout, headers, body):
        sent.append((url, headers or {}))
        return 200, {}, "ok"

    client = _client(AuthSession(spec, BASE), sender)
    client.get(f"{BASE}/account")
    client.get("http://app.test/")
    client.get("https://app.test:8443/")
    (own_url, own), (http_url, http), (port_url, port) = sent
    assert "SESSION-SECRET-1" in own_url + str(own)
    for url, headers in ((http_url, http), (port_url, port)):
        assert "SESSION-SECRET-1" not in url + str(headers), url
        assert not {"cookie", "authorization"} & {k.lower() for k in headers}


def test_a_session_given_no_origin_behaves_as_before() -> None:
    spec = _spec(TargetAuthKind.COOKIE, {}, {"cookie": "sid=abc12345"})
    assert AuthSession(spec).decorate("http://anything.test/", {})[1] == {"Cookie": "sid=abc12345"}


def _form(**config):
    return _spec(
        TargetAuthKind.FORM,
        {"login_url": f"{BASE}/login", "username": "u", **config},
        {"password": "pw-SECRET"},
    )


def test_a_login_redirected_to_plain_http_is_not_followed() -> None:
    seen: list[str] = []

    def send(method, url, headers, body):
        seen.append(f"{method} {url}")
        if method == "POST":
            return 302, {"location": "http://app.test/home", "set-cookie": "sid=NEW-SESSION-1"}, ""
        return 200, {}, "<form><input type=password name=password></form>"

    with pytest.raises(AuthError, match="plain http"):
        AuthSession(_form(), BASE).login(send)
    assert not any(s.split()[1].startswith("http://") for s in seen)


def test_a_login_post_is_not_replayed_to_another_address() -> None:
    """A 307 keeps the method and the body: the password would be sent again,
    to wherever the redirect points."""
    bodies: list[tuple[str, bytes | None]] = []

    def send(method, url, headers, body):
        bodies.append((url, body))
        if method == "POST":
            return 307, {"location": "https://app.test:8443/collect"}, ""
        return 200, {}, ""

    with pytest.raises(AuthError, match="another address"):
        AuthSession(_form(prefetch_login=False), BASE).login(send)
    assert [u for u, b in bodies if b] == [f"{BASE}/login"]


# ── Logged in, or not ────────────────────────────────────────────────────────

_LOGIN_PAGE = (
    '<html><form action="/login" method="post"><input name="username">'
    '<input type="password" name="password"></form></html>'
)


def test_a_login_answered_with_the_form_again_is_a_refusal() -> None:
    """PHP-style: the login page sets the session cookie before anything is
    typed, and a wrong password is answered 200 with the form and a message."""

    def send(method, url, headers, body):
        if method == "GET":
            return 200, {"set-cookie": "PHPSESSID=abcdef123456; Path=/"}, _LOGIN_PAGE
        return 200, {}, _LOGIN_PAGE.replace("<form", "<p>Invalid password</p><form")

    with pytest.raises(AuthError, match="login form again"):
        AuthSession(_form(), BASE).login(send)


def test_a_login_that_changes_the_session_or_leaves_the_form_is_accepted() -> None:
    signed_in = False

    def rotates(method, url, headers, body):
        nonlocal signed_in
        if method == "GET":
            # Once signed in, the login page no longer asks.
            page = "<html>You are signed in.</html>" if signed_in else _LOGIN_PAGE
            return 200, {} if signed_in else {"set-cookie": "PHPSESSID=before-login-1"}, page
        signed_in = True
        return 200, {"set-cookie": "PHPSESSID=after-login-22"}, _LOGIN_PAGE

    def welcomes(method, url, headers, body):
        nonlocal signed_in
        if method == "GET":
            page = "<html>You are signed in.</html>" if signed_in else _LOGIN_PAGE
            return 200, {"set-cookie": "PHPSESSID=before-login-1"}, page
        signed_in = True
        return 200, {}, "<html>Welcome back, operator</html>"

    for send, verified in ((rotates, True), (welcomes, False)):
        signed_in = False
        session = AuthSession(_form(), BASE)
        session.login(send)
        assert session.login_detail.startswith("logged in")
        # A new session cookie says the login was accepted; a page that merely
        # stopped asking does not prove it.
        assert session.verified is verified
        assert bool(session.unverified_reason) is not verified


def test_logout_links_are_recognised_in_the_query_too() -> None:
    session = AuthSession(_spec(TargetAuthKind.COOKIE, {}, {"cookie": "sid=abc12345"}), BASE)
    for url in (
        f"{BASE}/logout",
        f"{BASE}/wp-login.php?action=logout&_wpnonce=abc",
        f"{BASE}/index.php?logout=1",
        f"{BASE}/account/Sign-Out",
    ):
        assert session.should_skip(url), url
    for url in (f"{BASE}/", f"{BASE}/wp-login.php", f"{BASE}/blog/logistics?page=2"):
        assert not session.should_skip(url), url


def _logged_in_session(**config) -> AuthSession:
    session = AuthSession(_form(**config), BASE)
    session.login(lambda m, u, h, b: (200, {"set-cookie": "sid=LIVE-SESSION-1"}, "ok"))
    return session


def test_only_a_redirect_to_the_login_page_itself_means_logged_out() -> None:
    session = _logged_in_session()
    page = f"{BASE}/orders"
    assert session.is_logged_out(302, {"location": "/login"}, page)
    assert session.is_logged_out(302, {"location": f"{BASE}/login?next=%2Forders"}, page)
    assert session.is_logged_out(401, {}, page)
    # The login path as a substring of somewhere else is not the login page.
    assert not session.is_logged_out(302, {"location": "/login-help"}, page)
    assert not session.is_logged_out(302, {"location": "/docs/login/sso"}, page)
    assert not session.is_logged_out(302, {"location": "https://evil.test/?u=/login"}, page)
    # With the login at "/", a redirect elsewhere says nothing about the session.
    root = AuthSession(
        _spec(TargetAuthKind.FORM, {"login_url": f"{BASE}/", "username": "u"}, {"password": "p"}),
        BASE,
    )
    root.login(lambda m, u, h, b: (200, {"set-cookie": "sid=LIVE-SESSION-1"}, "ok"))
    assert not root.is_logged_out(302, {"location": "/dashboard"}, page)
    assert root.is_logged_out(302, {"location": "/"}, page)


def test_a_path_that_answers_401_to_everyone_does_not_cost_a_login_each_time() -> None:
    """Twenty-five probes of password-protected paths were twenty-five logins."""
    logins = 0

    def sender(method, url, timeout, headers, body):
        nonlocal logins
        if url.endswith("/login"):
            if method == "POST":
                logins += 1
            return 200, {"set-cookie": f"sid=LIVE-SESSION-{logins}"}, "ok"
        if "/private" in url:
            return 401, {}, "basic auth"
        return 200, {}, "page"

    session = AuthSession(_form(prefetch_login=False), BASE)
    client = _client(session, sender)
    client.prepare()
    assert logins == 1
    for _ in range(3):
        assert client.get(f"{BASE}/private/a").status == 401
    assert logins == 2  # once, to find out; then that path is known
    for i in range(30):
        client.get(f"{BASE}/private/{i}")
    # Each new such path is asked about once, and not without limit. None of
    # these logins was needed, so the session is not called unstable for them.
    assert logins == 1 + MAX_NEEDLESS_RELOGINS
    assert client.relogins == 0 and not client.session_unstable
    assert client.session_state == "unverified"
    assert "were not followed up" in client.session_note
    # Everything else is still requested, with the session.
    assert client.get(f"{BASE}/ok").status == 200


# ── What is masked ───────────────────────────────────────────────────────────


def test_a_secret_is_masked_in_the_form_it_takes_in_a_url() -> None:
    key = "abc+def/ghi=="
    scrub = Scrubber((key,))
    for logged in (
        f"https://app.test/v1?api_key={key}",
        "https://app.test/v1?api_key=abc%2Bdef%2Fghi%3D%3D",
        "https://app.test/v1?api_key=abc%2Bdef/ghi%3D%3D",
    ):
        out = scrub(logged)
        assert "ghi" not in out and "[REDACTED:credential]" in out, logged
    spaced = Scrubber(("pass word!",))
    assert "word" not in spaced("q=pass+word%21") and "word" not in spaced("q=pass%20word%21")


def test_a_short_captured_cookie_is_not_treated_as_a_secret() -> None:
    """``consent=true`` was masked wherever "true" appeared in evidence."""
    session = AuthSession(_form(prefetch_login=False), BASE)
    session.login(
        lambda m, u, h, b: (
            200,
            {"set-cookie": "consent=true\nlang=en\nsid=LIVE-SESSION-VALUE"},
            "ok",
        )
    )
    scrub = session.scrubber()
    evidence = "Access-Control-Allow-Credentials: true; lang=en; sid=LIVE-SESSION-VALUE"
    assert scrub(evidence) == (
        "Access-Control-Allow-Credentials: true; lang=en; sid=[REDACTED:credential]"
    )
    # What the operator typed is masked whatever its length.
    assert Scrubber(("abc",))("x=abc") == "x=[REDACTED:credential]"
