"""Authenticated scanning: credential storage, the login engine, the auth API,
the test-login probe, and that secrets never leak into logs or findings."""

import http.server
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit

import pytest

from app.enums import ProjectStatus, TargetStatus, VerificationMethod, VerificationStatus
from app.models import AuditLog, Target, User
from app.rbac import Role

# ── A small server that actually enforces a session ──────────────────────────

_PASSWORD = "hunter2"
_SESSION = "sess=LET-ME-IN"


class _AuthHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        qs = parse_qs(urlsplit(self.path).query)
        authed = _SESSION in (self.headers.get("Cookie") or "")
        if path == "/me":
            if authed:
                self._send(200, "Welcome back, operator")
            else:
                self._send(401, "please log in")
            return
        # A gate page that 302-redirects: to the dashboard when signed in, back
        # to the login page when not. Mirrors a typical index.php.
        if path == "/gate":
            self._redirect("/dashboard" if authed else "/login")
            return
        if path == "/dashboard":
            self._send(200 if authed else 401, "Signed in as operator" if authed else "nope")
            return
        if path == "/secret":
            authed = (
                _SESSION in (self.headers.get("Cookie") or "")
                or self.headers.get("X-Api-Key") == "APIKEYVALUE"
                or "APIKEYVALUE" in qs.get("api_key", [])
            )
            self._send(200 if authed else 401, "secret data" if authed else "nope")
            return
        # A CSRF-protected login form: the page sets a token cookie and embeds the
        # token as a hidden field; the POST is only accepted with both.
        if path == "/csrf-login":
            self.send_response(200)
            self.send_header("Set-Cookie", "CSRF=tok-9; Path=/")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(
                b'<html><body><form action="/csrf-login" method="post">'
                b'<input type="hidden" name="csrf_token" value="tok-9">'
                b'<input name="username"><input type="password" name="password">'
                b"</form></body></html>"
            )
            return
        # A DVWA-style form: the handler only logs in when the Login submit field
        # is present, alongside a per-session CSRF token.
        if path == "/dvwa-login":
            self.send_response(200)
            self.send_header("Set-Cookie", "PHPSESSID=sess-1; Path=/")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(
                b'<form action="dvwa-login" method="post">'
                b'<input type="text" name="username">'
                b'<input type="password" name="password">'
                b'<input type="submit" value="Login" name="Login">'
                b"<input type='hidden' name='user_token' value='tk-1' />"
                b"</form>"
            )
            return
        # A login *page* whose form posts somewhere else, and which sets no cookie
        # of its own: an operator who enters this page's address as the login URL.
        if path == "/signin":
            self._send(
                200,
                '<html><body><form action="/session?next=%2Fme&amp;from=signin" method="post">'
                '<input name="username"><input type="password" name="password">'
                "</form></body></html>",
            )
            return
        self._send(200, "<html><body>home</body></html>")

    def do_POST(self):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode() if length else ""
        fields = parse_qs(body)
        if path == "/csrf-login":
            ok = (
                fields.get("password", [""])[0] == _PASSWORD
                and fields.get("csrf_token", [""])[0] == "tok-9"
                and "CSRF=tok-9" in (self.headers.get("Cookie") or "")
            )
            if ok:
                self.send_response(302)
                self.send_header("Set-Cookie", f"{_SESSION}; Path=/; HttpOnly")
                self.send_header("Location", "/me")
                self.end_headers()
            else:
                self._send(200, "<html>login form again</html>")
            return
        if path == "/dvwa-login":
            ok = (
                fields.get("Login", [""])[0] == "Login"  # the submit control
                and fields.get("user_token", [""])[0] == "tk-1"
                and fields.get("password", [""])[0] == _PASSWORD
                and "PHPSESSID=sess-1" in (self.headers.get("Cookie") or "")
            )
            if ok:
                self.send_response(302)
                self.send_header("Set-Cookie", f"{_SESSION}; Path=/; HttpOnly")
                self.send_header("Location", "/me")
                self.end_headers()
            else:
                self._send(200, "<html>login form again</html>")
            return
        if path == "/login":
            if fields.get("password", [""])[0] == _PASSWORD:
                self.send_response(302)
                self.send_header("Set-Cookie", f"{_SESSION}; Path=/; HttpOnly")
                self.send_header("Location", "/me")
                self.end_headers()
            else:
                self._send(401, "bad credentials")
            return
        # A login that answers 200 (no redirect) and sets the cookie — like the
        # login.php in the field report. The logged-in check does the redirecting.
        if path == "/login.php":
            if fields.get("password", [""])[0] == _PASSWORD:
                self.send_response(200)
                self.send_header("Set-Cookie", f"{_SESSION}; Path=/; HttpOnly")
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>ok</body></html>")
            else:
                self._send(401, "bad credentials")
            return
        # Posting to the page that only *shows* the form just renders it again.
        if path == "/signin":
            self._send(200, "<html>login form again</html>")
            return
        if path == "/session":
            if fields.get("password", [""])[0] == _PASSWORD and "from=signin" in self.path:
                self.send_response(302)
                self.send_header("Set-Cookie", f"{_SESSION}; Path=/; HttpOnly")
                self.send_header("Location", "/me")
                self.end_headers()
            else:
                self._send(401, "bad credentials")
            return
        # A JSON API login: refuses a form-encoded body, and answers a JSON one
        # with a token in the body rather than a cookie.
        if path == "/api/login":
            if "json" not in (self.headers.get("Content-Type") or ""):
                self._send(415, "unsupported media type")
            return
        if path == "/token-login":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"access_token": "eyJ-SECRET-TOKEN", "token_type": "bearer"}')
            return
        self._send(404, "nope")

    def _redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.end_headers()

    def _send(self, code: int, body: str) -> None:
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture
def auth_server() -> Iterator[int]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _AuthHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()


def _ready_target(db, make_project, port: int) -> Target:
    eng = make_project(status=ProjectStatus.ACTIVE)
    eng.allow_private_ips = True  # the RoE authorizes the loopback host
    db.commit()
    creator = db.query(User).first()
    t = Target(
        project_id=eng.id,
        type="web_app",
        label="Local app",
        base_url=f"http://localhost:{port}",
        hostname="localhost",
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
    )
    db.add(t)
    db.commit()
    return t


# ── crypto ───────────────────────────────────────────────────────────────────


def test_secret_encryption_round_trip_and_rotation() -> None:
    from app.config import get_settings
    from app.crypto import SecretDecryptError, decrypt_json, encrypt_json

    token = encrypt_json({"password": "s3cr3t"})
    assert b"s3cr3t" not in token  # ciphertext, not plaintext
    assert decrypt_json(token) == {"password": "s3cr3t"}

    # Rotating the app secret invalidates anything encrypted under the old one.
    get_settings.cache_clear()
    import os

    old = os.environ["RS_SECRET_KEY"]
    os.environ["RS_SECRET_KEY"] = "a-different-key-0123456789-abcdefghij"
    try:
        get_settings.cache_clear()
        with pytest.raises(SecretDecryptError):
            decrypt_json(token)
    finally:
        os.environ["RS_SECRET_KEY"] = old
        get_settings.cache_clear()


# ── auth spec building / validation ──────────────────────────────────────────


def test_build_auth_spec_validation() -> None:
    from app.enums import TargetAuthKind
    from app.scanning.auth import build_auth_spec

    with pytest.raises(ValueError):
        build_auth_spec(kind=TargetAuthKind.HEADER, config={}, secret={})  # no value
    with pytest.raises(ValueError):
        build_auth_spec(
            kind=TargetAuthKind.FORM, config={"login_url": ""}, secret={"password": "x"}
        )

    spec = build_auth_spec(
        kind=TargetAuthKind.API_KEY,
        config={"name": "X-Api-Key", "location": "header"},
        secret={"key": "APIKEYVALUE"},
    )
    assert spec.static_headers == {"X-Api-Key": "APIKEYVALUE"}
    assert "APIKEYVALUE" in spec.secrets


# ── auth API ─────────────────────────────────────────────────────────────────


def test_set_get_clear_auth_hides_secret(client, db, make_user, login, make_target) -> None:
    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = make_target(ready=True)

    r = client.put(
        f"/api/targets/{target.id}/auth",
        json={"kind": "header", "header_name": "Authorization", "secret": "Bearer TOKENVALUE"},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["kind"] == "header"
    assert body["secret_set"] is True
    # The secret value must never come back in any form.
    assert "TOKENVALUE" not in r.text
    assert body["config"]["header_name"] == "Authorization"

    g = client.get(f"/api/targets/{target.id}/auth").json()
    assert g["kind"] == "header" and g["secret_set"] is True
    assert "TOKENVALUE" not in client.get(f"/api/targets/{target.id}/auth").text

    # The audit record keeps the kind but no secret.
    row = db.query(AuditLog).filter(AuditLog.action == "target.auth.update").one()
    assert row.details.get("kind") == "header"
    assert "TOKENVALUE" not in str(row.details)

    d = client.delete(f"/api/targets/{target.id}/auth")
    assert d.status_code == 200
    assert d.json()["kind"] == "none" and d.json()["secret_set"] is False


def test_secret_reused_when_omitted_on_edit(client, make_user, login, make_target) -> None:
    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = make_target(ready=True)
    client.put(
        f"/api/targets/{target.id}/auth",
        json={"kind": "form", "login_url": "https://x.test/login", "username": "a", "secret": "pw"},
    )
    # Edit a non-secret field without re-sending the password.
    r = client.put(
        f"/api/targets/{target.id}/auth",
        json={"kind": "form", "login_url": "https://x.test/login", "username": "b"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["secret_set"] is True
    assert r.json()["config"]["username"] == "b"


def test_set_auth_requires_manage_permission(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    viewer = make_user(Role.CLIENT_VIEWER, email="viewer@example.test")
    login(viewer)
    r = client.put(f"/api/targets/{target.id}/auth", json={"kind": "cookie", "secret": "sid=x"})
    assert r.status_code == 403


def test_missing_secret_rejected(client, make_user, login, make_target) -> None:
    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = make_target(ready=True)
    r = client.put(f"/api/targets/{target.id}/auth", json={"kind": "header"})
    assert r.status_code == 422
    assert "secret" in r.text.lower()


# ── test-login probe ─────────────────────────────────────────────────────────


def test_form_login_probe_success_and_failure(
    client, db, make_user, login, make_project, auth_server
) -> None:
    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = _ready_target(db, make_project, auth_server)

    client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "form",
            "login_url": f"http://localhost:{auth_server}/login",
            "username": "operator",
            "logged_in_url": f"http://localhost:{auth_server}/me",
            "logged_in_contains": "Welcome back",
            "secret": _PASSWORD,
        },
    )
    ok = client.post(f"/api/targets/{target.id}/auth/test")
    assert ok.status_code == 200, ok.text
    assert ok.json()["ok"] is True, ok.text
    assert _PASSWORD not in ok.text  # the password is scrubbed from the detail

    # Wrong password -> the probe reports failure, not a crash.
    client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "form",
            "login_url": f"http://localhost:{auth_server}/login",
            "secret": "wrong",
        },
    )
    bad = client.post(f"/api/targets/{target.id}/auth/test")
    assert bad.status_code == 200
    assert bad.json()["ok"] is False


def test_form_login_follows_redirect_to_marker(
    client, db, make_user, login, make_project, auth_server
) -> None:
    """The login answers 200 and the logged-in check 302-redirects to a dashboard
    that holds the marker — the verify step must follow the redirect, not fail on
    it (the case from the field report)."""
    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = _ready_target(db, make_project, auth_server)
    client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "form",
            "login_url": f"http://localhost:{auth_server}/login.php",
            "username": "operator",
            "logged_in_url": f"http://localhost:{auth_server}/gate",
            "logged_in_contains": "Signed in",
            "secret": _PASSWORD,
        },
    )
    r = client.post(f"/api/targets/{target.id}/auth/test")
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True, r.text


def test_verify_redirecting_to_login_page_is_detected() -> None:
    """A logged-in check that (after following redirects) lands back on the login
    page means the session was not established — reported clearly, not as a marker
    miss."""
    from app.enums import TargetAuthKind
    from app.scanning.auth import AuthError, AuthSession, build_auth_spec

    def send(method, url, headers, body):
        if url.endswith("/login.php"):
            # Login "succeeds" (200 + cookie) but the session isn't really valid.
            return (200, {"set-cookie": "sess=x; Path=/"}, "ok")
        if url.endswith("/gate"):
            return (302, {"location": "/login.php"}, "")
        return (200, {}, "")

    spec = build_auth_spec(
        kind=TargetAuthKind.FORM,
        config={"login_url": "https://t.test/login.php", "logged_in_url": "https://t.test/gate"},
        secret={"password": "pw"},
    )
    session = AuthSession(spec)
    with pytest.raises(AuthError, match="redirected to the login page"):
        session.login(send)


def test_form_login_prefetches_csrf_token(
    client, db, make_user, login, make_project, auth_server
) -> None:
    """A login form guarded by a CSRF hidden field + token cookie succeeds because
    the login page is fetched first and its hidden fields/cookies are replayed."""
    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = _ready_target(db, make_project, auth_server)
    client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "form",
            "login_url": f"http://localhost:{auth_server}/csrf-login",
            "username": "operator",
            "logged_in_url": f"http://localhost:{auth_server}/me",
            "logged_in_contains": "Welcome back",
            "secret": _PASSWORD,
        },
    )
    r = client.post(f"/api/targets/{target.id}/auth/test")
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True, r.text


def test_form_login_replays_submit_button(
    client, db, make_user, login, make_project, auth_server
) -> None:
    """A DVWA-style login whose handler requires the submit field (Login=Login)
    plus a CSRF token succeeds, because prefetch replays both."""
    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = _ready_target(db, make_project, auth_server)
    client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "form",
            "login_url": f"http://localhost:{auth_server}/dvwa-login",
            "username": "admin",
            "logged_in_url": f"http://localhost:{auth_server}/me",
            "logged_in_contains": "Welcome back",
            "secret": _PASSWORD,
        },
    )
    r = client.post(f"/api/targets/{target.id}/auth/test")
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True, r.text


def test_form_login_without_prefetch_fails_on_csrf(
    client, db, make_user, login, make_project, auth_server
) -> None:
    """With prefetch turned off, the CSRF-guarded login cannot be replayed, so the
    probe reports failure (not a success)."""
    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = _ready_target(db, make_project, auth_server)
    client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "form",
            "login_url": f"http://localhost:{auth_server}/csrf-login",
            "username": "operator",
            "logged_in_url": f"http://localhost:{auth_server}/me",
            "logged_in_contains": "Welcome back",
            "prefetch_login": False,
            "secret": _PASSWORD,
        },
    )
    r = client.post(f"/api/targets/{target.id}/auth/test")
    assert r.status_code == 200
    assert r.json()["ok"] is False


def test_form_login_posts_to_the_forms_action(
    client, db, make_user, login, make_project, auth_server
) -> None:
    """The operator enters the page that shows the login form; the form posts
    elsewhere. The login follows the form's action, as a browser would, rather
    than posting to the page and finding no session."""
    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = _ready_target(db, make_project, auth_server)
    client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "form",
            "login_url": f"http://localhost:{auth_server}/signin",
            "username": "operator",
            "secret": _PASSWORD,
        },
    )
    r = client.post(f"/api/targets/{target.id}/auth/test")
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True, r.text
    assert "1 cookie" in r.json()["detail"]


def test_login_form_action_stays_on_the_login_host() -> None:
    from app.scanning.auth import login_form_action

    page = "https://t.test/account/signin"

    def form(action_attr: str) -> str:
        return f'<form {action_attr} method="post"><input type="password" name="p"></form>'

    assert login_form_action(form('action="/session"'), page, page) == "https://t.test/session"
    assert login_form_action(form('action="do"'), page, page) == "https://t.test/account/do"
    # No action (or only a fragment): the form posts to the page it is on —
    # which, after a redirect, is not the URL that was configured.
    assert login_form_action(form(""), page, page) == page
    assert login_form_action(form('action="#"'), page + "?next=%2F", page) == page + "?next=%2F"
    # Another host, or https down to http: the password is not sent there.
    assert login_form_action(form('action="https://sso.other.test/login"'), page, page) == ""
    assert login_form_action(form('action="http://t.test/session"'), page, page) == ""
    # A page with no login form (a search box is not one) leaves the URL alone.
    assert login_form_action('<form action="/search"><input name="q"></form>', page, page) == ""
    assert login_form_action("", page, page) == ""


def test_form_login_failures_say_what_the_server_answered(
    client, db, make_user, login, make_project, auth_server
) -> None:
    """A login that cannot work is reported with the server's own answer and a
    next step — not as a missing cookie (the field report: "login returned no
    session cookie and no logged-in check is set")."""
    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = _ready_target(db, make_project, auth_server)

    def probe(path: str) -> str:
        r = client.post(
            f"/api/targets/{target.id}/auth/test",
            json={
                "kind": "form",
                "login_url": f"http://localhost:{auth_server}{path}",
                "username": "operator",
                "secret": _PASSWORD,
            },
        )
        assert r.status_code == 200, r.text
        assert r.json()["ok"] is False, r.text
        return r.json()["detail"]

    # A JSON API that refuses a form-encoded body.
    detail = probe("/api/login")
    assert "HTTP 415" in detail and "/api/login" in detail and "JSON" in detail
    # A URL that is not a login endpoint at all.
    detail = probe("/no-such-login")
    assert "HTTP 404" in detail and "form's action" in detail
    # A token in the response body instead of a cookie; the token is not echoed.
    detail = probe("/token-login")
    assert "token in the response body" in detail and "Request header" in detail
    assert "eyJ-SECRET-TOKEN" not in detail


def test_test_login_tries_unsaved_values_without_storing_them(
    client, db, make_user, login, make_project, auth_server
) -> None:
    """Test login tries what was sent with it — the values on screen — not only
    what is stored. A form login that cannot work is stored; the operator then
    switches to a session cookie and tests before saving."""
    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = _ready_target(db, make_project, auth_server)
    client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "form",
            "login_url": f"http://localhost:{auth_server}/token-login",
            "secret": "whatever",
        },
    )
    stored = client.post(f"/api/targets/{target.id}/auth/test")
    assert stored.json()["ok"] is False

    tried = client.post(
        f"/api/targets/{target.id}/auth/test",
        # Pasted from browser dev tools, header name and all.
        json={"kind": "cookie", "secret": f"Cookie: {_SESSION}"},
    )
    assert tried.status_code == 200, tried.text
    assert tried.json()["ok"] is True, tried.text
    assert "LET-ME-IN" not in tried.text  # the cookie is scrubbed from the detail

    # Nothing was stored: the target still holds the form login.
    assert client.get(f"/api/targets/{target.id}/auth").json()["kind"] == "form"
    entry = (
        db.query(AuditLog)
        .filter(AuditLog.action == "target.auth.test")
        .order_by(AuditLog.id.desc())
        .first()
    )
    assert entry.details == {"kind": "cookie", "ok": True, "saved": False}

    # An unsaved edit that keeps the kind reuses the stored secret, as saving does.
    client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "form",
            "login_url": f"http://localhost:{auth_server}/nope",
            "secret": _PASSWORD,
        },
    )
    edited = client.post(
        f"/api/targets/{target.id}/auth/test",
        json={"kind": "form", "login_url": f"http://localhost:{auth_server}/login.php"},
    )
    assert edited.json()["ok"] is True, edited.text
    # Switching kind without a secret has nothing to reuse.
    missing = client.post(f"/api/targets/{target.id}/auth/test", json={"kind": "cookie"})
    assert missing.status_code == 422


def test_testing_unsaved_values_needs_manage_permission(
    client, db, make_user, login, make_project, auth_server
) -> None:
    target = _ready_target(db, make_project, auth_server)
    tester = make_user(Role.TESTER, email="tester@example.test")
    login(tester)
    r = client.post(f"/api/targets/{target.id}/auth/test", json={"kind": "cookie", "secret": "a=b"})
    assert r.status_code == 403


def test_cookie_value_is_normalized_and_validated() -> None:
    from app.enums import TargetAuthKind
    from app.scanning.auth import build_auth_spec

    def cookie(value: str) -> str:
        spec = build_auth_spec(kind=TargetAuthKind.COOKIE, config={}, secret={"cookie": value})
        return spec.static_cookie

    assert cookie("  sid=abc; theme=dark;  ") == "sid=abc; theme=dark"
    assert cookie("Cookie: sid=abc") == "sid=abc"
    assert cookie("cookie:sid=abc") == "sid=abc"
    with pytest.raises(ValueError, match="name=value"):
        cookie("abc123")  # the bare session id, without its cookie name
    with pytest.raises(ValueError, match="line breaks"):
        cookie("sid=abc\nX-Injected: 1")
    with pytest.raises(ValueError, match="required"):
        cookie("Cookie:   ")


def test_extra_form_fields_are_stored_and_posted_with_the_login(
    client, db, make_user, login, make_target
) -> None:
    """Extra form fields round-trip through the API as plain configuration and
    are posted alongside the credentials."""
    from urllib.parse import parse_qs

    from app import target_auth
    from app.scanning.auth import AuthSession

    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = make_target(ready=True)
    r = client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "form",
            "login_url": "https://t.test/login",
            "username": "operator",
            "prefetch_login": False,
            "extra_fields": {"tenant": "acme", "remember": ""},
            "logout_markers": ["/bye"],
            "logged_out_statuses": [401, 419],
            "secret": _PASSWORD,
        },
    )
    assert r.status_code == 200, r.text
    config = client.get(f"/api/targets/{target.id}/auth").json()["config"]
    assert config["extra_fields"] == {"tenant": "acme", "remember": ""}
    assert config["logout_markers"] == ["/bye"]
    assert config["logged_out_statuses"] == [401, 419]

    posted: list[dict] = []

    def send(method, url, headers, body):
        posted.append(parse_qs(body.decode(), keep_blank_values=True))
        return (200, {"set-cookie": "sess=x; Path=/"}, "ok")

    db.refresh(target)  # saved through the API, in another session
    AuthSession(target_auth.spec_from_target(target)).login(send)
    assert posted == [
        {"username": ["operator"], "password": [_PASSWORD], "tenant": ["acme"], "remember": [""]}
    ]


def test_test_login_blocked_when_not_actionable(client, make_user, login, make_target) -> None:
    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = make_target(verified=False)  # not verified / not ready
    # Credentials can be configured on any target, but probing them sends real
    # traffic, so the test-login endpoint still goes through the hard gate.
    client.put(f"/api/targets/{target.id}/auth", json={"kind": "cookie", "secret": "sid=x"})
    r = client.post(f"/api/targets/{target.id}/auth/test")
    assert r.status_code == 409


# ── authenticated scan: no credential leaks ──────────────────────────────────


def test_api_key_in_query_is_scrubbed_from_request_log(
    client, db, make_user, login, make_project, auth_server
) -> None:
    import time

    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = _ready_target(db, make_project, auth_server)
    client.put(
        f"/api/targets/{target.id}/auth",
        json={"kind": "api_key", "name": "api_key", "location": "query", "secret": "APIKEYVALUE"},
    )

    r = client.post(
        f"/api/targets/{target.id}/scans", json={"profile": "full", "intensity": "active"}
    )
    assert r.status_code == 201, r.text
    scan = r.json()
    client.post(f"/api/scans/{scan['id']}/approve", json={})
    deadline = time.time() + 25
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan['id']}").json()
        if s["status"] in ("completed", "failed", "killed", "blocked"):
            break
        time.sleep(0.2)
    assert s["status"] == "completed", s

    reqs = client.get(f"/api/scans/{scan['id']}/requests").json()
    assert reqs, "the scan should have logged requests"
    # The key was appended to every URL but must be masked in the stored log.
    assert all("APIKEYVALUE" not in row["url"] for row in reqs), [r["url"] for r in reqs]
    assert any("REDACTED" in row["url"] for row in reqs)


def test_header_auth_scan_completes(
    client, db, make_user, login, make_project, auth_server
) -> None:
    import time

    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = _ready_target(db, make_project, auth_server)
    client.put(
        f"/api/targets/{target.id}/auth",
        json={"kind": "header", "header_name": "Authorization", "secret": "Bearer TOKENVALUE"},
    )
    r = client.post(
        f"/api/targets/{target.id}/scans", json={"profile": "full", "intensity": "active"}
    )
    assert r.status_code == 201, r.text
    scan = r.json()
    client.post(f"/api/scans/{scan['id']}/approve", json={})
    deadline = time.time() + 25
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan['id']}").json()
        if s["status"] in ("completed", "failed", "killed", "blocked"):
            break
        time.sleep(0.2)
    assert s["status"] == "completed", s
    # No finding evidence may contain the token.
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    assert all("TOKENVALUE" not in str(f) for f in findings)
