"""Cookies carry the ``__Host-`` prefix where the installation is on https
(ASVS 5.0.0 V3.3.1, V3.3.3; roadmap package P1-10): a browser then keeps
them only from a secure page, for this host alone and with ``Path=/``."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from app import saml, second_factor, sessions
from app.config import get_settings
from app.main import create_app
from app.security import create_session_token
from tests import saml_idp as idp
from tests.conftest import PASSWORD


@pytest.fixture
def https(monkeypatch) -> TestClient:
    """An installation whose address is https, and a browser that reaches it
    over https (one that would not send a Secure cookie anywhere else)."""
    monkeypatch.setattr(get_settings(), "cookie_secure", True)
    c = TestClient(create_app(), base_url="https://testserver")
    c.headers["X-RiftScope-CSRF"] = "1"
    return c


def _set_cookies(response) -> dict[str, str]:
    """Each Set-Cookie line of an answer, by the cookie's name."""
    return {line.split("=", 1)[0]: line for line in response.headers.get_list("set-cookie")}


def _attributes(line: str) -> set[str]:
    return {part.strip().split("=")[0].lower() for part in line.split(";")[1:]}


def _sign_in(c: TestClient, user) -> None:
    r = c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200, r.text


def test_over_https_the_session_cookie_has_the_prefix_and_what_it_asks_for(
    https: TestClient, make_user
) -> None:
    user = make_user()
    r = https.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200
    line = _set_cookies(r)["__Host-rs_session"]
    # Secure, Path=/ and no Domain: without any one a browser drops the cookie.
    assert {"secure", "httponly", "path", "samesite", "max-age"} <= _attributes(line)
    assert "domain" not in _attributes(line)
    assert "Path=/;" in line + ";" and "SameSite=lax" in line
    assert https.get("/api/auth/me").status_code == 200
    assert set(https.cookies.keys()) == {"__Host-rs_session"}


def test_over_plain_http_the_name_stays_bare(client: TestClient, make_user) -> None:
    """A browser refuses a ``__Host-`` cookie from a page that is not secure,
    so an installation on plain http keeps the name it had."""
    user = make_user()
    r = client.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    line = _set_cookies(r)["rs_session"]
    assert "secure" not in _attributes(line)
    assert sessions.cookie_names() == ("rs_session",)


def _a_session_token(user) -> str:
    """The token of a session ``user`` holds, begun in another browser."""
    c = TestClient(create_app(), base_url="https://testserver")
    c.headers["X-RiftScope-CSRF"] = "1"
    _sign_in(c, user)
    return str(c.cookies.get("__Host-rs_session"))


def test_a_cookie_under_the_bare_name_is_not_a_session_over_https_and_is_taken_away(
    https: TestClient, make_user
) -> None:
    """Another host of the domain, or a page that is not secure, can plant a
    cookie under the bare name. Over https it signs nobody in, though the
    token in it is good."""
    user = make_user()
    token = _a_session_token(user)
    https.cookies.set("rs_session", token)
    assert https.get("/api/auth/me").status_code == 401
    https.cookies.set("__Host-rs_session", token)  # good, under the name that is read
    assert https.get("/api/auth/me").status_code == 200
    https.cookies.clear()
    https.cookies.set("rs_session", token)

    # The next sign-in sets the prefixed cookie and takes the bare one away.
    r = https.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    lines = _set_cookies(r)
    assert "__Host-rs_session" in lines
    assert 'rs_session=""' in lines["rs_session"] and "Max-Age=0" in lines["rs_session"]


def test_the_prefixed_cookie_is_the_one_read_when_both_come(https: TestClient, make_user) -> None:
    mine, other = make_user(email="mine@example.test"), make_user(email="other@example.test")
    _sign_in(https, mine)
    https.cookies.set("rs_session", _a_session_token(other))
    assert https.get("/api/auth/me").json()["email"] == "mine@example.test"


def test_signing_out_removes_the_cookie_with_the_attributes_the_prefix_asks_for(
    https: TestClient, make_user
) -> None:
    _sign_in(https, make_user())
    r = https.post("/api/auth/logout")
    lines = _set_cookies(r)
    for name in ("__Host-rs_session", "rs_session"):
        assert "Max-Age=0" in lines[name], name
    # A removal a browser would refuse is no removal.
    assert {"secure", "path"} <= _attributes(lines["__Host-rs_session"])
    assert "Path=/;" in lines["__Host-rs_session"] + ";"
    assert https.get("/api/auth/me").status_code == 401


def test_the_note_between_the_two_steps_has_the_prefix_over_https(
    https: TestClient, make_user, db
) -> None:
    from datetime import UTC, datetime

    from app import totp

    user = make_user()
    secret = totp.new_secret()
    user.totp_secret_enc = second_factor.encrypt_secret(secret)
    user.totp_enabled_at = datetime.now(UTC)
    db.commit()
    r = https.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 202
    line = _set_cookies(r)[f"__Host-{second_factor.PENDING_COOKIE}"]
    assert {"secure", "httponly", "path"} <= _attributes(line) and "domain" not in _attributes(line)
    assert "Path=/;" in line + ";"

    import time

    code = totp.code_for(secret, int(time.time()) // totp.PERIOD)
    done = https.post("/api/auth/login/second-factor", json={"code": code})
    assert done.status_code == 200, done.text
    lines = _set_cookies(done)
    assert "__Host-rs_session" in lines
    gone = lines[f"__Host-{second_factor.PENDING_COOKIE}"]
    assert "Max-Age=0" in gone and {"secure", "path"} <= _attributes(gone)


def test_a_cross_site_post_is_still_held_to_the_header_under_either_name(
    https: TestClient, make_user
) -> None:
    """The exemption from the CSRF header is for a request with a token and
    no session cookie. A session cookie under either name ends it."""
    user = make_user()
    for name in ("__Host-rs_session", "rs_session"):
        c = TestClient(create_app(), base_url="https://testserver")
        c.cookies.set(name, create_session_token(user.id, user.session_version, uuid.uuid4()))
        r = c.post("/api/auth/logout", headers={"Authorization": "Bearer rs_not-a-token"})
        assert r.status_code == 403, name


def test_the_saml_request_cookie_has_the_prefix_over_https(https: TestClient, monkeypatch) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "saml_idp_entity_id", idp.ENTITY_ID)
    monkeypatch.setattr(s, "saml_idp_sso_url", idp.SSO_URL)
    monkeypatch.setattr(s, "saml_idp_certificate", idp.keys().cert_pem)
    r = https.get("/api/auth/saml/login", follow_redirects=False)
    assert r.status_code == 303, r.text
    line = _set_cookies(r)[f"__Host-{saml.STATE_COOKIE}"]
    assert {"secure", "httponly", "path"} <= _attributes(line)
    assert "Path=/;" in line + ";" and "SameSite=none" in line


def test_the_names() -> None:
    s = get_settings()
    assert s.cookie_name("rs_session") == "rs_session" and s.cookie_path("/api/auth") == "/api/auth"
    s2 = s.model_copy(update={"cookie_secure": True})
    assert (
        s2.cookie_name("rs_session") == "__Host-rs_session" and s2.cookie_path("/api/auth") == "/"
    )


def test_the_cookie_that_holds_an_openid_connect_request_has_the_prefix_over_https(
    monkeypatch,
) -> None:
    from starlette.middleware.sessions import SessionMiddleware

    def held(app) -> dict:
        (found,) = [m for m in app.user_middleware if m.cls is SessionMiddleware]
        return found.kwargs

    assert held(create_app())["session_cookie"] == "rs_oidc"
    monkeypatch.setattr(get_settings(), "cookie_secure", True)
    over_https = held(create_app())
    # Starlette sets this cookie with Path=/ and no Domain.
    assert over_https["session_cookie"] == "__Host-rs_oidc" and over_https["https_only"] is True
