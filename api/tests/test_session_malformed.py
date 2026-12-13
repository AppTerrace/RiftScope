"""A session that cannot be read (app/scanning/session_malformed.py), against
a small site on 127.0.0.1 that signs ``alice`` in with a cookie (a form) or
a bearer token (a JSON login): found where the site serves the signed-in
page to a malformed session, nothing where it refuses one, and nothing said
where the page cannot tell a session from none."""

from __future__ import annotations

import http.server
import json
import re
import secrets
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs

import pytest

from app.enums import Confidence, Severity, TargetAuthKind, TestClass
from app.reporting.mitigation import mitigation_for
from app.scanning import check_registry, exchanges, session_checks, session_malformed
from app.scanning.access_matrix import Account
from app.scanning.auth import AuthSession, build_auth_spec
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient

PASSWORD = "alice-pass-1"
_CHECK = "session_management.malformed_session_accepted"
_WELL_FORMED = re.compile(r"[0-9a-f]{24}")


@dataclass
class Site:
    """``fails`` is what the site does with a session it cannot read:
    ``refuses`` it (as with none), serves alice to any (``open``), only to
    one longer than 4,096 characters (``long``), answers 200 with a page
    that says so (``says``), or serves alice and everyone after (``after``).
    ``everyone`` serves the signed-in page with no session at all."""

    fails: str = "refuses"
    everyone: bool = False
    port: int = 0
    sessions: dict[str, str] = field(default_factory=dict)
    seen: list[tuple[str, str, str]] = field(default_factory=list)
    open_to_all: bool = False

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def who(self, value: str | None) -> str | None:
        """Whose session ``value`` is: None where it is no session."""
        if value is None:
            return "alice" if self.everyone or self.open_to_all else None
        if value in self.sessions:
            return self.sessions[value]
        if _WELL_FORMED.fullmatch(value):
            return None  # read, and found to be nobody's
        # The path where the session could not be read.
        if self.fails == "open" or (self.fails == "long" and len(value) > 4096):
            return "alice"
        if self.fails == "after":
            self.open_to_all = True
            return "alice"
        if self.fails == "says":
            return "?"
        return None


def _handler(site: Site) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def _send(self, status: int, body: str, kind: str, headers: dict | None = None) -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def _cookie(self) -> str | None:
            for part in (self.headers.get("Cookie") or "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == "sid":
                    return value
            return None

        def _token(self) -> str | None:
            held = self.headers.get("Authorization")
            if held is None:
                return None
            return held.removeprefix("Bearer").strip()

        def do_GET(self) -> None:
            site.seen.append(("GET", self.path, self.headers.get("Cookie") or ""))
            if self.path == "/login":
                form = '<form action="/login" method="post"><input name="username">'
                form += '<input type="password" name="password"></form>'
                return self._send(200, form, "text/html")
            if self.path == "/dashboard":
                user = site.who(self._cookie())
                if user is None:
                    return self._send(302, "", "text/html", {"Location": "/login"})
                if user == "?":
                    return self._send(200, "<p>Your session could not be read.</p>", "text/html")
                return self._send(200, f"<p>Signed in as {user}</p>", "text/html")
            if self.path == "/api/me":
                user = site.who(self._token())
                if user is None:
                    return self._send(401, '{"message": "sign in"}', "application/json")
                return self._send(200, json.dumps({"user": user}), "application/json")
            return self._send(404, "no", "text/plain")

        def do_POST(self) -> None:
            site.seen.append(("POST", self.path, ""))
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            if self.path == "/login":
                fields = {k: v[0] for k, v in parse_qs(raw).items()}
                if fields.get("username") != "alice" or fields.get("password") != PASSWORD:
                    return self._send(200, "<p>Wrong password</p>", "text/html")
                sid = secrets.token_hex(12)
                site.sessions[sid] = "alice"
                cookie = f"sid={sid}; Path=/; HttpOnly"
                return self._send(
                    302, "", "text/html", {"Location": "/dashboard", "Set-Cookie": cookie}
                )
            if self.path == "/api/login":
                body = json.loads(raw or "{}")
                if body.get("username") != "alice" or body.get("password") != PASSWORD:
                    return self._send(401, '{"message": "no"}', "application/json")
                token = secrets.token_hex(12)
                site.sessions[token] = "alice"
                return self._send(200, json.dumps({"token": token}), "application/json")
            return self._send(404, "no", "text/plain")

    return Handler


@contextmanager
def serving(site: Site) -> Iterator[Site]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(site))
    site.port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield site
    finally:
        server.shutdown()
        server.server_close()


def _run(site: Site, *, token: bool = False, marker: bool = True):
    config = {
        "login_url": f"{site.url}/api/login" if token else f"{site.url}/login",
        "login_method": "POST",
        "login_format": "json" if token else "form",
        "username_field": "username",
        "password_field": "password",
        "username": "alice",
        "prefetch_login": False,
        "logged_in_url": f"{site.url}/api/me" if token else f"{site.url}/dashboard",
        "logged_in_contains": ("alice" if token else "Signed in as alice") if marker else "",
    }
    spec = build_auth_spec(kind=TargetAuthKind.FORM, config=config, secret={"password": PASSWORD})
    now = datetime.now(UTC)
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=False,  # safe mode: no write, no destructive key
        ),
        rate_limiter=RateLimiter(1000.0),
        timeout=8.0,
        auth=AuthSession(spec, site.url),
    )
    client.prepare()
    signed = [(Account("primary", 100, client.auth, own=True, name="alice"), client.auth)]
    setup: list[str] = []
    before = client.request_count
    found = list(session_malformed.check(client, signed, {}, setup))
    return found, setup, client, client.request_count - before


@pytest.mark.parametrize("token", [False, True])
def test_a_site_that_serves_a_malformed_session_is_found(token: bool) -> None:
    with serving(Site("open")) as site:
        found, setup, client, sent = _run(site, token=token)
        (finding,) = found
        assert finding.title == session_malformed.TITLE
        assert finding.check == _CHECK
        assert (finding.cwe, finding.severity, finding.confidence) == (
            "CWE-636",
            Severity.CRITICAL,
            Confidence.HIGH,
        )
        path = "/api/me" if token else "/dashboard"
        assert finding.endpoint == path
        assert finding.param == ("the Bearer token" if token else "the cookie sid")
        # The first value tried (nothing) was enough, and the page was asked
        # again with no session afterwards and refused.
        assert "with nothing in place of" in finding.evidence
        assert ("HTTP 401, not signed in" if token else "HTTP 302, not signed in") in (
            finding.evidence
        )
        assert setup == [] and sent <= session_malformed.REQUEST_BOUND
        # The session's own value is in nothing the finding says, nor in what
        # is kept of the exchanges.
        own = next(iter(site.sessions))
        assert own not in finding.evidence + finding.description + finding.param
        assert len(finding.proof) == 3
        for n, p in enumerate(finding.proof):
            assert own not in str(exchanges.stored(p, client.masked, n))
        # GETs only.
        assert {m for m, path_, _c in site.seen if path_ not in ("/login", "/api/login")} == {"GET"}


def test_a_site_that_fails_only_on_a_value_too_long_is_found_by_the_third_value() -> None:
    with serving(Site("long")) as site:
        (finding,), setup, _client, _sent = _run(site)
        assert "with 8,192 characters in place of the cookie sid" in finding.evidence
        # Three malformed requests were sent before it.
        malformed = [c for _m, p, c in site.seen if p == "/dashboard" and "sid=" in c]
        assert [len(c) for c in malformed][-3:-1] == [
            len("sid="),
            len("sid=riftscope-not-a-session"),
        ]


@pytest.mark.parametrize("token", [False, True])
def test_a_site_that_refuses_a_malformed_session_shows_nothing(token: bool) -> None:
    with serving(Site("refuses")) as site:
        found, setup, _client, sent = _run(site, token=token)
        assert found == [] and setup == []
        # The session was asked once, then each of the three values.
        assert sent == 2 + 3


def test_without_a_marker_a_page_that_is_not_the_signed_in_one_is_not_taken() -> None:
    """``200 Your session could not be read``: served, but not the page the
    session gets — and without a marker text that is what decides."""
    with serving(Site("says")) as site:
        found, setup, _client, _sent = _run(site, marker=False)
        assert found == [] and setup == []
    with serving(Site("open")) as site:
        (finding,), _setup, _client, _sent = _run(site, marker=False)
        assert "the answer is the one the session gets" in finding.evidence


def test_a_page_that_serves_everyone_says_so_and_finds_nothing() -> None:
    with serving(Site(everyone=True)) as site:
        found, setup, _client, sent = _run(site)
        assert found == []
        assert setup and "answered the same without a session" in setup[0]
        assert sent == 1  # only the page with no session


def test_a_page_that_no_longer_tells_afterwards_is_not_a_finding() -> None:
    with serving(Site("after")) as site:
        found, setup, _client, _sent = _run(site)
        assert found == []
        assert setup and "with no session as well, at the end" in setup[0]


def test_values_replace_every_credential_and_name_none() -> None:
    headers = {"Cookie": "sid=abc; theme=dark", "Authorization": "Bearer a.b.c", "X-Api-Key": "k"}
    empty = session_malformed.malformed(headers, "empty")
    assert empty == {"Cookie": "sid=; theme=", "Authorization": "Bearer", "X-Api-Key": ""}
    foreign = session_malformed.malformed(headers, "foreign")
    assert foreign["Cookie"] == "sid=riftscope-not-a-session; theme=riftscope-not-a-session"
    assert foreign["Authorization"] == "Bearer riftscope.not-a.token"
    long = session_malformed.malformed(headers, "oversized")
    assert long["X-Api-Key"] == "A" * session_malformed.OVERSIZED
    assert session_malformed._named(headers) == (
        "the cookie sid, the cookie theme, the Bearer token, the header X-Api-Key"
    )


def test_the_part_is_run_by_the_session_check_counted_and_registered() -> None:
    with serving(Site("open")) as site:
        _found, _setup, client, _sent = _run(site)
        accounts = [Account("primary", 100, client.auth, own=True, name="alice")]
        found = list(
            session_checks.check(
                client,
                site.url + "/",
                accounts,
                gaps=[],
                parts=frozenset({session_checks.MALFORMED}),
            )
        )
        assert [f.title for f in found] == [session_malformed.TITLE]
    # A retest of the finding asks this part alone.
    assert session_checks.part_of(session_malformed.TITLE) == session_checks.MALFORMED
    assert session_checks.MALFORMED in session_checks.PARTS
    assert session_checks.request_bound(3) >= (
        session_checks.OWN_REQUESTS + session_malformed.REQUEST_BOUND
    )
    entry = check_registry.get(_CHECK)
    assert entry is not None and entry.test_class == TestClass.SESSION_MANAGEMENT.value
    assert entry.cwe == ("CWE-636",) and entry.wstg == ("WSTG-ATHN-04",)


def test_the_weakness_is_read_as_a10_of_2025() -> None:
    from app import top10

    # OWASP's own list of 2025 maps CWE-636 to A10; 2021 has no place for it,
    # so the finding files the authentication category of that edition.
    assert top10.from_cwe("CWE-636", top10.Y2025) == "A10:2025"
    assert top10.derived("CWE-636", "A07:2021")[top10.Y2025] == (
        "A10:2025",
        top10.BY_CWE,
        "CWE-636",
    )


@pytest.mark.parametrize("lang", ["en", "id"])
def test_the_finding_gets_advice_of_its_own(lang: str) -> None:
    with serving(Site("open")) as site:
        (f,), _setup, _client, _sent = _run(site)
        advice = mitigation_for(
            {
                "title": f.title,
                "description": f.description,
                "severity": f.severity.value,
                "cwe": f.cwe,
                "cve": "",
                "param": f.param,
                "endpoint": f.endpoint,
                "evidence": f.evidence,
                "remediation": f.remediation,
                "references": [],
                "test_class": TestClass.SESSION_MANAGEMENT.value,
                "base_url": site.url,
                "target_hostname": "127.0.0.1",
            },
            None,
            lang,
        )
    assert advice["source"] == "playbook"
    for name in ("title", "short_term", "permanent_fix", "action"):
        assert advice[name].strip() and not advice[name].startswith("mit."), name
    (step,) = advice["verify"]
    assert "Cookie: sid=riftscope-not-a-session" in step["run"] and step["expect"]
