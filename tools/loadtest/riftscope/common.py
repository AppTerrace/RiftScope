"""Shared helpers for the RiftScope load-test tooling (seed / sweep / local scan).

Everything here talks to 127.0.0.1 only.
"""

from __future__ import annotations

import http.server
import json
import os
import re
import shlex
import sys
import threading
from urllib.parse import parse_qs, urlsplit

import httpx

# The app's source tree is read-only for this tooling: importing app/ or tests/
# modules from it must not drop bytecode caches there.
sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
BASE_URL = os.environ.get("RS_LOADTEST_BASE", "http://127.0.0.1:8000")
RS_ENV_FILE = os.environ.get("RS_LOADTEST_ENV", "/home/user/loadtest/rs.env")
FIXTURE_PATH = os.path.join(HERE, "fixture.json")
DEV_KEY = "/home/user/RiftScope/deploy/dev-keys/vendor-dev-private.pem"

# Every seeded account (and every account the sweep makes) uses this password.
BASE_PASSWORD = "Loadtest-User-Passw0rd!"
SEED_DOMAIN = "loadtest.invalid"  # RFC 2606 reserved: can never resolve


def read_env_file(path: str = RS_ENV_FILE) -> dict[str, str]:
    """The `export K=V` lines of rs.env (values unquoted)."""
    out: dict[str, str] = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = re.match(r"\s*export\s+([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line.rstrip("\n"))
            if m:
                parts = shlex.split(m.group(2))
                out[m.group(1)] = parts[0] if parts else ""
    return out


def admin_credentials() -> tuple[str, str]:
    env = {**read_env_file(), **os.environ}
    return env.get("RS_ADMIN_EMAIL", "admin@riftscope.local"), env["RS_ADMIN_PASSWORD"]


def assert_local(url: str) -> None:
    host = urlsplit(url).hostname
    if host not in ("127.0.0.1",):
        raise SystemExit(f"refusing to talk to {host!r}: this tooling is 127.0.0.1 only")


def new_client(timeout: float = 120.0) -> httpx.Client:
    """A cookie-keeping client with the CSRF header the API wants on writes.
    trust_env=False: never route through an ambient HTTP(S)_PROXY."""
    assert_local(BASE_URL)
    return httpx.Client(
        base_url=BASE_URL,
        headers={"X-RiftScope-CSRF": "1"},
        timeout=timeout,
        trust_env=False,
        follow_redirects=False,
    )


def login(email: str, password: str, timeout: float = 120.0) -> httpx.Client:
    c = new_client(timeout)
    r = c.post("/api/auth/login", json={"email": email, "password": password})
    if r.status_code != 200:
        raise SystemExit(f"login as {email} failed: {r.status_code} {r.text[:300]}")
    if r.json().get("must_change_password"):
        raise SystemExit(
            f"{email} must choose a password first: sign in once in a browser, change it, "
            "and give the new one here"
        )
    return c


def login_admin(timeout: float = 120.0) -> httpx.Client:
    return login(*admin_credentials(), timeout=timeout)


def load_fixture() -> dict:
    with open(FIXTURE_PATH, encoding="utf-8") as fh:
        return json.load(fh)


# ── a local stub: scan target, challenge file host, webhook sink, fake Jira ──


class StubState:
    def __init__(self) -> None:
        self.tokens: set[str] = set()  # ownership-challenge tokens to serve
        self.hits: list[tuple[str, str]] = []  # (method, path) of every request seen
        self.lock = threading.Lock()


class _StubHandler(http.server.BaseHTTPRequestHandler):
    """A small, deliberately weak web app (so a baseline scan finds things),
    which also serves the ownership challenge file, swallows webhooks and
    answers the handful of Jira REST calls the tracker integration makes."""

    server_version = "Apache/2.4.49 (Unix)"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # silence
        pass

    @property
    def state(self) -> StubState:
        return self.server.state  # type: ignore[attr-defined]

    def _send(self, status: int, body: bytes, ctype: str = "text/html", headers=None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _note(self) -> None:
        with self.state.lock:
            self.state.hits.append((self.command, self.path))
            if len(self.state.hits) > 20000:
                del self.state.hits[:10000]

    def _json(self, status: int, obj) -> None:
        self._send(status, json.dumps(obj).encode(), "application/json")

    def do_GET(self):
        self._note()
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        path = parts.path
        if path == "/.well-known/riftscope-challenge.txt":
            with self.state.lock:
                body = "\n".join(sorted(self.state.tokens)).encode()
            return self._send(200, body, "text/plain")
        # --- fake Jira (only reachable if the API's SSRF guard is relaxed) ---
        if path.startswith("/rest/api/2/myself"):
            return self._json(200, {"accountId": "stub", "displayName": "Stub"})
        if path.startswith("/rest/api/2/project/"):
            return self._json(200, {"key": path.rsplit("/", 1)[-1], "name": "Stub project"})
        if path.startswith("/rest/api/2/issue/"):
            return self._json(
                200,
                {
                    "key": path.rsplit("/", 1)[-1],
                    "fields": {"status": {"name": "Open", "statusCategory": {"key": "new"}}},
                },
            )
        # --- the weak app ---
        if path.endswith("/riftscope-probe") or "/riftscope-probe" in path:
            return self._send(
                500, b"<html>Traceback (most recent call last): File app.py, line 42</html>"
            )
        if path.rstrip("/").endswith("/images"):
            return self._send(
                200, b"<html><head><title>Index of /images</title></head><body>..</body></html>"
            )
        if path.endswith("/.env"):
            return self._send(
                200, b"APP_KEY=base64:Zm9vYmFy\nDB_PASSWORD=s3cr3t\nAWS_SECRET=xyz\n", "text/plain"
            )
        if path.endswith("/robots.txt"):
            return self._send(200, b"User-agent: *\nDisallow: /admin\n", "text/plain")
        if path.endswith("/account"):
            ok = self.headers.get("Authorization") == "Bearer stub-token"
            return self._send(200 if ok else 401, b"<html>account</html>")
        for field in ("next", "url", "redirect", "return", "dest", "continue"):
            if field in qs:
                return self._send(302, b"", headers={"Location": qs[field][0]})
        reflected = ""
        for field in ("q", "search", "name", "id"):
            if field in qs:
                reflected = qs[field][0]
                break
        known = path in ("", "/") or re.fullmatch(r"/t\d+/?", path) or path.endswith("/about")
        if not known:
            return self._send(404, b"<html><body>not found</body></html>")
        body = (
            "<html><head><title>Stub</title></head><body>home "
            f"{reflected} <a href='about'>about</a>"
            "<form method='get'><input name='q'></form></body></html>"
        ).encode()
        return self._send(
            200,
            body,
            headers={
                "X-Powered-By": "PHP/7.4.3",
                "Set-Cookie": "sid=abc123; Path=/",
                "Access-Control-Allow-Origin": "*",
            },
        )

    do_HEAD = do_GET

    def do_OPTIONS(self):
        self._note()
        self._send(200, b"", headers={"Allow": "GET, HEAD, OPTIONS, TRACE, PUT, DELETE"})

    def _swallow(self):
        self._note()
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        if self.path.startswith("/rest/api/2/issue"):
            return self._json(201, {"id": "10001", "key": "LT-1", "self": "http://stub/LT-1"})
        self._json(200, {"ok": True})

    do_POST = _swallow
    do_PUT = _swallow


class Stub:
    """``with Stub() as s:`` — s.port, s.url, s.state."""

    def __init__(self, port: int = 0) -> None:
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", port), _StubHandler)
        self.server.daemon_threads = True
        self.server.state = StubState()  # type: ignore[attr-defined]
        self.state: StubState = self.server.state  # type: ignore[attr-defined]
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "Stub":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()


# ── importing the app (seed / license issuing) ──────────────────────────────

API_DIR = "/home/user/RiftScope/api"


def bootstrap_app_env() -> None:
    """Make ``import app…`` work from any cwd with the same settings the API runs
    with: rs.env is loaded into the environment (existing variables win) and the
    API source directory is put on sys.path. Nothing under RiftScope is modified."""
    import sys

    for k, v in read_env_file().items():
        os.environ.setdefault(k, v)
    if API_DIR not in sys.path:
        sys.path.insert(0, API_DIR)


def issue_license(edition: str = "enterprise", days: int = 3650, **kw) -> bytes:
    """A license signed with the development vendor key (trusted here because
    RS_TRUST_DEV_VENDOR_KEY=true), the way tests/test_entitlements.py does it."""
    import uuid
    from datetime import date, timedelta

    bootstrap_app_env()
    from app.offline import license as lic_mod
    from app.offline import signing

    with open(DEV_KEY, "rb") as fh:
        signer = signing.LocalSigner.from_pem(fh.read())
    lic = lic_mod.License(
        license_id=kw.pop("license_id", f"RS-LOADTEST-{uuid.uuid4().hex[:8].upper()}"),
        org=kw.pop("org", "Loadtest Org"),
        target_cap=0,
        modules=[],
        issued_at=(date.today() - timedelta(days=1)).isoformat(),
        expires_at=(date.today() + timedelta(days=days)).isoformat(),
        edition=edition,
        term=kw.pop("term", "subscription"),
        limits=kw.pop("limits", {}),
        add_ons=kw.pop("add_ons", []),
        **kw,
    )
    return lic_mod.issue(lic, signer)


def ensure_enterprise(client: httpx.Client) -> dict:
    """Install a dev-signed Enterprise license unless one is already in force."""
    ent = client.get("/api/system/entitlements").json()
    if ent.get("edition") == "enterprise" and ent.get("state") == "valid":
        return ent
    r = client.post(
        "/api/system/license",
        files={"file": ("loadtest.riftlicense", issue_license(), "application/json")},
    )
    if r.status_code != 200:
        raise SystemExit(f"license install failed: {r.status_code} {r.text[:300]}")
    return client.get("/api/system/entitlements").json()
