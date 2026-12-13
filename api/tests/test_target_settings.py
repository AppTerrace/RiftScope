"""Per-target scan settings: validation, the API, and that the scoped transport
enforces them for a scan, a retest and a test login alike."""

import http.server
import threading
import time
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from app.enums import ScanIntensity, ScanProfile, TargetAuthKind
from app.rbac import Role
from app.scanning import settings as scan_settings
from app.scanning import target_settings
from app.scanning.auth import AuthSession, AuthSpec
from app.scanning.planner import build_plan
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.target_settings import TargetScanSettings
from app.scanning.transport import (
    EgressDenied,
    ScopedHttpClient,
    path_is_excluded,
    pinned_send,
)
from tests.stored_diagnostics import stored_diagnostics

from .test_scans import _ready_scannable_target
from .tls_util import https_server, make_cert, write_pem

NOW = datetime(2026, 6, 1, tzinfo=UTC)
HOST = "app.example.test"


def _client(sender, **kw) -> ScopedHttpClient:
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            window_start=NOW - timedelta(days=1),
            window_end=NOW + timedelta(days=1),
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["93.184.216.34"],
        sender=sender,
        now=lambda: NOW,
        **kw,
    )


def _finish(client, scan_id, timeout=30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan_id}").json()
        if s["status"] in ("completed", "failed", "killed", "blocked", "cancelled"):
            return s
        time.sleep(0.1)
    raise AssertionError(f"scan did not finish: {s['status']}")


def _scan(client, target_id, **body):
    body.setdefault("rate_per_second", 50)
    r = client.post(f"/api/targets/{target_id}/scans", json=body)
    assert r.status_code == 201, r.text
    scan = r.json()
    assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
    return _finish(client, scan["id"])


# ── Validation ───────────────────────────────────────────────────────────────


def test_defaults_mean_nothing_special() -> None:
    s = TargetScanSettings()
    assert s.client_options() == {
        "excluded_paths": (),
        "extra_headers": {},
        "verify_tls": True,
        "action_words": (),
    }
    assert s.cap_rate(8) == 8 and s.cap_engine_rate(20) == 20
    assert target_settings.changed_values(s) == {}


def test_settings_are_normalised_and_only_changes_are_stored() -> None:
    s = TargetScanSettings(
        excluded_paths=[" /admin/ ", "/admin/", "", "/billing"],
        max_rate_per_second=1.5,
        extra_headers={" X-Pentest ": " acme-2026 "},
        accept_invalid_certificate=True,
    )
    assert s.excluded_paths == ("/admin/", "/billing")  # trimmed, de-duplicated
    assert s.extra_headers == {"X-Pentest": "acme-2026"}
    assert s.cap_rate(8) == 1.5 and s.cap_rate(1) == 1
    assert s.cap_engine_rate(20) == 1  # an engine takes whole requests per second
    assert s.client_options()["verify_tls"] is False
    stored = target_settings.changed_values(s)
    assert set(stored) == {
        "excluded_paths",
        "max_rate_per_second",
        "extra_headers",
        "accept_invalid_certificate",
    }
    assert target_settings.parse(stored) == s
    assert target_settings.changed_values(TargetScanSettings(max_rate_per_second=2)) == {
        "max_rate_per_second": 2.0
    }


@pytest.mark.parametrize(
    "bad",
    [
        {"excluded_paths": ["admin"]},  # not origin-relative
        {"excluded_paths": ["//evil.example/"]},
        {"excluded_paths": ["/"]},  # would exclude the whole site
        {"excluded_paths": ["/a b"]},
        {"excluded_paths": ["/a?x=1"]},
        {"excluded_paths": ["/x" * 300]},
        {"excluded_paths": [f"/p{i}" for i in range(51)]},
        {"max_rate_per_second": 0},
        {"max_rate_per_second": 500},
        {"extra_headers": {"Host": "other.example"}},  # would re-route the request
        {"extra_headers": {"Authorization": "Bearer x"}},  # a credential: encrypted elsewhere
        {"extra_headers": {"cookie": "sid=1"}},
        {"extra_headers": {"User-Agent": "x"}},
        {"extra_headers": {"X Bad": "v"}},
        {"extra_headers": {"X-A": "two\r\nlines"}},
        {"extra_headers": {"X-A": ""}},
        {"extra_headers": {"X-A": "1", "x-a": "2"}},  # one header, listed twice
        {"extra_headers": {f"X-{i}": "v" for i in range(21)}},
        {"accept_invalid_certificate": "maybe"},
        {"unknown_setting": 1},
    ],
)
def test_invalid_settings_are_rejected(bad: dict) -> None:
    with pytest.raises(ValueError):
        TargetScanSettings(**bad)


def test_a_stored_value_that_no_longer_validates_is_dropped() -> None:
    s = target_settings.parse({"max_rate_per_second": 9999, "excluded_paths": ["/keep/"]})
    assert s.max_rate_per_second is None and s.excluded_paths == ("/keep/",)


# ── Excluded paths in the transport ──────────────────────────────────────────


def test_path_exclusion_cannot_be_dodged_by_encoding() -> None:
    prefixes = ("/admin", "/api/internal/")
    for url in (
        "https://t/admin",
        "https://t/admin/users?id=1",
        "https://t/administrator",  # a plain prefix: errs on the side of leaving it alone
        "https://t/%61dmin/users",  # percent-encoded
        "https://t/public/../admin/",  # dot segments
        "https://t/api/internal/keys",
        "https://t/Admin",  # many servers do not tell letter case apart
    ):
        assert path_is_excluded(url, prefixes), url
    for url in ("https://t/", "https://t/api/public", "https://t/api/internal"):
        assert path_is_excluded(url, prefixes) is None, url
    assert path_is_excluded("https://t/admin", ()) is None


def test_client_refuses_an_excluded_path_and_logs_the_refusal() -> None:
    sent: list[str] = []

    def sender(method, url, timeout, headers=None, body=None):
        sent.append(url)
        return 200, {}, "ok"

    client = _client(sender, excluded_paths=("/admin/",), max_requests=2)
    assert client.get(f"https://{HOST}/").status == 200
    with pytest.raises(EgressDenied) as denied:
        client.get(f"https://{HOST}/admin/users")
    assert "excluded from scans" in denied.value.reasons[0]
    with pytest.raises(EgressDenied):
        client.request("OPTIONS", f"https://{HOST}/x/../admin/")
    assert sent == [f"https://{HOST}/"]  # nothing went to the excluded paths
    refused = [r for r in client.records if not r.allowed]
    assert [r.reasons for r in refused] == [["excluded path skipped"]] * 2
    # A refusal sends nothing, so it does not spend the request budget.
    assert client.sent == 1 and client.get(f"https://{HOST}/again").status == 200
    assert client.would_skip(f"https://{HOST}/admin/x") == "excluded path"
    assert client.would_skip(f"https://{HOST}/ok") is None


def test_a_login_under_an_excluded_path_is_refused_too() -> None:
    """The exclusion binds everything the client sends, the login included: an
    operator who excludes /admin/ and logs in at /admin/login gets a clear failure."""
    from app.scanning.auth import AuthError

    auth = AuthSession(
        AuthSpec(
            kind=TargetAuthKind.FORM,
            login_url=f"https://{HOST}/admin/login",
            login_fields={"u": "a", "p": "secret-pass"},
            prefetch_login=False,
            secrets=("secret-pass",),
        )
    )
    client = _client(lambda *a, **k: (200, {}, ""), auth=auth, excluded_paths=("/admin/",))
    with pytest.raises(AuthError) as err:
        client.prepare()
    assert "excluded" in str(err.value)


# ── Extra headers in the transport ───────────────────────────────────────────


def test_extra_headers_ride_on_every_request_and_credentials_win() -> None:
    seen: list[dict] = []

    def sender(method, url, timeout, headers=None, body=None):
        seen.append(dict(headers or {}))
        return 200, {}, ""

    auth = AuthSession(
        AuthSpec(
            kind=TargetAuthKind.API_KEY,
            static_headers={"X-API-Key": "real-key-123"},
            secrets=("real-key-123",),
        )
    )
    client = _client(
        sender,
        auth=auth,
        # The second one collides with the credential, in another letter case.
        extra_headers={"X-Pentest": "acme", "x-api-key": "not-the-key", "Origin": "https://a.test"},
    )
    client.get(f"https://{HOST}/")
    assert seen[0] == {"X-Pentest": "acme", "Origin": "https://a.test", "X-API-Key": "real-key-123"}
    # A probe's own header (the CORS check's Origin) wins over the target's.
    client.get(f"https://{HOST}/", {"Origin": "https://probe.test"})
    assert seen[1]["Origin"] == "https://probe.test" and seen[1]["X-Pentest"] == "acme"

    anonymous = _client(sender, extra_headers={"X-Pentest": "acme"})
    anonymous.request("OPTIONS", f"https://{HOST}/")
    assert seen[2] == {"X-Pentest": "acme"}


def test_a_requests_own_cookies_go_beside_the_sessions_and_never_in_their_place() -> None:
    seen: list[dict] = []

    def sender(method, url, timeout, headers=None, body=None):
        seen.append(dict(headers or {}))
        return 200, {}, ""

    auth = AuthSession(
        AuthSpec(
            kind=TargetAuthKind.COOKIE,
            static_cookie="session=s3ss-of-the-scan; theme=dark",
            secrets=("s3ss-of-the-scan",),
        )
    )
    client = _client(sender, auth=auth)
    # A page's own cookie (the half of a token that travels as one) goes with
    # the form it came with; one named like the session's does not replace it.
    client.get(f"https://{HOST}/", {"Cookie": "csrftoken=abc; session=forged"})
    assert seen[0]["Cookie"] == "session=s3ss-of-the-scan; theme=dark; csrftoken=abc"
    client.get(f"https://{HOST}/")
    assert seen[1]["Cookie"] == "session=s3ss-of-the-scan; theme=dark"
    # Sent as someone who is not signed in, a request carries its own alone.
    client.request("GET", f"https://{HOST}/", {"Cookie": "csrftoken=abc"}, anonymous=True)
    assert seen[2]["Cookie"] == "csrftoken=abc"


def test_extra_headers_reach_the_login_request() -> None:
    seen: list[tuple[str, dict]] = []

    def sender(method, url, timeout, headers=None, body=None):
        seen.append((method, dict(headers or {})))
        return 200, {"Set-Cookie": "sid=abc123456"}, "Welcome"

    auth = AuthSession(
        AuthSpec(
            kind=TargetAuthKind.FORM,
            login_url=f"https://{HOST}/login",
            login_fields={"u": "a", "p": "secret-pass"},
            prefetch_login=False,
            secrets=("secret-pass",),
        )
    )
    _client(sender, auth=auth, extra_headers={"X-Pentest": "acme"}).prepare()
    method, headers = seen[0]
    assert method == "POST" and headers["X-Pentest"] == "acme"
    assert headers["Content-Type"] == "application/x-www-form-urlencoded"


# ── Planner ──────────────────────────────────────────────────────────────────


def test_plan_rate_is_capped_by_the_target_and_says_so(db, make_target) -> None:
    t = make_target(ready=True)
    cfg = scan_settings.ScanSettings(rate_active=4, nuclei_rate_limit=20)
    free = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t, settings=cfg)
    assert free.rate_per_second == 4
    assert not any("capped" in n or "Target scan settings" in n for n in free.notes)

    t.scan_settings = target_settings.changed_values(
        TargetScanSettings(
            max_rate_per_second=1.5,
            excluded_paths=["/admin/"],
            extra_headers={"X-Pentest": "acme"},
            accept_invalid_certificate=True,
        )
    )
    db.commit()
    capped = build_plan(
        ScanProfile.FULL, ScanIntensity.ACTIVE, t, settings=cfg, use_nuclei=True,
        nuclei_available=True,
    )  # fmt: skip
    assert capped.rate_per_second == 1.5
    assert any(n.startswith("Rate capped at 1.5 requests/second") for n in capped.notes)
    assert capped.nuclei_rate_limit == 1
    assert any("Nuclei rate capped at 1" in n for n in capped.notes)
    # The exclusion is enforced in the built-in client; the plan says where it is not.
    assert any("templates written to an excluded path are not run" in n for n in capped.notes)
    assert not any("Nuclei does NOT" in n for n in free.notes)
    notes = " | ".join(capped.notes)
    assert "never requested — /admin/" in notes
    assert "X-Pentest" in notes and "acme" not in notes  # the name, not the value
    assert "certificate is accepted without verification" in notes

    # A request for more than the ceiling is capped as well; one for less is kept.
    asked = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t, settings=cfg, rate_per_second=30)
    assert asked.rate_per_second == 1.5 and any("asked for 30" in n for n in asked.notes)
    slow = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t, settings=cfg, rate_per_second=0.5)
    assert slow.rate_per_second == 0.5 and not any("Rate capped" in n for n in slow.notes)


# ── API ──────────────────────────────────────────────────────────────────────


def test_scan_settings_api_is_validated_gated_and_audited(
    client, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    url = f"/api/targets/{target.id}/scan-settings"
    login(make_user(Role.TESTER))  # targets:read and scans:run, not targets:manage
    assert client.put(url, json={"max_rate_per_second": 1}).status_code == 403
    shown = client.get(f"/api/targets/{target.id}").json()
    assert shown["scan_settings"] == {} and shown["scan_settings_updated_at"] is None

    client.post("/api/auth/logout")
    login(make_user(Role.LEAD))
    body = {
        "excluded_paths": ["/admin/", "/billing/export"],
        "max_rate_per_second": 2,
        "extra_headers": {"X-Pentest": "acme-2026"},
        "accept_invalid_certificate": True,
    }
    r = client.put(url, json=body)
    assert r.status_code == 200, r.text
    assert r.json()["scan_settings"] == {**body, "max_rate_per_second": 2.0}
    # Anyone who can see the target sees its settings — certificate acceptance included.
    shown = client.get(f"/api/targets/{target.id}").json()
    assert shown["scan_settings"]["accept_invalid_certificate"] is True
    assert shown["scan_settings_updated_at"] is not None

    for bad in (
        {"excluded_paths": ["/"]},
        {"extra_headers": {"Authorization": "Bearer x"}},
        {"max_rate_per_second": -1},
        {"nope": True},
    ):
        r = client.put(url, json=bad)
        assert r.status_code == 422, bad
    r = client.put(url, json={"extra_headers": {"Cookie": "a=b"}})
    assert "login settings" in r.json()["detail"]
    # A rejected update changed nothing.
    assert client.get(f"/api/targets/{target.id}").json()["scan_settings"]["excluded_paths"]

    # Switching certificate acceptance back off: a missing field returns to its default.
    r = client.put(url, json={k: v for k, v in body.items() if k != "accept_invalid_certificate"})
    assert "accept_invalid_certificate" not in r.json()["scan_settings"]
    assert client.put(url, json={}).json()["scan_settings"] == {}
    assert client.put(url, json={}).status_code == 200  # no change: nothing to audit

    client.post("/api/auth/logout")
    login(make_user(Role.ADMIN))
    log = client.get("/api/audit?action=target.scan_settings.update").json()
    assert log["total"] == 3
    oldest = log["items"][-1]["details"]["changed"]
    assert oldest["accept_invalid_certificate"] == {"from": False, "to": True}
    assert oldest["excluded_paths"]["to"] == ["/admin/", "/billing/export"]
    middle = log["items"][-2]["details"]["changed"]
    assert middle == {"accept_invalid_certificate": {"from": True, "to": False}}
    assert all(i["target_id"] == str(target.id) for i in log["items"])


# ── A real scan against a local server ───────────────────────────────────────


class _Recorder(http.server.BaseHTTPRequestHandler):
    """Answers every path and remembers what was asked, with which headers."""

    seen: list[tuple[str, str, dict]] = []

    def log_message(self, *args):
        pass

    def _answer(self):
        type(self).seen.append(
            (self.command, self.path, {k.lower(): v for k, v in self.headers.items()})
        )
        if self.path.startswith("/private"):
            body = b"SECRET=1\n"
            ctype = "text/plain"
        else:
            body = b"<html><body>home</body></html>"
            ctype = "text/html"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _answer
    do_OPTIONS = _answer


@pytest.fixture
def recorder():
    _Recorder.seen = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def test_scan_honours_excluded_paths_headers_and_rate_cap(
    client, make_user, login, make_project, db, recorder
) -> None:
    target = _ready_scannable_target(db, make_project, recorder)
    login(make_user(Role.LEAD))
    client.put(
        f"/api/targets/{target.id}/scan-settings",
        json={
            "excluded_paths": ["/.env", "/backup"],
            "extra_headers": {"X-Pentest": "acme-2026"},
            "max_rate_per_second": 40,
        },
    )
    scan = _scan(client, target.id, checks=["sensitive_files", "directory_listing"])
    assert scan["status"] == "completed", scan
    assert scan["plan"]["rate_per_second"] == 40  # 50 was asked for
    assert any("Rate capped at 40" in n for n in scan["plan"]["notes"])

    asked = [path for _m, path, _h in _Recorder.seen]
    assert asked and not any(p.startswith(("/.env", "/backup")) for p in asked)
    assert all(h.get("x-pentest") == "acme-2026" for _m, _p, h in _Recorder.seen)

    reqs = client.get(f"/api/scans/{scan['id']}/requests").json()
    skipped = [r for r in reqs if r["reasons"] == ["excluded path skipped"]]
    # /.env, /.env.local, /.env.production, /backup.sql and the /backup/, /backups/ directories
    assert {r["url"].split(str(recorder))[1] for r in skipped} == {
        "/.env",
        "/.env.local",
        "/.env.production",
        "/backup.sql",
        "/backup/",
        "/backups/",
    }
    assert all(not r["allowed"] and r["status"] is None for r in skipped)
    assert scan["requests_blocked"] == len(skipped)
    assert len(reqs) == len(asked) + len(skipped)


def test_retest_honours_the_target_settings(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    """A finding whose path has since been excluded cannot be looked at, so its
    retest is inconclusive — it is not closed as fixed."""
    from app.enums import FindingStatus
    from app.models import Finding

    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    _scan(client, target.id, checks=["sensitive_files"])
    rows = client.get(f"/api/targets/{target.id}/findings").json()
    env = next(f for f in rows if f["title"] == "Sensitive file exposed: /.env")

    client.put(f"/api/targets/{target.id}/scan-settings", json={"excluded_paths": ["/.env"]})
    assert client.post(f"/api/findings/{env['id']}/retest", json={}).status_code == 200
    deadline = time.time() + 15
    while time.time() < deadline:
        db.expire_all()
        f = db.get(Finding, env["id"])
        if f.status != FindingStatus.RETEST:
            break
        time.sleep(0.2)
    assert f.status == FindingStatus.OPEN and f.retest_reproduced is None


def test_test_login_honours_the_target_settings(
    client, make_user, login, make_project, db, recorder
) -> None:
    target = _ready_scannable_target(db, make_project, recorder)
    login(make_user(Role.ADMIN))
    client.put(
        f"/api/targets/{target.id}/auth",
        json={"kind": "header", "header_name": "X-Api-Token", "secret": "tok-1234567"},
    )
    client.put(
        f"/api/targets/{target.id}/scan-settings",
        json={"extra_headers": {"X-Pentest": "acme-2026"}},
    )
    r = client.post(f"/api/targets/{target.id}/auth/test")
    assert r.status_code == 200 and r.json()["ok"] is True, r.text
    _method, _path, headers = _Recorder.seen[-1]
    assert headers["x-pentest"] == "acme-2026" and headers["x-api-token"] == "tok-1234567"

    # Excluding the page the test login checks refuses the request.
    client.put(f"/api/targets/{target.id}/scan-settings", json={"excluded_paths": ["/private"]})
    client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "form",
            "login_url": f"http://localhost:{recorder}/private/login",
            "username": "u",
            "secret": "pw-1234567",
        },
    )
    before = len(_Recorder.seen)
    r = client.post(f"/api/targets/{target.id}/auth/test")
    assert r.json()["ok"] is False and "excluded" in r.json()["detail"]
    assert len(_Recorder.seen) == before  # nothing was sent


# ── Accepting a target's certificate ─────────────────────────────────────────


@pytest.fixture
def untrusted_https(tmp_path, monkeypatch):
    """HTTPS on 127.0.0.1 with a self-signed certificate nothing trusts."""
    cert, key = make_cert(("localhost",))
    monkeypatch.setattr("app.scanning.transport._outbound_proxy_applies", lambda url: False)
    with https_server(write_pem(tmp_path, cert, key)) as port:
        yield port


def test_verification_is_skipped_only_when_asked(untrusted_https) -> None:
    url = f"https://localhost:{untrusted_https}/"
    with pytest.raises(httpx.ConnectError):
        pinned_send("GET", url, 5.0, ips=["127.0.0.1"])
    status, _h, text = pinned_send("GET", url, 5.0, ips=["127.0.0.1"], verify=False)
    assert status == 200 and "secure home" in text


def test_target_with_an_untrusted_certificate_scans_once_accepted(
    client, make_user, login, make_project, db, untrusted_https
) -> None:
    target = _ready_scannable_target(db, make_project, untrusted_https)
    target.base_url = f"https://localhost:{untrusted_https}"
    db.commit()
    login(make_user(Role.LEAD))

    # By default the certificate is verified, so nothing can be tested.
    failed = _scan(client, target.id, checks=["security_headers"])
    stored = stored_diagnostics(db, failed)
    assert failed["status"] == "failed" and "did not answer" in stored.error
    assert "CERTIFICATE_VERIFY_FAILED" in stored.error

    r = client.put(
        f"/api/targets/{target.id}/scan-settings", json={"accept_invalid_certificate": True}
    )
    assert r.status_code == 200
    ok = _scan(client, target.id, checks=["security_headers"])
    assert ok["status"] == "completed", ok
    assert ok["findings_total"] > 0  # the page was read: its missing headers are reported
    assert any("accepted without verification" in n for n in ok["plan"]["notes"])
