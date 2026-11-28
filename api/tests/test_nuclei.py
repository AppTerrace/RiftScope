"""Nuclei engine wiring: command flags, templates resolution, availability, the
per-scan opt-in in the planner, and the API's engine-availability report. The
binary is never executed here — subprocess is faked."""

import io
import json
import os
import tarfile
import tempfile
import zipfile as _zip
from types import SimpleNamespace

import pytest

from app.config import get_settings
from app.enums import ScanEngine, ScanIntensity, ScanProfile
from app.enums import TestClass as _TC
from app.scanning import engines, nuclei, nuclei_screen
from app.scanning.engines import NucleiEngine
from app.scanning.planner import build_plan

HTTP_TEMPLATE = """\
id: example-http
info:
  name: Example
  author: someone
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
"""


@pytest.fixture(autouse=True)
def _a_template_library(monkeypatch, tmp_path) -> None:
    """The runs below fake the nuclei process and name a library that is not
    there ("/tpl"). The screen reads the library for real, so give that name
    one HTTP template; any other directory is screened as it is."""
    library = tmp_path / "tpl-library"
    library.mkdir()
    (library / "example.yaml").write_text(HTTP_TEMPLATE)
    real = nuclei_screen.screen
    monkeypatch.setattr(
        nuclei_screen, "screen", lambda d, **kw: real(str(library) if d == "/tpl" else d, **kw)
    )


def test_command_is_airgapped_and_proxied() -> None:
    cmd = NucleiEngine().command("http://t/", "http://127.0.0.1:9", "/tpl")
    assert "-proxy" in cmd and "http://127.0.0.1:9" in cmd
    assert "-templates" in cmd and "/tpl" in cmd
    assert "-disable-update-check" in cmd  # never fetch templates at runtime
    assert "-no-interactsh" in cmd  # no external OOB server
    assert "-dast=false" in cmd  # non-destructive only
    assert "-stats-json" in cmd  # request/template counts for coverage


def test_run_unavailable_without_binary() -> None:
    # Nuclei isn't installed in the test image.
    result = NucleiEngine().run("http://t/", "http://127.0.0.1:9", templates_dir="/tpl")
    assert result.available is False and "not installed" in result.detail


def test_run_needs_templates(monkeypatch) -> None:
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    result = NucleiEngine().run("http://t/", "http://127.0.0.1:9", templates_dir=None)
    assert result.available is False and "templates" in result.detail


def test_run_parses_jsonl(monkeypatch) -> None:
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    line = json.dumps(
        {
            "template-id": "CVE-2021-41773",
            "info": {
                "name": "Apache 2.4.49 Path Traversal",
                "severity": "critical",
                "classification": {
                    "cwe-id": ["CWE-22"],
                    "cve-id": ["cve-2021-41773"],
                    "cvss-metrics": "CVSS:3.1/..",
                },
            },
            "matched-at": "http://t/cgi-bin/.%2e/",
        }
    )
    stats = json.dumps({"requests": "240", "templates": "12", "matched": "1", "errors": "0"})
    fake = _FakePopen(stdout=line + "\n", stderr=stats + "\n")
    monkeypatch.setattr(engines.subprocess, "Popen", fake)
    result = NucleiEngine().run("http://t/", "http://127.0.0.1:9", templates_dir="/tpl")
    assert result.available is True and len(result.findings) == 1  # the stats line isn't one
    f = result.findings[0]
    assert f.engine == ScanEngine.NUCLEI and f.cwe == "CWE-22"
    assert f.cve == "CVE-2021-41773"
    assert f.severity.value == "critical" and f.endpoint.startswith("/cgi-bin")
    # Request count comes from Nuclei's own stats.
    assert result.requests == 240 and result.detail == "12 templates run"
    # Nuclei gets a writable home: the runtime user has none.
    assert fake.kwargs["env"]["HOME"] != os.environ.get("HOME")


def test_run_reports_progress_live(monkeypatch) -> None:
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    lines = [
        json.dumps({"requests": "40", "total": "400", "percent": "10", "templates": "12"}),
        "[INF] some log line",
        json.dumps({"requests": "400", "total": "400", "percent": "100", "templates": "12"}),
    ]
    monkeypatch.setattr(engines.subprocess, "Popen", _FakePopen(stderr="\n".join(lines) + "\n"))
    seen: list[dict] = []
    NucleiEngine().run(
        "http://t/", "http://127.0.0.1:9", templates_dir="/tpl", on_progress=seen.append
    )
    assert [s["percent"] for s in seen] == [10, 100]
    assert seen[0] == {"requests": 40, "total": 400, "percent": 10, "templates": 12}


class _FakePopen:
    """Stands in for subprocess.Popen: its output is readable at once and it
    exits, or (hang) it keeps running until terminated."""

    def __init__(self, stdout: str = "", stderr: str = "", returncode: int = 0, hang=False):
        self.out, self.err, self.code, self.hang = stdout, stderr, returncode, hang
        self.terminated = False
        self.returncode: int | None = None
        self.kwargs: dict = {}

    def __call__(self, argv, **kwargs):
        self.argv, self.kwargs = argv, kwargs
        assert os.path.isdir(kwargs["env"]["HOME"])
        self.stdout, self.stderr = io.StringIO(self.out), io.StringIO(self.err)
        return self

    def poll(self):
        if self.hang and not self.terminated:
            return None
        self.returncode = -15 if self.terminated else self.code
        return self.returncode

    def wait(self, timeout=None):
        return self.poll()

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.terminated = True


def test_run_surfaces_a_failed_start(monkeypatch) -> None:
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    err = "\x1b[31m[FTL]\x1b[0m Could not create runner: no such file or directory\n"
    monkeypatch.setattr(engines.subprocess, "Popen", _FakePopen(stderr=err, returncode=1))
    result = NucleiEngine().run("http://t/", "http://127.0.0.1:9", templates_dir="/tpl")
    assert result.findings == []
    assert result.detail == (
        "nuclei exited with code 1: [FTL] Could not create runner: no such file or directory"
    )


def test_run_stops_on_the_kill_switch_and_keeps_partial_results(monkeypatch) -> None:
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    line = json.dumps({"template-id": "x", "info": {"name": "X", "severity": "low"}})
    fake = _FakePopen(stdout=line + "\n", hang=True)
    monkeypatch.setattr(engines.subprocess, "Popen", fake)
    result = NucleiEngine().run(
        "http://t/", "http://127.0.0.1:9", templates_dir="/tpl", halt_check=lambda: True
    )
    assert fake.terminated and result.detail == "stopped by the kill switch"
    assert len(result.findings) == 1


def test_run_stops_at_the_time_limit(monkeypatch) -> None:
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    fake = _FakePopen(hang=True)
    monkeypatch.setattr(engines.subprocess, "Popen", fake)
    result = NucleiEngine().run("http://t/", "http://127.0.0.1:9", templates_dir="/tpl", timeout=1)
    assert fake.terminated and result.detail.startswith("stopped at its 1 s time limit —")
    assert result.timed_out


def test_time_limit_keeps_the_findings_so_far_and_says_how_far_it_got(monkeypatch) -> None:
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    line = json.dumps({"template-id": "x", "info": {"name": "X", "severity": "low"}})
    stats = json.dumps({"requests": "940", "total": "1500", "percent": "62", "templates": "80"})
    fake = _FakePopen(stdout=line + "\n", stderr=stats + "\n", hang=True)
    monkeypatch.setattr(engines.subprocess, "Popen", fake)
    result = NucleiEngine().run("http://t/", "http://127.0.0.1:9", templates_dir="/tpl", timeout=1)
    assert result.timed_out and len(result.findings) == 1 and result.requests == 940
    assert result.detail.startswith("stopped at its 1 s time limit, 62% through its requests —")
    # 940 of 1,500 requests in 1 s: the rest of the run is worked out from that pace.
    assert "at this pace a full run needs about 2 s;" in result.detail
    assert "raise the Nuclei time limit or the Nuclei rate in Scan configuration" in result.detail


def test_full_run_estimate_is_left_out_when_nuclei_gave_no_totals() -> None:
    assert engines._full_run_estimate({}, 900) == ""
    assert engines._full_run_estimate({"requests": 0, "total": 500}, 900) == ""
    # 18,000 of 30,000 requests in 15 min -> 25 min for all of them.
    assert engines._full_run_estimate({"requests": 18000, "total": 30000}, 900) == (
        " at this pace a full run needs about 25 min;"
    )


def test_the_time_limit_defaults_to_scan_configuration(monkeypatch) -> None:
    from app.scanning import settings as scan_settings

    seen: list[float] = []

    def fake_wait(proc, limit, halt_check, on_line=None, **options):
        seen.append(limit)
        return "", "", ""

    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    monkeypatch.setattr(engines.subprocess, "Popen", _FakePopen())
    monkeypatch.setattr(engines, "_wait", fake_wait)
    NucleiEngine().run("http://t/", "http://127.0.0.1:9", templates_dir="/tpl")
    NucleiEngine().run("http://t/", "http://127.0.0.1:9", templates_dir="/tpl", timeout=120)
    assert seen == [scan_settings.DEFAULTS.nuclei_timeout_seconds, 120]
    # At the default rate the default limit has room for a full template library.
    d = scan_settings.DEFAULTS
    assert d.nuclei_rate_limit * d.nuclei_timeout_seconds >= 50_000


def test_a_run_that_ends_by_itself_is_not_timed_out(monkeypatch) -> None:
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    monkeypatch.setattr(engines.subprocess, "Popen", _FakePopen())
    result = NucleiEngine().run("http://t/", "http://127.0.0.1:9", templates_dir="/tpl")
    assert not result.timed_out


def test_scope_proxy_refuses_everything_once_halted() -> None:
    import socket
    from datetime import UTC, datetime, timedelta

    from app.scanning.policy import EgressContext
    from app.scanning.proxy_thread import ProxyThread

    now = datetime.now(UTC)
    ctx = EgressContext(
        allowed_hosts=frozenset({"api.example.test"}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
    )
    with (
        ProxyThread(ctx, halt_check=lambda: True) as proxy,
        socket.create_connection((proxy.host, proxy.port), timeout=5) as s,
    ):
        s.sendall(b"CONNECT api.example.test:443 HTTP/1.1\r\n\r\n")
        reply = s.recv(1024).decode()
    assert reply.startswith("HTTP/1.1 403") and "kill switch" in reply


def test_resolve_templates_from_configured_dir(monkeypatch) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "a.yaml"), "w") as fh:
            fh.write("id: x\n")
        monkeypatch.setattr(get_settings(), "nuclei_templates_dir", tmp)
        assert nuclei.resolve_templates_dir(db=None) == tmp


def test_resolve_templates_extracts_bundle_archive(monkeypatch) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        # Build a tiny templates tarball like a nuclei_templates bundle would carry.
        tdir = os.path.join(tmp, "src")
        os.makedirs(os.path.join(tdir, "http"))
        with open(os.path.join(tdir, "http", "t.yaml"), "w") as fh:
            fh.write("id: demo\n")
        archive = os.path.join(tmp, "templates.tar.gz")
        with tarfile.open(archive, "w:gz") as tf:
            tf.add(tdir, arcname=".")

        monkeypatch.setattr(get_settings(), "nuclei_templates_dir", "")
        monkeypatch.setattr(nuclei.offline_service, "active_content_path", lambda db, kind: archive)
        resolved = nuclei.resolve_templates_dir(db=None)
        assert resolved and os.path.isdir(resolved)
        assert os.path.exists(os.path.join(resolved, "http", "t.yaml"))
        # Second call is cached (marker present), still valid.
        assert nuclei.resolve_templates_dir(db=None) == resolved


def test_availability_false_without_binary(monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "nuclei_templates_dir", "")
    monkeypatch.setattr(nuclei.offline_service, "active_content_path", lambda db, kind: None)
    avail = nuclei.availability(db=None)
    assert avail["available"] is False and avail["templates"] is False


def _target():
    return SimpleNamespace(hostname="example.test")


def test_planner_includes_nuclei_only_when_requested_and_available() -> None:
    base = build_plan(ScanProfile.FULL, ScanIntensity.THOROUGH, _target())
    assert _TC.NUCLEI not in base.test_classes

    off = build_plan(
        ScanProfile.FULL, ScanIntensity.THOROUGH, _target(), use_nuclei=True, nuclei_available=False
    )
    assert _TC.NUCLEI not in off.test_classes  # requested but not runnable

    on = build_plan(
        ScanProfile.FULL, ScanIntensity.THOROUGH, _target(), use_nuclei=True, nuclei_available=True
    )
    assert _TC.NUCLEI in on.test_classes
    assert on.estimated_requests > base.estimated_requests


def test_scan_engines_endpoint(client, make_user, login) -> None:
    login(make_user(__import__("app.rbac", fromlist=["Role"]).Role.TESTER))
    r = client.get("/api/system/scan-engines")
    assert r.status_code == 200
    assert r.json()["nuclei"]["available"] is False  # no binary in test image


# ── direct templates upload ──────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _isolated_offline(monkeypatch, tmp_path):
    """Keep each test's uploaded/extracted templates in a fresh dir, and default the
    bundle lookup to absent (tests that need it override this), with no
    definition package installed: these tests resolve templates with no database."""
    from app.offline import packages

    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path))
    monkeypatch.setattr(get_settings(), "nuclei_templates_dir", "")
    monkeypatch.setattr(nuclei.offline_service, "active_content_path", lambda db, kind: None)
    monkeypatch.setattr(nuclei.offline_service, "active_bundle", lambda db: None)
    monkeypatch.setattr(packages, "active_one", lambda db, package: None)


def _templates_zip(entries=("http/cves/demo.yaml",)) -> bytes:
    buf = io.BytesIO()
    with _zip.ZipFile(buf, "w") as zf:
        for e in entries:
            zf.writestr(e, "id: demo\ninfo:\n  name: demo\n")
    return buf.getvalue()


def _templates_tar() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        body = b"id: demo\ninfo:\n  name: demo\n"
        info = tarfile.TarInfo("http/cves/demo.yaml")
        info.size = len(body)
        tf.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def test_store_uploaded_archive_and_resolve() -> None:
    meta = nuclei.store_uploaded_archive(_templates_zip(), "nuclei-templates.zip")
    assert meta["count"] == 1 and meta["filename"] == "nuclei-templates.zip"
    assert nuclei.resolve_templates_dir(db=None) == nuclei.uploaded_dir()
    avail = nuclei.availability(db=None)
    assert avail["templates"] is True and avail["source"] == "uploaded" and avail["count"] == 1


def test_store_rejects_non_archive_and_empty() -> None:
    with pytest.raises(ValueError, match="archive"):
        nuclei.store_uploaded_archive(b"x", "notes.txt")
    with pytest.raises(ValueError, match="templates"):
        nuclei.store_uploaded_archive(_templates_zip(entries=("readme.md",)), "x.zip")


def test_clear_uploaded() -> None:
    nuclei.store_uploaded_archive(_templates_zip(), "t.zip")
    assert nuclei.clear_uploaded() is True
    assert nuclei.resolve_templates_dir(db=None) is None
    assert nuclei.clear_uploaded() is False  # idempotent


def test_upload_endpoint_requires_admin_and_works(client, make_user, login) -> None:
    from app.rbac import Role

    login(make_user(Role.LEAD))  # scans:run but not system:manage
    deny = client.post(
        "/api/system/nuclei-templates",
        files={"file": ("t.zip", _templates_zip(), "application/zip")},
    )
    assert deny.status_code == 403

    login(make_user(Role.ADMIN, email="admin2@example.test"))
    ok = client.post(
        "/api/system/nuclei-templates",
        files={"file": ("nuclei-templates.zip", _templates_zip(), "application/zip")},
    )
    assert ok.status_code == 200, ok.text
    body = ok.json()
    assert body["templates"] is True and body["source"] == "uploaded"

    # Reflected by the engines endpoint (binary still absent here, so not "available").
    engines_status = client.get("/api/system/scan-engines").json()["nuclei"]
    assert engines_status["templates"] is True and engines_status["count"] == 1

    # A non-archive upload is rejected.
    bad = client.post(
        "/api/system/nuclei-templates", files={"file": ("x.txt", b"nope", "text/plain")}
    )
    assert bad.status_code == 422

    removed = client.delete("/api/system/nuclei-templates").json()
    assert removed["templates"] is False
    assert client.get("/api/audit/verify").json()["ok"] is True


@pytest.mark.parametrize("name", ["nuclei-templates.zip", "nuclei-templates.tar.gz"])
def test_templates_sent_in_pieces_are_installed_like_an_archive_sent_whole(
    client, make_user, login, staging_dir, name
) -> None:
    from app.rbac import Role
    from tests.pieces import send_in_pieces

    data = _templates_zip() if name.endswith(".zip") else _templates_tar()
    login(make_user(Role.ADMIN))
    upload_id = send_in_pieces(client, "nuclei_templates", data, name, size=64)
    r = client.post("/api/system/nuclei-templates", data={"upload": upload_id})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["source"] == "uploaded" and body["count"] == 1
    assert body["uploaded"]["filename"] == name
    assert list(staging_dir.iterdir()) == []  # the archive is not kept

    # The name says what the archive is, as for one sent whole.
    upload_id = send_in_pieces(client, "nuclei_templates", b"nope", "notes.txt")
    bad = client.post("/api/system/nuclei-templates", data={"upload": upload_id})
    assert bad.status_code == 422 and ".zip" in bad.json()["detail"]
    assert client.post("/api/system/nuclei-templates").status_code == 422


def test_bundle_archive_is_extracted_fresh_not_trusted_from_disk(monkeypatch, tmp_path) -> None:
    """A directory already sitting where the templates are extracted is replaced,
    not used — even when it carries the old `.extracted` marker."""
    src = tmp_path / "src" / "http"
    src.mkdir(parents=True)
    (src / "real.yaml").write_text("id: real\n")
    archive = str(tmp_path / "templates.tar.gz")
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(str(tmp_path / "src"), arcname=".")

    planted = tmp_path / "nuclei-templates"
    planted.mkdir()
    (planted / ".extracted").write_text("ok")
    (planted / "evil.yaml").write_text("id: planted\n")

    monkeypatch.setattr(nuclei.offline_service, "active_content_path", lambda db, kind: archive)
    resolved = nuclei.resolve_templates_dir(db=None)
    assert resolved == str(planted)
    assert os.path.exists(os.path.join(resolved, "http", "real.yaml"))
    assert not os.path.exists(os.path.join(resolved, "evil.yaml"))
    # This process remembers the extraction, so a second call does not redo it...
    inode = os.stat(resolved).st_ino
    assert nuclei.resolve_templates_dir(db=None) == resolved
    assert os.stat(resolved).st_ino == inode
    # ...and when the archive changes, the directory is rebuilt from the archive
    # alone: a file anything else dropped in meanwhile does not carry over.
    with open(os.path.join(resolved, "late.yaml"), "w") as fh:
        fh.write("id: late\n")
    (src / "second.yaml").write_text("id: second, a longer file so the archive size differs\n")
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(str(tmp_path / "src"), arcname=".")
    resolved = nuclei.resolve_templates_dir(db=None)
    assert resolved and os.path.exists(os.path.join(resolved, "http", "second.yaml"))
    assert not os.path.exists(os.path.join(resolved, "late.yaml"))
    assert [n for n in os.listdir(tmp_path) if n.startswith(".nuclei-extract-")] == []


def test_templates_upload_is_read_with_a_bound(client, make_user, login, monkeypatch) -> None:
    from app import uploads
    from app.rbac import Role

    monkeypatch.setattr(uploads, "MAX_TEMPLATES_BYTES", 64)
    login(make_user(Role.ADMIN))
    r = client.post(
        "/api/system/nuclei-templates",
        files={"file": ("nuclei-templates.zip", _templates_zip(), "application/zip")},
    )
    assert r.status_code == 413
    assert nuclei.resolve_templates_dir(db=None) is None


def test_a_byte_that_is_not_utf8_does_not_lose_the_run(tmp_path, monkeypatch) -> None:
    """Nuclei prints what the target sent. One undecodable byte used to end
    the reader thread: the process then blocked on a full pipe until its time
    limit and nothing it had printed was parsed."""
    import stat

    from app.scanning.engines import NucleiEngine

    fake = tmp_path / "nuclei"
    line = (
        '{"template-id":"t1","info":{"name":"Thing \\ufffd","severity":"low"},'
        '"matched-at":"http://t.test/x","host":"t.test"}'
    )
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"sys.stdout.buffer.write(b'\\xff\\xfe not text\\n' + {line!r}.encode() + b'\\n')\n"
        "sys.stderr.buffer.write(b'[INF] banner \\xe9\\n')\n"
    )
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    engine = NucleiEngine()
    monkeypatch.setattr(engine, "is_available", lambda: True)
    monkeypatch.setattr(engine, "command", lambda *a, **k: [str(fake)])
    templates = tmp_path / "templates"
    templates.mkdir()
    (templates / "example.yaml").write_text(HTTP_TEMPLATE)
    result = engine.run(
        "http://t.test", "http://127.0.0.1:1", templates_dir=str(templates), timeout=20
    )
    assert not result.timed_out, result.detail
    assert [f.title for f in result.findings] == ["Thing \ufffd"]


def test_a_run_held_back_by_the_target_is_not_told_to_raise_its_rate() -> None:
    # 15,612 requests in an hour is 4.3/s against 20 allowed: the rate was not the limit.
    advice = engines._full_run_advice({"requests": 15612}, 3600, 20)
    assert advice.startswith(" it averaged 4.3 of the 20 requests/second it may send")
    assert "raise the Nuclei time limit in Scan configuration" in advice
    assert "Nuclei rate" not in advice
    # A run that kept to its rate may be helped by either.
    assert "or the Nuclei rate" in engines._full_run_advice({"requests": 70000}, 3600, 20)
    assert "or the Nuclei rate" in engines._full_run_advice({}, 3600, 20)


# ── Only templates that speak HTTP alone are handed to Nuclei ────────────────

TCP_BLOCK = """\
tcp:
  - host:
      - "10.0.0.5:5432"
    inputs:
      - data: "probe"
"""


@pytest.mark.parametrize(
    "text, why",
    [
        (HTTP_TEMPLATE, None),
        (HTTP_TEMPLATE.replace("http:", "requests:"), None),  # the older name
        (HTTP_TEMPLATE + "variables:\n  a: b\nflow: http(1)\n# digest: abc\n", None),
        # Nuclei classes this as an http template and runs the tcp block too,
        # from its own socket, past the scope proxy.
        (HTTP_TEMPLATE + TCP_BLOCK, nuclei_screen.MIXED),
        (HTTP_TEMPLATE + TCP_BLOCK.replace("tcp:", '"tcp":'), nuclei_screen.MIXED),
        (HTTP_TEMPLATE + "javascript:\n  - code: x\n", nuclei_screen.MIXED),
        (HTTP_TEMPLATE + "workflows:\n  - template: other.yaml\n", nuclei_screen.MIXED),
        # Ways to bring a block in that a line scan cannot follow: left out.
        (HTTP_TEMPLATE + "<<: *other\n", nuclei_screen.UNSURE),
        (HTTP_TEMPLATE + "? tcp\n: []\n", nuclei_screen.UNSURE),
        (HTTP_TEMPLATE + '"\\x74cp": []\n', nuclei_screen.UNSURE),
        (HTTP_TEMPLATE + "---\n" + TCP_BLOCK, nuclei_screen.UNSURE),
        (HTTP_TEMPLATE + "telnet:\n  - x\n", nuclei_screen.UNKNOWN),
        ("id: dns-only\ninfo:\n  name: x\ndns:\n  - name: x\n", nuclei_screen.NOT_HTTP),
        ("  id: indented\n  http:\n    - method: GET\n", nuclei_screen.NOT_HTTP),
        ("{id: flow-style, http: [], tcp: []}\n", nuclei_screen.UNSURE),
        ("name: not a template\n", nuclei_screen.NOT_HTTP),
    ],
)
def test_which_templates_may_run(text: str, why: str | None) -> None:
    assert nuclei_screen.refusal(text) == why


def test_nuclei_is_given_only_the_screened_templates(monkeypatch, tmp_path) -> None:
    library = tmp_path / "library"
    (library / "http").mkdir(parents=True)
    (library / "http" / "ok.yaml").write_text(HTTP_TEMPLATE)
    (library / "http" / "mixed.yaml").write_text(HTTP_TEMPLATE + TCP_BLOCK)
    (library / "dns.yaml").write_text("id: d\ninfo:\n  name: d\ndns:\n  - name: x\n")
    (library / "payloads.txt").write_text("not a template")
    (library / "link.yaml").symlink_to(library / "http" / "mixed.yaml")
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    seen: dict = {}

    fake = _FakePopen(stderr=json.dumps({"requests": "3", "templates": "1"}) + "\n")

    def popen(argv, **kwargs):
        given = argv[argv.index("-templates") + 1]
        seen["directory"] = given
        seen["templates"] = {}
        for name in os.listdir(given):
            with open(os.path.join(given, name)) as fh:
                seen["templates"][name] = fh.read()
        return fake(argv, **kwargs)

    monkeypatch.setattr(engines.subprocess, "Popen", popen)
    result = NucleiEngine().run("http://t/", "http://127.0.0.1:9", templates_dir=str(library))
    # Nuclei is given a directory of the run's own, holding a copy of the one
    # template that may run and nothing else of the library.
    assert not seen["directory"].startswith(str(library))
    assert seen["templates"] == {"t000001.yaml": HTTP_TEMPLATE}
    assert not os.path.exists(seen["directory"])  # gone with the run
    # The run says what it held back; templates that never were HTTP are no news.
    assert "2 HTTP template(s) were not run" in result.held_back
    assert "1 also use another protocol" in result.held_back
    assert "1 could not be read with certainty" in result.held_back  # the link
    # …and says it apart from how the run went, which it names by id where it
    # can (the link is never opened): the run itself was not cut short.
    assert result.detail == "1 templates run"
    assert result.held_back_templates == ("example-http",)


@pytest.mark.parametrize(
    ("text", "found"),
    [
        (HTTP_TEMPLATE, "example-http"),
        ('info:\n  name: x\nid: "CVE-2024-0001" # the id\nhttp: []\n', "CVE-2024-0001"),
        ("info:\n  id: nested\n", ""),
        ("id: [a, b]\n", ""),
        ("", ""),
    ],
)
def test_the_id_of_a_template(text: str, found: str) -> None:
    assert nuclei_screen.template_id(text) == found


def test_a_library_with_no_http_only_template_runs_nothing(monkeypatch, tmp_path) -> None:
    library = tmp_path / "only-mixed"
    library.mkdir()
    (library / "mixed.yaml").write_text(HTTP_TEMPLATE + TCP_BLOCK)
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)

    def never(*a, **k):
        raise AssertionError("nuclei must not be started")

    monkeypatch.setattr(engines.subprocess, "Popen", never)
    result = NucleiEngine().run("http://t/", "http://127.0.0.1:9", templates_dir=str(library))
    assert result.findings == [] and result.detail.startswith("not run")
    assert "1 HTTP template(s) were not run" in result.held_back


def test_an_address_with_a_line_break_is_never_a_second_target(monkeypatch) -> None:
    from app.scanning.runner import engine_urls

    urls = engine_urls(
        "http://t.test",
        ["/orders", "/a\n10.20.0.0/30", "/b\rhttp://internal.test", "/c d", "/ok/{id}/x"],
    )
    assert urls == ["http://t.test/orders", "http://t.test/ok"]
    # And the engine drops one that reaches it some other way.
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    seen: dict = {}

    fake = _FakePopen()

    def popen(argv, **kwargs):
        with open(argv[argv.index("-l") + 1]) as fh:
            seen["targets"] = fh.read()
        return fake(argv, **kwargs)

    monkeypatch.setattr(engines.subprocess, "Popen", popen)
    NucleiEngine().run(
        "http://t/",
        "http://127.0.0.1:9",
        templates_dir="/tpl",
        urls=["http://t/a", "http://t/x\nhttp://169.254.169.254/"],
    )
    assert seen["targets"] == "http://t/\nhttp://t/a\n"


# ── A template that names a port outside the scope is not run ────────────────

OTHER_PORT_TEMPLATE = HTTP_TEMPLATE.replace('"{{BaseURL}}/"', '"http://{{Host}}:43800/static"')


@pytest.mark.parametrize(
    "text, ports, why",
    [
        (OTHER_PORT_TEMPLATE, frozenset({443, 80}), nuclei_screen.OTHER_PORT),
        # The target is on that port itself: the template is about the target.
        (OTHER_PORT_TEMPLATE, frozenset({43800, 80, 443}), None),
        (
            OTHER_PORT_TEMPLATE.replace("{{Host}}", "{{ BaseURL }}"),
            frozenset({443}),
            nuclei_screen.OTHER_PORT,
        ),
        # The target's own port, whatever it is, and a port in scope.
        (OTHER_PORT_TEMPLATE.replace("43800", "{{Port}}"), frozenset({443, 80}), None),
        (OTHER_PORT_TEMPLATE.replace("43800", "443"), frozenset({443, 80}), None),
        (HTTP_TEMPLATE, frozenset({443, 80}), None),
        # A caller that names no ports asks for no such check.
        (OTHER_PORT_TEMPLATE, None, None),
    ],
)
def test_a_template_for_a_port_out_of_scope_is_left_out(text, ports, why) -> None:
    assert nuclei_screen.judge(text, ports=ports)[0] == why


def test_a_template_for_another_port_is_skipped_without_a_word(tmp_path) -> None:
    """It is not run, so the scope proxy has nothing to refuse; and it is not
    among the templates held back, so the run is whole without it."""
    library = tmp_path / "ports"
    library.mkdir()
    (library / "a.yaml").write_text(HTTP_TEMPLATE)
    (library / "b.yaml").write_text(OTHER_PORT_TEMPLATE.replace("example-http", "other-port"))
    screened = nuclei_screen.screen(str(library), ports=frozenset({443, 80}))
    assert screened.allowed_ids == ["example-http"]
    assert screened.held_back == 0 and screened.note() == "" and not screened.held_ids


def test_the_engine_screens_by_the_ports_the_scope_allows() -> None:
    from app.scanning.policy import scope_ports

    assert scope_ports("https://app.example") == frozenset({443, 80})
    assert scope_ports("http://app.example:43800/x") == frozenset({43800, 80, 443})


# ── A template written to a host outside the scope is not run ────────────────
# Each case is what Nuclei 3.11.1 was seen to do, run against a proxy that
# logs what it is asked: the paths marked OTHER_HOST went to the other host.

OTHER_HOST_TEMPLATE = HTTP_TEMPLATE.replace(
    '"{{BaseURL}}/"',
    '"https://login.microsoftonline.com:443/{{Host}}/v2.0/.well-known/openid-configuration"',
)


def _with_path(path: str) -> str:
    return HTTP_TEMPLATE.replace('"{{BaseURL}}/"', f'"{path}"')


@pytest.mark.parametrize(
    "path, why",
    [
        ("https://other.example/x", nuclei_screen.OTHER_HOST),
        ("http://user:pw@other.example:8080/x", nuclei_screen.OTHER_HOST),
        # Without a scheme Nuclei asks for the host over HTTPS.
        ("//other.example/x", nuclei_screen.OTHER_HOST),
        ("{{Scheme}}://other.example/x", nuclei_screen.OTHER_HOST),
        ("http://[::1]:99/x", nuclei_screen.OTHER_HOST),
        # A name made of the target's is still another host.
        ("https://{{Host}}.s3.amazonaws.com/", nuclei_screen.OTHER_HOST),
        ("http://other.example/?q={{BaseURL}}", nuclei_screen.OTHER_HOST),
        # The target itself, however it is written.
        ("{{BaseURL}}/x", None),
        ("{{RootURL}}/x", None),
        ("http://{{Host}}/x", None),
        ("{{Scheme}}://{{ Hostname }}/x", None),
        ("https://App.Example./x", None),
        ("https://app.example:443/x", None),
        # A URL further in is a value sent to the target, not a destination.
        ("{{BaseURL}}/?next=https://other.example/", None),
        ("{{BaseURL}}/a@other.example/x", None),
        # The target's address as a user name: the request goes to the other
        # host (http://app.example@other.example/x).
        ("{{BaseURL}}@other.example/x", nuclei_screen.OTHER_HOST),
        ("{{RootURL}}@other.example/x", nuclei_screen.OTHER_HOST),
        ("HTTPS://other.example/x", nuclei_screen.OTHER_HOST),
        # Not known before the template runs: sent, and the scope proxy's to refuse.
        ("{{url}}/x", None),
        ("https://{{subdomain}}.other.example/x", None),
        ("https://{{RDN}}/x", None),
    ],
)
def test_a_template_for_a_host_out_of_scope_is_left_out(path, why) -> None:
    assert nuclei_screen.judge(_with_path(path), host="app.example")[0] == why


def test_the_host_is_checked_only_where_the_scan_names_one() -> None:
    assert nuclei_screen.judge(OTHER_HOST_TEMPLATE)[0] is None
    assert nuclei_screen.judge(OTHER_HOST_TEMPLATE, host="")[0] is None
    # The scope's own spelling does not matter either.
    own = _with_path("https://app.example/x")
    assert nuclei_screen.judge(own, host="APP.example.")[0] is None


def test_a_host_header_that_names_another_site_holds_the_template_back() -> None:
    """Over HTTPS Nuclei connects to the target and sends the header inside,
    where the scope proxy cannot read it. An address often serves more sites
    than the target: a request under another name is asked of one of them,
    which nobody authorized (SAF-14). A header that names the target, or a
    name not known before the template runs, is the template's own business."""

    def raw(host: str) -> str:
        return HTTP_TEMPLATE.replace(
            '  - method: GET\n    path:\n      - "{{BaseURL}}/"\n',
            f"  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {host}\n\n",
        )

    assert "Host: other.example" in raw("other.example")
    assert nuclei_screen.judge(raw("other.example"), host="app.example")[0] == (
        nuclei_screen.OTHER_HOST
    )
    assert nuclei_screen.judge(raw("app.example"), host="app.example")[0] is None
    assert nuclei_screen.judge(raw("{{Hostname}}"), host="app.example")[0] is None
    assert nuclei_screen.judge(raw("{{interactsh-url}}"), host="app.example")[0] is None
    # Where the scan names no host, there is nothing to hold it against.
    assert nuclei_screen.judge(raw("other.example"))[0] is None


def test_another_reason_not_to_run_is_the_one_given() -> None:
    """A self-contained template is still counted as held back, though most
    of them name a host of their own."""
    text = OTHER_HOST_TEMPLATE + "self-contained: true\n"
    assert nuclei_screen.judge(text, host="app.example")[0] == nuclei_screen.SELF_CONTAINED


def test_a_template_for_another_host_is_skipped_without_a_word(tmp_path) -> None:
    """It is not run, so the scope proxy has nothing to refuse; and it is not
    among the templates held back, so the run is whole without it."""
    library = tmp_path / "hosts"
    library.mkdir()
    (library / "a.yaml").write_text(HTTP_TEMPLATE)
    (library / "b.yaml").write_text(OTHER_HOST_TEMPLATE.replace("example-http", "other-host"))
    screened = nuclei_screen.screen(str(library), host="app.example")
    assert screened.allowed_ids == ["example-http"]
    assert screened.refused == {nuclei_screen.OTHER_HOST: 1}
    assert screened.held_back == 0 and screened.note() == "" and not screened.held_ids


def test_the_engine_screens_by_the_host_of_its_target(monkeypatch, tmp_path) -> None:
    library = tmp_path / "hosts"
    library.mkdir()
    (library / "a.yaml").write_text(HTTP_TEMPLATE)
    (library / "b.yaml").write_text(OTHER_HOST_TEMPLATE.replace("example-http", "other-host"))
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    monkeypatch.setattr(engines.subprocess, "Popen", _FakePopen(stdout="", stderr=""))
    result = NucleiEngine().run(
        "https://App.Example/base", "http://127.0.0.1:9", templates_dir=str(library)
    )
    assert result.template_ids == ("example-http",) and result.templates == 1
    assert result.held_back == "" and result.held_back_templates == ()


# ── What the screen reads is what Nuclei reads ───────────────────────────────
# Each refusal below is of something Nuclei 3.11.1 was seen to do, against a
# server and a proxy that log what they are asked (.github/smoke-nuclei runs
# the first two through the engine itself).


def _with_block(block: str) -> str:
    return HTTP_TEMPLATE.replace('  - method: GET\n    path:\n      - "{{BaseURL}}/"\n', block)


def _raw(request: str) -> str:
    """A template whose one request is this raw one, written as a YAML
    double-quoted scalar (so that ``\\r`` is a carriage return)."""
    return _with_block(f'  - raw:\n      - "{request}"\n')


@pytest.mark.parametrize("stray", ["\\r", "\\x85", "\\f", "\\v", "\\u2028", "\\x1c"])
def test_a_raw_request_is_cut_into_lines_as_nuclei_cuts_it(stray) -> None:
    """Nuclei reads a raw request up to each line feed and skips a line that
    starts with ``@``. A reader that also ends a line at a carriage return
    sees ``GET /`` after the annotation; Nuclei sees one long annotation, and
    sends the POST on the next line."""
    hidden = _raw(
        f"@x{stray}GET / HTTP/1.1\\nPOST /users/1/delete HTTP/1.1\\nHost: {{{{Hostname}}}}\\n\\n"
    )
    assert nuclei_screen.judge(hidden)[0] == nuclei_screen.UNSURE
    # And with the destructive authorization too: what it sends is still unclear.
    assert nuclei_screen.judge(hidden, allow_unsafe_methods=True)[0] == nuclei_screen.UNSURE


def test_a_raw_request_with_crlf_line_ends_is_read() -> None:
    crlf = _raw("GET /a HTTP/1.1\\r\\nHost: {{Hostname}}\\r\\n\\r\\n")
    assert nuclei_screen.judge(crlf)[0] is None
    post = _raw("@timeout: 5s\\r\\nPOST /a HTTP/1.1\\r\\nHost: {{Hostname}}\\r\\n\\r\\n")
    assert nuclei_screen.judge(post)[0] == nuclei_screen.UNSAFE_METHOD


@pytest.mark.parametrize("allow", [False, True])
def test_pipelined_requests_are_not_run(allow) -> None:
    """Nuclei opens the connections of a pipelined request itself: the target
    received it and the proxy was never asked. No authorization changes that."""
    text = HTTP_TEMPLATE + "    pipeline: true\n"
    assert nuclei_screen.judge(text, allow_unsafe_methods=allow)[0] == nuclei_screen.OFF_PROXY
    assert nuclei_screen.judge(HTTP_TEMPLATE + "    pipeline: false\n")[0] is None
    library_note = nuclei_screen.Screened(refused={nuclei_screen.OFF_PROXY: 1})
    assert library_note.held_back == 1 and "past the scope proxy" in library_note.note()


def test_a_dns_lookup_of_its_own_is_not_run() -> None:
    lookup = HTTP_TEMPLATE.replace(
        '"{{BaseURL}}/"', "\"{{BaseURL}}/?a={{resolve(concat(md5(Host),'.other.example'))}}\""
    )
    assert nuclei_screen.judge(lookup)[0] == nuclei_screen.OFF_PROXY
    # The word in a description, or another function of that name, is not one.
    prose = HTTP_TEMPLATE.replace(
        "  name: Example\n", "  name: Example\n  description: the server calls path.resolve(root)\n"
    )
    assert nuclei_screen.judge(prose)[0] is None


def test_a_request_block_may_carry_only_keys_the_screen_knows() -> None:
    """Nuclei does not load a template with a key it does not know; one a
    later Nuclei knows may change what is sent."""
    assert nuclei_screen.judge(HTTP_TEMPLATE + "    send-around-proxy: true\n")[0] == (
        nuclei_screen.UNKNOWN
    )
    known = HTTP_TEMPLATE + (
        "    redirects: true\n    max-redirects: 2\n    stop-at-first-match: true\n"
        "    matchers-condition: and\n    matchers:\n      - type: status\n        status: [200]\n"
    )
    assert nuclei_screen.judge(known)[0] is None


def test_a_file_spliced_in_by_a_comment_is_not_followed() -> None:
    assert nuclei_screen.judge("# !include:other.yaml\n" + HTTP_TEMPLATE)[0] == nuclei_screen.UNSURE


@pytest.mark.parametrize(
    "block, why",
    [
        ("    headers:\n      X-HTTP-Method-Override: DELETE\n", nuclei_screen.UNSAFE_METHOD),
        ("    headers:\n      x-method-override: put\n", nuclei_screen.UNSAFE_METHOD),
        ("    headers:\n      X-HTTP-Method: PATCH\n", nuclei_screen.UNSAFE_METHOD),
        # Asking for the method it already is changes nothing.
        ("    headers:\n      X-HTTP-Method-Override: GET\n", None),
        ("    headers:\n      X-Requested-With: XMLHttpRequest\n", None),
    ],
)
def test_a_header_that_changes_the_method_is_a_method(block, why) -> None:
    assert nuclei_screen.judge(HTTP_TEMPLATE + block)[0] == why
    assert nuclei_screen.judge(HTTP_TEMPLATE + block, allow_unsafe_methods=True)[0] is None


def test_a_method_override_in_a_raw_request_is_a_method() -> None:
    raw = _raw("GET /a HTTP/1.1\\nHost: {{Hostname}}\\nX-HTTP-Method-Override: DELETE\\n\\n")
    assert nuclei_screen.judge(raw)[0] == nuclei_screen.UNSAFE_METHOD
    same = _raw("OPTIONS /a HTTP/1.1\\nHost: {{Hostname}}\\nX-HTTP-Method-Override: GET\\n\\n")
    assert nuclei_screen.judge(same)[0] is None


SCOPE = {"ports": frozenset({443, 80}), "host": "app.example"}


def test_a_port_in_a_comment_does_not_hide_why_a_template_is_held_back(tmp_path) -> None:
    """The port and the host are the last reasons looked for: a template that
    sends a POST is said to be held back, whatever else it names."""
    post = HTTP_TEMPLATE.replace("method: GET", "method: POST")
    assert nuclei_screen.judge("# {{Host}}:1\n" + post, **SCOPE)[0] == nuclei_screen.UNSAFE_METHOD
    elsewhere = post.replace('"{{BaseURL}}/"', '"http://{{Host}}:43800/x"')
    assert nuclei_screen.judge(elsewhere, **SCOPE)[0] == nuclei_screen.UNSAFE_METHOD
    library = tmp_path / "hidden"
    library.mkdir()
    (library / "a.yaml").write_text(elsewhere)
    screened = nuclei_screen.screen(str(library), **SCOPE)
    assert screened.held_back == 1 and screened.held_ids == {"example-http"}
    # A comment alone names nothing.
    assert nuclei_screen.judge("# {{Host}}:1\n" + HTTP_TEMPLATE, **SCOPE)[0] is None


@pytest.mark.parametrize(
    "path, why",
    [
        # A port in a value sent to the target is not where the request goes.
        ("{{BaseURL}}/?u=http://{{Host}}:1337/cb", None),
        ("{{BaseURL}}/redirect?to={{RootURL}}:8443/", None),
        # These are.
        ("{{Host}}:43800/jobs", nuclei_screen.OTHER_PORT),
        ("{{BaseURL}}:43800/jobs", nuclei_screen.OTHER_PORT),
        ("{{RootURL}}:43800", nuclei_screen.OTHER_PORT),
        ("https://{{Hostname}}:43800/jobs", nuclei_screen.OTHER_PORT),
        ("https://app.example:43800/jobs", nuclei_screen.OTHER_PORT),
        ("{{BaseURL}}:443/jobs", None),
    ],
)
def test_a_port_is_read_from_where_the_request_goes(path, why) -> None:
    assert nuclei_screen.judge(_with_path(path), **SCOPE)[0] == why


def test_a_port_in_a_raw_requests_host_header_is_the_service_it_is_about() -> None:
    raw = _raw("GET /a HTTP/1.1\\nHost: {{Hostname}}:9200\\n\\n")
    assert nuclei_screen.judge(raw, **SCOPE)[0] == nuclei_screen.OTHER_PORT
    own = _raw("GET /a HTTP/1.1\\nHost: {{Hostname}}\\n\\n")
    assert nuclei_screen.judge(own, **SCOPE)[0] is None


def test_the_first_line_of_a_raw_request_names_no_host() -> None:
    """Whatever is written there, Nuclei asks the target for the path."""
    for line in ("GET //netcore_get.cgi HTTP/1.1", "GET https://other.example/x HTTP/1.1"):
        raw = _raw(f"{line}\\nHost: {{{{Hostname}}}}\\n\\n")
        assert nuclei_screen.judge(raw, **SCOPE)[0] is None
    annotated = _raw("@Host: localhost\\nGET /status HTTP/1.1\\nHost: localhost\\n\\n")
    assert nuclei_screen.judge(annotated, **SCOPE)[0] is None


def test_a_target_that_is_an_ipv6_address_is_its_own_host() -> None:
    v6 = {"ports": frozenset({443, 80}), "host": "2001:db8::1"}
    assert nuclei_screen.judge(_with_path("https://{{Hostname}}/x"), **v6)[0] is None
    assert nuclei_screen.judge(_with_path("https://[2001:db8::1]:443/x"), **v6)[0] is None
    assert nuclei_screen.judge(_with_path("https://{{Host}}:8443/x"), **v6)[0] == (
        nuclei_screen.OTHER_PORT
    )
    assert nuclei_screen.judge(_with_path("https://[2001:db8::2]/x"), **v6)[0] == (
        nuclei_screen.OTHER_HOST
    )


@pytest.mark.parametrize(
    "path, base, why",
    [
        ("{{BaseURL}}/admin/users", "", nuclei_screen.EXCLUDED_PATH),
        ("{{BaseURL}}/Admin/users", "", nuclei_screen.EXCLUDED_PATH),
        ("{{BaseURL}}//admin/users", "", nuclei_screen.EXCLUDED_PATH),
        ("{{BaseURL}}/%61dmin/", "", nuclei_screen.EXCLUDED_PATH),
        ("{{RootURL}}/admin", "/app", nuclei_screen.EXCLUDED_PATH),
        ("https://{{Hostname}}/admin/x", "", nuclei_screen.EXCLUDED_PATH),
        ("/admin/x", "", nuclei_screen.EXCLUDED_PATH),
        # The target's own path comes first.
        ("{{BaseURL}}/users", "/admin", nuclei_screen.EXCLUDED_PATH),
        ("{{BaseURL}}/admin", "/app", None),
        ("{{BaseURL}}/administer-nothing/../x", "", nuclei_screen.EXCLUDED_PATH),
        ("{{BaseURL}}/public/admin", "", None),
        ("{{BaseURL}}/?next=/admin", "", None),
        # Not known before the run: the plain-HTTP proxy's to refuse.
        ("{{BaseURL}}/{{path}}", "", None),
    ],
)
def test_a_template_written_to_an_excluded_path_is_held_back(path, base, why) -> None:
    got = nuclei_screen.judge(_with_path(path), base_path=base, excluded_paths=("/admin",))[0]
    assert got == why
    assert nuclei_screen.judge(_with_path(path), base_path=base)[0] is None


def test_a_raw_request_to_an_excluded_path_is_held_back() -> None:
    raw = _raw("GET /admin/export HTTP/1.1\\nHost: {{Hostname}}\\n\\n")
    assert nuclei_screen.judge(raw, excluded_paths=("/admin",))[0] == nuclei_screen.EXCLUDED_PATH
    assert nuclei_screen.judge(raw, excluded_paths=("/billing",))[0] is None


def test_the_engine_holds_back_what_the_target_excludes(monkeypatch, tmp_path) -> None:
    """Over HTTPS the scope proxy sees a host and a port: the path is held to
    the target's settings before Nuclei runs, and said."""
    library = tmp_path / "paths"
    library.mkdir()
    (library / "a.yaml").write_text(HTTP_TEMPLATE)
    (library / "b.yaml").write_text(
        _with_path("{{BaseURL}}/admin/users").replace("example-http", "admin-users")
    )
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    monkeypatch.setattr(engines.subprocess, "Popen", _FakePopen(stdout="", stderr=""))
    result = NucleiEngine().run(
        "https://app.example/",
        "http://127.0.0.1:9",
        templates_dir=str(library),
        excluded_paths=("/admin",),
    )
    assert result.template_ids == ("example-http",)
    assert result.held_back_templates == ("admin-users",)
    assert "request a path this target excludes" in result.held_back
