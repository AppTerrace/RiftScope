"""The system check: what an administrator is told of the installation."""

from datetime import UTC, datetime

import pytest

from app import system_check
from app.config import get_settings
from app.models import ScanExecutor
from app.rbac import Role
from app.scanning import monitor, render

STARTS = {"started": True, "sandboxed": True, "mode": "auto", "why": "", "version": "156.0"}
NO_SANDBOX = {**STARTS, "sandboxed": False}
REFUSED = {
    "started": False,
    "sandboxed": None,
    "mode": "required",
    "why": "Chromium did not start: its sandbox is not allowed in this container",
    "version": "",
}
ENGINES = {"nuclei": True, "zap": True, "jadx": True, "apktool": True}


@pytest.fixture
def host(monkeypatch):
    """What this process would find of its host, without starting a browser."""
    found = {"browser": dict(STARTS), "engines": dict(ENGINES)}

    def environment() -> dict:
        return {**found, "checked_at": "2026-11-26T00:00:00+00:00"}

    monkeypatch.setattr(system_check, "executor_environment", environment)
    # …and without the outbound proxy the host these tests run on may have.
    monkeypatch.setattr(system_check, "proxy_facts", lambda: {"schemes": [], "allowed": False})
    return found


def _by_key(found: dict) -> dict[str, dict]:
    return {c["key"]: c for c in found["checks"]}


def test_only_an_administrator_is_told(client, make_user, login, host) -> None:
    login(make_user(Role.LEAD))
    assert client.get("/api/system/checks").status_code == 403
    login(make_user(Role.ADMIN))
    r = client.get("/api/system/checks")
    assert r.status_code == 200, r.text
    body = r.json()
    assert sum(body["counts"].values()) == len(body["checks"])
    assert {c["state"] for c in body["checks"]} <= {"ok", "warning", "problem", "off"}


def test_a_database_at_this_versions_revision_is_ok(db, host) -> None:
    check = _by_key(system_check.run(db))["database"]
    assert check["state"] == "ok"
    assert "revision" in check["says"]


def test_a_browser_that_starts_with_its_sandbox_is_ok(db, host) -> None:
    check = _by_key(system_check.run(db))["browser"]
    assert check["state"] == "ok"
    assert "with its sandbox" in check["says"]
    assert check["fix"] == ""


def test_a_browser_without_its_sandbox_is_a_warning_that_names_the_profile(db, host) -> None:
    host["browser"] = dict(NO_SANDBOX)
    check = _by_key(system_check.run(db))["browser"]
    assert check["state"] == "warning"
    assert "without its sandbox" in check["says"]
    assert "deploy/seccomp-chromium.json" in check["fix"]


def test_a_browser_that_does_not_start_is_a_problem_and_strict_answers_503(
    db, client, make_user, login, host
) -> None:
    host["browser"] = dict(REFUSED)
    found = system_check.run(db)
    check = _by_key(found)["browser"]
    assert found["ok"] is False
    assert check["state"] == "problem"
    assert "does not start" in check["says"]
    assert "deploy/seccomp-chromium.json" in check["fix"]

    login(make_user(Role.ADMIN))
    assert client.get("/api/system/checks").status_code == 200
    assert client.get("/api/system/checks?strict=true").status_code == 503


def test_an_engine_that_is_not_in_the_image_is_said(db, host) -> None:
    host["engines"] = {**ENGINES, "zap": False, "jadx": False}
    checks = _by_key(system_check.run(db))
    assert checks["zap"]["state"] == "warning"
    assert "Rebuild the image" in checks["zap"]["fix"]
    assert checks["decompilers"]["state"] == "warning"


def test_what_is_not_configured_is_off_not_a_problem(db, host, monkeypatch) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "smtp_host", None)
    monkeypatch.setattr(settings, "mobsf_url", "")
    monkeypatch.setattr(settings, "oast_public_url", "")
    found = system_check.run(db)
    checks = _by_key(found)
    assert checks["mail"]["state"] == "off"
    assert checks["mobsf"]["state"] == "off"
    assert checks["callback"]["state"] == "off"
    assert found["ok"] is True


def test_an_outbound_proxy_for_the_process_that_scans_is_a_problem(db, host, monkeypatch) -> None:
    """A scan cannot hold its connections to the address it vetted through a
    proxy the environment names: its requests are refused, and the check says
    so before a scan does."""
    assert _by_key(system_check.run(db))["proxy"]["state"] == "ok"
    monkeypatch.setattr(
        system_check, "proxy_facts", lambda: {"schemes": ["https"], "allowed": False}
    )
    found = system_check.run(db)
    check = _by_key(found)["proxy"]
    assert check["state"] == "problem" and check["label"] == "Scan connections"
    assert "HTTPS_PROXY" in check["says"] and "NO_PROXY" in check["fix"]
    assert found["ok"] is False
    # Knowingly: a warning, not a problem.
    monkeypatch.setattr(
        system_check, "proxy_facts", lambda: {"schemes": ["https"], "allowed": True}
    )
    found = system_check.run(db)
    assert _by_key(found)["proxy"]["state"] == "warning" and found["ok"] is True


def test_a_worker_speaks_for_its_own_host(db, host, monkeypatch) -> None:
    """Where scans run in a worker, its browser is the scan's browser: what
    it found is shown under its name, beside the API's own."""
    monkeypatch.setattr(get_settings(), "scan_worker", "external")
    monitor.beat(
        db, "worker-a", kind="worker", started_at=datetime.now(UTC), poll_seconds=2, running=0
    )
    db.commit()

    # It has not looked yet.
    waiting = _by_key(system_check.run(db))
    assert waiting["browser:worker-a"]["state"] == "warning"
    assert waiting["browser:worker-a"]["where"] == "worker worker-a"
    assert waiting["browser:api"]["state"] == "ok"

    assert monitor.note_environment(
        db, "worker-a", {"browser": dict(REFUSED), "engines": {**ENGINES, "zap": False}}
    )
    db.commit()
    told = system_check.run(db)
    checks = _by_key(told)
    assert checks["executor"]["state"] == "ok"
    assert checks["browser:worker-a"]["state"] == "problem"
    # The engines are the worker's, not those of the API that was asked.
    assert checks["zap"]["state"] == "warning"
    assert told["ok"] is False


def test_an_executor_writes_what_it_found_with_its_next_heartbeat(db, monkeypatch) -> None:
    from app.db import get_sessionmaker
    from app.scanning import dispatch

    monkeypatch.setattr(
        system_check,
        "executor_environment",
        lambda: {"browser": dict(NO_SANDBOX), "engines": dict(ENGINES), "checked_at": "now"},
    )
    loop = dispatch.ExecutorLoop(get_sessionmaker(), "worker-b")
    loop.look_around()
    assert loop.beat()
    row = db.get(ScanExecutor, "worker-b")
    assert row is not None and row.environment["browser"]["sandboxed"] is False
    # Written once: a later heartbeat does not send it again.
    assert loop._environment_written is True


def test_nothing_of_an_absent_worker_is_invented(db, host) -> None:
    assert monitor.note_environment(db, "nobody", {"browser": dict(STARTS)}) is False


def test_the_probe_says_what_the_host_did(monkeypatch) -> None:
    """Under "auto" a host that refuses the sandbox is tried once more without it."""
    asked: list[bool] = []

    def once(_node: str, *, no_sandbox: bool):
        asked.append(no_sandbox)
        if not no_sandbox:
            return False, "Chromium sandboxing failed! No usable sandbox!", ""
        return True, "", "156.0"

    monkeypatch.setattr(render, "_probe_once", once)
    monkeypatch.setattr(render.shutil, "which", lambda _name: "/usr/bin/node")
    monkeypatch.setattr(render, "_sandbox_seen", None)
    settings = get_settings()
    monkeypatch.setattr(settings, "render_no_sandbox", False)

    monkeypatch.setattr(settings, "render_sandbox", "auto")
    found = render.probe()
    assert asked == [False, True]
    assert found["started"] is True and found["sandboxed"] is False

    asked.clear()
    monkeypatch.setattr(settings, "render_sandbox", "required")
    found = render.probe()
    assert asked == [False]
    assert found["started"] is False and found["sandboxed"] is None
    assert "deploy/seccomp-chromium.json" in found["why"]
