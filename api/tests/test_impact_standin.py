"""Impact classes held in whole scans of the stand-in lab application
(tools/benchmark/standin/shop.py), served on the loopback interface for the
test and reached by nothing else. One test for each class
(app/scanning/impact.py): what arrived at the application is compared with
what the plan carried and with what the run says it sent."""

import importlib.util
import sqlite3
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from app.enums import ProjectStatus, TargetStatus, VerificationMethod, VerificationStatus
from app.models import Scan, ScanRequest, Target, User
from app.rbac import Role
from app.scanning import impact

SHOP = Path(__file__).resolve().parents[2] / "tools" / "benchmark" / "standin" / "shop.py"
READS = {"GET", "HEAD", "OPTIONS"}


class Standin:
    def __init__(self, port: int, arrived: list[tuple[str, str]]) -> None:
        self.port = port
        # Every request that reached the application: (method, address).
        self.arrived = arrived

    @property
    def url(self) -> str:
        return f"http://localhost:{self.port}"

    def writes(self) -> list[tuple[str, str]]:
        return [(m, p) for m, p in self.arrived if m not in READS]


@pytest.fixture(scope="module")
def _shop():
    """The stand-in, loaded once: it keeps its data in memory."""
    spec = importlib.util.spec_from_file_location("standin_shop_for_impact", SHOP)
    assert spec is not None and spec.loader is not None
    shop = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(shop)
    shop.DB.row_factory = sqlite3.Row
    shop.seed()
    return shop


@pytest.fixture
def standin(_shop) -> Iterator[Standin]:
    arrived: list[tuple[str, str]] = []

    class Seen(_shop.Shop):
        def parse_request(self) -> bool:
            ok = super().parse_request()
            if ok:
                arrived.append((self.command, self.path))
            return ok

    server = ThreadingHTTPServer(("127.0.0.1", 0), Seen)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield Standin(server.server_address[1], arrived)
    finally:
        server.shutdown()
        server.server_close()


def _target(db, make_project, standin: Standin, *, keys: bool = False) -> Target:
    project = make_project(status=ProjectStatus.ACTIVE)
    project.allow_private_ips = True  # the loopback host is the lab
    if keys:
        project.allow_destructive = True
        project.destructive_authorized_at = datetime.now(UTC)
    db.commit()
    creator = db.query(User).first()
    target = Target(
        project_id=project.id,
        type="web_app",
        label="Kestrel Parcels (lab)",
        base_url=standin.url,
        hostname="localhost",
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
    )
    db.add(target)
    db.commit()
    return target


def _sign_in_as_mira(client, target: Target, standin: Standin) -> None:
    r = client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "form",
            "login_url": f"{standin.url}/session",
            "login_format": "json",
            "username_field": "name",
            "password_field": "password",
            "username": "mira",
            "secret": "mira-Parcel-41",
            "prefetch_login": False,
            "logged_in_url": f"{standin.url}/api/me",
            "logged_in_contains": "mira",
        },
    )
    assert r.status_code == 200, r.text


def _scan(client, target: Target, timeout: float = 120.0, **asked) -> dict:
    """Plan, approve, wait: the finished scan as its page gets it."""
    r = client.post(
        f"/api/targets/{target.id}/scans", json={"profile": "full", "intensity": "active", **asked}
    )
    assert r.status_code == 201, r.text
    scan = r.json()
    r = client.post(f"/api/scans/{scan['id']}/approve", json={})
    assert r.status_code == 200, r.text
    deadline = time.time() + timeout
    while time.time() < deadline:
        scan = client.get(f"/api/scans/{scan['id']}").json()
        if scan["status"] in ("completed", "failed", "killed", "blocked"):
            return scan
        time.sleep(0.2)
    raise AssertionError(f"scan did not finish: {scan['status']}")


def _sent(scan: dict) -> dict[str, int]:
    """What the run says it sent under each class, summed over its stages."""
    return impact.totals({s["key"]: s.get("sent") or {} for s in scan["timeline"]})


def _path(url: str) -> str:
    return urlsplit(url).path


def _logged(db, scan: dict) -> list[ScanRequest]:
    db.expire_all()
    return list(
        db.query(ScanRequest).filter(ScanRequest.scan_id == scan["id"]).order_by(ScanRequest.seq)
    )


# ── reads ────────────────────────────────────────────────────────────────────


def test_a_plan_of_reading_sends_no_probe(client, db, make_user, login, make_project, standin):
    """``reads``: a plan of checks that read carries that class alone, and
    nothing made to provoke arrives at the application."""
    target = _target(db, make_project, standin)
    login(make_user(Role.ADMIN))
    scan = _scan(client, target, intensity="passive", checks=["security_headers", "page_content"])
    assert scan["status"] == "completed", scan
    assert scan["plan"]["impact"] == ["reads"]
    assert set(_sent(scan)) == {"reads"}
    assert standin.arrived and standin.writes() == []
    # Every address asked for is one the application links or serves: no
    # query string was made up for it.
    assert all("?" not in path for _, path in standin.arrived), standin.arrived
    # Everything that arrived was counted (a request that found nobody
    # listening, as one over the other scheme, is counted and never arrives).
    assert _sent(scan)["reads"] >= len(standin.arrived)


# ── signs_in, probes: safe mode ──────────────────────────────────────────────


def test_a_default_scan_changes_no_state_but_the_sign_in(
    client, db, make_user, login, make_project, standin
):
    """Safe mode, as the owner defined it: no request that changes state,
    except signing the test accounts in and out. A default scan (Active) of
    a target with a login: the only write that reaches the application is
    the sign-in, and the run lists what it sent under each class."""
    target = _target(db, make_project, standin)
    login(make_user(Role.ADMIN))
    _sign_in_as_mira(client, target, standin)
    scan = _scan(client, target, crawl=True)
    assert scan["status"] == "completed", scan
    assert scan["plan"]["impact"] == ["reads", "signs_in", "probes"]
    # ``signs_in``: the one kind of write, and only to the sign-in's address.
    writes = standin.writes()
    assert writes and {path for _, path in writes} == {"/session"}
    sent = _sent(scan)
    assert set(sent) == {"reads", "signs_in", "probes"}
    assert sent["signs_in"] >= len(writes)
    # ``probes``: input made to provoke did arrive, by GET.
    assert any(m == "GET" and "?" in path for m, path in standin.arrived)
    # Everything that arrived was sent under a class, and nothing under one
    # that writes.
    assert sum(sent.values()) >= len(standin.arrived)
    stages = {s["key"]: s for s in scan["timeline"]}
    assert stages["auth.login"]["impact"] == "signs_in"
    assert set(stages["auth.login"]["sent"]) == {"signs_in"}
    assert stages["crawl"]["impact"] == "reads"
    assert stages["injection_probes"]["impact"] == "probes"
    assert stages["security_headers"]["impact"] == "reads"
    # The request log carries nothing a check sent by a method that writes.
    for row in _logged(db, scan):
        if row.allowed and row.method not in READS:
            assert row.check == "auth.login" or _path(row.url) == "/session", row.url


def test_a_check_above_the_approved_plan_is_not_run(
    client, db, make_user, login, make_project, standin
):
    """A plan approved as reading, whose check now declares a probe (as
    after an update that changed the check): the approval was for what the
    plan said, so the check is not run and nothing of it arrives."""
    target = _target(db, make_project, standin)
    login(make_user(Role.ADMIN))
    r = client.post(
        f"/api/targets/{target.id}/scans",
        json={"profile": "full", "intensity": "active", "checks": ["input_reflection"]},
    )
    assert r.status_code == 201, r.text
    row = db.get(Scan, r.json()["id"])
    row.plan = {**row.plan, "impact": ["reads"]}
    db.commit()
    assert client.post(f"/api/scans/{row.id}/approve", json={}).status_code == 200
    deadline = time.time() + 60
    while time.time() < deadline:
        scan = client.get(f"/api/scans/{row.id}").json()
        if scan["status"] in ("completed", "failed", "killed", "blocked"):
            break
        time.sleep(0.2)
    stage = next(s for s in scan["timeline"] if s["key"] == "input_reflection")
    assert stage["state"] == "skipped"
    assert "impact class (probes) is not one the approved plan carries" in stage["detail"]
    assert all("?" not in path for _, path in standin.arrived), standin.arrived


# ── changes_state, destructive: both keys ────────────────────────────────────


def test_with_both_keys_a_write_arrives_only_from_what_declared_one(
    client, db, make_user, login, make_project, standin, monkeypatch
):
    """``changes_state`` and ``destructive``: a scan that holds both keys
    carries them, the application receives writes — and every one of them
    was sent by something that declared that it writes."""
    from app.scanning import attacks

    monkeypatch.setattr(attacks, "DELAY_SECONDS", 1)
    target = _target(db, make_project, standin, keys=True)
    login(make_user(Role.ADMIN))
    _sign_in_as_mira(client, target, standin)
    scan = _scan(client, target, timeout=300.0, crawl=True, destructive=True)
    assert scan["status"] == "completed", scan
    carried = scan["plan"]["impact"]
    assert "destructive" in carried and "changes_state" in carried
    sent = _sent(scan)
    assert sent.get("destructive", 0) > 0
    # Writes arrived (the application has one form, the sign-in's, and the
    # attacks on a sign-in are sent to it) — and each is accounted for:
    # nothing reached the application by a method that writes that the run
    # did not count under signing in or under a class that writes.
    writes = standin.writes()
    assert writes
    assert len(writes) <= sum(sent.get(c, 0) for c in ("signs_in", "changes_state", "destructive"))
    # The log names who sent them: beside the sign-in, something whose
    # declared class with both keys is one that writes.
    writers = {
        row.check
        for row in _logged(db, scan)
        if row.allowed and row.method not in READS and row.check != impact.LOGIN
    }
    assert any(impact.of(w).in_scan(True) in impact.WRITES for w in writers), writers
    # A class that writes was sent under no name but one that declared it.
    for stage in scan["timeline"]:
        if set(stage.get("sent") or {}) & {"changes_state", "destructive"}:
            assert impact.of(stage["key"]).in_scan(True) in impact.WRITES, stage
    # A check that only reads sent nothing above its class, in this scan too.
    stages = {s["key"]: s for s in scan["timeline"]}
    for key in ("security_headers", "page_content", "client_scripts", "well_known_files"):
        assert set(stages[key].get("sent") or {}) <= {"reads", "signs_in"}, (key, stages[key])
    assert stages["active_sql_injection"]["impact"] == "destructive"
