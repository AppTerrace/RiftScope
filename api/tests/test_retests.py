"""Retests on record (app/retests.py): a retest a person did by hand, a
passive ZAP alert retested by the built-in check that covers it, and a
retest round — of a project, of a target, of a report or a hand-picked set —
as its page and a report's JSON export give it (app/retest_view.py)."""

import http.server
import json
import threading
import time
import uuid

import pytest
from sqlalchemy import select

from app import retests
from app.enums import Confidence, FindingStatus, ScanEngine, Severity
from app.models import (
    AuditLog,
    Finding,
    FindingAttachment,
    FindingRetest,
    Organization,
    Report,
    RetestRound,
    Scan,
)
from app.rbac import Role
from app.scanning import killswitch, retest
from tests.test_api_tokens import _bearer, _create
from tests.test_finding_work import _manual, _png
from tests.test_report_integrity import _download
from tests.test_report_targets import _gen, _second_target
from tests.test_scans import _ready_scannable_target


@pytest.fixture(autouse=True)
def _rounds_end():
    yield
    retests.wait_idle(20)


# ── A site with a twin that is fixed ─────────────────────────────────────────


class Site:
    def __init__(self) -> None:
        self.port = 0
        self.fixed = False
        self.hits: list[str] = []


def _handler(site: Site):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            site.hits.append(self.path)
            body = b"<html><body>home</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            if site.fixed:
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("Set-Cookie", "sid=abc123; Path=/; HttpOnly; SameSite=Lax")
            else:
                self.send_header("Set-Cookie", "sid=abc123; Path=/; SameSite=Lax")
            self.end_headers()
            self.wfile.write(body)

        do_OPTIONS = do_GET  # noqa: N815
        do_HEAD = do_GET  # noqa: N815

    return Handler


@pytest.fixture
def site():
    s = Site()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(s))
    s.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield s
    server.shutdown()


def _filed(db, target, **kw) -> Finding:
    """A finding as an engine filed it."""
    finding = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint=uuid.uuid4().hex,
        title=kw.pop("title", "A finding"),
        severity=kw.pop("severity", Severity.MEDIUM),
        confidence=Confidence.MEDIUM,
        engine=kw.pop("engine", ScanEngine.BASELINE),
        endpoint=kw.pop("endpoint", "/"),
        status=kw.pop("status", FindingStatus.OPEN),
        **kw,
    )
    db.add(finding)
    db.commit()
    return finding


def _settled(c, finding_id, timeout: float = 30.0) -> dict:
    deadline = time.time() + timeout
    while True:
        f = c.get(f"/api/findings/{finding_id}").json()
        if f["status"] != "retest":
            return f
        assert time.time() < deadline, "the retest did not end"
        time.sleep(0.1)


def _round_over(c, round_id: str, timeout: float = 60.0, until=None) -> dict:
    """The round once the engine's part of it has ended."""
    deadline = time.time() + timeout
    while True:
        r = c.get(f"/api/retest-rounds/{round_id}").json()
        states = {i["state"] for i in r["items"]}
        if until(r) if until else not states & {"waiting", "running"}:
            return r
        assert time.time() < deadline, f"the round stayed {r['counts']}"
        time.sleep(0.1)


# ── ZAP's alerts, without ZAP ────────────────────────────────────────────────


def test_a_passive_zap_alert_is_retested_by_the_built_in_check_that_covers_it(
    client, make_user, login, make_project, db, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    c = login(make_user(Role.TESTER))
    csp = _filed(
        db,
        target,
        engine=ScanEngine.ZAP,
        test_class="zap",
        param="zap-10038",
        title="Content Security Policy (CSP) Header Not Set",
    )
    httponly = _filed(
        db,
        target,
        engine=ScanEngine.ZAP,
        test_class="zap",
        param="zap-10010",
        title="Cookie No HttpOnly Flag",
    )
    # Another flag of the same cookie, which the site does set: not this alert.
    samesite = _filed(
        db,
        target,
        engine=ScanEngine.ZAP,
        test_class="zap",
        param="zap-10054",
        title="Cookie without SameSite Attribute",
    )
    other = _filed(
        db,
        target,
        engine=ScanEngine.ZAP,
        test_class="zap",
        param="zap-10096",
        title="Timestamp Disclosure - Unix",
    )
    for finding in (csp, httponly, samesite):
        assert retest.is_retestable(finding) is True
        assert c.get(f"/api/findings/{finding.id}/retest-options").json()["kind"] == "engine"
        # The finding itself says so, for the page that offers the retest.
        assert c.get(f"/api/findings/{finding.id}").json()["retest_kind"] == "engine"
    # A rule no built-in check covers stays a person's, and says why.
    options = c.get(f"/api/findings/{other.id}/retest-options").json()
    assert options["kind"] == "person" and "no check of RiftScope's own" in options["reason"]
    shown = c.get(f"/api/findings/{other.id}").json()
    assert (shown["retest_kind"], shown["retest_reason"]) == ("person", options["reason"])
    r = c.post(f"/api/findings/{other.id}/retest", json={})
    assert r.status_code == 400 and "no check of RiftScope's own" in r.json()["detail"]

    for finding, status in ((csp, "reopened"), (httponly, "reopened"), (samesite, "closed")):
        r = c.post(f"/api/findings/{finding.id}/retest", json={})
        assert r.status_code == 200, r.text
        assert _settled(c, finding.id)["status"] == status, finding.title
    # No ZAP: the address was asked again with the scan's client.
    assert site.hits and set(site.hits) == {"/"}

    site.fixed = True
    for finding in (csp, httponly):
        assert c.post(f"/api/findings/{finding.id}/retest", json={}).status_code == 200
        done = _settled(c, finding.id)
        assert done["status"] == "closed" and done["retest_reproduced"] is False
        record = db.scalars(
            select(FindingRetest)
            .where(FindingRetest.finding_id == finding.id)
            .order_by(FindingRetest.created_at.desc())
        ).first()
        db.expire_all()
        assert (record.kind, record.outcome) == ("engine", "fixed")


# ── A retest a person did by hand ────────────────────────────────────────────


def _by_hand(c, finding_id, outcome: str, note: str, files=None, **more):
    return c.post(
        f"/api/findings/{finding_id}/retests",
        data={"outcome": outcome, "note": note, **more},
        files=files,
    )


def test_a_retest_by_hand_is_on_record_and_moves_the_finding_as_a_person_may(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    lead = make_user(Role.LEAD, email="priya@example.test")
    lead.name = "Priya Raman"
    db.commit()
    c = login(lead)
    # Written with something behind it: a finding with nothing on record is
    # not confirmed further down (app/signoff.py).
    made = _manual(c, target, evidence="Order 8 came back to customer 7's session")
    fid = made["id"]
    options = c.get(f"/api/findings/{fid}/retest-options").json()
    assert options["kind"] == "person" and "a person wrote this finding" in options["reason"]
    assert options["can_close"] is False  # nobody has claimed a fix
    assert made["retest_kind"] == "person"

    # Fixed, on a finding nobody claimed a fix for: a person may not close it.
    r = _by_hand(c, fid, "fixed", "Asked for order 8 as the other customer: 403.")
    assert r.status_code == 409 and "a fix is claimed for it first" in r.json()["detail"]
    assert db.scalars(select(FindingRetest)).all() == []
    # Words are asked for, and an outcome that is one.
    assert _by_hand(c, fid, "fixed", "ok").status_code == 422
    assert _by_hand(c, fid, "gone", "Asked for it again by hand.").status_code == 422

    # Still there, on an open finding: on record, and it stays open.
    r = _by_hand(c, fid, "still_there", "Asked for order 8 as the other customer: served.")
    assert r.status_code == 201, r.text
    assert r.json()["status_after"] == "open" and r.json()["performed_by_name"] == "Priya Raman"

    # The fix is claimed (as the lifecycle has it), then retested by hand with evidence.
    assignee = make_user(Role.DEVELOPER, email="dev@example.test")
    for step in (
        {"status": "confirmed"},
        {"status": "assigned", "assignee_id": str(assignee.id)},
        {"status": "in_progress"},
        {"status": "fix_claimed"},
    ):
        assert c.patch(f"/api/findings/{fid}", json=step).status_code == 200, step
    assert c.get(f"/api/findings/{fid}/retest-options").json()["can_close"] is True
    r = _by_hand(
        c,
        fid,
        "fixed",
        "Asked for order 8 as the other customer, password hunter2secret: 403.",
        files=[
            ("files", ("after.png", _png(), "image/png")),
            ("files", ("notes.txt", b"GET /orders/8 -> 403\n", "text/plain")),
        ],
    )
    assert r.status_code == 201, r.text
    record = r.json()
    assert record["kind"] == "person" and record["outcome"] == "fixed"
    assert (record["status_before"], record["status_after"]) == ("fix_claimed", "closed")
    assert sorted(a["filename"] for a in record["attachments"]) == ["after.png", "notes.txt"]
    assert all(a["retest_id"] == record["id"] for a in record["attachments"])
    after = c.get(f"/api/findings/{fid}").json()
    assert after["status"] == "closed" and after["retest_reproduced"] is False
    assert after["last_retest_at"]
    # The files are the finding's attachments, marked as the retest's.
    listed = c.get(f"/api/findings/{fid}/attachments").json()
    assert {a["retest_id"] for a in listed} == {record["id"]}
    # It is in the finding's history, with what it came to and who did it.
    history = c.get(f"/api/findings/{fid}/history").json()
    entry = next(h for h in history if h["action"] == "finding.retest_by_hand")
    assert entry["actor_name"] == "Priya Raman"
    assert entry["details"]["outcome"] == "fixed" and entry["details"]["to"] == "closed"
    # …and on record, newest first.
    kept = c.get(f"/api/findings/{fid}/retests").json()
    assert [(k["kind"], k["outcome"]) for k in kept] == [
        ("person", "fixed"),
        ("person", "still_there"),
    ]

    # Still there, later: a closed finding is reopened, as a person may.
    r = _by_hand(c, fid, "still_there", "A week on, order 8 is served to the other again.")
    assert r.status_code == 201 and r.json()["status_after"] == "reopened"
    assert c.get(f"/api/findings/{fid}").json()["retest_reproduced"] is True
    # Could not tell: on record, and nothing moves.
    r = _by_hand(c, fid, "inconclusive", "The staging site was down all afternoon.")
    assert r.status_code == 201 and r.json()["status_after"] == "reopened"


def test_only_a_person_with_triage_rights_records_a_retest_by_hand(
    client, db, make_user, login, make_target, org
) -> None:
    target = make_target(ready=True)
    admin = make_user(Role.ADMIN)
    c = login(admin)
    made = _manual(c, target)
    fid = made["id"]
    note = "Asked for order 8 as the other customer: served."
    # An API token records none: a person retested.
    token = _create(c)["token"]
    r = _bearer(token).post(
        f"/api/findings/{fid}/retests", data={"outcome": "still_there", "note": note}
    )
    assert r.status_code == 403 and "needs a signed-in person" in r.json()["detail"]
    assert db.scalars(select(FindingRetest)).all() == []
    # A client viewer reads the record, without the names of the team.
    assert _by_hand(c, fid, "still_there", note).status_code == 201
    login(make_user(Role.CLIENT_VIEWER, email="elena@client.test", organization_id=org.id))
    assert _by_hand(client, fid, "still_there", note).status_code == 403
    seen = client.get(f"/api/findings/{fid}/retests").json()
    assert len(seen) == 1 and seen[0]["performed_by_name"] == ""
    # The person fixing it has no triage rights either.
    login(make_user(Role.DEVELOPER, email="dev@example.test"))
    assert _by_hand(client, fid, "fixed", note).status_code == 403
    # Someone pinned to another organization does not reach the finding at all.
    other = Organization(name="Other Corp", notes="")
    db.add(other)
    db.commit()
    login(make_user(Role.LEAD, email="outsider@example.test", organization_id=other.id))
    assert _by_hand(client, fid, "still_there", note).status_code == 404
    assert client.get(f"/api/findings/{fid}/retests").status_code == 404


def test_what_a_retest_by_hand_keeps_is_masked_and_its_files_are_checked(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    c = login(make_user(Role.LEAD))
    fid = _manual(c, target)["id"]
    secret = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjF9.abcdefghijklmnopqrstuvwxyz012345"
    r = _by_hand(c, fid, "still_there", f"Sent Authorization: {secret} and was served.")
    assert r.status_code == 201, r.text
    assert secret not in r.text
    row = db.scalars(select(FindingRetest)).one()
    assert secret not in row.note
    entry = db.scalars(select(AuditLog).where(AuditLog.action == retests.BY_HAND_ACTION)).one()
    assert secret not in str(entry.details)
    # A file that is none of the accepted kinds is refused, and nothing is recorded.
    r = _by_hand(
        c,
        fid,
        "still_there",
        "Asked for it again by hand, as before.",
        files=[("files", ("run.exe", b"MZ\x90\x00", "application/octet-stream"))],
    )
    assert r.status_code == 415
    assert len(db.scalars(select(FindingRetest)).all()) == 1
    assert db.scalars(select(FindingAttachment)).all() == []
    six = [("files", (f"{n}.png", _png(), "image/png")) for n in range(6)]
    assert _by_hand(c, fid, "still_there", "Six pictures of it.", files=six).status_code == 422


# ── A retest round ───────────────────────────────────────────────────────────


def test_a_round_takes_each_finding_to_who_retests_it(
    client, db, make_user, login, make_project, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    project = target.project
    project.allow_destructive = True
    db.commit()
    lead = make_user(Role.LEAD, email="priya@example.test")
    lead.name = "Priya Raman"
    db.commit()
    c = login(lead)
    claimed = FindingStatus.FIX_CLAIMED
    # The engine's: a ZAP alert a built-in check covers, and a header finding.
    csp = _filed(
        db,
        target,
        engine=ScanEngine.ZAP,
        test_class="zap",
        param="zap-10038",
        title="Content Security Policy (CSP) Header Not Set",
        status=claimed,
    )
    cookie = _filed(
        db,
        target,
        engine=ScanEngine.ZAP,
        test_class="zap",
        param="zap-10054",
        title="Cookie without SameSite Attribute",
        status=claimed,
    )
    # A plan's: found by a class that changes the target.
    sqli = _filed(
        db,
        target,
        test_class="active_sql_injection",
        endpoint="/item",
        param="id",
        title="SQL injection in parameter 'id'",
        severity=Severity.CRITICAL,
        status=claimed,
    )
    # A person's: written by hand, and one whose class is tested whole.
    manual = _manual(c, target)
    by_hand = db.get(Finding, uuid.UUID(manual["id"]))
    by_hand.status = claimed
    flow = _filed(
        db, target, test_class="business_flow", title="A step can be skipped", status=claimed
    )
    # Not in the round: nobody has claimed a fix for it.
    untouched = _filed(db, target, test_class="zap", param="zap-10038", engine=ScanEngine.ZAP)
    db.commit()

    r = c.post(f"/api/projects/{project.id}/retest-rounds", json={"name": "After release 4.2"})
    assert r.status_code == 201, r.text
    started = r.json()
    assert started["name"] == "After release 4.2" and started["scope"] == "project"
    assert started["statuses"] == ["fix_claimed"] and started["total"] == 5
    assert started["started_by_name"] == "Priya Raman" and started["created_at"]
    kinds = {i["finding_id"]: i["kind"] for i in started["items"]}
    assert kinds == {
        str(csp.id): "engine",
        str(cookie.id): "engine",
        str(sqli.id): "plan",
        manual["id"]: "person",
        str(flow.id): "person",
    }
    assert str(untouched.id) not in kinds

    done = _round_over(c, started["id"])
    by = {i["finding_id"]: i for i in done["items"]}
    # The engine retested its two, one after the other: one is still there, one is gone.
    assert by[str(csp.id)]["state"] == "still_there"
    assert by[str(csp.id)]["status_now"] == "reopened"
    assert by[str(cookie.id)]["state"] == "fixed" and by[str(cookie.id)]["status_now"] == "closed"
    assert by[str(csp.id)]["retest"]["kind"] == "engine"
    assert by[str(csp.id)]["retest"]["performed_by_name"] == "Priya Raman"
    assert by[str(csp.id)]["status_before"] == "fix_claimed"
    # The one that needs a plan has its plan, waiting for approval; nothing was sent for it.
    plan_item = by[str(sqli.id)]
    assert plan_item["state"] == "needs_plan" and plan_item["scan_status"] == "awaiting_approval"
    scan = db.get(Scan, uuid.UUID(plan_item["scan_id"]))
    assert scan.plan["retest_of"]["finding_id"] == str(sqli.id)
    assert scan.plan["destructive_classes"] == ["active_sql_injection"]
    assert not any("/item" in hit for hit in site.hits)
    # The ones only a person can retest are listed as theirs, with why.
    assert by[manual["id"]]["state"] == "needs_person"
    assert "a person wrote this finding" in by[manual["id"]]["reason"]
    assert by[str(flow.id)]["state"] == "needs_person"
    assert "tested whole" in by[str(flow.id)]["reason"]
    assert done["counts"] == {"fixed": 1, "still_there": 1, "needs_plan": 1, "needs_person": 2}
    assert done["over"] is False

    # A person retests theirs by hand: the round shows it.
    r = _by_hand(c, manual["id"], "fixed", "Asked for order 8 as the other customer: 403.")
    assert r.status_code == 201 and r.json()["round_id"] == started["id"]
    # The plan is rejected: nothing was sent, and the round says there is no verdict.
    assert (
        c.post(f"/api/scans/{plan_item['scan_id']}/reject", json={"note": "not now"}).status_code
        == 200
    )
    now = c.get(f"/api/retest-rounds/{started['id']}").json()
    by = {i["finding_id"]: i for i in now["items"]}
    assert by[manual["id"]]["state"] == "fixed" and by[manual["id"]]["status_now"] == "closed"
    assert by[manual["id"]]["retest"]["note"].startswith("Asked for order 8")
    assert by[str(sqli.id)]["state"] == "inconclusive"
    assert "rejected" in by[str(sqli.id)]["reason"]
    assert by[str(sqli.id)]["status_now"] == "fix_claimed"

    # It is listed with the project's rounds, and one audit entry says who started it.
    rows = c.get(f"/api/projects/{project.id}/retest-rounds").json()
    assert [row["id"] for row in rows] == [started["id"]] and rows[0]["total"] == 5
    entry = db.scalars(select(AuditLog).where(AuditLog.action == retests.ROUND_ACTION)).one()
    assert entry.details["findings"] == 5 and entry.details["engine"] == 2
    assert entry.details["plan"] == 1 and entry.details["person"] == 2


def test_a_round_of_a_hand_picked_set_and_of_one_target(
    client, db, make_user, login, make_project, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    project = target.project
    c = login(make_user(Role.LEAD))
    one = _filed(db, target, engine=ScanEngine.ZAP, test_class="zap", param="zap-10038")
    two = _filed(db, target, engine=ScanEngine.ZAP, test_class="zap", param="zap-10054")
    closed = _filed(
        db,
        target,
        engine=ScanEngine.ZAP,
        test_class="zap",
        param="zap-10010",
        status=FindingStatus.CLOSED,
    )
    # Without the project's grant, a finding that needs a plan is a person's, and says why.
    sqli = _filed(db, target, test_class="active_sql_injection", endpoint="/item", param="id")

    # Nothing is in "fix claimed": a round of states has nothing to take.
    r = c.post(f"/api/projects/{project.id}/retest-rounds", json={})
    assert r.status_code == 422 and "No finding to retest" in r.json()["detail"]
    assert db.scalars(select(RetestRound)).all() == []

    # Hand-picked, whatever their state.
    r = c.post(
        f"/api/projects/{project.id}/retest-rounds",
        json={"finding_ids": [str(two.id), str(closed.id), str(sqli.id)]},
    )
    assert r.status_code == 201, r.text
    assert r.json()["scope"] == "findings" and r.json()["statuses"] == []
    done = _round_over(c, r.json()["id"])
    by = {i["finding_id"]: i for i in done["items"]}
    assert [i["finding_id"] for i in done["items"]] == [str(two.id), str(closed.id), str(sqli.id)]
    assert by[str(two.id)]["state"] == "fixed"
    assert by[str(closed.id)]["state"] == "needs_person"
    assert "the engine retests open findings only" in by[str(closed.id)]["reason"]
    assert by[str(sqli.id)]["state"] == "needs_person"
    assert "not authorized for this project" in by[str(sqli.id)]["reason"]
    assert db.scalars(select(Scan)).all() == []

    # Of one target, in the states named.
    r = c.post(
        f"/api/projects/{project.id}/retest-rounds",
        json={"target_id": str(target.id), "statuses": ["open"]},
    )
    assert r.status_code == 201, r.text
    assert r.json()["scope"] == "target" and r.json()["target_id"] == str(target.id)
    done = _round_over(c, r.json()["id"])
    assert {i["finding_id"] for i in done["items"]} == {str(one.id), str(sqli.id)}
    assert {i["finding_id"]: i["state"] for i in done["items"]}[str(one.id)] == "still_there"

    # A finding of another project is not taken into a round of this one.
    elsewhere = _filed(db, _ready_scannable_target(db, make_project, site.port))
    r = c.post(
        f"/api/projects/{project.id}/retest-rounds", json={"finding_ids": [str(elsewhere.id)]}
    )
    assert r.status_code == 422
    # A round is of open findings: a state that is closed is not one to choose by.
    r = c.post(f"/api/projects/{project.id}/retest-rounds", json={"statuses": ["closed"]})
    assert r.status_code == 422


def test_who_may_start_and_read_a_round(
    client, db, make_user, login, make_project, site, org
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    project = target.project
    one = _filed(db, target, engine=ScanEngine.ZAP, test_class="zap", param="zap-10038")
    c = login(make_user(Role.LEAD))
    r = c.post(f"/api/projects/{project.id}/retest-rounds", json={"finding_ids": [str(one.id)]})
    assert r.status_code == 201, r.text
    round_id = r.json()["id"]
    _round_over(c, round_id)
    # A client viewer of the project's organization reads it, without the team's names.
    login(make_user(Role.CLIENT_VIEWER, email="elena@client.test", organization_id=org.id))
    seen = client.get(f"/api/retest-rounds/{round_id}")
    assert seen.status_code == 200 and seen.json()["started_by_name"] == ""
    assert seen.json()["items"][0]["retest"]["performed_by_name"] == ""
    # …and starts none.
    r = client.post(f"/api/projects/{project.id}/retest-rounds", json={})
    assert r.status_code == 403
    assert client.post(f"/api/retest-rounds/{round_id}/resume", json={}).status_code == 403
    # Someone pinned to another organization sees neither the round nor the project's list.
    other = Organization(name="Other Corp", notes="")
    db.add(other)
    db.commit()
    login(make_user(Role.LEAD, email="outsider@example.test", organization_id=other.id))
    assert client.get(f"/api/retest-rounds/{round_id}").status_code == 404
    assert client.get(f"/api/projects/{project.id}/retest-rounds").status_code == 404
    r = client.post(f"/api/projects/{project.id}/retest-rounds", json={})
    assert r.status_code == 404
    assert client.post(f"/api/retest-rounds/{round_id}/resume", json={}).status_code == 404


def test_a_round_left_in_the_middle_is_taken_up_again(
    client, db, make_user, login, make_project, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    project = target.project
    c = login(make_user(Role.LEAD))
    one = _filed(db, target, engine=ScanEngine.ZAP, test_class="zap", param="zap-10038")
    r = c.post(f"/api/projects/{project.id}/retest-rounds", json={"finding_ids": [str(one.id)]})
    round_id = r.json()["id"]
    _round_over(c, round_id)
    # As a restart leaves it: the item running, the finding in "retest", no worker.
    from app.models import RetestRoundItem

    db.expire_all()
    item = db.scalars(select(RetestRoundItem)).one()
    item.state = "running"
    finding = db.get(Finding, one.id)
    finding.status = FindingStatus.RETEST
    db.commit()
    assert c.get(f"/api/retest-rounds/{round_id}").json()["items"][0]["state"] == "running"
    r = c.post(f"/api/retest-rounds/{round_id}/resume", json={})
    assert r.status_code == 200, r.text
    done = _round_over(c, round_id)
    assert done["items"][0]["state"] == "still_there" and done["over"] is True
    assert done["items"][0]["status_now"] == "reopened"


def test_a_round_s_counts_are_those_of_the_items_it_shows(
    client, db, make_user, login, make_project, site, monkeypatch
) -> None:
    """The engine finishes an item between the two reads a round's answer is
    made of. The counts and the list must still say the same."""
    from app import retest_view
    from app.db import get_sessionmaker
    from app.models import RetestRoundItem

    target = _ready_scannable_target(db, make_project, site.port)
    c = login(make_user(Role.LEAD))
    one = _filed(db, target, engine=ScanEngine.ZAP, test_class="zap", param="zap-10038")
    r = c.post(
        f"/api/projects/{target.project.id}/retest-rounds", json={"finding_ids": [str(one.id)]}
    )
    round_id = r.json()["id"]
    done = _round_over(c, round_id)
    outcome = done["items"][0]["state"]
    assert done["counts"] == {outcome: 1}
    # As it is while the engine works on it.
    db.expire_all()
    item = db.scalars(select(RetestRoundItem)).one()
    item.state = "running"
    db.commit()

    first_read = retest_view.round_rows

    def then_the_engine_finishes(*args, **kwargs):
        rows = first_read(*args, **kwargs)
        with get_sessionmaker()() as other:
            other.get(RetestRoundItem, item.id).state = outcome
            other.commit()
        return rows

    monkeypatch.setattr(retest_view, "round_rows", then_the_engine_finishes)
    shown = c.get(f"/api/retest-rounds/{round_id}").json()
    assert shown["items"][0]["state"] == outcome
    assert shown["counts"] == {outcome: 1} and shown["total"] == 1 and shown["over"] is True
    assert shown["ended_at"] == shown["items"][0]["updated_at"]


def test_a_round_waits_for_a_scan_of_the_target_to_end(
    client, db, make_user, login, make_project, site, monkeypatch
) -> None:
    """One activity a target: a round does not retest while a scan runs
    there. It waits, and goes on when the scan has ended."""
    monkeypatch.setattr(retests, "BUSY_POLL_SECONDS", 0.05)
    target = _ready_scannable_target(db, make_project, site.port)
    project = target.project
    c = login(make_user(Role.LEAD))
    one = _filed(db, target, engine=ScanEngine.ZAP, test_class="zap", param="zap-10038")
    running = Scan(
        project_id=project.id,
        target_id=target.id,
        requested_by=project.created_by,
        status="running",
        profile="full",
        intensity="active",
        plan={},
    )
    db.add(running)
    db.commit()
    r = c.post(f"/api/projects/{project.id}/retest-rounds", json={"finding_ids": [str(one.id)]})
    assert r.status_code == 201, r.text
    time.sleep(0.5)
    waiting = c.get(f"/api/retest-rounds/{r.json()['id']}").json()
    assert waiting["items"][0]["state"] == "waiting" and site.hits == []
    running.status = "completed"
    db.commit()
    done = _round_over(c, r.json()["id"])
    assert done["items"][0]["state"] == "still_there"


def test_a_round_halted_by_the_kill_switch_is_taken_up_again(
    client, db, make_user, login, make_project, site, monkeypatch
) -> None:
    """What the engine had not got to when scanning was halted is said to be
    so, and retested when the round is taken up again — not while halted."""
    monkeypatch.setattr(retests, "BUSY_POLL_SECONDS", 0.05)
    target = _ready_scannable_target(db, make_project, site.port)
    project = target.project
    c = login(make_user(Role.ADMIN))
    one = _filed(db, target, engine=ScanEngine.ZAP, test_class="zap", param="zap-10038")
    # A scan runs on the target: the round waits for it.
    running = Scan(
        project_id=project.id,
        target_id=target.id,
        requested_by=project.created_by,
        status="running",
        profile="full",
        intensity="active",
        plan={},
    )
    db.add(running)
    db.commit()
    r = c.post(f"/api/projects/{project.id}/retest-rounds", json={"finding_ids": [str(one.id)]})
    assert r.status_code == 201, r.text
    round_id = r.json()["id"]
    try:
        assert c.post("/api/system/kill-switch", json={"reason": "drill"}).status_code == 200
        given_up = _round_over(c, round_id)
        item = given_up["items"][0]
        assert item["state"] == "inconclusive" and item["retest"] is None
        assert "halted" in item["reason"] and site.hits == []
        # While scanning is halted, a round is not taken up again.
        assert c.post(f"/api/retest-rounds/{round_id}/resume", json={}).status_code == 409
        assert c.post(f"/api/projects/{project.id}/retest-rounds", json={}).status_code == 409
    finally:
        killswitch._HALT.clear()
    assert c.post("/api/system/resume").status_code == 200
    db.expire_all()
    running = db.get(Scan, running.id)
    running.status = "completed"
    db.commit()
    r = c.post(f"/api/retest-rounds/{round_id}/resume", json={})
    assert r.status_code == 200, r.text
    done = _round_over(c, round_id)
    assert done["items"][0]["state"] == "still_there" and done["over"] is True
    assert done["items"][0]["reason"] == "" and done["items"][0]["retest"]["outcome"] == (
        "still_there"
    )
    assert site.hits


# ── A round over a report, and the round in a report ─────────────────────────


def test_a_round_over_a_report_takes_the_findings_it_listed_that_are_still_open(
    client, db, make_user, login, make_project, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    project = target.project
    c = login(make_user(Role.LEAD))
    claimed = _filed(
        db,
        target,
        engine=ScanEngine.ZAP,
        test_class="zap",
        param="zap-10038",
        title="Content Security Policy (CSP) Header Not Set",
        status=FindingStatus.FIX_CLAIMED,
    )
    confirmed = _filed(
        db,
        target,
        test_class="active_sql_injection",
        endpoint="/item",
        param="id",
        title="SQL injection in parameter 'id'",
        status=FindingStatus.CONFIRMED,
    )
    closed = _filed(
        db,
        target,
        engine=ScanEngine.ZAP,
        test_class="zap",
        param="zap-10010",
        title="Cookie No HttpOnly Flag",
        status=FindingStatus.CLOSED,
    )
    # A lead nobody has looked at is not in a report's body.
    lead = _filed(db, target, engine=ScanEngine.ZAP, test_class="zap", param="zap-10054")
    made = _gen(c, project.id, "technical", "json")
    assert made.status_code == 201, made.text
    report = made.json()
    listed = set(db.get(Report, uuid.UUID(report["id"])).snapshot)
    assert {str(claimed.id), str(confirmed.id), str(closed.id)} <= listed
    assert str(lead.id) not in listed
    # Filed after the report: none of its findings.
    later = _filed(
        db,
        target,
        engine=ScanEngine.ZAP,
        test_class="zap",
        param="zap-10038",
        status=FindingStatus.FIX_CLAIMED,
    )

    r = c.post(
        f"/api/projects/{project.id}/retest-rounds",
        json={"report_id": report["id"], "name": "Retest of the November report"},
    )
    assert r.status_code == 201, r.text
    started = r.json()
    assert started["scope"] == "report" and started["report_id"] == report["id"]
    assert started["report_title"] and started["report_created_at"]
    # Every finding of the report still open, whatever its state: not the
    # closed one, and not the one filed since.
    assert [i["finding_id"] for i in started["items"]] == [str(claimed.id), str(confirmed.id)]
    assert str(later.id) not in {i["finding_id"] for i in started["items"]}
    done = _round_over(c, started["id"])
    by = {i["finding_id"]: i for i in done["items"]}
    assert by[str(claimed.id)]["state"] == "still_there"
    # No grant of destructive testing on the project: a person's to retest.
    assert by[str(confirmed.id)]["state"] == "needs_person"
    rows = c.get(f"/api/projects/{project.id}/retest-rounds").json()
    assert rows[0]["report_id"] == report["id"] and rows[0]["scope"] == "report"

    # States named narrow it to those.
    r = c.post(
        f"/api/projects/{project.id}/retest-rounds",
        json={"report_id": report["id"], "statuses": ["confirmed"]},
    )
    assert r.status_code == 201, r.text
    assert [i["finding_id"] for i in r.json()["items"]] == [str(confirmed.id)]
    _round_over(c, r.json()["id"], until=lambda x: x["total"] == 1)

    # A report of another project is not one to start a round over.
    other = _ready_scannable_target(db, make_project, site.port)
    _filed(db, other, status=FindingStatus.FIX_CLAIMED, severity=Severity.HIGH)
    foreign = _gen(c, other.project_id, "technical", "json").json()
    r = c.post(f"/api/projects/{project.id}/retest-rounds", json={"report_id": foreign["id"]})
    assert r.status_code == 422 and "not one of this project's" in r.json()["detail"]


def test_the_json_export_carries_the_rounds_as_their_page_gives_them(
    client, db, make_user, login, make_project, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    project = target.project
    lead = make_user(Role.LEAD, email="priya@example.test")
    lead.name = "Priya Raman"
    db.commit()
    c = login(lead)
    # Before any round, the section is there and empty.
    empty = _gen(c, project.id, "technical", "json").json()
    assert json.loads(_download(c, empty["id"]))["retest_rounds"] == []

    csp = _filed(
        db,
        target,
        engine=ScanEngine.ZAP,
        test_class="zap",
        param="zap-10038",
        title="Content Security Policy (CSP) Header Not Set",
        status=FindingStatus.FIX_CLAIMED,
    )
    # A person's to retest, on a second target of the project.
    shop = _second_target(db, target)
    made = _manual(c, shop)
    by_hand = db.get(Finding, uuid.UUID(made["id"]))
    by_hand.status = FindingStatus.FIX_CLAIMED
    db.commit()
    r = c.post(f"/api/projects/{project.id}/retest-rounds", json={"name": "After release 4.2"})
    assert r.status_code == 201, r.text
    round_id = r.json()["id"]
    _round_over(c, round_id)
    r = _by_hand(
        c,
        made["id"],
        "fixed",
        "Asked for order 8 as the other customer: 403.",
        files=[("files", ("after.png", _png(), "image/png"))],
    )
    assert r.status_code == 201, r.text
    page = c.get(f"/api/retest-rounds/{round_id}").json()
    assert page["over"] is True and page["ended_at"]
    assert page["counts"] == {"fixed": 1, "still_there": 1}

    # The whole project: the round as its own page gives it.
    meta = _gen(c, project.id, "technical", "json").json()
    data = json.loads(_download(c, meta["id"]))
    assert data["retest_rounds"] == [page]
    shown = {i["finding_id"]: i for i in data["retest_rounds"][0]["items"]}
    assert shown[made["id"]]["retest"]["performed_by_name"] == "Priya Raman"
    assert [a["filename"] for a in shown[made["id"]]["retest"]["attachments"]] == ["after.png"]
    assert shown[str(csp.id)]["retest"]["kind"] == "engine"
    # Narrowed to one target: its findings alone, and the round's counts over them.
    meta = _gen(c, project.id, "tracker", "json", targets=[shop]).json()
    [narrowed] = json.loads(_download(c, meta["id"]))["retest_rounds"]
    assert [i["finding_id"] for i in narrowed["items"]] == [made["id"]]
    assert narrowed["counts"] == {"fixed": 1} and narrowed["total"] == 1
    assert narrowed["over"] is True and narrowed["ended_at"]
    # A target with none of the round's findings: no round.
    third = _second_target(db, target, "admin.example.test")
    meta = _gen(c, project.id, "technical", "json", targets=[third]).json()
    assert json.loads(_download(c, meta["id"]))["retest_rounds"] == []


def test_the_engine_never_sends_what_changes_the_target_for_a_retest(
    client, db, make_user, login, make_project, site
) -> None:
    """A finding of a class that changes the target is retested by a plan a
    person approves; called for one, the engine's retest refuses and sends
    nothing — whoever calls it, with whatever the project has granted."""
    target = _ready_scannable_target(db, make_project, site.port)
    target.project.allow_destructive = True
    db.commit()
    for test_class, param in (("active_sql_injection", "id"), ("graphql", "mutation:addNote.text")):
        finding = _filed(db, target, test_class=test_class, endpoint="/item", param=param)
        with pytest.raises(retest.RetestInconclusive, match="not started"):
            retest.retest_finding(db, finding)
    assert site.hits == []
    # Through the API, the engine's retest is refused before anything moves.
    c = login(make_user(Role.TESTER))
    sqli = db.scalars(select(Finding).where(Finding.test_class == "active_sql_injection")).one()
    r = c.post(f"/api/findings/{sqli.id}/retest", json={})
    assert r.status_code == 400 and "plan a person approves" in r.json()["detail"]
    assert c.get(f"/api/findings/{sqli.id}").json()["status"] == "open"
    assert site.hits == []
