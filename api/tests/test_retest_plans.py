"""The retest of a finding that was found by changing the target: a plan a
person approves, aimed at the finding's place (app/scanning/retest_plans.py)
— against the application with the weaknesses and its fixed twin
(tests/attack_target.py, ``Target.fixed``)."""

import time
import uuid
from urllib.parse import urlsplit

import pytest
from sqlalchemy import select

from app import retests
from app.enums import Confidence, DestructiveClass, Severity
from app.models import Finding, FindingRetest, Organization, Scan
from app.rbac import Role
from app.scanning import attacks, retest, retest_plans, signin_tests
from tests.attack_target import serving
from tests.test_api_tokens import _bearer, _create
from tests.test_destructive import _destructive_target

DONE = ("completed", "failed", "killed", "blocked", "cancelled", "rejected")


@pytest.fixture(autouse=True)
def _rounds_end():
    yield
    retests.wait_idle(20)


def _finished(c, scan_id: str, timeout: float = 240.0) -> dict:
    deadline = time.time() + timeout
    while True:
        scan = c.get(f"/api/scans/{scan_id}").json()
        if scan["status"] in DONE:
            return scan
        assert time.time() < deadline, f"scan stayed {scan['status']}"
        time.sleep(0.1)


def _settled(c, db, finding_id, timeout: float = 20.0) -> FindingRetest:
    """The finding's newest retest plan, once what it came to is written."""
    deadline = time.time() + timeout
    while True:
        db.expire_all()
        record = db.scalars(
            select(FindingRetest)
            .where(FindingRetest.finding_id == finding_id, FindingRetest.kind == "plan")
            .order_by(FindingRetest.created_at.desc())
        ).first()
        if record is not None and record.outcome:
            return record
        assert time.time() < deadline, "the retest plan was not settled"
        time.sleep(0.1)


def _attacked(c, db, make_project, app, monkeypatch, *, classes: bool = True) -> dict:
    """The application attacked once by a scan with both keys: its findings
    by (class, path)."""
    monkeypatch.setattr(attacks, "DELAY_SECONDS", 1)
    target = _destructive_target(db, make_project, app.port, granted=True)
    r = c.post(
        f"/api/targets/{target.id}/scans",
        json={
            "profile": "full",
            "intensity": "active",
            "destructive": True,
            "checks": [],
            "rate_per_second": 50,
        },
    )
    assert r.status_code == 201, r.text
    assert c.post(f"/api/scans/{r.json()['id']}/approve", json={}).status_code == 200
    assert _finished(c, r.json()["id"])["status"] == "completed"
    db.expire_all()
    found = db.scalars(select(Finding).where(Finding.target_id == target.id)).all()
    return {"target": target, **{(f.test_class, f.endpoint): f for f in found}}


def test_a_finding_of_a_two_key_class_is_retested_by_a_plan_a_person_approves(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    with serving() as app:
        lead = make_user(Role.LEAD)
        c = login(lead)
        by = _attacked(c, db, make_project, app, monkeypatch)
        sqli = by[("active_sql_injection", "/item")]
        assert sqli.param == "id"
        assert retest.is_retestable(sqli) is False
        options = c.get(f"/api/findings/{sqli.id}/retest-options").json()
        assert options["kind"] == "plan" and options["pending_scan_id"] is None
        assert c.get(f"/api/findings/{sqli.id}").json()["retest_kind"] == "plan"
        # The engine does not run it at the press of a button.
        r = c.post(f"/api/findings/{sqli.id}/retest", json={})
        assert r.status_code == 400 and "plan a person approves" in r.json()["detail"]

        sent = len(app.requests)
        r = c.post(f"/api/findings/{sqli.id}/retest-plan", json={})
        assert r.status_code == 201, r.text
        planned = r.json()
        plan = planned["plan"]
        assert planned["status"] == "awaiting_approval" and planned["destructive"] is True
        assert plan["destructive_classes"] == ["active_sql_injection"]
        assert plan["test_classes"] == [] and plan["crawl"] is False
        assert plan["retest_of"]["finding_id"] == str(sqli.id)
        assert plan["retest_of"]["aim"] == {"path": "/item", "name": "id"}
        assert [p["path"] for p in plan["pages"]][0] == "/item"
        notes = " ".join(plan["notes"])
        assert "RETEST of one finding" in notes and "/item (id)" in notes
        assert "active sql injection" in notes  # what it sends, as the class's plans say
        assert "the tests of the target's own sign-in are not part of it" in notes
        assert len(app.requests) == sent  # a plan sends nothing
        assert (
            c.get(f"/api/findings/{sqli.id}/retest-options").json()["pending_scan_id"]
            == (planned["id"])
        )
        # One plan of a finding at a time.
        again = c.post(f"/api/findings/{sqli.id}/retest-plan", json={})
        assert again.status_code == 409 and again.json()["detail"]["scan_id"] == planned["id"]

        # An API token plans, and never approves.
        token = _create(c)["token"]
        refused = _bearer(token).post(f"/api/scans/{planned['id']}/approve", json={})
        assert refused.status_code == 403, refused.text
        assert len(app.requests) == sent

        # A person approves: the class attacks the finding's place, and nothing else.
        untouched = (len(app.commands), len(app.logins), len(app.files))
        assert c.post(f"/api/scans/{planned['id']}/approve", json={}).status_code == 200
        scan = _finished(c, planned["id"])
        assert scan["status"] == "completed", scan
        record = _settled(c, db, sqli.id)
        assert record.outcome == "still_there" and record.scan_id == uuid.UUID(planned["id"])
        after = c.get(f"/api/findings/{sqli.id}").json()
        assert after["status"] == "reopened" and after["retest_reproduced"] is True
        asked = {(m, urlsplit(p).path) for m, p in app.requests[sent:]}
        assert asked <= {("GET", "/item"), ("GET", "/")}, asked
        assert ("GET", "/item") in asked
        # Nothing went to the shell form, the login or the upload.
        assert (len(app.commands), len(app.logins), len(app.files)) == untouched
        attacked = scan["engines"]["active_sql_injection"]["asked"]
        assert attacked == {"/item": ["id"]}

        # The fixed twin: the same plan, and the class no longer finds it.
        app.fixed = True
        r = c.post(f"/api/findings/{sqli.id}/retest-plan", json={})
        assert r.status_code == 201, r.text
        assert c.post(f"/api/scans/{r.json()['id']}/approve", json={}).status_code == 200
        assert _finished(c, r.json()["id"])["status"] == "completed"
        record = _settled(c, db, sqli.id)
        assert record.outcome == "fixed" and record.status_after == "closed"
        after = c.get(f"/api/findings/{sqli.id}").json()
        assert after["status"] == "closed" and after["retest_reproduced"] is False
        listed = c.get(f"/api/findings/{sqli.id}/retests").json()
        assert [(r["kind"], r["outcome"]) for r in listed] == [
            ("plan", "fixed"),
            ("plan", "still_there"),
        ]


def test_a_form_field_is_retested_at_its_form_and_a_rejected_plan_decides_nothing(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    with serving() as app:
        c = login(make_user(Role.LEAD))
        by = _attacked(c, db, make_project, app, monkeypatch)
        command = by[("command_injection", "/lookup")]
        assert command.param == "host"

        # Rejected: nothing is sent, and the finding stays where it was.
        r = c.post(f"/api/findings/{command.id}/retest-plan", json={})
        assert r.status_code == 201, r.text
        sent = len(app.requests)
        assert c.post(f"/api/scans/{r.json()['id']}/reject", json={"note": "no"}).status_code == 200
        record = _settled(c, db, command.id)
        assert record.outcome == "inconclusive" and "rejected" in record.note
        after = c.get(f"/api/findings/{command.id}").json()
        assert after["status"] == "open" and after["retest_reproduced"] is None
        assert "rejected" in after["triage_note"] and len(app.requests) == sent

        # Approved: the form on the page that shows it, that field and no other.
        ran = len(app.commands)
        r = c.post(f"/api/findings/{command.id}/retest-plan", json={})
        assert r.status_code == 201, r.text
        assert "/" in [p["path"] for p in r.json()["plan"]["pages"]]
        assert c.post(f"/api/scans/{r.json()['id']}/approve", json={}).status_code == 200
        scan = _finished(c, r.json()["id"])
        assert _settled(c, db, command.id).outcome == "still_there"
        assert scan["engines"]["command_injection"]["asked"] == {"/lookup": ["host"]}
        assert len(app.commands) > ran
        posted = {urlsplit(p).path for m, p in app.requests[sent:] if m == "POST"}
        assert posted == {"/lookup"}

        app.fixed = True
        r = c.post(f"/api/findings/{command.id}/retest-plan", json={})
        assert c.post(f"/api/scans/{r.json()['id']}/approve", json={}).status_code == 200
        _finished(c, r.json()["id"])
        assert _settled(c, db, command.id).outcome == "fixed"
        assert c.get(f"/api/findings/{command.id}").json()["status"] == "closed"


def test_no_plan_without_the_projects_grant_and_none_across_tenants(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    with serving() as app:
        lead = make_user(Role.LEAD)
        c = login(lead)
        by = _attacked(c, db, make_project, app, monkeypatch)
        sqli = by[("active_sql_injection", "/item")]
        project = by["target"].project
        project.allow_destructive = False
        db.commit()
        r = c.post(f"/api/findings/{sqli.id}/retest-plan", json={})
        assert r.status_code == 409 and "not authorized" in r.json()["detail"]
        assert db.scalars(select(Scan).where(Scan.status == "awaiting_approval")).all() == []
        project.allow_destructive = True
        db.commit()

        # Someone pinned to another organization does not reach the finding.
        other = Organization(name="Other Corp", notes="")
        db.add(other)
        db.commit()
        login(make_user(Role.TESTER, email="outsider@example.test", organization_id=other.id))
        assert client.post(f"/api/findings/{sqli.id}/retest-plan", json={}).status_code == 404
        assert client.get(f"/api/findings/{sqli.id}/retest-options").status_code == 404
        assert client.get(f"/api/findings/{sqli.id}/retests").status_code == 404


# ── What is not given a plan, and why ────────────────────────────────────────


def _finding(**kw) -> Finding:
    return Finding(
        id=uuid.uuid4(),
        title=kw.pop("title", "x"),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        engine="baseline",
        endpoint=kw.pop("endpoint", "/login"),
        **kw,
    )


def test_what_is_not_given_a_plan_says_why() -> None:
    flow = _finding(test_class=DestructiveClass.BUSINESS_FLOW.value)
    assert "tested whole" in retest_plans.why_not(flow)
    assert retests.how(flow) == ("person", retest_plans.why_not(flow))
    sign_in = _finding(
        test_class=DestructiveClass.BRUTE_FORCE.value,
        title="Sign-in does not limit wrong passwords for one account",
    )
    assert "sign-in" in retest_plans.why_not(sign_in)
    body = _finding(
        test_class=DestructiveClass.ACTIVE_SQL_INJECTION.value, param="name (JSON field)"
    )
    assert "script sends" in retest_plans.why_not(body)
    mutation = _finding(test_class="graphql", param="mutation:addNote.text", cwe="CWE-79")
    assert retest.is_two_key(mutation) and "mutation" in retest_plans.why_not(mutation)
    assert retests.how(mutation)[0] == "person"
    form = _finding(test_class=DestructiveClass.BRUTE_FORCE.value, title="Default credentials")
    assert retest_plans.why_not(form) == "" and retests.how(form) == ("plan", "")
    api = _finding(test_class=DestructiveClass.API_ACCESS_CONTROL.value, endpoint="/api/x/{id}")
    assert retest_plans.why_not(api) == ""


def test_the_titles_of_the_sign_in_tests_are_the_ones_they_file() -> None:
    """``signin_tests.files`` goes by how the module's titles begin: every
    title in its code is one of them."""
    import inspect
    import re

    source = inspect.getsource(signin_tests)
    titles = re.findall(r'title=\(?\s*f?"([^"]+)"', source)
    # (One title has a second wording, for a lead: after its ``else``.)
    titles += re.findall(r'else f"(Sign-in field [^"]+)"', source)
    assert len(titles) >= 8
    for title in titles:
        assert signin_tests.files(title.split("{")[0] + "x"), title
    assert not signin_tests.files("Default credentials accepted")


def test_a_run_aimed_at_one_place_claims_nothing_else() -> None:
    state = attacks.RunState()
    sql = DestructiveClass.ACTIVE_SQL_INJECTION
    assert state.claim(sql, ("GET", "/anything", "q"), 5) is True  # aimed at nothing
    state.aim = ("/item", "id")
    assert state.claim(sql, ("GET", "/item", "id"), 5) is True
    assert state.claim(sql, ("GET", "/item", "page"), 5) is False
    assert state.claim(sql, ("GET", "/search", "id"), 5) is False
    assert state.claim(sql, ("GET", "/item/", "PATH", "id"), 5, kind="places") is True
    state.aim = ("/api/orders/{id}", "")
    access = DestructiveClass.API_ACCESS_CONTROL
    assert state.claim(access, ("GET", "/api/orders/{id}"), 5) is True
    assert state.claim(access, ("/api/orders/{id}",), 5, "written by nobody") is True
    assert state.claim(access, ("GET", "/api/orders"), 5) is False
    # What was left alone is not said to have been attacked.
    assert set(state.done[sql.value]) == {("GET", "/anything", "q"), ("GET", "/item", "id")}
