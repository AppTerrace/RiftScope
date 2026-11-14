"""Where separate parts of a scan meet: what a scan hands its engines, what a
Nuclei run records about the templates it did not have, what a scan files once
for a whole site, what its audit entry counts, when a retest is refused, and
what a plan drafted by the AI planner carries."""

# ruff: noqa: F811  (``site``, imported below, is a fixture the tests name)

import uuid
from types import SimpleNamespace

from sqlalchemy import select

from app.enums import ProjectStatus, ScanEngine, ScanStatus, Severity, TestClass
from app.findings_scope import could_reobserve
from app.models import Finding, Scan, User
from app.rbac import Role
from app.scanning import plan_basis, runner
from tests.test_review_store import (  # noqa: F401  (``site`` is a fixture)
    _audit,
    _raw,
    _remember,
    _rows,
    _scan,
    _store,
    _target,
    site,
)

PAGE = "<html><body>{body}</body></html>"


def test_a_scan_files_once_what_every_page_of_the_site_shows(
    client, make_user, login, make_project, db, site
) -> None:
    """Three pages with the same missing headers and the same banner are one
    set of findings, under the first page — not three."""
    site.pages["/"] = (
        200,
        {"Server": "Apache/2.4.49 (Unix)"},
        PAGE.format(body='<a href="/about">a</a> <a href="/contact">c</a>'),
    )
    for path in ("/about", "/contact"):
        site.pages[path] = (200, {"Server": "Apache/2.4.49 (Unix)"}, PAGE.format(body=path))
    target = _target(db, make_project, site.port)
    login(make_user(Role.ADMIN))

    done = _scan(client, target.id, checks=["security_headers", "banner_disclosure"], crawl=True)

    assert done["status"] == "completed", done
    assert {"/about", "/contact"} <= {h.split("?")[0] for h in site.hits}  # they were read
    rows = [
        f for f in _rows(db, target) if f.test_class in ("security_headers", "banner_disclosure")
    ]
    assert rows
    assert {f.endpoint for f in rows} == {"/"}


def test_a_page_that_differs_from_the_first_is_still_filed_in_a_scan(
    client, make_user, login, make_project, db, site
) -> None:
    site.pages["/"] = (
        200,
        {"X-Frame-Options": "DENY"},
        PAGE.format(body='<a href="/about">a</a>'),
    )
    site.pages["/about"] = (200, {}, PAGE.format(body="about"))
    target = _target(db, make_project, site.port)
    login(make_user(Role.ADMIN))

    done = _scan(client, target.id, checks=["security_headers"], crawl=True)

    assert done["status"] == "completed", done
    framing = [f for f in _rows(db, target) if f.param == "x-frame-options"]
    assert [f.endpoint for f in framing] == ["/about"]


def test_the_engines_are_given_the_plans_timeout_floor_and_session(
    client, make_user, login, make_project, db, site, monkeypatch
) -> None:
    seen: dict = {}

    def fake(*args, **kwargs):
        seen.update(kwargs)
        return [], {}

    monkeypatch.setattr(runner, "_run_engines", fake)
    target = _target(db, make_project, site.port)
    login(make_user(Role.ADMIN))

    done = _scan(client, target.id, intensity="passive", profile="quick")

    assert done["status"] == "completed", done
    scan = db.get(Scan, uuid.UUID(done["id"]))
    assert seen["request_timeout"] == scan.plan["timeout_seconds"]
    assert seen["severity_floor"] == Severity(scan.severity_floor) == Severity.HIGH
    assert seen["auth"] is None  # this target has no credentials
    assert isinstance(seen["results"], dict)


def _nuclei_finding(target, template: str) -> None:
    _store(
        target,
        _raw(
            title=f"Nuclei: {template}",
            endpoint="/",
            param=template,
            cwe="CWE-200",
            engine=ScanEngine.NUCLEI,
            test_class=TestClass.NUCLEI.value,
        ),
    )


def test_a_nuclei_run_records_the_templates_of_earlier_findings_it_did_not_have(
    db, make_project, site
) -> None:
    target = _target(db, make_project, site.port)
    _nuclei_finding(target, "kept-template:matcher")
    _nuclei_finding(target, "gone-template")
    scan = SimpleNamespace(target_id=target.id)

    ran = SimpleNamespace(available=True, template_ids=("kept-template", "another"))
    assert runner._absent_templates(db, scan, {"nuclei": ran}) == ["gone-template"]
    # An engine that was not there says nothing about its templates: the
    # coverage entry already reads as not run.
    missing = SimpleNamespace(available=False, template_ids=())
    assert runner._absent_templates(db, scan, {"nuclei": missing}) == []
    assert runner._absent_templates(db, scan, {}) == []

    # And what is recorded is what "no longer observed" is decided on.
    entry = {"available": True, "complete": True, "absent_templates": ["gone-template"]}
    done = SimpleNamespace(
        test_classes=["nuclei"],
        engines={"nuclei": entry},
        severity_floor=Severity.INFO,
        plan={},
        status=ScanStatus.COMPLETED,
    )
    by_param = {f.param: f for f in _rows(db, target)}
    assert could_reobserve(done, by_param["gone-template"]) is False
    assert could_reobserve(done, by_param["kept-template:matcher"]) is True


def test_the_audit_entry_of_a_finished_scan_counts_what_rules_suppressed(
    client, make_user, login, make_project, db, site
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    first = _target(db, make_project, site.port, project)
    second = _target(db, make_project, site.port, project, host="127.0.0.1")
    login(make_user(Role.ADMIN))
    assert _scan(client, first.id, intensity="passive")["status"] == "completed"
    header = next(f for f in _rows(db, first) if f.param == "x-frame-options")
    assert _remember(client, header.id, scope="project").status_code == 201

    done = _scan(client, second.id, intensity="passive")

    assert done["status"] == "completed", done
    entries = [e for e in _audit(db, "scan.executed") if e.entity_id == done["id"]]
    assert len(entries) == 1
    assert entries[0].details["findings_suppressed"] == 1


def test_a_retest_is_refused_at_once_while_a_scan_runs_on_its_target(
    client, make_user, login, make_project, db, site
) -> None:
    target = _target(db, make_project, site.port)
    _store(target, _raw())
    finding = _rows(db, target)[0]
    running = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=db.scalars(select(User)).first().id,
        status=ScanStatus.RUNNING,
        profile="full",
        intensity="passive",
        severity_floor=Severity.INFO,
        test_classes=["security_headers"],
        plan={},
    )
    db.add(running)
    db.commit()
    login(make_user(Role.ADMIN))

    r = client.post(f"/api/findings/{finding.id}/retest")

    assert r.status_code == 409, r.text
    assert "scan is running" in r.text.lower()
    db.expire_all()
    # The finding never went to "retest" and back.
    assert db.get(Finding, finding.id).status == finding.status


def test_a_plan_the_ai_planner_drafts_carries_what_it_was_made_from(
    client, make_user, login, make_target, db
) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    p = c.post("/api/ai/proposals", json={"agent": "planner", "subject_id": str(target.id)}).json()
    a = c.post(f"/api/ai/proposals/{p['id']}/approve").json()
    assert a["status"] == "applied", a

    scan = db.query(Scan).filter(Scan.target_id == target.id).one()
    assert scan.plan.get(plan_basis.KEY), "the plan has no fingerprint to compare at approval"


def test_a_link_left_alone_because_it_changes_something_is_not_a_lost_request() -> None:
    """The client declines a link such as /cart/delete by design. A check that
    met one has not been refused anything: it is complete."""
    from app.scanning.transport import ACTION_LINK_SKIPPED, RequestRecord

    declined = RequestRecord("http://t/cart/delete", "GET", False, None, [ACTION_LINK_SKIPPED])
    answered = RequestRecord("http://t/", "GET", True, 200)
    assert runner._unseen([answered, declined]) == ""
    lost = RequestRecord("http://t/x", "GET", False, None, ["outside the authorization window"])
    assert "refused" in runner._unseen([answered, lost])
