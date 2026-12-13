"""The coverage matrix (app/methodology.py): the catalog holds together, a
target's status on a case is what its scans and findings say and no more, a
person's marks are theirs to make, and the report carries it."""

import hashlib
import io
import json
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from docx import Document as read_docx
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import methodology as m
from app.enums import (
    Confidence,
    DestructiveClass,
    FindingStatus,
    ProjectStatus,
    ScanStatus,
    Severity,
    TargetType,
    TestClass,
)
from app.findings_scope import could_reobserve
from app.main import create_app
from app.models import AuditLog, Finding, MethodologyMark, Project, Scan, Target, User
from app.rbac import Role
from app.reporting import html as html_r
from app.reporting import methodology_text as words
from app.reporting.dataset import build_dataset
from app.reporting.i18n import t
from app.scanning import input_tests, oracles, zap_rules
from tests.test_reports import _gen

# ── The catalog ──────────────────────────────────────────────────────────────


def test_the_catalog_is_the_guide_and_the_api_top_ten() -> None:
    ids = [i.id for i in m.catalog()]
    assert len(ids) == len(set(ids))
    wstg = [i for i in m.catalog() if i.framework == m.WSTG]
    # The guide's twelve categories and how many test cases each has (v4.2).
    per_area: dict[str, int] = {}
    for item in wstg:
        per_area[item.area] = per_area.get(item.area, 0) + 1
    assert per_area == {
        "INFO": 10,
        "CONF": 11,
        "IDNT": 5,
        "ATHN": 10,
        "ATHZ": 4,
        "SESS": 9,
        "INPV": 19,
        "ERRH": 2,
        "CRYP": 4,
        "BUSL": 9,
        "CLNT": 13,
        "APIT": 1,
    }
    # Numbered from 01 with no gap, as the guide numbers them.
    for area, count in per_area.items():
        assert [i.id for i in wstg if i.area == area] == [
            f"WSTG-{area}-{n:02d}" for n in range(1, count + 1)
        ]
    assert [i.id for i in m.catalog() if i.framework == m.API_TOP10] == [
        f"API{n}:2023" for n in range(1, 11)
    ]


def test_every_source_is_something_a_scan_does() -> None:
    checks = {t.value for t in TestClass}
    attacks = {d.value for d in DestructiveClass}
    for item in m.catalog():
        for s in item.sources:
            if s.kind == m.CHECK:
                assert s.key in checks, (item.id, s.key)
                assert s.key not in (TestClass.NUCLEI.value, TestClass.ZAP.value)
            elif s.kind == m.ENGINE and s.key == m.ZAP_ATTACK:
                # One rule of ZAP's attack: on the vetted list, and narrowed
                # to the weakness ZAP files it under.
                assert int(s.subtest) in {r.id for r in zap_rules.VETTED}, (item.id, s.subtest)
                assert s.cwes, item.id
            elif s.kind == m.ENGINE:
                assert s.key in (TestClass.NUCLEI.value, TestClass.ZAP.value)
            elif s.kind == m.MODEL:
                claims = {c.key: c.cwe for o in oracles.ORACLES for c in o.claims}
                assert s.cwes == (claims[s.key],), (item.id, s.key)
            elif s.kind == m.DESIGN:
                assert s.key in (m.PERMISSION, m.OWNERSHIP) and s.cwes, (item.id, s.key)
            elif s.kind == m.ATTACK:
                assert s.key in attacks, (item.id, s.key)
            elif s.kind == m.INPUT:
                known = s.key in input_tests.TESTS or s.key in input_tests.FORM_TESTS
                assert known, (item.id, s.key)
            else:
                assert (s.kind, s.key) == (m.CRAWL, "crawl")
            assert s.depth in (m.FULL, m.PARTLY)
            assert all(c.startswith("CWE-") for c in s.cwes)
            if s.subtest and s.key != m.ZAP_ATTACK:
                # A part of a class is one the table names.
                assert s.kind in (m.CHECK, m.ATTACK), (item.id, s.key)
                assert s.subtest in m.SUBTESTS[s.key], (item.id, s.key, s.subtest)


def test_everything_a_scan_does_is_named_by_a_case() -> None:
    """A check nobody listed tests nothing a report could say: a new check,
    class or input test has to be given its place here."""
    named = {(s.kind, s.key) for item in m.catalog() for s in item.sources}
    for tc in TestClass:
        if tc == TestClass.INPUT_VALIDATION:
            continue  # named test by test, below
        kind = m.ENGINE if tc in (TestClass.NUCLEI, TestClass.ZAP) else m.CHECK
        assert (kind, tc.value) in named, tc.value
    for dc in DestructiveClass:
        assert (m.ATTACK, dc.value) in named, dc.value
    for kind in (*input_tests.TESTS, *input_tests.FORM_TESTS):
        assert (m.INPUT, kind) in named, kind
    # …and so has a claim a model's request can make.
    for oracle in oracles.ORACLES:
        for claim in oracle.claims:
            assert (m.MODEL, claim.key) in named, claim.key
    # Every part the table names is some case's, and says what it asks.
    parts = {(s.key, s.subtest) for item in m.catalog() for s in item.sources if s.subtest}
    for key, row in m.SUBTESTS.items():
        for name, part in row.items():
            assert (key, name) in parts, (key, name)
            assert part.what.strip(), (key, name)


def test_every_case_is_titled_in_both_languages_and_says_what_is_left() -> None:
    for item in m.catalog():
        title = words.TITLES[item.id]
        assert title["en"].strip() and title["id"].strip(), item.id
        covered_in_full = any(s.depth == m.FULL for s in item.sources)
        left = words.LEFT.get(item.id)
        if not covered_in_full:
            # A case no scan covers in full says what a person still has to do.
            assert left and left["en"].strip() and left["id"].strip(), item.id
        if left:
            assert left["en"].strip() and left["id"].strip(), item.id
        assert item.area in words.AREAS
    assert set(words.TITLES) == set(m.by_id())
    assert set(words.LEFT) <= set(m.by_id())
    assert set(words.STATUS) == set(m.STATUSES)


def test_no_case_claims_a_weakness_half_the_catalog_could() -> None:
    for item in m.catalog():
        assert not {"CWE-20", "CWE-200", "CWE-0"} & set(item.cwes), item.id


def test_which_cases_a_target_is_held_to(make_target, db) -> None:
    target = make_target()
    assert len(m.items_for(target)) == 97
    assert len(m.items_for(target, has_functions=True)) == 107
    target.type = TargetType.API
    assert len(m.items_for(target)) == 107
    for kind in (TargetType.MOBILE_APP, TargetType.NETWORK_RANGE):
        target.type = kind
        assert m.items_for(target) == [] and not m.applies(target)


def test_what_it_takes_to_run_a_source_follows_the_planner() -> None:
    def of(case: str) -> list[str]:
        return [m.needs(s) for s in m.by_id()[case].sources]

    assert of("WSTG-INFO-02") == ["a scan at Passive intensity or above"]
    assert of("WSTG-INPV-17") == ["a scan at Active intensity or above"]
    assert "a scan at Thorough intensity" in of("WSTG-CONF-04")
    assert of("WSTG-INPV-12")[0] == "a scan with the destructive authorization"
    # A part of a class says what it takes for that part to run.
    assert "one-time code" in of("WSTG-ATHN-03")[1]
    assert "ZAP attacks" in of("WSTG-INPV-06")[0]
    assert "renders pages in a browser" in of("WSTG-CLNT-01")[0]
    assert "a model writes requests" in of("WSTG-INPV-18")[1]
    assert "design rules" in of("WSTG-IDNT-01")[0]
    assert "an approved plan of input tests" in of("WSTG-BUSL-01")
    assert of("WSTG-INFO-06") == ["a scan that crawls"]
    assert "callback listener" in of("WSTG-INPV-19")[0]


# ── Status: what the scans say ───────────────────────────────────────────────


def _scan(db, target, engines: dict, *, age: int = 0, **over) -> Scan:
    when = datetime.now(UTC) - timedelta(hours=age)
    fields = {
        "project_id": target.project_id,
        "target_id": target.id,
        "requested_by": db.scalars(select(User)).first().id,
        "status": ScanStatus.COMPLETED,
        "test_classes": [k for k in engines if k in {t.value for t in TestClass}],
        "engines": engines,
        "finished_at": when,
        "created_at": when,
    }
    scan = Scan(**{**fields, **over})
    db.add(scan)
    db.commit()
    return scan


def _finding(db, target, scan: Scan | None, **over) -> Finding:
    fields = {
        "project_id": target.project_id,
        "target_id": target.id,
        "fingerprint": hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
        "title": "Finding",
        "severity": Severity.MEDIUM,
        "confidence": Confidence.MEDIUM,
        "cwe": "CWE-79",
        "endpoint": "/",
        "param": "q",
        "engine": "baseline",
        "status": FindingStatus.OPEN,
        "test_class": "input_reflection",
        "last_seen_at": datetime.now(UTC),
        "last_scan_id": scan.id if scan else None,
        "first_scan_id": scan.id if scan else None,
    }
    f = Finding(**{**fields, **over})
    db.add(f)
    db.commit()
    return f


def _ok(**more) -> dict:
    return {"available": True, "complete": True, "detail": "", "findings": 0, **more}


def _rows(db, target) -> dict[str, dict]:
    db.expire_all()
    return {r["id"]: r for r in m.status_for(db, target)}


def test_a_target_nothing_was_run_on(db, make_target) -> None:
    target = make_target()
    rows = _rows(db, target)
    assert len(rows) == 97
    # A case with sources was not tested; one without is a person's.
    assert rows["WSTG-INFO-02"]["status"] == m.NOT_TESTED
    assert rows["WSTG-INFO-02"]["needs"] == ["a scan at Passive intensity or above"]
    assert rows["WSTG-INFO-01"]["status"] == m.PERSON
    assert rows["WSTG-INFO-01"]["left"].startswith("Search the engines")
    counts = m.summary(list(rows.values()))
    assert counts["total"] == 97
    assert counts[m.NOT_TESTED] + counts[m.PERSON] == 97


def test_a_check_that_ran_to_the_end_tests_its_case_and_only_as_far_as_it_covers(
    db, make_target
) -> None:
    target = make_target()
    scan = _scan(
        db,
        target,
        {
            "well_known_files": _ok(),
            "banner_disclosure": _ok(),
            "input_reflection": _ok(),
            "http_methods": _ok(),
            "crawl": {"complete": True, "pages": ["/"]},
        },
    )
    rows = _rows(db, target)
    # Covered in full by a check that ran clean.
    assert rows["WSTG-INFO-03"]["status"] == m.TESTED
    [source] = rows["WSTG-INFO-03"]["sources"]
    assert source["state"] == m.RAN and source["scan_id"] == str(scan.id)
    # A check that asks a sliver of its case covers part of it, however clean.
    assert rows["WSTG-INFO-02"]["status"] == m.PARTLY_TESTED
    assert rows["WSTG-CONF-06"]["status"] == m.PARTLY_TESTED
    # Reflected XSS: the check covers GET parameters, not every input — partly.
    assert rows["WSTG-INPV-01"]["status"] == m.PARTLY_TESTED
    # …and what is still needed for the sources that did not run is said.
    assert rows["WSTG-INPV-01"]["needs"][0] == "an approved plan of input tests"
    # SQL injection: the reflection check ran, the destructive class did not.
    assert rows["WSTG-INPV-05"]["status"] == m.PARTLY_TESTED
    assert "a scan with the destructive authorization" in rows["WSTG-INPV-05"]["needs"]
    assert rows["WSTG-INFO-06"]["status"] == m.PARTLY_TESTED
    # Nothing of this scan bears on a check it did not run.
    assert rows["WSTG-CLNT-07"]["status"] == m.NOT_TESTED


def test_a_run_cut_short_is_incomplete_never_tested(db, make_target) -> None:
    target = make_target()
    _scan(
        db,
        target,
        {
            # Did not finish.
            "banner_disclosure": {
                "available": True,
                "complete": False,
                "detail": "stopped — the request budget of 10 was reached",
            },
            # A Quick scan: it found something and dropped it under its floor.
            "http_methods": _ok(below_floor=1),
            # The crawl stopped at its page limit.
            "crawl": {"complete": True, "truncated": True},
        },
    )
    rows = _rows(db, target)
    assert rows["WSTG-INFO-02"]["status"] == m.INCOMPLETE
    assert "request budget" in rows["WSTG-INFO-02"]["sources"][0]["detail"]
    assert rows["WSTG-CONF-06"]["status"] == m.INCOMPLETE
    assert "severity floor" in rows["WSTG-CONF-06"]["sources"][0]["detail"]
    assert rows["WSTG-INFO-06"]["status"] == m.INCOMPLETE
    assert "page limit" in rows["WSTG-INFO-06"]["sources"][0]["detail"]


def test_each_source_is_read_from_the_newest_scan_that_ran_it_to_the_end(db, make_target) -> None:
    """A narrow later scan — a round of input tests, a Quick scan — says
    nothing of the checks it left out, and a later run that was cut short
    does not take back what an earlier one finished."""
    target = make_target()
    full = _scan(db, target, {"well_known_files": _ok(), "cors_misconfig": _ok()}, age=5)
    _scan(
        db,
        target,
        {"well_known_files": {"available": True, "complete": False, "detail": "stopped"}},
        age=1,
    )
    rows = _rows(db, target)
    assert rows["WSTG-INFO-03"]["status"] == m.TESTED
    assert rows["WSTG-INFO-03"]["sources"][0]["scan_id"] == str(full.id)
    assert rows["WSTG-CLNT-07"]["status"] == m.TESTED


def test_a_case_that_needs_a_session_is_not_tested_by_a_scan_without_one(db, make_target) -> None:
    target = make_target()
    _scan(db, target, {"page_content": _ok(authenticated=False)}, age=2)
    rows = _rows(db, target)
    # Signed-in pages kept by a cache: a scan that signed in nowhere saw none.
    assert rows["WSTG-ATHN-06"]["status"] == m.INCOMPLETE
    assert "no session" in rows["WSTG-ATHN-06"]["sources"][0]["detail"]
    # The same check's other cases need no session.
    assert rows["WSTG-SESS-05"]["status"] == m.PARTLY_TESTED
    _scan(db, target, {"page_content": _ok(authenticated=True, session_state="verified")})
    assert _rows(db, target)["WSTG-ATHN-06"]["status"] == m.TESTED


def test_a_destructive_class_counts_from_its_own_coverage_entry(db, make_target) -> None:
    target = make_target()
    plan = {"destructive_classes": ["active_sql_injection", "command_injection"]}
    _scan(
        db,
        target,
        {
            "active_sql_injection": _ok(asked={"/item": ["id"]}),
            "command_injection": {"available": True, "complete": False, "detail": "stopped"},
        },
        destructive=True,
        plan=plan,
    )
    rows = _rows(db, target)
    assert rows["WSTG-INPV-05"]["status"] == m.PARTLY_TESTED
    by_key = {s["key"]: s for s in rows["WSTG-INPV-05"]["sources"]}
    assert by_key["active_sql_injection"]["state"] == m.RAN
    assert rows["WSTG-INPV-12"]["status"] == m.INCOMPLETE


def test_a_destructive_run_from_before_coverage_entries_is_read_off_its_timeline(
    db, make_target
) -> None:
    target = make_target()
    _scan(
        db,
        target,
        {"security_headers": _ok()},
        destructive=True,
        plan={"destructive_classes": ["file_upload_abuse", "brute_force"]},
        timeline=[
            {"key": "file_upload_abuse", "kind": "destructive", "state": "done"},
            {"key": "brute_force", "kind": "destructive", "state": "stopped", "detail": "halted"},
        ],
    )
    rows = _rows(db, target)
    assert rows["WSTG-BUSL-08"]["status"] == m.PARTLY_TESTED
    assert rows["WSTG-ATHN-02"]["status"] == m.INCOMPLETE


def test_an_input_test_counts_when_it_was_sent_and_judged(db, make_target) -> None:
    target = make_target()
    plan = {
        "input_tests": {
            "forms": [
                {
                    "cases": [
                        {"key": "a", "name": "qty", "test": "below_min"},
                        {"key": "a", "name": "qty", "test": "above_max"},
                    ]
                }
            ]
        }
    }
    _scan(
        db,
        target,
        {"input_validation": _ok(asked={"/order qty": ["below_min"]})},
        plan=plan,
    )
    rows = _rows(db, target)
    by_key = {s["key"]: s for s in rows["WSTG-BUSL-01"]["sources"]}
    assert by_key["below_min"]["state"] == m.RAN
    # Planned and not judged: the run did not get to it.
    assert by_key["above_max"]["state"] == m.CUT_SHORT
    assert by_key["not_an_option"]["state"] == m.NOT_RUN
    assert rows["WSTG-BUSL-01"]["status"] == m.PARTLY_TESTED


def test_a_finding_makes_its_case_a_finding_whoever_filed_it(db, make_target) -> None:
    target = make_target()
    scan = _scan(db, target, {"input_reflection": _ok(findings=1), "cors_misconfig": _ok()})
    xss = _finding(db, target, scan, title="Unescaped reflection of parameter 'q'")
    rows = _rows(db, target)
    assert rows["WSTG-INPV-01"]["status"] == m.FINDING
    assert rows["WSTG-INPV-01"]["findings"] == [
        {
            "id": str(xss.id),
            "title": "Unescaped reflection of parameter 'q'",
            "severity": "medium",
            "status": "open",
        }
    ]
    # The same check's SQL-error finding would be another case's: this one is not.
    assert rows["WSTG-INPV-05"]["status"] == m.PARTLY_TESTED
    # A finding a person entered by hand, by its weakness alone.
    _finding(db, target, None, cwe="CWE-384", test_class="", is_manual=True, title="Fixation")
    assert _rows(db, target)["WSTG-SESS-03"]["status"] == m.FINDING
    # A weakness with no case of its own is nobody's.
    _finding(db, target, None, cwe="CWE-200", test_class="", is_manual=True)
    counts = m.summary(list(_rows(db, target).values()))
    assert counts[m.FINDING] == 3  # reflected XSS, HTML injection, session fixation


def test_a_finding_that_is_closed_or_no_longer_observed_is_not_the_cases(db, make_target) -> None:
    target = make_target()
    old = _scan(db, target, {"input_reflection": _ok(params=["q"])}, age=5)
    gone = _finding(db, target, old)
    assert _rows(db, target)["WSTG-INPV-01"]["status"] == m.FINDING
    # A later scan asked the same parameter again and no longer saw it.
    _scan(db, target, {"input_reflection": _ok(params=["q"])})
    assert _rows(db, target)["WSTG-INPV-01"]["status"] == m.PARTLY_TESTED
    gone.last_scan_id = None
    closed = _finding(db, target, None, is_manual=True, status=FindingStatus.FALSE_POSITIVE)
    db.commit()
    assert closed.status == FindingStatus.FALSE_POSITIVE
    assert _rows(db, target)["WSTG-INPV-01"]["status"] == m.PARTLY_TESTED


# ── A later scan can say an attack finding is gone ───────────────────────────


def _attack_scan(**over) -> SimpleNamespace:
    fields = {
        "test_classes": ["security_headers"],
        "destructive": True,
        "plan": {"destructive_classes": ["active_sql_injection", "brute_force"]},
        "engines": {
            "active_sql_injection": {
                "available": True,
                "complete": True,
                "asked": {"/item": ["id"], "/search": ["q", "sort"]},
            },
            "brute_force": {"available": True, "complete": True, "asked": {"/login": [""]}},
        },
        "severity_floor": Severity.INFO,
        "target": SimpleNamespace(base_url="http://t.example"),
    }
    return SimpleNamespace(**{**fields, **over})


def _attack_finding(**over) -> SimpleNamespace:
    fields = {
        "test_class": "active_sql_injection",
        "severity": Severity.CRITICAL,
        "engine_severity": None,
        "seen_authenticated": None,
        "endpoint": "/item",
        "param": "id",
    }
    return SimpleNamespace(**{**fields, **over})


def test_an_attack_finding_is_looked_for_again_where_the_class_attacked() -> None:
    scan = _attack_scan()
    assert could_reobserve(scan, _attack_finding())
    assert could_reobserve(scan, _attack_finding(endpoint="/search", param="sort"))
    # A parameter, or a place, this run did not attack was not asked about.
    assert not could_reobserve(scan, _attack_finding(param="name"))
    assert not could_reobserve(scan, _attack_finding(endpoint="/other"))
    # A class that takes a form as a whole: the place is what counts.
    login = _attack_finding(test_class="brute_force", endpoint="/login", param="admin")
    assert could_reobserve(scan, login)
    assert not could_reobserve(scan, _attack_finding(test_class="brute_force", endpoint="/admin"))


def test_an_attack_finding_is_not_checked_by_a_run_that_could_not_have_seen_it() -> None:
    f = _attack_finding()
    # No destructive authorization, or the class not in the plan.
    assert not could_reobserve(_attack_scan(destructive=False), f)
    assert not could_reobserve(_attack_scan(plan={"destructive_classes": ["brute_force"]}), f)
    # The class did not run to the end.
    cut = _attack_scan()
    cut.engines["active_sql_injection"]["complete"] = False
    assert not could_reobserve(cut, f)
    # A run from before the classes kept an entry says nothing of where it went.
    assert not could_reobserve(_attack_scan(engines={}), f)
    old = _attack_scan()
    del old.engines["active_sql_injection"]["asked"]
    assert not could_reobserve(old, f)
    # A check's finding is still read as it always was.
    assert not could_reobserve(_attack_scan(), _attack_finding(test_class="cors_misconfig"))


# ── Marks ────────────────────────────────────────────────────────────────────


def test_reading_the_matrix(client, make_user, login, make_target, db) -> None:
    target = make_target()
    _scan(db, target, {"well_known_files": _ok()})
    login(make_user(Role.CLIENT_VIEWER, organization_id=target.project.organization_id))
    # A client viewer reads findings and reports, not targets.
    assert client.get(f"/api/targets/{target.id}/methodology").status_code == 403
    client.post("/api/auth/logout")
    login(make_user(Role.DEVELOPER))
    r = client.get(f"/api/targets/{target.id}/methodology")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["applies"] is True and body["summary"]["total"] == 97
    assert body["frameworks"] == {"wstg": "OWASP Web Security Testing Guide v4.2"}
    assert body["summary"]["tested"] == 1
    assert client.get(f"/api/targets/{uuid.uuid4()}/methodology").status_code == 404


def test_a_person_marks_a_case_and_takes_the_mark_back(
    client, make_user, login, make_target, db
) -> None:
    target = make_target()
    tester = make_user(Role.TESTER)
    login(tester)
    url = f"/api/targets/{target.id}/methodology/WSTG-SESS-06"
    r = client.put(url, json={"status": "tested", "note": "  Session ends at logout.  "})
    assert r.status_code == 200, r.text
    row = next(i for i in r.json()["items"] if i["id"] == "WSTG-SESS-06")
    assert row["status"] == m.BY_HAND
    assert row["mark"]["note"] == "Session ends at logout."
    assert row["mark"]["marked_by_name"] == tester.name
    assert r.json()["summary"]["by_hand"] == 1
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "methodology.mark")).one()
    assert entry.details["item"] == "WSTG-SESS-06" and entry.details["status"] == "tested"
    assert entry.target_id == target.id

    # Marked again: replaced, not added to.
    r = client.put(url, json={"status": "not_applicable", "note": "No sign-in on this site."})
    row = next(i for i in r.json()["items"] if i["id"] == "WSTG-SESS-06")
    assert row["status"] == m.NOT_APPLICABLE
    assert db.scalars(select(MethodologyMark)).one().status == "not_applicable"

    r = client.delete(url)
    assert r.status_code == 200, r.text
    row = next(i for i in r.json()["items"] if i["id"] == "WSTG-SESS-06")
    # Back to what the scans say of it: none of this target's has tested it.
    assert row["status"] == m.NOT_TESTED and row["mark"] is None
    assert client.delete(url).status_code == 404
    assert db.scalars(select(AuditLog).where(AuditLog.action == "methodology.unmark")).one()


def test_a_mark_does_not_outrank_what_the_scans_say(
    client, make_user, login, make_target, db
) -> None:
    target = make_target()
    scan = _scan(db, target, {"well_known_files": _ok(), "input_reflection": _ok(findings=1)})
    _finding(db, target, scan)
    login(make_user(Role.TESTER))

    def mark(case: str, status: str) -> dict:
        r = client.put(f"/api/targets/{target.id}/methodology/{case}", json={"status": status})
        assert r.status_code == 200, r.text
        return next(i for i in r.json()["items"] if i["id"] == case)

    # A finding stands whatever a person recorded about its case.
    assert mark("WSTG-INPV-01", "not_applicable")["status"] == m.FINDING
    assert mark("WSTG-INPV-01", "tested")["status"] == m.FINDING
    # Tested in full by a scan stays "tested"; the mark is kept beside it.
    row = mark("WSTG-INFO-03", "tested")
    assert row["status"] == m.TESTED and row["mark"]["status"] == "tested"
    # Partly tested by a scan, and finished by hand.
    assert mark("WSTG-INPV-05", "tested")["status"] == m.BY_HAND


def test_who_may_mark_and_what(client, make_user, login, make_target, db) -> None:
    target = make_target()
    other = Target(
        project_id=target.project_id,
        type="web_app",
        label="Other",
        base_url="https://other.example.test",
        hostname="other.example.test",
        verification_token="x",
        created_by=target.created_by,
    )
    db.add(other)
    db.commit()
    foreign = _finding(db, other, None, is_manual=True, test_class="")
    own = _finding(db, target, None, is_manual=True, test_class="", cwe="CWE-613")
    base = f"/api/targets/{target.id}/methodology"

    # A developer triages findings; recording a test is a tester's.
    login(make_user(Role.DEVELOPER))
    assert client.put(f"{base}/WSTG-SESS-06", json={"status": "tested"}).status_code == 403
    client.post("/api/auth/logout")

    lead = make_user(Role.LEAD)
    login(lead)
    assert client.put(f"{base}/WSTG-NOPE-01", json={"status": "tested"}).status_code == 404
    assert client.put(f"{base}/WSTG-SESS-06", json={"status": "passed"}).status_code == 422
    assert (
        client.put(
            f"{base}/WSTG-SESS-06", json={"status": "tested", "note": "x" * 2001}
        ).status_code
        == 422
    )
    # The finding a mark names is one of this target's.
    r = client.put(f"{base}/WSTG-SESS-06", json={"status": "tested", "finding_id": str(foreign.id)})
    assert r.status_code == 422
    r = client.put(f"{base}/WSTG-SESS-06", json={"status": "tested", "finding_id": str(own.id)})
    assert r.status_code == 200, r.text
    row = next(i for i in r.json()["items"] if i["id"] == "WSTG-SESS-06")
    assert row["mark"]["finding_id"] == str(own.id)

    # A token reads the matrix; it does not sign for a test.
    token = client.post("/api/tokens", json={"name": "ci"}).json()["token"]
    pipeline = TestClient(create_app())
    pipeline.headers["Authorization"] = f"Bearer {token}"
    assert pipeline.get(base).status_code == 200
    assert pipeline.put(f"{base}/WSTG-SESS-07", json={"status": "tested"}).status_code == 403
    assert pipeline.delete(f"{base}/WSTG-SESS-06").status_code == 403

    # A closed project's coverage is frozen.
    project = db.get(Project, target.project_id)
    project.status = ProjectStatus.CLOSED
    db.commit()
    assert client.put(f"{base}/WSTG-SESS-07", json={"status": "tested"}).status_code == 409
    assert client.delete(f"{base}/WSTG-SESS-06").status_code == 409
    assert client.get(base).status_code == 200


def test_a_target_the_method_does_not_apply_to(client, make_user, login, make_target, db) -> None:
    target = make_target()
    target.type = TargetType.NETWORK_RANGE
    db.commit()
    login(make_user(Role.TESTER))
    r = client.get(f"/api/targets/{target.id}/methodology")
    assert r.status_code == 200
    assert r.json()["applies"] is False and r.json()["items"] == []
    r = client.put(f"/api/targets/{target.id}/methodology/WSTG-SESS-06", json={"status": "tested"})
    assert r.status_code == 404


def test_marks_go_with_their_target(client, make_user, login, make_target, db) -> None:
    target = make_target()
    finding = _finding(db, target, None, is_manual=True, test_class="")
    login(make_user(Role.ADMIN))
    r = client.put(
        f"/api/targets/{target.id}/methodology/WSTG-SESS-06",
        json={"status": "tested", "finding_id": str(finding.id)},
    )
    assert r.status_code == 200, r.text
    assert client.delete(f"/api/targets/{target.id}").status_code in (200, 204)
    db.expire_all()
    assert db.scalars(select(MethodologyMark)).all() == []


# ── The report ───────────────────────────────────────────────────────────────


def test_the_report_carries_the_matrix(client, make_user, login, make_target, db) -> None:
    target = make_target()
    lead = make_user(Role.LEAD)
    scan = _scan(
        db,
        target,
        {
            "banner_disclosure": _ok(),
            "well_known_files": _ok(),
            "input_reflection": _ok(findings=1),
        },
    )
    _finding(db, target, scan, title="Unescaped reflection of parameter 'q'")
    db.add(
        MethodologyMark(
            project_id=target.project_id,
            target_id=target.id,
            item_id="WSTG-SESS-06",
            status="tested",
            note="Session ends at logout.",
            marked_by=lead.id,
        )
    )
    db.commit()
    db.expire_all()
    project = db.get(Project, target.project_id)

    data = build_dataset(db, project, "en", lead)
    [matrix] = data["methodology"]
    assert matrix["hostname"] == target.hostname and matrix["summary"]["total"] == 97
    rows = {r["id"]: r for r in matrix["items"]}
    assert rows["WSTG-INFO-02"]["tested_by"] == ["banner_disclosure"]
    # The report's own reference of the finding behind a case.
    # (Reported without certainty and looked at by nobody: a lead, cited as one.)
    assert rows["WSTG-INPV-01"]["refs"] == ["LEAD-001"]
    assert rows["WSTG-SESS-06"]["mark"]["by"] == lead.name
    json.dumps(data)  # the machine-readable report is this dataset

    page = html_r.render_html(data, "technical", "en")
    assert "Test coverage" in page and "WSTG-INPV-01" in page
    assert "Scan: banner disclosure" in page
    assert f"By hand: {lead.name}" in page and "Session ends at logout." in page
    assert "Findings: LEAD-001" in page
    assert "For a person: Search the engines" in page
    # The executive report is not where the matrix goes.
    assert "WSTG-INPV-01" not in html_r.render_html(data, "executive", "en")

    localized = build_dataset(db, project, "id", lead)
    page = html_r.render_html(localized, "technical", "id")
    assert "Cakupan pengujian" in page and "Diuji, tidak ada temuan" in page
    assert "Cross-site scripting terpantul" in page

    login(lead)
    r = _gen(client, project.id, "technical", "docx")
    assert r.status_code == 201, r.text
    docx = client.get(f"/api/reports/{r.json()['id']}/download").content
    text = "\n".join(
        cell.text
        for table in read_docx(io.BytesIO(docx)).tables
        for row in table.rows
        for cell in row.cells
    )
    assert "WSTG-INPV-01" in text and "Tested by hand" in text and "Session ends at logout." in text
    r = _gen(client, project.id, "technical", "json")
    assert r.status_code == 201, r.text
    machine = json.loads(client.get(f"/api/reports/{r.json()['id']}/download").content)
    assert machine["methodology"][0]["summary"]["total"] == 97


def test_a_report_of_targets_the_method_does_not_apply_to_has_no_matrix(
    make_user, make_target, db
) -> None:
    target = make_target()
    target.type = TargetType.MOBILE_APP
    db.commit()
    lead = make_user(Role.LEAD)
    data = build_dataset(db, db.get(Project, target.project_id), "en", lead)
    assert data["methodology"] == []
    assert "Test coverage" not in html_r.render_html(data, "technical", "en")


def test_the_report_says_non_destructive_only_of_scans_that_were(
    make_user, make_target, db
) -> None:
    target = make_target()
    lead = make_user(Role.LEAD)
    _scan(db, target, {"banner_disclosure": _ok()}, started_at=datetime.now(UTC))
    db.expire_all()
    project = db.get(Project, target.project_id)
    data = build_dataset(db, project, "en", lead)
    assert data["coverage"]["destructive"] is False
    assert "non-destructive testing" in html_r.render_html(data, "technical", "en")

    # Planned with the authorization and never started: nothing was sent.
    _scan(db, target, {}, destructive=True, status=ScanStatus.AWAITING_APPROVAL)
    assert build_dataset(db, project, "en", lead)["coverage"]["destructive"] is False

    _scan(db, target, {"brute_force": _ok()}, destructive=True, started_at=datetime.now(UTC))
    data = build_dataset(db, project, "en", lead)
    assert data["coverage"]["destructive"] is True
    page = html_r.render_html(data, "technical", "en")
    assert "non-destructive testing" not in page
    assert "Tests that change state on a target" in page
    assert t("id", "method.text_destructive").startswith("Penilaian dilakukan dengan RiftScope")
