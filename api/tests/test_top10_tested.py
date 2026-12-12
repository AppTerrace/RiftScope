"""A row of the Top 10 table says how far its category was tested (matrix
row TR4).

A table that only counts findings shows the same empty row for a category
that was tested and found sound and for one nobody looked at. What is held
here:

- which test cases bear on a category is read from data that was there: a
  case names its weaknesses, the list names the weaknesses of each category;
- a row with nothing filed says tested, tested in part, not tested, for a
  person, or that no case looks for it, counted per case and target;
- both report formats print it, in both languages, and a report with no
  target the method applies to says nothing of testing.
"""

from __future__ import annotations

import io

import pytest
from docx import Document as read_docx

from app import methodology as m
from app import top10
from app.enums import Confidence, Severity, TargetType
from app.models import MethodologyMark, Project, User
from app.rbac import Role
from app.reporting import dataset as ds
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from app.reporting.i18n import t, top10_tested
from tests.test_ai import _finding
from tests.test_methodology import _ok, _scan
from tests.test_reports import _gen


def _table(db, target, lang: str = "en") -> dict:
    db.expire_all()
    project = db.get(Project, target.project_id)
    return build_dataset(db, project, lang, db.query(User).first())["owasp_top10"]


def _rows(table: dict) -> dict[str, dict]:
    return {row["code"]: row for row in table["rows"]}


# ── which cases bear on which category ───────────────────────────────────────


@pytest.mark.parametrize("edition", ["2021", "2025"])
def test_a_case_is_of_the_category_the_list_puts_its_weakness_in(edition: str) -> None:
    of = m.cases_of_top10(edition)
    assert list(of) == list(top10.categories(edition))
    for code, cases in of.items():
        assert len(set(cases)) == len(cases), code
        for case in cases:
            item = m.by_id()[case]
            assert code in {top10.from_cwe(cwe, edition) for cwe in m.weaknesses(item)}, case
    # And the other way: no case with a weakness of the category is left out.
    for item in m.catalog():
        for cwe in m.weaknesses(item):
            code = top10.from_cwe(cwe, edition)
            if code:
                assert item.id in of[code], (item.id, cwe)
    injection = "A03:2021" if edition == "2021" else "A05:2025"
    assert "WSTG-INPV-05" in of[injection]
    # A case that names no weakness is of no category.
    assert m.weaknesses(m.by_id()["WSTG-INFO-01"]) == ()
    assert all("WSTG-INFO-01" not in cases for cases in of.values())


def test_the_weaknesses_of_a_case_are_its_own_and_those_of_its_sources() -> None:
    assert m.weaknesses(m.by_id()["WSTG-INPV-05"])[0] == "CWE-89"
    for item in m.catalog():
        named = m.weaknesses(item)
        assert len(set(named)) == len(named), item.id
        assert set(item.cwes) <= set(named), item.id


# ── what a row says ──────────────────────────────────────────────────────────


def test_the_state_of_a_row_by_its_findings_and_its_cases() -> None:
    def cases(**counts: int) -> dict:
        base = {"tested": 0, "partly": 0, "not_tested": 0, "person": 0, "total": 0}
        return {**base, **counts}

    assert ds._top10_state(2, cases(total=5, not_tested=5)) == ds.T10_FINDINGS
    assert ds._top10_state(0, cases()) == ds.T10_NO_CASE
    assert ds._top10_state(0, cases(total=3, tested=3)) == ds.T10_TESTED
    assert ds._top10_state(0, cases(total=3, tested=2, person=1)) == ds.T10_PARTLY
    assert ds._top10_state(0, cases(total=3, partly=1, not_tested=2)) == ds.T10_PARTLY
    assert ds._top10_state(0, cases(total=3, not_tested=2, person=1)) == ds.T10_NOT_TESTED
    assert ds._top10_state(0, cases(total=2, person=2)) == ds.T10_PERSON


def test_a_target_nothing_was_run_on_has_no_category_that_reads_as_tested(
    db, make_user, make_target
) -> None:
    make_user(Role.LEAD)
    target = make_target(ready=True)
    table = _table(db, target)
    assert table["tested"] is True and table["filed"] == 0
    rows = _rows(table)
    of = m.cases_of_top10("2021")
    for code, row in rows.items():
        assert row["testing"] in (ds.T10_NOT_TESTED, ds.T10_PERSON, ds.T10_NO_CASE), code
        assert row["cases"]["tested"] == row["cases"]["partly"] == 0
        # A web application is not read against the cases of the API list.
        assert row["cases"]["total"] == len([c for c in of[code] if c.startswith("WSTG-")])
    # No case of the method looks for a weakness of these two.
    assert rows["A06:2021"]["testing"] == rows["A09:2021"]["testing"] == ds.T10_NO_CASE
    assert rows["A03:2021"]["testing"] == ds.T10_NOT_TESTED
    # The table is printed though nothing is filed: every row says so.
    page = html_r.render_html(
        build_dataset(db, db.get(Project, target.project_id), "en", db.query(User).first()),
        "technical",
        "en",
    )
    assert "Findings by OWASP Top 10:2021" in page
    assert t("en", "top10.tested_text")[:40] in page
    assert "Not tested" in page and "No test case" in page
    assert "Tested, nothing found" not in page


def test_a_scan_a_mark_and_a_finding_each_move_their_row(db, make_user, make_target) -> None:
    make_user(Role.LEAD)
    target = make_target(ready=True)
    _scan(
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
    before = _rows(_table(db, target))
    # The reflection check covers part of the injection cases.
    assert before["A03:2021"]["testing"] == ds.T10_PARTLY
    assert before["A03:2021"]["cases"]["partly"] >= 1 and before["A03:2021"]["total"] == 0
    # Nothing that ran looks for a forged server-side request.
    assert before["A10:2021"]["testing"] == ds.T10_NOT_TESTED
    assert before["A10:2021"]["cases"] == {
        "tested": 0,
        "partly": 0,
        "not_tested": 1,
        "person": 0,
        "total": 1,
    }

    # A person records testing the one case of the category by hand.
    db.add(
        MethodologyMark(
            project_id=target.project_id,
            target_id=target.id,
            item_id="WSTG-INPV-19",
            status=m.MARK_TESTED,
            note="Tried every address parameter against the listener.",
        )
    )
    db.commit()
    after = _rows(_table(db, target))
    assert after["A10:2021"]["testing"] == ds.T10_TESTED
    assert top10_tested(after["A10:2021"], "en") == (
        "Tested, nothing found",
        "Test cases: 1 tested, 0 in part, 0 not tested",
    )

    # Recorded as not applicable here: the case is not counted for the target.
    mark = db.query(MethodologyMark).one()
    mark.status = m.MARK_NOT_APPLICABLE
    db.commit()
    gone = _rows(_table(db, target))
    assert gone["A10:2021"]["cases"]["total"] == 0
    assert gone["A10:2021"]["testing"] == ds.T10_NO_CASE

    # A finding filed under a category: the row says so, whatever its cases.
    _finding(db, target, severity=Severity.HIGH, confidence=Confidence.HIGH)
    found = _rows(_table(db, target))
    assert found["A03:2021"]["total"] == 1 and found["A03:2021"]["testing"] == ds.T10_FINDINGS
    assert top10_tested(found["A03:2021"], "en")[0] == "Findings filed"


def test_a_report_with_no_target_the_method_applies_to_says_nothing_of_testing(
    db, make_user, make_target
) -> None:
    make_user(Role.LEAD)
    target = make_target(ready=True)
    target.type = TargetType.NETWORK_RANGE
    db.commit()
    assert not m.applies(target)
    table = _table(db, target)
    assert table["tested"] is False
    assert all("testing" not in row and "cases" not in row for row in table["rows"])
    data = build_dataset(db, db.get(Project, target.project_id), "en", db.query(User).first())
    assert "Findings by OWASP Top 10" not in html_r.render_html(data, "technical", "en")


# ── both formats, both languages ─────────────────────────────────────────────


@pytest.mark.parametrize("lang", ["en", "id"])
def test_both_formats_print_how_far_each_category_was_tested(
    client, make_user, login, make_target, db, lang
) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    _scan(db, target, {"input_reflection": _ok(), "crawl": {"complete": True, "pages": ["/"]}})
    _finding(db, target, title="Verbose error page", cwe="CWE-209", confidence=Confidence.HIGH)
    db.expire_all()
    project = db.get(Project, target.project_id)
    data = build_dataset(db, project, lang, db.query(User).first())
    rows = _rows(data["owasp_top10"])
    page = html_r.render_html(data, "technical", lang)
    assert html_r._e(t(lang, "top10.tested")) in page
    assert html_r._e(t(lang, "top10.tested_text"))[:60] in page
    for row in rows.values():
        state, counted = top10_tested(row, lang)
        assert html_r._e(state) in page, row["code"]
        if counted:
            assert html_r._e(counted) in page, row["code"]
    # The executive report is not where the table goes.
    assert t(lang, "top10.tested_text")[:40] not in html_r.render_html(data, "executive", lang)

    r = _gen(c, project.id, "technical", "docx", lang=lang)
    assert r.status_code == 201, r.text
    docx = read_docx(io.BytesIO(c.get(f"/api/reports/{r.json()['id']}/download").content))
    text = "\n".join(p.text for p in docx.paragraphs) + "\n".join(
        cell.text for table in docx.tables for row in table.rows for cell in row.cells
    )
    assert t(lang, "top10.tested_text")[:60] in text
    for state in {top10_tested(row, lang)[0] for row in rows.values()}:
        assert state in text, state
