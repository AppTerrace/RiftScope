"""Where the two editions of the Top 10 do not say the same of one finding,
the finding says why (matrix row TR3).

A lower account that creates an administrator is filed by the check as
broken access control (A01:2021). Its weakness, CWE-269, is under insecure
design in OWASP's own lists, so 2025 shows A06:2025 and not A01:2025. Both
are right by what each rests on, and a reader who sees the two side by side
is owed the reason. What is held here:

- the two reasons editions differ, each said where it applies and only there;
- a finding's mapping rows, the API and both report formats carry the reason,
  in the report's language.
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from docx import Document as read_docx

from app import mappings, top10
from app.enums import Confidence
from app.models import Project, User
from app.rbac import Role
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from app.reporting.i18n import t
from tests.test_ai import _finding
from tests.test_reports import _gen

SNAPSHOT = Path(__file__).parent / "fixtures" / "standards_snapshot.json"


def _said(cwe: str, stored: str, lang: str = "en") -> dict[str, str]:
    return top10.explain(top10.derived(cwe, stored), cwe, lang)


def test_a_category_filed_against_the_lists_own_is_explained_in_both_editions() -> None:
    said = _said("CWE-269", "A01:2021")
    assert said["2021"] == (
        "Filed under A01:2021, by the check or by a person. OWASP's 2021 list itself puts "
        "CWE-269 in A04:2021, and a later edition follows the weakness, not this category."
    )
    assert said["2025"] == (
        "A01:2021 is carried on as A01:2025 in the 2025 list, but that list puts CWE-269 in "
        "A06:2025: the weakness decides."
    )
    # Missing authentication, filed as access control: the same two reasons.
    said = _said("CWE-306", "A01:2021")
    assert "puts CWE-306 in A07:2021" in said["2021"] and "in A07:2025" in said["2025"]
    # In the report's language.
    said = _said("CWE-269", "A01:2021", "id")
    assert said["2021"].startswith("Dicatat pada A01:2021")
    assert "kelemahannya yang menentukan" in said["2025"]


@pytest.mark.parametrize(
    ("cwe", "stored"),
    [
        ("CWE-89", "A03:2021"),  # injection in both
        ("CWE-79", ""),  # by its weakness in both
        ("CWE-918", "A10:2021"),  # folded into access control, as the table carries it
        ("CWE-99999", "A05:2021"),  # on no list: carried on
        ("", "A01:2021"),  # no weakness to read
        ("CWE-89", ""),
    ],
)
def test_editions_that_agree_carry_no_explanation(cwe: str, stored: str) -> None:
    assert _said(cwe, stored) == {}


def test_a_weakness_owasp_moved_is_explained_and_no_other() -> None:
    """Over every weakness any list or class names, filed by weakness alone:
    2025 is explained exactly where its category is not the one that carries
    the 2021 category on."""
    weaknesses = json.loads(SNAPSHOT.read_text(encoding="utf-8"))["top10"]["by_weakness"]
    _, carried = top10.continues("2025")
    moved = 0
    for cwe in weaknesses:
        filed = top10.derived(cwe, "")
        said = top10.explain(filed, cwe)
        assert "2021" not in said, cwe  # nothing was filed against the list
        if "2021" not in filed or "2025" not in filed:
            assert said == {}, cwe
            continue
        before, now = filed["2021"][0], filed["2025"][0]
        differs = filed["2025"][1] == top10.BY_CWE and carried[before] != now
        assert ("2025" in said) is differs, cwe
        if differs:
            moved += 1
            assert before in said["2025"] and now in said["2025"] and cwe in said["2025"]
    # OWASP did move weaknesses between the editions (CWE-209 into the new
    # tenth category, for one).
    assert moved > 0
    assert "A10:2025" in _said("CWE-209", "")["2025"]


def test_what_a_migration_worked_out_is_not_called_filed() -> None:
    filed = {"2021": ("A01:2021", "migration", ""), "2025": ("A01:2025", "migration", "")}
    assert top10.explain(filed, "CWE-269") == {}


# ── on a finding ─────────────────────────────────────────────────────────────


def _odd(db, target):
    """A lower account created an administrator: filed as access control."""
    f = _finding(db, target, title="A member can create an administrator", cwe="CWE-269")
    f.owasp_category = "A01:2021"
    f.confidence = Confidence.HIGH
    db.commit()
    return f


def test_the_mapping_rows_carry_the_reason_issued_or_not(
    client, make_user, login, make_target, db
) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    odd, plain = _odd(db, target), _finding(db, target)
    # Never issued: worked out when shown.
    rows = {
        m["version"]: m
        for m in mappings.listed([], odd, api=False)
        if m["standard"] == "owasp_top10"
    }
    assert rows["2021"]["origin"] == mappings.COMPUTED
    assert "puts CWE-269 in A04:2021" in rows["2021"]["note"]
    assert "the weakness decides" in rows["2025"]["note"]
    # Issued: the stored category is on record as filed, and says so.
    mappings.issue(db, odd, api=False)
    mappings.issue(db, plain, api=False)
    db.commit()
    shown = c.get(f"/api/findings/{odd.id}").json()["mappings"]
    by = {m["version"]: m for m in shown if m["standard"] == "owasp_top10"}
    assert by["2021"]["origin"] == "filed" and "puts CWE-269 in A04:2021" in by["2021"]["note"]
    assert by["2025"]["item"] == "A06:2025" and "carried on as A01:2025" in by["2025"]["note"]
    # A technique or a control is no edition of the Top 10: no note.
    assert all(not m.get("note") for m in shown if m["standard"] != "owasp_top10")
    agrees = c.get(f"/api/findings/{plain.id}").json()["mappings"]
    assert all(not m.get("note") for m in agrees)


@pytest.mark.parametrize("lang", ["en", "id"])
def test_both_report_formats_say_why_the_editions_differ(
    client, make_user, login, make_target, db, lang
) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    odd, plain = _odd(db, target), _finding(db, target, confidence=Confidence.HIGH)
    db.expire_all()
    project = db.get(Project, target.project_id)
    data = build_dataset(db, project, lang, db.query(User).first())
    by = {f["title"]: f for f in data["findings"]}
    note = by[odd.title]["owasp_note"]
    assert note == " ".join(
        top10.explain(top10.derived("CWE-269", "A01:2021"), "CWE-269", lang).values()
    )
    assert by[plain.title]["owasp_note"] == ""
    page = html_r.render_html(data, "technical", lang)
    assert page.count(html_r._e(t(lang, "fld.owasp_note"))) == 1
    assert html_r._e(note) in page

    r = _gen(c, project.id, "technical", "docx", lang=lang)
    assert r.status_code == 201, r.text
    docx = read_docx(io.BytesIO(c.get(f"/api/reports/{r.json()['id']}/download").content))
    text = "\n".join(p.text for p in docx.paragraphs) + "\n".join(
        cell.text for table in docx.tables for row in table.rows for cell in row.cells
    )
    assert t(lang, "fld.owasp_note") in text and note in text
