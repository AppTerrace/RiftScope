"""The "Signal" tracker workbook: what the XLSX export looks like and holds.

Pure unit tests over hand-made datasets; no database.
"""

from __future__ import annotations

import csv
import io
import uuid

import pytest
from openpyxl import load_workbook
from openpyxl.formatting.rule import DataBar

from app.reporting import tracker
from app.reporting.theme import (
    INK,
    LIME,
    PRIORITY,
    SEV_ORDER,
    SEVERITY,
    STATUS,
    STATUS_GROUP_OF,
    STATUS_ORDER,
    hex_argb,
)

_KEYS = [key for _, key in tracker._COLS]


def _col(key: str) -> int:
    return _KEYS.index(key) + 1


def _finding(**over) -> dict:
    base = {
        "id": str(uuid.uuid4()),
        "title": "Ordinary finding",
        "severity": "medium",
        "priority": "p3",
        "status": "open",
        "cvss4_score": 5.5,
        "cwe": "CWE-79",
        "cve": "",
        "owasp_category": "A03:2021",
        "target_hostname": "api.example.test",
        "endpoint": "/search",
        "assignee": "Tess Tester",
        "confidence": "high",
    }
    return {**base, **over}


def _full_dataset() -> dict:
    """What ``build_dataset`` hands the renderer, cut down to what it reads."""
    findings = [
        _finding(title="SQL injection", severity="critical", priority="p1", cvss4_score=9.3),
        _finding(title="Auth bypass", severity="critical", priority="p1", status="in_progress"),
        _finding(title="Stored XSS", severity="high", priority="p2", cvss4_score=8.4),
        _finding(title="Old nginx", severity="high", priority="p2", status="closed"),
        _finding(title="Missing CSP", severity="medium", priority="p3", status="risk_accepted"),
        _finding(title="Banner", severity="info", priority=None, status="false_positive"),
    ]
    return {
        "meta": {"generated_at": "2026-11-11T08:30:00+00:00", "generated_by": "=R. Wijaya"},
        "project": {
            "name": "+Q4 External Assessment",
            "organization": "=Lumera Retail Group",
            "window_start": "2026-11-02T00:00:00+00:00",
            "window_end": "2026-11-16T00:00:00+00:00",
        },
        "stats": {
            "total": 6,
            "open": 3,
            "by_severity": {"critical": 2, "high": 2, "medium": 1, "low": 0, "info": 1},
            "open_by_severity": {"critical": 2, "high": 1, "medium": 0, "low": 0, "info": 0},
            "by_status_group": {
                "open": 2,
                "in_remediation": 1,
                "resolved": 1,
                "risk_accepted": 1,
                "false_positive": 1,
            },
            "by_priority": {"p1": 2, "p2": 2, "p3": 1, "p4": 0},
            "risk_rating": "critical",
        },
        "findings": findings,
    }


def _load(dataset: dict, lang: str = "en"):
    return load_workbook(io.BytesIO(tracker.xlsx_bytes(dataset, lang)))


def _fill(cell) -> str:
    return cell.fill.fgColor.rgb


def _column_values(ws, col: int, first: int, last: int) -> list:
    return [ws.cell(row=r, column=col).value for r in range(first, last + 1)]


def _find_row(ws, col: int, text: str) -> int:
    for row in range(1, ws.max_row + 1):
        if ws.cell(row=row, column=col).value == text:
            return row
    raise AssertionError(f"{text!r} not in column {col}")


# ── Findings sheet ───────────────────────────────────────────────────────────


def test_header_row_is_styled_frozen_and_filtered() -> None:
    wb = _load({"findings": [_finding(), _finding()]})
    ws = wb.active
    assert wb.sheetnames == ["Findings"] and ws.title == "Findings"
    assert [c.value for c in ws[1]] == [
        "ID",
        "Title",
        "Severity",
        "Priority",
        "Status",
        "CVSS 4.0",
        "CWE",
        "CVE",
        "OWASP",
        "Target",
        "Endpoint",
        "Assignee",
        "Confidence",
        "Compliance",
        # After the columns a reader may take by position (D4a, D4b).
        "CVSS 4.0 vector",
        "Other CVSS: version",
        "Other CVSS: score",
        "Other CVSS: vector",
    ]
    for c in ws[1]:
        assert c.fill.fill_type == "solid" and _fill(c) == hex_argb(INK)
        assert c.font.bold and c.font.color.rgb == "FFFFFFFF"
        assert c.font.name == "Calibri" and c.font.size == 10
        assert c.border.bottom.style == "medium"
        assert c.border.bottom.color.rgb == hex_argb(LIME)
    assert ws.row_dimensions[1].height > ws.sheet_format.defaultRowHeight
    assert ws.freeze_panes == "A2"
    assert ws.auto_filter.ref == "A1:R3"
    assert ws.print_title_rows == "$1:$1"


def test_both_sheets_print_landscape_one_page_wide() -> None:
    wb = _load(_full_dataset())
    for ws in wb.worksheets:
        assert ws.page_setup.orientation == "landscape"
        assert ws.sheet_properties.pageSetUpPr.fitToPage
        assert ws.page_setup.fitToWidth == 1 and ws.page_setup.fitToHeight == 0
        assert not ws.merged_cells.ranges  # nothing that gets in the way of a filter


@pytest.mark.parametrize("severity", SEV_ORDER)
def test_severity_cell_carries_the_theme_fill_and_its_label(severity: str) -> None:
    ws = _load({"findings": [_finding(severity=severity)]}).active
    c = ws.cell(row=2, column=_col("severity"))
    fill, text = SEVERITY[severity]
    assert c.fill.fill_type == "solid" and _fill(c) == hex_argb(fill)
    assert c.font.color.rgb == hex_argb(text) and c.font.bold
    assert c.alignment.horizontal == "center"
    assert c.value == tracker.sev_label("en", severity)  # never colour alone


def test_priority_and_status_cells_use_the_theme() -> None:
    statuses = ["open", "in_progress", "closed", "risk_accepted"]
    findings = [_finding(priority=p, status=s) for p, s in zip(PRIORITY, statuses, strict=True)]
    findings.append(_finding(priority=None, status="false_positive"))
    assert {STATUS_GROUP_OF[f["status"]] for f in findings} == set(STATUS)  # every group
    ws = _load({"findings": findings}).active
    for row, f in enumerate(findings, start=2):
        prio = ws.cell(row=row, column=_col("priority"))
        status = ws.cell(row=row, column=_col("status"))
        if f["priority"]:
            fill, text = PRIORITY[f["priority"]]
            assert _fill(prio) == hex_argb(fill) and prio.font.color.rgb == hex_argb(text)
            assert prio.value == f["priority"].upper() and prio.font.bold
            assert prio.alignment.horizontal == "center"
        else:
            assert prio.fill.fill_type is None and not prio.value
        tint = STATUS[STATUS_GROUP_OF[f["status"]]][2]
        assert _fill(status) == hex_argb(tint)
        assert status.font.color.rgb == hex_argb(INK)  # text stays dark on the tint
    # P1 is the brand pair: lime on near-black.
    p1 = ws.cell(row=2, column=_col("priority"))
    assert (_fill(p1), p1.font.color.rgb) == (hex_argb(INK), hex_argb(LIME))


def test_fonts_alignment_and_row_height() -> None:
    long_title = "A finding whose title is long enough that it has to wrap " * 3
    ws = _load({"findings": [_finding(), _finding(title=long_title)]}).active
    for key in ("id", "cwe", "cve", "target_hostname", "endpoint"):
        assert ws.cell(row=2, column=_col(key)).font.name == "Consolas", key
    for key in ("title", "assignee", "confidence", "status"):
        c = ws.cell(row=2, column=_col(key))
        assert (c.font.name, c.font.size) == ("Calibri", 10), key
    for key in ("title", "owasp_category"):
        assert ws.cell(row=2, column=_col(key)).alignment.wrap_text, key
    assert not ws.cell(row=2, column=_col("endpoint")).alignment.wrap_text
    assert ws.cell(row=2, column=_col("cvss4_score")).alignment.horizontal == "right"
    assert all(c.alignment.vertical == "center" and c.border.bottom.style == "thin" for c in ws[2])
    # Two lines of title fit by default; a longer title gets a taller row.
    assert ws.row_dimensions[2].height >= 26
    assert ws.row_dimensions[3].height > ws.row_dimensions[2].height
    assert ws.column_dimensions["B"].width > ws.column_dimensions["A"].width


def test_the_tracker_carries_both_vectors_and_the_version_of_the_other_rating() -> None:
    """D4a, D4b: the 4.0 vector behind the score, and the rating beside it
    with the CVSS version it is in: a tester's 3.1, an engine's 3.0, a 2.0
    vector an import gave. Never a version for a rating that is not there."""
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
    v31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    v30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    v2 = "AV:N/AC:L/Au:N/C:P/I:P/A:P"
    findings = [
        _finding(cvss4_vector=v4, cvss3_score=9.1, cvss3_vector=v31, cvss3_version="3.1"),
        _finding(cvss4_vector=v4, cvss3_score=6.1, cvss3_vector=v30, cvss3_version="3.0"),
        _finding(cvss4_vector=v4, cvss3_score=7.5, cvss3_vector=v2, cvss3_version="2.0"),
        # A dataset from before the version was carried: read from the vector.
        _finding(cvss4_vector=v4, cvss3_score=6.1, cvss3_vector=v30, cvss3_by_person=False),
        _finding(cvss4_vector="", cvss3_score=0.0, cvss3_vector="", cvss3_version=""),
        _finding(),
    ]
    want = [
        (v4, "3.1", "9.1", v31),
        (v4, "3.0", "6.1", v30),
        (v4, "2.0", "7.5", v2),
        (v4, "3.0", "6.1", v30),
        ("", "", "", ""),
        ("", "", "", ""),
    ]
    text = tracker.csv_bytes({"findings": findings}, "en").decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0][-4:] == [
        "CVSS 4.0 vector",
        "Other CVSS: version",
        "Other CVSS: score",
        "Other CVSS: vector",
    ]
    assert [tuple(r[-4:]) for r in rows[1:]] == want
    head = tracker.csv_bytes({"findings": []}, "id").decode("utf-8-sig").splitlines()[0]
    assert head.split(",")[-4:] == [
        "Vektor CVSS 4.0",
        "CVSS lain: versi",
        "CVSS lain: skor",
        "CVSS lain: vektor",
    ]
    ws = _load({"findings": findings}).active
    keys = ("cvss4_vector", "cvss3_version", "cvss3_score", "cvss3_vector")
    got = [tuple(ws.cell(row=r, column=_col(k)).value or "" for k in keys) for r in range(2, 8)]
    assert got == want
    # Vectors in the fixed-width face, the score to the right; all text cells.
    assert ws.cell(row=2, column=_col("cvss4_vector")).font.name == "Consolas"
    assert ws.cell(row=2, column=_col("cvss3_vector")).font.name == "Consolas"
    assert ws.cell(row=2, column=_col("cvss3_score")).alignment.horizontal == "right"
    assert ws.cell(row=1, column=_col("cvss3_score")).alignment.horizontal == "right"
    assert ws.cell(row=2, column=_col("cvss3_score")).data_type == "s"
    assert len(tracker._WIDTHS) == len(tracker._COLS)


def test_cvss_stays_text_and_gets_a_banded_tint() -> None:
    findings = [_finding(cvss4_score=9.3), _finding(cvss4_score=0.0), _finding(cvss4_score=10.0)]
    ws = _load({"findings": findings}).active
    col = _col("cvss4_score")
    assert _column_values(ws, col, 2, 4) == ["9.3", None, "10.0"]
    assert ws.cell(row=2, column=col).data_type == "s"
    rules = {str(cf.sqref): cf.rules for cf in ws.conditional_formatting}
    cvss_rules = rules["F2:F4"]
    assert [r.type for r in cvss_rules] == ["expression"] * 5  # four bands, then banding
    assert all("$F2" in r.formula[0] for r in cvss_rules[:4])
    assert all(r.stopIfTrue for r in cvss_rules[:4])
    assert cvss_rules[0].dxf.fill.bgColor.rgb == hex_argb(LIME)  # 9.0 and above
    # Row banding leaves the columns whose fill carries meaning alone.
    banded = next(sqref for sqref in rules if sqref != "F2:F4")
    assert not {"C2:C4", "D2:D4", "E2:E4"} & set(banded.split())


_FORMULAS = ["=cmd()", "+1+1", "-2+3", "@SUM(1+1)", '=HYPERLINK("http://x.test","y")']


def test_cells_are_strings_and_a_formula_title_is_not_a_formula() -> None:
    findings = [
        _finding(title=f, endpoint=f, assignee=f, cwe=f, target_hostname=f) for f in _FORMULAS
    ]
    ws = _load({"findings": findings}).active
    assert ws.max_row == len(_FORMULAS) + 1
    for row in ws.iter_rows():
        for c in row:
            assert c.data_type != "f"
            if c.value is not None:
                assert c.data_type == "s" and isinstance(c.value, str)
                assert c.number_format == "@"  # stays text if edited in Excel
    assert _column_values(ws, _col("title"), 2, len(_FORMULAS) + 1) == _FORMULAS
    assert _column_values(ws, _col("endpoint"), 2, len(_FORMULAS) + 1) == _FORMULAS


def test_empty_and_findings_only_datasets_work() -> None:
    wb = _load({"findings": []})
    assert wb.sheetnames == ["Findings"]
    ws = wb.active
    assert ws.max_row == 1 and ws.cell(row=1, column=2).value == "Title"
    assert ws.freeze_panes == "A2" and ws.auto_filter.ref == "A1:R1"
    assert not list(ws.conditional_formatting)

    wb = _load({"findings": [_finding(title="Only a finding")]})
    assert wb.sheetnames == ["Findings"]  # no statistics, so no Summary
    assert wb.active.cell(row=2, column=2).value == "Only a finding"


def test_odd_values_never_raise() -> None:
    odd = _finding(severity="unknown", status="mystery", priority="p9", cvss4_score=0, title="")
    ws = _load({"findings": [odd]}).active
    for key in ("severity", "status", "priority"):
        assert ws.cell(row=2, column=_col(key)).fill.fill_type is None
    # Statistics without the rest of the dataset, and with gaps in them.
    wb = _load({"findings": [], "stats": {"by_severity": {"high": 1}}})
    assert wb.sheetnames == ["Findings", "Summary"]
    assert _load({"findings": [], "stats": {"total": 0}}).sheetnames == ["Findings", "Summary"]


# ── Summary sheet ────────────────────────────────────────────────────────────


def test_summary_sheet_has_the_dataset_counts() -> None:
    data = _full_dataset()
    wb = _load(data)
    assert wb.sheetnames == ["Findings", "Summary"]
    assert wb.active.title == "Findings"  # the findings stay the sheet that opens
    ws = wb["Summary"]
    stats = data["stats"]

    # Title band.
    assert ws["A1"].value == "RiftScope · Findings Tracker"
    assert _fill(ws["A1"]) == hex_argb(INK) and ws["A1"].font.bold
    assert ws["A1"].font.color.rgb == "FFFFFFFF"
    assert ws["A2"].border.bottom.color.rgb == hex_argb(LIME)

    # Facts.
    facts = {
        ws.cell(row=r, column=c).value: ws.cell(row=r, column=c + 1).value
        for r in (3, 4)
        for c in (1, 5)
    }
    assert facts == {
        "Assessment window": "02 Nov 2026 – 16 Nov 2026",
        "Generated": "11 Nov 2026 · =R. Wijaya",
        "Overall risk": "Critical",
        "Classification": "CONFIDENTIAL",
    }

    # By severity: label on its fill, total, open.
    head = _find_row(ws, 1, "Severity")
    assert [ws.cell(row=head, column=c).value for c in (1, 2, 3)] == ["Severity", "Total", "Open"]
    assert _fill(ws.cell(row=head, column=1)) == hex_argb(INK)
    for row, sev in enumerate(SEV_ORDER, start=head + 1):
        label = ws.cell(row=row, column=1)
        assert label.value == tracker.sev_label("en", sev)
        assert _fill(label) == hex_argb(SEVERITY[sev][0])
        assert ws.cell(row=row, column=2).value == stats["by_severity"][sev]
        assert ws.cell(row=row, column=3).value == stats["open_by_severity"][sev]
        assert ws.cell(row=row, column=2).data_type == "n"
    total = head + len(SEV_ORDER) + 1
    assert [ws.cell(row=total, column=c).value for c in (1, 2, 3)] == ["Total", 6, 3]

    # A lime data bar on the open column.
    bars = [
        (str(cf.sqref), rule.dataBar)
        for cf in ws.conditional_formatting
        for rule in cf.rules
        if rule.type == "dataBar"
    ]
    assert len(bars) == 1
    sqref, bar = bars[0]
    assert sqref == f"C{head + 1}:C{total - 1}"
    assert isinstance(bar, DataBar) and bar.color.rgb == hex_argb(LIME)

    # By status group: label on its tint, count.
    assert [ws.cell(row=head, column=c).value for c in (5, 6)] == ["Status", "Findings"]
    for row, group in enumerate(STATUS_ORDER, start=head + 1):
        label = ws.cell(row=row, column=5)
        assert label.value == tracker.t("en", f"group.{group}")
        assert _fill(label) == hex_argb(STATUS[group][2])
        assert ws.cell(row=row, column=6).value == stats["by_status_group"][group]
    assert ws.cell(row=head + len(STATUS_ORDER) + 1, column=6).value == 6

    # By priority: badge, count, fix window.
    assert [ws.cell(row=head, column=c).value for c in (8, 9, 10)] == [
        "Priority",
        "Findings",
        "Fix by",
    ]
    for row, prio in enumerate(PRIORITY, start=head + 1):
        badge = ws.cell(row=row, column=8)
        assert badge.value == prio.upper() and _fill(badge) == hex_argb(PRIORITY[prio][0])
        assert ws.cell(row=row, column=9).value == stats["by_priority"][prio]
    assert ws.cell(row=head + 1, column=10).value == "7 days"
    assert ws.cell(row=head + len(PRIORITY) + 1, column=9).value == 5

    assert ws.column_dimensions["A"].width > ws.column_dimensions["D"].width


def test_summary_names_from_people_cannot_become_formulas() -> None:
    ws = _load(_full_dataset())["Summary"]
    assert ws["A2"].value == "=Lumera Retail Group — +Q4 External Assessment"
    for row in ws.iter_rows():
        for c in row:
            assert c.data_type != "f"
            if isinstance(c.value, str):
                assert c.data_type == "s"
    # A project name that is itself a formula, with nothing in front of it.
    data = _full_dataset()
    data["project"] = {"name": "=cmd()"}
    data["meta"] = {"generated_by": "@SUM(1+1)"}
    ws = _load(data)["Summary"]
    assert ws["A2"].value == "=cmd()" and ws["A2"].data_type == "s"
    generated = ws.cell(row=3, column=6)
    assert generated.value == "@SUM(1+1)" and generated.data_type == "s"


def test_summary_without_priority_counts_skips_that_table() -> None:
    data = _full_dataset()
    del data["stats"]["by_priority"]
    ws = _load(data)["Summary"]
    assert all(ws.cell(row=r, column=8).value is None for r in range(1, ws.max_row + 1))
    assert _find_row(ws, 5, "Status")  # the other tables are still there


def test_bahasa_renders() -> None:
    wb = _load(_full_dataset(), "id")
    assert wb.sheetnames == ["Findings", "Summary"]  # sheet names do not change with language
    ws = wb.active
    assert [c.value for c in ws[1]][:5] == ["ID", "Judul", "Keparahan", "Prioritas", "Status"]
    assert ws.cell(row=2, column=_col("severity")).value == "Kritis"
    assert ws.cell(row=3, column=_col("status")).value == "Sedang dikerjakan"
    assert _fill(ws.cell(row=2, column=_col("severity"))) == hex_argb(SEVERITY["critical"][0])

    summary = wb["Summary"]
    assert summary["A1"].value == "RiftScope · Pelacak Temuan"
    labels = {summary.cell(row=r, column=c).value for r in (3, 4) for c in (1, 5)}
    assert labels == {"Jendela penilaian", "Dibuat", "Risiko keseluruhan", "Klasifikasi"}
    assert summary.cell(row=4, column=2).value == "Kritis"
    assert summary.cell(row=4, column=6).value == "RAHASIA"
    head = _find_row(summary, 1, "Keparahan")
    assert summary.cell(row=head + 1, column=1).value == "Kritis"
    assert summary.cell(row=head + 1, column=5).value == "Terbuka"
    assert summary.cell(row=head + 1, column=10).value == "7 hari"
    # No label fell through untranslated (a missing key renders as the key).
    texts = [c.value for row in summary.iter_rows() for c in row if isinstance(c.value, str)]
    assert not [x for x in texts if x.startswith(("tracker.", "col.", "group.", "due.", "rating."))]


def test_csv_and_jira_are_untouched_by_the_workbook_styling() -> None:
    data = _full_dataset()
    for f in data["findings"]:
        f.update(description="d", param="", cvss4_vector="CVSS:4.0/x", resolution=None)
    rows = tracker.csv_bytes(data, "en").decode("utf-8-sig").splitlines()
    assert rows[0].split(",")[:3] == ["ID", "Title", "Severity"]
    assert len(rows) == len(data["findings"]) + 1
    assert b'"issues"' in tracker.jira_bytes(data)
