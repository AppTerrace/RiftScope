"""Tracker exports from the single-source dataset: CSV, XLSX and a Jira
bulk-import JSON. All describe the same stored findings."""

from __future__ import annotations

import csv
import io
import json
import textwrap
from datetime import datetime
from functools import cache
from typing import Any

from openpyxl import Workbook
from openpyxl.formatting.rule import DataBarRule, FormulaRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.properties import PageSetupProperties

from app.reporting.i18n import cvss3_version, sev_label, status_label, t
from app.reporting.textsafe import clean, defuse_formula
from app.reporting.theme import (
    DARK_LINE,
    INK,
    LIME,
    LINE,
    LINE_2,
    MUTED,
    PAPER,
    PRIORITY,
    SEV_ORDER,
    SEVERITY,
    STATUS,
    STATUS_GROUP_OF,
    STATUS_ORDER,
    TEXT,
    hex_argb,
)

_COLS = [
    ("col.id", "id"),
    ("col.title", "title"),
    ("col.severity", "severity"),
    ("col.priority", "priority"),
    ("col.status", "status"),
    ("col.cvss", "cvss4_score"),
    ("col.cwe", "cwe"),
    ("col.cve", "cve"),
    ("col.owasp", "owasp_category"),
    ("col.target", "target_hostname"),
    ("col.endpoint", "endpoint"),
    ("col.assignee", "assignee"),
    ("col.confidence", "confidence"),
    ("col.compliance", "compliance_text"),
    # Added after the columns a reader may already take by position: the 4.0
    # vector behind the score, and the other rating with its version.
    ("col.cvss4_vector", "cvss4_vector"),
    ("col.cvss3_version", "cvss3_version"),
    ("col.cvss3_score", "cvss3_score"),
    ("col.cvss3_vector", "cvss3_vector"),
]

# RiftScope priority -> Jira priority name.
_JIRA_PRIORITY = {"p1": "Highest", "p2": "High", "p3": "Medium", "p4": "Low", None: "Medium"}


def _cell(f: dict, key: str, lang: str) -> str:
    if key == "severity":
        return sev_label(lang, f["severity"])
    if key == "status":
        return status_label(lang, f["status"])
    if key == "priority":
        return (f["priority"] or "").upper()
    if key == "cvss4_score":
        return f"{f['cvss4_score']:.1f}" if f["cvss4_score"] else ""
    if key == "cvss3_score":
        return f"{f['cvss3_score']:.1f}" if f.get("cvss3_score") else ""
    if key == "cvss3_version":
        # Said only where there is such a rating.
        return cvss3_version(f) if f.get("cvss3_score") or f.get("cvss3_vector") else ""
    val = f.get(key)
    return "" if val is None else clean(str(val))


def _header_cols(lang: str) -> list[str]:
    return [t(lang, label) for label, _ in _COLS]


def csv_bytes(dataset: dict, lang: str) -> bytes:
    """CSV has no cell types, so a value that a spreadsheet would run as a
    formula is prefixed with an apostrophe to keep it text."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(_header_cols(lang))
    for f in dataset["findings"]:
        w.writerow([defuse_formula(_cell(f, key, lang)) for _, key in _COLS])
    return buf.getvalue().encode("utf-8-sig")  # BOM so Excel reads UTF-8


# ── XLSX: the "Signal" workbook ──────────────────────────────────────────────
# Plain cell formats only (fills, fonts, borders, number formats, conditional
# formatting), so the file stays an ordinary workbook people can sort, filter
# and import.

_SANS = "Calibri"  # a workbook cannot embed the brand typeface
_MONO = "Consolas"
_MONO_KEYS = {"id", "cwe", "cve", "target_hostname", "endpoint", "cvss4_vector", "cvss3_vector"}
_RIGHT_KEYS = {"cvss4_score", "cvss3_score"}
_WRAP_KEYS = {"title", "owasp_category", "compliance_text"}
_BADGE_KEYS = {"severity", "priority"}
_WIDTHS = [14, 46, 14, 11, 18, 11, 11, 16, 24, 24, 28, 18, 12, 36, 62, 11, 11, 46]
_LINE_PT = 13.0  # one line of Calibri 10
_TEXT_FORMAT = "@"
# Old Excel shows a Text-format cell longer than this as "####".
_TEXT_FORMAT_MAX = 255
# CVSS 4.0 rating bands by the score's whole part (9.0+, 7.0+, 4.0+, the rest),
# strongest first, each with how much lime its cell is tinted with.
_CVSS_BANDS = [(9, 1.0), (7, 0.7), (4, 0.4), (0, 0.18)]


# Style objects are shared between cells, never changed after they are made.
@cache
def _fill(colour: str) -> PatternFill:
    return PatternFill("solid", start_color=hex_argb(colour), end_color=hex_argb(colour))


@cache
def _font(colour: str = TEXT, *, bold: bool = False, mono: bool = False, size: float = 10) -> Font:
    return Font(name=_MONO if mono else _SANS, size=size, bold=bold, color=hex_argb(colour))


def _side(colour: str, style: str = "thin") -> Side:
    return Side(style=style, color=hex_argb(colour))


@cache
def _align(horizontal: str = "left", *, wrap: bool = False) -> Alignment:
    # A right-aligned value is indented so it does not touch the next column.
    indent = 1 if horizontal == "right" else 0
    return Alignment(horizontal=horizontal, vertical="center", wrap_text=wrap, indent=indent)


def _tint(colour: str, amount: float) -> str:
    """``colour`` mixed into white: 0 is white, 1 is the colour itself."""
    rgb = (int(colour[i : i + 2], 16) for i in (1, 3, 5))
    return "#" + "".join(f"{round(255 + (v - 255) * amount):02x}" for v in rgb)


_GRID = Border(*(_side(LINE_2),) * 4)  # left, right, top, bottom
_HEADER_BORDER = Border(left=_side(DARK_LINE), right=_side(DARK_LINE), bottom=_side(LIME, "medium"))
_BAND_FILL = _fill(PAPER)


def _put(ws: Any, row: int, col: int, text: str) -> Any:
    """Write text into a cell so that it can never run as a formula.

    Left to itself openpyxl stores a value starting with "=" as a formula, so
    every text cell is typed as a string explicitly. The Text number format
    keeps it text if someone later edits the cell in Excel."""
    c = ws.cell(row=row, column=col)
    c.value = clean(text)
    c.data_type = "s"
    if len(c.value) <= _TEXT_FORMAT_MAX:
        c.number_format = _TEXT_FORMAT
    return c


def _put_number(ws: Any, row: int, col: int, value: object) -> Any:
    """A count computed by RiftScope (never user text), as a real number."""
    c = ws.cell(row=row, column=col)
    c.value = int(value) if isinstance(value, (int, float)) else 0
    c.number_format = "0"
    return c


def _header_row(ws: Any, row: int, first_col: int, labels: list[str], right: set[int]) -> None:
    """A table header: near-black, white bold text, lime rule beneath.
    ``right`` holds the (0-based) positions that are right-aligned."""
    for i, label in enumerate(labels):
        c = _put(ws, row, first_col + i, label)
        c.fill = _fill(INK)
        c.font = _font("#ffffff", bold=True)
        c.border = _HEADER_BORDER
        c.alignment = _align("right" if i in right else "left", wrap=True)


def _print_setup(ws: Any, lang: str) -> None:
    """Landscape A4, one page wide, as many pages tall as the rows need."""
    ws.page_setup.orientation = "landscape"
    ws.page_setup.paperSize = ws.PAPERSIZE_A4
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.sheet_properties.pageSetUpPr = PageSetupProperties(fitToPage=True)
    ws.page_margins.left = ws.page_margins.right = 0.4
    ws.page_margins.top = 0.5
    ws.page_margins.bottom = 0.75  # leaves the footer line clear of the last row
    ws.print_options.horizontalCentered = True
    # "&" starts a control code in a header/footer; "&P / &N" is page x of y.
    ws.oddFooter.left.text = t(lang, "common.footer").replace("&", "&&")
    ws.oddFooter.right.text = t(lang, "title.tracker").replace("&", "&&") + " · &P / &N"
    ws.oddFooter.left.size = ws.oddFooter.right.size = 8


def _lines(text: str, width: int) -> int:
    """Roughly how many lines ``text`` takes when wrapped in a column."""
    return sum(len(textwrap.wrap(part, width)) or 1 for part in text.split("\n"))


def _fmt_date(iso: object) -> str:
    if not iso:
        return ""
    try:
        return datetime.fromisoformat(str(iso)).strftime("%d %b %Y")
    except ValueError:
        return str(iso)


def _style_finding_cell(c: Any, key: str, f: dict) -> None:
    mono = key in _MONO_KEYS
    colour, bold, horizontal = TEXT, key in ("id", "title"), "left"
    fill: str | None = None
    if key == "severity" and f.get("severity") in SEVERITY:
        fill, colour = SEVERITY[f["severity"]]
    elif key == "priority" and f.get("priority") in PRIORITY:
        fill, colour = PRIORITY[f["priority"]]
    elif key == "status":
        group = STATUS_GROUP_OF.get(f.get("status") or "")
        if group in STATUS:
            fill = STATUS[group][2]  # the light tint; the text stays dark
    if key in _BADGE_KEYS:
        bold, horizontal = True, "center"
    elif key in _RIGHT_KEYS:
        horizontal = "right"
    if fill:
        c.fill = _fill(fill)
    c.font = _font(colour, bold=bold, mono=mono, size=9 if mono else 10)
    c.border = _GRID
    c.alignment = _align(horizontal, wrap=key in _WRAP_KEYS)


def _findings_sheet(ws: Any, findings: list[dict], lang: str) -> None:
    ws.title = "Findings"
    ws.sheet_properties.tabColor = hex_argb(LIME)

    right = {i for i, (_, key) in enumerate(_COLS) if key in _RIGHT_KEYS}
    _header_row(ws, 1, 1, _header_cols(lang), right=right)
    ws.row_dimensions[1].height = 26

    keys = [key for _, key in _COLS]
    title_w, owasp_w = _WIDTHS[keys.index("title")], _WIDTHS[keys.index("owasp_category")]
    compliance_w = _WIDTHS[keys.index("compliance_text")]
    for row, f in enumerate(findings, start=2):
        values = {key: _cell(f, key, lang) for key in keys}
        for col, key in enumerate(keys, start=1):
            _style_finding_cell(_put(ws, row, col, values[key]), key, f)
        # Room for two lines of title; more (up to six) when the text needs it.
        lines = max(
            _lines(values["title"], title_w),
            _lines(values["owasp_category"], owasp_w),
            _lines(values["compliance_text"], compliance_w),
        )
        ws.row_dimensions[row].height = min(max(lines, 2), 6) * _LINE_PT + 4

    for i, width in enumerate(_WIDTHS, start=1):
        ws.column_dimensions[get_column_letter(i)].width = width
    last_col = get_column_letter(len(keys))
    last_row = len(findings) + 1
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{last_col}{last_row}"
    ws.print_title_rows = "1:1"
    _print_setup(ws, lang)
    if not findings:
        return

    # CVSS 4.0 stays a text cell, which a data bar ignores, so its magnitude is
    # shown as a tint by rating band. The band is read from the digits before
    # the point, which works whatever decimal separator the reader's Excel uses.
    cvss = get_column_letter(keys.index("cvss4_score") + 1)
    cvss_range = f"{cvss}2:{cvss}{last_row}"
    for floor, amount in _CVSS_BANDS:
        ws.conditional_formatting.add(
            cvss_range,
            FormulaRule(
                formula=[f'IFERROR(VALUE(LEFT(${cvss}2,FIND(".",${cvss}2)-1))>={floor},FALSE)'],
                fill=_fill(_tint(LIME, amount)),
                stopIfTrue=True,
            ),
        )
    # Banding is by row position, so it stays striped after a sort. It skips
    # the severity, priority and status columns, whose fills carry meaning.
    plain = [
        get_column_letter(i)
        for i, key in enumerate(keys, start=1)
        if key not in ("severity", "priority", "status", "cvss4_score")
    ]
    for cells in (cvss_range, " ".join(f"{letter}2:{letter}{last_row}" for letter in plain)):
        ws.conditional_formatting.add(
            cells, FormulaRule(formula=["MOD(ROW(),2)=1"], fill=_BAND_FILL)
        )


def _count(stats: dict, key: str, name: str) -> int:
    value = (stats.get(key) or {}).get(name, 0)
    return int(value) if isinstance(value, (int, float)) else 0


def _summary_sheet(ws: Any, dataset: dict, lang: str) -> None:
    """Facts about the report and three small count tables. The counts are
    RiftScope's own numbers; names that people typed go through ``_put``."""
    stats = dataset.get("stats") or {}
    project = dataset.get("project") or {}
    meta = dataset.get("meta") or {}
    ws.sheet_properties.tabColor = hex_argb(INK)
    ws.sheet_view.showGridLines = False
    last = 10  # columns A..J
    for i, width in enumerate([24, 11, 18, 3, 24, 11, 3, 11, 11, 16], start=1):
        ws.column_dimensions[get_column_letter(i)].width = width

    # Title band. The cells beside the text are empty, so it runs across them.
    for col in range(1, last + 1):
        ws.cell(row=1, column=col).fill = _fill(INK)
        under = ws.cell(row=2, column=col)
        under.fill = _fill(INK)
        under.border = Border(bottom=_side(LIME, "medium"))
    # Headed with the testing firm's name where one is set; the product's
    # otherwise, as before: a tracker is an export of the tool, not a letter.
    firm = str((dataset.get("identity") or {}).get("firm_name") or "")
    title = _put(ws, 1, 1, f"{firm or 'RiftScope'} · " + t(lang, "title.tracker"))
    title.font = _font("#ffffff", bold=True, size=14)
    title.alignment = _align()
    names = [str(project.get(k)) for k in ("organization", "name") if project.get(k)]
    subtitle = _put(ws, 2, 1, " — ".join(names))
    subtitle.font = _font(LIME)
    subtitle.alignment = _align()
    ws.row_dimensions[1].height = 28
    ws.row_dimensions[2].height = 20

    # Facts.
    window = [d for d in (_fmt_date(project.get(k)) for k in ("window_start", "window_end")) if d]
    generated = [x for x in (_fmt_date(meta.get("generated_at")), meta.get("generated_by")) if x]
    rating = stats.get("risk_rating")
    if rating in SEVERITY:
        rating_text = sev_label(lang, rating)
    else:
        rating_text = t(lang, f"rating.{rating}") if rating else ""
    facts = [
        (3, 1, "common.window", " – ".join(window)),
        (3, 5, "common.generated", " · ".join(str(x) for x in generated)),
        (4, 1, "rating.overall", rating_text),
        (4, 5, "tracker.classification", t(lang, "common.confidential")),
    ]
    for row in (3, 4):
        ws.row_dimensions[row].height = 18
        for col in range(1, last + 1):
            ws.cell(row=row, column=col).border = Border(bottom=_side(LINE_2))
    for row, col, label, value in facts:
        lc = _put(ws, row, col, t(lang, label))
        lc.font = _font(MUTED)
        vc = _put(ws, row, col + 1, value)
        vc.font = _font(bold=True)
        lc.alignment = vc.alignment = _align()
    ws.row_dimensions[5].height = 8

    head, first = 6, 7
    total_label = t(lang, "tracker.total")
    count_label = t(lang, "sec.all_findings")

    def label_cell(row: int, col: int, text: str, fill: str, colour: str, badge: bool) -> None:
        c = _put(ws, row, col, text)
        c.fill = _fill(fill)
        c.font = _font(colour, bold=badge)
        c.border = _GRID
        c.alignment = _align("center" if badge else "left")

    def number_cell(row: int, col: int, value: object, total: bool = False) -> None:
        c = _put_number(ws, row, col, value)
        c.font = _font(bold=total)
        c.border = Border(top=_side(LINE), bottom=_side(LINE)) if total else _GRID
        c.alignment = _align("right")
        if total:
            c.fill = _BAND_FILL

    def total_row(row: int, col: int, values: list[object], pad: int = 0) -> None:
        c = _put(ws, row, col, total_label)
        c.font = _font(bold=True)
        c.fill = _BAND_FILL
        c.border = Border(top=_side(LINE), bottom=_side(LINE))
        c.alignment = _align()
        for i, value in enumerate(values, start=1):
            number_cell(row, col + i, value, total=True)
        for i in range(pad):
            blank = ws.cell(row=row, column=col + len(values) + 1 + i)
            blank.fill = _BAND_FILL
            blank.border = Border(top=_side(LINE), bottom=_side(LINE))

    # By severity: total and open, with a bar on the open count.
    if stats.get("by_severity") is not None:
        _header_row(
            ws,
            head,
            1,
            [t(lang, "col.severity"), total_label, t(lang, "stat.open")],
            right={1, 2},
        )
        for row, sev in enumerate(SEV_ORDER, start=first):
            label_cell(row, 1, sev_label(lang, sev), *SEVERITY[sev], badge=True)
            number_cell(row, 2, _count(stats, "by_severity", sev))
            number_cell(row, 3, _count(stats, "open_by_severity", sev))
        end = first + len(SEV_ORDER)
        total_row(
            end,
            1,
            [
                sum(_count(stats, "by_severity", s) for s in SEV_ORDER),
                sum(_count(stats, "open_by_severity", s) for s in SEV_ORDER),
            ],
        )
        ws.conditional_formatting.add(
            f"C{first}:C{end - 1}",
            DataBarRule(
                start_type="num",
                start_value=0,
                end_type="max",
                color=hex_argb(LIME),
                showValue=True,
            ),
        )

    # By remediation status group.
    if stats.get("by_status_group") is not None:
        _header_row(ws, head, 5, [t(lang, "col.status"), count_label], right={1})
        for row, group in enumerate(STATUS_ORDER, start=first):
            label_cell(row, 5, t(lang, f"group.{group}"), STATUS[group][2], TEXT, badge=False)
            number_cell(row, 6, _count(stats, "by_status_group", group))
        total_row(
            first + len(STATUS_ORDER),
            5,
            [sum(_count(stats, "by_status_group", g) for g in STATUS_ORDER)],
        )

    # By priority, with the fix window each one carries.
    if stats.get("by_priority") is not None:
        _header_row(
            ws, head, 8, [t(lang, "col.priority"), count_label, t(lang, "fld.due")], right={1}
        )
        for row, prio in enumerate(PRIORITY, start=first):
            label_cell(row, 8, prio.upper(), *PRIORITY[prio], badge=True)
            number_cell(row, 9, _count(stats, "by_priority", prio))
            due = _put(ws, row, 10, t(lang, f"due.{prio}"))
            due.font = _font()
            due.border = _GRID
            due.alignment = _align()
        total_row(
            first + len(PRIORITY),
            8,
            [sum(_count(stats, "by_priority", p) for p in PRIORITY)],
            pad=1,
        )

    ws.row_dimensions[head].height = 22
    for row in range(first, first + len(SEV_ORDER) + 1):
        ws.row_dimensions[row].height = 18
    _print_setup(ws, lang)


def xlsx_bytes(dataset: dict, lang: str) -> bytes:
    """The tracker workbook: a "Findings" sheet (always first, header in row 1,
    one finding per row) and, when the dataset carries statistics, a "Summary"
    sheet of counts."""
    wb = Workbook()
    wb.properties.creator = "RiftScope"
    wb.properties.title = t(lang, "title.tracker")
    _findings_sheet(wb.active, list(dataset.get("findings") or []), lang)
    if dataset.get("stats"):
        _summary_sheet(wb.create_sheet("Summary"), dataset, lang)

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def jira_bytes(dataset: dict) -> bytes:
    """A bulk-import JSON: one issue per finding, mapped to Jira fields."""
    issues = []
    for f in dataset["findings"]:
        labels = ["riftscope", f"severity-{f['severity']}", f"status-{f['status']}"]
        if f["cwe"]:
            labels.append(f["cwe"])
        labels += [c for c in f.get("cve", "").split(", ") if c]
        if f["priority"]:
            labels.append(f["priority"])
        lines = [
            f["description"] or "",
            "",
            f"Target: {f['target_hostname']}",
            f"Location: {f['endpoint'] or '/'}{(' ?' + f['param']) if f['param'] else ''}",
            f"CVSS 4.0: {f['cvss4_score']:.1f} ({f['cvss4_vector']})",
            f"CWE: {f['cwe'] or '-'}   OWASP: {f['owasp_category'] or '-'}",
            *([f"CVE: {f['cve']}"] if f.get("cve") else []),
        ]
        res = f.get("resolution")
        if res:
            lines += [
                "",
                f"Short-term: {res['short_term']}",
                f"Permanent fix: {res['permanent_fix']}",
            ]
            # So whoever picks the ticket up knows when it is done.
            checks = [v for v in res.get("verify", []) if v["run"]]
            if checks:
                lines += ["", "Verify the fix:"]
                lines += [f"  $ {v['run']}\n  Expect: {v['expect']}" for v in checks]
        issues.append(
            {
                "summary": f"[{f['severity'].capitalize()}] {f['title']}",
                "issueType": "Bug",
                "priority": _JIRA_PRIORITY.get(f["priority"], "Medium"),
                "labels": labels,
                "description": "\n".join(lines).strip(),
            }
        )
    payload = {
        "meta": {
            "organization": dataset["project"]["organization"],
            "project": dataset["project"]["name"],
            "generated_at": dataset["meta"]["generated_at"],
            "note": "Import via Jira External System Import or map to the REST bulk-create API.",
        },
        "issues": issues,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
