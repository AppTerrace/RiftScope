"""Tracker exports from the single-source dataset: CSV, XLSX and a Jira
bulk-import JSON. All describe the same stored findings."""

from __future__ import annotations

import csv
import io
import json

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter

from app.reporting.i18n import sev_label, status_label, t
from app.reporting.textsafe import clean, defuse_formula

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


def xlsx_bytes(dataset: dict, lang: str) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Findings"
    header_fill = PatternFill("solid", fgColor="1F2430")
    header_font = Font(bold=True, color="FFFFFF")

    headers = _header_cols(lang)
    ws.append(headers)
    for col in range(1, len(headers) + 1):
        c = ws.cell(row=1, column=col)
        c.fill = header_fill
        c.font = header_font

    # Every data cell is written as an explicit string. Left to itself openpyxl
    # stores a value starting with "=" as a formula.
    for row, f in enumerate(dataset["findings"], start=2):
        for col, (_, key) in enumerate(_COLS, start=1):
            c = ws.cell(row=row, column=col)
            c.value = _cell(f, key, lang)
            c.data_type = "s"

    # Column widths, roughly to content.
    widths = [12, 44, 10, 8, 14, 9, 10, 10, 20, 24, 16, 11, 11]
    for i, wdt in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = wdt
    ws.freeze_panes = "A2"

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
