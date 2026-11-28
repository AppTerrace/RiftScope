"""The Word reports wear the "Signal" design: dark title block, severity pills
in the theme's colours, repeating table headers, a paged footer.

These are unit tests on a hand-built dataset (the shape ``build_dataset``
returns), so they need no project in the database.
"""

from __future__ import annotations

import io

import pytest
from docx import Document
from docx.oxml.ns import qn

from app.reporting import docx_report
from app.reporting.delta import build_snapshot, compute_delta
from app.reporting.i18n import sev_label, t
from app.reporting.theme import (
    INK,
    LIME,
    LIME_SOFT,
    SEVERITY,
    STATUS_GROUP_OF,
    STATUS_ORDER,
    heat,
    hex_plain,
)

KINDS = ("executive", "technical", "delta", "closure")
LANGS = ("en", "id")
LONG_HOST = "an-exceptionally-long-internal-hostname.payments.staging.eu-central-1.lumera.example"
LONG_TITLE = (
    "Permissive cross-origin resource sharing policy reflects arbitrary origins together with "
    "credentials on every authenticated endpoint of the public API gateway"
)


def _resolution(title: str, *, code: str = "", verify: bool = True) -> dict:
    return {
        "source": "library",
        "title": title,
        "summary": "Untrusted input reaches a SQL statement as text.",
        "short_term": "Block quote and comment characters in q at the gateway.",
        "permanent_fix": "Use parameterized queries for every statement with request data.",
        "code_example": code,
        "code_language": "javascript" if code else "",
        "references": ["https://owasp.org/www-community/attacks/SQL_Injection"],
        "action": "Use parameterized queries.",
        "verify": [
            {
                "run": "curl -s 'https://api.lumera.example/v2/orders/search?q=1'",
                "expect": "HTTP 400",
            },
            {"run": "", "expect": "Request a retest from the finding page."},
        ]
        if verify
        else [],
        "engine_advice": "Sanitise the parameter." if verify else "",
    }


def _finding(i: int, title: str, severity: str, status: str, priority: str | None, **over) -> dict:
    row = {
        "id": f"00000000-0000-0000-0000-{i:012d}",
        "ref": f"RS-{i:03d}",
        "title": title,
        "description": "The q parameter of the order search is concatenated into a SQL statement.",
        "severity": severity,
        "confidence": "high",
        "cvss3_score": 9.8,
        "cvss3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss4_score": {"critical": 9.3, "high": 8.2, "medium": 5.3, "low": 2.7, "info": 0.0}[
            severity
        ],
        "cvss4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N",
        "severity_confirmed": True,
        "priority": priority,
        "status": status,
        "cwe": "CWE-89",
        "cve": "",
        "owasp_category": "A03:2021",
        "endpoint": "/v2/orders/search",
        "param": "q",
        "evidence": (
            "GET /v2/orders/search?q=1'%20OR%20'1'='1 HTTP/1.1\n"
            "Host: api.lumera.example\n\nHTTP/1.1 200 OK"
        ),
        "remediation": "Sanitise the parameter.",
        "references": [],
        "engine": "baseline",
        "is_manual": False,
        "assignee": "A. Pratama",
        "fix_note": "",
        "triage_note": "",
        "risk_accepted_until": None,
        "times_seen": 3,
        "last_seen_at": "2026-11-10T08:00:00+00:00",
        "created_at": "2026-11-02T08:00:00+00:00",
        "target_id": "11111111-1111-1111-1111-111111111111",
        "target_hostname": "api.lumera.example",
        "test_class": "sqli",
        "base_url": "https://api.lumera.example",
        "stack": "node",
        "trace": None,
        "cwe_name": "SQL injection",
        "owasp_label": "A03 Injection",
    }
    row.update(over)
    row["mitigation"] = row["resolution"] = _resolution(
        row["cwe_name"] or "Investigate and fix",
        code="db.query('SELECT * FROM orders WHERE ref LIKE $1', [q]);" if i % 2 else "",
        verify=bool(i % 3),
    )
    return row


def _stats(findings: list[dict]) -> dict:
    sevs = list(SEVERITY)
    by_sev = dict.fromkeys(sevs, 0)
    open_by_sev = dict.fromkeys(sevs, 0)
    by_status: dict[str, int] = {}
    by_group = dict.fromkeys(STATUS_ORDER, 0)
    for f in findings:
        group = STATUS_GROUP_OF[f["status"]]
        by_sev[f["severity"]] += 1
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1
        by_group[group] += 1
        if group in ("open", "in_remediation"):
            open_by_sev[f["severity"]] += 1
    actionable = len(findings) - by_group["false_positive"]
    handled = by_group["resolved"] + by_group["risk_accepted"]
    highest = next((s for s in sevs if open_by_sev[s]), None)
    return {
        "total": len(findings),
        "open": sum(open_by_sev.values()),
        "resolved": by_group["resolved"],
        "risk_accepted": by_group["risk_accepted"],
        "false_positive": by_group["false_positive"],
        "by_severity": by_sev,
        "open_by_severity": open_by_sev,
        "by_status": by_status,
        "by_status_group": by_group,
        "by_priority": {
            p: sum(1 for f in findings if f["priority"] == p) for p in ("p1", "p2", "p3", "p4")
        },
        "remediation_pct": round(handled / actionable * 100) if actionable else 100,
        "highest_open_severity": highest,
        "max_cvss4": max((f["cvss4_score"] for f in findings), default=0.0),
        "risk_rating": "minimal" if highest in (None, "info") else highest,
        "not_observed": 0,
    }


def sample_findings() -> list[dict]:
    return [
        _finding(1, "SQL injection in order search", "critical", "open", "p1"),
        _finding(
            2,
            "Authentication bypass on the admin export endpoint",
            "critical",
            "in_progress",
            "p1",
            cwe="CWE-306",
            cwe_name="",
            endpoint="/admin/export/users.csv",
            param="",
            target_hostname="portal.lumera.example",
            trace={
                "function_name": "Export users",
                "method": "GET",
                "path": "/admin/export/users.csv",
                "source_section": "Admin › Export",
                "spec_filename": "portal.yaml",
            },
        ),
        _finding(
            3,
            "Outdated nginx with known vulnerabilities",
            "high",
            "assigned",
            "p2",
            cwe="CWE-1395",
            cwe_name="Vulnerable third-party component",
            cve="CVE-2021-23017",
            confidence="medium",
        ),
        _finding(
            4,
            LONG_TITLE,
            "high",
            "open",
            "p2",
            cwe="CWE-942",
            cwe_name="Permissive CORS policy",
            target_hostname=LONG_HOST,
            endpoint="/v2/" + "very-long-path-segment/" * 6,
        ),
        _finding(
            5,
            "Missing security header: content-security-policy",
            "medium",
            "fix_claimed",
            "p3",
            cwe="CWE-1021",
            cwe_name="Missing browser hardening header",
            confidence="low",
        ),
        _finding(6, "Server version banner disclosed", "low", "risk_accepted", "p4", evidence=""),
        _finding(7, "robots.txt lists private paths", "info", "false_positive", None, cwe=""),
        _finding(8, "Verbose error messages", "medium", "closed", "p3", cwe="CWE-209"),
    ]


def sample_dataset(findings: list[dict] | None = None, lang: str = "en") -> dict:
    """A dataset shaped like ``build_dataset``'s, without a database."""
    findings = sample_findings() if findings is None else findings
    stats = _stats(findings)
    matrix = {s: {"high": 0, "medium": 0, "low": 0} for s in SEVERITY}
    categories: dict[str, dict] = {}
    for f in findings:
        if STATUS_GROUP_OF[f["status"]] not in ("open", "in_remediation"):
            continue
        matrix[f["severity"]][f["confidence"]] += 1
        if f["cwe"] and f["severity"] != "info":
            c = categories.setdefault(
                f["cwe"],
                {"cwe": f["cwe"], "name": f["cwe_name"] or f["cwe"], "count": 0, "worst": "info"},
            )
            c["count"] += 1
            if list(SEVERITY).index(f["severity"]) < list(SEVERITY).index(c["worst"]):
                c["worst"] = f["severity"]
    hosts = ["api.lumera.example", "portal.lumera.example", LONG_HOST]
    return {
        "meta": {
            "tool": "RiftScope",
            "version": "0.1",
            "lang": lang,
            "generated_at": "2026-11-11T09:30:00+00:00",
            "generated_by": "R. Wijaya",
        },
        "project": {
            "id": "22222222-2222-2222-2222-222222222222",
            "name": "Q4 2026 External Assessment",
            "description": "",
            "status": "active",
            "criticality": "high",
            "organization": "Lumera Retail Group",
            "window_start": "2026-11-02",
            "window_end": "2026-11-16",
            "roe_signed_by": "D. Hartono, CISO",
            "roe_signed_on": "2026-10-30",
        },
        "scope": {"all_targets": True, "targets_in_report": 3, "targets_in_project": 3},
        "targets": [
            {
                "id": f"11111111-1111-1111-1111-11111111111{i}",
                "hostname": host,
                "base_url": f"https://{host}",
                "type": "web",
                "status": "verified",
                "tech_stack": "node",
            }
            for i, host in enumerate(hosts, start=1)
        ],
        "stats": stats,
        "findings": findings,
        "not_observed": [],
        "categories": sorted(categories.values(), key=lambda c: -c["count"]),
        "matrix": matrix,
        "coverage": {
            "scans_completed": 9 if findings else 0,
            "requests_latest": 10929 if findings else 0,
            "checks": 31,
            "first_scan_at": "2026-11-03T10:00:00+00:00" if findings else None,
            "last_scan_at": "2026-11-10T10:00:00+00:00" if findings else None,
            "targets": [],
        },
    }


def sample_delta(dataset: dict) -> dict:
    """A delta against an earlier state of the same findings."""
    base = build_snapshot(dataset)
    for fid, status in zip(
        list(base), ("open", "open", "closed", "open", "open", "open"), strict=False
    ):
        base[fid]["status"] = status
    base.pop(dataset["findings"][3]["id"], None)  # RS-004 is new since the base
    base["gone"] = {
        "status": "open",
        "severity": "low",
        "priority": "p4",
        "title": "Deleted finding",
    }
    return compute_delta(dataset, base)


def _render(dataset: dict, kind: str, lang: str = "en"):
    delta = sample_delta(dataset) if kind == "delta" and dataset["findings"] else None
    base_meta = {"generated_at": "2026-11-04T09:00:00+00:00"} if delta else None
    data = docx_report.render_docx(dataset, kind, lang, delta, base_meta)
    assert data.startswith(b"PK\x03\x04")
    return Document(io.BytesIO(data))


def _fill(cell) -> str | None:
    """The background colour of a table cell, as Word stores it."""
    shd = cell._tc.find(f"{qn('w:tcPr')}/{qn('w:shd')}")
    return None if shd is None else shd.get(qn("w:fill"))


def _cells(doc):
    for table in doc.tables:
        for row in table.rows:
            yield from row.cells


def _all_text(doc) -> str:
    return "\n".join([p.text for p in doc.paragraphs] + [c.text for c in _cells(doc)])


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("lang", LANGS)
def test_every_kind_renders_in_both_languages(kind: str, lang: str) -> None:
    dataset = sample_dataset(lang=lang)
    doc = _render(dataset, kind, lang)
    text = _all_text(doc)
    # Findings are open in the sample, so the letter is headed a status letter.
    title = "title.status_letter" if kind == "closure" else f"title.{kind}"
    assert t(lang, title) in " ".join(c.text for c in doc.tables[0].rows[0].cells)
    assert t(lang, "common.confidential") in text
    assert "Lumera Retail Group" in text
    if kind in ("executive", "technical"):
        assert sev_label(lang, "critical") in text and "SQL injection in order search" in text
    if kind == "delta":
        assert f"{t(lang, 'delta.new')} (1)" in text and "Deleted finding" in text
    if kind == "closure":
        assert t(lang, "closure.regards") in text


@pytest.mark.parametrize("kind", KINDS)
def test_title_block_is_shaded_ink(kind: str) -> None:
    # The band names the testing firm whose report it is, never the product.
    dataset = {**sample_dataset(), "identity": {"firm_name": "Northwind Security"}}
    doc = _render(dataset, kind)
    first = doc.tables[0].cell(0, 0)
    assert _fill(first) == hex_plain(INK)
    assert "NORTHWIND SECURITY" in first.text and "RIFTSCOPE" not in first.text
    unnamed = _render(sample_dataset(), kind).tables[0].cell(0, 0)
    assert _fill(unnamed) == hex_plain(INK) and "RIFTSCOPE" not in unnamed.text
    # The confidentiality tag is dark text on the lime accent.
    lime_runs = [
        r
        for r in doc.tables[0]._tbl.iter(qn("w:r"))
        if (shd := r.find(f"{qn('w:rPr')}/{qn('w:shd')}")) is not None
        and shd.get(qn("w:fill")) == hex_plain(LIME)
    ]
    assert lime_runs and t("en", "common.confidential") in "".join(
        x.text or "" for r in lime_runs for x in r.iter(qn("w:t"))
    )


def test_fonts_are_named_outright() -> None:
    doc = _render(sample_dataset(), "technical")
    for name in ("Normal", "Heading 1", "Heading 2"):
        fonts = doc.styles[name].element.find(f"{qn('w:rPr')}/{qn('w:rFonts')}")
        assert fonts.get(qn("w:ascii")) == "Calibri" and fonts.get(qn("w:asciiTheme")) is None
    defaults = doc.styles.element.find(qn("w:docDefaults"))
    assert [f.get(qn("w:ascii")) for f in defaults.iter(qn("w:rFonts"))] == ["Calibri"]
    used = {f.get(qn("w:ascii")) for f in doc.element.body.iter(qn("w:rFonts"))}
    assert used == {"Consolas"}  # body text inherits Calibri; mono is the only override


def test_severity_cell_carries_the_theme_fill() -> None:
    doc = _render(sample_dataset(), "executive")
    fills = {
        _fill(cell)
        for table in doc.tables
        if table.cell(0, 0).text == t("en", "fld.ref")
        for row in table.rows[1:]
        for cell in row.cells
        if cell.text == sev_label("en", "critical")
    }
    assert fills == {hex_plain(SEVERITY["critical"][0])}
    # ... and its text is the colour the theme says reads on that fill.
    xml = doc.element.xml
    assert f'w:color w:val="{hex_plain(SEVERITY["critical"][1])}"' in xml
    # The risk matrix is shaded with the theme's heat scale.
    assert f'w:fill="{hex_plain(heat(2, 2)[0])}"' in xml


def test_findings_table_header_repeats_and_rows_do_not_split() -> None:
    for kind in ("executive", "technical", "delta"):
        doc = _render(sample_dataset(), kind)
        tables = [tb for tb in doc.tables if tb.cell(0, 0).text == t("en", "fld.ref")]
        assert tables, kind
        for table in tables:
            head, *rows = table.rows
            assert head._tr.trPr.find(qn("w:tblHeader")) is not None
            assert _fill(head.cells[0]) == hex_plain(INK)
            assert rows
            for row in rows:
                assert row._tr.trPr.find(qn("w:cantSplit")) is not None
                assert row._tr.trPr.find(qn("w:tblHeader")) is None


def test_footer_has_page_fields() -> None:
    for lang in LANGS:
        doc = _render(sample_dataset(lang=lang), "technical", lang)
        footer = doc.sections[0].footer
        assert t(lang, "common.footer") in footer.paragraphs[0].text
        fields = [i.text.strip() for i in footer._element.iter(qn("w:instrText"))]
        assert fields == ["PAGE", "NUMPAGES"]


def test_remediation_panel_and_evidence_shading() -> None:
    doc = _render(sample_dataset(), "technical")
    fills = {_fill(c) for c in _cells(doc)}
    assert hex_plain(LIME_SOFT) in fills
    evidence = [c for c in _cells(doc) if c.text.startswith("GET /v2/orders/search?q=1")]
    assert evidence and all(_fill(c) == hex_plain(INK) for c in evidence)
    # Finding titles are real headings, so Word's navigation pane lists them.
    headings = [p.text for p in doc.paragraphs if p.style.name == "Heading 2"]
    assert headings == [f["title"] for f in sample_findings()]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("lang", LANGS)
def test_zero_findings_renders(kind: str, lang: str) -> None:
    dataset = sample_dataset([], lang)
    doc = _render(dataset, kind, lang)
    assert _fill(doc.tables[0].cell(0, 0)) == hex_plain(INK)
    text = _all_text(doc)
    if kind == "executive":
        assert t(lang, "exec.clean") in text and t(lang, "rating.minimal") in text
    if kind == "delta":
        assert t(lang, "delta.none") in text
    # An empty delta (first report: no base to compare with) renders too.
    if kind == "delta":
        empty = compute_delta(dataset, {})
        docx_report.render_docx(dataset, kind, lang, empty, None)


def test_control_characters_in_a_title_do_not_break_the_document() -> None:
    findings = sample_findings()
    findings[0]["title"] = "=cmd|' /C calc'!A0 \x1b[31mred\x07\x0b"
    findings[0]["evidence"] = "\x02\x03 raw \x7f bytes\r\nsecond line\ttabbed"
    findings[0]["target_hostname"] = "host\x00name.example"
    dataset = sample_dataset(findings)
    for kind in KINDS:
        doc = _render(dataset, kind)
        if kind == "technical":
            # As before the restyle: the title is in the body's own paragraphs.
            assert "=cmd|' /C calc'!A0 [31mred" in "\n".join(p.text for p in doc.paragraphs)
            assert "hostname.example" in _all_text(doc)
