"""Report generation dispatch: (kind, format) -> rendered bytes, all from the
single-source dataset."""

from __future__ import annotations

import io
import json
import re
from dataclasses import dataclass
from html import escape

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import REPORT_FORMATS, ReportFormat, ReportKind, ReportLang
from app.models import Finding, Project, Report, Target, User
from app.reporting import dataset as ds
from app.reporting import delta as delta_mod
from app.reporting import docx_report, machine, tracker
from app.reporting import html as html_r
from app.reporting.i18n import t
from app.reporting.pdf import html_to_pdf
from app.reporting.textsafe import scrub

_CONTENT_TYPE = {
    ReportFormat.PDF: "application/pdf",
    ReportFormat.DOCX: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ReportFormat.SARIF: "application/sarif+json",
    ReportFormat.JSON: "application/json",
    ReportFormat.CSV: "text/csv",
    ReportFormat.XLSX: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ReportFormat.JIRA: "application/json",
}
_EXT = {
    ReportFormat.PDF: "pdf",
    ReportFormat.DOCX: "docx",
    ReportFormat.SARIF: "sarif",
    ReportFormat.JSON: "json",
    ReportFormat.CSV: "csv",
    ReportFormat.XLSX: "xlsx",
    ReportFormat.JIRA: "jira.json",
}


class ReportFormatError(ValueError):
    pass


@dataclass
class Rendered:
    filename: str
    content_type: str
    body: bytes
    snapshot: dict
    title: str
    finding_count: int


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "project"


def _scope_slug(targets: list[Target] | None) -> str:
    """The filename part that tells a narrowed report from the whole-project one."""
    if targets is None:
        return ""
    if len(targets) == 1:
        return f"-{_slug(targets[0].hostname)[:63]}"
    return f"-{len(targets)}-targets"


def _base_snapshot(
    db: Session, project: Project, base_report: Report, targets: list[Target] | None
) -> dict:
    """The base report's finding states, cut down to the targets being reported.

    Without this a delta for one target against a whole-project report would
    count every other target's open findings as gone."""
    snapshot = dict(base_report.snapshot)
    if targets is None:
        return snapshot
    ids = [t.id for t in targets]
    rows = db.execute(
        select(Finding.id, Finding.target_id).where(
            Finding.project_id == project.id, Finding.target_id.in_(ids)
        )
    )
    target_of = {str(fid): str(tid) for fid, tid in rows}
    return delta_mod.restrict_snapshot(snapshot, {str(i) for i in ids}, target_of)


def watermark_html(html: str, text: str) -> str:
    """Mark every printed page: a fixed element repeats on each page in Chromium."""
    mark = (
        '<div class="rs-watermark" aria-hidden="true">'
        f"{escape(text)}</div>"
        "<style>.rs-watermark{position:fixed;top:50%;left:50%;"
        "transform:translate(-50%,-50%) rotate(-30deg);white-space:nowrap;"
        "font:700 54px/1 sans-serif;letter-spacing:.06em;text-transform:uppercase;"
        "color:rgba(128,128,128,.22);z-index:2147483647;pointer-events:none}</style>"
    )
    at = html.rfind("</body>")
    return html[:at] + mark + html[at:] if at != -1 else html + mark


def watermark_docx(body: bytes, text: str) -> bytes:
    """Put the mark in every section's page header."""
    from docx import Document
    from docx.shared import Pt, RGBColor

    doc = Document(io.BytesIO(body))
    for section in doc.sections:
        headers = [section.header]
        if section.different_first_page_header_footer:
            headers.append(section.first_page_header)
        for header in headers:
            run = header.add_paragraph().add_run(text.upper())
            run.bold = True
            run.font.size = Pt(8)
            run.font.color.rgb = RGBColor(0x80, 0x80, 0x80)
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


def generate(
    db: Session,
    project: Project,
    kind: ReportKind,
    fmt: ReportFormat,
    lang: ReportLang,
    generated_by: User,
    base_report: Report | None = None,
    targets: list[Target] | None = None,
    watermark: str | None = None,
) -> Rendered:
    """``targets`` narrows the report to those targets; ``None`` is the whole project.
    ``watermark`` marks every page of a PDF or Word report (Community edition and
    trial licenses); data exports are never marked."""
    if fmt not in REPORT_FORMATS[kind]:
        allowed = ", ".join(f.value for f in REPORT_FORMATS[kind])
        raise ReportFormatError(f"{kind.value} reports support: {allowed}")

    # Scrubbed once, here, so no renderer meets a character it cannot write and
    # every format still describes exactly the same findings.
    target_ids = None if targets is None else [t.id for t in targets]
    data = scrub(
        ds.build_dataset(
            db,
            project,
            lang.value,
            generated_by,
            target_ids,
            # What showed each finding goes into the report a tester works from.
            with_proof=kind == ReportKind.TECHNICAL,
        )
    )

    delta_result = None
    base_meta = None
    if kind == ReportKind.DELTA:
        base_snapshot = _base_snapshot(db, project, base_report, targets) if base_report else {}
        base_meta = {"generated_at": base_report.created_at.isoformat()} if base_report else None
        delta_result = delta_mod.compute_delta(data, base_snapshot)

    if fmt == ReportFormat.JSON:
        if kind == ReportKind.DELTA:
            payload = {
                "meta": data["meta"],
                "project": data["project"],
                "base": base_meta,
                "delta": delta_result,
            }
            body = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        else:
            # The JSON export alone carries the project's retest rounds, each
            # as its own page gives it (app/retest_view.py).
            from app import retest_view

            rounds = retest_view.report_section(db, project, generated_by, target_ids)
            body = machine.json_bytes({**data, "retest_rounds": scrub(rounds)})
    elif fmt == ReportFormat.SARIF:
        body = machine.sarif_bytes(data)
    elif fmt == ReportFormat.CSV:
        body = tracker.csv_bytes(data, lang.value)
    elif fmt == ReportFormat.XLSX:
        body = tracker.xlsx_bytes(data, lang.value)
    elif fmt == ReportFormat.JIRA:
        body = tracker.jira_bytes(data)
    elif fmt == ReportFormat.DOCX:
        body = docx_report.render_docx(data, kind.value, lang.value, delta_result, base_meta)
        if watermark:
            body = watermark_docx(body, watermark)
    elif fmt == ReportFormat.PDF:
        html = html_r.render_html(data, kind.value, lang.value, delta_result, base_meta)
        if watermark:
            html = watermark_html(html, watermark)
        body = html_to_pdf(html)
    else:  # pragma: no cover - guarded above
        raise ReportFormatError(fmt.value)

    filename = (
        f"riftscope-{_slug(project.name)}{_scope_slug(targets)}"
        f"-{kind.value}-{lang.value}.{_EXT[fmt]}"
    )
    return Rendered(
        filename=filename,
        content_type=_CONTENT_TYPE[fmt],
        body=body,
        snapshot=delta_mod.build_snapshot(data),
        title=t(lang.value, f"title.{kind.value}"),
        finding_count=data["stats"]["total"],
    )
