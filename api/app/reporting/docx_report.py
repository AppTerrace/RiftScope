"""DOCX renderer for the human reports, from the single-source dataset."""

from __future__ import annotations

import io
from datetime import date, datetime

from docx import Document
from docx.shared import Pt, RGBColor

from app.reporting.delta import LABELLED_GROUPS as DELTA_GROUPS
from app.reporting.i18n import sev_label, status_label, t
from app.reporting.textsafe import scrub

_SEV_HEX = {
    "critical": "C0392B",
    "high": "D35400",
    "medium": "B7791F",
    "low": "2563EB",
    "info": "6B7280",
}
_SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _fmt_dt(iso: str | None) -> str:
    if not iso:
        return "—"
    try:
        return datetime.fromisoformat(iso).strftime("%d %b %Y")
    except ValueError:
        return iso


def _window(eng: dict) -> str:
    return f"{_fmt_dt(eng['window_start'])} – {_fmt_dt(eng['window_end'])}"


def _sev_run(p, lang: str, sev: str) -> None:
    run = p.add_run(sev_label(lang, sev).upper())
    run.bold = True
    run.font.size = Pt(9)
    run.font.color.rgb = RGBColor.from_string(_SEV_HEX[sev])


def _meta(doc, dataset: dict, lang: str) -> None:
    eng, meta = dataset["project"], dataset["meta"]
    rows = [
        (t(lang, "common.organization"), eng["organization"]),
        (t(lang, "common.project"), eng["name"]),
        (t(lang, "common.window"), _window(eng)),
        (t(lang, "common.authorized_by"), eng["roe_signed_by"] or "—"),
        (t(lang, "common.generated"), f"{_fmt_dt(meta['generated_at'])} · {meta['generated_by']}"),
    ]
    table = doc.add_table(rows=0, cols=2)
    table.style = "Table Grid"
    for k, v in rows:
        cells = table.add_row().cells
        cells[0].text = k
        cells[1].text = str(v)


def _stat_line(doc, dataset: dict, lang: str) -> None:
    s = dataset["stats"]
    p = doc.add_paragraph()
    parts = [
        f"{t(lang, 'stat.total')}: {s['total']}",
        f"{t(lang, 'stat.open')}: {s['open']}",
        f"{t(lang, 'stat.resolved')}: {s['resolved']}",
        f"{t(lang, 'stat.accepted')}: {s['risk_accepted']}",
        f"{t(lang, 'stat.remediation')}: {s['remediation_pct']}%",
    ]
    p.add_run("   ·   ".join(parts)).bold = True


def _findings_table(doc, findings: list[dict], lang: str) -> None:
    table = doc.add_table(rows=1, cols=5)
    table.style = "Table Grid"
    hdr = table.rows[0].cells
    for i, key in enumerate(
        ["fld.severity", "fld.priority", "fld.finding", "fld.target", "fld.status"]
    ):
        hdr[i].paragraphs[0].add_run(t(lang, key)).bold = True
    for f in findings:
        cells = table.add_row().cells
        _sev_run(cells[0].paragraphs[0], lang, f["severity"])
        cells[1].text = (f["priority"] or "").upper()
        cells[2].text = (
            f"{f['title']}\n{f['cwe']}"
            + (f" · {f['cve']}" if f["cve"] else "")
            + (f" · {f['endpoint']}" if f["endpoint"] else "")
        )
        cells[3].text = f["target_hostname"]
        cells[4].text = status_label(lang, f["status"])


def _finding_block(doc, f: dict, lang: str) -> None:
    h = doc.add_paragraph()
    _sev_run(h, lang, f["severity"])
    r = h.add_run(f"  {f['title']}")
    r.bold = True
    r.font.size = Pt(12)

    doc.add_paragraph(f["description"])
    table = doc.add_table(rows=0, cols=2)
    table.style = "Table Grid"
    kv = [
        (
            t(lang, "fld.severity"),
            f"{sev_label(lang, f['severity'])} · CVSS 4.0 {f['cvss4_score']:.1f}",
        ),
        (t(lang, "fld.priority"), (f["priority"] or "—").upper()),
        (t(lang, "fld.status"), status_label(lang, f["status"])),
        (
            t(lang, "fld.location"),
            (f["endpoint"] or "—") + (f" · {f['param']}" if f["param"] else ""),
        ),
        ("CWE / OWASP", f"{f['cwe'] or '—'} · {f['owasp_category'] or '—'}"),
        (t(lang, "fld.confidence"), f["confidence"].capitalize()),
    ]
    if f["cve"]:
        kv.insert(4, ("CVE", f["cve"]))
    if f["trace"]:
        tr = f["trace"]
        kv.append((t(lang, "fld.trace"), f"{tr['method']} {tr['path']} · {tr['source_section']}"))
    for k, v in kv:
        cells = table.add_row().cells
        cells[0].text = k
        cells[1].text = str(v)

    res = f.get("resolution")
    if res:
        doc.add_paragraph(f"{t(lang, 'res.title')}: {res['title']}").runs[0].bold = True
        doc.add_paragraph(f"{t(lang, 'res.short_term')}: {res['short_term']}")
        doc.add_paragraph(f"{t(lang, 'res.permanent')}: {res['permanent_fix']}")
        if res["code_example"]:
            cp = doc.add_paragraph(res["code_example"])
            cp.runs[0].font.name = "Consolas"
            cp.runs[0].font.size = Pt(8)
        if res.get("engine_advice"):
            doc.add_paragraph(f"{t(lang, 'res.engine_advice')}: {res['engine_advice']}")
        if res.get("verify"):
            doc.add_paragraph(t(lang, "res.verify")).runs[0].bold = True
            for step in res["verify"]:
                if step["run"]:
                    vp = doc.add_paragraph(step["run"])
                    vp.runs[0].font.name = "Consolas"
                    vp.runs[0].font.size = Pt(8)
                    doc.add_paragraph(f"{t(lang, 'res.expect')}: {step['expect']}")
                else:
                    doc.add_paragraph(step["expect"])
    doc.add_paragraph()


def render_docx(
    dataset: dict, kind: str, lang: str, delta: dict | None = None, base_meta: dict | None = None
) -> bytes:
    # python-docx raises on a control character anywhere in a run; one odd
    # finding title must not fail the whole document.
    dataset, delta = scrub(dataset), scrub(delta)
    doc = Document()
    doc.add_paragraph(t(lang, "common.tool_by") + " · " + t(lang, "common.confidential"))
    doc.add_heading(t(lang, f"title.{kind}"), level=0)
    _meta(doc, dataset, lang)
    stats = dataset["stats"]

    if kind == "executive":
        if stats["open"] == 0:
            intro = t(lang, "exec.clean")
        else:
            intro = t(
                lang,
                "exec.intro",
                open=stats["open"],
                targets=len(dataset["targets"]),
                sev=sev_label(lang, stats["highest_open_severity"] or "info"),
                pct=stats["remediation_pct"],
            )
        doc.add_paragraph()
        doc.add_paragraph(intro)
        _stat_line(doc, dataset, lang)
        doc.add_heading(t(lang, "sec.by_severity"), level=1)
        for s in _SEV_ORDER:
            p = doc.add_paragraph()
            _sev_run(p, lang, s)
            p.add_run(f"   {stats['open_by_severity'][s]}")
        top = [f for f in dataset["findings"] if f["priority"] in ("p1", "p2")][:10]
        if top:
            doc.add_heading(t(lang, "sec.key_findings"), level=1)
            _findings_table(doc, top, lang)
    elif kind == "technical":
        doc.add_heading(t(lang, "sec.scope_auth"), level=1)
        doc.add_paragraph(", ".join(x["hostname"] for x in dataset["targets"]))
        doc.add_paragraph(t(lang, "method.text"))
        _stat_line(doc, dataset, lang)
        doc.add_heading(f"{t(lang, 'sec.all_findings')} ({stats['total']})", level=1)
        for f in dataset["findings"]:
            _finding_block(doc, f, lang)
    elif kind == "delta":
        d = delta or {}
        since = _fmt_dt(base_meta["generated_at"]) if base_meta else t(lang, "delta.baseline")
        doc.add_paragraph(f"{t(lang, 'delta.since')}: {since}")
        _stat_line(doc, dataset, lang)
        net = d.get("net_change", 0)
        doc.add_paragraph(
            t(
                lang,
                "delta.net",
                n=f"{net:+d}",
                base=d.get("open_base", 0),
                now=d.get("open_now", 0),
            )
        )
        groups = [(key, d.get(name, [])) for key, name in DELTA_GROUPS]
        removed = d.get("removed", [])
        # Everything but "still open" is a change.
        if not removed and not any(items for key, items in groups if key != "delta.still_open"):
            doc.add_paragraph(t(lang, "delta.none"))
        for key, items in groups:
            if items:
                doc.add_heading(f"{t(lang, key)} ({len(items)})", level=1)
                _findings_table(doc, items, lang)
            if key == "delta.closed_other" and removed:
                titles = "; ".join(str(r.get("title") or r.get("id")) for r in removed)
                doc.add_paragraph(t(lang, "delta.removed", n=len(removed), titles=titles))
    elif kind == "closure":
        eng = dataset["project"]
        doc.add_paragraph()
        doc.add_paragraph(t(lang, "closure.subject", eng=eng["name"])).runs[0].bold = True
        for key in ("closure.body1", "closure.body2", "closure.body3"):
            doc.add_paragraph(
                t(
                    lang,
                    key,
                    org=eng["organization"],
                    eng=eng["name"],
                    window=_window(eng),
                    total=stats["total"],
                    resolved=stats["resolved"],
                    accepted=stats["risk_accepted"],
                )
            )
        doc.add_paragraph()
        doc.add_paragraph(t(lang, "closure.regards"))
        sp = doc.add_paragraph()
        sp.add_run("RiftScope").bold = True
        sp.add_run(
            f"\n{t(lang, 'closure.prepared_by')}: {dataset['meta']['generated_by']}\n{_fmt_dt(date.today().isoformat())}"
        )

    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()
