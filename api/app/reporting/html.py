"""HTML renderer for the human reports (executive, technical, delta, closure).

One template, driven by `kind` and `lang`, consuming the single-source dataset.
The HTML is print-styled (A4) and handed to Playwright to make the PDF.
"""

from __future__ import annotations

from datetime import date, datetime
from html import escape as _e

from app.reporting.i18n import sev_label, status_label, t

# Semantic colour only for severity — matches the app's rule.
_SEV_COLOR = {
    "critical": "#c0392b",
    "high": "#d35400",
    "medium": "#b7791f",
    "low": "#2563eb",
    "info": "#6b7280",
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


def _css() -> str:
    return """
@page { size: A4; margin: 20mm 16mm 18mm 16mm;
  @bottom-center { content: counter(page) " / " counter(pages); font-size: 8px; color: #9aa0a6; } }
* { box-sizing: border-box; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body { font: 11px/1.5 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  color: #1a1d21; margin: 0; }
h1 { font-size: 22px; margin: 0 0 4px; letter-spacing: -0.01em; }
h2 { font-size: 14px; margin: 22px 0 8px; padding-bottom: 4px; border-bottom: 1px solid #e3e6ea; }
h3 { font-size: 12px; margin: 14px 0 4px; }
p { margin: 0 0 8px; }
.muted { color: #6b7280; }
.mono { font-family: "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace; }
.cover { border-bottom: 2px solid #1a1d21; padding-bottom: 14px; margin-bottom: 8px; }
.eyebrow { font-size: 9px; letter-spacing: 0.14em; text-transform: uppercase; color: #6b7280; }
.conf { float: right; font-size: 9px; letter-spacing: 0.12em; border: 1px solid #c0392b;
  color: #c0392b; padding: 2px 6px; border-radius: 3px; }
.meta { width: 100%; border-collapse: collapse; margin-top: 10px; }
.meta td { padding: 3px 0; vertical-align: top; }
.meta td:first-child { color: #6b7280; width: 150px; }
.cards { display: flex; gap: 8px; margin: 10px 0; }
.card { flex: 1; border: 1px solid #e3e6ea; border-radius: 6px; padding: 8px 10px; }
.card .n { font-size: 20px; font-weight: 600; }
.card .l { font-size: 9px; text-transform: uppercase; letter-spacing: 0.08em; color: #6b7280; }
.bar { height: 7px; border-radius: 4px; background: #eef0f2; overflow: hidden; margin: 4px 0; }
.bar > span { display: block; height: 100%; }
.sevrow { display: flex; align-items: center; gap: 8px; margin: 3px 0; font-size: 10px; }
.sevrow .k { width: 90px; } .sevrow .c { width: 26px; text-align: right; color: #6b7280; }
.sevrow .b { flex: 1; }
.chip { display: inline-block; padding: 1px 6px; border-radius: 3px; font-size: 9px; font-weight: 600;
  color: #fff; }
.pill { display: inline-block; padding: 1px 6px; border: 1px solid #d4d8dd; border-radius: 3px;
  font-size: 9px; color: #4b5563; }
table.data { width: 100%; border-collapse: collapse; margin: 6px 0; font-size: 10px; }
table.data th { text-align: left; background: #f6f7f8; border-bottom: 1px solid #e3e6ea;
  padding: 5px 6px; font-size: 9px; text-transform: uppercase; letter-spacing: 0.05em; color: #6b7280; }
table.data td { padding: 5px 6px; border-bottom: 1px solid #eef0f2; vertical-align: top; }
.finding { border: 1px solid #e3e6ea; border-radius: 6px; padding: 10px 12px; margin: 8px 0;
  page-break-inside: avoid; }
.finding .h { display: flex; align-items: center; gap: 6px; }
.finding .h .t { font-size: 12px; font-weight: 600; flex: 1; }
.kv { width: 100%; border-collapse: collapse; margin: 6px 0; font-size: 10px; }
.kv td { padding: 2px 0; } .kv td:first-child { color: #6b7280; width: 120px; }
pre { background: #f6f7f8; border: 1px solid #e3e6ea; border-radius: 5px; padding: 8px;
  font-size: 9px; white-space: pre-wrap; overflow-wrap: anywhere; margin: 4px 0; }
.res { background: #fafbfc; border: 1px solid #e3e6ea; border-radius: 5px; padding: 8px 10px; margin-top: 6px; }
.res .lbl { font-size: 8px; text-transform: uppercase; letter-spacing: 0.06em; color: #6b7280; margin-top: 6px; }
.letter { max-width: 640px; } .letter p { margin: 0 0 12px; }
.sign { margin-top: 36px; }
"""


def _sev_chip(lang: str, sev: str) -> str:
    return (
        f'<span class="chip" style="background:{_SEV_COLOR[sev]}">{_e(sev_label(lang, sev))}</span>'
    )


def _cover(dataset: dict, lang: str, title_key: str) -> str:
    eng = dataset["engagement"]
    meta = dataset["meta"]
    rows = [
        (t(lang, "common.organization"), eng["organization"]),
        (t(lang, "common.engagement"), eng["name"]),
        (t(lang, "common.window"), _window(eng)),
        (t(lang, "common.authorized_by"), eng["roe_signed_by"] or "—"),
        (t(lang, "common.generated"), f"{_fmt_dt(meta['generated_at'])} · {meta['generated_by']}"),
    ]
    rowhtml = "".join(f"<tr><td>{_e(k)}</td><td>{_e(str(v))}</td></tr>" for k, v in rows)
    return f"""<div class="cover">
  <span class="conf">{_e(t(lang, "common.confidential"))}</span>
  <div class="eyebrow">{_e(t(lang, "common.tool_by"))}</div>
  <h1>{_e(t(lang, title_key))}</h1>
  <table class="meta">{rowhtml}</table>
</div>"""


def _severity_breakdown(dataset: dict, lang: str) -> str:
    stats = dataset["stats"]
    open_by = stats["open_by_severity"]
    total_open = max(stats["open"], 1)
    rows = ""
    for s in _SEV_ORDER:
        n = open_by[s]
        pct = round(n / total_open * 100)
        rows += (
            f'<div class="sevrow"><span class="k">{_e(sev_label(lang, s))}</span>'
            f'<span class="b"><span class="bar"><span style="width:{pct}%;background:{_SEV_COLOR[s]}"></span></span></span>'
            f'<span class="c">{n}</span></div>'
        )
    return rows


def _stat_cards(dataset: dict, lang: str) -> str:
    s = dataset["stats"]
    cards = [
        (s["total"], t(lang, "stat.total")),
        (s["open"], t(lang, "stat.open")),
        (s["resolved"], t(lang, "stat.resolved")),
        (s["risk_accepted"], t(lang, "stat.accepted")),
        (f"{s['remediation_pct']}%", t(lang, "stat.remediation")),
    ]
    return (
        '<div class="cards">'
        + "".join(
            f'<div class="card"><div class="n">{_e(str(n))}</div><div class="l">{_e(lbl)}</div></div>'
            for n, lbl in cards
        )
        + "</div>"
    )


def _findings_table(findings: list[dict], lang: str) -> str:
    head = (
        f"<tr><th>{_e(t(lang, 'fld.severity'))}</th><th>{_e(t(lang, 'fld.priority'))}</th>"
        f"<th>{_e(t(lang, 'fld.finding'))}</th><th>{_e(t(lang, 'fld.target'))}</th>"
        f"<th>{_e(t(lang, 'fld.status'))}</th></tr>"
    )
    body = ""
    for f in findings:
        prio = (f["priority"] or "").upper()
        body += (
            f"<tr><td>{_sev_chip(lang, f['severity'])}</td><td>{_e(prio)}</td>"
            f"<td>{_e(f['title'])}<br><span class='muted mono'>{_e(f['cwe'])}"
            f"{(' · ' + _e(f['cve'])) if f['cve'] else ''}"
            f"{(' · ' + _e(f['endpoint'])) if f['endpoint'] else ''}</span></td>"
            f"<td class='mono'>{_e(f['target_hostname'])}</td>"
            f"<td>{_e(status_label(lang, f['status']))}</td></tr>"
        )
    return f'<table class="data">{head}{body}</table>'


def _finding_detail(f: dict, lang: str) -> str:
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
    if f["assignee"]:
        kv.append((t(lang, "fld.assignee"), f["assignee"]))
    if f["risk_accepted_until"]:
        kv.append((t(lang, "fld.risk_until"), _fmt_dt(f["risk_accepted_until"])))
    if f["trace"]:
        tr = f["trace"]
        kv.append(
            (
                t(lang, "fld.trace"),
                f"{tr['method']} {tr['path']} · {tr['source_section']} ({tr['spec_filename']})",
            )
        )
    kvhtml = "".join(f"<tr><td>{_e(k)}</td><td>{_e(str(v))}</td></tr>" for k, v in kv)

    res = f.get("resolution")
    reshtml = ""
    if res:
        refs = " · ".join(_e(r) for r in res["references"])
        code = f"<pre>{_e(res['code_example'])}</pre>" if res["code_example"] else ""
        reshtml = (
            f'<div class="res"><div class="lbl">{_e(t(lang, "res.title"))}: {_e(res["title"])}</div>'
            f'<div class="lbl">{_e(t(lang, "res.short_term"))}</div><div>{_e(res["short_term"])}</div>'
            f'<div class="lbl">{_e(t(lang, "res.permanent"))}</div><div>{_e(res["permanent_fix"])}</div>'
            f"{code}"
            + (
                f'<div class="lbl">{_e(t(lang, "res.references"))}</div><div class="muted">{refs}</div>'
                if refs
                else ""
            )
            + "</div>"
        )
    evidence = f"<div class='muted' style='margin-top:6px'>{_e(t(lang, 'fld.evidence'))}</div><pre>{_e(f['evidence'] or '—')}</pre>"
    return (
        f'<div class="finding"><div class="h">{_sev_chip(lang, f["severity"])}'
        f'<span class="t">{_e(f["title"])}</span>'
        f'<span class="pill">{_e((f["priority"] or "").upper())}</span></div>'
        f'<p class="muted">{_e(f["description"])}</p>'
        f'<table class="kv">{kvhtml}</table>{evidence}{reshtml}</div>'
    )


def _doc(css_body: str, inner: str) -> str:
    return f"<!doctype html><html><head><meta charset='utf-8'><style>{css_body}</style></head><body>{inner}</body></html>"


def render_html(
    dataset: dict, kind: str, lang: str, delta: dict | None = None, base_meta: dict | None = None
) -> str:
    title_key = f"title.{kind}"
    cover = _cover(dataset, lang, title_key)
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
        top = [f for f in dataset["findings"] if f["priority"] in ("p1", "p2")][:10]
        inner = (
            cover
            + f"<p>{_e(intro)}</p>"
            + _stat_cards(dataset, lang)
            + f"<h2>{_e(t(lang, 'sec.by_severity'))}</h2>"
            + _severity_breakdown(dataset, lang)
            + (
                f"<h2>{_e(t(lang, 'sec.key_findings'))}</h2>" + _findings_table(top, lang)
                if top
                else ""
            )
        )
    elif kind == "technical":
        tgt = ", ".join(_e(x["hostname"]) for x in dataset["targets"])
        inner = (
            cover
            + f"<h2>{_e(t(lang, 'sec.scope_auth'))}</h2><p class='mono'>{tgt}</p>"
            + f"<p class='muted'>{_e(t(lang, 'method.text'))}</p>"
            + _stat_cards(dataset, lang)
            + f"<h2>{_e(t(lang, 'sec.all_findings'))} ({stats['total']})</h2>"
            + "".join(_finding_detail(f, lang) for f in dataset["findings"])
        )
    elif kind == "delta":
        d = delta or {}
        since = _fmt_dt(base_meta["generated_at"]) if base_meta else t(lang, "delta.baseline")
        sections = ""
        groups = [
            ("delta.new", d.get("new", [])),
            ("delta.reopened", d.get("reopened", [])),
            ("delta.resolved", d.get("newly_resolved", [])),
            ("delta.accepted", d.get("newly_accepted", [])),
            ("delta.still_open", d.get("still_open", [])),
        ]
        any_change = any(items for _, items in groups[:4])
        if not any_change and not d:
            sections = f"<p>{_e(t(lang, 'delta.none'))}</p>"
        else:
            for key, items in groups:
                if items:
                    sections += f"<h2>{_e(t(lang, key))} ({len(items)})</h2>" + _findings_table(
                        items, lang
                    )
        inner = (
            cover
            + f"<p class='muted'>{_e(t(lang, 'delta.since'))}: {_e(since)}</p>"
            + _stat_cards(dataset, lang)
            + sections
        )
    elif kind == "closure":
        eng = dataset["engagement"]
        p = [
            t(lang, "closure.subject", eng=eng["name"]),
            t(lang, "closure.body1", org=eng["organization"], eng=eng["name"], window=_window(eng)),
            t(
                lang,
                "closure.body2",
                total=stats["total"],
                resolved=stats["resolved"],
                accepted=stats["risk_accepted"],
            ),
            t(lang, "closure.body3"),
        ]
        body = "".join(f"<p>{_e(x)}</p>" for x in p)
        sign = (
            f'<div class="sign"><p>{_e(t(lang, "closure.regards"))}</p>'
            f'<p><strong>RiftScope</strong><br><span class="muted">{_e(t(lang, "closure.prepared_by"))}: '
            f"{_e(dataset['meta']['generated_by'])}</span><br>"
            f'<span class="muted">{_fmt_dt(date.today().isoformat())}</span></p></div>'
        )
        inner = cover + f'<div class="letter">{body}{sign}</div>'
    else:
        inner = cover

    return _doc(_css(), inner)
