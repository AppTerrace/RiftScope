"""HTML renderer for the human reports (executive, technical, delta, closure).

One template set, driven by `kind` and `lang`, consuming the single-source
dataset. The HTML is print-styled (A4) and handed to Chromium to make the PDF.

Charts are plain HTML/CSS and inline SVG: the API runs air-gapped, so nothing is
loaded from a CDN, and every chart prints its numbers (legend counts, direct
labels or cell values) so no value depends on colour alone.

Colour, validated with the data-viz palette checker:
  * severity is ordinal — one red ramp, darkest = critical, plus neutral gray for
    informational; always shown with its label;
  * remediation status uses the categorical palette in its fixed order;
  * the risk matrix uses a single-hue blue ramp.
"""

from __future__ import annotations

import math
from datetime import date, datetime
from html import escape as _e

from app.reporting.i18n import sev_label, status_label, t

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_COLOR = {
    "critical": "#7f1d1d",
    "high": "#b42318",
    "medium": "#e04f3a",
    "low": "#f08c78",
    "info": "#a3a8b0",
}
# Gauge segments, left to right: least to most severe.
_RATING_ORDER = ["minimal", "low", "medium", "high", "critical"]
_RATING_COLOR = {**SEV_COLOR, "minimal": SEV_COLOR["info"]}

_GROUP_ORDER = ["open", "in_remediation", "resolved", "risk_accepted", "false_positive"]
_GROUP_COLOR = {
    "open": "#2a78d6",
    "in_remediation": "#eb6834",
    "resolved": "#1baf7a",
    "risk_accepted": "#eda100",
    "false_positive": "#e87ba4",
}
_MATRIX_RAMP = ["#8ab4e6", "#5f96dc", "#3a78cc", "#1f57a6"]


# ── formatting ───────────────────────────────────────────────────────────────


def _fmt_dt(iso: str | None) -> str:
    if not iso:
        return "—"
    try:
        return datetime.fromisoformat(iso).strftime("%d %b %Y")
    except ValueError:
        return iso


def _window(eng: dict) -> str:
    return f"{_fmt_dt(eng['window_start'])} – {_fmt_dt(eng['window_end'])}"


def _rating_label(lang: str, rating: str) -> str:
    return t(lang, "rating.minimal") if rating == "minimal" else sev_label(lang, rating)


def _plural(lang: str, n: int, key: str) -> str:
    return t(lang, f"{key}.one" if n == 1 else f"{key}.many", n=n)


# ── stylesheet ───────────────────────────────────────────────────────────────


def _css(lang: str) -> str:
    footer = _e(t(lang, "common.footer")).replace('"', "'")
    return """
@page { size: A4; margin: 18mm 16mm 20mm 16mm;
  @bottom-left { content: "%FOOTER%"; font: 8px "Liberation Sans", Arial, sans-serif; color: #8a8f98; }
  @bottom-right { content: counter(page) " / " counter(pages); font: 8px "Liberation Sans", Arial, sans-serif; color: #8a8f98; } }
@page cover { margin: 0; @bottom-left { content: none; } @bottom-right { content: none; } }
* { box-sizing: border-box; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
html, body { margin: 0; }
body { font: 10.5px/1.55 "Liberation Sans", Arial, Helvetica, sans-serif; color: #16181d; }
.mono { font-family: "Liberation Mono", "DejaVu Sans Mono", Menlo, Consolas, monospace; }
.muted { color: #5b616b; } .subtle { color: #8a8f98; }
h1, h2, h3 { color: #0b0c0f; margin: 0; }
h2.sec { font-size: 15px; letter-spacing: -0.01em; margin: 0 0 4px; }
.sec-head { display: flex; align-items: baseline; gap: 10px; border-bottom: 1.5px solid #0b0c0f;
  padding-bottom: 5px; margin: 22px 0 12px; break-after: avoid; }
.sec-head .num { font: 600 10px "Liberation Mono", monospace; color: #8a8f98; }
.sec-head .lead { margin-left: auto; font-size: 9px; color: #8a8f98; }
h3 { font-size: 11.5px; margin: 0 0 6px; }
.eyebrow { font-size: 8.5px; letter-spacing: 0.16em; text-transform: uppercase; color: #8a8f98; }
p { margin: 0 0 8px; }
.page-break { break-before: page; }
.avoid { break-inside: avoid; }

/* cover */
.cover { page: cover; height: 297mm; display: flex; flex-direction: column; break-after: page; }
.cover .band { background: #111318; color: #f4f5f7; padding: 22mm 18mm 16mm; }
.cover .band .brand { display: flex; justify-content: space-between; align-items: center; }
.cover .band .brand .name { font: 700 11px "Liberation Mono", monospace; letter-spacing: 0.28em; }
.cover .band .conf { font-size: 8.5px; letter-spacing: 0.18em; border: 1px solid #e04f3a; color: #f08c78;
  padding: 3px 8px; border-radius: 3px; }
.cover .band h1 { color: #fff; font-size: 30px; line-height: 1.15; letter-spacing: -0.02em; margin: 26mm 0 6px; }
.cover .band .for { font-size: 14px; color: #c9ccd2; }
.cover .body { flex: 1; padding: 14mm 18mm; display: flex; flex-direction: column; gap: 10mm; }
.cover .grid { display: grid; grid-template-columns: 1fr 210px; gap: 12mm; align-items: start; }
.meta { width: 100%; border-collapse: collapse; }
.meta td { padding: 6px 0; border-bottom: 1px solid #eceef1; vertical-align: top; font-size: 10.5px; }
.meta td:first-child { color: #5b616b; width: 42%; }
.rating-box { border: 1px solid #e3e6ea; border-radius: 8px; padding: 12px 14px 10px; text-align: center; }
.rating-box .lbl { font-size: 8.5px; letter-spacing: 0.14em; text-transform: uppercase; color: #5b616b; }
.rating-box .val { font-size: 20px; font-weight: 700; margin-top: 2px; }
.rating-box .sub { font-size: 9px; color: #5b616b; margin-top: 2px; }
.cover .foot { margin-top: auto; font-size: 8.5px; color: #8a8f98; border-top: 1px solid #eceef1; padding-top: 8px; }

/* narrative + tiles */
.summary { font-size: 11.5px; line-height: 1.6; margin: 0 0 14px; }
.tiles { display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin: 0 0 16px; }
.tile { border: 1px solid #e3e6ea; border-radius: 6px; padding: 9px 11px; }
.tile .n { font-size: 22px; font-weight: 700; letter-spacing: -0.02em; line-height: 1.1; }
.tile .l { font-size: 8.5px; letter-spacing: 0.08em; text-transform: uppercase; color: #5b616b; margin-top: 3px; }
.tile .s { font-size: 8.5px; color: #8a8f98; margin-top: 1px; }

/* chart cards */
.cards2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 10px; }
.card { border: 1px solid #e3e6ea; border-radius: 6px; padding: 10px 12px 12px; break-inside: avoid; }
.card h3 { font-size: 10.5px; }
.card .cap { font-size: 8.5px; color: #8a8f98; margin: -3px 0 8px; }
.hbar { display: grid; grid-template-columns: 92px 1fr 26px; align-items: center; gap: 8px; margin: 5px 0; }
.hbar .k { display: flex; align-items: center; gap: 6px; font-size: 9.5px; white-space: nowrap; overflow: hidden; }
.hbar .track { height: 9px; background: #f1f2f4; border-radius: 0 4px 4px 0; }
.hbar .fill { height: 9px; border-radius: 0 4px 4px 0; min-width: 0; }
.hbar .v { text-align: right; font: 9.5px "Liberation Mono", monospace; }
.hbar.wide { grid-template-columns: 168px 1fr 26px; }
.hbar.wide .k { white-space: normal; line-height: 1.25; }
.sw { display: inline-block; width: 8px; height: 8px; border-radius: 2px; flex: none; }
.stack { display: flex; gap: 2px; height: 14px; margin: 4px 0 10px; }
.stack span { display: block; height: 14px; }
.stack span:first-child { border-radius: 3px 0 0 3px; } .stack span:last-child { border-radius: 0 3px 3px 0; }
.stack span:only-child { border-radius: 3px; }
.legend { display: grid; grid-template-columns: 1fr 1fr; gap: 4px 12px; font-size: 9.5px; }
.legend div { display: flex; align-items: center; gap: 6px; }
.legend b { margin-left: auto; font: 400 9.5px "Liberation Mono", monospace; }
.meter { height: 8px; background: #f1f2f4; border-radius: 4px; overflow: hidden; margin: 6px 0 3px; }
.meter span { display: block; height: 8px; background: #1baf7a; border-radius: 4px; }
.matrix { width: 100%; border-collapse: separate; border-spacing: 2px; font-size: 9px; }
.matrix th { font-weight: 400; color: #5b616b; text-align: left; padding: 2px 4px; }
.matrix th.c { text-align: center; }
.matrix td { text-align: center; height: 20px; border-radius: 3px; font: 9.5px "Liberation Mono", monospace; }

/* tables */
table.data { width: 100%; border-collapse: collapse; font-size: 9.5px; }
table.data th { text-align: left; font-size: 8px; letter-spacing: 0.08em; text-transform: uppercase; color: #5b616b;
  font-weight: 600; border-bottom: 1px solid #c9ccd2; padding: 5px 6px; }
table.data td { border-bottom: 1px solid #eceef1; padding: 6px; vertical-align: top; }
table.data tr { break-inside: avoid; }
table.data thead { display: table-header-group; }
table.data .ref { font: 9px "Liberation Mono", monospace; color: #5b616b; white-space: nowrap; }
.sev { display: inline-flex; align-items: center; gap: 5px; white-space: nowrap; font-weight: 600; }
.pill { display: inline-block; font: 600 8.5px "Liberation Mono", monospace; border: 1px solid #c9ccd2;
  border-radius: 3px; padding: 0 4px; color: #3b4048; white-space: nowrap; }

/* roadmap */
.roadmap { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; }
.lane { border: 1px solid #e3e6ea; border-radius: 6px; padding: 8px 9px; break-inside: avoid; }
.lane .when { font-size: 8.5px; letter-spacing: 0.1em; text-transform: uppercase; color: #5b616b; }
.lane .due { font-size: 13px; font-weight: 700; margin: 1px 0 6px; }
.lane .item { border-top: 1px solid #eceef1; padding: 5px 0; font-size: 9px; line-height: 1.4; }
.lane .item .refs { font: 8px "Liberation Mono", monospace; color: #8a8f98; margin-top: 2px; }
.lane .none { font-size: 9px; color: #8a8f98; }

/* finding cards */
.finding { border: 1px solid #e3e6ea; border-radius: 6px; margin: 0 0 12px; overflow: hidden; break-inside: avoid; }
.finding .fh { display: grid; grid-template-columns: 1fr auto; gap: 12px; align-items: center;
  padding: 9px 12px; border-left: 5px solid #a3a8b0; background: #fafbfc; border-bottom: 1px solid #eceef1; }
.finding .fh .ref { font: 600 9px "Liberation Mono", monospace; color: #5b616b; }
.finding .fh .t { font-size: 12.5px; font-weight: 700; margin-top: 1px; }
.score { text-align: center; min-width: 64px; }
.score .n { font-size: 17px; font-weight: 700; line-height: 1; }
.score .l { font-size: 7.5px; letter-spacing: 0.08em; text-transform: uppercase; color: #5b616b; margin-top: 3px; }
.finding .fb { padding: 10px 12px; }
.facts { display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px 14px; margin: 0 0 10px; font-size: 9.5px; }
.facts .k { font-size: 7.5px; letter-spacing: 0.08em; text-transform: uppercase; color: #8a8f98; }
.facts .v { overflow-wrap: anywhere; }
.blk { margin: 0 0 9px; }
.blk .k { font-size: 8px; letter-spacing: 0.1em; text-transform: uppercase; color: #5b616b; font-weight: 600; margin-bottom: 3px; }
pre { background: #f6f7f8; border: 1px solid #e3e6ea; border-radius: 4px; padding: 7px 9px; font: 8.5px/1.45 "Liberation Mono", monospace;
  white-space: pre-wrap; overflow-wrap: anywhere; margin: 0; }
.fix { border: 1px solid #cfe9df; background: #f3fbf8; border-radius: 5px; padding: 9px 11px; }
.fix .head { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; margin-bottom: 6px; }
.fix .head b { font-size: 10.5px; }
.fix .src { font-size: 8px; color: #5b616b; }
.fix .cols { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 6px; }
.fix .refs { font-size: 8.5px; color: #3a78cc; overflow-wrap: anywhere; }
.toc { width: 100%; border-collapse: collapse; font-size: 11px; }
.toc td { padding: 6px 0; border-bottom: 1px solid #eceef1; }
.toc td:first-child { width: 34px; font: 10px "Liberation Mono", monospace; color: #8a8f98; }
.note { border-left: 3px solid #eda100; background: #fffaf0; padding: 7px 10px; font-size: 9.5px; margin: 0 0 10px; }
.letter { max-width: 150mm; font-size: 11px; line-height: 1.65; } .letter p { margin: 0 0 12px; }
.sign { margin-top: 30px; }
""".replace("%FOOTER%", footer)


# ── small pieces ─────────────────────────────────────────────────────────────


def _sev(lang: str, sev: str) -> str:
    return f'<span class="sev"><span class="sw" style="background:{SEV_COLOR[sev]}"></span>{_e(sev_label(lang, sev))}</span>'


def _sec(num: str, title: str, lead: str = "") -> str:
    lead_html = f'<span class="lead">{_e(lead)}</span>' if lead else ""
    return f'<div class="sec-head"><span class="num">{_e(num)}</span><h2 class="sec">{_e(title)}</h2>{lead_html}</div>'


def _gauge(rating: str) -> str:
    """Semicircle in five ordered segments with a needle on the rating."""
    cx, cy, r, w = 90, 86, 70, 15
    gap = 2.2  # degrees between segments
    parts = []
    for i, name in enumerate(_RATING_ORDER):
        a0 = math.radians(180 - i * 36 - gap / 2) if i else math.radians(180)
        a1 = math.radians(180 - (i + 1) * 36 + gap / 2) if i < 4 else 0.0
        x0, y0 = cx + r * math.cos(a0), cy - r * math.sin(a0)
        x1, y1 = cx + r * math.cos(a1), cy - r * math.sin(a1)
        parts.append(
            f'<path d="M{x0:.1f} {y0:.1f} A{r} {r} 0 0 1 {x1:.1f} {y1:.1f}" fill="none" '
            f'stroke="{_RATING_COLOR[name]}" stroke-width="{w}" '
            f'opacity="{1 if name == rating else 0.35}"/>'
        )
    idx = _RATING_ORDER.index(rating)
    a = math.radians(180 - (idx + 0.5) * 36)
    nx, ny = cx + (r - 22) * math.cos(a), cy - (r - 22) * math.sin(a)
    needle = (
        f'<line x1="{cx}" y1="{cy}" x2="{nx:.1f}" y2="{ny:.1f}" stroke="#16181d" '
        f'stroke-width="2.5" stroke-linecap="round"/><circle cx="{cx}" cy="{cy}" r="5" fill="#16181d"/>'
    )
    return f'<svg viewBox="0 0 180 96" width="180" height="96" role="img">{"".join(parts)}{needle}</svg>'


def _rating_box(dataset: dict, lang: str) -> str:
    stats = dataset["stats"]
    rating = stats["risk_rating"]
    return (
        f'<div class="rating-box"><div class="lbl">{_e(t(lang, "rating.overall"))}</div>'
        f"{_gauge(rating)}"
        f'<div class="val">{_e(_rating_label(lang, rating))}</div>'
        f'<div class="sub">{_e(t(lang, f"rating.{rating}.desc"))}</div></div>'
    )


def _cover(dataset: dict, lang: str, kind: str, with_rating: bool = True, extra: str = "") -> str:
    eng = dataset["engagement"]
    meta = dataset["meta"]
    cov = dataset["coverage"]
    rows = [
        (t(lang, "common.prepared_for"), eng["organization"]),
        (t(lang, "common.engagement"), eng["name"]),
        (t(lang, "common.window"), _window(eng)),
        (t(lang, "common.targets"), ", ".join(x["hostname"] for x in dataset["targets"]) or "—"),
        (t(lang, "common.authorized_by"), eng["roe_signed_by"] or "—"),
        (
            t(lang, "common.last_scan"),
            _fmt_dt(cov["last_scan_at"]) if cov["last_scan_at"] else t(lang, "common.no_scan"),
        ),
        (t(lang, "common.generated"), f"{_fmt_dt(meta['generated_at'])} · {meta['generated_by']}"),
    ]
    rowhtml = "".join(f"<tr><td>{_e(k)}</td><td>{_e(str(v))}</td></tr>" for k, v in rows)
    side = _rating_box(dataset, lang) if with_rating else ""
    return f"""<section class="cover">
  <div class="band">
    <div class="brand"><span class="name">RIFTSCOPE</span><span class="conf">{_e(t(lang, "common.confidential"))}</span></div>
    <h1>{_e(t(lang, f"title.{kind}"))}</h1>
    <div class="for">{_e(eng["name"])} · {_e(eng["organization"])}</div>
  </div>
  <div class="body">
    <div class="grid"><table class="meta">{rowhtml}</table>{side}</div>
    {extra}
    <div class="foot">{_e(t(lang, "common.distribution"))}</div>
  </div>
</section>"""


# ── summary page (shared by executive and technical) ────────────────────────


def _narrative(dataset: dict, lang: str) -> str:
    s = dataset["stats"]
    rating = s["risk_rating"]
    parts = [t(lang, "exec.rating", rating=_rating_label(lang, rating))]
    if s["open"] == 0:
        parts.append(t(lang, "exec.clean"))
    else:
        breakdown = ", ".join(
            f"{s['open_by_severity'][sev]} {sev_label(lang, sev)}"
            for sev in SEV_ORDER
            if s["open_by_severity"][sev]
        )
        parts.append(
            t(
                lang,
                "exec.open",
                open=_plural(lang, s["open"], "n.finding"),
                targets=_plural(lang, len(dataset["targets"]), "n.target"),
                breakdown=breakdown,
            )
        )
        urgent = s["open_by_severity"]["critical"] + s["open_by_severity"]["high"]
        if urgent:
            parts.append(t(lang, "exec.urgent", n=urgent))
        elif s["open_by_severity"]["medium"]:
            parts.append(t(lang, "exec.medium", n=s["open_by_severity"]["medium"]))
        else:
            parts.append(t(lang, "exec.hardening"))
        if dataset["categories"]:
            top = dataset["categories"][0]
            parts.append(t(lang, "exec.theme", name=top["name"], n=top["count"]))
    parts.append(t(lang, "exec.progress", pct=s["remediation_pct"]))
    if s["not_observed"]:
        parts.append(t(lang, "exec.not_observed", n=s["not_observed"]))
    return f'<p class="summary">{_e(" ".join(parts))}</p>'


def _tiles(dataset: dict, lang: str) -> str:
    s = dataset["stats"]
    cov = dataset["coverage"]
    urgent = s["open_by_severity"]["critical"] + s["open_by_severity"]["high"]
    tiles = [
        (str(s["open"]), t(lang, "tile.open"), t(lang, "tile.of_total", n=s["total"])),
        (str(urgent), t(lang, "tile.urgent"), t(lang, "tile.urgent_sub")),
        (f"{s['remediation_pct']}%", t(lang, "tile.remediated"), t(lang, "tile.remediated_sub")),
        (str(len(dataset["targets"])), t(lang, "tile.targets"), t(lang, "tile.targets_sub")),
        (
            str(cov["scans_completed"]),
            t(lang, "tile.scans"),
            t(lang, "tile.requests", n=f"{cov['requests_latest']:,}"),
        ),
    ]
    return (
        '<div class="tiles">'
        + "".join(
            f'<div class="tile"><div class="n">{_e(n)}</div><div class="l">{_e(lbl)}</div>'
            f'<div class="s">{_e(sub)}</div></div>'
            for n, lbl, sub in tiles
        )
        + "</div>"
    )


def _severity_chart(dataset: dict, lang: str) -> str:
    by = dataset["stats"]["open_by_severity"]
    peak = max(max(by.values()), 1)
    rows = "".join(
        f'<div class="hbar"><span class="k"><span class="sw" style="background:{SEV_COLOR[s]}"></span>'
        f"{_e(sev_label(lang, s))}</span>"
        f'<span class="track"><span class="fill" style="display:block;width:{by[s] / peak * 100:.1f}%;'
        f'background:{SEV_COLOR[s]}"></span></span><span class="v">{by[s]}</span></div>'
        for s in SEV_ORDER
    )
    return (
        f'<div class="card"><h3>{_e(t(lang, "chart.by_severity"))}</h3>'
        f'<div class="cap">{_e(t(lang, "chart.by_severity_cap"))}</div>{rows}</div>'
    )


def _status_chart(dataset: dict, lang: str) -> str:
    s = dataset["stats"]
    groups = s["by_status_group"]
    total = sum(groups.values())
    segs = "".join(
        f'<span style="flex:{groups[g]};background:{_GROUP_COLOR[g]}"></span>'
        for g in _GROUP_ORDER
        if groups[g]
    )
    legend = "".join(
        f'<div><span class="sw" style="background:{_GROUP_COLOR[g]}"></span>'
        f"{_e(t(lang, f'group.{g}'))}<b>{groups[g]}</b></div>"
        for g in _GROUP_ORDER
    )
    stack = f'<div class="stack">{segs}</div>' if total else '<div class="stack"></div>'
    return (
        f'<div class="card"><h3>{_e(t(lang, "chart.status"))}</h3>'
        f'<div class="cap">{_e(t(lang, "chart.status_cap", n=total))}</div>{stack}'
        f'<div class="legend">{legend}</div>'
        f'<div class="meter"><span style="width:{s["remediation_pct"]}%"></span></div>'
        f'<div class="subtle" style="font-size:8.5px">{_e(t(lang, "chart.meter", pct=s["remediation_pct"]))}</div></div>'
    )


def _categories_chart(dataset: dict, lang: str) -> str:
    cats = dataset["categories"]
    if not cats:
        body = f'<p class="subtle">{_e(t(lang, "chart.none_open"))}</p>'
    else:
        peak = max(c["count"] for c in cats)
        body = "".join(
            f'<div class="hbar wide"><span class="k" title="{_e(c["cwe"])}">{_e(c["name"])}</span>'
            f'<span class="track"><span class="fill" style="display:block;width:{c["count"] / peak * 100:.1f}%;'
            f'background:#2a78d6"></span></span><span class="v">{c["count"]}</span></div>'
            for c in cats
        )
    return (
        f'<div class="card"><h3>{_e(t(lang, "chart.categories"))}</h3>'
        f'<div class="cap">{_e(t(lang, "chart.categories_cap"))}</div>{body}</div>'
    )


def _matrix_chart(dataset: dict, lang: str) -> str:
    grid = dataset["matrix"]
    peak = max((v for row in grid.values() for v in row.values()), default=0)
    head = (
        f"<tr><th></th><th class='c'>{_e(t(lang, 'conf.high'))}</th>"
        f"<th class='c'>{_e(t(lang, 'conf.medium'))}</th><th class='c'>{_e(t(lang, 'conf.low'))}</th></tr>"
    )
    body = ""
    for sev in SEV_ORDER:
        cells = ""
        for conf in ("high", "medium", "low"):
            n = grid[sev].get(conf, 0)
            if n == 0 or peak == 0:
                cells += '<td style="background:#f4f5f7;color:#b4b8be">·</td>'
                continue
            step = min(len(_MATRIX_RAMP) - 1, math.ceil(n / peak * len(_MATRIX_RAMP)) - 1)
            ink = "#ffffff" if step >= 2 else "#0b0c0f"
            cells += f'<td style="background:{_MATRIX_RAMP[step]};color:{ink}">{n}</td>'
        body += f"<tr><th>{_sev(lang, sev)}</th>{cells}</tr>"
    return (
        f'<div class="card"><h3>{_e(t(lang, "chart.matrix"))}</h3>'
        f'<div class="cap">{_e(t(lang, "chart.matrix_cap"))}</div>'
        f'<table class="matrix">{head}{body}</table></div>'
    )


def _overview(dataset: dict, lang: str, num: str) -> str:
    return (
        _sec(num, t(lang, "sec.overview"))
        + _narrative(dataset, lang)
        + _tiles(dataset, lang)
        + f'<div class="cards2">{_severity_chart(dataset, lang)}{_status_chart(dataset, lang)}</div>'
        + f'<div class="cards2">{_categories_chart(dataset, lang)}{_matrix_chart(dataset, lang)}</div>'
    )


# ── tables ───────────────────────────────────────────────────────────────────


def _due(lang: str, prio: str | None) -> str:
    return t(lang, f"due.{prio}") if prio else "—"


def _key_findings(findings: list[dict], lang: str, with_action: bool = True) -> str:
    head = (
        f"<tr><th>{_e(t(lang, 'fld.ref'))}</th><th>{_e(t(lang, 'fld.severity'))}</th>"
        f"<th>{_e(t(lang, 'fld.finding'))}</th>"
        + (f"<th>{_e(t(lang, 'fld.action'))}</th>" if with_action else "")
        + f"<th>{_e(t(lang, 'fld.due'))}</th></tr>"
    )
    body = ""
    for f in findings:
        loc = f["target_hostname"] + (f" · {f['endpoint']}" if f["endpoint"] else "")
        body += (
            f"<tr><td class='ref'>{_e(f['ref'])}</td><td>{_sev(lang, f['severity'])}</td>"
            f"<td><b>{_e(f['title'])}</b><br><span class='subtle mono' style='font-size:8.5px'>{_e(loc)}</span></td>"
            + (f"<td>{_e(f['mitigation']['action'])}</td>" if with_action else "")
            + f"<td style='white-space:nowrap'>{_e((f['priority'] or '').upper())} · {_e(_due(lang, f['priority']))}</td></tr>"
        )
    return f'<table class="data"><thead>{head}</thead><tbody>{body}</tbody></table>'


def _findings_index(findings: list[dict], lang: str) -> str:
    head = (
        f"<tr><th>{_e(t(lang, 'fld.ref'))}</th><th>{_e(t(lang, 'fld.severity'))}</th>"
        f"<th>{_e(t(lang, 'fld.finding'))}</th><th>CVSS 4.0</th><th>{_e(t(lang, 'fld.priority'))}</th>"
        f"<th>{_e(t(lang, 'fld.status'))}</th></tr>"
    )
    body = "".join(
        f"<tr><td class='ref'>{_e(f['ref'])}</td><td>{_sev(lang, f['severity'])}</td>"
        f"<td>{_e(f['title'])}<br><span class='subtle mono' style='font-size:8.5px'>"
        f"{_e(f['target_hostname'])}{(' · ' + _e(f['endpoint'])) if f['endpoint'] else ''}</span></td>"
        f"<td class='mono'>{f['cvss4_score']:.1f}</td><td>{_e((f['priority'] or '—').upper())}</td>"
        f"<td>{_e(status_label(lang, f['status']))}</td></tr>"
        for f in findings
    )
    return f'<table class="data"><thead>{head}</thead><tbody>{body}</tbody></table>'


def _roadmap(dataset: dict, lang: str) -> str:
    by_prio = {lane["priority"]: lane for lane in dataset["roadmap"]}
    lanes = ""
    for prio in ("p1", "p2", "p3", "p4"):
        lane = by_prio.get(prio)
        items = (
            "".join(
                f'<div class="item">{_sev(lang, it["worst"])}<div style="margin-top:2px">{_e(it["action"])}</div>'
                f'<div class="refs">{_e(", ".join(it["refs"]))}</div></div>'
                for it in lane["items"]
            )
            if lane
            else f'<div class="none">{_e(t(lang, "road.none"))}</div>'
        )
        lanes += (
            f'<div class="lane"><div class="when">{_e(prio.upper())} · {_e(t(lang, f"road.{prio}"))}</div>'
            f'<div class="due">{_e(t(lang, f"due.{prio}"))}</div>{items}</div>'
        )
    return f'<div class="roadmap">{lanes}</div><p class="subtle" style="margin-top:6px;font-size:8.5px">{_e(t(lang, "road.note"))}</p>'


def _coverage(dataset: dict, lang: str) -> str:
    cov = dataset["coverage"]
    head = (
        f"<tr><th>{_e(t(lang, 'fld.target'))}</th><th>{_e(t(lang, 'cov.scans'))}</th>"
        f"<th>{_e(t(lang, 'cov.last'))}</th><th>{_e(t(lang, 'cov.profile'))}</th>"
        f"<th>{_e(t(lang, 'cov.checks'))}</th><th>{_e(t(lang, 'cov.requests'))}</th></tr>"
    )
    body = "".join(
        f"<tr><td class='mono'>{_e(x['hostname'])}</td><td>{x['scans']}</td>"
        f"<td>{_e(_fmt_dt(x['last_scan_at']))}</td>"
        f"<td>{_e(t(lang, 'profile.' + x['latest_profile']) if x['latest_profile'] else '—')}"
        f"{(' · ' + _e(t(lang, 'intensity.' + x['latest_intensity']))) if x['latest_intensity'] else ''}</td>"
        f"<td>{x['latest_checks']}</td><td class='mono'>{x['latest_requests']:,}</td></tr>"
        for x in cov["targets"]
    )
    return f'<table class="data"><thead>{head}</thead><tbody>{body}</tbody></table>'


def _not_observed(dataset: dict, lang: str, num: str) -> str:
    items = dataset["not_observed"]
    if not items:
        return ""
    return (
        _sec(num, t(lang, "sec.not_observed"), _plural(lang, len(items), "n.finding"))
        + f'<div class="note">{_e(t(lang, "not_observed.text"))}</div>'
        + _findings_index(items, lang)
    )


def _definitions(lang: str, num: str) -> str:
    sev_rows = "".join(
        f"<tr><td>{_sev(lang, s)}</td><td>{_e(t(lang, f'def.{s}'))}</td></tr>" for s in SEV_ORDER
    )
    prio_rows = "".join(
        f"<tr><td class='mono'>{p.upper()}</td><td>{_e(t(lang, f'due.{p}'))}</td>"
        f"<td>{_e(t(lang, f'road.{p}'))}</td></tr>"
        for p in ("p1", "p2", "p3", "p4")
    )
    return (
        _sec(num, t(lang, "sec.definitions"))
        + f'<div class="cards2"><div class="card"><h3>{_e(t(lang, "def.sev_title"))}</h3>'
        f'<table class="data">{sev_rows}</table></div>'
        f'<div class="card"><h3>{_e(t(lang, "def.prio_title"))}</h3>'
        f'<table class="data">{prio_rows}</table>'
        f'<p class="subtle" style="margin-top:6px;font-size:8.5px">{_e(t(lang, "def.cvss"))}</p></div></div>'
    )


# ── finding detail (technical) ───────────────────────────────────────────────


def _fix(f: dict, lang: str) -> str:
    m = f["mitigation"]
    cols = ""
    if m["short_term"]:
        cols += (
            f'<div><div class="k">{_e(t(lang, "res.short_term"))}</div>{_e(m["short_term"])}</div>'
        )
    if m["permanent_fix"]:
        cols += f'<div><div class="k">{_e(t(lang, "res.permanent"))}</div>{_e(m["permanent_fix"])}</div>'
    code = (
        f'<div class="blk" style="margin:4px 0 6px"><pre>{_e(m["code_example"])}</pre></div>'
        if m["code_example"]
        else ""
    )
    refs = (
        f'<div class="refs">{_e(t(lang, "res.references"))}: {" · ".join(_e(r) for r in m["references"])}</div>'
        if m["references"]
        else ""
    )
    summary = (
        f'<p class="muted" style="margin-bottom:6px">{_e(m["summary"])}</p>' if m["summary"] else ""
    )
    return (
        f'<div class="fix blk"><div class="head"><b>{_e(t(lang, "res.title"))}: {_e(m["title"])}</b>'
        f'<span class="src">{_e(t(lang, "src." + m["source"]))}</span></div>{summary}'
        f'<div class="cols">{cols}</div>{code}{refs}</div>'
    )


def _finding_detail(f: dict, lang: str) -> str:
    cwe = f["cwe"] + (f" · {f['cwe_name']}" if f["cwe_name"] else "")
    facts = [
        (t(lang, "fld.target"), f["target_hostname"]),
        (
            t(lang, "fld.location"),
            (f["endpoint"] or "—")
            + (f" · {f['param']}" if f["param"] and f["param"] != f["cve"] else ""),
        ),
        (t(lang, "fld.status"), status_label(lang, f["status"])),
        ("CWE", cwe or "—"),
        ("OWASP", f["owasp_label"] or "—"),
        (
            t(lang, "fld.priority"),
            f"{(f['priority'] or '—').upper()} · {_due(lang, f['priority'])}",
        ),
        (t(lang, "fld.confidence"), t(lang, f"conf.{f['confidence']}")),
        (
            t(lang, "fld.seen"),
            f"{_fmt_dt(f['last_seen_at'])} · {_plural(lang, f['times_seen'], 'n.time')}",
        ),
        (
            t(lang, "fld.engine"),
            t(lang, "engine." + f["engine"])
            + (" · " + t(lang, "fld.manual") if f["is_manual"] else ""),
        ),
    ]
    if f["cve"]:
        facts.insert(5, ("CVE", f["cve"]))
    if f["assignee"]:
        facts.append((t(lang, "fld.assignee"), f["assignee"]))
    if f["risk_accepted_until"]:
        facts.append((t(lang, "fld.risk_until"), _fmt_dt(f["risk_accepted_until"])))
    if f["trace"]:
        tr = f["trace"]
        facts.append((t(lang, "fld.trace"), f"{tr['method']} {tr['path']}"))
    facts_html = "".join(
        f'<div><div class="k">{_e(k)}</div><div class="v">{_e(str(v))}</div></div>'
        for k, v in facts
    )
    vector = (
        f'<div class="blk"><div class="k">CVSS 4.0</div><div class="mono" style="font-size:8.5px">{_e(f["cvss4_vector"])}</div></div>'
        if f["cvss4_vector"]
        else ""
    )
    desc = (
        f'<div class="blk"><div class="k">{_e(t(lang, "fld.description"))}</div>{_e(f["description"])}</div>'
        if f["description"]
        else ""
    )
    evidence = (
        f'<div class="blk"><div class="k">{_e(t(lang, "fld.evidence"))}</div><pre>{_e(f["evidence"])}</pre></div>'
        if f["evidence"]
        else ""
    )
    notes = (
        f'<div class="blk"><div class="k">{_e(t(lang, "fld.fix_note"))}</div>{_e(f["fix_note"])}</div>'
        if f["fix_note"]
        else ""
    )
    score = f"{f['cvss4_score']:.1f}" if f["cvss4_score"] > 0 else "—"
    return (
        f'<div class="finding"><div class="fh" style="border-left-color:{SEV_COLOR[f["severity"]]}">'
        f'<div><div class="ref">{_e(f["ref"])} · {_sev(lang, f["severity"])}</div><div class="t">{_e(f["title"])}</div></div>'
        f'<div class="score"><div class="n">{score}</div><div class="l">CVSS 4.0</div></div></div>'
        f'<div class="fb"><div class="facts">{facts_html}</div>{desc}{vector}{evidence}{_fix(f, lang)}{notes}</div></div>'
    )


# ── documents ────────────────────────────────────────────────────────────────


def _doc(lang: str, inner: str) -> str:
    return (
        f"<!doctype html><html lang='{_e(lang)}'><head><meta charset='utf-8'>"
        f"<style>{_css(lang)}</style></head><body>{inner}</body></html>"
    )


def _executive(dataset: dict, lang: str) -> str:
    # Open findings, most urgent first (the dataset is already in priority order).
    active = [f for f in dataset["findings"] if f["status"] not in _DONE]
    key = active[:12]
    key_html = (
        _sec("02", t(lang, "sec.key_findings"), _plural(lang, len(active), "n.open"))
        + _key_findings(key, lang)
        + (
            f'<p class="subtle" style="font-size:8.5px;margin-top:4px">'
            f"{_e(t(lang, 'exec.more', n=len(active) - len(key)))}</p>"
            if len(active) > len(key)
            else ""
        )
        if key
        else ""
    )
    return (
        _cover(dataset, lang, "executive")
        + _overview(dataset, lang, "01")
        + '<div class="page-break"></div>'
        + key_html
        + _sec("03", t(lang, "sec.roadmap"))
        + _roadmap(dataset, lang)
        + '<div class="avoid">'
        + _sec("04", t(lang, "sec.coverage"))
        + f'<p class="muted">{_e(t(lang, "method.text"))}</p>'
        + _coverage(dataset, lang)
        + "</div>"
        + _not_observed(dataset, lang, "05")
    )


_DONE = {"closed", "remediated", "risk_accepted", "false_positive"}


def _technical(dataset: dict, lang: str) -> str:
    stats = dataset["stats"]
    sections = [
        ("01", t(lang, "sec.overview")),
        ("02", t(lang, "sec.coverage")),
        ("03", t(lang, "sec.roadmap")),
        ("04", t(lang, "sec.index")),
        ("05", t(lang, "sec.details")),
    ]
    if dataset["not_observed"]:
        sections.append(("A", t(lang, "sec.not_observed")))
    sections.append(("B", t(lang, "sec.definitions")))
    toc = "".join(f"<tr><td>{n}</td><td>{_e(title)}</td></tr>" for n, title in sections)
    contents = (
        f'<div><h3 class="eyebrow" style="margin-bottom:4px">{_e(t(lang, "sec.contents"))}</h3>'
        f'<table class="toc">{toc}</table></div>'
    )
    details = "".join(_finding_detail(f, lang) for f in dataset["findings"]) or (
        f'<p class="muted">{_e(t(lang, "exec.clean"))}</p>'
    )
    return (
        _cover(dataset, lang, "technical", extra=contents)
        + _overview(dataset, lang, "01")
        + '<div class="page-break"></div>'
        + _sec("02", t(lang, "sec.coverage"))
        + f'<p class="muted">{_e(t(lang, "method.text"))}</p>'
        + _coverage(dataset, lang)
        + _sec("03", t(lang, "sec.roadmap"))
        + _roadmap(dataset, lang)
        + _sec("04", t(lang, "sec.index"), _plural(lang, stats["total"], "n.finding"))
        + _findings_index(dataset["findings"], lang)
        + '<div class="page-break"></div>'
        + _sec("05", t(lang, "sec.details"))
        + details
        + _not_observed(dataset, lang, "A")
        + _definitions(lang, "B")
    )


def _delta(dataset: dict, lang: str, delta: dict | None, base_meta: dict | None) -> str:
    d = delta or {}
    since = _fmt_dt(base_meta["generated_at"]) if base_meta else t(lang, "delta.baseline")
    groups = [
        ("delta.new", d.get("new", [])),
        ("delta.reopened", d.get("reopened", [])),
        ("delta.resolved", d.get("newly_resolved", [])),
        ("delta.accepted", d.get("newly_accepted", [])),
        ("delta.no_longer_observed", d.get("no_longer_observed", [])),
        ("delta.still_open", d.get("still_open", [])),
    ]
    tiles = "".join(
        f'<div class="tile"><div class="n">{len(items)}</div><div class="l">{_e(t(lang, key))}</div></div>'
        for key, items in groups[:5]
    )
    sections = ""
    for key, items in groups:
        if items:
            sections += _sec(
                "·", t(lang, key), _plural(lang, len(items), "n.finding")
            ) + _key_findings(items, lang)
    if not sections:
        sections = f"<p>{_e(t(lang, 'delta.none'))}</p>"
    net = d.get("net_change", 0)
    return (
        _cover(dataset, lang, "delta")
        + _sec("01", t(lang, "sec.changes"), f"{t(lang, 'delta.since')}: {since}")
        + f'<p class="summary">{_e(t(lang, "delta.net", n=f"{net:+d}"))}</p>'
        + f'<div class="tiles">{tiles}</div>'
        + sections
        + _overview(dataset, lang, "02")
    )


def _closure(dataset: dict, lang: str) -> str:
    eng = dataset["engagement"]
    stats = dataset["stats"]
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
    return (
        _cover(dataset, lang, "closure", with_rating=False)
        + f'<div class="letter">{body}{sign}</div>'
    )


def render_html(
    dataset: dict, kind: str, lang: str, delta: dict | None = None, base_meta: dict | None = None
) -> str:
    if kind == "executive":
        inner = _executive(dataset, lang)
    elif kind == "technical":
        inner = _technical(dataset, lang)
    elif kind == "delta":
        inner = _delta(dataset, lang, delta, base_meta)
    elif kind == "closure":
        inner = _closure(dataset, lang)
    else:
        inner = _cover(dataset, lang, kind)
    return _doc(lang, inner)
