"""HTML renderer for the human reports (executive, technical, delta, closure).

One template set, driven by `kind` and `lang`, consuming the single-source
dataset. The HTML is print-styled (A4) and handed to Chromium to make the PDF.

The design is "Signal": near-black covers and bands, warm paper, the product's
lime as the one accent. Colours live in `theme.py` (shared with the Word and
Excel renderers) and the stylesheet in `html_css.py`.

Charts are plain HTML/CSS and inline SVG: the API runs air-gapped, so nothing is
loaded from a CDN (the two typefaces are embedded), and every chart prints its
numbers (legend counts, direct labels or cell values) so no value depends on
colour alone:
  * severity is ordinal — one ember ramp, darkest = critical; always shown with
    its label;
  * remediation status is categorical, in a fixed order;
  * the risk matrix is a single-hue ramp, more findings = darker.

Everything that repeats (finding rows, tickets, target rows, delta lists) flows
and breaks across pages; only the cover is a fixed page.
"""

from __future__ import annotations

import math
import re
from datetime import date, datetime
from html import escape as _e

from app.reporting import crypto_text, firm_text, theme
from app.reporting.delta import INTO_OPEN, OUT_OF_OPEN, left_the_body
from app.reporting.delta import LABELLED_GROUPS as DELTA_GROUPS
from app.reporting.html_css import stylesheet
from app.reporting.i18n import (
    attack_text,
    closure_summary,
    confirmed_count,
    coverage_text,
    cvss3_label,
    epss_text,
    evidence_state_text,
    held_count,
    held_tag,
    method_text,
    retest_rows,
    round_line,
    sev_label,
    signed_off_text,
    status_label,
    t,
    top10_tested,
)
from app.reporting.proof import (
    PRINTED_ANSWER_LINES,
    PRINTED_REQUEST_LINES,
    integrity_line,
    printed,
)
from app.reporting.theme import SEV_COLOR, SEV_ORDER, SEVERITY, STATUS, STATUS_ORDER

# Rating scale, left to right: least to most severe, and the ramp step each uses.
_RATING_ORDER = ["minimal", "low", "medium", "high", "critical"]
_RATING_SEV = dict(zip(_RATING_ORDER, ["info", "low", "medium", "high", "critical"], strict=True))

_DONE = {"closed", "remediated", "risk_accepted", "false_positive"}
_PRIORITIES = ("p1", "p2", "p3", "p4")
# How many rows the compact lists show before saying how many more there are.
_COVER_TARGETS = 5
_CHART_TARGETS = 6
_KEY_FINDINGS = 10


# ── formatting ───────────────────────────────────────────────────────────────


def _fmt_dt(iso: str | None) -> str:
    if not iso:
        return "—"
    try:
        return datetime.fromisoformat(iso).strftime("%d %b %Y")
    except ValueError:
        return iso


def _window(eng: dict) -> str:
    # The window is two instants, kept in UTC, shown as days: say which days.
    # (Midnight in Jakarta is the evening before in UTC.)
    return f"{_fmt_dt(eng['window_start'])} – {_fmt_dt(eng['window_end'])} (UTC)"


def _rating_label(lang: str, rating: str) -> str:
    return t(lang, "rating.minimal") if rating == "minimal" else sev_label(lang, rating)


def _plural(lang: str, n: int, key: str) -> str:
    return t(lang, f"{key}.one" if n == 1 else f"{key}.many", n=n)


def _signed(n: int) -> str:
    """A change with its sign, using a real minus."""
    return f"+{n}" if n > 0 else f"−{abs(n)}" if n < 0 else "0"


def _pretty(value: str) -> str:
    return value.replace("_", " ").capitalize() if value else "—"


def _active(f: dict) -> bool:
    return f["status"] not in _DONE


# ── small pieces ─────────────────────────────────────────────────────────────


def _mark(size: int, edge: str = "#2a2a2f") -> str:
    """The RiftScope mark: a scope reticle with the lime signal across it."""
    return (
        f'<svg class="mark" width="{size}" height="{size}" viewBox="0 0 24 24" aria-hidden="true">'
        f'<rect x="0.5" y="0.5" width="23" height="23" rx="5" fill="{theme.INK}" stroke="{edge}"/>'
        '<circle cx="12" cy="12" r="6.25" fill="none" stroke="#ededef" stroke-width="1.4"/>'
        '<path d="M12 3.5v3M12 17.5v3M3.5 12h3M17.5 12h3" stroke="#ededef" stroke-width="1.4" '
        'stroke-linecap="round"/>'
        f'<path d="M9.4 14.6 14.6 9.4" stroke="{theme.LIME}" stroke-width="1.6" stroke-linecap="round"/>'
        f'<circle cx="12" cy="12" r="1.15" fill="{theme.LIME}"/></svg>'
    )


_LOGO_TYPES = ("image/png", "image/jpeg")


def _brand(dataset: dict, size: int = 26, cls: str = "") -> str:
    """The letterhead: the testing firm's logo, or its name where it has no
    logo. Whose report it is — never the product's. Empty where no firm is
    named (app/report_identity.py)."""
    identity = dataset.get("identity") or {}
    name = identity.get("firm_name") or ""
    logo = identity.get("logo") or {}
    if logo.get("data") and logo.get("content_type") in _LOGO_TYPES:
        # On a plate of its own: a logo drawn for white paper would vanish on
        # the dark bands.
        inner = (
            f'<span class="logo"><img alt="{_e(name)}" style="height:{size}px" '
            f'src="data:{logo["content_type"]};base64,{_e(logo["data"])}"></span>'
        )
    else:
        inner = f"<span>{_e(name)}</span>" if name else ""
    return f'<div class="brand {cls}">{inner}</div>'


def _produced(lang: str, extra: str = "") -> str:
    """The one line that names the product: it produced the document."""
    tail = f" · {_e(extra)}" if extra else ""
    return f'<span class="made">{_mark(11)}{_e(t(lang, "common.produced_with"))}{tail}</span>'


def _conf(dataset: dict, lang: str) -> str:
    return f'<span class="conf">{_e(firm_text.marking(dataset, lang))}</span>'


def _version_text(dataset: dict, lang: str) -> str:
    """ "Version 2 · replaces version 1 of 12 Nov 2026", or "" where the
    report was not given a version."""
    line = firm_text.version_line(dataset, lang, _fmt_dt)
    return f"{t(lang, 'common.version')} {line}" if line else ""


def _version_html(dataset: dict, lang: str) -> str:
    line = _version_text(dataset, lang)
    return f'<br><span class="dim">{_e(line)}</span>' if line else ""


def _sw(colour: str) -> str:
    return f'<i class="sw" style="background:{colour}"></i>'


def _chip(lang: str, sev: str) -> str:
    fill, ink = SEVERITY[sev]
    return f'<span class="chip" style="background:{fill};color:{ink}">{_e(sev_label(lang, sev))}</span>'


def _status_tag(lang: str, status: str, cls: str = "") -> str:
    colour = theme.STATUS_COLOR[theme.STATUS_GROUP_OF.get(status, "open")]
    return (
        f'<span class="st {cls}"><i style="background:{colour}"></i>'
        f"{_e(status_label(lang, status))}</span>"
    )


def _prio(priority: str | None) -> str:
    if not priority:
        return '<span class="pb pb-none">—</span>'
    fill, ink = theme.PRIORITY.get(priority, theme.PRIORITY["p4"])
    return (
        f'<span class="pb pb-{_e(priority)}" style="background:{fill};color:{ink}">'
        f"{_e(priority.upper())}</span>"
    )


def _due(lang: str, prio: str | None) -> str:
    return t(lang, f"due.{prio}") if prio else "—"


def _sec(num: str, title: str, meta: str = "", cls: str = "") -> str:
    meta_html = f'<span class="sh-m">{_e(meta)}</span>' if meta else ""
    # A part of a numbered section has a heading and no number of its own.
    num_html = f'<span class="sh-n">{_e(num)}</span>' if num else ""
    return (
        f'<div class="sh {cls}">{num_html}<h2>{_e(title)}</h2><i class="sh-r"></i>{meta_html}</div>'
    )


def _loc(f: dict) -> str:
    parts = [f["target_hostname"], f["endpoint"]]
    if f["param"] and f["param"] != f["cve"]:
        parts.append(f["param"])
    return " · ".join(p for p in parts if p)


def _segbar(parts: list[tuple[int, str, str]]) -> str:
    """One whole split into parts: (value, fill, text colour). A segment wide
    enough carries its count; every count is also in the legend beside it."""
    total = sum(v for v, _, _ in parts)
    if not total:
        return '<div class="seg none"></div>'
    segs = "".join(
        f'<i style="flex:{v} 0 0;background:{fill};color:{ink}">{v if v / total >= 0.07 else ""}</i>'
        for v, fill, ink in parts
        if v > 0
    )
    return f'<div class="seg">{segs}</div>'


def _thinbar(by_sev: dict[str, int], scale_max: int) -> str:
    total = sum(by_sev.values())
    if not total or not scale_max:
        return ""
    segs = "".join(
        f'<i style="flex:{by_sev[s]} 0 0;background:{SEV_COLOR[s]}"></i>'
        for s in SEV_ORDER
        if by_sev[s]
    )
    return f'<div class="thin" style="width:{total / scale_max * 100:.2f}%">{segs}</div>'


def _per_target(dataset: dict) -> list[dict]:
    """Findings per target, in the order of ``dataset["targets"]`` (which is the
    order of the coverage rows): how many the report holds and how many are open
    at each severity."""
    rows = [
        {"hostname": tg["hostname"], "findings": 0, "open": dict.fromkeys(SEV_ORDER, 0)}
        for tg in dataset["targets"]
    ]
    by_id = {tg.get("id"): row for tg, row in zip(dataset["targets"], rows, strict=True)}
    by_host = {row["hostname"]: row for row in reversed(rows)}
    for f in dataset["findings"]:
        row = by_id.get(f.get("target_id")) or by_host.get(f["target_hostname"])
        if row is None:
            continue
        row["findings"] += 1
        if _active(f):
            row["open"][f["severity"]] += 1
    return rows


# ── cover ────────────────────────────────────────────────────────────────────


def _motif(cx: int, cy: int, fade_y: int) -> str:
    """The cover's scope: the mark enlarged into rings, ticks and a lime sweep.
    Decorative only — it carries no data."""

    def pol(r: float, deg: float) -> tuple[str, str]:
        return f"{r * math.cos(math.radians(deg)):.1f}", f"{r * math.sin(math.radians(deg)):.1f}"

    def wedge(r: float, a0: float, a1: float) -> str:
        (x0, y0), (x1, y1) = pol(r, a0), pol(r, a1)
        return f"M0 0L{x0} {y0}A{r} {r} 0 0 1 {x1} {y1}Z"

    lead, span, steps = -45, 64, 32
    sweep = "".join(
        f'<path d="{wedge(350, lead - span + i * span / steps, lead - span + (i + 1) * span / steps + 0.12)}" '
        f'fill="{theme.LIME}" opacity="{0.012 + 0.2 * ((i + 1) / steps) ** 2.2:.3f}"/>'
        for i in range(steps)
    )
    lx, ly = pol(350, lead)
    bx, by = pol(172, -80)
    dots = "".join(
        f'<circle cx="{x}" cy="{y}" r="2.2" fill="#55555e"/>'
        for x, y in (
            pol(r, a) for r, a in ((168, 152), (316, 118), (118, -158), (392, 12), (228, 62))
        )
    )
    rings = "".join(
        f'<circle r="{r}" stroke="{"#4a4a53" if r == 280 else "#2a2a30"}" '
        f'stroke-width="{1.4 if r == 280 else 1}"/>'
        for r in (70, 140, 210, 280, 350, 420, 490)
    )
    c280, c350 = 2 * math.pi * 291, 2 * math.pi * 356
    return f"""<svg class="motif" viewBox="0 0 794 1123" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
  <defs>
    <pattern id="g" width="35" height="35" patternUnits="userSpaceOnUse" patternTransform="translate({cx % 35} {cy % 35})"><path d="M35 0H0V35" fill="none" stroke="#1b1b1f" stroke-width="1"/></pattern>
    <radialGradient id="gf" gradientUnits="userSpaceOnUse" cx="{cx}" cy="{cy}" r="640"><stop offset="0" stop-color="#fff" stop-opacity="1"/><stop offset=".55" stop-color="#fff" stop-opacity=".75"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></radialGradient>
    <mask id="gm"><rect width="794" height="1123" fill="url(#gf)"/></mask>
    <linearGradient id="vf" gradientUnits="userSpaceOnUse" x1="0" y1="{fade_y - 170}" x2="0" y2="{fade_y + 20}"><stop offset="0" stop-color="#fff" stop-opacity="1"/><stop offset="1" stop-color="#fff" stop-opacity=".1"/></linearGradient>
    <mask id="vm"><rect width="794" height="1123" fill="url(#vf)"/></mask>
  </defs>
  <g mask="url(#vm)"><g mask="url(#gm)">
    <rect width="794" height="1123" fill="url(#g)"/>
    <g transform="translate({cx} {cy})" fill="none">
      {rings}
      <circle r="291" stroke="#4a4a53" stroke-width="7" stroke-dasharray="1 {c280 / 180 - 1:.3f}"/>
      <circle r="356" stroke="#34343b" stroke-width="12" stroke-dasharray="1.2 {c350 / 36 - 1.2:.3f}"/>
      <path d="M-640 0H640M0 -640V640" stroke="#232328" stroke-width="1"/>
      <path d="M0 -350V-210M0 210V350M-350 0H-210M210 0H350" stroke="#ededef" stroke-width="2" stroke-linecap="round" opacity=".85"/>
      {sweep}
      <path d="M0 0L{lx} {ly}" stroke="{theme.LIME}" stroke-width="1.6"/>
      <path d="M-34 34 34 -34" stroke="{theme.LIME}" stroke-width="7" stroke-linecap="round"/>
      <circle r="5.5" fill="{theme.INK}" stroke="{theme.LIME}" stroke-width="2.5"/>
      {dots}
      <g transform="translate({bx} {by})"><circle r="4.5" fill="{theme.LIME}"/><circle r="11" stroke="{theme.LIME}" stroke-width="1" opacity=".55"/><path d="M-19 -11V-19H-11M11 -19H19V-11M19 11V19H11M-11 19H-19V11" stroke="#ededef" stroke-width="1.3"/></g>
    </g>
  </g></g>
</svg>"""


def _meter(lang: str, rating: str) -> str:
    """Signal meter: five ascending bars, filled up to the rating."""
    idx = _RATING_ORDER.index(rating)
    bars = ""
    for i, name in enumerate(_RATING_ORDER):
        on = i <= idx
        fill = f"background:{SEV_COLOR[_RATING_SEV[name]]}" if on else ""
        cls = "mt" + (" on" if on else "") + (" cur" if i == idx else "")
        bars += (
            f'<div class="{cls}"><i style="height:{12 + i * 8}px;{fill}"></i>'
            f"<span>{_e(_rating_label(lang, name))}</span></div>"
        )
    return f'<div class="meter">{bars}</div>'


def _rate_card(dataset: dict, lang: str, cls: str) -> str:
    rating = dataset["stats"]["risk_rating"]
    return (
        f'<div class="rate {cls}"><div class="rate-a"><div class="eb">'
        f"{_e(t(lang, 'rating.overall'))}</div>"
        f'<div class="rate-v"><i style="background:{SEV_COLOR[_RATING_SEV[rating]]}"></i>'
        f"{_e(_rating_label(lang, rating))}</div></div>"
        f'<div class="rate-b">{_meter(lang, rating)}</div>'
        f'<p class="rate-d">{_e(t(lang, f"rating.{rating}.desc"))}</p></div>'
    )


def _title_class(title: str) -> str:
    """The cover title steps down in size as it gets longer, so a translated
    title still fits above the rating card."""
    longest = max((len(w) for w in title.split()), default=0)
    if len(title) <= 22 and longest <= 11:
        return ""
    return "long" if len(title) <= 40 else "xlong"


def _cover(
    dataset: dict, lang: str, kind: str, toc: list[tuple[str, str, str]] | None = None
) -> str:
    eng = dataset["project"]
    meta = dataset["meta"]
    cov = dataset["coverage"]
    hosts = [x["hostname"] for x in dataset["targets"]]
    shown = "<br>".join(f'<span class="mono">{_e(h)}</span>' for h in hosts[:_COVER_TARGETS])
    if len(hosts) > _COVER_TARGETS:
        extra = t(lang, "common.more", n=len(hosts) - _COVER_TARGETS)
        shown += f'<br><span class="dim">{_e(extra)}</span>'
    signed = (
        f'<br><span class="dim">'
        f"{_e(t(lang, 'common.roe_signed', date=_fmt_dt(eng['roe_signed_on'])))}</span>"
        if eng.get("roe_signed_on")
        else ""
    )
    last_scan = _fmt_dt(cov["last_scan_at"]) if cov["last_scan_at"] else t(lang, "common.no_scan")
    cells = [
        (t(lang, "common.prepared_for"), _e(eng["organization"])),
        (t(lang, "common.project"), _e(eng["name"])),
        (t(lang, "common.window"), _e(_window(eng))),
        (t(lang, "common.criticality"), _e(sev_label(lang, eng["criticality"]))),
        (f"{t(lang, 'common.targets')} · {len(hosts)}", shown or "—"),
        (t(lang, "common.authorized_by"), _e(eng["roe_signed_by"] or "—") + signed),
        (t(lang, "common.last_scan"), _e(last_scan)),
        (
            t(lang, "common.generated"),
            f"{_e(_fmt_dt(meta['generated_at']))}<br>"
            f'<span class="dim">{_e(t(lang, "common.by"))} {_e(meta["generated_by"])}</span>'
            + _version_html(dataset, lang),
        ),
    ]
    meta_html = "".join(
        f'<div><div class="eb">{_e(k)}</div><div class="c-mv">{v}</div></div>' for k, v in cells
    )
    title = t(lang, f"title.{kind}")
    if toc:
        rows = "".join(
            f'<div class="toc-r"><b>{_e(n)}</b><span>{_e(name)}</span><em>{_e(note)}</em></div>'
            for n, name, note in toc
        )
        # A long list of contents is set tighter, so the cover stays one page.
        tight = " many" if len(toc) > 10 else ""
        middle = (
            f'<div class="c-split">{_rate_card(dataset, lang, "v")}<div class="toc{tight}">'
            f'<div class="eb">{_e(t(lang, "sec.contents"))}</div>{rows}</div></div>'
        )
    else:
        middle = _rate_card(dataset, lang, "h")
    identity = dataset.get("identity") or {}
    # The firm's own words for the cover, and where to reach it.
    cover_text = (
        f'<p class="c-text">{_e(identity["cover_text"])}</p>' if identity.get("cover_text") else ""
    )
    firm_line = " · ".join(
        x for x in (identity.get("firm_name"), identity.get("contact_line")) if x
    )
    firm_html = f'<div class="c-firm">{_e(firm_line)}</div>' if firm_line else ""
    return f"""<section class="cover">
  {_motif(586, 258 if toc else 308, 480 if toc else 512)}
  <div class="c-top">{_brand(dataset, 30)}{_conf(dataset, lang)}</div>
  <div class="c-spacer"></div>
  <div class="c-eb">{_e(t(lang, "cover.eyebrow"))}</div>
  <h1 class="c-title {_title_class(title)}">{_e(title)}</h1>
  <div class="c-org">{_e(eng["organization"])}<span class="c-proj"> — {_e(eng["name"])}</span></div>
  {cover_text}
  {middle}
  <div class="c-meta">{meta_html}</div>
  {firm_html}
  <div class="c-foot"><span>{_e(t(lang, "common.distribution"))}</span>{_produced(lang, _fmt_dt(meta["generated_at"]))}</div>
</section>"""


# ── risk overview (shared by executive, technical and delta) ─────────────────


def _narrative(dataset: dict, lang: str) -> list[str]:
    """The overview in sentences; the first one states the rating."""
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
    if s.get("leads"):
        parts.append(t(lang, "exec.leads", n=s["leads"]))
        if s.get("leads_high"):
            parts.append(t(lang, "exec.leads_high", n=s["leads_high"]))
    if held_count(s):
        parts.append(t(lang, "exec.held", n=held_count(s)))
    return parts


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
        '<div class="kpis">'
        + "".join(
            f'<div class="kpi{" hero" if i == 0 else ""}"><b>{_e(n)}</b><span>{_e(lbl)}</span>'
            f"<small>{_e(sub)}</small></div>"
            for i, (n, lbl, sub) in enumerate(tiles)
        )
        + "</div>"
    )


def _band_top(dataset: dict, lang: str, kind: str) -> str:
    eng = dataset["project"]
    line = f"{t(lang, f'title.{kind}')} · {eng['organization']} · {eng['name']}"
    return (
        f'<div class="band-top">{_brand(dataset, 20, "sm")}<span class="eb">{_e(line)}</span></div>'
    )


def _band(dataset: dict, lang: str, kind: str, num: str) -> str:
    """The dark headline band that opens the overview page: the rating in a
    sentence, the rating card and the five headline numbers. It has to be the
    first thing on its page, so it always follows the cover."""
    cov = dataset["coverage"]
    lead, *rest = _narrative(dataset, lang)
    latest = (
        f"{t(lang, 'common.last_scan')} {_fmt_dt(cov['last_scan_at'])}"
        if cov["last_scan_at"]
        else t(lang, "common.no_scan")
    )
    # Where a person wrote the executive summary, theirs stands (after the
    # band, marked as theirs) and the sentences made from counts step aside;
    # the rating, which is a figure, stays.
    if _written(dataset, "executive_summary"):
        rest = []
    return f"""<header class="band">
  {_band_top(dataset, lang, kind)}
  {_sec(num, t(lang, "sec.overview"), latest, "dark")}
  <div class="ov">
    <div><p class="lead">{_e(lead)}</p><p class="narr">{_e(" ".join(rest))}</p></div>
    {_rate_card(dataset, lang, "v")}
  </div>
  {_tiles(dataset, lang)}
</header>"""


def _severity_card(dataset: dict, lang: str) -> str:
    stats = dataset["stats"]
    by = stats["open_by_severity"]
    peak = max(max(by.values()), 1)
    bars = "".join(
        f'<div class="r"><div class="l">{_sw(SEV_COLOR[s])}{_e(sev_label(lang, s))}</div>'
        f'<div class="trk"><i style="width:{by[s] / peak * 100:.1f}%;background:{SEV_COLOR[s]}'
        f'{";min-width:0" if not by[s] else ""}"></i></div><div class="v">{by[s]}</div></div>'
        for s in SEV_ORDER
    )
    # Which targets carry the open findings, busiest first.
    targets = sorted(_per_target(dataset), key=lambda r: -sum(r["open"].values()))
    rows = ""
    if len(targets) > 1:
        scale = max(sum(r["open"].values()) for r in targets)
        keys = "".join(
            f'<span class="k">{_sw(SEV_COLOR[s])}{_e(sev_label(lang, s)[:1].upper())}</span>'
            for s in SEV_ORDER
        )
        body = ""
        for r in targets[:_CHART_TARGETS]:
            nums = "".join(
                f'<span class="n{"" if r["open"][s] else " z"}">{r["open"][s]}</span>'
                for s in SEV_ORDER
            )
            body += (
                f'<div class="bt-r"><div class="bt-n"><span class="mono">{_e(r["hostname"])}</span>'
                f"{_thinbar(r['open'], scale)}</div>{nums}"
                f'<span class="n tot">{sum(r["open"].values())}</span></div>'
            )
        more = (
            f'<div class="bt-more">{_e(t(lang, "common.more", n=len(targets) - _CHART_TARGETS))}</div>'
            if len(targets) > _CHART_TARGETS
            else ""
        )
        rows = (
            f'<div class="bt"><div class="bt-h"><span class="eb">{_e(t(lang, "chart.by_target"))}</span>'
            f'{keys}<span class="k tot">{_e(t(lang, "chart.all"))}</span></div>{body}{more}</div>'
        )
    return (
        f'<div class="card"><div class="card-h"><h3>{_e(t(lang, "chart.by_severity"))}</h3>'
        f"<span>{_e(_plural(lang, stats['open'], 'n.open'))}</span></div>"
        f'<div class="bars">{bars}</div>{rows}</div>'
    )


def _status_parts(groups: dict) -> list[tuple[int, str, str]]:
    return [(groups[g], STATUS[g][0], STATUS[g][1]) for g in STATUS_ORDER]


def _status_card(dataset: dict, lang: str) -> str:
    s = dataset["stats"]
    groups = s["by_status_group"]
    total = sum(groups.values())
    legend = "".join(
        f"{_sw(STATUS[g][0])}<span>{_e(t(lang, f'group.{g}'))}</span><b>{groups[g]}</b>"
        f"<em>{round(groups[g] / total * 100) if total else 0}%</em>"
        for g in STATUS_ORDER
    )
    return (
        f'<div class="card"><div class="card-h"><h3>{_e(t(lang, "chart.status"))}</h3>'
        f"<span>{_e(t(lang, 'chart.status_cap', n=total))}</span></div>"
        f"{_segbar(_status_parts(groups))}"
        f'<div class="lg" style="margin-top:12px">{legend}</div>'
        f'<div class="mtr"><div class="mtr-h"><span>{_e(t(lang, "tile.remediated"))} '
        f"{_e(t(lang, 'tile.remediated_sub'))}</span><b>{s['remediation_pct']}%</b></div>"
        f'<div class="mtr-t"><i style="width:{s["remediation_pct"]}%"></i></div></div></div>'
    )


def _categories_card(dataset: dict, lang: str) -> str:
    cats = dataset["categories"]
    if cats:
        peak = max(c["count"] for c in cats)
        body = (
            '<div class="cats">'
            + "".join(
                f'<div class="r"><span class="cw">{_e(c["cwe"])}</span><span class="nm">{_e(c["name"])}</span>'
                f'<div class="trk"><i style="width:{c["count"] / peak * 100:.1f}%"></i></div>'
                f"<b>{c['count']}</b>{_chip(lang, c['worst'])}</div>"
                for c in cats
            )
            + "</div>"
        )
    else:
        body = f'<p class="muted">{_e(t(lang, "chart.none_open"))}</p>'
    return (
        f'<div class="card"><div class="card-h"><h3>{_e(t(lang, "chart.categories"))}</h3>'
        f"<span>{_e(t(lang, 'chart.categories_cap'))}</span></div>{body}</div>"
    )


def _matrix_card(dataset: dict, lang: str) -> str:
    grid = dataset["matrix"]
    confs = ("high", "medium", "low")
    peak = max((grid[s].get(c, 0) for s in SEV_ORDER for c in confs), default=0)
    head = "<span></span>" + "".join(
        f'<span class="mx-c">{_e(t(lang, f"conf.{c}"))}</span>' for c in confs
    )
    body = ""
    for sev in SEV_ORDER:
        body += f'<span class="mx-l">{_sw(SEV_COLOR[sev])}{_e(sev_label(lang, sev))}</span>'
        for conf in confs:
            n = grid[sev].get(conf, 0)
            fill, ink = theme.heat(n, peak)
            body += f'<span class="mx-v" style="background:{fill};color:{ink}">{n}</span>'
    scale = "".join(f'<i style="background:{theme.heat(n, 9)[0]}"></i>' for n in (1, 3, 5, 7, 9))
    return (
        f'<div class="card"><div class="card-h"><h3>{_e(t(lang, "chart.matrix"))}</h3>'
        f"<span>{_e(t(lang, 'chart.matrix_cap'))}</span></div>"
        f'<div class="mx">{head}{body}</div>'
        f'<div class="mx-k"><span>{_e(t(lang, "chart.matrix_axis"))}</span>'
        f'<span class="mx-s">{_e(t(lang, "chart.fewer"))}{scale}{_e(t(lang, "chart.more"))}</span>'
        "</div></div>"
    )


def _dash(dataset: dict, lang: str) -> str:
    return (
        '<div class="grid dash">'
        + _severity_card(dataset, lang)
        + _status_card(dataset, lang)
        + _categories_card(dataset, lang)
        + _matrix_card(dataset, lang)
        + "</div>"
    )


# ── tables ───────────────────────────────────────────────────────────────────


def _schedule(findings: list[dict], lang: str) -> str:
    """How many open findings fall under each fix-by window."""
    counts = dict.fromkeys(_PRIORITIES, 0)
    for f in findings:
        if f["priority"] in counts:
            counts[f["priority"]] += 1
    cells = "".join(
        f'<span class="ps-c">{_prio(p)}<b>{_e(_due(lang, p))}</b>'
        f"<em>{_e(_plural(lang, counts[p], 'n.open'))}</em></span>"
        for p in _PRIORITIES
    )
    return f'<div class="ps"><span class="eb">{_e(t(lang, "key.schedule"))}</span>{cells}</div>'


def _key_findings(findings: list[dict], lang: str) -> str:
    cards = ""
    for f in findings:
        score = f"{f['cvss4_score']:.1f}" if f["cvss4_score"] > 0 else "—"
        due = (
            f"<span>{_e(t(lang, 'key.fix_within', due=_due(lang, f['priority'])))}</span>"
            if f["priority"]
            else ""
        )
        cards += f"""<article class="kf" style="border-left-color:{SEV_COLOR[f["severity"]]}">
  <div class="kf-m">
    <div><div class="ref">{_e(f["ref"])}</div>{_chip(lang, f["severity"])}</div>
    <div class="kf-b"><h4>{_e(f["title"])}</h4><div class="loc">{_e(_loc(f))}</div></div>
    <div class="kf-c"><div class="kf-p">{_prio(f["priority"])}{due}</div>{_status_tag(lang, f["status"])}</div>
    <div class="cv"><span class="eb">CVSS 4.0</span><b>{score}</b></div>
  </div>
  <div class="kf-act"><span class="eb">{_e(t(lang, "fld.action"))}</span><p>{_e(f["mitigation"]["action"])}</p></div>
</article>"""
    return cards


def _findings_index(
    findings: list[dict], lang: str, cls: str = "ix", *, leads: bool = False
) -> str:
    """Every finding as one row. ``dt`` is the narrower table the delta uses;
    ``leads`` is that table with, in place of a status, how sure the engine
    that reported the lead was."""
    delta = cls == "dt"
    last = "col.confidence" if leads else "delta.status_now"
    head = (
        f"<th>{_e(t(lang, 'fld.ref'))}</th><th>{_e(t(lang, 'fld.severity'))}</th>"
        f"<th>{_e(t(lang, 'fld.finding'))}</th>"
        + (
            f"<th>{_e(t(lang, 'fld.target'))}</th><th>{_e(t(lang, 'fld.priority'))}</th>"
            f"<th>{_e(t(lang, last))}</th>"
            if delta
            else f"<th>CWE</th><th class='num'>CVSS 4.0</th><th>{_e(t(lang, 'fld.priority'))}</th>"
            f"<th>{_e(t(lang, 'fld.status'))}</th><th>{_e(t(lang, 'fld.assignee'))}</th>"
        )
    )
    body = ""
    for f in findings:
        lead = (
            f'<td class="edge ref" style="border-left-color:{SEV_COLOR[f["severity"]]}">'
            f"{_e(f['ref'])}</td><td>{_chip(lang, f['severity'])}</td>"
        )
        if leads:
            # What reported it: an engine — or a newer CVE feed held against
            # a version on record, which no engine has seen.
            by = (
                t(lang, "seen.feed.short")
                if f.get("feed_matched_at")
                else t(lang, "engine." + f["engine"])
            )
            sure = f"{t(lang, 'conf.' + f['confidence'])} · {by}"
            body += (
                f'<tr>{lead}<td><div class="t">{_e(f["title"])}</div>'
                f'<div class="loc">{_e(_loc(f))}</div></td>'
                f'<td class="hst">{_e(f["target_hostname"])}</td><td>{_prio(f["priority"])}</td>'
                f'<td class="hst">{_e(sure)}</td></tr>'
            )
            continue
        if delta:
            body += (
                f'<tr>{lead}<td class="t">{_e(f["title"])}</td>'
                f'<td class="hst">{_e(f["target_hostname"])}</td><td>{_prio(f["priority"])}</td>'
                f"<td>{_status_tag(lang, f['status'])}</td></tr>"
            )
            continue
        score = f["cvss4_score"]
        body += (
            f'<tr>{lead}<td><div class="t">{_e(f["title"])}</div>'
            f'<div class="loc">{_e(_loc(f))}</div></td>'
            f'<td><span class="cwe">{_e(f["cwe"] or "—")}</span></td>'
            f'<td class="num cvss"><b>{score:.1f}</b><i><u style="width:{min(score, 10) * 10:.0f}%;'
            f'background:{SEV_COLOR[f["severity"]]}"></u></i></td>'
            f"<td>{_prio(f['priority'])}</td><td>{_status_tag(lang, f['status'])}</td>"
            f'<td class="as">{_e(f["assignee"] or "—")}</td></tr>'
        )
    return (
        f'<div class="tw"><table class="tbl {cls}"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


def _coverage(dataset: dict, lang: str) -> str:
    """Scope and method, then what was tested on each target."""
    eng = dataset["project"]
    cov = dataset["coverage"]
    stats = dataset["stats"]
    facts = [
        (t(lang, "common.window"), _window(eng)),
        (t(lang, "common.authorized_by"), eng["roe_signed_by"] or "—"),
        (t(lang, "common.criticality"), sev_label(lang, eng["criticality"])),
        (
            t(lang, "common.last_scan"),
            _fmt_dt(cov["last_scan_at"]) if cov["last_scan_at"] else t(lang, "common.no_scan"),
        ),
    ]
    facts_html = "".join(
        f'<div><span class="eb">{_e(k)}</span><b>{_e(v)}</b></div>' for k, v in facts
    )
    per_target = _per_target(dataset)
    scale = max((sum(r["open"].values()) for r in per_target), default=0)
    letters = {s: sev_label(lang, s)[:1].upper() for s in SEV_ORDER}

    def open_cell(by_sev: dict[str, int], bar: bool) -> str:
        nums = "".join(
            f"<span{'' if by_sev[s] else ' class=z'}>{_e(letters[s])} {by_sev[s]}</span>"
            for s in SEV_ORDER
        )
        return (
            f'<td class="ob"><div class="ob-n"><b>{sum(by_sev.values())}</b>{nums}</div>'
            f"{_thinbar(by_sev, scale) if bar else ''}</td>"
        )

    rows = ""
    for tg, x, mine in zip(dataset["targets"], cov["targets"], per_target, strict=True):
        profile = t(lang, "profile." + x["latest_profile"]) if x["latest_profile"] else "—"
        if x["latest_intensity"]:
            profile += " · " + t(lang, "intensity." + x["latest_intensity"])
        rows += (
            f'<tr><td><div class="ref host">{_e(x["hostname"])}</div>'
            f'<div class="loc">{_e(_pretty(tg["type"]))}</div></td>'
            f'<td>{_e(profile)}</td><td class="num">{x["scans"]}</td>'
            f'<td style="white-space:nowrap">{_e(_fmt_dt(x["last_scan_at"]))}</td>'
            f'<td class="num">{x["latest_checks"]}</td><td class="num">{x["latest_requests"]:,}</td>'
            f'<td class="num">{mine["findings"]}</td>{open_cell(mine["open"], True)}</tr>'
        )
    if len(cov["targets"]) > 1:
        rows += (
            f'<tr class="sum"><td>{_e(_plural(lang, len(cov["targets"]), "n.target"))}</td><td></td>'
            f'<td class="num">{cov["scans_completed"]}</td>'
            f"<td>{_e(_fmt_dt(cov['last_scan_at']))}</td><td></td>"
            f'<td class="num">{cov["requests_latest"]:,}</td><td class="num">{stats["total"]}</td>'
            f"{open_cell(stats['open_by_severity'], False)}</tr>"
        )
    head = (
        f"<th>{_e(t(lang, 'fld.target'))}</th><th>{_e(t(lang, 'cov.profile'))}</th>"
        f"<th class='num'>{_e(t(lang, 'cov.scans'))}</th><th>{_e(t(lang, 'cov.last'))}</th>"
        f"<th class='num'>{_e(t(lang, 'cov.checks'))}</th>"
        f"<th class='num'>{_e(t(lang, 'cov.requests'))}</th>"
        f"<th class='num'>{_e(t(lang, 'cov.findings'))}</th><th>{_e(t(lang, 'cov.open'))}</th>"
    )
    return (
        f'<div class="scope"><p class="method">{_e(method_text(dataset, lang))}</p>'
        f'<div class="facts">{facts_html}</div></div>'
        f'<div class="tw"><table class="tbl tg"><thead><tr>{head}</tr></thead>'
        f"<tbody>{rows}</tbody></table></div>"
    )


def _not_observed(dataset: dict, lang: str, num: str) -> str:
    items = dataset["not_observed"]
    if not items:
        return ""
    return (
        '<div class="sec-gap"></div>'
        + _sec(num, t(lang, "sec.not_observed"), _plural(lang, len(items), "n.finding"))
        + f'<p class="note">{_e(t(lang, "not_observed.text"))}</p>'
        + _findings_index(items, lang)
    )


def _leads(dataset: dict, lang: str, num: str) -> str:
    """What an engine reported without being sure and nobody has looked at:
    listed for the tester, apart from the findings. Those rated High or
    Critical are described as a finding is, each marked unconfirmed."""
    items = dataset.get("leads") or []
    if not items:
        return ""
    high = [f for f in items if f.get("unconfirmed")]
    described = (
        f'<p class="note" style="margin-top:14px">{_e(t(lang, "leads.high_text"))}</p>'
        + "".join(_finding_detail(f, lang) for f in high)
        if high
        else ""
    )
    return (
        '<div class="sec-gap"></div>'
        + _sec(num, t(lang, "sec.leads"), _plural(lang, len(items), "n.lead"))
        + f'<p class="note">{_e(t(lang, "leads.text"))}</p>'
        + _findings_index(items, lang, "dt", leads=True)
        + described
    )


def _attack_paths(dataset: dict, lang: str) -> str:
    """Findings a follow-up reached, each with what led to it: what an
    earlier test of the same scan had learned, then what the next showed
    there. Nothing where no finding was reached that way."""
    paths = dataset.get("attack_paths") or []
    if not paths:
        return ""
    rows = "".join(
        f"""<article class="kf" style="border-left-color:{SEV_COLOR[p["severity"]]}">
  <div class="kf-act"><span class="eb">{_e(t(lang, "paths.learned"))}</span><p>{_e(p["led_by"])}</p></div>
  <div class="kf-act"><span class="eb">{_e(t(lang, "paths.then"))}</span><p><span class="mono">{_e(p["ref"])}</span> · {_e(p["title"])} · <span class="mono">{_e(_loc(p))}</span></p></div>
</article>"""
        for p in paths
    )
    return (
        '<div class="sec-gap"></div>'
        + _sec("", t(lang, "sec.attack_paths"), _plural(lang, len(paths), "n.path"))
        + f'<p class="note">{_e(t(lang, "paths.text"))}</p>'
        + rows
        + '<div style="height:12px"></div>'
    )


def _definitions(lang: str, num: str) -> str:
    scale = "".join(
        f"<div>{_chip(lang, s)}<p>{_e(t(lang, f'def.{s}'))}</p></div>" for s in SEV_ORDER
    )
    prio_rows = "".join(
        f"<tr><td>{_prio(p)}</td><td>{_e(t(lang, f'due.{p}'))}</td>"
        f"<td>{_e(t(lang, f'urgency.{p}'))}</td></tr>"
        for p in _PRIORITIES
    )
    return (
        '<div class="sec-gap"></div>'
        + _sec(num, t(lang, "sec.definitions"))
        + f'<div class="card defs"><div class="card-h"><h3>{_e(t(lang, "def.sev_title"))}</h3></div>'
        f'<div class="defs-g">{scale}</div></div>'
        f'<div class="card"><div class="card-h"><h3>{_e(t(lang, "def.prio_title"))}</h3></div>'
        f'<table class="tbl prio"><tbody>{prio_rows}</tbody></table>'
        f'<p class="small">{_e(t(lang, "def.cvss"))}</p></div>'
    )


def _top10_tested(row: dict, lang: str) -> str:
    state, counted = top10_tested(row, lang)
    small = f'<br><span class="small">{_e(counted)}</span>' if counted else ""
    return f"<td>{_e(state)}{small}</td>"


def _top10(dataset: dict, lang: str) -> str:
    """The findings by category of the OWASP Top 10, in the edition the
    project counts by: every category, also one with nothing under it, and
    for each how far it was tested. Absent from a report that has no finding
    to count and no target the method applies to."""
    table = dataset.get("owasp_top10") or {}
    tested = bool(table.get("tested"))
    if not table.get("filed") and not table.get("unfiled") and not tested:
        return ""
    keys = ["top10.category", "top10.findings", "top10.open", "top10.worst", "top10.refs"]
    if tested:
        keys.append("top10.tested")
    head = "".join(f"<th>{_e(t(lang, key))}</th>" for key in keys)
    body = ""
    for row in table["rows"]:
        edge = SEV_COLOR[row["worst"]] if row["worst"] else "transparent"
        body += (
            f'<tr><td class="edge" style="border-left-color:{edge}">'
            f'<span class="ref">{_e(row["code"])}</span> {_e(row["name"])}</td>'
            f"<td>{row['total']}</td><td>{row['open']}</td>"
            f"<td>{_chip(lang, row['worst']) if row['worst'] else '—'}</td>"
            f'<td class="loc">{_e(", ".join(row["refs"]) or "—")}</td>'
            f"{_top10_tested(row, lang) if tested else ''}</tr>"
        )
    unfiled = (
        f'<p class="small">{_e(_plural(lang, table["unfiled"], "top10.unfiled"))}</p>'
        if table["unfiled"]
        else ""
    )
    return (
        f'<div class="card cmp"><div class="card-h">'
        f"<h3>{_e(t(lang, 'top10.title', list=table['label']))}</h3></div>"
        f'<p class="note">{_e(t(lang, "top10.text"))}</p>'
        + (f'<p class="note">{_e(t(lang, "top10.tested_text"))}</p>' if tested else "")
        + f'<div class="tw"><table class="tbl"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>{unfiled}</div>"
    )


def _compliance(dataset: dict, lang: str, num: str) -> str:
    """The controls the report's findings were mapped to, by framework. Absent
    when no finding in the report has a mapping."""
    rows = dataset["compliance_summary"]
    duties = dataset.get("testing_duties") or []
    if not rows and not duties and not dataset.get("engagement_provisions"):
        return ""
    head = (
        f"<th>{_e(t(lang, 'compliance.control'))}</th>"
        f"<th>{_e(t(lang, 'compliance.requirement'))}</th>"
        f"<th>{_e(t(lang, 'compliance.worst'))}</th>"
        f"<th>{_e(t(lang, 'compliance.findings'))}</th>"
    )
    # One table per framework, in the order the rows come.
    by_framework: dict[str, str] = {}
    for row in rows:
        by_framework[row["framework_label"]] = by_framework.get(row["framework_label"], "") + (
            f'<tr><td class="edge ref" style="border-left-color:{SEV_COLOR[row["worst"]]}">'
            f"{_e(row['control'])}</td><td>{_e(row['title'] or '—')}</td>"
            f"<td>{_chip(lang, row['worst'])}</td>"
            f'<td class="loc">{_e(", ".join(row["refs"]))}</td></tr>'
        )
    tables = "".join(
        f'<div class="card cmp"><div class="card-h"><h3>{_e(framework)}</h3></div>'
        f'<div class="tw"><table class="tbl"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div></div>"
        for framework, body in by_framework.items()
    )
    return (
        '<div class="sec-gap"></div>'
        + _sec(num, t(lang, "sec.compliance"), _plural(lang, len(rows), "n.control"))
        + _testing_duties(dataset, lang)
        + _engagement_provisions(dataset, lang)
        + (f'<p class="note">{_e(t(lang, "compliance.text"))}</p>' if rows else "")
        + tables
    )


def _testing_duties(dataset: dict, lang: str) -> str:
    """Under which provisions of the frameworks the project is held to a
    periodic security test is due — what this report can be filed under —
    and where those rules were read."""
    duties = dataset.get("testing_duties") or []
    if not duties:
        return ""
    items = "".join(
        f'<tr><td class="ref">{_e(d["framework_short"])} {_e(d["control"])}</td>'
        f"<td>{_e(d['title'])}</td></tr>"
        for d in duties
    )
    read = "".join(
        f'<li>{_e(i["title"])} — <span class="loc">{_e(i["url"])}</span></li>'
        for r in dataset.get("regulations") or []
        for i in r["instruments"]
    )
    return (
        f'<div class="card cmp"><div class="card-h"><h3>{_e(t(lang, "compliance.duty"))}</h3></div>'
        f'<p class="note">{_e(t(lang, "compliance.duty_text"))}</p>'
        f'<div class="tw"><table class="tbl"><tbody>{items}</tbody></table></div>'
        + (
            f'<p class="small">{_e(t(lang, "compliance.read_in"))}</p><ul class="small">{read}</ul>'
            if read
            else ""
        )
        + "</div>"
    )


def _engagement_provisions(dataset: dict, lang: str) -> str:
    """The provisions about the test itself, of the frameworks the project
    is held to, and what the engagement's records show of each
    (app/provisions.py). Absent where the project is held to none that has
    such a provision."""
    tables = firm_text.provisions_tables(dataset, lang)
    if not tables:
        return ""
    head = "".join(
        f"<th>{_e(t(lang, key))}</th>"
        for key in (
            "provisions.col.provision",
            "methods.col.state",
            "methods.col.records",
            "methods.col.limit",
        )
    )
    cards = ""
    for table in tables:
        body = ""
        for row in table["rows"]:
            colour = _PHASE_COLOUR[row["state_key"]]
            body += (
                f'<tr><td class="edge" style="border-left-color:{colour}">'
                f'<div class="ref">{_e(row["provision"])}</div>'
                f'<div class="loc">{_e(row["subject"])}</div></td>'
                f'<td style="white-space:nowrap"><span class="st">'
                f'<i style="background:{colour}"></i>{_e(row["state"])}</span></td>'
                f'<td class="loc">{_e(row["records"])}</td>'
                f'<td class="loc">{_e(row["limit"])}</td></tr>'
            )
        cards += (
            f'<div class="card cmp"><div class="card-h"><h3>{_e(table["title"])}</h3></div>'
            f'<div class="tw"><table class="tbl"><thead><tr>{head}</tr></thead>'
            f"<tbody>{body}</tbody></table></div></div>"
        )
    return (
        f'<div class="card cmp"><div class="card-h"><h3>{_e(t(lang, "sec.provisions"))}</h3></div>'
        f'<p class="note">{_e(t(lang, "provisions.text"))}</p></div>' + cards
    )


def _ojk_annex(dataset: dict, lang: str, num: str) -> str:
    """The result of the test in the order a bank reports one to OJK (PADK
    OJK 1/2026, Format 3.2.14). Only for a project held to OJK's rules."""
    annex = dataset.get("ojk_annex")
    if not annex:
        return ""
    assets = "".join(
        f'<tr><td>{_e(a["name"])}</td><td class="loc">{_e(a["address"])}</td>'
        f"<td>{_e(t(lang, 'ojk.environment_unknown'))}</td></tr>"
        for a in annex["assets"]
    )
    findings = (
        "".join(
            f'<tr><td class="edge ref" style="border-left-color:{SEV_COLOR[f["severity"]]}">'
            f"{_e(f['ref'])}</td><td>{_e(f['title'])}</td><td>{_chip(lang, f['severity'])}</td>"
            f"<td>{_e(t(lang, 'st.' + f['status']))}"
            + (f" — {_e(f['assignee'])}" if f["assignee"] else "")
            + (f'<br><span class="small">{_e(f["fix_note"])}</span>' if f["fix_note"] else "")
            + "</td></tr>"
            for f in annex["findings"]
        )
        or f'<tr><td colspan="4">{_e(t(lang, "exec.clean"))}</td></tr>'
    )
    return (
        '<div class="sec-gap"></div>'
        + _sec(num, t(lang, "sec.ojk_annex"), "PADK OJK 1/2026 · Format 3.2.14")
        + f'<p class="note">{_e(t(lang, "ojk.text"))}</p>'
        + f'<div class="card cmp"><div class="card-h"><h3>A. {_e(t(lang, "ojk.scope"))}</h3></div>'
        f'<div class="tw"><table class="tbl"><thead><tr><th>{_e(t(lang, "ojk.asset"))}</th>'
        f"<th>{_e(t(lang, 'ojk.address'))}</th><th>{_e(t(lang, 'ojk.environment'))}</th></tr>"
        f"</thead><tbody>{assets}</tbody></table></div>"
        f'<p class="small">{_e(t(lang, "ojk.method_" + annex["method"]))}</p></div>'
        + f'<div class="card cmp"><div class="card-h"><h3>B–C. {_e(t(lang, "ojk.findings"))}</h3></div>'
        f'<div class="tw"><table class="tbl"><thead><tr><th>{_e(t(lang, "col.id"))}</th>'
        f"<th>{_e(t(lang, 'ojk.finding'))}</th><th>{_e(t(lang, 'ojk.criticality'))}</th>"
        f"<th>{_e(t(lang, 'ojk.follow_up'))}</th></tr></thead><tbody>{findings}</tbody></table></div>"
        f'<p class="small">{_e(t(lang, "ojk.impact"))}</p></div>'
        + f'<div class="card cmp"><div class="card-h"><h3>D. {_e(t(lang, "ojk.support"))}</h3></div>'
        f'<p class="small">{_e(t(lang, "ojk.support_text"))}</p></div>'
    )


def _methodology_basis(row: dict, lang: str) -> str:
    """What a row's status rests on: the checks that ran, a person's mark,
    the findings, and what is left for a person."""
    parts: list[str] = []
    if row["tested_by"]:
        checks = ", ".join(_pretty(k).lower() for k in row["tested_by"])
        parts.append(_e(t(lang, "mth.tested_by", checks=checks)))
    mark = row.get("mark")
    if mark and mark["status"] == "tested":
        who = mark["by"] or "—"
        if mark["at"]:
            who += f", {_fmt_dt(mark['at'])}"
        parts.append(_e(t(lang, "mth.by_hand", who=who)))
    if mark and mark["note"]:
        parts.append(_e(mark["note"]))
    if row["refs"]:
        more = row["finding_count"] - len(row["refs"])
        refs = ", ".join(row["refs"]) + (f" +{more}" if more > 0 else "")
        parts.append(_e(t(lang, "mth.findings", refs=refs)))
    if row["left"] and row["status"] != "not_applicable":
        parts.append(f'<span class="muted">{_e(t(lang, "mth.left", text=row["left"]))}</span>')
    return "<br>".join(parts) or "—"


def _methodology(dataset: dict, lang: str, num: str) -> str:
    """The coverage matrix: per target, every test case of the method with
    where the target stands on it. Absent from a report with no target the
    method applies to (a mobile app, a network range)."""
    targets = dataset.get("methodology") or []
    if not targets:
        return ""
    head = (
        f"<th>{_e(t(lang, 'mth.id'))}</th><th>{_e(t(lang, 'mth.case'))}</th>"
        f"<th>{_e(t(lang, 'mth.status'))}</th><th>{_e(t(lang, 'mth.basis'))}</th>"
    )
    cards = ""
    for target in targets:
        rows = ""
        area = None
        for row in target["items"]:
            if row["area"] != area:
                area = row["area"]
                rows += f'<tr class="sum"><td colspan="4">{_e(row["area_title"])}</td></tr>'
            colour = theme.METHOD_STATUS.get(row["status"], theme.MUTED)
            rows += (
                f'<tr><td class="edge ref" style="border-left-color:{colour}">{_e(row["id"])}</td>'
                f'<td class="t">{_e(row["title"])}</td>'
                f'<td style="white-space:nowrap"><span class="st">'
                f'<i style="background:{colour}"></i>{_e(row["status_label"])}</span></td>'
                f'<td class="loc">{_methodology_basis(row, lang)}</td></tr>'
            )
        n = target["summary"]
        line = t(
            lang,
            "mth.summary",
            tested=n["tested"] + n["by_hand"],
            partly=n["partly"],
            finding=n["finding"],
            open=n["not_tested"] + n["person"] + n["incomplete"],
        )
        rounds = "".join(
            f'<p class="note">{_e(round_line(lang, r, _fmt_dt(r["at"])))}</p>'
            for r in target.get("rounds") or []
        )
        cards += (
            f'<div class="card cmp"><div class="card-h"><h3>{_e(target["hostname"])}</h3>'
            f'<span class="small">{_e(line)}</span></div>{rounds}'
            f'<div class="tw"><table class="tbl"><thead><tr>{head}</tr></thead>'
            f"<tbody>{rows}</tbody></table></div></div>"
        )
    cases = sum(t_["summary"]["total"] for t_ in targets)
    return (
        '<div class="sec-gap"></div>'
        + _sec(num, t(lang, "sec.test_coverage"), _plural(lang, cases, "n.case"))
        + f'<p class="note">{_e(coverage_text(lang))}</p>'
        + cards
    )


# ── the firm's sections: what a person wrote, who tested, what was covered ───

_WRITTEN_TITLE = {
    "executive_summary": "sec.exec_summary",
    "conclusion": "sec.conclusion",
    "limitations": "sec.limitations",
}
_TOTALITY_COLOUR = {
    "complete": theme.METHOD_STATUS["tested"],
    "incomplete": theme.METHOD_STATUS["incomplete"],
    "none": theme.METHOD_STATUS["not_tested"],
}


def _written(dataset: dict, section: str) -> dict | None:
    """What a person wrote for ``section``, or ``None`` where nobody did."""
    return (dataset.get("writing") or {}).get(section)


def _person_text(lang: str, piece: dict) -> str:
    """A person's text, as they wrote it, and under it who wrote it."""
    paragraphs = "".join(f"<p>{_e(p)}</p>" for p in firm_text.paragraphs(piece["text"]))
    mark = firm_text.written_mark(lang, piece, _fmt_dt)
    return f'<div class="pw">{paragraphs}<div class="pw-by">{_e(mark)}</div></div>'


def _written_section(dataset: dict, lang: str, section: str, num: str = "") -> str:
    """A section that exists only where a person wrote it."""
    piece = _written(dataset, section)
    if not piece:
        return ""
    return (
        '<div class="sec-gap"></div>'
        + _sec(num, t(lang, _WRITTEN_TITLE[section]))
        + _person_text(lang, piece)
    )


def _limitations(dataset: dict, lang: str, num: str) -> str:
    """What could not be tested: first what a person wrote, then what the
    engine's own records say (reporting/firm_text.py). The second part is
    always there."""
    piece = _written(dataset, "limitations")
    lines = "".join(f"<li>{_e(line)}</li>" for line in firm_text.limitation_lines(dataset, lang))
    return (
        '<div class="sec-gap"></div>'
        + _sec(num, t(lang, "sec.limitations"))
        + (_person_text(lang, piece) if piece else "")
        + f'<div class="card cmp"><div class="card-h"><h3>{_e(t(lang, "lim.engine"))}</h3></div>'
        f'<p class="note">{_e(t(lang, "lim.engine_text"))}</p><ul class="lim">{lines}</ul></div>'
    )


def _totality(dataset: dict, lang: str) -> str:
    """The statement of what was covered against the scope: every target of
    the report, whether its tests ran to the end, and how the method's test
    cases stand on it."""
    rows = dataset.get("totality") or []
    if not rows:
        return ""
    head = f"<th>{_e(t(lang, 'fld.target'))}</th><th>{_e(t(lang, 'tot.col.tests'))}</th>" + "".join(
        f"<th class='num'>{_e(t(lang, 'tot.col.' + key))}</th>"
        for key in ("tested", "found", "unfinished", "not_tested", "person")
    )
    body = ""
    for row in rows:
        colour = _TOTALITY_COLOUR[row["state"]]
        counts = firm_text.case_counts(row.get("cases"))
        cells = "".join(
            f'<td class="num">{counts[key] if counts else "—"}</td>'
            for key in ("tested", "found", "unfinished", "not_tested", "person")
        )
        body += (
            f'<tr><td class="edge" style="border-left-color:{colour}">'
            f'<div class="ref host">{_e(row["hostname"])}</div>'
            f'<div class="loc">{_e(_pretty(row["type"]))}</div></td>'
            f'<td><span class="st"><i style="background:{colour}"></i>'
            f"{_e(t(lang, 'tot.state.' + row['state']))}</span></td>{cells}</tr>"
        )
    return (
        '<div class="sec-gap"></div>'
        + _sec("", t(lang, "sec.totality"), _plural(lang, len(rows), "n.target"))
        + f'<p class="note">{_e(firm_text.totality_line(dataset, lang))} '
        f"{_e(t(lang, 'tot.text'))}</p>"
        f'<div class="tw"><table class="tbl"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


# How a phase of a method stands, in the colours the coverage matrix uses.
_PHASE_COLOUR = {
    "on_record": theme.METHOD_STATUS["tested"],
    "in_part": theme.METHOD_STATUS["partly"],
    "no_record": theme.METHOD_STATUS["not_tested"],
    "not_done": theme.METHOD_STATUS["not_applicable"],
    "person": theme.METHOD_STATUS["person"],
}


def _methods(dataset: dict, lang: str) -> str:
    """The methods the report names and which of their phases the records
    of the engagement show (app/methods.py). Absent where no method is
    installed."""
    tables = firm_text.methods_tables(dataset, lang)
    if not tables:
        return ""
    head = "".join(
        f"<th>{_e(t(lang, 'methods.col.' + key))}</th>"
        for key in ("phase", "state", "records", "limit")
    )
    cards = ""
    for table in tables:
        body = ""
        for row in table["rows"]:
            colour = _PHASE_COLOUR[row["state_key"]]
            body += (
                f'<tr><td class="edge t" style="border-left-color:{colour}">{_e(row["phase"])}</td>'
                f'<td style="white-space:nowrap"><span class="st">'
                f'<i style="background:{colour}"></i>{_e(row["state"])}</span></td>'
                f'<td class="loc">{_e(row["records"])}</td>'
                f'<td class="loc">{_e(row["limit"])}</td></tr>'
            )
        cards += (
            f'<div class="card cmp"><div class="card-h"><h3>{_e(table["title"])}</h3></div>'
            f'<div class="tw"><table class="tbl"><thead><tr>{head}</tr></thead>'
            f"<tbody>{body}</tbody></table></div></div>"
        )
    return (
        '<div class="sec-gap"></div>'
        + _sec("", t(lang, "sec.methods"), _plural(lang, len(tables), "n.method"))
        + f'<p class="note">{_e(t(lang, "methods.text"))}</p>'
        + cards
    )


def _untested(dataset: dict, lang: str) -> str:
    """The places no test got through at, which the method counts: how many
    by reason, then the places themselves — as many as the dataset lists,
    and how many more there are. Absent where every known place was
    tested, and where no scan kept a ledger."""
    held = (dataset.get("coverage") or {}).get("places_untested") or {}
    if not held.get("total"):
        return ""
    reasons = "".join(
        f'<tr><td>{_e(row["why"])}</td><td class="num">{row["n"]:,}</td></tr>'
        for row in held["by_reason"]
    )
    places = "".join(
        f'<tr><td><div class="ref host">{_e(p["method"])} {_e(p["path"])}</div>'
        f'<div class="loc">{_e(p["target"])}</div></td>'
        f'<td><span class="mono">{_e(p["name"])}</span><div class="loc">{_e(p["kind"])}</div></td>'
        f"<td>{_e(t(lang, 'untested.state.' + (p['state'] or 'none')))}</td>"
        f"<td>{_e(p['why'])}</td></tr>"
        for p in held["places"]
    )
    more = (
        f'<p class="note">{_e(t(lang, "untested.more", n=held["more"]))}</p>'
        if held["more"]
        else ""
    )
    return (
        '<div class="sec-gap"></div>'
        + _sec("", t(lang, "sec.untested"), _plural(lang, held["total"], "n.place"))
        + f'<p class="note">{_e(t(lang, "untested.text"))}</p>'
        f'<div class="tw"><table class="tbl"><thead><tr>'
        f"<th>{_e(t(lang, 'untested.col.reason'))}</th>"
        f"<th class='num'>{_e(t(lang, 'untested.col.places'))}</th></tr></thead>"
        f"<tbody>{reasons}</tbody></table></div>"
        f'<div class="tw" style="margin-top:12px"><table class="tbl"><thead><tr>'
        f"<th>{_e(t(lang, 'untested.col.where'))}</th><th>{_e(t(lang, 'untested.col.place'))}</th>"
        f"<th>{_e(t(lang, 'untested.col.state'))}</th>"
        f"<th>{_e(t(lang, 'untested.col.reason'))}</th></tr></thead>"
        f"<tbody>{places}</tbody></table></div>" + more
    )


def _acceptances(dataset: dict, lang: str) -> str:
    """Who accepted which risk and in what capacity, as recorded; on whose
    behalf only where that was recorded. Absent where no risk is accepted."""
    rows = dataset.get("acceptances") or []
    if not rows:
        return ""
    firm = firm_text.firm_name(dataset)
    head = (
        f"<th>{_e(t(lang, 'fld.ref'))}</th><th>{_e(t(lang, 'fld.finding'))}</th>"
        f"<th>{_e(t(lang, 'accept.col.by'))}</th><th>{_e(t(lang, 'accept.col.behalf'))}</th>"
        f"<th>{_e(t(lang, 'accept.col.when'))}</th><th>{_e(t(lang, 'accept.col.until'))}</th>"
    )
    body = ""
    for row in rows:
        role = firm_text.capacity(row, firm)
        who = row["accepted_by"] or "—"
        body += (
            f'<tr><td class="edge ref" style="border-left-color:{SEV_COLOR[row["severity"]]}">'
            f'{_e(row["ref"])}</td><td class="t">{_e(row["title"])}</td>'
            f"<td>{_e(who)}" + (f'<div class="loc">{_e(role)}</div>' if role else "") + "</td>"
            f"<td>{_e(row['on_behalf_of'] or '—')}</td>"
            f'<td style="white-space:nowrap">{_e(_fmt_dt(row.get("accepted_at")))}</td>'
            f'<td style="white-space:nowrap">{_e(_fmt_dt(row["until"]))}</td></tr>'
        )
    docs = ""
    for row in rows:
        for file in row.get("documents") or []:
            docs += (
                f'<tr><td class="ref">{_e(row["ref"])}</td><td class="t">{_e(file["filename"])}</td>'
                f'<td class="mono">{_e(file["sha256"])}</td>'
                f'<td style="white-space:nowrap">{_e(_fmt_dt(file.get("on_file_since")))}</td></tr>'
            )
    if docs:
        docs = (
            f'<p class="note"><b>{_e(t(lang, "accept.docs.head"))}.</b> '
            f"{_e(t(lang, 'accept.docs.text'))}</p>"
            f'<div class="tw"><table class="tbl"><thead><tr><th>{_e(t(lang, "fld.ref"))}</th>'
            f"<th>{_e(t(lang, 'accept.docs.col.file'))}</th><th>SHA-256</th>"
            f"<th>{_e(t(lang, 'accept.docs.col.since'))}</th></tr></thead>"
            f"<tbody>{docs}</tbody></table></div>"
        )
    return (
        '<div class="sec-gap"></div>'
        + _sec("", t(lang, "sec.acceptances"), _plural(lang, len(rows), "n.finding"))
        + f'<p class="note">{_e(t(lang, "accept.text"))}</p>'
        f'<div class="tw"><table class="tbl"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>" + docs
    )


def _testers(dataset: dict, lang: str, num: str) -> str:
    """Who tested, their part in the test and their qualifications. Absent
    where the project lists nobody: a report invents no tester."""
    rows = dataset.get("testers") or []
    if not rows:
        return ""
    head = (
        f"<th>{_e(t(lang, 'testers.name'))}</th><th>{_e(t(lang, 'testers.role'))}</th>"
        f"<th>{_e(t(lang, 'testers.qualifications'))}</th>"
    )
    body = "".join(
        f'<tr><td class="t">{_e(row["name"])}</td><td>{_e(row["role_in_test"] or "—")}</td>'
        f'<td style="white-space:pre-line">{_e(row["qualifications"] or "—")}</td></tr>'
        for row in rows
    )
    return (
        '<div class="sec-gap"></div>'
        + _sec(num, t(lang, "sec.testers"), _plural(lang, len(rows), "n.tester"))
        + f'<div class="tw"><table class="tbl"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


def _timeline(dataset: dict, lang: str, num: str) -> str:
    """What was done and when, from the audit log, one line an event."""
    timeline = dataset.get("timeline") or {}
    entries = timeline.get("entries") or []
    if not entries:
        return ""
    head = (
        f"<th>{_e(t(lang, 'tl.when'))}</th><th>{_e(t(lang, 'tl.what'))}</th>"
        f"<th>{_e(t(lang, 'tl.who'))}</th>"
    )
    body = "".join(
        f'<tr><td class="ref">{_e(firm_text.timeline_when(entry["at"]))}</td>'
        f"<td>{_e(firm_text.timeline_what(lang, entry))}</td>"
        f"<td>{_e(entry['who'] or '—')}</td></tr>"
        for entry in entries
    )
    left_out = (
        f'<p class="note">{_e(t(lang, "tl.left_out", n=timeline["left_out"]))}</p>'
        if timeline.get("left_out")
        else ""
    )
    return (
        '<div class="sec-gap"></div>'
        + _sec(num, t(lang, "sec.timeline"), _plural(lang, len(entries), "n.entry"))
        + f'<p class="note">{_e(t(lang, "tl.text"))}</p>{left_out}'
        f'<div class="tw"><table class="tbl"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


def _standards(dataset: dict, lang: str, num: str) -> str:
    """Every standard and version the report used (app/mappings.py). Absent
    from a report that used none."""
    rows = firm_text.standards_rows(dataset, lang)
    if not rows:
        return ""
    head = "".join(
        f"<th>{_e(t(lang, key))}</th>"
        for key in ("std.col.standard", "std.col.version", "std.col.findings", "std.col.source")
    )
    body = "".join(
        f'<tr><td class="t">{_e(row["title"])}'
        + (f'<div class="loc">{_e(row["about"])}</div>' if row["about"] else "")
        + f'</td><td class="ref">{_e(row["version"])}</td><td>{_e(row["findings"])}</td>'
        f'<td class="loc">{_e(row["source"])}'
        + (f"<div>{_e(row['digest'])}</div>" if row["digest"] else "")
        + "</td></tr>"
        for row in rows
    )
    return (
        '<div class="sec-gap"></div>'
        + _sec(num, t(lang, "sec.standards"), _plural(lang, len(rows), "n.standard"))
        + f'<p class="note">{_e(t(lang, "std.text"))}</p>'
        f'<div class="tw"><table class="tbl"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


def _crypto_inventory(dataset: dict, lang: str, num: str) -> str:
    """The public-key algorithms the scans and app analyses saw, per target,
    with what NIST IR 8547 says of each (app/crypto_inventory.py). For
    migration planning: not a rating. Absent where nothing was read."""
    said = crypto_text.section(dataset, lang)
    if said is None:
        return ""
    head = "".join(f"<th>{_e(text)}</th>" for text in said["head"])
    cards = ""
    for target in said["targets"]:
        body = ""
        for row in target["rows"]:
            colour = theme.CRYPTO_STATUS.get(row["status"], theme.MUTED)
            size = f'<div class="loc">{_e(row["size"])}</div>' if row["size"] else ""
            seen = "".join(
                f'<div class="loc">{_e(line)}</div>'
                for line in (row["seen"], row["detail"])
                if line
            )
            body += (
                f'<tr><td class="edge t" style="border-left-color:{colour}">{_e(row["use"])}</td>'
                f'<td class="t mono" style="font-size:9.6px">{_e(row["algorithm"])}{size}</td>'
                f'<td class="loc">{_e(row["where"])}{seen}</td>'
                f'<td><span class="st"><i style="background:{colour}"></i>'
                f'{_e(row["status_text"])}</span><div class="loc">{_e(row["says"])}</div></td></tr>'
            )
        missed = ""
        if target["not_read"]:
            lines = "".join(
                f'<tr><td class="loc">{_e(note["where"])}</td><td>{_e(note["what"])}</td></tr>'
                for note in target["not_read"]
            )
            missed = (
                f'<p class="note" style="margin-top:10px">{_e(t(lang, "crypto.not_read"))}</p>'
                f'<div class="tw"><table class="tbl"><thead><tr>'
                f"<th>{_e(t(lang, 'crypto.not_read.col.where'))}</th>"
                f"<th>{_e(t(lang, 'crypto.not_read.col.what'))}</th></tr></thead>"
                f"<tbody>{lines}</tbody></table></div>"
            )
        table = (
            f'<div class="tw"><table class="tbl"><thead><tr>{head}</tr></thead>'
            f"<tbody>{body}</tbody></table></div>"
            if body
            else ""
        )
        cards += (
            f'<div class="card cmp"><div class="card-h"><h3>{_e(target["hostname"])}</h3>'
            f'<span class="small">{_e(_plural(lang, len(target["rows"]), "n.crypto_entry"))}'
            f"</span></div>{table}{missed}"
            + (f'<p class="small">{_e(target["read_by"])}</p>' if target["read_by"] else "")
            + "</div>"
        )
    intro = "".join(f'<p class="note">{_e(line)}</p>' for line in said["intro"])
    return (
        '<div class="sec-gap"></div>'
        + _sec(num, t(lang, "sec.crypto"), _plural(lang, said["total"], "n.crypto_entry"))
        + intro
        + cards
        + f'<p class="note">{_e(said["not_looked_at"])}</p>'
    )


# ── finding detail (technical): the "ticket" ─────────────────────────────────

_METHOD_LINE = re.compile(r"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) ")
_STATUS_LINE = re.compile(r"HTTP/[\d.]+ ")
_COMMENT_LINE = re.compile(r"\s*(#|//)")
_TRAILING_COMMENT = re.compile(r"\s{2,}(#|//).*$")


def _listing(text: str, param: str = "") -> str:
    """Evidence or code as numbered lines, lightly tinted: request and status
    lines stand out, comments recede, and the tested parameter's value in a
    request line is marked."""
    out = ""
    for raw in text.split("\n"):
        cls, line = "", _e(raw)
        if _COMMENT_LINE.match(raw):
            cls = "c"
        elif _METHOD_LINE.match(raw):
            cls = "rq"
            hit = re.search(r"[?&]" + re.escape(param) + r"=([^\s&]+)", raw) if param else None
            if hit:
                line = (
                    f"{_e(raw[: hit.start(1)])}<mark>{_e(hit.group(1))}</mark>"
                    f"{_e(raw[hit.end(1) :])}"
                )
        elif _STATUS_LINE.match(raw):
            cls = "rs"
        elif tail := _TRAILING_COMMENT.search(raw):
            line = f'{_e(raw[: tail.start()])}<span class="c">{_e(tail.group())}</span>'
        out += f'<div class="ln {cls}">{line or "&nbsp;"}</div>'
    return out


def _term(inner: str, label: str = "", right: str = "", cls: str = "") -> str:
    head = (
        f'<div class="term-h"><span><i></i>{_e(label)}</span><span>{_e(right)}</span></div>'
        if label
        else ""
    )
    return f'<div class="term {cls}">{head}<pre>{inner}</pre></div>'


def _fix(f: dict, lang: str) -> str:
    """The remediation panel: what to do now, what to do for good, an example,
    and how to confirm it worked. Steps are numbered in the order shown."""
    m = f["mitigation"]
    n = 0

    def step(title: str, body: str, cls: str = "") -> str:
        nonlocal n
        n += 1
        return (
            f'<div class="step {cls}"><span class="sn">{n}</span>'
            f"<div><h5>{_e(title)}</h5>{body}</div></div>"
        )

    fixes = [
        step(t(lang, title), f"<p>{_e(m[key])}</p>")
        for title, key in (("res.short_term", "short_term"), ("res.permanent", "permanent_fix"))
        if m[key]
    ]
    steps = (
        f'<div class="steps{" solo" if len(fixes) == 1 else ""}">{"".join(fixes)}</div>'
        if fixes
        else ""
    )
    code = (
        _term(_listing(m["code_example"]), t(lang, "res.code"), m.get("code_language") or "")
        if m["code_example"]
        else ""
    )
    engine = (
        f'<div class="step vf"><span class="sn">·</span><div>'
        f"<h5>{_e(t(lang, 'res.engine_advice'))}</h5><p>{_e(m['engine_advice'])}</p></div></div>"
        if m.get("engine_advice")
        else ""
    )
    # How the reader confirms the fix: a command and what it should show.
    checks = ""
    for v in m.get("verify", []):
        if v["run"]:
            checks += _term(f'<div class="ln">{_e(v["run"])}</div>', cls="one")
            checks += f'<p class="exp"><b>{_e(t(lang, "res.expect"))}:</b> {_e(v["expect"])}</p>'
        else:
            checks += f'<p class="exp">{_e(v["expect"])}</p>'
    verify = step(t(lang, "res.verify"), checks, "vf") if checks else ""
    refs = (
        f'<div class="refs"><span class="eb">{_e(t(lang, "res.references"))}</span>'
        + "".join(f'<span class="mono">{_e(r)}</span>' for r in m["references"])
        + "</div>"
        if m["references"]
        else ""
    )
    summary = f'<p class="rem-s">{_e(m["summary"])}</p>' if m["summary"] else ""
    return (
        f'<div class="rem"><div class="rem-h"><h4>{_e(t(lang, "res.title"))}: {_e(m["title"])}</h4>'
        f'<span class="stack">{_e(t(lang, "src." + m["source"]))}</span></div>{summary}'
        f"{steps}{code}{engine}{verify}{refs}</div>"
    )


_CHECK = (
    '<svg width="9" height="9" viewBox="0 0 10 10"><path d="M1.8 5.4 4 7.6l4.3-5" fill="none" '
    f'stroke="{theme.LIME}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>'
)


# ── What a person added to a finding (app/routers/finding_work.py) ───────────


# How many of a finding's other addresses a report prints; the rest are counted.
MAX_AFFECTED_SHOWN = 12


def also_at(affected: list[str], lang: str) -> str:
    """The other addresses a finding stands for, as a report lists them."""
    shown = ", ".join(affected[:MAX_AFFECTED_SHOWN])
    more = len(affected) - MAX_AFFECTED_SHOWN
    return f"{shown} {t(lang, 'fld.affected_more', n=more)}" if more > 0 else shown


def _found_by(f: dict, lang: str) -> str:
    """Who filed the finding: an engine, a person by hand, or a person by
    importing another tool's result — and the tools that reported it too."""
    if f.get("source_tool"):
        said = f"{t(lang, 'tool.' + f['source_tool'])} · {t(lang, 'fld.imported')}"
    elif f["is_manual"]:
        said = t(lang, "fld.manual")
    else:
        said = t(lang, "engine." + f["engine"])
    also = ", ".join(t(lang, "tool." + tool) for tool in f.get("also_reported_by") or [])
    return f"{said} · {t(lang, 'fld.also_reported').lower()} {also}" if also else said


def _finding_person_text(f: dict, lang: str, block) -> str:
    """The engine's own title where a person gave another, then what a person
    wrote: impact, steps to reproduce, the testing-guide case, references."""
    out = ""
    if f.get("engine_title"):
        out += block(t(lang, "fld.engine_title"), f'<p class="desc">{_e(f["engine_title"])}</p>')
    if f.get("impact"):
        out += block(t(lang, "fld.impact"), f'<p class="desc">{_e(f["impact"])}</p>')
    if f.get("steps_to_reproduce"):
        out += block(
            t(lang, "fld.steps_person"), f'<p class="desc">{_e(f["steps_to_reproduce"])}</p>'
        )
    if f.get("test_case_id"):
        titles = f.get("test_case_titles") or {}
        name = titles.get(lang) or titles.get("en") or ""
        said = f["test_case_id"] + (f" · {name}" if name else "")
        out += block(t(lang, "fld.test_case"), f'<p class="desc">{_e(said)}</p>')
    refs = f.get("tester_references") or []
    if refs:
        lines = "".join(
            f"<div>{_e(r['title'] + ' · ' if r.get('title') else '')}"
            f'<span class="mono">{_e(r["url"])}</span></div>'
            for r in refs
        )
        out += block(t(lang, "fld.references"), f'<div class="desc">{lines}</div>')
    return out


def _file_size(n: int) -> str:
    return f"{n / 1024 / 1024:.1f} MB" if n >= 1024 * 1024 else f"{max(1, n // 1024)} KB"


def _person_files(f: dict, lang: str, block) -> str:
    """The files a person attached: pictures as evidence figures with their
    captions, every other file by name and hash."""
    files = f.get("attachments") or []
    figures = [a for a in files if a.get("data")]
    listed = [a for a in files if not a.get("data")]
    out = ""
    if figures:
        inner = ""
        for n, a in enumerate(figures, start=1):
            caption = t(lang, "att.figure", n=n) + (f" · {a['caption']}" if a["caption"] else "")
            inner += (
                '<figure style="margin:0 0 9px;break-inside:avoid">'
                f'<img class="shot" alt="" src="data:{_e(a["content_type"])};base64,{a["data"]}">'
                f'<figcaption class="desc" style="margin-top:4px"><b>{_e(caption)}</b> '
                f'<span class="mono">{_e(a["filename"])} · SHA-256 {_e(a["sha256"])}</span>'
                "</figcaption></figure>"
            )
        out += block(t(lang, "fld.figures"), inner)
    if listed:
        lines = "".join(
            f"<div>{_e(a['caption'] + ' · ' if a['caption'] else '')}"
            f'<span class="mono">{_e(a["filename"])} · {_e(_file_size(a["size"]))} · '
            f"SHA-256 {_e(a['sha256'])}</span></div>"
            for a in listed
        )
        out += block(t(lang, "fld.files"), f'<div class="desc">{lines}</div>')
    return out


def _retests(f: dict, lang: str, block) -> str:
    """The finding's retests on record: when, how, by whom, in which round
    and with what outcome; under a row, what the retester wrote or why there
    was no verdict. Absent for a finding nobody retested."""
    rows = retest_rows(lang, f.get("retests") or [], _fmt_dt)
    if not rows:
        return ""
    head = "".join(
        f"<th>{_e(t(lang, key))}</th>"
        for key in (
            "retest.col.when",
            "retest.col.how",
            "retest.col.by",
            "retest.col.round",
            "retest.col.outcome",
        )
    )
    body = ""
    for row in rows:
        note = f'<div class="loc">{_e(row["note"])}</div>' if row["note"] else ""
        body += (
            f'<tr><td style="white-space:nowrap">{_e(row["when"])}</td><td>{_e(row["how"])}</td>'
            f"<td>{_e(row['by'])}</td><td>{_e(row['round'])}</td>"
            f'<td class="t">{_e(row["outcome"])}{note}</td></tr>'
        )
    return block(
        t(lang, "fld.retests"),
        f'<div class="tw"><table class="tbl"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
        f'<p class="note">{_e(t(lang, "retest.note"))}</p>',
    )


def _finding_detail(f: dict, lang: str) -> str:
    sev = f["severity"]
    cwe = f["cwe"] + (f" · {f['cwe_name']}" if f["cwe_name"] else "")
    location = (f["endpoint"] or "—") + (
        f" · {f['param']}" if f["param"] and f["param"] != f["cve"] else ""
    )
    # (label, value, set in monospace)
    facts: list[tuple[str, str, bool]] = [
        (t(lang, "fld.target"), f["target_hostname"], True),
        (t(lang, "fld.location"), location, True),
        ("CWE", cwe or "—", False),
        ("OWASP", f["owasp_label"] or "—", False),
        *([(t(lang, "fld.owasp_note"), f["owasp_note"], False)] if f.get("owasp_note") else []),
        (t(lang, "fld.confidence"), t(lang, f"conf.{f['confidence']}"), False),
        (
            t(lang, "fld.seen"),
            # One a newer CVE feed filed was not seen by anything: say that,
            # not "seen 0 times".
            f"{_fmt_dt(f['feed_matched_at'])} · {t(lang, 'seen.feed')}"
            if f.get("feed_matched_at")
            else f"{_fmt_dt(f['last_seen_at'])} · {_plural(lang, f['times_seen'], 'n.time')}",
            False,
        ),
        (t(lang, "fld.engine"), _found_by(f, lang), False),
        (t(lang, "fld.assignee"), f["assignee"] or "—", False),
    ]
    if "evidence_state" in f and not f.get("unconfirmed"):
        # What stands behind it and who vouched for it (app/signoff.py).
        facts.append((t(lang, "fld.evidence_state"), evidence_state_text(f, lang), False))
        facts.append((t(lang, "fld.signed_off"), signed_off_text(f, lang, _fmt_dt), False))
    if f["cve"]:
        facts.insert(4, ("CVE", f["cve"], True))
        if "epss" in f:
            facts.insert(5, (t(lang, "fld.epss"), epss_text(f, lang, _fmt_dt), False))
    if f.get("affected"):
        facts.insert(2, (t(lang, "fld.affected"), also_at(f["affected"], lang), True))
    if f["risk_accepted_until"]:
        facts.append((t(lang, "fld.risk_until"), _fmt_dt(f["risk_accepted_until"]), False))
    if f["compliance_text"]:
        facts.append((t(lang, "fld.compliance"), f["compliance_text"], True))
    if f.get("attack"):
        # What an adversary could do with it (app/attack.py), not what was done.
        facts.append((t(lang, "fld.attack"), attack_text(f["attack"]), False))
    facts_html = "".join(
        f'<div><div class="eb">{_e(k)}</div><div class="v{" mono" if mono else ""}">{_e(v)}</div></div>'
        for k, v, mono in facts
    )

    due = (
        f'<span class="tic-due">{_e(t(lang, "key.fix_within", due=_due(lang, f["priority"])))}</span>'
        if f["priority"]
        else ""
    )
    vector = f'<div class="tic-vec">{_e(f["cvss4_vector"])}</div>' if f["cvss4_vector"] else ""
    if f.get("cvss3_score") and f.get("cvss3_vector"):
        # The other rating's vector beside the 4.0 one, for a reader who still
        # counts in it: the score below is never printed without it.
        vector += f'<div class="tic-vec">{_e(f["cvss3_vector"])}</div>'
    confirmed = (
        f'<div class="tic-conf">{_CHECK}{_e(t(lang, "tk.confirmed"))}</div>'
        if f["severity_confirmed"]
        else ""
    )
    score = f["cvss4_score"]
    steps = "".join(
        f"<i{f' style=background:{SEV_COLOR[sev]}' if i < round(score) else ''}></i>"
        for i in range(10)
    )
    cvss3 = (
        # Named by the version its vector declares (i18n.cvss3_label).
        f'<div class="tic-s2"><span>{_e(cvss3_label(f, lang))}</span>'
        f"<b>{f['cvss3_score']:.1f}</b></div>"
        if f["cvss3_score"]
        else ""
    )

    # A lead described as a finding is says so where its status would stand.
    unconfirmed = (
        f'<span class="st dk"><i style="background:{theme.STATUS_COLOR["open"]}"></i>'
        f"{_e(t(lang, 'tag.unconfirmed'))}</span>"
        if f.get("unconfirmed")
        else ""
    )
    # A finding nobody signed off, or with nothing behind it, says so beside
    # its status: it is what holds the report back from release.
    held = (
        f'<span class="st dk"><i style="background:{theme.STATUS_COLOR["open"]}"></i>'
        f"{_e(held_tag(f, lang))}</span>"
        if held_tag(f, lang)
        else ""
    )

    def block(label: str, inner: str) -> str:
        return f'<div class="blk"><div class="bl">{_e(label)}</div>{inner}</div>'

    body = ""
    if f["description"]:
        body += block(t(lang, "fld.description"), f'<p class="desc">{_e(f["description"])}</p>')
    body += _finding_person_text(f, lang, block)
    if f.get("led_by"):
        body += block(t(lang, "fld.led_by"), f'<p class="desc">{_e(f["led_by"])}</p>')
    if f["evidence"]:
        body += block(t(lang, "fld.evidence"), _term(_listing(f["evidence"], f["param"])))
    # What showed it: the request and the answer, for the proof itself and
    # for what it was compared with — no more than two exchanges a finding.
    for kept in (f.get("proof") or [])[:2]:
        said = t(lang, f"proof.role.{kept['role']}")
        if kept.get("who"):
            said += f" · {t(lang, 'proof.as')} {kept['who']}"
        if kept.get("note"):
            said += f" · {kept['note']}"
        if record := integrity_line(kept, lang):
            said += f" · {record}"
        body += block(
            t(lang, "fld.proof_request"),
            _term(_listing(printed(kept["request"], PRINTED_REQUEST_LINES), f["param"]), said),
        )
        body += block(
            t(lang, "fld.proof_answer"),
            _term(
                _listing(printed(kept["answer"], PRINTED_ANSWER_LINES)),
                t(lang, "proof.masked"),
            ),
        )
    # The same requests as commands, in the order a person would send them.
    to_see = f.get("steps") or []
    if to_see:
        listing = "\n".join(f"# {step['n']}. {step['says']}\n{step['curl']}" for step in to_see[:3])
        body += block(t(lang, "fld.steps"), _term(_listing(listing), t(lang, "steps.note")))
    shot = f.get("screenshot")
    if shot and shot.get("data") and shot.get("content_type") in ("image/jpeg", "image/png"):
        body += block(
            t(lang, "fld.screenshot"),
            f'<img class="shot" alt="" src="data:{shot["content_type"]};base64,{shot["data"]}">',
        )
    body += _person_files(f, lang, block)
    if f["trace"]:
        tr = f["trace"]
        cells = [
            (t(lang, "trace.function"), tr["function_name"], False),
            (t(lang, "trace.operation"), f"{tr['method']} {tr['path']}", True),
            (t(lang, "trace.spec"), tr["spec_filename"] or "—", True),
            (t(lang, "trace.section"), tr["source_section"] or "—", False),
        ]
        body += block(
            t(lang, "fld.trace"),
            '<div class="trace">'
            + "".join(
                f'<div><span class="eb">{_e(k)}</span><b{" class=mono" if mono else ""}>{_e(v)}</b></div>'
                for k, v, mono in cells
            )
            + "</div>",
        )
    body += _fix(f, lang)
    if f["fix_note"]:
        body += block(t(lang, "fld.fix_note"), f'<p class="desc">{_e(f["fix_note"])}</p>')
    body += _retests(f, lang, block)

    return f"""<article class="tic">
  <header class="tic-h" style="border-left-color:{SEV_COLOR[sev]}">
    <div class="tic-hl">
      <div class="tic-tags"><span class="tic-ref">{_e(f["ref"])}</span>{_chip(lang, sev)}{_prio(f["priority"])}{due}{unconfirmed or _status_tag(lang, f["status"], "dk")}{held}</div>
      <h3>{_e(f["title"])}</h3>
      {vector}{confirmed}
    </div>
    <div class="tic-score"><div class="eb">CVSS 4.0</div><b>{f"{score:.1f}" if score > 0 else "—"}</b><div class="tic-m">{steps}</div>{cvss3}</div>
  </header>
  <div class="tic-meta">{facts_html}</div>
  <div class="tic-body">{body}</div>
</article>"""


# ── documents ────────────────────────────────────────────────────────────────


# What a report document may load: its own inline styles, and the fonts and
# images embedded in it as data. No script, no frame, nothing from the network
# or the disk. Every value that comes from a target is escaped where it is
# written; this is the second line, for the day one is missed — the document is
# rendered by a browser on the server (reporting/pdf.py), where an injected
# frame or request would read local files or reach internal addresses.
DOCUMENT_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:; "
    "base-uri 'none'; form-action 'none'"
)


def _doc(dataset: dict, lang: str, kind: str, inner: str) -> str:
    title = firm_text.title_for(lang, kind, dataset["stats"])
    css = stylesheet(firm_text.footer(dataset, lang), title)
    return (
        f"<!doctype html><html lang='{_e(lang)}'><head><meta charset='utf-8'>"
        f'<meta http-equiv="Content-Security-Policy" content="{DOCUMENT_CSP}">'
        f"<title>{_e(title)}</title><style>{css}</style></head><body>{inner}</body></html>"
    )


def _executive(dataset: dict, lang: str) -> str:
    # Open findings, most urgent first (the dataset is already in priority order).
    active = [f for f in dataset["findings"] if _active(f)]
    key = active[:_KEY_FINDINGS]
    key_html = ""
    if key:
        more = (
            f'<div class="more"><i></i>{_e(t(lang, "exec.more", n=len(active) - len(key)))}</div>'
            if len(active) > len(key)
            else ""
        )
        key_html = (
            _sec("02", t(lang, "sec.key_findings"), _plural(lang, len(active), "n.open"))
            + _schedule(active, lang)
            + _key_findings(key, lang)
            + more
            + '<div class="sec-gap"></div>'
        )
    return (
        _cover(dataset, lang, "executive")
        + _band(dataset, lang, "executive", "01")
        + '<main class="flow">'
        + _summary_written(dataset, lang)
        + _dash(dataset, lang)
        + '<section class="sec">'
        + key_html
        + _sec("03", t(lang, "sec.coverage"), _plural(lang, len(dataset["targets"]), "n.target"))
        + _coverage(dataset, lang)
        + _acceptances(dataset, lang)
        + _not_observed(dataset, lang, "04")
        # A person's limitations and conclusion, where they wrote them.
        + _written_section(dataset, lang, "limitations")
        + _written_section(dataset, lang, "conclusion")
        + "</section></main>"
    )


def _summary_written(dataset: dict, lang: str) -> str:
    """The executive summary a person wrote, at the head of the report's
    flow. Nothing where nobody wrote one: the overview band then carries the
    sentences made from counts, as before."""
    piece = _written(dataset, "executive_summary")
    if not piece:
        return ""
    return (
        _sec("", t(lang, "sec.exec_summary"))
        + _person_text(lang, piece)
        + '<div style="height:14px"></div>'
    )


def _summary_cards(dataset: dict, lang: str) -> str:
    s = dataset["stats"]
    sev_legend = "".join(
        f"<span>{_sw(SEV_COLOR[k])}{_e(sev_label(lang, k))} <b>{s['by_severity'][k]}</b></span>"
        for k in SEV_ORDER
    )
    status_legend = "".join(
        f"<span>{_sw(STATUS[g][0])}{_e(t(lang, f'group.{g}'))} <b>{s['by_status_group'][g]}</b></span>"
        for g in STATUS_ORDER
    )
    total = _plural(lang, s["total"], "n.finding")
    return (
        f'<div class="grid sumg"><div class="card big"><div class="eb">{_e(t(lang, "sum.in_report"))}</div>'
        f'<b>{s["total"]}</b><div class="big-s"><span><b>{s["open"]}</b> {_e(t(lang, "sum.open"))}</span>'
        f"<span><b>{s['total'] - s['open']}</b> {_e(t(lang, 'sum.closed'))}</span></div></div>"
        f'<div class="card"><div class="card-h"><h3>{_e(t(lang, "chart.sev_all"))}</h3>'
        f"<span>{_e(total)}</span></div>"
        f"{_segbar([(s['by_severity'][k], *SEVERITY[k]) for k in SEV_ORDER])}"
        f'<div class="lgi">{sev_legend}</div></div>'
        f'<div class="card"><div class="card-h"><h3>{_e(t(lang, "chart.status"))}</h3>'
        f"<span>{_e(total)}</span></div>{_segbar(_status_parts(s['by_status_group']))}"
        f'<div class="lgi">{status_legend}</div></div></div>'
    )


def _technical(dataset: dict, lang: str) -> str:
    stats = dataset["stats"]
    n_findings = _plural(lang, stats["total"], "n.finding")
    toc = [
        ("01", t(lang, "sec.overview"), ""),
        ("02", t(lang, "sec.coverage"), _plural(lang, len(dataset["targets"]), "n.target")),
        ("03", t(lang, "sec.index"), n_findings),
        ("04", t(lang, "sec.details"), n_findings),
    ]
    if dataset.get("leads"):
        toc.append(("05", t(lang, "sec.leads"), _plural(lang, len(dataset["leads"]), "n.lead")))
    # Always there: what could not be tested, in a person's words and from
    # the engine's records. Testers and a conclusion where there are any.
    toc.append(("06", t(lang, "sec.limitations"), ""))
    if dataset.get("testers"):
        toc.append(
            ("07", t(lang, "sec.testers"), _plural(lang, len(dataset["testers"]), "n.tester"))
        )
    if _written(dataset, "conclusion"):
        toc.append(("08", t(lang, "sec.conclusion"), ""))
    if dataset["not_observed"]:
        toc.append(
            (
                "A",
                t(lang, "sec.not_observed"),
                _plural(lang, len(dataset["not_observed"]), "n.finding"),
            )
        )
    toc.append(("B", t(lang, "sec.definitions"), ""))
    if (
        dataset["compliance_summary"]
        or dataset.get("testing_duties")
        or dataset.get("engagement_provisions")
    ):
        toc.append(
            (
                "C",
                t(lang, "sec.compliance"),
                _plural(lang, len(dataset["compliance_summary"]), "n.control"),
            )
        )
    if dataset.get("ojk_annex"):
        toc_annex = ("E", t(lang, "sec.ojk_annex"), "Format 3.2.14")
    else:
        toc_annex = None
    if dataset.get("methodology"):
        toc.append(
            (
                "D",
                t(lang, "sec.test_coverage"),
                _plural(lang, sum(m["summary"]["total"] for m in dataset["methodology"]), "n.case"),
            )
        )
    if toc_annex is not None:
        toc.append(toc_annex)
    events = (dataset.get("timeline") or {}).get("entries") or []
    if events:
        toc.append(("F", t(lang, "sec.timeline"), _plural(lang, len(events), "n.entry")))
    if dataset.get("standards"):
        toc.append(
            ("G", t(lang, "sec.standards"), _plural(lang, len(dataset["standards"]), "n.standard"))
        )
    held = dataset.get("crypto_inventory")
    if isinstance(held, dict) and held.get("targets"):
        toc.append(("H", t(lang, "sec.crypto"), _plural(lang, held["total"], "n.crypto_entry")))
    details = "".join(_finding_detail(f, lang) for f in dataset["findings"]) or (
        f'<p class="muted">{_e(t(lang, "exec.clean"))}</p>'
    )
    return (
        _cover(dataset, lang, "technical", toc)
        + _band(dataset, lang, "technical", "01")
        + '<main class="flow">'
        + _summary_written(dataset, lang)
        + _dash(dataset, lang)
        + '<section class="sec">'
        + _sec("02", t(lang, "sec.coverage"), _plural(lang, len(dataset["targets"]), "n.target"))
        + _coverage(dataset, lang)
        + _methods(dataset, lang)
        + _totality(dataset, lang)
        + _untested(dataset, lang)
        + '<div class="sec-gap"></div>'
        + _sec("03", t(lang, "sec.index"), n_findings)
        + _summary_cards(dataset, lang)
        + (_findings_index(dataset["findings"], lang) if dataset["findings"] else "")
        + _top10(dataset, lang)
        + _attack_paths(dataset, lang)
        + _acceptances(dataset, lang)
        + '</section><section class="sec">'
        + _sec("04", t(lang, "sec.details"), n_findings)
        + details
        + _leads(dataset, lang, "05")
        + _limitations(dataset, lang, "06")
        + _testers(dataset, lang, "07")
        + _written_section(dataset, lang, "conclusion", "08")
        + _not_observed(dataset, lang, "A")
        + _definitions(lang, "B")
        + _compliance(dataset, lang, "C")
        + _methodology(dataset, lang, "D")
        + _ojk_annex(dataset, lang, "E")
        + _timeline(dataset, lang, "F")
        + _standards(dataset, lang, "G")
        + _crypto_inventory(dataset, lang, "H")
        + "</section></main>"
    )


def _arrow(direction: str, colour: str, size: int = 11) -> str:
    if direction == "none":
        return (
            f'<svg width="{size}" height="{size}" viewBox="0 0 10 10"><path d="M2 5h6" '
            f'stroke="{colour}" stroke-width="1.8" stroke-linecap="round"/></svg>'
        )
    flip = ' style="transform:rotate(180deg)"' if direction == "out" else ""
    return (
        f'<svg width="{size}" height="{size}" viewBox="0 0 10 10"{flip}><path d="M5 8.5v-7M2 4.2 5 1.2l3 3" '
        f'fill="none" stroke="{colour}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>'
    )


_DIR_COLOUR = {"into": theme.DELTA_ADDED, "out": theme.DELTA_REMOVED, "none": "#8e8e96"}
_DIR_LABEL = {"into": "delta.into", "out": "delta.out", "none": "delta.no_effect"}


def _direction(group: str) -> str:
    return "into" if group in INTO_OPEN else "out" if group in OUT_OF_OPEN else "none"


def _axis_step(peak: int) -> int:
    """The tick spacing that fits ``peak`` on a five-division axis."""
    for magnitude in (1, 10, 100, 1000, 10000):
        for base in (1, 2, 5):
            if base * magnitude * 5 >= peak:
                return base * magnitude
    return max(1, math.ceil(peak / 5))


def _waterfall(
    lang: str, base: int, now: int, moves: list[tuple[str, str, int]], dates: tuple[str, str]
) -> str:
    """How the open count moved from the previous report to this one: a bar per
    group, drawn from the running total, between the two totals. Every bar
    carries its signed count and the total it leaves behind."""
    rows: list[dict] = [
        {
            "kind": "tt",
            "label": t(lang, "delta.prev"),
            "sub": dates[0],
            "lo": 0,
            "hi": base,
            "to": base,
        }
    ]
    run = base
    for label, direction, count in moves:
        to = run + count if direction == "into" else run - count
        rows.append(
            {
                "kind": "up" if direction == "into" else "dn",
                "label": label,
                "sub": "",
                "lo": min(run, to),
                "hi": max(run, to),
                "to": to,
                "count": count,
            }
        )
        run = to
    rows.append(
        {
            "kind": "tt",
            "label": t(lang, "delta.now"),
            "sub": dates[1],
            "lo": 0,
            "hi": now,
            "to": now,
        }
    )
    step = _axis_step(max([r["hi"] for r in rows] + [1]))
    scale = step * 5

    def pct(v: float) -> str:
        return f"{v / scale * 100:.2f}%"

    html = ""
    for i, r in enumerate(rows):
        value = (
            f"<b>{r['to']}</b>"
            if r["kind"] == "tt"
            else f"<b>{'+' if r['kind'] == 'up' else '−'}{r['count']}</b><em>{r['to']}</em>"
        )
        link = f'<s style="left:{pct(r["to"])}"></s>' if i + 1 < len(rows) else ""
        sub = f"<small>{_e(r['sub'])}</small>" if r["sub"] else ""
        html += (
            f'<div class="wf-r {r["kind"]}"><div class="wf-l"><span>{_e(r["label"])}</span>{sub}</div>'
            f'<div class="wf-p"><i style="left:{pct(r["lo"])};width:{pct(r["hi"] - r["lo"])}"></i>{link}'
            f'<span class="wf-v" style="left:{pct(r["hi"])}">{value}</span></div></div>'
        )
    ticks = "".join(f'<u style="left:{i * 20}%">{i * step}</u>' for i in range(6))
    return (
        html + f'<div class="wf-r ax"><div class="wf-l"></div><div class="wf-p">{ticks}</div></div>'
    )


def _delta(dataset: dict, lang: str, delta: dict | None, base_meta: dict | None) -> str:
    d = delta or {}
    eng = dataset["project"]
    meta = dataset["meta"]
    since = _fmt_dt(base_meta["generated_at"]) if base_meta else t(lang, "delta.baseline")
    generated = _fmt_dt(meta["generated_at"])
    left = left_the_body(d)
    n_left = sum(len(items) for _key, items in left)
    # (i18n key, group, findings, count). Findings that no longer exist at all,
    # or are listed as leads now, are counted with the other closures, so the
    # groups add up to the net change.
    groups = [
        (
            key,
            name,
            d.get(name, []),
            len(d.get(name, [])) + (n_left if name == "closed_other" else 0),
        )
        for key, name in DELTA_GROUPS
    ]
    base, now, net = d.get("open_base", 0), d.get("open_now", 0), d.get("net_change", 0)
    wide = " wide" if max(base, now) > 999 else ""
    net_line = t(lang, "delta.net", n=f"{net:+d}", base=base, now=now)
    moves = [
        (t(lang, key), _direction(name), count)
        for key, name, _, count in groups
        if _direction(name) != "none" and count
    ]
    legend = "".join(
        f'<span><i style="background:{colour}"></i>{_e(t(lang, key))}</span>'
        for key, colour in (
            ("delta.into", theme.DELTA_ADDED),
            ("delta.out", theme.DELTA_REMOVED),
            ("delta.total", theme.DELTA_TOTAL),
        )
    )
    version = _version_text(dataset, lang)
    issued = f"{generated} · {meta['generated_by']}" + (f" · {version}" if version else "")
    hero = f"""<header class="band dh">
  <div class="band-top">{_brand(dataset, 24, "sm")}{_conf(dataset, lang)}</div>
  <div class="dh-t">
    <div><div class="c-eb">{_e(t(lang, "cover.eyebrow"))}</div><h1>{_e(t(lang, "title.delta"))}</h1><div class="dh-o">{_e(eng["organization"])}<span> — {_e(eng["name"])}</span></div></div>
    <dl class="dh-m"><div><dt>{_e(t(lang, "delta.since"))}</dt><dd>{_e(since)}</dd></div><div><dt>{_e(t(lang, "common.window"))}</dt><dd>{_e(_window(eng))}</dd></div><div><dt>{_e(t(lang, "common.generated"))}</dt><dd>{_e(issued)}</dd></div></dl>
  </div>
  <div class="dh-hero">
    <div class="dh-n{wide}"><span class="eb">{_e(t(lang, "delta.open_prev"))}</span><b class="was">{base}</b></div>
    <svg class="dh-ar" viewBox="40 0 80 40" width="80" height="40"><path d="M42 20h66" stroke="{theme.LIME}" stroke-width="4" stroke-linecap="round"/><path d="M96 6l14 14-14 14" fill="none" stroke="{theme.LIME}" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg>
    <div class="dh-n{wide}"><span class="eb">{_e(t(lang, "delta.open_now"))}</span><b>{now}</b></div>
    <div class="dh-net"><div class="net"><b>{_signed(net)}</b><span>{_e(t(lang, "delta.net_label"))}</span></div><p>{_e(net_line)}</p></div>
  </div>
  <div class="wf">
    <div class="wf-h"><h3>{_e(t(lang, "delta.how", base=base, now=now))}</h3><div class="wf-k">{legend}</div></div>
    {_waterfall(lang, base, now, moves, (since, generated))}
  </div>
</header>"""

    tiles = ""
    lists = ""
    for key, name, items, count in groups:
        direction = _direction(name)
        sign = ("+" if direction == "into" else "−" if direction == "out" else "") if count else ""
        icon = f'<span class="g-i">{_arrow(direction, _DIR_COLOUR[direction])}</span>'
        tiles += (
            f'<div class="card g {direction}"><div class="g-t">{icon}'
            f'<span class="eb">{_e(t(lang, _DIR_LABEL[direction]))}</span></div>'
            f'<b>{sign}{count}</b><span class="g-l">{_e(t(lang, key))}</span></div>'
        )
        gone = ""
        if name == "closed_other":
            for left_key, rows in left:
                titles = "; ".join(str(r.get("title") or r.get("id")) for r in rows)
                gone += f'<p class="note">{_e(t(lang, left_key, n=len(rows), titles=titles))}</p>'
        if items or gone:
            table = _findings_index(items, lang, "dt") if items else ""
            lists += (
                f'<section class="dl"><div class="dl-h">{icon}<h3>{_e(t(lang, key))}</h3>'
                f'<span class="dl-c">{count}</span><i class="sh-r"></i>'
                f'<span class="eb">{_e(t(lang, _DIR_LABEL[direction]))}</span></div>{table}{gone}</section>'
            )
    if not lists:
        lists = f'<p class="note">{_e(t(lang, "delta.none"))}</p>'
    return (
        hero
        + '<main class="flow">'
        + _sec("01", t(lang, "sec.changes"), f"{t(lang, 'delta.since')}: {since}")
        + f'<div class="grid gt">{tiles}</div>'
        + '<section class="sec">'
        + _sec("02", t(lang, "delta.moved"), f"{since} – {generated}")
        + lists
        + '</section><section class="sec">'
        + _sec("03", t(lang, "sec.overview"))
        + f'<p class="plain">{_e(" ".join(_narrative(dataset, lang)))}</p>'
        + _dash(dataset, lang)
        + f'<p class="docfoot">{_produced(lang)}</p>'
        + "</section></main>"
    )


def _closure(dataset: dict, lang: str) -> str:
    eng = dataset["project"]
    stats = dataset["stats"]
    meta = dataset["meta"]
    today = _fmt_dt(date.today().isoformat())
    identity = dataset.get("identity") or {}
    firm = firm_text.firm_name(dataset)
    # Headed for what it is: a closure letter only when no finding is open,
    # a status letter otherwise (firm_text.title_for).
    title = firm_text.title_for(lang, "closure", stats)
    paragraphs = [
        firm_text.letter_opening(dataset, lang, _window(eng)),
        closure_summary(lang, stats, dataset.get("acceptances"), firm),
        firm_text.letter_method(dataset, lang),
    ]
    rail = [
        (t(lang, "common.date"), today),
        (t(lang, "common.prepared_for"), eng["organization"]),
        (t(lang, "common.project"), eng["name"]),
        (t(lang, "common.window"), _window(eng)),
        (t(lang, "common.authorized_by"), eng["roe_signed_by"] or "—"),
        (t(lang, "closure.prepared_by"), meta["generated_by"]),
    ]
    version = firm_text.version_line(dataset, lang, _fmt_dt)
    if version:
        rail.append((t(lang, "common.version"), version))
    # Who signs: the firm's signatories, each with room for a signature; with
    # none set, the firm's name over who prepared the letter. The product
    # signs nothing.
    signatories = identity.get("signatories") or []
    if signatories:
        signed = (
            '<div class="sigs">'
            + "".join(
                f'<div class="sig-p"><i class="sig-line"></i><b>{_e(s["name"])}</b>'
                + (f"<span>{_e(s['title'])}</span>" if s.get("title") else "")
                + (f"<span>{_e(firm)}</span>" if firm else "")
                + "</div>"
                for s in signatories
            )
            + "</div>"
        )
    else:
        signed = (
            '<div class="sig"><div>'
            + (f"<b>{_e(firm)}</b>" if firm else "")
            + f"<span>{_e(t(lang, 'closure.prepared_by'))}: {_e(meta['generated_by'])}</span>"
            "</div></div>"
        )
    contact = (
        f'<p class="sig-c">{_e(identity["contact_line"])}</p>'
        if identity.get("contact_line")
        else ""
    )
    rail_html = "".join(
        f'<div><span class="eb">{_e(k)}</span><b>{_e(v)}</b></div>' for k, v in rail
    )
    resolved, accepted = stats["resolved"], stats["risk_accepted"]
    resolved_c, accepted_c = STATUS["resolved"][0], STATUS["risk_accepted"][0]
    # The bar is the confirmed findings, each in one part: what is still open
    # is on it too, so it is as long as the figure beside it.
    bar = "".join(
        f'<i style="flex:{n} 0 0;background:{colour}"></i>'
        for n, colour in (
            (resolved, resolved_c),
            (accepted, accepted_c),
            (stats.get("open", 0), STATUS["open"][0]),
        )
        if n
    )
    return f"""<header class="band lh">
  <div class="lh-r">{_brand(dataset, 38)}<div class="lh-t">{_conf(dataset, lang)}<b>{_e(title)}</b></div></div>
  <div class="lh-s"></div>
</header>
<main class="flow">
  <div class="lt">
    <aside class="rail">{rail_html}<p class="docfoot">{_produced(lang)}</p></aside>
    <div class="letter">
      <div class="date">{_e(today)}</div>
      <div class="to">{_e(eng["organization"])}<span>{_e(eng["name"])}</span></div>
      <h1 class="subj">{_e(firm_text.letter_subject(lang, stats, eng["name"]))}</h1>
      {"".join(f"<p>{_e(p)}</p>" for p in paragraphs)}
      <div class="sumstrip">
        <div><b>{confirmed_count(stats)}</b><span>{_e(t(lang, "closure.found"))}</span></div>
        <div><b>{resolved}</b><span>{_sw(resolved_c)}{_e(t(lang, "closure.remediated"))}</span></div>
        <div><b>{accepted}</b><span>{_sw(accepted_c)}{_e(t(lang, "closure.accepted"))}</span></div>
        <div><b>{stats.get("open", 0)}</b><span>{_sw(STATUS["open"][0])}{_e(t(lang, "closure.open"))}</span></div>
      </div>
      <div class="cbar">{bar}</div>
      <div class="sign">
        <p class="rg">{_e(t(lang, "closure.regards"))}</p>
        {signed}
        {contact}
      </div>
    </div>
  </div>
</main>"""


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
    return _doc(dataset, lang, kind, inner)
