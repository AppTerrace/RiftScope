"""DOCX renderer for the human reports, from the single-source dataset.

The Word edition of the "Signal" design the PDF uses: near-black bands, the
lime accent, severity pills, dark table headers, "ticket" finding blocks and a
lime-tinted remediation panel. Everything is native Word formatting (shaded
table cells, borders, fonts, fields), so the document stays editable; the PDF's
drawn charts become shaded tables and nothing is embedded as an image.

Two things keep the layout the same in Word and in LibreOffice:

  * every table is fixed-width with zero side cell margins, so its edge sits
    exactly on the page margin (older Word layouts shift a table left by its
    cell margin); the inset of the text comes from paragraph indents instead;
  * fonts are named outright (Calibri, Consolas) rather than through the
    document theme.
"""

from __future__ import annotations

import base64
import contextlib
import io
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any

from docx import Document
from docx.document import Document as DocxDocument
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_ROW_HEIGHT_RULE
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Emu, Pt, RGBColor, Twips
from docx.table import Table, _Cell
from docx.text.paragraph import Paragraph
from docx.text.run import Run

from app import report_identity
from app.reporting import crypto_text, firm_text
from app.reporting.delta import INTO_OPEN, OUT_OF_OPEN, left_the_body
from app.reporting.delta import LABELLED_GROUPS as DELTA_GROUPS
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
from app.reporting.textsafe import scrub
from app.reporting.theme import (
    CARD,
    CRYPTO_STATUS,
    DARK_MUTED,
    DARK_TEXT,
    INK,
    LIME,
    LIME_LINE,
    LIME_SOFT,
    LINE,
    LINE_2,
    METHOD_STATUS,
    MUTED,
    OLIVE,
    PAPER,
    PRIORITY,
    SEV_ORDER,
    SEVERITY,
    STATUS,
    STATUS_GROUP_OF,
    STATUS_ORDER,
    TEXT,
    TEXT_2,
    heat,
    hex_plain,
)

# Geist, the PDF's typeface, cannot be embedded in a Word file; these two ship
# with Office on Windows and macOS.
BODY_FONT = "Calibri"
MONO_FONT = "Consolas"

# A4 in twips (1/20 pt). Every full-width table is exactly ``W`` wide.
_PAGE_W, _PAGE_H = 11906, 16838
_MARGIN = 1003
W = _PAGE_W - 2 * _MARGIN
_PAD = 110  # default inset of text from a cell's edge
_BAR_UNITS = 24  # resolution of the proportional bars

_CONFIDENCES = ("high", "medium", "low")
_RATING_STEPS = ("minimal", "low", "medium", "high", "critical")
_NBSP = " "
_SQUARE = "■"
_DOT = "●"
_MINUS = "−"


def _order(names: str) -> list[str]:
    return names.split()


# Child order the schema requires inside the property elements we add to.
_PPR = _order(
    "pStyle keepNext keepLines pageBreakBefore framePr widowControl numPr suppressLineNumbers "
    "pBdr shd tabs suppressAutoHyphens kinsoku wordWrap overflowPunct topLinePunct autoSpaceDE "
    "autoSpaceDN bidi adjustRightInd snapToGrid spacing ind contextualSpacing mirrorIndents "
    "suppressOverlap jc textDirection textAlignment textboxTightWrap outlineLvl divId cnfStyle "
    "rPr sectPr pPrChange"
)
_RPR = _order(
    "rStyle rFonts b bCs i iCs caps smallCaps strike dstrike outline shadow emboss imprint "
    "noProof snapToGrid vanish webHidden color spacing w kern position sz szCs highlight u "
    "effect bdr shd fitText vertAlign rtl cs em lang eastAsianLayout specVanish oMath"
)
_TBLPR = _order(
    "tblStyle tblpPr tblOverlap bidiVisual tblStyleRowBandSize tblStyleColBandSize tblW jc "
    "tblCellSpacing tblInd tblBorders shd tblLayout tblCellMar tblLook tblCaption tblDescription"
)
_TCPR = _order(
    "cnfStyle tcW gridSpan hMerge vMerge tcBorders shd noWrap tcMar textDirection tcFitText "
    "vAlign hideMark"
)

# side -> (points, colour) for a cell edge; ``None`` draws nothing there.
Edge = tuple[float, str] | None


@dataclass
class _Ctx:
    doc: DocxDocument
    lang: str
    section: int = 0


# ── Low-level XML helpers ────────────────────────────────────────────────────


def _el(tag: str, **attrs: object) -> Any:
    el = OxmlElement(tag)
    for name, value in attrs.items():
        el.set(qn(f"w:{name}"), str(value))
    return el


def _place(parent: Any, child: Any, order: list[str]) -> Any:
    """Put ``child`` in ``parent`` where the schema wants it, replacing any
    element of the same kind."""
    for old in parent.findall(child.tag):
        parent.remove(old)
    name = child.tag.rsplit("}", 1)[-1]
    later = set(order[order.index(name) + 1 :])
    for sibling in parent:
        if sibling.tag.rsplit("}", 1)[-1] in later:
            sibling.addprevious(child)
            return child
    parent.append(child)
    return child


def _shd(colour: str) -> Any:
    return _el("w:shd", val="clear", color="auto", fill=hex_plain(colour))


def _rgb(colour: str) -> RGBColor:
    return RGBColor.from_string(hex_plain(colour))


def _fonts(rpr: Any, name: str) -> None:
    """Name the font outright; drops any theme-font reference in the way."""
    _place(rpr, _el("w:rFonts", ascii=name, hAnsi=name, cs=name, eastAsia=name), _RPR)


def _lines(text: object) -> str:
    return str(text).replace("\r\n", "\n").replace("\r", "\n")


# ── Runs and paragraphs ──────────────────────────────────────────────────────


def _run(
    p: Paragraph,
    text: object,
    *,
    size: float | None = None,
    bold: bool = False,
    colour: str | None = None,
    mono: bool = False,
    caps: bool = False,
    track: float = 0,
) -> Run:
    """Add text to a paragraph. ``track`` is letter-spacing in points."""
    run = p.add_run(_lines(text))
    # Written straight into the run's properties, in schema order: a report
    # has thousands of runs and python-docx's setters search for each one.
    rpr = _el("w:rPr")
    if mono:
        _fonts(rpr, MONO_FONT)
    if bold:
        rpr.append(_el("w:b"))
    if caps:
        rpr.append(_el("w:caps"))
    if colour:
        rpr.append(_el("w:color", val=hex_plain(colour)))
    if track:
        rpr.append(_el("w:spacing", val=round(track * 20)))
    if size:
        rpr.append(_el("w:sz", val=round(size * 2)))
    if len(rpr):
        run._r.insert(0, rpr)
    return run


def _label(p: Paragraph, text: str, colour: str = MUTED, size: float = 6.5) -> Run:
    """The small, uppercase, letter-spaced caption used over values."""
    return _run(p, text, size=size, bold=True, colour=colour, caps=True, track=0.7)


def _badge(run: Run, fill: str, points: float = 2.5) -> Run:
    """Turn a run into a badge: a background, and a border in the same colour
    for padding (padding with spaces is not shaded the same everywhere)."""
    rpr = run._r.get_or_add_rPr()
    _place(rpr, _shd(fill), _RPR)
    border = _el("w:bdr", val="single", sz=round(points * 8), space=0, color=hex_plain(fill))
    _place(rpr, border, _RPR)
    return run


def _tag(p: Paragraph, text: str, fill: str, colour: str, size: float = 7) -> Run:
    """An inline badge with uppercase text."""
    return _badge(_run(p, text.upper(), size=size, bold=True, colour=colour, track=0.4), fill)


def _swatch(p: Paragraph, colour: str, size: float = 8) -> None:
    _run(p, _SQUARE, size=size, colour=colour)
    _run(p, _NBSP + _NBSP, size=size)


def _fmt(
    p: Paragraph,
    *,
    before: float = 0,
    after: float = 0,
    align: WD_ALIGN_PARAGRAPH | None = None,
    keep: bool = False,
    left: int = 0,
    right: int = 0,
    line: float = 1.0,
) -> Paragraph:
    """Spacing (points), indents (twips) and line height (a multiple) of a
    paragraph; ``keep`` keeps it on the page of the paragraph after it."""
    ppr = p._p.get_or_add_pPr()
    if keep:
        _place(ppr, _el("w:keepNext"), _PPR)
    spacing = _el(
        "w:spacing",
        before=round(before * 20),
        after=round(after * 20),
        line=round(line * 240),
        lineRule="auto",
    )
    _place(ppr, spacing, _PPR)
    if left or right:
        _place(ppr, _el("w:ind", left=left, right=right), _PPR)
    if align is not None:
        p.alignment = align
    return p


def _cp(
    cell: _Cell,
    *,
    before: float = 0,
    after: float = 0,
    align: WD_ALIGN_PARAGRAPH | None = None,
    pad: int = _PAD,
    indent: int = 0,
    keep: bool = False,
    line: float = 1.0,
) -> Paragraph:
    """The next paragraph of a cell (its first, empty one to begin with), inset
    by ``pad`` on both sides."""
    last = cell.paragraphs[-1]
    p = last if not last.runs else cell.add_paragraph()
    return _fmt(
        p,
        before=before,
        after=after,
        align=align,
        keep=keep,
        left=pad + indent,
        right=pad,
        line=line,
    )


def _body(doc: DocxDocument, text: object = "", **fmt: Any) -> Paragraph:
    """A paragraph of running text in the document body."""
    p = doc.add_paragraph()
    if fmt:
        _fmt(p, **{"after": 6, "line": 1.15, **fmt})
    if text != "":
        _run(p, text)
    return p


def _gap(doc: DocxDocument, points: float) -> None:
    """Vertical space; also what keeps two tables from joining into one."""
    p = doc.add_paragraph()
    _fmt(p)
    p.paragraph_format.line_spacing = Pt(points)


def _box(p: Paragraph, **sides: tuple[float, str, int]) -> None:
    """Paragraph borders: side=(points, colour, gap to the text in points)."""
    borders = _el("w:pBdr")
    for side in ("top", "left", "bottom", "right"):
        if side in sides:
            points, colour, space = sides[side]
            borders.append(
                _el(
                    f"w:{side}",
                    val="single",
                    sz=round(points * 8),
                    space=space,
                    color=hex_plain(colour),
                )
            )
    _place(p._p.get_or_add_pPr(), borders, _PPR)


def _field(p: Paragraph, instruction: str, **fmt: Any) -> None:
    """A Word field (PAGE, NUMPAGES) that Word fills in when it lays the page out."""
    for kind in ("begin", "instr", "separate", "result", "end"):
        run = _run(p, "1" if kind == "result" else "", **fmt)
        if kind == "instr":
            instr = _el("w:instrText")
            instr.set(qn("xml:space"), "preserve")
            instr.text = f" {instruction} "
            run._r.append(instr)
        elif kind != "result":
            run._r.append(_el("w:fldChar", fldCharType=kind))


# ── Tables ───────────────────────────────────────────────────────────────────


def _table(doc: DocxDocument, widths: list[int], *, vpad: int = 0) -> Table:
    """A fixed-layout table with these column widths (twips), no borders, and
    ``vpad`` twips of padding above and below each cell's content."""
    table = doc.add_table(rows=0, cols=len(widths))
    table.autofit = False
    tbl_pr = table._tbl.tblPr
    _place(tbl_pr, _el("w:tblW", w=sum(widths), type="dxa"), _TBLPR)
    _place(tbl_pr, _el("w:tblInd", w=0, type="dxa"), _TBLPR)
    margins = _el("w:tblCellMar")
    for side, size in (("top", vpad), ("left", 0), ("bottom", vpad), ("right", 0)):
        margins.append(_el(f"w:{side}", w=size, type="dxa"))
    _place(tbl_pr, margins, _TBLPR)
    for column, width in zip(table.columns, widths, strict=True):
        column.width = Twips(width)
    return table


def _row(
    table: Table,
    *,
    split: bool = False,
    header: bool = False,
    height: float | None = None,
    exact: bool = False,
) -> list[_Cell]:
    """Add a row and return its cells. Rows stay on one page unless ``split``;
    a ``header`` row repeats at the top of every page the table runs onto."""
    row = table.add_row()
    tr_pr = row._tr.get_or_add_trPr()
    if not split:
        tr_pr.append(_el("w:cantSplit"))
    if height is not None:
        row.height = Pt(height)
        row.height_rule = WD_ROW_HEIGHT_RULE.EXACTLY if exact else WD_ROW_HEIGHT_RULE.AT_LEAST
    if header:
        tr_pr.append(_el("w:tblHeader"))
    cells = list(row.cells)
    for cell in cells:
        _fmt(cell.paragraphs[0])  # no body-text spacing inside a cell, even an empty one
    return cells


def _shade(cell: _Cell, colour: str) -> _Cell:
    _place(cell._tc.get_or_add_tcPr(), _shd(colour), _TCPR)
    return cell


def _edges(cell: _Cell, **sides: Edge) -> _Cell:
    """Cell borders, e.g. ``_edges(cell, left=(3, colour), bottom=None)``."""
    borders = _el("w:tcBorders")
    for side in ("top", "left", "bottom", "right"):
        if side not in sides:
            continue
        spec = sides[side]
        if spec is None:
            borders.append(_el(f"w:{side}", val="nil"))
        else:
            points, colour = spec
            borders.append(
                _el(
                    f"w:{side}",
                    val="single",
                    sz=round(points * 8),
                    space=0,
                    color=hex_plain(colour),
                )
            )
    _place(cell._tc.get_or_add_tcPr(), borders, _TCPR)
    return cell


def _frame(table: Table, colour: str, *, inside: str | None = None) -> None:
    """A hairline around the whole table, and an inner grid in the colour
    ``inside`` (none without it)."""
    borders = _el("w:tblBorders")
    for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
        line = inside if side.startswith("inside") else colour
        if line is None:
            borders.append(_el(f"w:{side}", val="nil"))
        else:
            borders.append(_el(f"w:{side}", val="single", sz=4, space=0, color=hex_plain(line)))
    _place(table._tbl.tblPr, borders, _TBLPR)


def _middle(*cells: _Cell) -> None:
    for cell in cells:
        cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER


def _span(cells: list[_Cell], first: int, last: int) -> _Cell:
    """Merge ``cells[first..last]`` of one row (still unmerged) into one cell."""
    cell = cells[first]
    if last > first:
        tc = cell._tc
        width = sum(other._tc.width or 0 for other in cells[first : last + 1])
        row = tc.getparent()
        for other in cells[first + 1 : last + 1]:
            row.remove(other._tc)
        tc.grid_span = last - first + 1
        tc.width = Emu(width)
    return cell


# ── Formatting of values ─────────────────────────────────────────────────────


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


def _signed(n: int) -> str:
    return f"+{n}" if n > 0 else f"{_MINUS}{-n}" if n < 0 else "0"


def _sev(severity: str) -> tuple[str, str]:
    return SEVERITY.get(severity, SEVERITY["info"])


def _status_colours(status: str) -> tuple[str, str, str]:
    return STATUS[STATUS_GROUP_OF.get(status, "open")]


# ── Page set-up ──────────────────────────────────────────────────────────────


def _setup(doc: DocxDocument, dataset: dict, kind: str, lang: str) -> None:
    section = doc.sections[0]
    section.page_width, section.page_height = Twips(_PAGE_W), Twips(_PAGE_H)
    section.left_margin = section.right_margin = Twips(_MARGIN)
    section.top_margin = Twips(1020)
    section.bottom_margin = Twips(1190)
    section.footer_distance = Twips(510)

    # The template's defaults and headings point at theme fonts; name ours.
    defaults = doc.styles.element.find(qn("w:docDefaults"))
    if defaults is not None:
        for rpr in defaults.iter(qn("w:rPr")):
            _fonts(rpr, BODY_FONT)
            for proofing in rpr.findall(qn("w:lang")):
                proofing.set(qn("w:val"), "id-ID" if lang == "id" else "en-US")

    normal = doc.styles["Normal"]
    _fonts(normal.element.get_or_add_rPr(), BODY_FONT)
    normal.font.size = Pt(10)
    normal.font.color.rgb = _rgb(TEXT)
    normal.paragraph_format.space_before = Pt(0)
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.15

    for name, size, before, after in (("Heading 1", 15, 20, 7), ("Heading 2", 13, 0, 0)):
        style = doc.styles[name]
        _fonts(style.element.get_or_add_rPr(), BODY_FONT)
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = _rgb(INK)
        style.paragraph_format.space_before = Pt(before)
        style.paragraph_format.space_after = Pt(after)
        style.paragraph_format.line_spacing = 1.0
        style.paragraph_format.keep_with_next = True

    # python-docx's template leaves out an attribute the schema requires.
    zoom = doc.settings.element.find(qn("w:zoom"))
    if zoom is not None and zoom.get(qn("w:percent")) is None:
        zoom.set(qn("w:percent"), "100")

    props = doc.core_properties
    title = firm_text.title_for(lang, kind, dataset["stats"])
    props.title = f"{title} — {dataset['project']['name']}"
    # The document's author is the testing firm; the product is not, so with
    # no firm named the field is empty.
    props.author = firm_text.firm_name(dataset)
    props.subject = dataset["project"]["organization"]
    props.comments = t(lang, "common.produced_with")
    props.language = lang

    _footer(doc, firm_text.footer(dataset, lang))


def _footer(doc: DocxDocument, line: str) -> None:
    """Confidentiality line on the left, "page / pages" on the right."""
    footer = doc.sections[0].footer
    footer.is_linked_to_previous = False
    p = footer.paragraphs[0]
    p.style = doc.styles["Normal"]  # the Footer style brings a centre tab stop
    _fmt(p)
    _box(p, top=(0.5, LINE, 6))
    p.paragraph_format.tab_stops.add_tab_stop(Twips(W), WD_TAB_ALIGNMENT.RIGHT)
    small: dict[str, Any] = {"size": 7.5, "colour": MUTED}
    _run(p, line, **small)
    _run(p, "\t", **small)
    _field(p, "PAGE", **small)
    _run(p, " / ", **small)
    _field(p, "NUMPAGES", **small)


# ── Title block ──────────────────────────────────────────────────────────────


def _logo(ctx: _Ctx, dataset: dict) -> None:
    """The testing firm's logo, above the title band on the page's own white:
    a logo drawn for paper would vanish on the band. Nothing where the firm
    has none."""
    stream = report_identity.logo_stream(dataset.get("identity") or {})
    if stream is None:
        return
    p = _body(ctx.doc, after=8)
    # A picture Word cannot place is left out; the report is not failed for it.
    with contextlib.suppress(Exception):
        p.add_run().add_picture(stream, height=Pt(30))


def _cover(ctx: _Ctx, dataset: dict, kind: str) -> None:
    """The near-black title band: whose report it is, confidentiality tag,
    report title, who it is for."""
    doc, lang, eng = ctx.doc, ctx.lang, dataset["project"]
    identity = dataset.get("identity") or {}
    pad = 300
    _logo(ctx, dataset)
    table = _table(doc, [W])
    (cell,) = _row(table, split=True)
    _edges(_shade(cell, INK), bottom=(4.5, LIME))

    p = _cp(cell, before=17, pad=pad)
    p.paragraph_format.tab_stops.add_tab_stop(Twips(W - pad), WD_TAB_ALIGNMENT.RIGHT)
    # The testing firm's name where the product's stood; nothing where no
    # firm is named.
    _run(p, firm_text.firm_name(dataset).upper(), size=9, bold=True, colour=CARD, track=2.6)
    _run(p, "\t")
    _tag(p, firm_text.marking(dataset, lang), LIME, INK)

    p = _cp(cell, before=40, pad=pad, line=0.95)
    _run(p, t(lang, f"title.{kind}"), size=30, bold=True, colour=CARD)

    cover_text = identity.get("cover_text") or ""
    p = _cp(cell, before=7, after=8 if cover_text else 22, pad=pad)
    _run(p, eng["organization"], size=12, bold=True, colour=CARD)
    _run(p, f" — {eng['name']}", size=12, colour=DARK_MUTED)
    if cover_text:
        _run(_cp(cell, after=22, pad=pad, line=1.15), cover_text, size=9, colour=DARK_TEXT)


def _letterhead(ctx: _Ctx, dataset: dict) -> None:
    """The letter's black strip: whose letter it is left, what the letter is
    right — a closure letter only when no finding is open."""
    doc, lang = ctx.doc, ctx.lang
    pad = 300
    _logo(ctx, dataset)
    table = _table(doc, [3800, W - 3800])
    left, right = _row(table)
    _edges(_shade(left, INK), bottom=(4.5, LIME))
    _edges(_shade(right, INK), bottom=(4.5, INK))
    _middle(left, right)

    p = _cp(left, before=22, after=22, pad=pad)
    _run(p, firm_text.firm_name(dataset).upper(), size=12, bold=True, colour=CARD, track=2)

    p = _cp(right, before=14, pad=pad, align=WD_ALIGN_PARAGRAPH.RIGHT)
    _tag(p, firm_text.marking(dataset, lang), LIME, INK)
    p = _cp(right, before=5, after=14, pad=pad, align=WD_ALIGN_PARAGRAPH.RIGHT)
    title = firm_text.title_for(lang, "closure", dataset["stats"])
    _run(p, title, size=12, bold=True, colour=CARD)


def _facts(ctx: _Ctx, dataset: dict, since: str | None = None) -> None:
    """Who, what and when, as small labels over values."""
    doc, lang = ctx.doc, ctx.lang
    eng, meta = dataset["project"], dataset["meta"]
    coverage = dataset.get("coverage") or {}
    hosts = [x["hostname"] for x in dataset["targets"]]
    shown = hosts[:6] + ([f"+{len(hosts) - 6}"] if len(hosts) > 6 else [])
    last_scan = coverage.get("last_scan_at")
    version = firm_text.version_line(dataset, lang, _fmt_dt)

    # (label, lines, monospace, columns it spans)
    facts: list[tuple[str, list[str], bool, int]] = [
        (t(lang, "common.prepared_for"), [eng["organization"]], False, 1),
        (t(lang, "common.project"), [eng["name"]], False, 1),
        (t(lang, "common.window"), [_window(eng)], False, 1),
        (t(lang, "common.authorized_by"), [eng["roe_signed_by"] or "—"], False, 1),
        (
            f"{t(lang, 'common.targets')} · {len(hosts)}",
            shown or ["—"],
            True,
            1 if since is not None else 2,
        ),
    ]
    if since is not None:
        facts.append((t(lang, "delta.since"), [since], False, 1))
    facts += [
        (
            t(lang, "common.last_scan"),
            [_fmt_dt(last_scan) if last_scan else t(lang, "common.no_scan")],
            False,
            1,
        ),
        (
            t(lang, "common.generated"),
            [
                _fmt_dt(meta["generated_at"]),
                f"{t(lang, 'common.by')} {meta['generated_by']}",
                *([f"{t(lang, 'common.version')} {version}"] if version else []),
            ],
            False,
            1,
        ),
    ]

    _gap(doc, 8)
    table = _table(doc, [W // 4] * 4)
    cells: list[_Cell] = []
    column = 0
    for label, lines, mono, span in facts:
        if column == 0:
            cells = _row(table)
        cell = _span(cells, column, column + span - 1)
        column = (column + span) % 4
        _edges(cell, bottom=(0.5, LINE))
        p = _cp(cell, before=7, after=2)
        _label(p, label)
        for i, line in enumerate(lines):
            p = _cp(cell, after=7 if i == len(lines) - 1 else 0)
            if mono:
                _run(p, line, size=8.5, mono=True)
            elif i:
                _run(p, line, size=9, colour=MUTED)
            else:
                _run(p, line, size=10, bold=True)

    # The one line that names the product: it produced the document. Whose
    # report it is, is said in the band above and in the footer.
    note = _body(doc, before=7, after=0, line=1.1, left=_PAD, right=_PAD)
    _run(
        note,
        f"{t(lang, 'common.produced_with')}. {t(lang, 'common.distribution')}",
        size=7.5,
        colour=MUTED,
    )


# ── Building blocks ──────────────────────────────────────────────────────────


def _heading(ctx: _Ctx, text: str) -> Paragraph:
    """A numbered section heading: lime number badge, then the title."""
    ctx.section += 1
    p = ctx.doc.add_paragraph(style="Heading 1")
    p.paragraph_format.left_indent = Pt(3)  # the badge's border hangs left of its text
    _badge(_run(p, f"{ctx.section:02d}", size=10, bold=True, mono=True, colour=INK), LIME, 3)
    _run(p, _NBSP * 3)
    _run(p, text)
    return p


def _chart_head(doc: DocxDocument, title: str, caption: str = "") -> None:
    p = _body(doc, before=14, after=5, line=1.0, keep=True)
    _run(p, title, size=11, bold=True)
    if caption:
        _run(p, f"{_NBSP * 3}{caption}", size=7.5, colour=MUTED)


def _block_label(doc: DocxDocument, text: str) -> None:
    p = _body(doc, before=10, after=4, line=1.0, keep=True, left=_PAD)
    _swatch(p, LIME, size=7)
    _label(p, text, colour=INK, size=7)


def _tiles(doc: DocxDocument, tiles: list[tuple[str, str, str]]) -> None:
    """A row of KPI tiles (number, label, small print): the first lime, the
    rest near-black."""
    n = len(tiles)
    widths = [W // n] * n
    widths[-1] += W - sum(widths)
    table = _table(doc, widths)
    cells = _row(table)
    for i, (cell, (value, label, sub)) in enumerate(zip(cells, tiles, strict=True)):
        fill, colour, quiet = (LIME, INK, INK) if i == 0 else (INK, CARD, DARK_MUTED)
        _shade(cell, fill)
        # White rules between the tiles read as gaps.
        _edges(
            cell,
            left=(3, CARD) if i else None,
            right=(3, CARD) if i < n - 1 else None,
        )
        _run(_cp(cell, before=10, pad=170), value, size=24, bold=True, colour=colour)
        _run(
            _cp(cell, before=1, pad=170, after=0 if sub else 11),
            label,
            size=9,
            bold=True,
            colour=colour,
        )
        if sub:
            _run(_cp(cell, before=1, after=11, pad=170), sub, size=7.5, colour=quiet)
    _gap(doc, 6)


def _stat_tiles(ctx: _Ctx, dataset: dict) -> None:
    s, lang = dataset["stats"], ctx.lang
    _tiles(
        ctx.doc,
        [
            (str(s["total"]), t(lang, "stat.total"), ""),
            (str(s["open"]), t(lang, "stat.open"), ""),
            (str(s["resolved"]), t(lang, "stat.resolved"), ""),
            (str(s["risk_accepted"]), t(lang, "stat.accepted"), ""),
            (f"{s['remediation_pct']}%", t(lang, "stat.remediation"), ""),
        ],
    )


def _kpi_tiles(ctx: _Ctx, dataset: dict) -> None:
    s, lang = dataset["stats"], ctx.lang
    coverage = dataset.get("coverage") or {}
    urgent = s["open_by_severity"]["critical"] + s["open_by_severity"]["high"]
    _tiles(
        ctx.doc,
        [
            (str(s["open"]), t(lang, "tile.open"), t(lang, "tile.of_total", n=s["total"])),
            (str(urgent), t(lang, "tile.urgent"), t(lang, "tile.urgent_sub")),
            (
                f"{s['remediation_pct']}%",
                t(lang, "tile.remediated"),
                t(lang, "tile.remediated_sub"),
            ),
            (str(len(dataset["targets"])), t(lang, "tile.targets"), t(lang, "tile.targets_sub")),
            (
                str(coverage.get("scans_completed", 0)),
                t(lang, "tile.scans"),
                t(lang, "tile.requests", n=f"{coverage.get('requests_latest', 0):,}"),
            ),
        ],
    )


def _rating_card(ctx: _Ctx, stats: dict) -> None:
    """Overall risk: the rating word, and a five-step scale filled up to it."""
    doc, lang = ctx.doc, ctx.lang
    highest = stats["highest_open_severity"]
    rating = stats.get("risk_rating") or ("minimal" if highest in (None, "info") else highest)
    if rating not in _RATING_STEPS:
        rating = "minimal"
    at = _RATING_STEPS.index(rating)

    def name(step: str) -> str:
        return t(lang, "rating.minimal") if step == "minimal" else sev_label(lang, step)

    def fill(step: str) -> str:
        return _sev("info" if step == "minimal" else step)[0]

    table = _table(doc, [4400, *([1000] * 5), 500])
    _frame(table, LINE, inside=PAPER)
    spacer = _row(table, height=28)
    scale = _row(table, height=15, exact=True)
    labels = _row(table)
    left = spacer[0].merge(labels[0])
    top = _span(spacer, 1, 6)
    for cell in (left, scale[0], labels[0], top, scale[6], labels[6]):
        _shade(cell, PAPER)
    _middle(left)

    _label(_cp(left, before=12, pad=260), t(lang, "rating.overall"))
    p = _cp(left, before=1, pad=260)
    _run(p, _DOT, size=15, colour=fill(rating))
    _run(p, _NBSP, size=15)
    _run(p, name(rating), size=25, bold=True)
    _run(
        _cp(left, before=1, after=13, pad=260, line=1.1),
        t(lang, f"rating.{rating}.desc"),
        size=9,
        colour=TEXT_2,
    )

    for i, step in enumerate(_RATING_STEPS):
        bar = _shade(scale[1 + i], fill(step) if i <= at else LINE_2)
        _edges(bar, left=(2, PAPER), right=(2, PAPER))
        cell = _shade(labels[1 + i], PAPER)
        p = _cp(cell, before=4, after=10, pad=50)
        _label(p, name(step), colour=INK if i == at else MUTED, size=6)
    _gap(doc, 10)


def _severity_chart(ctx: _Ctx, stats: dict) -> None:
    """Open findings per severity: label, proportional bar, count."""
    doc, lang = ctx.doc, ctx.lang
    counts = stats["open_by_severity"]
    most = max(counts.values(), default=0)
    unit = 270
    table = _table(doc, [2300, *([unit] * _BAR_UNITS), W - 2300 - unit * _BAR_UNITS])
    for sev in SEV_ORDER:
        n = counts.get(sev, 0)
        filled = max(1, round(n / most * _BAR_UNITS)) if n else 0
        cells = _row(table, height=12)
        _middle(cells[0], cells[-1])
        p = _cp(cells[0])
        _swatch(p, _sev(sev)[0])
        _run(p, sev_label(lang, sev), size=9.5)
        # White rules above and below keep the bars apart.
        if filled:
            bar = _shade(_span(cells, 1, filled), _sev(sev)[0])
            _edges(bar, top=(6, CARD), bottom=(6, CARD))
        if filled < _BAR_UNITS:
            track = _shade(_span(cells, filled + 1, _BAR_UNITS), LINE_2)
            _edges(track, top=(6, CARD), bottom=(6, CARD))
        _run(_cp(cells[-1], align=WD_ALIGN_PARAGRAPH.RIGHT), str(n), size=10, bold=True)


def _status_chart(ctx: _Ctx, stats: dict) -> None:
    """Remediation status: colour swatch, group, count, share of all findings."""
    doc, lang = ctx.doc, ctx.lang
    groups = stats.get("by_status_group")
    if groups is None:
        groups = dict.fromkeys(STATUS_ORDER, 0)
        for status, n in stats["by_status"].items():
            groups[STATUS_GROUP_OF.get(status, "open")] += n
    total = stats["total"]
    table = _table(doc, [220, W - 220 - 2400, 1200, 1200])
    for group in STATUS_ORDER:
        n = groups.get(group, 0)
        swatch, label, count, share = _row(table, height=12)
        _middle(label, count, share)
        _edges(_shade(swatch, STATUS[group][0]), top=(6, CARD), bottom=(6, CARD))
        _run(_cp(label, pad=150), t(lang, f"group.{group}"), size=9.5)
        _run(_cp(count, align=WD_ALIGN_PARAGRAPH.RIGHT), str(n), size=10, bold=True)
        pct = f"{round(n / total * 100)}%" if total else "—"
        _run(_cp(share, align=WD_ALIGN_PARAGRAPH.RIGHT), pct, size=8.5, colour=MUTED)
    p = _body(doc, before=4, after=0, line=1.0, align=WD_ALIGN_PARAGRAPH.RIGHT, right=_PAD)
    _run(p, t(lang, "chart.meter", pct=stats["remediation_pct"]), size=8.5, bold=True, colour=OLIVE)


def _matrix_chart(ctx: _Ctx, matrix: dict) -> None:
    """Open findings by severity and confidence; more findings, darker cell."""
    doc, lang = ctx.doc, ctx.lang
    most = max((n for row in matrix.values() for n in row.values()), default=0)
    table = _table(doc, [2400, 2500, 2500, 2500])
    head = _row(table, header=True)
    for cell, conf in zip(head[1:], _CONFIDENCES, strict=True):
        _label(_cp(cell, after=3, align=WD_ALIGN_PARAGRAPH.CENTER), t(lang, f"conf.{conf}"))
    for sev in SEV_ORDER:
        cells = _row(table, height=21)
        _middle(*cells)
        p = _cp(cells[0])
        _swatch(p, _sev(sev)[0])
        _run(p, sev_label(lang, sev), size=9.5)
        for cell, conf in zip(cells[1:], _CONFIDENCES, strict=True):
            n = matrix.get(sev, {}).get(conf, 0)
            fill, colour = heat(n, most)
            _shade(cell, fill)
            _edges(cell, top=(2, CARD), left=(2, CARD), bottom=(2, CARD), right=(2, CARD))
            _run(
                _cp(cell, align=WD_ALIGN_PARAGRAPH.CENTER),
                str(n),
                size=10,
                bold=bool(n),
                colour=colour,
            )


def _weakness_chart(ctx: _Ctx, categories: list[dict]) -> None:
    """The most frequent weaknesses: CWE, name, count, worst severity."""
    doc, lang = ctx.doc, ctx.lang
    if not categories:
        _run(_body(doc, after=0, left=_PAD), t(lang, "chart.none_open"), size=9.5, colour=MUTED)
        return
    table = _table(doc, [1400, W - 1400 - 900 - 1700, 900, 1700])
    for c in categories:
        cwe, name, count, pill = _row(table, height=16)
        _middle(cwe, name, count, pill)
        for cell in (cwe, name, count):
            _edges(cell, bottom=(0.5, LINE))
        _run(_cp(cwe), c["cwe"], size=8.5, mono=True, colour=TEXT_2)
        _run(_cp(name), c["name"] if c["name"] != c["cwe"] else "—", size=9.5, bold=True)
        _run(_cp(count, align=WD_ALIGN_PARAGRAPH.RIGHT), str(c["count"]), size=10, bold=True)
        _pill(pill, lang, c["worst"])
        _edges(pill, top=(5, CARD), left=(6, CARD), bottom=(5, CARD))


def _charts(ctx: _Ctx, dataset: dict) -> None:
    doc, lang, stats = ctx.doc, ctx.lang, dataset["stats"]
    _chart_head(doc, t(lang, "sec.by_severity"), t(lang, "chart.by_severity_cap"))
    _severity_chart(ctx, stats)
    _chart_head(doc, t(lang, "chart.status"), t(lang, "chart.status_cap", n=stats["total"]))
    _status_chart(ctx, stats)
    _chart_head(doc, t(lang, "chart.matrix"), t(lang, "chart.matrix_cap"))
    _matrix_chart(ctx, dataset.get("matrix") or {})
    _chart_head(doc, t(lang, "chart.categories"), t(lang, "chart.categories_cap"))
    _weakness_chart(ctx, dataset.get("categories") or [])


# ── Findings ─────────────────────────────────────────────────────────────────


def _pill(cell: _Cell, lang: str, severity: str, *, keep: bool = False) -> None:
    """A severity cell: the theme's fill with the text colour that reads on it."""
    fill, colour = _sev(severity)
    _shade(cell, fill)
    p = _cp(cell, align=WD_ALIGN_PARAGRAPH.CENTER, pad=40, keep=keep)
    _run(p, sev_label(lang, severity), size=6.5, bold=True, colour=colour, caps=True, track=0.5)


def _priority_badge(cell: _Cell, priority: str | None, *, keep: bool = False) -> None:
    p = _cp(cell, align=WD_ALIGN_PARAGRAPH.CENTER, pad=40, keep=keep)
    if not priority or priority not in PRIORITY:
        _run(p, "—", size=8.5, colour=MUTED)
        return
    fill, colour = PRIORITY[priority]
    _shade(cell, fill)
    _run(p, priority.upper(), size=8, bold=True, mono=True, colour=colour)


def _top10_table(ctx: _Ctx, dataset: dict) -> None:
    """The findings by category of the OWASP Top 10, in the edition the
    project counts by: every category of the list, also one with nothing
    under it, and for each how far it was tested. Absent from a report with
    no finding to count and no target the method applies to."""
    doc, lang = ctx.doc, ctx.lang
    listed = dataset.get("owasp_top10") or {}
    tested = bool(listed.get("tested"))
    if not listed.get("filed") and not listed.get("unfiled") and not tested:
        return
    _gap(doc, 12)
    _run(_body(doc, after=2), t(lang, "top10.title", list=listed["label"]), size=10, bold=True)
    _body(doc, t(lang, "top10.text"), after=6)
    keys = ["top10.category", "top10.findings", "top10.open", "top10.worst", "top10.refs"]
    if tested:
        _body(doc, t(lang, "top10.tested_text"), after=6)
        keys.append("top10.tested")
    widths = [3300, 800, 800, 1100, 1800, 2100] if tested else [4300, 1000, 1000, 1300, 2300]
    table = _table(doc, widths)
    head = _row(table, header=True, height=20)
    for cell, key in zip(head, keys, strict=True):
        _shade(cell, INK)
        _label(_cp(cell, pad=90), t(lang, key), colour=CARD)
    _middle(*head)
    rule: Edge = (0.5, LINE)
    for row in listed["rows"]:
        cells = _row(table, height=22)
        category, total, still_open, worst, refs = cells[:5]
        _middle(*cells)
        for cell in cells:
            _edges(cell, bottom=rule)
        named = f"{row['code']} {row['name']}"
        _run(_cp(category, pad=90), named, size=8.5, bold=bool(row["total"]))
        _run(_cp(total, pad=90), str(row["total"]), size=8.5, mono=True)
        _run(_cp(still_open, pad=90), str(row["open"]), size=8.5, mono=True)
        rated = t(lang, f"sev.{row['worst']}") if row["worst"] else "—"
        _run(_cp(worst, pad=90), rated, size=8.5)
        _run(_cp(refs, pad=90), ", ".join(row["refs"]) or "—", size=7, mono=True, colour=MUTED)
        if tested:
            state, counted = top10_tested(row, lang)
            how_far = _cp(cells[5], pad=90)
            _run(how_far, state, size=8)
            if counted:
                _run(how_far, f" ({counted})", size=7, colour=MUTED)
    if listed["unfiled"]:
        n = listed["unfiled"]
        said = t(lang, "top10.unfiled.one" if n == 1 else "top10.unfiled.many", n=n)
        _run(_body(doc, before=4), said, size=8, colour=MUTED)


def _findings_table(ctx: _Ctx, findings: list[dict], *, leads: bool = False) -> None:
    """One row per finding under a dark header that repeats on every page.
    ``leads``: in place of a status, how sure the engine that reported it was."""
    doc, lang = ctx.doc, ctx.lang
    table = _table(doc, [800, 1250, 3400, 2050, 950, 1450])
    head = _row(table, header=True, height=20)
    last = "col.confidence" if leads else "fld.status"
    keys = ("fld.ref", "fld.severity", "fld.finding", "fld.target", "fld.priority", last)
    for cell, key in zip(head, keys, strict=True):
        _shade(cell, INK)
        _label(_cp(cell, pad=90), t(lang, key), colour=CARD)
    _middle(*head)

    rule: Edge = (0.5, LINE)
    for f in findings:
        ref, sev, finding, target, prio, status = _row(table, height=30)
        _middle(ref, sev, finding, target, prio, status)
        fill = _sev(f["severity"])[0]

        _edges(ref, left=(3, fill), bottom=rule)
        _run(_cp(ref, pad=90), f.get("ref") or "—", size=8, bold=True, mono=True)

        # White rules around the two colour cells set them apart as tiles.
        _pill(sev, lang, f["severity"])
        _edges(sev, left=(3, CARD), right=(3, CARD), top=(2.5, CARD), bottom=(2.5, CARD))

        _edges(finding, bottom=rule)
        _run(_cp(finding, before=5, pad=90), f["title"], size=9.5, bold=True)
        meta = " · ".join(x for x in (f["cwe"], f["cve"], f["endpoint"]) if x)
        if meta:
            _run(_cp(finding, before=1, pad=90), meta, size=7, mono=True, colour=MUTED)
        finding.paragraphs[-1].paragraph_format.space_after = Pt(5)

        _edges(target, bottom=rule)
        _run(_cp(target, pad=90), f["target_hostname"], size=7, mono=True)

        _priority_badge(prio, f["priority"])
        _edges(prio, left=(8, CARD), right=(8, CARD), top=(2.5, CARD), bottom=(2.5, CARD))

        _edges(status, bottom=rule)
        p = _cp(status, pad=90)
        if leads:
            sure = f"{t(lang, 'conf.' + f['confidence'])} · {t(lang, 'engine.' + f['engine'])}"
            _run(p, sure, size=8)
            continue
        _swatch(p, _status_colours(f["status"])[0], size=7)
        _run(p, status_label(lang, f["status"]), size=8.5)
    _gap(doc, 6)


def _methodology_tables(ctx: _Ctx, dataset: dict) -> None:
    """The coverage matrix (app/methodology.py): per target, one row per test
    case with where the target stands on it and what that rests on."""
    doc, lang = ctx.doc, ctx.lang
    targets = dataset.get("methodology") or []
    if not targets:
        return
    _heading(ctx, t(lang, "sec.test_coverage"))
    _body(doc, coverage_text(lang), after=8)
    rule: Edge = (0.5, LINE)
    for target in targets:
        n = target["summary"]
        _run(_body(doc, before=8, after=2), target["hostname"], size=10, bold=True)
        _run(
            _body(doc, after=6),
            t(
                lang,
                "mth.summary",
                tested=n["tested"] + n["by_hand"],
                partly=n["partly"],
                finding=n["finding"],
                open=n["not_tested"] + n["person"] + n["incomplete"],
            ),
            size=7.5,
            mono=True,
            colour=MUTED,
        )
        for entry in target.get("rounds") or []:
            _run(
                _body(doc, after=3),
                round_line(lang, entry, _fmt_dt(entry["at"])),
                size=8,
                colour=MUTED,
            )
        table = _table(doc, [1500, 3250, 1650, 3500])
        head = _row(table, header=True, height=20)
        for cell, key in zip(head, ("mth.id", "mth.case", "mth.status", "mth.basis"), strict=True):
            _shade(cell, INK)
            _label(_cp(cell, pad=90), t(lang, key), colour=CARD)
        _middle(*head)
        area = None
        for row in target["items"]:
            if row["area"] != area:
                area = row["area"]
                band = _row(table, height=18)
                first = _span(band, 0, 3)
                _shade(first, PAPER)
                _run(_cp(first, pad=90), row["area_title"], size=8, bold=True)
                _middle(first)
            ident, case, status, basis = _row(table, split=True, height=22)
            colour = METHOD_STATUS.get(row["status"], MUTED)
            _edges(ident, left=(3, colour), bottom=rule)
            _run(_cp(ident, before=4, pad=90), row["id"], size=7.5, bold=True, mono=True)
            _edges(case, bottom=rule)
            _run(_cp(case, before=4, pad=90), row["title"], size=8.5)
            _edges(status, bottom=rule)
            p = _cp(status, before=4, pad=90)
            _swatch(p, colour, size=7)
            _run(p, row["status_label"], size=8)
            _edges(basis, bottom=rule)
            lines: list[tuple[str, str]] = []
            if row["tested_by"]:
                checks = ", ".join(k.replace("_", " ") for k in row["tested_by"])
                lines.append((t(lang, "mth.tested_by", checks=checks), TEXT))
            mark = row.get("mark")
            if mark and mark["status"] == "tested":
                lines.append((t(lang, "mth.by_hand", who=mark["by"] or "—"), TEXT))
            if mark and mark["note"]:
                lines.append((mark["note"], TEXT))
            if row["refs"]:
                lines.append((t(lang, "mth.findings", refs=", ".join(row["refs"])), TEXT))
            if row["left"] and row["status"] != "not_applicable":
                lines.append((t(lang, "mth.left", text=row["left"]), MUTED))
            for i, (line, ink) in enumerate(lines or [("—", MUTED)]):
                _run(_cp(basis, before=4 if i == 0 else 1, pad=90), line, size=7.5, colour=ink)
            basis.paragraphs[-1].paragraph_format.space_after = Pt(4)
        _gap(doc, 8)


def _code(cell: _Cell, text: str, caption: str = "") -> None:
    """Evidence or code: light monospace on a near-black cell."""
    _shade(cell, INK)
    if caption:
        _label(_cp(cell, before=6, pad=170), caption, colour=DARK_MUTED, size=6)
    p = _cp(cell, before=3 if caption else 7, after=8, pad=170, line=1.1)
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    _run(p, text.strip("\n"), size=8, mono=True, colour=DARK_TEXT)


def _ticket_head(ctx: _Ctx, f: dict) -> None:
    """The dark head of a finding: reference, severity, priority, status and
    CVSS score, then the title on the same dark ground."""
    doc, lang = ctx.doc, ctx.lang
    # Ink rows above and below, and ink columns between, leave the coloured
    # cells floating on the strip as pills.
    fixed = [1250, 1350, 120, 620, 120, 1900, 140]
    table = _table(doc, [*fixed[:5], W - sum(fixed), *fixed[5:]])

    def spacer() -> None:
        cell = _shade(_span(_row(table, height=7), 0, 7), INK)
        _cp(cell, keep=True).paragraph_format.line_spacing = Pt(2)

    spacer()
    ref, sev, gap_a, prio, gap_b, status, score, gap_c = _row(table, height=24)
    spacer()
    for cell in (ref, gap_a, prio, gap_b, status, gap_c):
        _shade(cell, INK)
        _fmt(cell.paragraphs[0], keep=True)
    _middle(ref, sev, prio, status, score)

    _run(
        _cp(ref, pad=140, keep=True),
        f.get("ref") or "—",
        size=10,
        bold=True,
        mono=True,
        colour=LIME,
    )
    _pill(sev, lang, f["severity"], keep=True)
    _priority_badge(prio, f["priority"], keep=True)
    fill, colour, _tint = _status_colours(f["status"])
    _tag(_cp(status, pad=140, keep=True), status_label(lang, f["status"]), fill, colour)

    _shade(score, PAPER)
    p = _cp(score, align=WD_ALIGN_PARAGRAPH.CENTER, keep=True)
    _label(p, t(lang, "fld.cvss"))
    _run(p, _NBSP * 2, size=8)
    _run(p, f"{f['cvss4_score']:.1f}", size=16, bold=True, colour=INK)

    # The title is a real heading (it lists the findings in Word's navigation
    # pane) shaded to continue the dark strip above. The ink borders sit just
    # outside the indented text, which carries the shading out to the margins.
    p = doc.add_paragraph(style="Heading 2")
    _fmt(p, left=140, right=140, keep=True)
    _place(p._p.get_or_add_pPr(), _shd(INK), _PPR)
    _box(p, top=(1, INK, 1), left=(1, INK, 6), bottom=(1, INK, 9), right=(1, INK, 6))
    _run(p, f["title"], colour=CARD)


def _ticket_facts(ctx: _Ctx, f: dict) -> None:
    doc, lang = ctx.doc, ctx.lang
    location = (f["endpoint"] or "—") + (f" · {f['param']}" if f["param"] else "")
    weakness = " · ".join(x for x in (f["cwe"], f.get("cwe_name")) if x) or "—"
    confidence = t(lang, f"conf.{f['confidence']}")
    if confidence.startswith("conf."):
        confidence = f["confidence"].capitalize()

    # (label, value, monospace)
    facts: list[tuple[str, str, bool]] = [
        (t(lang, "fld.target"), f["target_hostname"] or "—", True),
        (t(lang, "fld.location"), location, True),
        (t(lang, "fld.cwe"), weakness, False),
        (t(lang, "fld.owasp"), f.get("owasp_label") or f["owasp_category"] or "—", False),
        *([(t(lang, "fld.owasp_note"), f["owasp_note"], False)] if f.get("owasp_note") else []),
        (t(lang, "fld.confidence"), confidence, False),
    ]
    if f["priority"]:
        facts.append((t(lang, "fld.due"), t(lang, f"due.{f['priority']}"), False))
    if f["cve"]:
        facts.append(("CVE", f["cve"], True))
    if f.get("assignee"):
        facts.append((t(lang, "fld.assignee"), f["assignee"], False))
    if "evidence_state" in f and not f.get("unconfirmed"):
        # What stands behind it and who vouched for it (app/signoff.py).
        facts.append((t(lang, "fld.evidence_state"), evidence_state_text(f, lang), False))
        facts.append((t(lang, "fld.signed_off"), signed_off_text(f, lang, _fmt_dt), False))
    wide: list[tuple[str, str, bool]] = []
    if f["cve"] and "epss" in f:
        # A sentence, not a word: a row of its own.
        wide.append((t(lang, "fld.epss"), epss_text(f, lang, _fmt_dt), False))
    if f.get("compliance_text"):
        wide.append((t(lang, "fld.compliance"), f["compliance_text"], True))
    if f.get("attack"):
        # What an adversary could do with it (app/attack.py), not what was done.
        wide.append((t(lang, "fld.attack"), attack_text(f["attack"]), False))
    if f.get("cvss4_vector"):
        wide.append((t(lang, "fld.cvss"), f["cvss4_vector"], True))
    if f.get("cvss3_score"):
        # Beside the 4.0 rating, for a reader whose process still counts in
        # 3.1: named by the version its vector declares (i18n.cvss3_label),
        # the score with its vector.
        label = cvss3_label(f, lang)
        value = f"{f['cvss3_score']:.1f}"
        if f.get("cvss3_vector"):
            value += f" · {f['cvss3_vector']}"
        wide.append((label, value, True))
    if f["trace"]:
        tr = f["trace"]
        wide.append(
            (t(lang, "fld.trace"), f"{tr['method']} {tr['path']} · {tr['source_section']}", True)
        )

    table = _table(doc, [W // 4] * 4)
    _frame(table, LINE, inside=LINE)

    def fill_cell(cell: _Cell, label: str, value: str, mono: bool) -> None:
        _label(_cp(cell, before=6, after=2, pad=150), label)
        p = _cp(cell, after=7, pad=150)
        if mono:
            _run(p, value, size=8.5, mono=True)
        else:
            _run(p, value, size=9.5, bold=True)

    cells: list[_Cell] = []
    for i, (label, value, mono) in enumerate(facts):
        if i % 4 == 0:
            cells = _row(table)
        # The last fact takes whatever is left of its row.
        last = 3 if i == len(facts) - 1 else i % 4
        fill_cell(_span(cells, i % 4, last), label, value, mono)
    for label, value, mono in wide:
        cells = _row(table)
        fill_cell(_span(cells, 0, 3), label, value, mono)


def _fix_panel(ctx: _Ctx, res: dict) -> None:
    """Remediation guidance on the lime-tinted panel: numbered steps, the code
    example and the verification commands on dark, then the references."""
    doc, lang = ctx.doc, ctx.lang
    side = 200
    inner = 130
    table = _table(doc, [side, W - 2 * side, side])
    _frame(table, LIME_LINE)

    def text_row() -> _Cell:
        cell = _span(_row(table, split=True), 0, 2)
        _edges(_shade(cell, LIME_SOFT), left=(3, LIME))
        return cell

    def code_row(text: str, caption: str = "") -> _Cell:
        """Code on dark, inset in the panel; returns the text row after it."""
        left, middle, right = _row(table, split=True)
        _edges(_shade(left, LIME_SOFT), left=(3, LIME))
        _shade(right, LIME_SOFT)
        _code(middle, text, caption)
        return text_row()

    step = 0

    def step_head(cell: _Cell, title: str, before: float) -> None:
        nonlocal step
        step += 1
        p = _cp(cell, before=before, after=2, pad=side + inner, keep=True)
        _badge(_run(p, str(step), size=8, bold=True, mono=True, colour=LIME), INK, 3)
        _run(p, _NBSP * 3)
        _run(p, title, size=10, bold=True)

    cell = text_row()
    p = _cp(cell, before=10, after=3, pad=side + inner)
    _run(p, f"{t(lang, 'res.title')}: {res['title']}", size=11.5, bold=True)
    if res.get("summary"):
        _run(
            _cp(cell, after=3, pad=side + inner, line=1.15), res["summary"], size=9.5, colour=TEXT_2
        )

    for key, text in (
        ("res.short_term", res["short_term"]),
        ("res.permanent", res["permanent_fix"]),
    ):
        if text:
            step_head(cell, t(lang, key), before=7)
            _run(_cp(cell, after=3, pad=side + inner, line=1.15), text, size=9.5)

    if res["code_example"]:
        _cp(cell, after=2).paragraph_format.line_spacing = Pt(4)
        cell = code_row(res["code_example"], res.get("code_language") or "")

    if res.get("engine_advice"):
        p = _cp(cell, before=7, after=3, pad=side + inner, line=1.15)
        _run(p, f"{t(lang, 'res.engine_advice')}: ", size=9.5, bold=True)
        _run(p, res["engine_advice"], size=9.5)

    if res.get("verify"):
        step_head(cell, t(lang, "res.verify"), before=7)
        for check in res["verify"]:
            if check["run"]:
                _cp(cell, after=2).paragraph_format.line_spacing = Pt(3)
                cell = code_row(check["run"])
                p = _cp(cell, before=4, after=3, pad=side + inner, line=1.15)
                _run(p, f"{t(lang, 'res.expect')}: ", size=9.5, bold=True)
                _run(p, check["expect"], size=9.5)
            else:
                _run(_cp(cell, after=3, pad=side + inner, line=1.15), check["expect"], size=9.5)

    if res.get("references"):
        p = _cp(cell, before=8, after=2, pad=side + inner)
        _label(p, t(lang, "res.references"), colour=OLIVE)
        for link in res["references"]:
            _run(_cp(cell, after=1, pad=side + inner), link, size=7.5, mono=True, colour=TEXT_2)

    _cp(cell).paragraph_format.line_spacing = Pt(9)  # bottom padding of the panel


def _finding_person_text(ctx: _Ctx, f: dict) -> None:
    """What a person added to a finding (app/routers/finding_work.py): the
    engine's own title where they gave another, impact, steps to reproduce,
    the testing-guide case, references, and where an imported one came from."""
    doc, lang = ctx.doc, ctx.lang
    blocks: list[tuple[str, str]] = []
    if f.get("source_tool"):
        said = f"{t(lang, 'tool.' + f['source_tool'])} · {t(lang, 'fld.imported')}"
        blocks.append((t(lang, "fld.engine"), said))
    if f.get("also_reported_by"):
        tools = ", ".join(t(lang, "tool." + tool) for tool in f["also_reported_by"])
        blocks.append((t(lang, "fld.also_reported"), tools))
    if f.get("engine_title"):
        blocks.append((t(lang, "fld.engine_title"), f["engine_title"]))
    if f.get("affected"):
        # The other addresses the finding stands for, as the PDF lists them.
        from app.reporting.html import also_at

        blocks.append((t(lang, "fld.affected"), also_at(f["affected"], lang)))
    if f.get("impact"):
        blocks.append((t(lang, "fld.impact"), f["impact"]))
    if f.get("steps_to_reproduce"):
        blocks.append((t(lang, "fld.steps_person"), f["steps_to_reproduce"]))
    if f.get("test_case_id"):
        titles = f.get("test_case_titles") or {}
        name = titles.get(lang) or titles.get("en") or ""
        blocks.append(
            (t(lang, "fld.test_case"), f["test_case_id"] + (f" · {name}" if name else ""))
        )
    refs = f.get("tester_references") or []
    if refs:
        lines = [(r["title"] + " · " if r.get("title") else "") + r["url"] for r in refs]
        blocks.append((t(lang, "fld.references"), "\n".join(lines)))
    for label, text in blocks:
        _block_label(doc, label)
        _body(doc, text, after=4, left=_PAD, right=_PAD)


def _person_files(ctx: _Ctx, f: dict) -> None:
    """The files a person attached: pictures as evidence figures with their
    captions, every other file by name and hash."""
    doc, lang = ctx.doc, ctx.lang
    files = f.get("attachments") or []
    figures = [a for a in files if a.get("data")]
    listed = [a for a in files if not a.get("data")]
    if figures:
        _block_label(doc, t(lang, "fld.figures"))
    for n, a in enumerate(figures, start=1):
        try:
            doc.add_picture(io.BytesIO(base64.b64decode(a["data"])), width=Twips(W))
        except Exception:  # noqa: BLE001 — a picture Word cannot place is listed instead
            listed.append(a)
            continue
        caption = t(lang, "att.figure", n=n) + (f" · {a['caption']}" if a["caption"] else "")
        p = _body(doc, after=6, left=_PAD, right=_PAD)
        _run(p, caption, size=8.5, bold=True)
        _run(p, f"  {a['filename']} · SHA-256 {a['sha256']}", size=7, mono=True, colour=MUTED)
    if listed:
        _block_label(doc, t(lang, "fld.files"))
        for a in listed:
            p = _body(doc, after=2, left=_PAD, right=_PAD)
            if a["caption"]:
                _run(p, a["caption"] + " · ", size=8.5)
            _run(p, f"{a['filename']} · SHA-256 {a['sha256']}", size=7, mono=True, colour=MUTED)


def _retests(ctx: _Ctx, f: dict) -> None:
    """The finding's retests on record, as the PDF prints them: when, how, by
    whom, in which round and with what outcome, and under the outcome what
    the retester wrote or why there was no verdict."""
    doc, lang = ctx.doc, ctx.lang
    rows = retest_rows(lang, f.get("retests") or [], _fmt_dt)
    if not rows:
        return
    _gap(doc, 8)
    _block_label(doc, t(lang, "fld.retests"))
    widths = [1300, 1900, 1500, 1500]
    _plain_table(
        ctx,
        [*widths, W - sum(widths)],
        [
            t(lang, key)
            for key in (
                "retest.col.when",
                "retest.col.how",
                "retest.col.by",
                "retest.col.round",
                "retest.col.outcome",
            )
        ],
        [
            [
                row["when"],
                row["how"],
                row["by"],
                row["round"],
                row["outcome"] + (f"\n{row['note']}" if row["note"] else ""),
            ]
            for row in rows
        ],
    )
    _run(_body(doc, after=4, left=_PAD, right=_PAD), t(lang, "retest.note"), size=7.5, colour=MUTED)


def _finding_block(ctx: _Ctx, f: dict) -> None:
    """One finding as a "ticket": dark head, facts grid, description, evidence,
    remediation panel."""
    doc, lang = ctx.doc, ctx.lang
    _ticket_head(ctx, f)
    _ticket_facts(ctx, f)

    if f.get("unconfirmed") or held_tag(f, lang):
        _run(
            _body(doc, after=2, left=_PAD),
            (t(lang, "tag.unconfirmed") if f.get("unconfirmed") else held_tag(f, lang)).upper(),
            size=7,
            bold=True,
            colour=MUTED,
        )
    _block_label(doc, t(lang, "fld.description"))
    _body(doc, f["description"], after=4, left=_PAD, right=_PAD)
    _finding_person_text(ctx, f)
    if f.get("led_by"):
        _block_label(doc, t(lang, "fld.led_by"))
        _body(doc, f["led_by"], after=4, left=_PAD, right=_PAD)

    if f.get("evidence"):
        _block_label(doc, t(lang, "fld.evidence"))
        table = _table(doc, [W])
        (cell,) = _row(table, split=True)
        _code(cell, f["evidence"])

    # What showed it: the request and the answer, two exchanges at most.
    for kept in (f.get("proof") or [])[:2]:
        said = t(lang, f"proof.role.{kept['role']}")
        if kept.get("who"):
            said += f" · {t(lang, 'proof.as')} {kept['who']}"
        if record := integrity_line(kept, lang):
            said += f" · {record}"
        _block_label(doc, t(lang, "fld.proof_request"))
        (cell,) = _row(_table(doc, [W]), split=True)
        _code(cell, printed(kept["request"], PRINTED_REQUEST_LINES), caption=said)
        _block_label(doc, t(lang, "fld.proof_answer"))
        (cell,) = _row(_table(doc, [W]), split=True)
        _code(
            cell,
            printed(kept["answer"], PRINTED_ANSWER_LINES),
            caption=t(lang, "proof.masked"),
        )
    steps = f.get("steps") or []
    if steps:
        _block_label(doc, t(lang, "fld.steps"))
        (cell,) = _row(_table(doc, [W]), split=True)
        _code(
            cell,
            "\n".join(f"# {step['n']}. {step['says']}\n{step['curl']}" for step in steps[:3]),
            caption=t(lang, "steps.note"),
        )
    shot = f.get("screenshot")
    if shot and shot.get("data"):
        _block_label(doc, t(lang, "fld.screenshot"))
        try:
            picture = io.BytesIO(base64.b64decode(shot["data"]))
            doc.add_picture(picture, width=Twips(W))
        except Exception:  # noqa: BLE001, S110 — a picture Word cannot place is left out
            pass
    _person_files(ctx, f)

    res = f.get("resolution")
    if res:
        _gap(doc, 10)
        _fix_panel(ctx, res)
    _retests(ctx, f)
    _gap(doc, 22)


# ── Delta ────────────────────────────────────────────────────────────────────


def _net_card(ctx: _Ctx, d: dict, since: str, now: str) -> None:
    """Open then → open now, with the signed net change on lime."""
    doc, lang = ctx.doc, ctx.lang
    fixed = [2900, 900, 2900, 200, 260]
    table = _table(doc, [*fixed[:4], W - sum(fixed), fixed[4]])

    def spacer() -> None:
        cell = _shade(_span(_row(table, height=13), 0, 5), INK)
        _cp(cell, keep=True).paragraph_format.line_spacing = Pt(2)

    spacer()
    then_cell, arrow, now_cell, gap_a, net, gap_b = _row(table)
    spacer()
    for cell in (then_cell, arrow, now_cell, gap_a, gap_b):
        _shade(cell, INK)
    _middle(then_cell, arrow, now_cell, net)

    opened = t(lang, "stat.open")
    for cell, when, value, colour in (
        (then_cell, since, d.get("open_base", 0), DARK_MUTED),
        (now_cell, now, d.get("open_now", 0), CARD),
    ):
        _label(_cp(cell, pad=300), f"{opened} · {when}", colour=DARK_MUTED)
        _run(_cp(cell, pad=300), str(value), size=38, bold=True, colour=colour)
    _run(_cp(arrow, align=WD_ALIGN_PARAGRAPH.CENTER, pad=0), "\u2192", size=24, colour=LIME)

    _shade(net, LIME)
    _run(
        _cp(net, before=4, pad=240), _signed(d.get("net_change", 0)), size=28, bold=True, colour=INK
    )
    _label(_cp(net, after=6, pad=240), f"\u0394 {opened}", colour=INK, size=7)


def _delta_tiles(ctx: _Ctx, d: dict) -> None:
    """One tile per group: what entered the open set (+), what left it (−),
    and the two groups that do not move the count."""
    doc, lang = ctx.doc, ctx.lang
    table = _table(doc, [W // 4] * 4)
    _frame(table, LINE, inside=LINE)
    cells: list[_Cell] = []
    for i, (key, name) in enumerate(DELTA_GROUPS):
        if i % 4 == 0:
            cells = _row(table)
        n = len(d.get(name, []))
        value = _signed(n) if name in INTO_OPEN else _signed(-n) if name in OUT_OF_OPEN else str(n)
        cell = _shade(cells[i % 4], CARD if n else PAPER)
        _run(_cp(cell, before=9, pad=170), value, size=20, bold=True, colour=INK if n else MUTED)
        _run(_cp(cell, before=1, after=10, pad=170), t(lang, key), size=9, bold=True, colour=TEXT_2)
    _gap(doc, 6)


# ── Closure ──────────────────────────────────────────────────────────────────


def _closure_strip(ctx: _Ctx, stats: dict) -> None:
    """Found · remediated · risk-accepted · still open: every confirmed
    finding is in one of the last three."""
    doc, lang = ctx.doc, ctx.lang
    table = _table(doc, [W // 4, W // 4, W // 4, W - 3 * (W // 4)])
    _frame(table, LINE, inside=LINE)
    figures = (
        (confirmed_count(stats), "closure.found", None),
        (stats["resolved"], "stat.resolved", STATUS["resolved"][0]),
        (stats["risk_accepted"], "stat.accepted", STATUS["risk_accepted"][0]),
        (stats.get("open", 0), "closure.open", STATUS["open"][0]),
    )
    for i, (cell, (value, key, swatch)) in enumerate(zip(_row(table), figures, strict=True)):
        _shade(cell, LIME if i == 0 else CARD)
        _run(_cp(cell, before=11, pad=220), str(value), size=26, bold=True, colour=INK)
        p = _cp(cell, before=1, after=12, pad=220)
        if swatch:
            _swatch(p, swatch, size=7)
        _run(p, t(lang, key), size=9, bold=True, colour=INK)


# ── The firm's sections: a person's texts, testers, coverage, timeline ───────

_WRITTEN_TITLE = {
    "executive_summary": "sec.exec_summary",
    "conclusion": "sec.conclusion",
    "limitations": "sec.limitations",
}
_TOTALITY_COLOUR = {
    "complete": METHOD_STATUS["tested"],
    "incomplete": METHOD_STATUS["incomplete"],
    "none": METHOD_STATUS["not_tested"],
}


def _written(dataset: dict, section: str) -> dict | None:
    return (dataset.get("writing") or {}).get(section)


def _person_text(ctx: _Ctx, piece: dict) -> None:
    """A person's text, as they wrote it, and under it who wrote it."""
    for paragraph in firm_text.paragraphs(piece["text"]):
        _body(ctx.doc, paragraph, after=6, line=1.25)
    mark = firm_text.written_mark(ctx.lang, piece, _fmt_dt)
    _run(_body(ctx.doc, after=10), mark, size=7.5, mono=True, colour=MUTED)


def _written_section(ctx: _Ctx, dataset: dict, section: str) -> None:
    """A section that exists only where a person wrote it."""
    piece = _written(dataset, section)
    if piece:
        _heading(ctx, t(ctx.lang, _WRITTEN_TITLE[section]))
        _person_text(ctx, piece)


def _plain_table(
    ctx: _Ctx,
    widths: list[int],
    heads: list[str],
    rows: list[list[str]],
    *,
    colours: list[str] | None = None,
    mono_first: bool = False,
) -> None:
    """A table of text: dark header, one hairline under each row, and where
    ``colours`` is given a coloured edge at the left of each row."""
    rule: Edge = (0.5, LINE)
    table = _table(ctx.doc, widths)
    head = _row(table, header=True, height=20)
    for cell, text in zip(head, heads, strict=True):
        _shade(cell, INK)
        _label(_cp(cell, pad=90), text, colour=CARD)
    _middle(*head)
    for i, row in enumerate(rows):
        cells = _row(table, split=True, height=20)
        for j, (cell, text) in enumerate(zip(cells, row, strict=True)):
            if j == 0 and colours:
                _edges(cell, left=(3, colours[i]), bottom=rule)
            else:
                _edges(cell, bottom=rule)
            first = j == 0
            _run(
                _cp(cell, before=4, after=4, pad=90),
                text,
                size=7.5 if first and mono_first else 8.5,
                bold=first,
                mono=first and mono_first,
            )
    _gap(ctx.doc, 8)


def _limitations(ctx: _Ctx, dataset: dict) -> None:
    """What could not be tested: first what a person wrote, then what the
    engine's own records say. The second part is always there."""
    doc, lang = ctx.doc, ctx.lang
    _heading(ctx, t(lang, "sec.limitations"))
    piece = _written(dataset, "limitations")
    if piece:
        _person_text(ctx, piece)
    _chart_head(doc, t(lang, "lim.engine"))
    _run(_body(doc, after=6), t(lang, "lim.engine_text"), size=8.5, colour=TEXT_2)
    for line in firm_text.limitation_lines(dataset, lang):
        p = _body(doc, after=3, left=_PAD)
        _swatch(p, LIME, size=6)
        _run(p, line, size=9)
    _gap(doc, 6)


def _totality(ctx: _Ctx, dataset: dict) -> None:
    """The statement of what was covered against the scope."""
    doc, lang = ctx.doc, ctx.lang
    rows = dataset.get("totality") or []
    if not rows:
        return
    _chart_head(doc, t(lang, "sec.totality"))
    said = f"{firm_text.totality_line(dataset, lang)} {t(lang, 'tot.text')}"
    _run(_body(doc, after=6), said, size=8.5, colour=TEXT_2)
    keys = ("tested", "found", "unfinished", "not_tested", "person")
    body = []
    for row in rows:
        counts = firm_text.case_counts(row.get("cases"))
        body.append(
            [
                row["hostname"],
                t(lang, "tot.state." + row["state"]),
                *[str(counts[key]) if counts else "—" for key in keys],
            ]
        )
    _plain_table(
        ctx,
        [2700, 2300, 980, 980, 980, 980, W - 8920],
        [t(lang, "fld.target"), t(lang, "tot.col.tests")]
        + [t(lang, "tot.col." + key) for key in keys],
        body,
        colours=[_TOTALITY_COLOUR[row["state"]] for row in rows],
        mono_first=True,
    )


_PHASE_COLOUR = {
    "on_record": METHOD_STATUS["tested"],
    "in_part": METHOD_STATUS["partly"],
    "no_record": METHOD_STATUS["not_tested"],
    "not_done": METHOD_STATUS["not_applicable"],
    "person": METHOD_STATUS["person"],
}


def _methods(ctx: _Ctx, dataset: dict) -> None:
    """The methods the report names and which of their phases the records
    of the engagement show (app/methods.py)."""
    doc, lang = ctx.doc, ctx.lang
    tables = firm_text.methods_tables(dataset, lang)
    if not tables:
        return
    _chart_head(doc, t(lang, "sec.methods"))
    _run(_body(doc, after=6), t(lang, "methods.text"), size=8.5, colour=TEXT_2)
    for table in tables:
        _run(_body(doc, before=6, after=4), table["title"], size=9, bold=True)
        _plain_table(
            ctx,
            [2100, 1700, 2700, W - 6500],
            [t(lang, "methods.col." + key) for key in ("phase", "state", "records", "limit")],
            [[row["phase"], row["state"], row["records"], row["limit"]] for row in table["rows"]],
            colours=[_PHASE_COLOUR[row["state_key"]] for row in table["rows"]],
        )


def _engagement_provisions(ctx: _Ctx, dataset: dict) -> None:
    """The provisions about the test itself, of the frameworks the project
    is held to, and what the engagement's records show of each
    (app/provisions.py)."""
    doc, lang = ctx.doc, ctx.lang
    tables = firm_text.provisions_tables(dataset, lang)
    if not tables:
        return
    _heading(ctx, t(lang, "sec.provisions"))
    _body(doc, t(lang, "provisions.text"), after=8)
    heads = [
        t(lang, key)
        for key in (
            "provisions.col.provision",
            "methods.col.state",
            "methods.col.records",
            "methods.col.limit",
        )
    ]
    for table in tables:
        _run(_body(doc, before=6, after=4), table["title"], size=9, bold=True)
        _plain_table(
            ctx,
            [3000, 1500, 2300, W - 6800],
            heads,
            [
                [
                    f"{row['provision']}: {row['subject']}",
                    row["state"],
                    row["records"],
                    row["limit"],
                ]
                for row in table["rows"]
            ],
            colours=[_PHASE_COLOUR[row["state_key"]] for row in table["rows"]],
        )


def _not_observed(ctx: _Ctx, dataset: dict) -> None:
    """Findings still open that the latest scan did not report again, as the
    PDF's appendix lists them."""
    items = dataset.get("not_observed") or []
    if not items:
        return
    _heading(ctx, f"{t(ctx.lang, 'sec.not_observed')} ({len(items)})")
    _body(ctx.doc, t(ctx.lang, "not_observed.text"), after=8)
    _findings_table(ctx, items)


_PRIORITIES = ("p1", "p2", "p3", "p4")


def _definitions(ctx: _Ctx) -> None:
    """What the ratings mean: each severity in a sentence, and the fix
    window of each priority."""
    doc, lang = ctx.doc, ctx.lang
    _heading(ctx, t(lang, "sec.definitions"))
    _chart_head(doc, t(lang, "def.sev_title"))
    _plain_table(
        ctx,
        [1500, W - 1500],
        [t(lang, "col.severity"), t(lang, "sec.definitions")],
        [[sev_label(lang, sev), t(lang, f"def.{sev}")] for sev in SEV_ORDER],
        colours=[_sev(sev)[0] for sev in SEV_ORDER],
    )
    _chart_head(doc, t(lang, "def.prio_title"))
    _plain_table(
        ctx,
        [1500, 2400, W - 3900],
        [t(lang, "col.priority"), t(lang, "fld.due"), t(lang, "col.status")],
        [[p.upper(), t(lang, f"due.{p}"), t(lang, f"urgency.{p}")] for p in _PRIORITIES],
        mono_first=True,
    )
    _run(_body(doc, after=6), t(lang, "def.cvss"), size=8, colour=TEXT_2)


def _testing_duties(ctx: _Ctx, dataset: dict) -> None:
    """Under which provisions of the frameworks the project is held to a
    periodic test is due, and where those rules were read."""
    doc, lang = ctx.doc, ctx.lang
    duties = dataset.get("testing_duties") or []
    if not duties:
        return
    _chart_head(doc, t(lang, "compliance.duty"))
    _run(_body(doc, after=6), t(lang, "compliance.duty_text"), size=8.5, colour=TEXT_2)
    _plain_table(
        ctx,
        [2600, W - 2600],
        [t(lang, "compliance.control"), t(lang, "compliance.requirement")],
        [[f"{d['framework_short']} {d['control']}", d["title"]] for d in duties],
        mono_first=True,
    )
    read = [i for r in dataset.get("regulations") or [] for i in r["instruments"]]
    if read:
        _run(_body(doc, after=2), t(lang, "compliance.read_in"), size=8, colour=TEXT_2)
        for i in read:
            line = _body(doc, after=1, left=_PAD)
            _run(line, f"{i['title']} — ", size=8)
            _run(line, i["url"], size=7.5, mono=True, colour=MUTED)
        _gap(doc, 6)


def _compliance(ctx: _Ctx, dataset: dict) -> None:
    """The controls the report's findings were mapped to, one table a
    framework, with the duties and the provisions about the test itself
    before them: the PDF's compliance appendix."""
    doc, lang = ctx.doc, ctx.lang
    rows = dataset.get("compliance_summary") or []
    has_provisions = bool(firm_text.provisions_tables(dataset, lang))
    if not rows and not dataset.get("testing_duties") and not has_provisions:
        return
    if rows or dataset.get("testing_duties"):
        _heading(ctx, f"{t(lang, 'sec.compliance')} ({len(rows)})")
    _testing_duties(ctx, dataset)
    if rows:
        _body(doc, t(lang, "compliance.text"), after=8)
    by_framework: dict[str, list[dict]] = {}
    for row in rows:
        by_framework.setdefault(row["framework_label"], []).append(row)
    for framework, controls in by_framework.items():
        _run(_body(doc, before=6, after=4), framework, size=9, bold=True)
        _plain_table(
            ctx,
            [1700, 4300, 1300, W - 7300],
            [
                t(lang, "compliance.control"),
                t(lang, "compliance.requirement"),
                t(lang, "compliance.worst"),
                t(lang, "compliance.findings"),
            ],
            [
                [
                    row["control"],
                    row["title"] or "—",
                    sev_label(lang, row["worst"]),
                    ", ".join(row["refs"]),
                ]
                for row in controls
            ],
            colours=[_sev(row["worst"])[0] for row in controls],
            mono_first=True,
        )
    # A section of its own in this document, after the controls.
    _engagement_provisions(ctx, dataset)


def _ojk_annex(ctx: _Ctx, dataset: dict) -> None:
    """The result of the test in the order a bank reports one to OJK (PADK
    OJK 1/2026, Format 3.2.14). Only for a project held to OJK's rules."""
    doc, lang = ctx.doc, ctx.lang
    annex = dataset.get("ojk_annex")
    if not annex:
        return
    _heading(ctx, t(lang, "sec.ojk_annex"))
    _run(_body(doc, after=2), "PADK OJK 1/2026 · Format 3.2.14", size=7.5, mono=True, colour=MUTED)
    _body(doc, t(lang, "ojk.text"), after=8)
    _chart_head(doc, f"A. {t(lang, 'ojk.scope')}")
    _plain_table(
        ctx,
        [3000, 4200, W - 7200],
        [t(lang, "ojk.asset"), t(lang, "ojk.address"), t(lang, "ojk.environment")],
        [[a["name"], a["address"], t(lang, "ojk.environment_unknown")] for a in annex["assets"]],
    )
    _run(_body(doc, after=6), t(lang, "ojk.method_" + annex["method"]), size=8, colour=TEXT_2)
    _chart_head(doc, f"B–C. {t(lang, 'ojk.findings')}")
    found = annex["findings"]
    if found:
        body = []
        for f in found:
            follow_up = status_label(lang, f["status"])
            if f["assignee"]:
                follow_up += f" — {f['assignee']}"
            if f["fix_note"]:
                follow_up += f"\n{f['fix_note']}"
            body.append([f["ref"], f["title"], sev_label(lang, f["severity"]), follow_up])
        _plain_table(
            ctx,
            [1000, 4100, 1500, W - 6600],
            [
                t(lang, "col.id"),
                t(lang, "ojk.finding"),
                t(lang, "ojk.criticality"),
                t(lang, "ojk.follow_up"),
            ],
            body,
            colours=[_sev(f["severity"])[0] for f in found],
            mono_first=True,
        )
    else:
        _body(doc, t(lang, "exec.clean"), after=6)
    _run(_body(doc, after=6), t(lang, "ojk.impact"), size=8, colour=TEXT_2)
    _chart_head(doc, f"D. {t(lang, 'ojk.support')}")
    _run(_body(doc, after=6), t(lang, "ojk.support_text"), size=8, colour=TEXT_2)


def _untested(ctx: _Ctx, dataset: dict) -> None:
    """The places no test got through at, which the method counts: how many
    by reason, then the places themselves and how many more there are.
    Absent where every known place was tested, and where no scan kept a
    ledger."""
    doc, lang = ctx.doc, ctx.lang
    held = (dataset.get("coverage") or {}).get("places_untested") or {}
    if not held.get("total"):
        return
    _chart_head(doc, f"{t(lang, 'sec.untested')} ({held['total']})")
    _run(_body(doc, after=6), t(lang, "untested.text"), size=8.5, colour=TEXT_2)
    _plain_table(
        ctx,
        [W - 1300, 1300],
        [t(lang, "untested.col.reason"), t(lang, "untested.col.places")],
        [[row["why"], str(row["n"])] for row in held["by_reason"]],
    )
    _plain_table(
        ctx,
        [3300, 1900, 1400, W - 6600],
        [
            t(lang, "untested.col.where"),
            t(lang, "untested.col.place"),
            t(lang, "untested.col.state"),
            t(lang, "untested.col.reason"),
        ],
        [
            [
                f"{p['method']} {p['path']} · {p['target']}",
                f"{p['name']} ({p['kind']})",
                t(lang, "untested.state." + (p["state"] or "none")),
                p["why"],
            ]
            for p in held["places"]
        ],
        mono_first=True,
    )
    if held["more"]:
        _run(_body(doc, after=6), t(lang, "untested.more", n=held["more"]), size=8.5, colour=TEXT_2)


def _acceptances(ctx: _Ctx, dataset: dict) -> None:
    """Who accepted which risk and in what capacity, as recorded; on whose
    behalf only where that was recorded."""
    doc, lang = ctx.doc, ctx.lang
    rows = dataset.get("acceptances") or []
    if not rows:
        return
    firm = firm_text.firm_name(dataset)
    _heading(ctx, f"{t(lang, 'sec.acceptances')} ({len(rows)})")
    _body(doc, t(lang, "accept.text"), after=8)
    body = []
    for row in rows:
        role = firm_text.capacity(row, firm)
        who = row["accepted_by"] or "—"
        body.append(
            [
                row["ref"],
                row["title"],
                f"{who} ({role})" if role else who,
                row["on_behalf_of"] or "—",
                _fmt_dt(row.get("accepted_at")),
                _fmt_dt(row["until"]),
            ]
        )
    _plain_table(
        ctx,
        [1000, 2700, 2100, 1800, 1150, W - 8750],
        [
            t(lang, "fld.ref"),
            t(lang, "fld.finding"),
            t(lang, "accept.col.by"),
            t(lang, "accept.col.behalf"),
            t(lang, "accept.col.when"),
            t(lang, "accept.col.until"),
        ],
        body,
        colours=[_sev(row["severity"])[0] for row in rows],
        mono_first=True,
    )
    # The client's signed acceptances on file, each by its digest.
    files = [
        [row["ref"], file["filename"], file["sha256"], _fmt_dt(file.get("on_file_since"))]
        for row in rows
        for file in row.get("documents") or []
    ]
    if files:
        _body(doc, f"{t(lang, 'accept.docs.head')}. {t(lang, 'accept.docs.text')}", after=8)
        _plain_table(
            ctx,
            [1000, 2600, 4300, W - 7900],
            [
                t(lang, "fld.ref"),
                t(lang, "accept.docs.col.file"),
                "SHA-256",
                t(lang, "accept.docs.col.since"),
            ],
            files,
            mono_first=True,
        )


def _testers(ctx: _Ctx, dataset: dict) -> None:
    """Who tested. Absent where the project lists nobody."""
    lang = ctx.lang
    rows = dataset.get("testers") or []
    if not rows:
        return
    _heading(ctx, t(lang, "sec.testers"))
    _plain_table(
        ctx,
        [2600, 2600, W - 5200],
        [t(lang, "testers.name"), t(lang, "testers.role"), t(lang, "testers.qualifications")],
        [[row["name"], row["role_in_test"] or "—", row["qualifications"] or "—"] for row in rows],
    )


def _standards(ctx: _Ctx, dataset: dict) -> None:
    """Every standard and version the report used (app/mappings.py)."""
    doc, lang = ctx.doc, ctx.lang
    rows = firm_text.standards_rows(dataset, lang)
    if not rows:
        return
    _heading(ctx, t(lang, "sec.standards"))
    _body(doc, t(lang, "std.text"), after=6)
    _plain_table(
        ctx,
        [W - 6300, 900, 1700, 3700],
        [
            t(lang, "std.col.standard"),
            t(lang, "std.col.version"),
            t(lang, "std.col.findings"),
            t(lang, "std.col.source"),
        ],
        [
            [
                "\n".join(part for part in (row["title"], row["about"]) if part),
                row["version"],
                row["findings"],
                "\n".join(part for part in (row["source"], row["digest"]) if part),
            ]
            for row in rows
        ],
    )


def _crypto_inventory(ctx: _Ctx, dataset: dict) -> None:
    """The public-key algorithms the scans and app analyses saw, per target,
    with what NIST IR 8547 says of each (app/crypto_inventory.py). For
    migration planning: not a rating. Absent where nothing was read."""
    doc, lang = ctx.doc, ctx.lang
    said = crypto_text.section(dataset, lang)
    if said is None:
        return
    _heading(ctx, t(lang, "sec.crypto"))
    for line in said["intro"]:
        _run(_body(doc, after=6), line, size=8.5, colour=TEXT_2)
    rule: Edge = (0.5, LINE)
    for target in said["targets"]:
        n = len(target["rows"])
        _run(_body(doc, before=8, after=2, keep=True), target["hostname"], size=10, bold=True)
        _run(
            _body(doc, after=6, keep=True),
            t(lang, "n.crypto_entry.one" if n == 1 else "n.crypto_entry.many", n=n),
            size=7.5,
            mono=True,
            colour=MUTED,
        )
        if target["rows"]:
            table = _table(doc, [1700, 2300, 2400, W - 6400])
            head = _row(table, header=True, height=20)
            for cell, text in zip(head, said["head"], strict=True):
                _shade(cell, INK)
                _label(_cp(cell, pad=90), text, colour=CARD)
            _middle(*head)
            for row in target["rows"]:
                use, algorithm, where, says = _row(table, split=True, height=22)
                colour = CRYPTO_STATUS.get(row["status"], MUTED)
                _edges(use, left=(3, colour), bottom=rule)
                _run(_cp(use, before=4, pad=90), row["use"], size=8.5, bold=True)
                _edges(algorithm, bottom=rule)
                _run(
                    _cp(algorithm, before=4, pad=90),
                    row["algorithm"],
                    size=7.5,
                    bold=True,
                    mono=True,
                )
                if row["size"]:
                    _run(_cp(algorithm, before=1, pad=90), row["size"], size=7.5, colour=MUTED)
                _edges(where, bottom=rule)
                _run(_cp(where, before=4, pad=90), row["where"], size=7.5, mono=True)
                for line in (row["seen"], row["detail"]):
                    if line:
                        _run(_cp(where, before=1, pad=90), line, size=7.5, colour=MUTED)
                _edges(says, bottom=rule)
                p = _cp(says, before=4, pad=90)
                _swatch(p, colour, size=7)
                _run(p, row["status_text"], size=8, bold=True)
                _run(_cp(says, before=1, pad=90), row["says"], size=7.5, colour=TEXT_2)
                for cell in (use, algorithm, where, says):
                    cell.paragraphs[-1].paragraph_format.space_after = Pt(4)
            _gap(doc, 8)
        if target["not_read"]:
            _run(_body(doc, after=4, keep=True), t(lang, "crypto.not_read"), size=8.5, bold=True)
            _plain_table(
                ctx,
                [2600, W - 2600],
                [t(lang, "crypto.not_read.col.where"), t(lang, "crypto.not_read.col.what")],
                [[note["where"], note["what"]] for note in target["not_read"]],
                mono_first=True,
            )
        if target["read_by"]:
            _run(_body(doc, after=8), target["read_by"], size=8, colour=MUTED)
    _run(_body(doc, before=4, after=6), said["not_looked_at"], size=8.5, colour=TEXT_2)


def _timeline(ctx: _Ctx, dataset: dict) -> None:
    """What was done and when, from the audit log, one line an event."""
    doc, lang = ctx.doc, ctx.lang
    timeline = dataset.get("timeline") or {}
    entries = timeline.get("entries") or []
    if not entries:
        return
    _heading(ctx, t(lang, "sec.timeline"))
    _body(doc, t(lang, "tl.text"), after=6)
    if timeline.get("left_out"):
        _run(
            _body(doc, after=6),
            t(lang, "tl.left_out", n=timeline["left_out"]),
            size=8.5,
            colour=TEXT_2,
        )
    _plain_table(
        ctx,
        [1900, W - 4300, 2400],
        [t(lang, "tl.when"), t(lang, "tl.what"), t(lang, "tl.who")],
        [
            [
                firm_text.timeline_when(entry["at"]),
                firm_text.timeline_what(lang, entry),
                entry["who"] or "—",
            ]
            for entry in entries
        ],
        mono_first=True,
    )


def _signature(ctx: _Ctx, dataset: dict) -> None:
    """Who signs the letter: the firm's signatories, each with room for a
    signature; with none set, the firm's name over who prepared it. The
    product signs nothing."""
    doc, lang = ctx.doc, ctx.lang
    identity = dataset.get("identity") or {}
    firm = firm_text.firm_name(dataset)
    signatories = identity.get("signatories") or []
    if signatories:
        for person in signatories:
            line = _body(doc, before=26, after=3, right=W - 3600)
            _box(line, bottom=(0.5, LINE, 1))
            _run(_body(doc, after=0), person["name"], size=11, bold=True)
            for text in (person.get("title"), firm):
                if text:
                    _run(_body(doc, after=0), text, size=9, colour=TEXT_2)
    else:
        if firm:
            _run(_body(doc, after=0), firm, size=11, bold=True)
        _run(
            _body(doc, after=0),
            f"{t(lang, 'closure.prepared_by')}: {dataset['meta']['generated_by']}",
            size=9,
            colour=TEXT_2,
        )
    if identity.get("contact_line"):
        _run(_body(doc, before=10, after=0), identity["contact_line"], size=8, colour=MUTED)


# ── Entry point ──────────────────────────────────────────────────────────────


def render_docx(
    dataset: dict, kind: str, lang: str, delta: dict | None = None, base_meta: dict | None = None
) -> bytes:
    # python-docx raises on a control character anywhere in a run; one odd
    # finding title must not fail the whole document.
    dataset, delta, base_meta = scrub(dataset), scrub(delta), scrub(base_meta)
    doc = Document()
    ctx = _Ctx(doc, lang)
    _setup(doc, dataset, kind, lang)
    stats = dataset["stats"]
    since = _fmt_dt(base_meta["generated_at"]) if base_meta else t(lang, "delta.baseline")

    if kind == "closure":
        _letterhead(ctx, dataset)
    else:
        _cover(ctx, dataset, kind)
    _facts(ctx, dataset, since if kind == "delta" else None)
    summary = _written(dataset, "executive_summary")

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
        _heading(ctx, t(lang, "sec.overview"))
        _rating_card(ctx, stats)
        # Where a person wrote the executive summary, theirs stands, marked
        # as theirs; otherwise the sentence made from counts, as before.
        if summary:
            _person_text(ctx, summary)
        else:
            _body(doc, intro, after=10)
        if stats.get("leads"):
            said = t(lang, "exec.leads", n=stats["leads"])
            if stats.get("leads_high"):
                said += " " + t(lang, "exec.leads_high", n=stats["leads_high"])
            _body(doc, said, after=10)
        if held_count(stats):
            _body(doc, t(lang, "exec.held", n=held_count(stats)), after=10)
        _kpi_tiles(ctx, dataset)
        _charts(ctx, dataset)
        top = [f for f in dataset["findings"] if f["priority"] in ("p1", "p2")][:10]
        if top:
            _heading(ctx, t(lang, "sec.key_findings"))
            _findings_table(ctx, top)
        _acceptances(ctx, dataset)
        _written_section(ctx, dataset, "limitations")
        _written_section(ctx, dataset, "conclusion")
    elif kind == "technical":
        if summary:
            _heading(ctx, t(lang, "sec.exec_summary"))
            _person_text(ctx, summary)
        _heading(ctx, t(lang, "sec.scope_auth"))
        hosts = _body(doc, after=6)
        _run(hosts, ", ".join(x["hostname"] for x in dataset["targets"]), size=9, mono=True)
        _body(doc, method_text(dataset, lang), after=10)
        _stat_tiles(ctx, dataset)
        _methods(ctx, dataset)
        _totality(ctx, dataset)
        _untested(ctx, dataset)
        _heading(ctx, t(lang, "sec.index"))
        _charts(ctx, dataset)
        if dataset["findings"]:
            _gap(doc, 12)
            _findings_table(ctx, dataset["findings"])
        _top10_table(ctx, dataset)
        paths = dataset.get("attack_paths") or []
        if paths:
            _heading(ctx, f"{t(lang, 'sec.attack_paths')} ({len(paths)})")
            _body(doc, t(lang, "paths.text"), after=8)
            for path in paths:
                line = _body(doc, after=2, keep=True)
                _run(line, f"{t(lang, 'paths.learned')}: ", bold=True)
                _run(line, path["led_by"])
                line = _body(doc, after=8)
                _run(line, f"{t(lang, 'paths.then')}: ", bold=True)
                _run(line, f"{path['ref']} · {path['title']}")
        _acceptances(ctx, dataset)
        _heading(ctx, f"{t(lang, 'sec.all_findings')} ({stats['total']})")
        if not dataset["findings"]:
            _run(_body(doc), t(lang, "chart.none_open"), colour=MUTED)
        for f in dataset["findings"]:
            _finding_block(ctx, f)
        if dataset.get("leads"):
            _heading(ctx, f"{t(lang, 'sec.leads')} ({len(dataset['leads'])})")
            _body(doc, t(lang, "leads.text"), after=8)
            _findings_table(ctx, dataset["leads"], leads=True)
            high = [f for f in dataset["leads"] if f.get("unconfirmed")]
            if high:
                _gap(doc, 10)
                _body(doc, t(lang, "leads.high_text"), after=8)
                for f in high:
                    _finding_block(ctx, f)
        _limitations(ctx, dataset)
        _testers(ctx, dataset)
        _written_section(ctx, dataset, "conclusion")
        # The appendices, in the PDF's order.
        _not_observed(ctx, dataset)
        _definitions(ctx)
        _compliance(ctx, dataset)
        _methodology_tables(ctx, dataset)
        _ojk_annex(ctx, dataset)
        _timeline(ctx, dataset)
        _standards(ctx, dataset)
        _crypto_inventory(ctx, dataset)
    elif kind == "delta":
        d = delta or {}
        net = d.get("net_change", 0)
        _gap(doc, 10)
        _stat_tiles(ctx, dataset)
        _net_card(ctx, d, since, _fmt_dt(dataset["meta"]["generated_at"]))
        _body(
            doc,
            t(
                lang,
                "delta.net",
                n=f"{net:+d}",
                base=d.get("open_base", 0),
                now=d.get("open_now", 0),
            ),
            before=8,
            after=4,
        )
        groups = [(key, d.get(name, [])) for key, name in DELTA_GROUPS]
        left = left_the_body(d)
        # Everything but "still open" is a change.
        if not left and not any(items for key, items in groups if key != "delta.still_open"):
            _body(doc, t(lang, "delta.none"))
        _heading(ctx, t(lang, "sec.changes"))
        _delta_tiles(ctx, d)
        for key, items in groups:
            if items:
                _heading(ctx, f"{t(lang, key)} ({len(items)})")
                _findings_table(ctx, items)
            if key == "delta.closed_other":
                for left_key, rows in left:
                    titles = "; ".join(str(r.get("title") or r.get("id")) for r in rows)
                    _body(doc, t(lang, left_key, n=len(rows), titles=titles), before=6)
    elif kind == "closure":
        eng = dataset["project"]
        p = _body(doc, before=16, after=10)
        _run(p, _fmt_dt(date.today().isoformat()), size=8.5, mono=True, colour=MUTED)
        _run(_body(doc, after=0), eng["organization"], size=11, bold=True)
        _run(_body(doc, after=14), eng["name"], colour=TEXT_2)
        p = _body(doc, after=10, line=1.05)
        _run(p, firm_text.letter_subject(lang, stats, eng["name"]), size=15, bold=True)
        for paragraph in (
            firm_text.letter_opening(dataset, lang, _window(eng)),
            closure_summary(lang, stats, dataset.get("acceptances"), firm_text.firm_name(dataset)),
            firm_text.letter_method(dataset, lang),
        ):
            _body(doc, paragraph, after=8, line=1.3)
        _gap(doc, 8)
        _closure_strip(ctx, stats)
        _body(doc, t(lang, "closure.regards"), before=22, after=10)
        _signature(ctx, dataset)

    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()
