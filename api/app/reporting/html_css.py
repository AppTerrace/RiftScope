"""Stylesheet of the human reports: the "Signal" design.

Kept apart from the markup so `html.py` reads as the document it builds. The
page is A4 with no side or top margin: full-bleed dark bands start at the paper
edge, and `.flow` carries the content padding on every page it breaks across
(`box-decoration-break: clone`). The bottom margin holds the running footer in
@page margin boxes, painted in the paper colour so the page is one surface.
"""

from __future__ import annotations

from base64 import b64encode
from functools import lru_cache
from pathlib import Path

from app.reporting import theme

_FONT_DIR = Path(__file__).parent / "fonts"
# The subsets the bundled files cover (from the Geist distribution). Anything
# outside them falls back to the system faces named in the font stacks.
_LATIN = (
    "U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,"
    "U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD"
)
_LATIN_EXT = (
    "U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,"
    "U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,"
    "U+A720-A7FF"
)


@lru_cache(maxsize=1)
def font_css() -> str:
    """Geist and Geist Mono as data URIs: the API runs air-gapped and Chromium
    is handed one HTML string, so the faces travel inside the document."""
    faces = []
    for family, stem in (("Geist", "geist"), ("Geist Mono", "geist-mono")):
        for subset, unicode_range in (("latin-ext", _LATIN_EXT), ("latin", _LATIN)):
            data = (_FONT_DIR / f"{stem}-{subset}-wght-normal.woff2").read_bytes()
            faces.append(
                f'@font-face{{font-family:"{family}";font-style:normal;font-weight:100 900;'
                f"src:url(data:font/woff2;base64,{b64encode(data).decode()}) "
                f'format("woff2");unicode-range:{unicode_range}}}'
            )
    return "".join(faces)


def css_string(text: str) -> str:
    """`text` as the inside of a double-quoted CSS string."""
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def stylesheet(footer: str, foot_title: str) -> str:
    return (
        font_css()
        + _PAGE.replace("%FOOTER%", css_string(footer)).replace("%TITLE%", css_string(foot_title))
        + _ROOT
        + _BASE
        + _COVER
        + _OVERVIEW
        + _FINDINGS
        + _TICKET
        + _DELTA
        + _CLOSURE
    )


_MARGIN_BOX = (
    f"background:{theme.PAPER};"
    'font:500 6.6pt/1 "Geist Mono","Liberation Mono",monospace;letter-spacing:.03em;'
    f"color:{theme.MUTED};vertical-align:top;padding-top:5mm;white-space:nowrap;"
)

_PAGE = f"""
@page{{size:A4;margin:0 0 16mm 0;background:{theme.PAPER};
  @bottom-left-corner{{content:"";background:{theme.PAPER}}}
  @bottom-right-corner{{content:"";background:{theme.PAPER}}}
  @bottom-left{{content:"%FOOTER%";{_MARGIN_BOX}text-align:left;padding-left:14mm;width:52%}}
  @bottom-center{{content:"";background:{theme.PAPER};width:0}}
  @bottom-right{{content:"%TITLE%  ·  " counter(page) " / " counter(pages);{_MARGIN_BOX}text-align:right;padding-right:14mm;width:48%}}
}}
@page cover{{margin:0;background:{theme.INK};
  @bottom-left-corner{{content:none}}@bottom-right-corner{{content:none}}
  @bottom-left{{content:none}}@bottom-center{{content:none}}@bottom-right{{content:none}}}}
"""

_ROOT = (
    f":root{{--ink:{theme.INK};--ink2:{theme.INK_2};--ink3:{theme.INK_3};--dline:{theme.DARK_LINE};"
    f"--dtext:{theme.DARK_TEXT};--dmuted:{theme.DARK_MUTED};--paper:{theme.PAPER};--card:{theme.CARD};"
    f"--line:{theme.LINE};--line2:{theme.LINE_2};--text:{theme.TEXT};--text2:{theme.TEXT_2};"
    f"--muted:{theme.MUTED};--lime:{theme.LIME};--olive:{theme.OLIVE};--limesoft:{theme.LIME_SOFT};"
    f"--limeline:{theme.LIME_LINE};--added:{theme.DELTA_ADDED};--removed:{theme.DELTA_REMOVED};"
    f"--total:{theme.DELTA_TOTAL};"
    '--sans:"Geist","Liberation Sans",Arial,Helvetica,sans-serif;'
    '--mono:"Geist Mono","Liberation Mono","DejaVu Sans Mono",Menlo,Consolas,monospace}'
)

_BASE = """
*{box-sizing:border-box}
html{background:var(--paper);-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;font:400 10.5px/1.5 var(--sans);color:var(--text);-webkit-font-smoothing:antialiased;font-kerning:normal}
p{margin:0}
h1,h2,h3,h4,h5{margin:0}
.mono{font-family:var(--mono)}
.num{font-family:var(--mono);font-variant-numeric:tabular-nums;text-align:right}
.eb{font:500 7.8px/1.25 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}
.dim{color:var(--dmuted)}
.mark{display:block;flex:none}
.brand{display:flex;align-items:center;gap:9px;font:600 16px/1 var(--sans);letter-spacing:-.02em;color:#fff}
.brand.sm{font-size:12.5px;gap:7px}
.brand .logo{display:inline-flex;background:#fff;border-radius:4px;padding:4px 7px}
.brand .logo img{display:block;max-width:190px;object-fit:contain}
.made{display:inline-flex;align-items:center;gap:5px;white-space:nowrap}
.docfoot{margin:22px 0 0;font:500 7.4px/1.3 var(--mono);letter-spacing:.05em;color:var(--muted)}
.pw{margin:0 0 4px;max-width:168mm}
.pw p{font-size:11.2px;line-height:1.6;margin:0 0 9px;white-space:pre-line;overflow-wrap:anywhere}
.pw-by{font:500 7.8px/1.3 var(--mono);letter-spacing:.05em;color:var(--muted);margin:2px 0 10px}
.lim{margin:0;padding-left:16px;font-size:10.4px;line-height:1.55;color:var(--text2);max-width:165mm}
.lim li{margin-bottom:3px}
.conf{font:600 8px/1 var(--mono);letter-spacing:.16em;background:var(--lime);color:var(--ink);padding:6px 9px 6px 10px;border-radius:3px;white-space:nowrap}

/* chips, tags, badges */
.chip{display:inline-block;font:600 7.6px/1 var(--mono);letter-spacing:.07em;text-transform:uppercase;padding:3.5px 7px;border-radius:99px;white-space:nowrap;vertical-align:middle}
.sw{display:inline-block;width:8px;height:8px;border-radius:2px;flex:none}
.st{display:inline-flex;align-items:center;gap:5px;font:500 9.6px/1.2 var(--sans);color:var(--text)}
.st i{width:7px;height:7px;border-radius:50%;flex:none}
.pb{display:inline-block;font:600 8.6px/1 var(--mono);letter-spacing:.02em;padding:3.5px 5px;border-radius:3px;white-space:nowrap}
.pb-p4,.pb-none{box-shadow:inset 0 0 0 1px #b9b9b0}

/* section header */
.sh{display:flex;align-items:center;gap:10px;margin:0 0 12px;break-after:avoid}
.sh-n{font:600 10.5px/1 var(--mono);background:var(--lime);color:var(--ink);padding:6px 6px 5.5px;border-radius:3px;letter-spacing:.02em}
.sh h2{font:700 20px/1.1 var(--sans);letter-spacing:-.03em}
.sh-r{flex:1;height:1px;background:var(--line);min-width:12px}
.sh-m{font:500 8px/1.3 var(--mono);letter-spacing:.06em;text-transform:uppercase;color:var(--muted);text-align:right}
.sh.dark h2{color:#fff}.sh.dark .sh-r{background:var(--dline)}.sh.dark .sh-m{color:var(--dmuted)}

/* page furniture */
.flow{padding:12mm 14mm 0;-webkit-box-decoration-break:clone;box-decoration-break:clone}
.band + .flow{margin-top:-6.5mm}
.sec{break-before:page}
.sec-gap{margin-top:22px}
.band{background:var(--ink);color:var(--dtext);padding:10mm 14mm 8mm;position:relative;break-inside:avoid}
.band-top{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:20px;padding-bottom:12px;border-bottom:1px solid var(--dline)}
.band-top .eb{color:var(--dmuted);text-align:right;overflow-wrap:anywhere}
.note{font-size:10.4px;line-height:1.5;color:var(--text2);margin:0 0 10px;max-width:150mm}
.muted{color:var(--text2)}

/* cards */
.card{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:13px 14px;break-inside:avoid}
.card-h{display:flex;justify-content:space-between;align-items:baseline;gap:10px;margin-bottom:10px}
.card-h h3{font:650 12.5px/1.2 var(--sans);letter-spacing:-.015em;flex:none;max-width:62%}
.card-h span{font:500 7.8px/1.3 var(--mono);letter-spacing:.06em;text-transform:uppercase;color:var(--muted);text-align:right}
.grid{display:grid;gap:10px}

/* rating card + signal meter */
.rate{background:var(--paper);color:var(--ink);border-radius:6px;padding:15px 18px;display:grid;gap:4px 26px;align-items:end}
.rate.h{grid-template-columns:auto 1fr;grid-template-areas:"a b" "d b";margin-top:26px}
.rate.v{grid-template-columns:1fr;grid-template-areas:"a" "b" "d";gap:12px;align-content:space-between}
.rate-a{grid-area:a}.rate-b{grid-area:b}.rate-d{grid-area:d}
.rate-v{font:800 46px/1 var(--sans);letter-spacing:-.035em;margin-top:7px;display:flex;align-items:center;gap:11px}
.rate-v i{width:15px;height:15px;border-radius:50%;flex:none;margin-top:5px}
.rate-d{font-size:10.5px;line-height:1.45;color:var(--text2);max-width:300px}
.meter{display:flex;align-items:flex-end;gap:4px}
.mt{flex:1 1 0;min-width:0;display:flex;flex-direction:column;justify-content:flex-end;gap:6px}
.mt i{display:block;border-radius:2px 2px 0 0;box-shadow:inset 0 0 0 1px #c9c9c0}
.mt.on i{box-shadow:none}
.mt span{font:500 7.6px/1.2 var(--mono);letter-spacing:.04em;text-transform:uppercase;color:var(--muted);border-top:2px solid #d0d0c8;padding-top:5px;overflow-wrap:anywhere}
.mt.cur span{color:var(--ink);font-weight:700;border-top-color:var(--ink)}

/* charts */
.bars .r{display:grid;grid-template-columns:104px 1fr 24px;align-items:center;gap:8px;min-height:21px}
.bars .l{display:flex;align-items:center;gap:6px;font-size:10px;font-weight:500;line-height:1.2}
.bars .trk{height:12px;background:#f1f1ec;border-radius:0 3px 3px 0}
.bars .trk i{display:block;height:100%;border-radius:0 4px 4px 0;min-width:2px}
.bars .v{font:600 10.5px/1 var(--mono);text-align:right;font-variant-numeric:tabular-nums}
.seg{display:flex;gap:2px;height:28px}
.seg i{display:flex;align-items:center;padding-left:6px;border-radius:4px;font:600 10px/1 var(--mono);font-style:normal;min-width:3px}
.seg.none{background:#f1f1ec;border-radius:4px}
.thin{display:flex;gap:1.5px;height:6px;min-width:6px}
.thin i{border-radius:1.5px;min-width:2px}
.thin i:first-child{border-radius:3px 1.5px 1.5px 3px}.thin i:last-child{border-radius:1.5px 3px 3px 1.5px}.thin i:only-child{border-radius:3px}
.lg{display:grid;grid-template-columns:auto 1fr auto auto;gap:5px 7px;align-items:center;font-size:10px;line-height:1.2}
.lg b{font:600 10.5px/1 var(--mono);text-align:right;font-variant-numeric:tabular-nums}
.lg em{font:400 8.5px/1 var(--mono);font-style:normal;color:var(--muted);text-align:right;min-width:26px}

/* tables */
.tw{border:1px solid var(--line);border-radius:6px;overflow:hidden;background:#fff;-webkit-box-decoration-break:clone;box-decoration-break:clone}
table.tbl{width:100%;border-collapse:separate;border-spacing:0;background:#fff;font-size:10px;line-height:1.35}
.tbl thead th{background:var(--ink);color:#fff;font:500 7.4px/1.2 var(--mono);letter-spacing:.09em;text-transform:uppercase;text-align:left;padding:8px 8px 7px;vertical-align:bottom}
.tbl td{padding:8px;border-top:1px solid var(--line2);vertical-align:top}
.tbl tbody tr:first-child td{border-top:0}
.tbl tr{break-inside:avoid}
.tbl th.num,.tbl td.num{text-align:right}
.tbl td.num{font:500 9.6px/1.45 var(--mono)}
.tbl .ref{font:600 9.6px/1.45 var(--mono);white-space:nowrap}
.tbl .t{font-weight:600;font-size:10.5px;letter-spacing:-.005em;overflow-wrap:anywhere}
.tbl .loc{font:400 8.2px/1.35 var(--mono);color:var(--muted);margin-top:2px;overflow-wrap:anywhere}
.tbl td.edge{border-left:3px solid var(--line)}
.tbl tr.sum td{background:#f6f6f1;font-weight:650;border-top:1px solid var(--line)}
.more{margin-top:8px;padding:9px 12px;border:1px solid var(--line);border-radius:6px;background:#fbfbf8;font:500 9px/1.3 var(--mono);color:var(--text2);display:flex;gap:9px;align-items:center;break-inside:avoid}
.more i{width:18px;height:6px;border-radius:3px;background:var(--lime);box-shadow:inset 0 0 0 1px #a7d130;flex:none}
"""

_COVER = """
.cover{page:cover;position:relative;width:210mm;height:297mm;background:var(--ink);color:var(--dtext);overflow:hidden;break-after:page;display:flex;flex-direction:column;padding:12mm 14mm 10mm}
.cover .motif{position:absolute;inset:0;width:100%;height:100%}
.cover > *:not(.motif){position:relative}
.c-top{display:flex;align-items:center;justify-content:space-between}
.c-spacer{flex:1}
.c-eb{font:500 9px/1 var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--lime);display:flex;align-items:center;gap:10px}
.c-eb::before{content:"";width:30px;height:3px;background:var(--lime);border-radius:2px}
.c-title{font:800 108px/.88 var(--sans);letter-spacing:-.055em;color:#fff;margin:18px 0 24px -5px;overflow-wrap:break-word}
.c-title.long{font-size:70px;line-height:.93;letter-spacing:-.05em;margin-left:-3px}
.c-title.xlong{font-size:52px;line-height:.98;letter-spacing:-.045em;margin-left:-2px}
.c-org{font:600 20px/1.25 var(--sans);letter-spacing:-.025em;color:#fff;overflow-wrap:anywhere}
.c-proj{color:var(--dmuted);font-weight:400}
.c-split{display:grid;grid-template-columns:1fr 1.12fr;gap:10px;margin-top:26px}
.toc{border:1px solid var(--dline);border-radius:6px;background:rgba(12,12,13,.82);padding:15px 18px 8px}
.toc .eb{color:var(--dmuted);margin-bottom:6px}
.toc-r{display:grid;grid-template-columns:30px 1fr auto;gap:8px;align-items:baseline;padding:9px 0 8px;border-top:1px solid var(--dline)}
.toc-r b{font:600 10px/1 var(--mono);color:var(--lime)}
.toc-r span{font:600 12.5px/1.25 var(--sans);letter-spacing:-.01em;color:#fff}
.toc-r em{font:400 8px/1 var(--mono);font-style:normal;letter-spacing:.05em;text-transform:uppercase;color:var(--dmuted)}
.c-meta{display:grid;grid-template-columns:repeat(4,1fr);margin-top:20px;border-top:1px solid var(--dline)}
.c-meta > div{padding:10px 14px 10px 0;border-bottom:1px solid var(--dline);min-width:0}
.c-meta .eb{color:var(--dmuted)}
.c-mv{font:500 10.8px/1.4 var(--sans);color:#fff;margin-top:5px;overflow-wrap:anywhere}
.c-mv .mono{font-size:9.6px}
.c-foot{display:flex;justify-content:space-between;gap:20px;margin-top:14px;font:500 7.4px/1.3 var(--mono);letter-spacing:.05em;color:var(--dmuted)}
.c-foot span:first-child{max-width:72%}
.c-text{font:400 10.6px/1.5 var(--sans);color:#cdcdc7;margin:10px 0 0;max-width:150mm;white-space:pre-line;overflow-wrap:anywhere}
.c-firm{font:500 8px/1.4 var(--mono);letter-spacing:.04em;color:var(--dmuted);margin-top:12px;overflow-wrap:anywhere}
.toc.many .toc-r{padding:6px 0 5px}
.toc.many .toc-r span{font-size:11.5px}
"""

_OVERVIEW = """
.ov{display:grid;grid-template-columns:1.28fr 1fr;gap:26px;align-items:stretch}
.lead{font:700 29px/1.05 var(--sans);letter-spacing:-.04em;color:#fff;margin:4px 0 14px}
.narr{font-size:11.2px;line-height:1.58;color:#cdcdc7}
.band .rate{padding:13px 16px;gap:9px}
.band .rate-v{font-size:38px;margin-top:5px}.band .rate-v i{width:13px;height:13px}
.kpis{display:grid;grid-template-columns:1.2fr 1fr 1fr 1fr 1fr;gap:8px;margin-top:20px}
.kpi{border:1px solid var(--dline);border-radius:6px;padding:14px 13px 13px;background:var(--ink2);min-width:0}
.kpi b{display:block;font:700 42px/.95 var(--sans);letter-spacing:-.05em;color:#fff}
.kpi span{display:block;font:600 10.8px/1.2 var(--sans);margin-top:9px;color:#fff}
.kpi small{display:block;font:400 7.8px/1.3 var(--mono);color:var(--dmuted);margin-top:3px}
.kpi.hero{background:var(--lime);border-color:var(--lime)}
.kpi.hero b,.kpi.hero span{color:var(--ink)}.kpi.hero small{color:#2c3a08}
.dash{grid-template-columns:1.22fr 1fr}
.plain{font-size:11.2px;line-height:1.58;color:var(--text2);margin:0 0 12px;max-width:160mm}
.bt{margin-top:12px;border-top:1px solid var(--line2);padding-top:9px}
.bt-h,.bt-r{display:grid;grid-template-columns:1fr repeat(5,24px) 28px;align-items:center;gap:0 2px}
.bt-h .k{font:500 7.8px/1 var(--mono);color:var(--muted);display:flex;align-items:center;justify-content:flex-end;gap:3px}
.bt-h .k .sw{width:6px;height:6px}
.bt-r{padding:8px 0 0}
.bt-n{min-width:0;padding-right:10px}.bt-n .mono{display:block;font-size:8.8px;font-weight:500;line-height:1.25;overflow-wrap:anywhere;margin-bottom:3px}
.bt-r .n{font:500 9.6px/1 var(--mono);text-align:right;font-variant-numeric:tabular-nums}
.bt-r .n.z{color:#a9a9a1}.bt-r .tot,.bt-h .tot{font-weight:700;color:var(--ink)}
.bt-more{font:400 8.2px/1.3 var(--mono);color:var(--muted);margin-top:8px}
.mtr{margin-top:12px;border-top:1px solid var(--line2);padding-top:10px}
.mtr-h{display:flex;justify-content:space-between;align-items:baseline;gap:10px;font-size:10px;font-weight:500}
.mtr-h b{font:700 15px/1 var(--sans);letter-spacing:-.03em}
.mtr-t{height:8px;border-radius:4px;background:#e6f0d4;margin-top:6px}.mtr-t i{display:block;height:100%;border-radius:4px;background:#5a9a00}
.cats .r{display:grid;grid-template-columns:54px 1fr 84px 18px auto;gap:7px;align-items:center;min-height:30px;border-top:1px solid var(--line2)}
.cats .r:first-child{border-top:0}
.cats .cw{font:500 8.2px/1 var(--mono);color:var(--muted)}
.cats .nm{font-size:10px;font-weight:500;line-height:1.2}
.cats .trk{height:10px}.cats .trk i{display:block;height:100%;background:var(--ink);border-radius:0 4px 4px 0}
.cats b{font:600 10.5px/1 var(--mono);text-align:right}
.cats .chip{justify-self:start}
.mx{display:grid;grid-template-columns:minmax(96px,1.1fr) repeat(3,1fr);gap:2px;align-items:center}
.mx-c{font:500 7.8px/1 var(--mono);letter-spacing:.06em;text-transform:uppercase;color:var(--muted);text-align:center;padding-bottom:4px}
.mx-l{display:flex;align-items:center;gap:6px;font-size:10px;font-weight:500}
.mx-v{height:31px;border-radius:3px;display:flex;align-items:center;justify-content:center;font:600 10.5px/1 var(--mono)}
.mx-k{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-top:9px;font:500 7.6px/1.2 var(--mono);letter-spacing:.05em;text-transform:uppercase;color:var(--muted)}
.mx-s{display:flex;align-items:center;gap:2px;white-space:nowrap}.mx-s i{width:13px;height:7px;border-radius:1.5px}.mx-s i:first-of-type{margin-left:4px}.mx-s i:last-of-type{margin-right:4px}
"""

_FINDINGS = """
.ps{display:flex;flex-wrap:wrap;align-items:center;gap:6px 0;margin:0 0 9px;break-inside:avoid;break-after:avoid}
.ps > .eb{margin-right:14px}
.ps-c{display:inline-flex;align-items:center;gap:6px;padding:0 13px;border-left:1px solid var(--line);white-space:nowrap}
.ps-c b{font:650 10.6px/1 var(--sans);letter-spacing:-.01em}.ps-c em{font:500 8.6px/1 var(--mono);font-style:normal;color:var(--muted)}
.kf{background:#fff;border:1px solid var(--line);border-left:5px solid;border-radius:6px;margin-bottom:5px;break-inside:avoid;overflow:hidden}
.kf-m{display:grid;grid-template-columns:76px 1fr 136px 50px;gap:0 12px;padding:9px 12px 8px 11px}
.kf .ref{font:600 10.5px/1 var(--mono);margin:2px 0 6px}
.kf h4{font:650 12.4px/1.25 var(--sans);letter-spacing:-.018em;overflow-wrap:anywhere}
.kf .loc{font:400 8.4px/1.35 var(--mono);color:var(--muted);margin-top:3px;overflow-wrap:anywhere}
.kf-b{min-width:0}
.kf-c{border-left:1px solid var(--line2);padding-left:12px;display:flex;flex-direction:column;justify-content:space-between;gap:6px}
.kf-p{display:flex;align-items:center;gap:7px;font-size:9.6px;color:var(--text2);line-height:1.2}.kf-p b{color:var(--ink);font-weight:650}
.cv{display:flex;flex-direction:column;justify-content:space-between;align-items:flex-end;text-align:right}.cv b{font:700 21px/.9 var(--sans);letter-spacing:-.045em}
.kf-act{display:flex;gap:10px;align-items:baseline;padding:6px 12px 7px 11px;background:#fafaf6;border-top:1px solid var(--line2)}
.kf-act .eb{flex:none;max-width:132px;color:var(--olive);font-weight:600}
.kf-act p{font-size:10.3px;line-height:1.36;color:var(--text)}
.scope{display:grid;grid-template-columns:1.25fr 1fr;gap:18px;margin-bottom:10px;break-inside:avoid}
.method{font-size:10.6px;line-height:1.55;color:var(--text2)}
.facts{display:grid;grid-template-columns:1fr 1fr;gap:0 14px;border-top:1px solid var(--line);align-content:start}
.facts div{padding:5px 0;border-bottom:1px solid var(--line);min-width:0}
.facts b{display:block;font:600 10.3px/1.3 var(--sans);margin-top:2px;overflow-wrap:anywhere}
.tg td{vertical-align:middle;padding-top:6.5px;padding-bottom:6.5px}
.tg .host{white-space:normal;overflow-wrap:anywhere}
.ob{min-width:150px}
.ob-n{display:flex;align-items:baseline;gap:7px;font:400 8.6px/1 var(--mono);color:var(--text2);margin-bottom:4px;white-space:nowrap}
.ob-n b{font:700 10.5px/1 var(--mono);color:var(--ink);min-width:16px}.ob-n .z{color:#a9a9a1}
.sumg{grid-template-columns:150px 1fr 1fr;margin-bottom:10px}
.big > b{display:block;font:800 54px/.95 var(--sans);letter-spacing:-.055em;margin-top:8px;color:var(--lime)}
.big-s{display:flex;flex-wrap:wrap;gap:4px 12px;margin-top:8px;font-size:10px;color:var(--dmuted)}
.big-s b{font:600 10.5px/1 var(--mono);color:#fff}
.big{background:var(--ink);border-color:var(--ink);color:#fff}.big .eb{color:var(--dmuted)}
.lgi{display:flex;flex-wrap:wrap;gap:5px 12px;margin-top:10px;font-size:9.6px;line-height:1.2}
.lgi span{display:inline-flex;align-items:center;gap:5px;white-space:nowrap}.lgi b{font:600 9.8px/1 var(--mono)}
.defs{margin-bottom:10px;padding-bottom:12px}
/* compliance appendix: one card per framework; a long table may run over a page */
.cmp{margin-bottom:10px;break-inside:auto}
.defs-g{display:grid;grid-template-columns:repeat(5,1fr)}
.defs-g > div{padding:0 11px;border-left:1px solid var(--line2);min-width:0}.defs-g > div:first-child{padding-left:0;border-left:0}.defs-g > div:last-child{padding-right:0}
.defs-g p{font-size:9.6px;line-height:1.42;color:var(--text2);margin-top:6px}
.prio td{vertical-align:middle}
.small{font-size:9.2px;line-height:1.45;color:var(--muted);margin-top:8px}
.ix td{vertical-align:middle}
.ix .cwe{font:500 8.6px/1 var(--mono);color:var(--text2);white-space:nowrap}
.ix .cvss{white-space:nowrap}.ix .cvss b{font:600 10.5px/1 var(--mono)}
.ix .cvss i{display:block;height:4px;border-radius:2px;background:#eeeee8;margin-top:4px;width:44px;margin-left:auto}
.ix .cvss u{display:block;height:100%;border-radius:2px}
.ix .as{font-size:9.6px;min-width:58px}
.ix .st{white-space:nowrap}
"""

_TICKET = """
.tic{border:1px solid var(--line);border-radius:7px;background:#fff;margin-bottom:14px;-webkit-box-decoration-break:clone;box-decoration-break:clone}
.tic-h{background:var(--ink);color:#fff;border-radius:6px 6px 0 0;padding:14px 14px 13px 16px;display:grid;grid-template-columns:1fr auto;gap:16px;align-items:stretch;break-inside:avoid;break-after:avoid;border-left:5px solid;margin:-1px -1px 0}
.tic-hl{min-width:0}
.tic-tags{display:flex;flex-wrap:wrap;align-items:center;gap:7px}
.tic-ref{font:600 11px/1 var(--mono);color:var(--lime);margin-right:3px}
.tic-due{font:500 8.6px/1 var(--mono);color:#d5d5cf}
.st.dk{color:#fff;margin-left:4px}
.tic-h .chip{box-shadow:inset 0 0 0 1px rgba(255,255,255,.28)}
.tic-h h3{font:700 23px/1.1 var(--sans);letter-spacing:-.035em;margin:11px 0 9px;overflow-wrap:anywhere}
.tic-vec{font:400 8px/1.4 var(--mono);color:var(--dmuted);overflow-wrap:anywhere}
.tic-score{background:var(--paper);color:var(--ink);border-radius:5px;padding:9px 11px;min-width:104px;display:flex;flex-direction:column}
.tic-score > b{font:800 38px/1 var(--sans);letter-spacing:-.05em;margin-top:3px}
.tic-m{display:flex;gap:1.5px;margin-top:6px}.tic-m i{flex:1;height:5px;border-radius:1px;background:#dcdcd4}
.tic-s2{display:flex;justify-content:space-between;align-items:baseline;margin-top:7px;font:500 7.8px/1 var(--mono);color:var(--muted);letter-spacing:.06em}.tic-s2 b{font:600 9.6px/1 var(--mono);color:var(--ink)}
.tic-conf{display:flex;align-items:center;gap:6px;color:#e4e4df;font:500 7.8px/1 var(--mono);letter-spacing:.08em;text-transform:uppercase;margin-top:9px}
.tic-meta{display:grid;grid-template-columns:1fr 1.25fr 1fr 1fr;border-bottom:1px solid var(--line);break-inside:avoid}
.tic-meta > div{padding:8px 12px 8px 16px;border-top:1px solid var(--line2);border-left:1px solid var(--line2);min-width:0}
.tic-meta > div:nth-child(4n+1){border-left:0}.tic-meta > div:nth-child(-n+4){border-top:0}
.tic-meta .v{font:550 10.2px/1.35 var(--sans);margin-top:3px;overflow-wrap:anywhere}.tic-meta .v.mono{font:500 9.2px/1.45 var(--mono)}
.tic-body{padding:12px 16px 14px}
.blk{margin-bottom:11px}
.shot{display:block;max-width:100%;border:1px solid var(--line,#d8d8d2);border-radius:6px;break-inside:avoid}
.bl{font:600 8px/1 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--ink);margin-bottom:6px;display:flex;align-items:center;gap:7px;break-after:avoid}
.bl::before{content:"";width:9px;height:9px;border-radius:2px;background:var(--lime);box-shadow:inset 0 0 0 1px #a4cf2c}
.desc{font-size:10.8px;line-height:1.55;color:var(--text2);overflow-wrap:anywhere;white-space:pre-line}
.term{background:var(--ink);border-radius:6px;overflow:hidden;-webkit-box-decoration-break:clone;box-decoration-break:clone}
.term-h{display:flex;justify-content:space-between;gap:10px;padding:6px 11px;background:var(--ink3);font:500 7.4px/1 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--dmuted);break-after:avoid}
.term-h span{display:flex;align-items:center;gap:6px}.term-h i{width:6px;height:6px;border-radius:50%;background:var(--lime)}
.term pre{margin:0;padding:8px 11px 9px;font:400 8.5px/1.46 var(--mono);color:#d9d9d3;white-space:pre-wrap;overflow-wrap:anywhere;counter-reset:ln}
.term .ln{position:relative;padding-left:26px;counter-increment:ln;break-inside:avoid}
.term .ln::before{content:counter(ln);position:absolute;left:0;width:18px;text-align:right;color:#5b5b62}
.term .rq,.term .rs{color:#fff;font-weight:600}
.term .c{color:#8e8e96}
.term mark{background:rgba(194,239,78,.16);color:var(--lime);border-radius:2px;padding:0 2px;box-shadow:inset 0 -1px 0 var(--lime)}
.term.one .ln{padding-left:16px}.term.one .ln::before{content:"$";color:var(--lime);width:auto}
.trace{display:grid;grid-template-columns:.8fr 1.25fr 1fr .9fr;border:1px solid var(--line);border-radius:6px;break-inside:avoid}
.trace > div{padding:7px 10px;border-left:1px solid var(--line2);min-width:0}.trace > div:first-child{border-left:0}
.trace b{display:block;font:600 10px/1.3 var(--sans);margin-top:3px;overflow-wrap:anywhere}.trace b.mono{font:500 9px/1.4 var(--mono)}
.rem{background:var(--limesoft);border:1px solid var(--limeline);border-left:5px solid var(--lime);border-radius:6px;padding:12px 14px 12px 13px;-webkit-box-decoration-break:clone;box-decoration-break:clone}
.rem-h{display:flex;justify-content:space-between;align-items:center;gap:10px;break-after:avoid}
.rem-h h4{font:700 14px/1.2 var(--sans);letter-spacing:-.025em;overflow-wrap:anywhere}
.stack{font:600 7.8px/1 var(--mono);letter-spacing:.06em;text-transform:uppercase;background:var(--ink);color:var(--lime);padding:4.5px 7px;border-radius:3px;white-space:nowrap}
.rem-s{font-size:10.6px;line-height:1.5;color:#27300f;margin-top:5px}
.steps{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin:9px 0}
.steps.solo{grid-template-columns:1fr}
.step{display:grid;grid-template-columns:18px 1fr;gap:8px;break-inside:avoid}
.step > div{min-width:0}
.sn{width:18px;height:18px;border-radius:50%;background:var(--ink);color:var(--lime);font:600 9px/18px var(--mono);text-align:center}
.step h5{font:650 10.8px/18px var(--sans);letter-spacing:-.01em;margin:0 0 1px}
.step p{font-size:10.2px;line-height:1.48;color:#27300f;overflow-wrap:anywhere}
.step.vf{margin-top:9px}.step.vf h5{margin-bottom:3px}
.step.vf .term{margin-top:4px}.step.vf .exp{margin-top:3px}
.step.vf .exp b{font-weight:650}
.rem .term{margin-top:9px}
.refs{break-inside:avoid;display:flex;flex-wrap:wrap;gap:4px 14px;align-items:baseline;margin-top:9px;padding-top:8px;border-top:1px solid var(--limeline)}
.refs .eb{color:var(--olive);font-weight:600}.refs .mono{font-size:8.4px;color:#27300f;overflow-wrap:anywhere}
.tic-body > .blk:last-child,.tic-body > .rem:last-child{margin-bottom:0}
.tic-body > .rem + .blk{margin-top:11px}
"""

_DELTA = """
.dh{padding-bottom:9mm}
.dh .band-top{margin-bottom:22px}
.dh-t{display:grid;grid-template-columns:1fr auto;gap:24px;align-items:end}
.dh h1{font:800 50px/.95 var(--sans);letter-spacing:-.05em;color:#fff;margin:14px 0 12px -2px}
.dh-o{font:600 15px/1.25 var(--sans);letter-spacing:-.02em;color:#fff;overflow-wrap:anywhere}.dh-o span{color:var(--dmuted);font-weight:400}
.dh-m{margin:0;display:grid;min-width:210px;max-width:250px;border-top:1px solid var(--dline)}
.dh-m div{display:grid;grid-template-columns:92px 1fr;gap:8px;padding:6px 0;border-bottom:1px solid var(--dline);align-items:baseline}
.dh-m dt{font:500 7.6px/1.2 var(--mono);letter-spacing:.09em;text-transform:uppercase;color:var(--dmuted)}
.dh-m dd{margin:0;font:500 10px/1.3 var(--sans);color:#fff;overflow-wrap:anywhere}
.dh-hero{display:grid;grid-template-columns:auto auto auto minmax(0,1fr);gap:22px;align-items:end;margin-top:24px;padding:20px 22px;border:1px solid var(--dline);border-radius:8px;background:var(--ink2)}
.dh-n .eb{color:var(--dmuted);display:block}
.dh-n b{display:block;font:800 112px/.84 var(--sans);letter-spacing:-.06em;color:#fff;margin-top:12px}
.dh-n b.was{color:#77777f}
.dh-n.wide b{font-size:76px}
.dh-ar{margin-bottom:26px}
.dh-net{justify-self:stretch;min-width:0;padding-left:6px;display:flex;flex-direction:column;gap:10px}
.net{background:var(--lime);color:var(--ink);border-radius:6px;padding:10px 13px;display:flex;align-items:center;gap:10px}
.net b{font:800 44px/.9 var(--sans);letter-spacing:-.05em}
.net span{font:600 8px/1.35 var(--mono);letter-spacing:.08em;text-transform:uppercase}
.dh-net p{font-size:10px;line-height:1.45;color:#cdcdc7}
.wf{margin-top:20px}
.wf-h{display:flex;justify-content:space-between;align-items:baseline;gap:14px;margin-bottom:8px}
.wf-h h3{font:650 13px/1.2 var(--sans);letter-spacing:-.015em;color:#fff}
.wf-k{display:flex;flex-wrap:wrap;justify-content:flex-end;gap:4px 14px;font:500 7.6px/1 var(--mono);letter-spacing:.07em;text-transform:uppercase;color:var(--dmuted)}
.wf-k span{display:flex;align-items:center;gap:5px}.wf-k i{width:9px;height:9px;border-radius:2px}
.wf-r{display:grid;grid-template-columns:168px 1fr;align-items:stretch}
.wf-l{display:flex;flex-direction:column;justify-content:center;padding:4px 12px 4px 0;font:500 10.4px/1.2 var(--sans);color:#e9e9e4;min-height:26px}
.wf-l small{font:400 7.6px/1.2 var(--mono);color:var(--dmuted);margin-top:2px}
.wf-r.tt .wf-l{font-weight:700;color:#fff;min-height:34px}
.wf-p{position:relative;margin-right:58px;background-image:linear-gradient(90deg,#2a2a2f 1px,transparent 1px);background-size:20% 100%;border-right:1px solid #2a2a2f}
.wf-p > i{position:absolute;top:50%;height:14px;margin-top:-7px;min-width:3px}
.wf-r.tt .wf-p > i{background:var(--total);border-radius:0 4px 4px 0;height:18px;margin-top:-9px}
.wf-r.up .wf-p > i{background:var(--added);border-radius:0 4px 4px 0}
.wf-r.dn .wf-p > i{background:var(--removed);border-radius:4px 0 0 4px}
.wf-p > s{position:absolute;top:50%;height:100%;width:1px;background:#6a6a72;text-decoration:none}
.wf-v{position:absolute;top:50%;transform:translateY(-50%);padding-left:9px;white-space:nowrap;display:flex;align-items:baseline;gap:7px}
.wf-v b{font:700 11.5px/1 var(--mono);color:#fff}.wf-v em{font:400 8.6px/1 var(--mono);font-style:normal;color:var(--dmuted)}
.wf-r.tt .wf-v b{font:800 17px/1 var(--sans);letter-spacing:-.04em}
.wf-r.ax .wf-p{background:none;border:0;height:16px}.wf-r.ax .wf-l{min-height:0;padding:0}
.wf-r.ax u{position:absolute;top:5px;transform:translateX(-50%);font:400 7.6px/1 var(--mono);color:var(--dmuted);text-decoration:none}
.gt{grid-template-columns:repeat(4,1fr);gap:8px}
.g{padding:13px 13px 14px}
.g-t{display:flex;align-items:center;gap:7px}
.g-i{width:19px;height:19px;border-radius:4px;background:var(--ink);display:inline-flex;align-items:center;justify-content:center;flex:none}
.g > b{display:block;font:800 34px/1 var(--sans);letter-spacing:-.05em;margin-top:12px}
.g-l{display:block;font:600 10.6px/1.25 var(--sans);margin-top:3px}
.g.none{background:#fbfbf8}
.dl{margin-bottom:20px}
.dl-h{display:flex;align-items:center;gap:8px;margin-bottom:7px;break-after:avoid}
.dl-h h3{font:700 14.5px/1.1 var(--sans);letter-spacing:-.025em}
.dl-c{font:600 9.6px/1 var(--mono);background:var(--ink);color:#fff;border-radius:99px;padding:3.5px 7px}
.dt td{vertical-align:middle;padding-top:9px;padding-bottom:9px}
.dt .t{font-size:10.6px}
.dt .hst{font:400 8.8px/1.35 var(--mono);color:var(--text2);overflow-wrap:anywhere}
.dt{table-layout:fixed}.dt th:nth-child(1){width:62px}.dt th:nth-child(2){width:96px}.dt th:nth-child(4){width:150px}.dt th:nth-child(5){width:42px}.dt th:nth-child(6){width:104px}
"""

_CLOSURE = """
.lh{padding:14mm 14mm 0;display:block}
.lh-r{display:flex;justify-content:space-between;align-items:center;gap:20px;padding-bottom:14mm}
.lh .brand{font-size:21px;gap:11px}
.lh-t{text-align:right}.lh-t b{display:block;font:700 15px/1.2 var(--sans);letter-spacing:-.02em;color:#fff;margin-top:8px}
.lh-s{height:5px;background:linear-gradient(90deg,var(--lime) 0,var(--lime) 132px,transparent 132px);margin:0 -14mm}
.lt{display:grid;grid-template-columns:136px 1fr;gap:0 34px;padding-top:10mm}
.rail{border-top:2px solid var(--ink);padding-top:2px;align-self:start}
.rail div{padding:11px 0;border-bottom:1px solid var(--line)}
.rail b{display:block;font:600 10.2px/1.35 var(--sans);margin-top:3px;overflow-wrap:anywhere}
.letter{font-size:12.8px;line-height:1.7;color:#1b1b19;min-width:0}
.to{font:600 13px/1.4 var(--sans);letter-spacing:-.01em;overflow-wrap:anywhere}
.to span{display:block;font-weight:400;color:var(--text2);font-size:11.5px}
.date{font:500 9.5px/1 var(--mono);color:var(--muted);letter-spacing:.04em;margin-bottom:30px;padding-top:4px}
.subj{font:700 24px/1.16 var(--sans);letter-spacing:-.035em;margin:38px 0 26px;padding-top:24px;border-top:1px solid var(--line);overflow-wrap:anywhere}
.letter p{margin:0 0 16px}
.sumstrip{display:grid;grid-template-columns:1fr 1.25fr 1.1fr .8fr;border:1px solid var(--line);border-radius:6px;background:#fff;margin:32px 0 8px;break-inside:avoid}
.sumstrip div{padding:15px 16px;border-left:1px solid var(--line2);min-width:0}.sumstrip div:first-child{border-left:0;background:var(--ink);color:#fff;border-radius:5px 0 0 5px}
.sumstrip b{display:block;font:800 42px/1 var(--sans);letter-spacing:-.05em}
.sumstrip span{display:flex;align-items:center;gap:6px;font:600 10.2px/1.25 var(--sans);margin-top:6px}
.sumstrip div:first-child b{color:var(--lime)}
.cbar{display:flex;gap:2px;height:8px;margin-bottom:40px}.cbar i{border-radius:4px}
.sign{margin-top:26px;break-inside:avoid}
.sign .rg{margin-bottom:18px}
.sig{display:flex;align-items:center;gap:12px}
.sig b{display:block;font:700 15px/1.2 var(--sans);letter-spacing:-.02em}
.sig span{display:block;font-size:10.5px;color:var(--text2)}
.sigs{display:flex;flex-wrap:wrap;gap:22px 36px}
.sig-p{min-width:150px;max-width:230px}
.sig-line{display:block;height:44px;border-bottom:1px solid var(--line);margin-bottom:7px}
.sig-p b{display:block;font:700 13px/1.25 var(--sans);letter-spacing:-.015em}
.sig-p span{display:block;font-size:10px;line-height:1.35;color:var(--text2)}
.sig-c{font-size:9.4px;line-height:1.4;color:var(--muted);margin:14px 0 0}
"""
