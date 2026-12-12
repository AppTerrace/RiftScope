"""The "Signal" report theme: one set of colours for the PDF, Word and Excel
renderers, so a severity or a status looks the same wherever it is printed.

Near-black ink and warm paper with the product's lime as the signal colour.
Lime is a fill, never text on a light background (use ``OLIVE`` for that).

Both data palettes were checked with the data-viz palette validator on the
light surface:
  * severity is ordinal: one ember ramp whose lightness falls monotonically, so
    it still reads in greyscale print with Critical darkest; it is always shown
    with its label;
  * remediation status is categorical, in a fixed order, and always labelled.
"""

from __future__ import annotations

import math

INK = "#0c0c0d"  # covers, bands, table headers
INK_2 = "#151517"
INK_3 = "#1e1e22"
DARK_LINE = "#2c2c31"
DARK_TEXT = "#ededea"
DARK_MUTED = "#a1a19a"
PAPER = "#f6f6f3"  # page background
CARD = "#ffffff"
LINE = "#d8d8d0"
LINE_2 = "#e9e9e3"
TEXT = "#0c0c0d"
TEXT_2 = "#3a3a35"
MUTED = "#6a6a63"
LIME = "#c2ef4e"
OLIVE = "#3f5f00"  # the accent when it has to be text on a light surface
LIME_SOFT = "#f1f9d6"  # remediation panels
LIME_LINE = "#cde386"

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
# severity -> (fill, text colour that is readable on that fill)
SEVERITY: dict[str, tuple[str, str]] = {
    "critical": ("#790014", "#ffffff"),
    "high": ("#bb0a10", "#ffffff"),
    "medium": ("#d95f19", "#160800"),
    "low": ("#e28e3a", "#160800"),
    "info": ("#c4b4a8", "#160800"),
}
SEV_COLOR = {sev: fill for sev, (fill, _) in SEVERITY.items()}

STATUS_ORDER = ["open", "in_remediation", "resolved", "risk_accepted", "false_positive"]
# status group -> (fill, text on that fill, light tint for a table cell)
STATUS: dict[str, tuple[str, str, str]] = {
    "open": ("#3b6fe0", "#ffffff", "#e4ebfb"),
    "in_remediation": ("#0fa3a3", "#04201f", "#d9f1f1"),
    "resolved": ("#5a9a00", "#0f1c00", "#e6f0d4"),
    "risk_accepted": ("#8a56e2", "#ffffff", "#ece3fa"),
    "false_positive": ("#d9619a", "#26000f", "#f9e4ee"),
}
STATUS_COLOR = {group: fill for group, (fill, _, _) in STATUS.items()}

# Finding status -> the remediation group it is charted and coloured under.
STATUS_GROUP_OF = {
    "open": "open",
    "confirmed": "open",
    "reopened": "open",
    "assigned": "in_remediation",
    "in_progress": "in_remediation",
    "fix_claimed": "in_remediation",
    "retest": "in_remediation",
    "closed": "resolved",
    "remediated": "resolved",
    "risk_accepted": "risk_accepted",
    "false_positive": "false_positive",
}

# Priority badge -> (fill, text); P1 is the brand pair, stepping down to plain.
PRIORITY: dict[str, tuple[str, str]] = {
    "p1": (INK, LIME),
    "p2": ("#3b3b40", "#ffffff"),
    "p3": ("#e4e4dd", INK),
    "p4": (CARD, TEXT_2),
}

# Delta chart, drawn on the dark band: what entered the open set, what left it.
# The coverage matrix (app/methodology.py): one colour a status — a finding
# takes the High severity's, what was tested the accent's, the rest are greys.
METHOD_STATUS: dict[str, str] = {
    "finding": "#e5484d",
    "tested": OLIVE,
    "by_hand": OLIVE,
    "partly": "#b98900",
    "incomplete": "#b98900",
    "not_tested": MUTED,
    "person": MUTED,
    "not_applicable": LINE,
}

# The cryptographic inventory (app/crypto_inventory.py): what NIST IR 8547
# says of an algorithm, always printed with its words. Not a severity: no
# ember, no red. What the tables give dates for is amber, what lies below
# their rows a darker amber, the post-quantum the accent; the rest are greys.
CRYPTO_STATUS: dict[str, str] = {
    "quantum_vulnerable": "#b98900",
    "below_table": "#7a5c00",
    "post_quantum": OLIVE,
    "hybrid": "#5a9a00",
    "combined_unlisted": MUTED,
    "not_listed": MUTED,
    "not_recognised": LINE,
}

DELTA_ADDED = "#ff7a45"
DELTA_REMOVED = LIME
DELTA_TOTAL = "#ededea"


def _oklch_hex(lightness: float, chroma: float, hue: float) -> str:
    a = chroma * math.cos(math.radians(hue))
    b = chroma * math.sin(math.radians(hue))
    l_ = (lightness + 0.3963377774 * a + 0.2158037573 * b) ** 3
    m_ = (lightness - 0.1055613458 * a - 0.0638541728 * b) ** 3
    s_ = (lightness - 0.0894841775 * a - 1.291485548 * b) ** 3

    def channel(x: float) -> str:
        x = max(0.0, min(1.0, x))
        x = 12.92 * x if x <= 0.0031308 else 1.055 * x ** (1 / 2.4) - 0.055
        return f"{round(x * 255):02x}"

    return (
        "#"
        + channel(4.0767416621 * l_ - 3.3077115913 * m_ + 0.2309699292 * s_)
        + channel(-1.2684380046 * l_ + 2.6097574011 * m_ - 0.3413193965 * s_)
        + channel(-0.0041960863 * l_ - 0.7034186147 * m_ + 1.707614701 * s_)
    )


def heat(count: int, most: int) -> tuple[str, str]:
    """Fill and text colour for a risk-matrix cell: one hue (lime to olive),
    more findings = darker. An empty cell is neutral."""
    if not count:
        return "#f3f3ee", "#8a8a82"
    t = (count - 1) / (most - 1) if most > 1 else 1.0
    lightness = 0.93 - t * 0.5
    fill = _oklch_hex(lightness, 0.105 + 0.03 * math.sin(t * math.pi), 125)
    return fill, (INK if lightness > 0.62 else "#ffffff")


def hex_argb(colour: str) -> str:
    """``#rrggbb`` as the ``FFRRGGBB`` openpyxl wants."""
    return "FF" + colour.lstrip("#").upper()


def hex_plain(colour: str) -> str:
    """``#rrggbb`` as the bare ``RRGGBB`` python-docx wants."""
    return colour.lstrip("#").upper()
