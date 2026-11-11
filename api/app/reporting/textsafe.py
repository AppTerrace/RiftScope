"""Make finding text safe to put in a document or a spreadsheet.

Finding titles, endpoints and evidence come from scanned targets and from
people, so they can hold anything. Two things matter to the renderers:

- Control characters (and lone surrogates) are not valid XML. openpyxl and
  python-docx raise on them, so a single odd finding would fail the report for
  the whole project. They carry no meaning in a report and are dropped.
- A spreadsheet treats a cell that starts with ``=``, ``+``, ``-``, ``@``, a
  tab or a carriage return as a formula. A finding titled ``=HYPERLINK(...)``
  must open as text.
"""

from __future__ import annotations

import re
from typing import Any

# C0 controls other than tab, newline and carriage return; lone surrogates; the
# two non-characters XML forbids.
_ILLEGAL_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")
_FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")


def clean(text: str) -> str:
    """Drop the characters an XML-based document cannot hold."""
    return _ILLEGAL_RE.sub("", text)


def scrub(value: Any) -> Any:
    """`clean` every string in a JSON-like structure (keys included)."""
    if isinstance(value, str):
        return clean(value)
    if isinstance(value, dict):
        return {(clean(k) if isinstance(k, str) else k): scrub(v) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub(v) for v in value]
    if isinstance(value, tuple):
        return tuple(scrub(v) for v in value)
    return value


def defuse_formula(text: str) -> str:
    """Prefix a would-be formula with an apostrophe so a spreadsheet shows it
    as the text it is (the OWASP CSV-injection mitigation)."""
    return "'" + text if text.startswith(_FORMULA_LEAD) else text
