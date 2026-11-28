"""Results of other tools, read into what a finding holds.

A tester keeps working in Burp Suite, ZAP, Nuclei and Nessus; what those find
belongs beside what the engine found. :func:`read` takes a file one of them
wrote, tells which by what the file holds (never by its name), and returns
its results mapped to a finding's fields (:class:`~app.imports.common.Item`).
What happens to them — the host rule, the duplicate rule, the record — is the
route's (app/routers/finding_import.py).

The file is another program's output about a target's answers, so it is read
defensively: XML through :mod:`app.imports.safexml` (no entities, no external
document type, caps on size and depth), JSON by the standard parser, both
within a size and a count. A file that is not one of the known formats is
refused; nothing is guessed.
"""

from __future__ import annotations

import json
from typing import Any

from app.imports import burp, nessus, nuclei, safexml, zap
from app.imports.common import MAX_BYTES, MAX_ITEMS, ImportRefused, Item, Parsed, Refused

__all__ = [
    "MAX_BYTES",
    "MAX_ITEMS",
    "TOOLS",
    "ImportRefused",
    "Item",
    "Parsed",
    "Refused",
    "read",
]

# The tools a file may come from, with the name a person reads.
TOOLS: dict[str, str] = {
    burp.TOOL: "Burp Suite",
    zap.TOOL: "ZAP",
    nuclei.TOOL: "Nuclei",
    nessus.TOOL: "Nessus",
}

_NOT_KNOWN = (
    "The file is not one this import reads: a Burp Suite issues export (XML), "
    "a ZAP report (JSON or XML), Nuclei results (JSON lines) or a Nessus export (.nessus)"
)
_UTF8_BOM = b"\xef\xbb\xbf"


def _xml(data: bytes) -> Parsed:
    try:
        root = safexml.parse(data)
    except safexml.XmlRefused as e:
        raise ImportRefused(str(e)) from e
    if root.tag == burp.ROOT:
        return burp.parse(root)
    if root.tag == zap.ROOT:
        return zap.parse(zap.from_xml(root))
    if root.tag == nessus.ROOT:
        return nessus.parse(root)
    raise ImportRefused(_NOT_KNOWN)


def _json(data: bytes) -> Parsed:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ImportRefused("The file is not UTF-8 text") from e
    document: Any = None
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        document = None
    if zap.is_report(document):
        return zap.parse(document)
    results: list[Any] | None
    if isinstance(document, list):
        # Nuclei's ``-json-export``: the results as one array.
        results = document
    elif isinstance(document, dict):
        results = [document]  # a file of one line
    else:
        results = nuclei.lines(text)
    if results is None or not any(nuclei.is_result(r) for r in results):
        raise ImportRefused(_NOT_KNOWN)
    if len(results) > MAX_ITEMS:
        raise ImportRefused(
            f"The file holds more than {MAX_ITEMS:,} results: export fewer at a time"
        )
    return nuclei.parse(results)


def read(data: bytes) -> Parsed:
    """The results ``data`` holds, by the tool that wrote it.
    :class:`ImportRefused` for a file that is too large, is not one of the
    known formats, is not safe to read, or holds too many results."""
    if len(data) > MAX_BYTES:
        raise ImportRefused(f"The file exceeds {MAX_BYTES // (1024 * 1024)} MB")
    body = data.removeprefix(_UTF8_BOM).lstrip()
    if not body:
        raise ImportRefused("The file is empty")
    if body[:1] == b"<":
        return _xml(body)
    if body[:1] in (b"{", b"["):
        return _json(body)
    raise ImportRefused(_NOT_KNOWN)
