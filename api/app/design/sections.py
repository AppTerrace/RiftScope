"""A design document's text, split into sections by its headings.

Code, no model: what a reader is handed is decided here, and so is what a
newer version of a document is compared by (the hash of a section's text).

A section is a heading and what follows it, up to the next heading. One
that is longer than a reader should take at once is cut at a paragraph;
ones too short to be worth a call of their own are joined to the next. A
document without a heading is cut by size alone.

Parsing untrusted documents must be safe: no network, no code, and bounds
on what a file may inflate to (the Word reader's are app/specs/parsers.py's).
"""

from __future__ import annotations

import hashlib
import io
import re
import unicodedata
from dataclasses import dataclass

from app.specs.parsers import SpecParseError, _docx_to_text, clean_text

MARKDOWN, DOCX, PDF, TEXT = "markdown", "docx", "pdf", "text"

# What one reader call takes of a document, in characters (about 3,000
# tokens), and what is too little for a call of its own.
MAX_SECTION = 12_000
MIN_SECTION = 600
# What is read of one document: its first sections, and so many characters.
MAX_SECTIONS = 240
MAX_TEXT = 2_500_000
MAX_PAGES = 2_000
MAX_TITLE = 300

# Marks where a page begins in a PDF's text, on a line of its own: a
# character no document holds and no line is split at.
_PAGE = "\ue000"
_PAGE_LINE = re.compile(r"^\ue000(\d+)$")

_MD_HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.{1,300}?)\s*#*\s*$")
# "3.2 Roles and permissions", "4. Parcels" — a number, a title, no full stop.
_NUMBERED = re.compile(r"^\s*(\d{1,2}(?:\.\d{1,2}){0,3})\.?\s+([A-Z][^\n]{2,90})$")
_SENTENCE_END = re.compile(r"[.:;,!?]$")


class DesignParseError(ValueError):
    """The uploaded file could not be read as a design document."""


@dataclass(frozen=True)
class Section:
    position: int
    title: str
    page: int  # where it begins; 0 where the format has no pages
    text: str

    @property
    def sha256(self) -> str:
        return hashlib.sha256(normalized(self.text).encode()).hexdigest()


@dataclass(frozen=True)
class Split:
    sections: list[Section]
    pages: int
    # Why not all of the document is in ``sections`` ("" = all of it is).
    note: str = ""


def normalized(text: str) -> str:
    """Text as two copies of it are compared: one form of each character,
    plain quotes and dashes, no soft hyphens, runs of white space as one
    space, no case. A sentence a reader quotes is looked up in this form,
    so a line break or a curly quote of the file does not hide it."""
    text = unicodedata.normalize("NFKC", text).replace("­", "")
    text = (
        text.replace("‘", "'")
        .replace("’", "'")
        .replace("“", '"')
        .replace("”", '"')
        .replace("–", "-")
        .replace("—", "-")
        .replace("−", "-")
    )
    # A word broken over a line's end by a hyphen is one word.
    text = re.sub(r"(\w)-\s*\n\s*(\w)", r"\1\2", text)
    return re.sub(r"\s+", " ", text).strip().casefold()


def format_of(filename: str, content_type: str, data: bytes) -> str:
    name = (filename or "").lower()
    kind = (content_type or "").split(";")[0].strip().lower()
    if name.endswith(".docx") or kind.endswith("wordprocessingml.document"):
        return DOCX
    if name.endswith(".pdf") or kind == "application/pdf" or data[:5] == b"%PDF-":
        return PDF
    if name.endswith((".md", ".markdown")) or kind == "text/markdown":
        return MARKDOWN
    return TEXT


def _pdf_text(data: bytes) -> tuple[str, int]:
    from pypdf import PdfReader
    from pypdf.errors import PyPdfError

    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            raise DesignParseError("The PDF is protected by a password and cannot be read")
        total = len(reader.pages)
        parts: list[str] = []
        for number, page in enumerate(reader.pages[:MAX_PAGES], start=1):
            parts.append(f"{_PAGE}{number}\n{page.extract_text() or ''}")
    except DesignParseError:
        raise
    except (PyPdfError, ValueError, KeyError, OSError, RecursionError, AttributeError) as e:
        raise DesignParseError("The file is not a PDF that can be read") from e
    return "\n".join(parts), total


def text_of(data: bytes, fmt: str) -> tuple[str, int]:
    """(the document's text, its pages — 0 where the format has none).
    Raises DesignParseError for a file that cannot be read as what it is."""
    if fmt == PDF:
        text, pages = _pdf_text(data)
    elif fmt == DOCX:
        try:
            text, pages = _docx_to_text(data), 0
        except SpecParseError as e:
            raise DesignParseError(str(e)) from e
        except Exception as e:  # a broken archive, a part that is not XML
            raise DesignParseError("The file is not a Word document that can be read") from e
    else:
        try:
            text, pages = data.decode("utf-8-sig"), 0
        except UnicodeDecodeError as e:
            raise DesignParseError(
                "The file is not UTF-8 text; upload a PDF, a Word document, Markdown or text"
            ) from e
    if fmt != PDF:
        text = text.replace(_PAGE, "")
    return clean_text(text), pages


def _heading(line: str, fmt: str) -> str:
    """The title a line is, as a heading ("" = it is none)."""
    md = _MD_HEADING.match(line)
    if md:
        return md.group(1).strip()
    if fmt == MARKDOWN:
        return ""
    stripped = line.strip()
    numbered = _NUMBERED.match(stripped)
    if numbered and not _SENTENCE_END.search(stripped):
        return stripped
    # A short line all in capitals: "ROLES AND PERMISSIONS".
    letters = [c for c in stripped if c.isalpha()]
    if (
        6 <= len(stripped) <= 80
        and len(letters) >= 5
        and all(c.isupper() for c in letters)
        and not _SENTENCE_END.search(stripped)
        and "|" not in stripped
    ):
        return stripped
    return ""


def _cut(text: str, limit: int) -> list[str]:
    """``text`` in pieces of ``limit`` characters at most, cut where a
    paragraph ends, else where a line ends, else where it must."""
    pieces: list[str] = []
    rest = text
    while len(rest) > limit:
        at = rest.rfind("\n\n", limit // 2, limit)
        if at == -1:
            at = rest.rfind("\n", limit // 2, limit)
        if at == -1:
            at = rest.rfind(" ", limit // 2, limit)
        if at == -1:
            at = limit
        pieces.append(rest[:at].strip())
        rest = rest[at:].strip()
    if rest:
        pieces.append(rest)
    return pieces


def split(text: str, fmt: str, pages: int = 0) -> Split:
    """The sections of a document's text. A document with nothing to read
    has none."""
    note = ""
    if len(text) > MAX_TEXT:
        text = text[:MAX_TEXT]
        note = f"only the first {MAX_TEXT:,} characters of the document are read"
    raw: list[tuple[str, int, list[str]]] = []  # (title, page, lines)
    title, page, begun = "", 0, 0
    lines: list[str] = []

    def close() -> None:
        if any(line.strip() for line in lines):
            raw.append((title, begun, list(lines)))

    for line in text.splitlines():
        marker = _PAGE_LINE.match(line)
        if marker:
            page = int(marker.group(1))
            if not any(part.strip() for part in lines):
                begun = page
            continue
        found = _heading(line, fmt)
        if found:
            close()
            title, begun, lines = found[:MAX_TITLE], page, []
            continue
        lines.append(line.rstrip())
    close()

    # Too long: cut. Too short: joined to the one before it, or carried
    # into the next.
    out: list[tuple[str, int, str]] = []
    carry: tuple[str, int, str] | None = None
    for name, at, body_lines in raw:
        body = "\n".join(body_lines).strip()
        if carry is not None:
            # (A heading stands on a line of its own with a gap after it: it
            # is no part of the sentence that follows.)
            body = f"{carry[2]}\n\n{name}\n\n{body}".strip() if name else f"{carry[2]}\n\n{body}"
            # Two short sections read as one keep both their titles.
            joined = " / ".join(part for part in (carry[0], name) if part)
            name, at = joined[:MAX_TITLE], carry[1]
            carry = None
        if len(body) < MIN_SECTION:
            carry = (name, at, body)
            continue
        pieces = _cut(body, MAX_SECTION)
        for n, piece in enumerate(pieces):
            label = name or "Beginning of the document"
            out.append((label if n == 0 else f"{label} (part {n + 1})"[:MAX_TITLE], at, piece))
    if carry is not None and carry[2].strip():
        if out and len(out[-1][2]) + len(carry[2]) <= MAX_SECTION:
            last = out[-1]
            tail = f"{carry[0]}\n\n{carry[2]}" if carry[0] else carry[2]
            title = " / ".join(part for part in (last[0], carry[0]) if part)[:MAX_TITLE]
            out[-1] = (title, last[1], f"{last[2]}\n\n{tail}")
        else:
            out.append((carry[0] or "Beginning of the document", carry[1], carry[2]))
    if len(out) > MAX_SECTIONS:
        left = len(out) - MAX_SECTIONS
        out = out[:MAX_SECTIONS]
        said = f"only the first {MAX_SECTIONS} sections are read ({left} more are not)"
        note = f"{note}; {said}" if note else said
    return Split(
        [Section(i, name, at, body) for i, (name, at, body) in enumerate(out)], pages, note
    )


def read(data: bytes, filename: str, content_type: str) -> tuple[str, Split]:
    """(the format, the sections) of an uploaded document."""
    fmt = format_of(filename, content_type, data)
    text, pages = text_of(data, fmt)
    return fmt, split(text, fmt, pages)
