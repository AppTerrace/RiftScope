"""Where in a page a probe value came back, and what of it survived.

The reflection check sends one benign value per parameter: a random marker
followed by the characters that end a context — ``'``, ``"``, ``<`` and ``>``.
Whether the echo is dangerous depends on *where* it lands:

  - in the text of the page, only a raw ``<`` matters;
  - inside a quoted attribute, the quote that closes it — the page may encode
    ``<`` perfectly and still be open;
  - inside a ``<script>`` block, the quote of the string it sits in, or a raw
    ``<`` (``</script>`` ends the block whatever the JavaScript says).

Nothing here sends anything, and no script is ever injected: it reads a body
already received. It flags; a person confirms.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# What follows the marker in the probe, in this order.
SPECIALS = "'\"<x>"
# How far past the marker its closing half may be (encoded forms are longer).
_TAIL = 80
MAX_OCCURRENCES = 20


def closing(marker: str) -> str:
    """What ends the probe. The characters between the marker and this are the
    probe's own, however the application rewrote them — and not the quote or
    the ``>`` the page itself put after the value."""
    return marker[::-1]


def probe(marker: str) -> str:
    """The value sent: the marker, the characters that end a context, and the
    closing half. No script, no tag that does anything."""
    return f"{marker}{SPECIALS}{closing(marker)}"


# How an application writes each character when it does encode it.
_ENCODED: dict[str, tuple[str, ...]] = {
    "'": ("&#39;", "&#x27;", "&#039;", "&apos;", "%27", "\\u0027", "\\x27"),
    '"': ("&quot;", "&#34;", "&#x22;", "&#034;", "%22", "\\u0022", "\\x22"),
    "<": ("&lt;", "&#60;", "&#x3c;", "&#060;", "%3c", "\\u003c", "\\x3c"),
    ">": ("&gt;", "&#62;", "&#x3e;", "&#062;", "%3e", "\\u003e", "\\x3e"),
}
# Elements whose content is text, never markup: a tag written there is shown,
# not parsed — until the element is closed, which takes a raw "<".
_TEXT_ELEMENTS = ("textarea", "title", "style", "xmp", "noscript")
_TAG_OPEN = re.compile(r"<([a-zA-Z][a-zA-Z0-9-]*)")


@dataclass(frozen=True)
class Reflection:
    """One place the marker came back."""

    # "html", "attribute", "tag", "script", "comment" or "text-element".
    context: str
    # The quote the value sits in (an attribute's, a script string's), or "".
    quote: str
    # Which of ' " < > came back as themselves, in probe order.
    raw: str

    @property
    def breaks_out(self) -> bool:
        """Whether the characters that survived are the ones that end this
        context — that is, whether markup or script of the sender's choosing
        would be parsed here."""
        if self.context == "html":
            return "<" in self.raw
        if self.context in ("comment", "text-element"):
            # Leaving it takes "-->" or a closing tag; either needs these.
            return "<" in self.raw and ">" in self.raw
        if self.context == "attribute":
            return bool(self.quote) and self.quote in self.raw
        if self.context == "tag":
            # An unquoted attribute value, or loose in the tag: ">" ends the tag.
            return ">" in self.raw
        if self.context == "script":
            if "<" in self.raw:
                return True  # "</script>" closes the block from anywhere
            if self.quote in ("'", '"'):
                return self.quote in self.raw
            # Not in a string at all: it is already code. A template literal
            # (`…`) is left by "${", which the probe does not carry.
            return self.quote == "" and bool(self.raw)
        return False

    def describe(self) -> str:
        where = {
            "html": "in the text of the page",
            "attribute": f"inside an attribute value quoted with {self.quote}",
            "tag": "inside a tag, outside any quoted value",
            "script": (
                f"inside a <script> block, in a string quoted with {self.quote}"
                if self.quote
                else "inside a <script> block, outside any string"
            ),
            "comment": "inside an HTML comment",
            "text-element": "inside an element whose content is plain text",
        }[self.context]
        came_back = " ".join(self.raw) if self.raw else "none of ' \" < >"
        return f"{where}; came back unencoded: {came_back}"


def _survivors(tail: str, in_script: bool) -> str:
    """Which of the probe's special characters, in what the application made
    of them (``tail``: the text between the probe's two halves), are there as
    themselves.

    A backslash in front of a quote is JavaScript's escape: it keeps the value
    inside a script string, and does nothing at all in HTML, where ``\\"`` still
    ends the attribute."""
    raw = ""
    pos = 0
    low = tail.lower()
    for ch in SPECIALS:
        if ch == "x":
            if low.startswith("x", pos):
                pos += 1
            continue
        if tail.startswith(ch, pos):
            raw += ch
            pos += 1
            continue
        if tail.startswith("\\" + ch, pos):
            if not in_script:
                raw += ch
            pos += 2
            continue
        for form in _ENCODED[ch]:
            if low.startswith(form, pos):
                pos += len(form)
                break
        # Neither raw nor encoded: the application dropped the character.
    return raw


def _open_quote(text: str, quotes: str, escapes: bool) -> str:
    """The quote character left open at the end of ``text`` ("" when none)."""
    open_q = ""
    i = 0
    while i < len(text):
        c = text[i]
        if escapes and c == "\\":
            i += 2
            continue
        if open_q:
            if c == open_q:
                open_q = ""
        elif c in quotes:
            open_q = c
        i += 1
    return open_q


def _context(body: str, idx: int) -> tuple[str, str]:
    """(context, quote) of the position ``idx`` in ``body``."""
    head = body[:idx]
    low = head.lower()

    comment = low.rfind("<!--")
    if comment != -1 and low.find("-->", comment + 4) == -1:
        return "comment", ""

    script = low.rfind("<script")
    if script != -1 and low.find("</script", script) == -1:
        opened = head.find(">", script)
        if opened != -1:
            # In the script's text. Only the current line decides the string
            # state: JavaScript strings do not run over a line end.
            line = head[max(opened + 1, head.rfind("\n") + 1) :]
            return "script", _open_quote(line, "'\"`", escapes=True)
        # Still inside the <script …> tag itself: an attribute of it.

    lt, gt = head.rfind("<"), head.rfind(">")
    if lt > gt:
        quote = _open_quote(head[lt:], "'\"", escapes=False)
        return ("attribute", quote) if quote else ("tag", "")

    # In text. Is that text markup, or one of the elements that hold only text?
    for name in _TEXT_ELEMENTS:
        opened = low.rfind(f"<{name}")
        if opened != -1 and low.find(f"</{name}", opened) == -1:
            m = _TAG_OPEN.match(head, opened)
            if m is not None and m.group(1).lower() == name:
                return "text-element", ""
    return "html", ""


def find(body: str, marker: str) -> list[Reflection]:
    """Every place ``marker`` appears in ``body`` (the first MAX_OCCURRENCES),
    without repeats."""
    out: list[Reflection] = []
    start = 0
    for _ in range(MAX_OCCURRENCES):
        idx = body.find(marker, start)
        if idx == -1:
            break
        start = idx + len(marker)
        context, quote = _context(body, idx)
        # Only what lies between the probe's two halves is the probe's. An
        # echo cut short before the closing half shows no character of ours.
        end = body.find(closing(marker), start, start + _TAIL)
        tail = body[start:end] if end != -1 else ""
        found = Reflection(context, quote, _survivors(tail, context == "script"))
        if found not in out:
            out.append(found)
    return out


def worst(reflections: list[Reflection]) -> Reflection | None:
    """The reflection to report: one that leaves its context, the script and
    attribute ones first (they are the ones output encoding of ``<`` misses)."""
    order = {"script": 0, "attribute": 1, "tag": 2, "html": 3, "text-element": 4, "comment": 5}
    breaking = [r for r in reflections if r.breaks_out]
    return min(breaking, key=lambda r: order[r.context]) if breaking else None


# ── Database errors ──────────────────────────────────────────────────────────

# What a database driver says when a quote in a parameter reaches the query
# text. Specific on purpose: "SQL" alone is on half the web's pages.
_DB_ERRORS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern))
    for name, pattern in (
        ("MySQL", r"You have an error in your SQL syntax"),
        ("MySQL", r"Warning: mysqli?_"),
        ("MySQL", r"com\.mysql\.(?:cj\.)?jdbc"),
        ("MySQL", r"MySqlException|MySQLSyntaxErrorException"),
        ("PostgreSQL", r"syntax error at or near \""),
        ("PostgreSQL", r"unterminated quoted string at or near"),
        ("PostgreSQL", r"org\.postgresql\.util\.PSQLException"),
        ("PostgreSQL", r"Warning: pg_(?:query|exec)"),
        ("PostgreSQL", r"psycopg2?\.errors\.\w+|PG::SyntaxError"),
        ("Microsoft SQL Server", r"Unclosed quotation mark after the character string"),
        ("Microsoft SQL Server", r"Incorrect syntax near "),
        ("Microsoft SQL Server", r"System\.Data\.SqlClient\.SqlException"),
        ("Microsoft SQL Server", r"Microsoft OLE DB Provider for (?:SQL Server|ODBC Drivers)"),
        ("Microsoft SQL Server", r"\[ODBC SQL Server Driver\]"),
        ("Oracle", r"ORA-(?:00933|00936|00921|01756|00907|00923)\b"),
        ("Oracle", r"quoted string not properly terminated"),
        ("SQLite", r"SQLite3::SQLException|sqlite3\.OperationalError"),
        ("SQLite", r"SQLITE_ERROR|SQLiteException"),
        ("SQLite", r"unrecognized token: \""),
        ("SQLite", r"near \"[^\"\n]{0,40}\": syntax error"),
        ("a database", r"SQLSTATE\[\w{5}\]"),
        ("a database", r"java\.sql\.SQLSyntaxErrorException"),
        ("a database", r"\bSQL syntax\b.{0,40}\berror\b|\berror\b.{0,40}\bSQL syntax\b"),
    )
)


def database_error(body: str) -> tuple[str, str] | None:
    """(the database it names, the line that says so) when ``body`` carries a
    database driver's syntax error, else None."""
    for name, pattern in _DB_ERRORS:
        m = pattern.search(body)
        if m is not None:
            line_start = body.rfind("\n", 0, m.start()) + 1
            line_end = body.find("\n", m.end())
            line = body[max(line_start, m.start() - 80) : line_end if line_end != -1 else m.end()]
            return name, line.strip()[:240]
    return None
