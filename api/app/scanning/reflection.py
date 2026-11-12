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


# Elements whose content is not markup: a "<" there starts nothing until the
# element's own closing tag.
_RAW_TEXT = frozenset(_TEXT_ELEMENTS) | {"script"}
_TAG_START = re.compile(r"</?([a-zA-Z][a-zA-Z0-9-]*)")
_TAG_STOP = re.compile(r"[\"'>]")
_JS_QUOTES = "'\"`"


def _contexts(body: str, positions: list[int]) -> dict[int, tuple[str, str, int]]:
    """(context, quote, where that context began) for each of ``positions``,
    read the way a browser splits a page: text, tags with their quoted
    attribute values, comments, and the elements whose content is not markup.

    One pass from the top, because nothing shorter is right: a ">" inside an
    attribute value does not end its tag, a "<" followed by a space starts
    none, and "<!--" inside a script is script."""
    out: dict[int, tuple[str, str, int]] = {}
    pending = sorted(positions)
    done = 0
    n = len(body)
    low = body.lower()

    def assign(upto: int, context: str, quote: str, since: int) -> None:
        nonlocal done
        while done < len(pending) and pending[done] < upto:
            out[pending[done]] = (context, quote, since)
            done += 1

    i = 0
    while i < n and done < len(pending):
        lt = body.find("<", i)
        if lt == -1:
            break
        assign(lt, "html", "", i)
        if body.startswith("<!--", lt):
            end = body.find("-->", lt + 4)
            i = n if end == -1 else end + 3
            assign(i, "comment", "", lt)
            continue
        m = _TAG_START.match(body, lt)
        if m is None:
            i = lt + 1  # "a < b": text
            continue
        name = m.group(1).lower()
        j = m.end()
        while j < n:
            stop = _TAG_STOP.search(body, j)
            if stop is None:
                assign(n, "tag", "", lt)  # a tag that never ends
                j = n
                break
            assign(stop.start(), "tag", "", lt)
            if stop.group() == ">":
                j = stop.end()
                break
            close = body.find(stop.group(), stop.end())
            j = n if close == -1 else close + 1
            assign(n if close == -1 else close, "attribute", stop.group(), stop.end())
        i = j
        if body[lt + 1] != "/" and name in _RAW_TEXT and i < n:
            end = low.find("</" + name, i)
            stop_at = n if end == -1 else end
            assign(stop_at, "script" if name == "script" else "text-element", "", i)
            i = stop_at
    assign(n + 1, "html", "", i)
    return out


def _nearest_quote(text: str, backwards: bool) -> str:
    """The first quote character in ``text`` (the last, read ``backwards``)
    that a backslash does not escape; "" when there is none."""
    order = range(len(text) - 1, -1, -1) if backwards else range(len(text))
    for k in order:
        if text[k] in _JS_QUOTES:
            slashes = 0
            while k - slashes - 1 >= 0 and text[k - slashes - 1] == "\\":
                slashes += 1
            if slashes % 2 == 0:
                return text[k]
    return ""


def _script_quote(body: str, since: int, start: int, end: int) -> str:
    """The quote of the JavaScript string the value at ``body[start:end]``
    sits in ("" when it is in none). Read from both sides: the nearest quote
    before the value and the nearest after it, on its own line, must be the
    same character. Counting quotes from the start of the line instead is
    thrown by an apostrophe in a comment or a quote in a regular expression."""
    line_start = max(since, body.rfind("\n", 0, start) + 1, start - 2000)
    line_end = body.find("\n", end, end + 2000)
    before = _nearest_quote(body[line_start:start], backwards=True)
    after = _nearest_quote(body[end : line_end if line_end != -1 else end + 2000], False)
    if before and (before == after or not after):
        return before
    return ""


def find(body: str, marker: str) -> list[Reflection]:
    """Every place ``marker`` appears in ``body`` (the first MAX_OCCURRENCES),
    without repeats."""
    starts: list[int] = []
    at = 0
    while len(starts) < MAX_OCCURRENCES:
        idx = body.find(marker, at)
        if idx == -1:
            break
        starts.append(idx)
        at = idx + len(marker)
    contexts = _contexts(body, starts)
    out: list[Reflection] = []
    for idx in starts:
        context, quote, since = contexts.get(idx, ("html", "", 0))
        start = idx + len(marker)
        # Only what lies between the probe's two halves is the probe's. An
        # echo cut short before the closing half shows no character of ours.
        end = body.find(closing(marker), start, start + _TAIL)
        tail = body[start:end] if end != -1 else ""
        if context == "script":
            after = end + len(marker) if end != -1 else start
            quote = _script_quote(body, since, idx, after)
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

# What a database says when a quote in a parameter reached the query text: a
# *syntax* error. A driver's name is not enough — a parameterised query given
# "abc" for an integer column raises the same exception class, and so does a
# database that is down. Specific on purpose: "SQL" alone is on half the web.
_DB_ERRORS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern))
    for name, pattern in (
        ("MySQL", r"You have an error in your SQL syntax"),
        ("MySQL", r"MySQLSyntaxErrorException"),
        ("MySQL", r"SQLSTATE\[42000\][^\n]{0,80}\b1064\b"),
        ("PostgreSQL", r"syntax error at or near \""),
        ("PostgreSQL", r"unterminated quoted string at or near"),
        ("PostgreSQL", r"psycopg2?\.errors\.SyntaxError|PG::SyntaxError"),
        ("PostgreSQL", r"SQLSTATE\[42601\]"),
        ("Microsoft SQL Server", r"Unclosed quotation mark after the character string"),
        ("Microsoft SQL Server", r"Incorrect syntax near "),
        ("Oracle", r"ORA-(?:00933|00936|00921|01756|00907|00923)\b"),
        ("Oracle", r"quoted string not properly terminated"),
        ("SQLite", r"unrecognized token: \""),
        ("SQLite", r"near \"[^\"\n]{0,40}\": syntax error"),
        ("an SQL database", r"SQLSTATE\[37000\]"),
        ("an SQL database", r"java\.sql\.SQLSyntaxErrorException"),
        ("an SQL database", r"\bSQL syntax\b.{0,40}\berror\b|\berror\b.{0,40}\bSQL syntax\b"),
    )
)


def database_error(body: str) -> tuple[str, str] | None:
    """(the database it names, the line that says so) when ``body`` carries a
    database driver's syntax error, else None."""
    for name, pattern in _DB_ERRORS:
        m = pattern.search(body)
        if m is not None:
            line_start = body.rfind("\n", 0, m.start()) + 1
            line_end = body.find("\n", m.end(), m.end() + 160)
            line = body[
                max(line_start, m.start() - 80) : line_end if line_end != -1 else m.end() + 160
            ]
            return name, line.strip()[:240]
    return None
