"""Where in a page a probe value came back, and what of it survived.

The reflection check sends one benign value per parameter: a random marker
followed by the characters that end a context — ``'``, ``"``, ``<`` and ``>``.
Whether the echo is dangerous depends on *where* it lands:

  - in the text of the page, only a raw ``<`` matters;
  - inside a quoted attribute, the quote that closes it — the page may encode
    ``<`` perfectly and still be open;
  - inside a ``<script>`` block, the quote of the string it sits in, or a raw
    ``<`` (``</script>`` ends the block whatever the JavaScript says) — and
    outside any string it is already code, whatever was encoded;
  - as the value of an event handler (``onclick="go('…')"``) it is script too,
    read after the browser has decoded the character references in it;
  - at the start of ``href``, ``action`` or a frame's ``src`` it is the address
    the browser follows, and the sender chooses its scheme;
  - as an attribute value with no quotes around it, a space is enough to add
    an attribute.

Nothing here sends anything, and no script is ever injected: it reads a body
already received. It flags; a person confirms.
"""

from __future__ import annotations

import html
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


# Attributes whose value the browser follows as an address when it begins the
# value: a "javascript:" address there runs as script. ``src`` and ``data``
# only on the elements that load a document or a script.
_ADDRESS_ATTRS = frozenset({"href", "action", "formaction", "xlink:href"})
_ADDRESS_SRC_TAGS = frozenset({"script", "iframe", "frame", "embed"})


@dataclass(frozen=True)
class Reflection:
    """One place the marker came back."""

    # "html", "attribute", "tag", "script", "comment" or "text-element".
    context: str
    # The quote the value sits in (an attribute's, a script string's), or "".
    quote: str
    # Which of ' " < > came back as themselves, in probe order.
    raw: str
    # Inside a tag: the element, and the attribute the value belongs to (""
    # when it is loose in the tag). With context "tag" and an attribute, the
    # value is that attribute's and has no quotes around it.
    tag: str = ""
    attr: str = ""
    # The attribute's value begins with the marker: the sender decides how the
    # value starts.
    leads: bool = False
    # Which of them came back as HTML character references (&#39; &quot; …).
    # Harmless in the text of a page; in an event handler the browser decodes
    # them before it runs the value as script.
    entities: str = ""
    # Which came back behind a backslash: escaped for a script string.
    escaped: str = ""
    # Which came back percent-encoded: the value was written as part of a URL.
    percent: str = ""
    # In an event handler: the quote of the script string the value sits in.
    js_quote: str = ""
    # Script (a block's, or an event handler's) outside any string or comment.
    bare: bool = False

    @property
    def handler(self) -> bool:
        """The value of an event-handler attribute: script, not text."""
        return self.context in ("attribute", "tag") and self.attr.startswith("on")

    @property
    def address(self) -> bool:
        """The start of an address the browser follows or loads as a document
        or script."""
        if not self.leads or self.context not in ("attribute", "tag"):
            return False
        return (
            self.attr in _ADDRESS_ATTRS
            or (self.attr == "src" and self.tag in _ADDRESS_SRC_TAGS)
            or (self.attr == "data" and self.tag == "object")
        )

    def _leaves_script(self, quote: str, survived: str) -> bool:
        if quote in ("'", '"'):
            return quote in survived
        # Not in a string at all: it is already code, and needs no quote to be.
        # A template literal (`…`) is left by "${", which the probe does not carry.
        return quote == "" and (self.bare or bool(survived))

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
            if self.quote and self.quote in self.raw:
                return True
            if self.handler:
                # What the handler's script sees: the characters as sent, and
                # those the browser makes of the references — but not the
                # ones a backslash keeps inside the string.
                seen = "".join(c for c in self.raw if c not in self.escaped) + self.entities
                return self._leaves_script(self.js_quote, seen)
            return self.address
        if self.context == "tag":
            # Loose in the tag, ">" ends the tag. As a value with no quotes
            # around it, it ends at the first space, which HTML encoding does
            # not touch: what follows is a new attribute. (URL encoding does
            # touch it: a value whose quote came back as %22 is left alone.)
            return ">" in self.raw or (bool(self.attr) and '"' not in self.percent)
        if self.context == "script":
            if "<" in self.raw:
                return True  # "</script>" closes the block from anywhere
            return self._leaves_script(self.quote, self.raw)
        return False

    def describe(self) -> str:
        where = {
            "html": "in the text of the page",
            "attribute": f"inside an attribute value quoted with {self.quote}",
            "tag": (
                f"inside a tag, as the value of {self.attr} with no quotes around it"
                if self.attr
                else "inside a tag, outside any quoted value"
            ),
            "script": (
                f"inside a <script> block, in a string quoted with {self.quote}"
                if self.quote
                else "inside a <script> block, outside any string"
            ),
            "comment": "inside an HTML comment",
            "text-element": "inside an element whose content is plain text",
        }[self.context]
        if self.context == "attribute" and self.handler:
            where += f" (the {self.attr} event handler, which the browser runs as script"
            where += (
                f": in a string quoted with {self.js_quote})"
                if self.js_quote
                else ": outside any string)"
            )
        elif self.address:
            where += f" (the start of {self.attr}, which the browser follows as an address)"
        came_back = " ".join(self.raw) if self.raw else "none of ' \" < >"
        if self.handler and self.entities:
            came_back += (
                "; as character references, which the browser decodes before it runs the "
                "handler: " + " ".join(self.entities)
            )
        return f"{where}; came back unencoded: {came_back}"


def _survivors(tail: str, in_script: bool, whole: bool = True) -> tuple[str, str, str, str]:
    """What the application made of the probe's special characters, read from
    ``tail`` (the text after the marker): (those that are there as themselves,
    those written as HTML character references, those behind a backslash,
    those percent-encoded).

    A backslash in front of a quote is JavaScript's escape: it keeps the value
    inside a script string, and does nothing at all in HTML, where ``\\"`` still
    ends the attribute — so outside a script it counts as the character itself.

    ``whole`` says the probe's closing half was found, so ``tail`` is the
    probe's own text and a character missing from it was dropped. Without it
    the echo was cut short somewhere: the characters count only while they
    follow the marker one after the other, as sent — the first that is not
    there ends the reading, or the page's own quote after a shortened value
    would be taken for ours."""
    raw = entities = escaped = percent = ""
    pos = 0
    low = tail.lower()
    for ch in SPECIALS:
        if ch == "x":
            if low.startswith("x", pos):
                pos += 1
            elif not whole:
                break
            continue
        if tail.startswith(ch, pos):
            raw += ch
            pos += 1
            continue
        if tail.startswith("\\" + ch, pos):
            escaped += ch
            if not in_script:
                raw += ch
            pos += 2
            continue
        for form in _ENCODED[ch]:
            if low.startswith(form, pos):
                pos += len(form)
                if form.startswith("&"):
                    entities += ch
                elif form.startswith("%"):
                    percent += ch
                break
        else:
            # Neither raw nor encoded: the application dropped the character
            # (or, in an echo cut short, this is where it was cut).
            if not whole:
                break
    return raw, entities, escaped, percent


# Elements whose content is not markup: a "<" there starts nothing until the
# element's own closing tag.
_RAW_TEXT = frozenset(_TEXT_ELEMENTS) | {"script"}
_TAG_START = re.compile(r"</?([a-zA-Z][a-zA-Z0-9-]*)")
_BETWEEN_ATTRS = re.compile(r"[\s/]*")
_SPACES = re.compile(r"\s*")
# An attribute's name runs to a space, "/", ">" or "="; a value with no quotes
# around it to a space or ">" — a quote inside either is one more character.
_ATTR_NAME = re.compile(r"[^\s/>=]+")
_UNQUOTED_VALUE = re.compile(r"[^\s>]*")
_JS_QUOTES = "'\"`"
# Tags and attributes read in one body before the reading stops.
MAX_MARKUP_STEPS = 250_000


@dataclass(frozen=True)
class _Place:
    """Where one position of a page lies."""

    context: str
    quote: str = ""
    since: int = 0  # where that context (an attribute's value, a block) began
    until: int = 0  # … and where it ends
    tag: str = ""
    attr: str = ""


def _contexts(body: str, positions: list[int]) -> dict[int, _Place]:
    """Where each of ``positions`` lies, read the way a browser splits a page:
    text, tags with their attributes and values, comments, and the elements
    whose content is not markup.

    One pass from the top, because nothing shorter is right: a ">" inside an
    attribute value does not end its tag, a quote inside a value that has no
    quotes around it opens nothing, a "<" followed by a space starts no tag,
    and "<!--" inside a script is script."""
    out: dict[int, _Place] = {}
    pending = sorted(positions)
    done = 0
    n = len(body)
    low = body.lower()

    def assign(upto: int, place: _Place) -> None:
        nonlocal done
        while done < len(pending) and pending[done] < upto:
            out[pending[done]] = place
            done += 1

    i = 0
    steps = 0
    while i < n and done < len(pending):
        # A page is not made of this many tags; a body that is, is read no
        # further (what lies beyond is taken for text).
        steps += 1
        if steps > MAX_MARKUP_STEPS:
            break
        lt = body.find("<", i)
        if lt == -1:
            break
        assign(lt, _Place("html", since=i, until=lt))
        if body.startswith("<!--", lt):
            end = body.find("-->", lt + 4)
            i = n if end == -1 else end + 3
            assign(i, _Place("comment", since=lt, until=i))
            continue
        m = _TAG_START.match(body, lt)
        if m is None:
            i = lt + 1  # "a < b": text
            continue
        name = m.group(1).lower()
        loose = _Place("tag", since=lt, tag=name)
        j = m.end()
        while j < n:
            steps += 1
            if steps > MAX_MARKUP_STEPS:
                break
            j = _BETWEEN_ATTRS.match(body, j).end()  # type: ignore[union-attr]
            if j >= n:
                break
            if body[j] == ">":
                j += 1
                break
            named = _ATTR_NAME.match(body, j)
            if named is None:  # a stray "="
                j += 1
                continue
            attr = named.group().lower()
            k = _SPACES.match(body, named.end()).end()  # type: ignore[union-attr]
            if k >= n or body[k] != "=":
                j = named.end()
                continue
            k = _SPACES.match(body, k + 1).end()  # type: ignore[union-attr]
            assign(k, loose)
            if k < n and body[k] in "\"'":
                close = body.find(body[k], k + 1)
                stop = n if close == -1 else close
                assign(stop, _Place("attribute", body[k], k + 1, stop, name, attr))
                j = n if close == -1 else close + 1
            else:
                stop = _UNQUOTED_VALUE.match(body, k).end()  # type: ignore[union-attr]
                assign(stop, _Place("tag", "", k, stop, name, attr))
                j = stop
        assign(j, loose)
        i = j
        if body[lt + 1] != "/" and name in _RAW_TEXT and i < n:
            end = low.find("</" + name, i)
            stop_at = n if end == -1 else end
            kind = "script" if name == "script" else "text-element"
            assign(stop_at, _Place(kind, since=i, until=stop_at, tag=name))
            i = stop_at
    assign(n + 1, _Place("html", since=i, until=n))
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


# How far back a script is read to tell whether a place in it is inside a
# string or a comment.
_SCRIPT_LOOKBACK = 20_000
_JS_TOKEN = re.compile(r"""\\.|['"`\n]|//|/\*|\*/""", re.DOTALL)


def _script_state(text: str) -> str:
    """What the end of ``text`` (script, read from a point outside any string)
    is inside of: a quote character for a string, "comment", or "" for plain
    code. A string in single or double quotes ends with its line at the
    latest, so one quote misread (in a regular expression) is not carried
    through the rest of the script."""
    state = ""
    for m in _JS_TOKEN.finditer(text):
        piece = m.group()
        if state == "":
            if piece in ("'", '"', "`", "//", "/*"):
                state = piece
        elif state in ("'", '"'):
            if piece in (state, "\n"):
                state = ""
        elif state == "`":
            if piece == "`":
                state = ""
        elif state == "//":
            if piece == "\n":
                state = ""
        elif piece == "*/":
            state = ""
    return "comment" if state in ("//", "/*") else state


def _script_place(before: str, after: str, cut: bool = False) -> tuple[str, bool]:
    """(the quote of the JavaScript string a value sits in, whether it is
    plain code) for a value with the script text ``before`` and ``after`` it
    (``cut``: ``before`` does not start where the script does).

    Read from both sides first: when the nearest quote before the value and
    the nearest after it, on its own line, are the same character, that is
    its string — counting from the start alone is thrown by a quote in a
    regular expression. Otherwise the script is read from the start: inside a
    string, inside a comment, or neither — code as it stands."""
    line = before[max(before.rfind("\n") + 1, len(before) - 2000) :]
    line_end = after.find("\n", 0, 2000)
    near_before = _nearest_quote(line, backwards=True)
    near_after = _nearest_quote(after[: line_end if line_end != -1 else 2000], False)
    if near_before and near_before == near_after:
        return near_before, False
    if cut:
        # Begin at a line's start, where no quoted string is open.
        before = before[before.find("\n") + 1 :] if "\n" in before else before
    state = _script_state(before)
    if state in ("'", '"', "`"):
        return state, False
    return "", state == ""


def find(body: str, marker: str) -> list[Reflection]:
    """Every place ``marker`` appears in ``body`` (the first MAX_OCCURRENCES),
    without repeats. Letter case aside: an application that lower-cases a
    search term, or shouts it back in capitals, has still written it out."""
    flags = re.IGNORECASE | re.ASCII
    starts = [
        m.start()
        for _, m in zip(
            range(MAX_OCCURRENCES), re.finditer(re.escape(marker), body, flags), strict=False
        )
    ]
    closing_re = re.compile(re.escape(closing(marker)), flags)
    contexts = _contexts(body, starts)
    out: list[Reflection] = []
    for idx in starts:
        place = contexts.get(idx) or _Place("html", until=len(body))
        start = idx + len(marker)
        # What lies between the probe's two halves is the probe's. An echo cut
        # short before the closing half shows only what directly follows the
        # marker (see _survivors).
        closed = closing_re.search(body, start, start + _TAIL)
        tail = body[start : closed.start()] if closed else body[start : start + _TAIL]
        after = closed.end() if closed else start
        raw, entities, escaped, percent = _survivors(
            tail, place.context == "script", whole=closed is not None
        )
        quote, js_quote, bare = place.quote, "", False
        in_value = place.context in ("attribute", "tag") and bool(place.attr)
        if place.context == "script":
            begin = max(place.since, idx - _SCRIPT_LOOKBACK)
            quote, bare = _script_place(
                body[begin:idx], body[after : place.until], cut=begin > place.since
            )
        elif in_value and place.attr.startswith("on"):
            # An event handler's value is script once the browser has decoded
            # the character references in it.
            js_quote, bare = _script_place(
                html.unescape(body[max(place.since, idx - 2000) : idx]),
                html.unescape(body[after : min(place.until, after + 2000)]),
            )
        found = Reflection(
            place.context,
            quote,
            raw,
            tag=place.tag if place.context in ("attribute", "tag") else "",
            attr=place.attr,
            leads=in_value and idx == place.since,
            entities=entities,
            escaped=escaped,
            percent=percent,
            js_quote=js_quote,
            bare=bare,
        )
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
        # (What SQLite says it stopped near is the text it stopped at: a quote
        # among it, where the value sent held one.)
        ("SQLite", r"near \"[^\n]{0,80}?\": syntax error"),
        ("an SQL database", r"SQLSTATE\[37000\]"),
        ("an SQL database", r"java\.sql\.SQLSyntaxErrorException"),
        ("an SQL database", r"\bSQL syntax\b.{0,40}\berror\b|\berror\b.{0,40}\bSQL syntax\b"),
    )
)


def database_error(body: str) -> tuple[str, str] | None:
    """(the database it names, the line that says so) when ``body`` carries a
    database driver's syntax error, else None. An API says it inside a JSON
    string, where the quotes a driver writes are escaped, and a page inside
    its markup, where they are character references: read without both."""
    if '\\"' in body:
        body = body.replace('\\"', '"')
    if "&quot;" in body or "&#34;" in body or "&#x22;" in body:
        # …and in a page, where they are written as character references.
        body = body.replace("&quot;", '"').replace("&#34;", '"').replace("&#x22;", '"')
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
