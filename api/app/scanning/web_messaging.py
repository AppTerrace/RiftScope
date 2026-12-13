"""Web messaging, read from the scripts a page loads (OWASP WSTG v4.2,
WSTG-CLNT-11, "Testing Web Messaging").

What the guide asks, in its own words: "Within the sending domain, also
ensure that the receiving domain is explicitly stated, and that ``*`` is not
used as the second argument of ``postMessage()``", and "Testers should
examine the code for message event listeners and get the callback function
from the ``addEventListener`` method for further analysis. Domains must
always be verified prior to data manipulation." Its example of a check that
does not hold is ``e.origin.indexOf(".owasp.org") != -1``: "An attacker can
easily bypass the filter since a domain such as ``www.owasp.org.attacker.com``
will match."

Both are read here from text: the page's own inline scripts and the script
files of the target's own origin that the client-scripts check has already
read. Nothing is sent, and nothing is run.

  - **A message posted to any origin**: a call of ``postMessage`` whose
    target origin is the text ``"*"``. Whether what is posted matters is not
    known from the call: the finding is a lead, rated higher only where the
    posted expression names a credential.
  - **A listener that does not check where a message came from**: a
    ``message`` listener on the window whose handler reads the message's
    data and nowhere reads its ``origin`` (or compares its ``source``); and
    one that checks the origin by a part of its text (``indexOf``,
    ``includes``, ``startsWith``, ``endsWith``, ``match``, ``search``).

What is left alone, because the text does not settle it: a listener on
anything but the window (a worker, a port, a channel and a socket take
messages too, and theirs have no origin to check), a handler that is not a
function written in the same file, and a handler that hands the whole event
on to another function, where the check may be. A file that a build tool
packed can hide a listener from this reading; "nothing found" is said of
what could be read.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from app.enums import Confidence, Severity
from app.scanning.normalize import RawFinding

# How much of one file is read, how far one call or one handler is followed,
# and how many of each kind one finding names.
MAX_TEXT = 4 * 1024 * 1024
MAX_SPAN = 6000
MAX_FOUND = 40
MAX_NAMED = 3
MAX_EXCERPT = 160

_INLINE = re.compile(r"<script\b([^>]{0,2000})>(.*?)</script\s*>", re.I | re.S)
_NOT_SCRIPT = re.compile(
    r"""\bsrc\s*=|type\s*=\s*["']?(?:application/(?:ld\+)?json|text/(?:template|html|x-))""",
    re.I,
)
_POST = re.compile(r"\.\s*postMessage\s*\(")
_ANY = re.compile(r"""^(["'`])\*\1$""")
_ANY_IN_OPTIONS = re.compile(r"""\btargetOrigin\s*:\s*(["'`])\*\1""")
_CREDENTIAL = re.compile(
    r"token|passw|secret|session|credential|\bauth|jwt|cookie|localStorage|sessionStorage"
    r"|api[_-]?key",
    re.I,
)
_LISTEN = re.compile(
    r"""(?<![\w$])((?:[A-Za-z_$][\w$]*\s*\.\s*)*)addEventListener\s*\(\s*(["'`])message\2\s*,"""
)
_ON_MESSAGE = re.compile(r"(?<![\w$.])(window|self|globalThis)\s*\.\s*onmessage\s*=(?!=)\s*")
# What a page's own window is called where a listener is put on it.
_WINDOWS = frozenset(
    {"", "window", "self", "globalThis", "top", "parent", "window.top", "window.parent"}
)
_NAME = re.compile(r"[A-Za-z_$][\w$]*")
_SPACE = re.compile(r"\s*")
_PART_OF_ITS_TEXT = re.compile(
    r"origin\s*\.\s*(indexOf|includes|startsWith|endsWith|match|search)\s*\("
)
_SOURCE_COMPARED = re.compile(r"\.\s*source\s*[!=]==?|[!=]==?\s*[\w$.]{1,60}\.\s*source\b")
# Where a message's data must not arrive unchecked: what writes markup, runs
# text as code, or sends the page elsewhere.
_SINKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("innerHTML", re.compile(r"\.\s*(?:inner|outer)HTML\s*=(?!=)")),
    ("insertAdjacentHTML", re.compile(r"\.\s*insertAdjacentHTML\s*\(")),
    ("document.write", re.compile(r"\bdocument\s*\.\s*write(?:ln)?\s*\(")),
    ("eval", re.compile(r"(?<![\w$.])eval\s*\(")),
    ("new Function", re.compile(r"\bnew\s+Function\s*\(")),
    (
        "location",
        re.compile(
            r"\blocation(?:\s*\.\s*href)?\s*=(?!=)|\blocation\s*\.\s*(?:assign|replace)\s*\("
        ),
    ),
    (".html()", re.compile(r"\)\s*\.\s*html\s*\(\s*[^)\s]")),
)

_LOW_LEAK = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
_MEDIUM_LEAK = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
_LOW_TAKEN = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"
_MEDIUM_TAKEN = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"

NONE, PART = "none", "part"


@dataclass(frozen=True)
class Posted:
    """One ``postMessage`` call whose target origin is ``"*"``."""

    excerpt: str
    names_a_credential: bool


@dataclass(frozen=True)
class Listener:
    """One ``message`` listener on the window that was judged: ``check`` is
    :data:`NONE` (no origin read at all) or :data:`PART` (the origin held
    against a part of its text, by ``how``); ``sinks`` are the places its
    handler writes to that run or draw what they are given."""

    excerpt: str
    check: str
    how: str = ""
    sinks: tuple[str, ...] = ()


def inline_scripts(html: str) -> list[str]:
    """The text of each ``<script>`` element of a page that carries its code
    itself (no ``src``, and not a block of data or a template)."""
    return [
        body
        for attrs, body in _INLINE.findall(html[:MAX_TEXT])
        if body.strip() and not _NOT_SCRIPT.search(attrs)
    ]


def _skip_string(text: str, at: int, end: int) -> int:
    """The index after the string that opens at ``at`` (its quote), or
    ``end`` where it does not close in reach."""
    quote = text[at]
    i = at + 1
    while i < end:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == quote:
            return i + 1
        if c == "\n" and quote != "`":
            return i  # a quote that was no string's: go on from here
        i += 1
    return end


def _arguments(text: str, start: int) -> tuple[list[str], int] | None:
    """The arguments of the call whose bracket opens just before ``start``,
    split where a comma stands outside every bracket and string, with the
    index after its closing bracket. None where it does not close within
    :data:`MAX_SPAN` characters."""
    end = min(len(text), start + MAX_SPAN)
    depth, i, since = 0, start, start
    out: list[str] = []
    while i < end:
        c = text[i]
        if c in "\"'`":
            i = _skip_string(text, i, end)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                if c != ")":
                    return None
                last = text[since:i].strip()
                if last or out:
                    out.append(last)
                return out, i + 1
            depth -= 1
        elif c == "," and depth == 0:
            out.append(text[since:i].strip())
            since = i + 1
        i += 1
    return None


def _block(text: str, at: int) -> str | None:
    """The block whose brace opens at ``at``, braces included, or None where
    it does not close within :data:`MAX_SPAN` characters."""
    end = min(len(text), at + MAX_SPAN)
    depth, i = 0, at
    while i < end:
        c = text[i]
        if c in "\"'`":
            i = _skip_string(text, i, end)
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[at : i + 1]
        i += 1
    return None


def _excerpt(text: str, start: int, end: int) -> str:
    return " ".join(text[start:end].split())[:MAX_EXCERPT]


def posted_to_any_origin(text: str) -> list[Posted]:
    """The ``postMessage`` calls of ``text`` whose target origin is ``"*"``:
    as the second argument, or as ``targetOrigin`` of an options object."""
    text = text[:MAX_TEXT]
    out: list[Posted] = []
    for found in _POST.finditer(text):
        called = _arguments(text, found.end())
        if called is None or len(called[0]) < 2:
            continue
        args, end = called
        if not (_ANY.match(args[1]) or _ANY_IN_OPTIONS.search(args[1])):
            continue
        start = max(0, found.start() - 40)
        out.append(Posted(_excerpt(text, start, end), bool(_CREDENTIAL.search(args[0]))))
        if len(out) >= MAX_FOUND:
            break
    return out


def _function(text: str, at: int) -> tuple[str, str] | None:
    """(the parameters, the body) of the function written at ``at`` — a
    ``function`` expression or an arrow function — or None where what stands
    there is neither."""
    span = text[at : at + MAX_SPAN]
    head = re.match(r"\s*(?:async\s+)?function\b[^(]{0,80}\(", span)
    if head:
        params = _arguments(text, at + head.end())
        if params is None:
            return None
        brace = text.find("{", params[1], params[1] + 40)
        body = _block(text, brace) if brace >= 0 else None
        return (", ".join(params[0]), body) if body is not None else None
    arrow = re.match(r"\s*(?:async\s+)?(?:([A-Za-z_$][\w$]*)\s*=>|\()", span)
    if not arrow:
        return None
    if arrow.group(1):
        params_text, after = arrow.group(1), at + arrow.end()
    else:
        params = _arguments(text, at + arrow.end())
        if params is None:
            return None
        then = re.match(r"\s*=>", text[params[1] : params[1] + 20])
        if not then:
            return None
        params_text, after = ", ".join(params[0]), params[1] + then.end()
    rest = text[after : after + MAX_SPAN]
    opened = re.match(r"\s*\{", rest)
    if opened:
        body = _block(text, after + opened.end() - 1)
        return (params_text, body) if body is not None else None
    # An arrow function of one expression: up to where the expression ends.
    ended = _arguments(text, after)
    body = text[after : ended[1] - 1] if ended is not None else rest[:400]
    return params_text, body.split(";", 1)[0]


def _defined(text: str, name: str) -> tuple[str, str] | None:
    """The function ``name`` is defined as in ``text``: a declaration, or a
    variable or property given a function."""
    escaped = re.escape(name)
    declared = re.search(r"(?<![\w$.])function\s+" + escaped + r"\s*\(", text)
    if declared:
        return _function(text, declared.start())
    given = re.search(
        r"(?<![\w$.])(?:(?:const|let|var)\s+)?" + escaped + r"\s*[=:]\s*(?=(?:async\s+)?"
        r"(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>))",
        text,
    )
    return _function(text, given.end()) if given else None


def _handler(text: str, written: str, at: int) -> tuple[str, str] | None:
    """The handler a listener names: the function written there, or the one
    of that name in the same text. None for anything else (a method, a
    bound function, a call)."""
    found = _function(text, at)
    if found is not None:
        return found
    name = written.strip()
    return _defined(text, name) if _NAME.fullmatch(name) else None


def _judged(params: str, body: str) -> tuple[str, str, tuple[str, ...]] | None:
    """(the check, how, the sinks) of a handler that reads a message's data
    without settling where it came from; None for one that does settle it,
    or of which the text does not say."""
    whole = f"{params} {body}"
    event = _NAME.match(params.strip())
    reads_data = bool(re.search(r"\.\s*data\b", body)) or bool(
        re.search(r"\{[^}]{0,200}\bdata\b", params)
    )
    if not reads_data:
        return None
    sinks = tuple(name for name, pattern in _SINKS if pattern.search(body))
    # The message's own origin: a property of the event, or taken out of it
    # where the handler's parameter is written as a pattern.
    reads_origin = (
        re.search(
            r"(?<![\w$])" + re.escape(event.group(0)) + r"\s*\.[\w$.\s]{0,40}\borigin\b", body
        )
        if event
        else re.search(r"\borigin\b", whole)
    )
    if reads_origin:
        weak = _PART_OF_ITS_TEXT.search(body)
        return (PART, weak.group(1), sinks) if weak else None
    if _SOURCE_COMPARED.search(body):
        return None
    if event and re.search(r"[(,]\s*" + re.escape(event.group(0)) + r"\s*[,)]", body):
        # The whole event is handed on: the check may be where it goes.
        return None
    return NONE, "", sinks


def listeners(text: str) -> list[Listener]:
    """The ``message`` listeners of ``text`` that are on the window and do
    not settle where a message came from."""
    text = text[:MAX_TEXT]
    out: list[Listener] = []

    def judge(written: str, at: int, start: int, end: int) -> None:
        handler = _handler(text, written, at)
        verdict = _judged(*handler) if handler is not None else None
        if verdict is not None and len(out) < MAX_FOUND:
            out.append(Listener(_excerpt(text, start, end), *verdict))

    for found in _LISTEN.finditer(text):
        on = re.sub(r"\s+", "", found.group(1)).rstrip(".")
        before = text[found.start() - 1 : found.start()] if found.start() else ""
        if on not in _WINDOWS or before in (".", ")", "]"):
            continue
        called = _arguments(text, found.end())
        if called is None or not called[0]:
            continue
        at = _SPACE.match(text, found.end()).end()  # type: ignore[union-attr]
        judge(called[0][0], at, found.start(), min(called[1], found.start() + MAX_EXCERPT))
    for found in _ON_MESSAGE.finditer(text):
        written = _NAME.match(text, found.end())
        judge(
            written.group(0) if written else "",
            found.end(),
            found.start(),
            found.end() + 80,
        )
    return out


def _once(ctx: Any, text: str) -> bool:
    """Whether ``text`` is read for the first time in this run: a layout's
    inline script stands on every page, and is one finding."""
    key = "web-messaging:" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    if key in ctx.once:
        return False
    ctx.once.add(key)
    return True


def check(
    endpoint: str, body: str, scripts: list[tuple[str, str, str]], ctx: Any
) -> Iterator[RawFinding]:
    """What one page's scripts say of web messaging. ``body`` is the page as
    it was served (its inline scripts are read; "" for none), ``scripts``
    the target's own script files the page loads, as this run read them:
    (where a finding of the file is filed, the file as it was served, its
    text)."""
    read: list[tuple[str, str, str, str]] = []
    inline = "\n;\n".join(inline_scripts(body)) if body else ""
    if inline.strip() and _once(ctx, inline):
        read.append((endpoint, endpoint, "the page's own inline script", inline))
    for where, served, text in scripts:
        if text.strip() and _once(ctx, text):
            read.append((where, served, f"{served}, a script this site serves", text))
    for where, served, written, text in read:
        posted = posted_to_any_origin(text)
        if posted:
            yield _posted_finding(where, served, written, posted)
        heard = listeners(text)
        unchecked = [h for h in heard if h.check == NONE]
        partly = [h for h in heard if h.check == PART]
        if unchecked:
            yield _listener_finding(where, served, written, unchecked, NONE)
        if partly:
            yield _listener_finding(where, served, written, partly, PART)


def _posted_finding(where: str, served: str, written: str, posted: list[Posted]) -> RawFinding:
    credential = any(p.names_a_credential for p in posted)
    return RawFinding(
        title=f'Web message is posted to any origin ("*"): {where}',
        description=(
            f'{written[:1].upper()}{written[1:]} calls postMessage with "*" as the target '
            f"origin, {len(posted)} time(s). The browser then delivers the message to whatever "
            "document the receiving window holds at that moment: if that window was "
            "navigated, or is a frame of another site, that site reads the message. "
            + (
                "At least one of these calls posts an expression that names a credential (a "
                "token, a session, a password). "
                if credential
                else ""
            )
            + "This is a lead, read from the script's text and not observed in a browser: "
            "whether what is posted is meant for anyone, and which window receives it, is "
            "for a person to read in the code."
        ),
        severity=Severity.MEDIUM if credential else Severity.LOW,
        confidence=Confidence.MEDIUM,
        cwe="CWE-201",
        owasp_category="A01:2021",
        cvss_vector=_MEDIUM_LEAK if credential else _LOW_LEAK,
        endpoint=where,
        param="post-message-target",
        evidence="\n".join(
            f"{p.excerpt}" + ("  (names a credential)" if p.names_a_credential else "")
            for p in posted[:MAX_NAMED]
        )
        + (f"\n… and {len(posted) - MAX_NAMED} more" if len(posted) > MAX_NAMED else "")
        + f"\n(in {served})",
        remediation=(
            "Name the receiving origin as the second argument of postMessage "
            '("https://partner.example"), never "*". Where the receiver is this site\'s own '
            "page, pass window.location.origin. Post no credential to another window at all."
        ),
        check="client_scripts.message_posted_to_any_origin",
    )


def _listener_finding(
    where: str, served: str, written: str, heard: list[Listener], check_made: str
) -> RawFinding:
    sinks = tuple(dict.fromkeys(s for h in heard for s in h.sinks))
    how = ", ".join(dict.fromkeys(h.how for h in heard if h.how))
    if check_made == NONE:
        title = f"Web message listener does not check the sender's origin: {where}"
        said = (
            f"{written[:1].upper()}{written[1:]} listens for messages on the window "
            f"({len(heard)} listener(s)) and its handler reads the message's data without "
            "reading where the message came from: neither its origin nor its source is "
            "compared with anything. Any site that can open this page in a frame or a window "
            "can post it a message, and the handler acts on it."
        )
    else:
        title = f"Web message listener checks the sender's origin by a part of its text: {where}"
        said = (
            f"{written[:1].upper()}{written[1:]} listens for messages on the window and holds "
            f"the sender's origin against a part of its text ({how}). An origin is to be "
            "compared whole: a name such as trusted.example.attacker.test contains, begins "
            "with or ends like the trusted one and passes such a check."
        )
    return RawFinding(
        title=title,
        description=(
            said
            + (
                f" The handler writes to {', '.join(sinks)}, which runs or draws what it is "
                "given: a message from another site may reach the page as markup or code."
                if sinks
                else ""
            )
            + " This is a lead, read from the script's text and not observed in a browser: a "
            "person should read the handler and confirm with a page of another origin."
        ),
        severity=Severity.MEDIUM if sinks else Severity.LOW,
        confidence=Confidence.MEDIUM,
        cwe="CWE-940",
        owasp_category="A07:2021",
        cvss_vector=_MEDIUM_TAKEN if sinks else _LOW_TAKEN,
        endpoint=where,
        param="message-listener" if check_made == NONE else "message-listener-origin",
        evidence="\n".join(
            h.excerpt + (f"  (writes to {', '.join(h.sinks)})" if h.sinks else "")
            for h in heard[:MAX_NAMED]
        )
        + (f"\n… and {len(heard) - MAX_NAMED} more" if len(heard) > MAX_NAMED else "")
        + f"\n(in {served})",
        remediation=(
            "In every message handler, compare event.origin with the exact origins the page "
            'expects (event.origin === "https://partner.example") before reading event.data, '
            "and return for any other. Treat the data as untrusted all the same: write it "
            "with textContent, never with innerHTML or eval."
        ),
        check="client_scripts.message_origin_not_checked",
    )
