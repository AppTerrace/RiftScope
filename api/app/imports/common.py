"""What every importer hands back, and the reading they share."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from app.enums import Confidence, Severity
from app.scanning.exchanges import MAX_REMEMBERED_BODY, Exchange

# The largest file an import takes, and the most results it may hold. A file
# over either is refused whole: half an export is not what was asked for.
MAX_BYTES = 30 * 1024 * 1024
MAX_ITEMS = 5000
# Requests and answers kept of one result (app/scanning/exchanges.py keeps
# the same number of a scan's finding).
MAX_EXCHANGES = 3
MAX_TEXT = 10000
MAX_REFERENCES = 10


class ImportRefused(ValueError):
    """The whole file is refused. The message is for the person importing."""


@dataclass
class Item:
    """One result of another tool, mapped to what a finding holds. Its
    address, parameter and weakness are written as the engine's own findings
    write them, so that the same weakness is recognised as the same finding."""

    title: str
    # The host the tool says it is on, lower-case, without a port.
    host: str
    endpoint: str
    param: str
    cwe: str
    severity: Severity
    confidence: Confidence
    description: str = ""
    evidence: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    cve: str = ""
    cvss_vector: str = ""
    # The requests and answers the tool kept, as they were: masked when stored.
    exchanges: list[Exchange] = field(default_factory=list)
    # Other names the file gives the same host (a network scanner names it by
    # address, by name and by reverse name): any of them may be the target's.
    aliases: list[str] = field(default_factory=list)

    @property
    def where(self) -> str:
        at = f"{self.host}{self.endpoint}" if self.endpoint.startswith("/") else self.endpoint
        return at or self.host


@dataclass
class Refused:
    """A result that is not imported, and why."""

    title: str
    where: str
    why: str


@dataclass
class Parsed:
    tool: str
    items: list[Item] = field(default_factory=list)
    refused: list[Refused] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.items) + len(self.refused)

    def check_room(self) -> None:
        if self.count > MAX_ITEMS:
            raise ImportRefused(
                f"The file holds more than {MAX_ITEMS:,} results: export fewer at a time"
            )


# ── Reading ──────────────────────────────────────────────────────────────────

_BREAK = re.compile(r"(?i)<\s*(?:br\s*/?|/p|/ul|/ol|/div|/h[1-6]|/tr)\s*>")
_ITEM = re.compile(r"(?i)<\s*li[^>]*>")
_TAG = re.compile(r"<[^>]{0,2000}>")
_BLANKS = re.compile(r"\n[ \t]*\n(?:[ \t]*\n)+")
_HREF = re.compile(r"""(?i)href\s*=\s*["']([^"'\s]+)["']""")
_URL = re.compile(r"https?://[^\s<>\"')\]]+")
_CWE = re.compile(r"(?i)\bCWE-(\d{1,7})\b")


def plain(markup: object, limit: int = MAX_TEXT) -> str:
    """The text of the HTML a tool describes a result in: tags taken out,
    paragraphs and list items a line each, character references read."""
    if not isinstance(markup, str) or not markup:
        return ""
    text = _BREAK.sub("\n", markup[: limit * 4])
    text = _ITEM.sub("\n- ", text)
    text = html.unescape(_TAG.sub("", text))
    text = "\n".join(line.strip() for line in text.replace("\r", "").split("\n"))
    return _BLANKS.sub("\n\n", text).strip()[:limit]


def links(markup: object) -> list[str]:
    """The http(s) addresses a tool's references name, in order, each once."""
    if not isinstance(markup, str):
        return []
    found = [html.unescape(u) for u in _HREF.findall(markup)]
    found += _URL.findall(html.unescape(_TAG.sub(" ", markup)))
    out: list[str] = []
    for url in found:
        url = url.rstrip(".,;")
        if url.lower().startswith(("http://", "https://")) and url not in out:
            out.append(url[:2048])
    return out[:MAX_REFERENCES]


def cwe_of(text: object) -> str:
    """The first weakness a text names, as the findings write it; "CWE-0"
    (unclassified) where it names none."""
    m = _CWE.search(text) if isinstance(text, str) else None
    return f"CWE-{int(m.group(1))}" if m else "CWE-0"


def cwe_number(value: object) -> str:
    try:
        number = int(str(value).strip())
    except ValueError:
        return "CWE-0"
    return f"CWE-{number}" if number > 0 else "CWE-0"


def host_of(url: object) -> str:
    """The host an address names, lower-case and without its port; "" where
    it names none. ``app.example:8443`` and ``https://app.example/x`` both
    name ``app.example``."""
    if not isinstance(url, str) or not url.strip():
        return ""
    url = url.strip()
    try:
        parts = urlsplit(url if "://" in url else f"//{url}")
        return (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def origin_of(url: object) -> str:
    """The scheme and host (and port) of an address: ``https://app.example``."""
    if not isinstance(url, str) or "://" not in url:
        return ""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return ""
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def path_of(url: object) -> str:
    """The path of an address without its query, as the engine files a
    finding's endpoint: "/" for an address that names only a host."""
    if not isinstance(url, str) or not url.strip():
        return "/"
    url = url.strip()
    try:
        if "://" in url:
            return urlsplit(url).path or "/"
        if url.startswith("/"):
            return urlsplit(url).path or "/"
    except ValueError:
        pass
    return "/"


def _head(block: str) -> tuple[str, dict[str, str], str]:
    """A raw HTTP message as its first line, its headers and its body."""
    head, _, body = block.replace("\r\n", "\n").partition("\n\n")
    lines = head.split("\n")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, mark, value = line.partition(":")
        key = name.strip()
        if mark and key:
            # Several cookies arrive a line each: kept as the scan's client keeps them.
            headers[key] = f"{headers[key]}\n{value.strip()}" if key in headers else value.strip()
    return lines[0].strip(), headers, body


def exchange(base: str, request: str, response: str) -> Exchange | None:
    """A request and its answer, as a tool kept them in raw HTTP, as the
    exchange a finding keeps. ``base`` is the scheme and host they were sent
    to. None where the two are not a request and an answer: nothing is made
    up for the part that is missing."""
    asked, request_headers, request_body = _head(request)
    answered, response_headers, response_body = _head(response)
    line = asked.split()
    status = re.match(r"HTTP/\S+\s+(\d{3})", answered)
    if len(line) < 2 or not line[0].isalpha() or status is None:
        return None
    target = line[1]
    url = target if "://" in target else f"{base.rstrip('/')}{target}"
    return Exchange(
        method=line[0].upper()[:10],
        url=url,
        request_headers=request_headers,
        request_body=request_body.encode("utf-8", "replace") if request_body else None,
        status=int(status.group(1)),
        response_headers={k.lower(): v for k, v in response_headers.items()},
        response_text=response_body[:MAX_REMEMBERED_BODY],
    )
