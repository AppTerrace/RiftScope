"""Serialized objects a site hands its visitors: recognised, never tested.

An application that puts a serialized object of its own language into a
cookie, a parameter or a hidden field, and reads it back, lets its visitor
choose what is deserialized. In Java, PHP, Python and .NET that is, as a
rule, a way to run code: reading such an object creates whatever objects it
names. Showing it takes a *gadget* — a chain of the application's own
classes — and sending one is an attack that this engine does not make.

What it does: it reads what a page already hands out — the cookies it sets,
the values in the links and forms it shows, its hidden fields — and
recognises four formats by their own unmistakable beginnings:

  - **a Java serialized object**: the stream's magic number (``AC ED 00 05``),
    as base64 (``rO0AB…``), as hexadecimal, or the same inside gzip;
  - **a PHP serialized value**: an array (``a:2:{i:0;s:…``) or an object
    (``O:8:"stdClass":1:{…``), plain or as base64;
  - **a Python pickle**: the protocol byte and its number at the beginning
    and the STOP opcode at the end, as base64 — or protocol 0's text;
  - **an ASP.NET ViewState without a MAC**: the field ``__VIEWSTATE`` decoded
    and read to its end as the format defines it
    (:func:`viewstate_trailer`). What follows the object is its MAC: 20 or
    32 bytes (HMAC-SHA1, HMAC-SHA256; 48 or 64 for the longer ones).
    Nothing after it means the page's state is not signed. A ViewState that
    is encrypted, or that this cannot read to its end, is not judged.

Each is filed as a **lead** that names the place and the format — never the
value, which may hold what the application meant to keep. Nothing is sent
for it: the check reads the page it was given.
"""

from __future__ import annotations

import base64
import binascii
import re
import zlib
from collections.abc import Iterator
from urllib.parse import parse_qsl, unquote, urlsplit

from app.enums import Confidence, Severity
from app.scanning.normalize import RawFinding

JAVA = "a Java serialized object"
PHP_OBJECT = "a PHP serialized object"
PHP_VALUE = "a PHP serialized value"
PICKLE = "a Python pickle"
VIEWSTATE = "an ASP.NET ViewState without a MAC"

# Places one page is read for, and how much of a value is looked at.
MAX_VALUES = 200
MAX_VALUE = 64 * 1024
MAX_INFLATED = 64 * 1024
_CVSS = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L"

_JAVA_MAGIC = b"\xac\xed\x00\x05"
_B64 = re.compile(r"^[A-Za-z0-9+/_-]{8,}={0,2}$")
_PHP_OBJECT = re.compile(r'^O:\d{1,4}:"[A-Za-z_\\][\w\\]{0,200}":\d{1,5}:\{')
_PHP_ARRAY = re.compile(r'^a:\d{1,5}:\{(?:\}$|(?:i:\d{1,12}|s:\d{1,6}:"[^"]{0,400}");)')
_PICKLE_TEXT = re.compile(r"^(?:\(dp\d+\n|\(lp\d+\n|c[\w.]+\n[\w.]+\n)")

REMEDIATION = (
    "Do not hand a visitor an object to hand back. Keep the state on the server and give "
    "the visitor an identifier, or exchange plain data (JSON) checked against a schema. "
    "Where a serialized value must travel, sign it and verify the signature before it is "
    "read (for ASP.NET: keep enableViewStateMac on and the machine key secret), and "
    "restrict the classes a deserializer may create."
)


def _decoded(value: str) -> bytes | None:
    """``value`` as the bytes its base64 stands for (URL-safe or not), or
    None where it is not base64."""
    text = value.strip()
    if not _B64.match(text) or len(text) % 4 == 1:
        return None
    text = text.replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _inflated(data: bytes) -> bytes:
    """What gzip data holds, up to a bound ("" where it is not gzip)."""
    if data[:2] != b"\x1f\x8b":
        return b""
    try:
        return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, MAX_INFLATED)
    except zlib.error:
        return b""


def _is_pickle(data: bytes) -> bool:
    return (
        len(data) >= 4
        and data[0] == 0x80
        and 2 <= data[1] <= 5
        and data.rstrip(b"\n")[-1:] == b"."
        # Protocol 4 and 5 begin with a frame; 2 and 3 with an opcode that
        # builds something: a global, an empty container, a number, a string.
        and (data[1] >= 4 and data[2:3] == b"\x95" or data[1] < 4 and data[2:3] in _PICKLE_OPS)
    )


_PICKLE_OPS = frozenset(bytes([op]) for op in b"c}]()KJMXUNq\x8a\x88\x89")


def recognise(name: str, value: str) -> str:
    """Which serialized format ``value`` is ("" = none of those known here).
    ``name``: what the value goes under — a ViewState is one by its name."""
    text = unquote(value or "").strip().strip('"')
    if len(text) < 8 or len(text) > MAX_VALUE:
        return ""
    if name.upper() == "__VIEWSTATE":
        return VIEWSTATE if viewstate_trailer(text) == 0 else ""
    if _PHP_OBJECT.match(text):
        return PHP_OBJECT
    if _PHP_ARRAY.match(text) and text.endswith("}"):
        return PHP_VALUE
    if _PICKLE_TEXT.match(text) and text.rstrip().endswith("."):
        return PICKLE
    if re.fullmatch(r"(?i)aced0005[0-9a-f]{8,}", text):
        return JAVA
    data = _decoded(text)
    if data is None:
        return ""
    if data.startswith(_JAVA_MAGIC) or _inflated(data).startswith(_JAVA_MAGIC):
        return JAVA
    if _is_pickle(data):
        return PICKLE
    try:
        inner = data.decode("ascii")
    except UnicodeDecodeError:
        return ""
    if _PHP_OBJECT.match(inner):
        return PHP_OBJECT
    if _PHP_ARRAY.match(inner) and inner.endswith("}"):
        return PHP_VALUE
    return ""


# ── a ViewState, read to its end ─────────────────────────────────────────────


class _NotRead(Exception):
    """The stream holds something this does not read, or ends too soon."""


class _Stream:
    """The bytes of a ViewState, read as ASP.NET's ObjectStateFormatter
    writes them: a token, then what the token says follows."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.at = 0
        self.values = 0

    def byte(self) -> int:
        if self.at >= len(self.data):
            raise _NotRead
        self.at += 1
        return self.data[self.at - 1]

    def skip(self, count: int) -> None:
        if count < 0 or self.at + count > len(self.data):
            raise _NotRead
        self.at += count

    def number(self) -> int:
        """A whole number in seven bits a byte, as a length is written."""
        value = shift = 0
        for _ in range(5):
            b = self.byte()
            value |= (b & 0x7F) << shift
            if not b & 0x80:
                return value
            shift += 7
        raise _NotRead

    def string(self) -> None:
        self.skip(self.number())

    def type(self) -> None:
        token = self.byte()
        if token in (0x29, 0x2A):  # a type's name, written out
            self.string()
        elif token == 0x2B:  # a type named before, by its number
            self.number()
        else:
            raise _NotRead

    def value(self, depth: int = 0) -> None:
        self.values += 1
        if depth > 60 or self.values > 200_000:
            raise _NotRead
        token = self.byte()
        if token in (0x64, 0x65, 0x66, 0x67, 0x68, 0x0C, 0x1C):
            return  # null, an empty string, zero, true, false, no colour, no unit
        if token == 0x01:
            self.skip(2)
        elif token in (0x02, 0x0A):
            self.number()
        elif token in (0x03, 0x1F):
            self.skip(1)
        elif token == 0x04:  # one character, in UTF-8
            lead = self.byte()
            self.skip(0 if lead < 0x80 else 1 if lead < 0xE0 else 2 if lead < 0xF0 else 3)
        elif token in (0x05, 0x1E):
            self.string()
        elif token in (0x06, 0x07):
            self.skip(8)
        elif token in (0x08, 0x09):
            self.skip(4)
        elif token == 0x0B:
            self.type()
            self.number()
        elif token == 0x0F:
            self.value(depth + 1)
            self.value(depth + 1)
        elif token == 0x10:
            for _ in range(3):
                self.value(depth + 1)
        elif token == 0x14:
            self.type()
            for _ in range(self.number()):
                self.value(depth + 1)
        elif token == 0x15:
            for _ in range(self.number()):
                self.string()
        elif token == 0x16:
            for _ in range(self.number()):
                self.value(depth + 1)
        elif token in (0x17, 0x18):
            for _ in range(self.number()):
                self.value(depth + 1)
                self.value(depth + 1)
        elif token == 0x19:
            self.type()
        elif token == 0x1B:
            self.skip(12)
        elif token == 0x28:
            self.type()
            self.string()
        elif token == 0x32:
            self.skip(self.number())
        elif token == 0x3C:
            self.type()
            self.number()
            for _ in range(self.number()):
                self.number()
                self.value(depth + 1)
        else:
            raise _NotRead


def viewstate_trailer(value: str) -> int | None:
    """How many bytes follow the object a ViewState holds: 0 where nothing
    does (no MAC), 20, 32, 48 or 64 where a MAC does. None where the value
    is not a ViewState this can read to its end — encrypted, cut short, or
    in a form of the format this does not know — and nothing is said."""
    data = _decoded(unquote(value).strip())
    if data is None or len(data) < 3 or data[:2] != b"\xff\x01":
        return None
    stream = _Stream(data)
    stream.skip(2)
    try:
        stream.value()
    except (_NotRead, RecursionError):
        return None
    left = len(data) - stream.at
    return left if left in (0, 20, 32, 48, 64) else None


# ── what a page hands out ────────────────────────────────────────────────────


def held_by(
    page_url: str,
    set_cookie: str,
    hidden: list[tuple[str, str]],
    links: list[str],
) -> list[tuple[str, str, str, str]]:
    """(kind of place, its name, the format, how the value begins) for each
    serialized value a page hands out: in a cookie it sets, in a hidden
    field, or in a parameter of its own address or of a link it shows."""
    from app.scanning import places

    found: dict[tuple[str, str], tuple[str, str]] = {}
    looked = 0

    def look(kind: str, name: str, value: str) -> None:
        nonlocal looked
        if looked >= MAX_VALUES or not name or (kind, name) in found:
            return
        looked += 1
        fmt = recognise(name, value)
        if fmt:
            found[(kind, name)] = (fmt, unquote(value).strip().strip('"')[:8])

    for name, value in places.cookie_pairs(set_cookie):
        look("cookie", name, value)
    for name, value in hidden:
        look("hidden field", name, value)
    for address in [page_url, *links[:300]]:
        try:
            pairs = parse_qsl(urlsplit(address).query, keep_blank_values=True)
        except ValueError:
            continue
        for name, value in pairs:
            look("parameter", name, value)
    return [(kind, name, fmt, begins) for (kind, name), (fmt, begins) in found.items()]


def findings(
    endpoint: str, held: list[tuple[str, str, str, str]], reported: set[str]
) -> Iterator[RawFinding]:
    """A lead for each serialized value of ``held`` that this run has not
    reported yet (``reported``: what it has, by place and format)."""
    for kind, name, fmt, begins in held:
        key = f"serialized:{kind}:{name}:{fmt}"
        if key in reported:
            continue
        reported.add(key)
        signed = fmt != VIEWSTATE
        yield RawFinding(
            title=f"The {kind} '{name}' holds {fmt}",
            description=(
                f"The page at {endpoint} hands its visitor {fmt} in the {kind} '{name}'"
                + (
                    ", and takes it back with the next request. "
                    if signed
                    else ": the page's state, which ASP.NET reads back with the next "
                    "request, carries nothing after the object that would sign it. "
                )
                + "An application that reads such a value back creates the objects it "
                "names, and a visitor who writes the value chooses them — in this "
                "language that is, as a rule, a way to run code on the server "
                "(insecure deserialization). This is a lead: the format was recognised "
                "by how the value begins"
                + ("" if signed else " and ends")
                + ", and nothing was sent to show what the application does with a changed "
                "one — that takes a chain of the application's own classes, which a scan "
                "does not send. A person must confirm whether the value is signed and "
                "checked before it is read."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            cwe="CWE-502",
            owasp_category="A08:2021",
            cvss_vector=_CVSS,
            endpoint=endpoint,
            param=f"{name} ({kind})",
            evidence=(
                f"The {kind} '{name}' holds a value that begins {begins!r} … — {fmt}. "
                "Read from the page as it was served; nothing was sent."
            ),
            remediation=REMEDIATION,
            check="page_content.serialized_object",
        )
