"""Android binary XML (AXML): the format of AndroidManifest.xml and res/xml/*.xml
inside a built APK.

A built APK never carries text XML; ``aapt`` compiles it to chunks — a string
pool, a map from attribute names to framework resource ids, and one chunk per
start / end tag. This reads those chunks into a small element tree.

The file is hostile input: every offset and count is checked against the
buffer, and the tree is capped in size and depth. Text XML is refused rather
than handed to an XML parser, so there is no entity expansion to defend
against.
"""

from __future__ import annotations

import codecs
import re
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field

RES_STRING_POOL = 0x0001
RES_XML = 0x0003
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
RES_XML_CDATA = 0x0104
RES_XML_RESOURCE_MAP = 0x0180

TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_DYNAMIC_REFERENCE = 0x07
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

MAX_ELEMENTS = 100_000
MAX_DEPTH = 100
MAX_STRING_BYTES = 256 * 1024
# All the text one string pool may hand out, decoded. Strings are cut to
# MAX_STRING_BYTES each, but a pool can point a million indexes at long,
# overlapping stretches of the same bytes: without a total, a file of a few
# hundred kilobytes decodes into gigabytes.
MAX_POOL_TEXT = 48 * 1024 * 1024
# The character data of one document, all elements together.
MAX_DOCUMENT_TEXT = 8 * 1024 * 1024
# How much of a pool's string data is handed to a pattern scan at a time, and
# how much of a string longer than that is repeated in the next piece.
TEXT_WINDOW = 4 * 1024 * 1024
_WINDOW_OVERLAP = 8 * 1024

# Framework attribute ids for the attributes the checks read. The framework
# identifies an attribute by this id, not by its name, and some build tools
# strip the names; then the id is all there is.
ATTR_NAMES = {
    0x01010001: "label",
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x01010009: "protectionLevel",
    0x0101000B: "sharedUserId",
    0x0101000E: "enabled",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010018: "authorities",
    0x0101001B: "grantUriPermissions",
    0x01010024: "value",
    0x01010025: "resource",
    0x01010027: "scheme",
    0x01010028: "host",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010272: "testOnly",
    0x01010280: "allowBackup",
    0x010104EB: "fullBackupContent",
    0x010104EC: "usesCleartextTraffic",
    0x010104EE: "autoVerify",
    0x01010527: "networkSecurityConfig",
    0x0101063E: "dataExtractionRules",
}
_FRAMEWORK_NAMES = frozenset(ATTR_NAMES.values())
# Whether an app is installed in parts is read by the installer's first, light
# pass over the manifest, which goes by the attribute's name. So these two are
# taken by name where there is one, and by id only where the names were
# stripped — and are never dropped for lacking an id.
_SPLIT_ATTR_NAMES = {
    0x01010591: "isSplitRequired",
    0x0101064E: "requiredSplitTypes",
}


_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class AxmlError(ValueError):
    """Not binary XML, or damaged beyond reading."""


class StringPool:
    """A ResStringPool chunk. Strings are decoded on demand."""

    def __init__(self, data: bytes, offset: int) -> None:
        if offset < 0 or offset + 28 > len(data):
            raise AxmlError("string pool is outside the file")
        kind, header_size, size = struct.unpack_from("<HHI", data, offset)
        if kind != RES_STRING_POOL or header_size < 28 or size < header_size:
            raise AxmlError("string pool header is malformed")
        count, _styles, flags, strings_start, styles_start = struct.unpack_from(
            "<IIIII", data, offset + 8
        )
        self._data = data
        self.utf8 = bool(flags & 0x100)
        self.chunk_end = min(offset + size, len(data))
        self._offsets = offset + header_size
        self._base = offset + strings_start
        self._end = self.chunk_end
        if styles_start and offset + styles_start < self.chunk_end:
            self._end = offset + styles_start
        # A count larger than the chunk can hold is a lie; trust the bytes.
        self.count = max(0, min(count, (self.chunk_end - self._offsets) // 4))
        # By where the string is, not by its index: two indexes that point at
        # the same bytes are one string, held once.
        self._cache: dict[int, str] = {}
        self._decoded = 0

    def __len__(self) -> int:
        return self.count

    def get(self, index: int) -> str:
        """The string at ``index``, or "" when there is none (0xFFFFFFFF means
        "no string" throughout the format)."""
        if index < 0 or index >= self.count:
            return ""
        (rel,) = struct.unpack_from("<I", self._data, self._offsets + index * 4)
        hit = self._cache.get(rel)
        if hit is not None:
            return hit
        if self._decoded > MAX_POOL_TEXT:
            raise AxmlError("the strings of this file are larger than can be read")
        # Control characters (a NUL above all) have no business in a name or a
        # value, and the database cannot store one.
        value = _CONTROL.sub("", self._decode(self._base + rel))
        self._decoded += len(value)
        self._cache[rel] = value
        return value

    def _decode(self, pos: int) -> str:
        data, end = self._data, self._end
        if pos < self._base or pos >= end:
            return ""
        try:
            if self.utf8:
                # Two lengths, each one or two bytes: characters, then bytes.
                pos += 2 if data[pos] & 0x80 else 1
                n = data[pos]
                pos += 1
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | data[pos]
                    pos += 1
                n = min(n, MAX_STRING_BYTES, end - pos)
                return data[pos : pos + n].decode("utf-8", "replace")
            (n,) = struct.unpack_from("<H", data, pos)
            pos += 2
            if n & 0x8000:
                (low,) = struct.unpack_from("<H", data, pos)
                pos += 2
                n = ((n & 0x7FFF) << 16) | low
            n = min(n * 2, MAX_STRING_BYTES, (end - pos) & ~1)
            return data[pos : pos + n].decode("utf-16-le", "replace")
        except (IndexError, struct.error):
            return ""

    def text_windows(self, window: int = TEXT_WINDOW) -> Iterator[bytes]:
        """Every string of the pool as UTF-8, for pattern scans, a window of
        the string data at a time: as stored, or transcoded when the pool is
        UTF-16.

        Never the whole pool in one buffer. A pool of a hundred megabytes of
        UTF-16 — a few hundred kilobytes, compressed — was sliced, decoded and
        encoded again in one piece, and held five times its size in memory
        while that went on. A window ends after a string's terminator where it
        holds one, so no string is cut in two; a single string longer than a
        window is cut, and its last characters stand again at the start of the
        next window."""
        data, pos, end = self._data, self._base, self._end
        decoder = None
        if not self.utf8:
            end -= (end - pos) & 1
            decoder = codecs.getincrementaldecoder("utf-16-le")("replace")
        carry = b""
        while pos < end:
            chunk = data[pos : min(end, pos + window)]
            pos += len(chunk)
            if decoder is not None:
                chunk = decoder.decode(chunk).encode("utf-8", "replace")
            chunk = carry + chunk
            if pos >= end:
                carry = b""
                if chunk:
                    yield chunk
                break
            cut = chunk.rfind(b"\x00") + 1
            if cut > 0:
                carry = chunk[cut:]
                yield chunk[:cut]
            else:
                carry = chunk[-_WINDOW_OVERLAP:]
                yield chunk


@dataclass
class Attr:
    name: str
    res_id: int  # the framework attribute id, 0 when the attribute has none
    type: int
    data: int
    text: str  # the string value, when the attribute holds one

    @property
    def is_reference(self) -> bool:
        return self.type in (TYPE_REFERENCE, TYPE_DYNAMIC_REFERENCE)

    def plain(self) -> str | bool | int | None:
        """The value as written, when it is not a reference to a resource."""
        if self.type == TYPE_STRING:
            return self.text
        if self.type == TYPE_INT_BOOLEAN:
            return self.data != 0
        if 0x10 <= self.type <= 0x1F:
            # Every integer type (decimal, hex, a colour): the platform reads
            # any of them as a number, and as "true" when it is not zero.
            return self.data
        if self.is_reference:
            return None
        return self.text or None


@dataclass
class Element:
    tag: str
    attrs: dict[str, Attr] = field(default_factory=dict)
    children: list[Element] = field(default_factory=list)
    text: str = ""  # character data directly inside the element
    # On the root: the document stops before its end (a chunk that runs past
    # the file, an element never closed). What was read is kept, and whoever
    # reads it must not take it for the whole.
    truncated: bool = False

    def all(self, tag: str) -> list[Element]:
        return [c for c in self.children if c.tag == tag]

    def first(self, tag: str) -> Element | None:
        for c in self.children:
            if c.tag == tag:
                return c
        return None

    def walk(self) -> Iterator[Element]:
        stack = [self]
        while stack:
            el = stack.pop()
            yield el
            stack.extend(reversed(el.children))


def is_binary_xml(data: bytes) -> bool:
    return len(data) >= 8 and struct.unpack_from("<H", data, 0)[0] == RES_XML


def parse(data: bytes, *, manifest: bool = False) -> Element:
    """The root element of a binary XML document. Whatever is wrong with the
    bytes, the only exception is :class:`AxmlError`.

    ``manifest`` says the document is AndroidManifest.xml, whose attributes
    the platform reads by their framework id: there, an attribute that has a
    framework attribute's name and no id is not read (see ``_start_element``).
    The files under res/xml are read by name, and are parsed without it."""
    if not is_binary_xml(data):
        raise AxmlError("not Android binary XML")
    try:
        return _parse(data, manifest)
    except (struct.error, IndexError, OverflowError) as e:
        raise AxmlError(f"the document is damaged ({type(e).__name__})") from e


def _parse(data: bytes, manifest: bool = False) -> Element:
    (header_size,) = struct.unpack_from("<H", data, 2)
    pos = max(header_size, 8)
    pool: StringPool | None = None
    resource_map: tuple[int, ...] = ()
    root: Element | None = None
    stack: list[Element] = []
    elements = 0
    text_left = MAX_DOCUMENT_TEXT
    truncated = False
    started = False  # the first node has been read
    while pos + 8 <= len(data):
        kind, chunk_header, size = struct.unpack_from("<HHI", data, pos)
        if size < 8 or chunk_header < 8 or chunk_header > size or pos + size > len(data):
            truncated = True  # cut short or nonsensical: keep what was read
            break
        if kind == RES_STRING_POOL and not started:
            # The platform uses the pool and the resource map that stand last
            # before the first node; an earlier one is a decoy.
            pool = StringPool(data, pos)
        elif kind == RES_XML_RESOURCE_MAP and not started:
            n = (size - chunk_header) // 4
            resource_map = struct.unpack_from(f"<{n}I", data, pos + chunk_header)
        elif kind == RES_XML_START_ELEMENT and pool is not None:
            started = True
            elements += 1
            if elements > MAX_ELEMENTS:
                raise AxmlError("the document has too many elements")
            el = _start_element(data, pos, chunk_header, size, pool, resource_map, manifest)
            if stack:
                stack[-1].children.append(el)
            elif root is None:
                root = el
            if len(stack) >= MAX_DEPTH:
                raise AxmlError("the document is nested too deeply")
            stack.append(el)
        elif kind == RES_XML_END_ELEMENT and stack:
            stack.pop()
        elif (
            kind == RES_XML_CDATA
            and stack
            and pool is not None
            and chunk_header + 4 <= size
            and len(stack[-1].text) < MAX_STRING_BYTES
        ):
            (index,) = struct.unpack_from("<I", data, pos + chunk_header)
            more = pool.get(index)
            text_left -= len(more)
            if text_left < 0:
                raise AxmlError("the document holds more text than can be read")
            stack[-1].text += more
        elif 0x0100 <= kind <= 0x017F:
            started = True  # a namespace: a node all the same
        pos += size
    if root is None:
        raise AxmlError("the document has no elements")
    root.truncated = truncated or bool(stack)
    return root


def _start_element(
    data: bytes,
    pos: int,
    chunk_header: int,
    size: int,
    pool: StringPool,
    resource_map: tuple[int, ...],
    manifest: bool = False,
) -> Element:
    base = pos + chunk_header
    if base + 20 > pos + size:
        raise AxmlError("a start tag is truncated")
    _ns, name, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", data, base)
    el = Element(tag=pool.get(name))
    if attr_size < 20:
        return el
    at = base + attr_start
    by_id: set[str] = set()  # names this element holds by a framework id
    for _ in range(attr_count):
        if at + 20 > pos + size:
            break
        _ans, aname, raw, _vsize, _res0, vtype, vdata = struct.unpack_from("<IIIHBBI", data, at)
        at += attr_size
        res_id = resource_map[aname] if aname < len(resource_map) else 0
        known = ATTR_NAMES.get(res_id)
        # The platform reads a framework attribute by its id and nothing else.
        # So an attribute is what its id says, whatever it is called; and one
        # that only carries the name of android:debuggable — with another
        # attribute's id, or in the manifest with none at all — does not stand
        # in for the real one. With no id, exported="false" would hide a
        # service Android exports, and debuggable="true" would accuse an app
        # Android does not debug. (Outside the manifest a name with no id is
        # how every attribute is written: <domain-config>, <files-path name=…>.)
        attr_name = known or pool.get(aname) or _SPLIT_ATTR_NAMES.get(res_id, "")
        if not attr_name:
            continue
        if not known and attr_name in _FRAMEWORK_NAMES and (res_id or manifest):
            continue
        text = pool.get(vdata) if vtype == TYPE_STRING else pool.get(raw)
        attr = Attr(attr_name, res_id, vtype, vdata, text)
        if known:
            # A repeated attribute keeps its first value.
            if attr_name not in by_id:
                by_id.add(attr_name)
                el.attrs[attr_name] = attr
        else:
            el.attrs.setdefault(attr_name, attr)
    return el
