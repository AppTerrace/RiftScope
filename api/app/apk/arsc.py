"""resources.arsc: the compiled resource table of an APK.

The manifest refers to resources by id (``@xml/network_security_config``,
``@string/app_name``, ``@bool/is_debug``); this resolves an id to its value.
Only the chunk headers are walked up front. A table can hold millions of
entries across its locale and density configurations, and the checks ask about
a handful of ids, so an entry is read only when it is asked for.

Hostile input, like the rest of the archive: offsets and counts are checked,
reference chains are followed a bounded number of steps.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from app.apk.axml import (
    TYPE_DYNAMIC_REFERENCE,
    TYPE_INT_BOOLEAN,
    TYPE_INT_DEC,
    TYPE_INT_HEX,
    TYPE_REFERENCE,
    TYPE_STRING,
    AxmlError,
    StringPool,
)

RES_TABLE = 0x0002
RES_TABLE_PACKAGE = 0x0200
RES_TABLE_TYPE = 0x0201

_FLAG_SPARSE = 0x01
_FLAG_OFFSET16 = 0x02
_ENTRY_COMPLEX = 0x0001
_ENTRY_COMPACT = 0x0008
_NO_ENTRY = 0xFFFFFFFF

MAX_REFERENCE_DEPTH = 8
MAX_CHUNKS = 200_000
# How many configurations of one resource type are tried for an id.
MAX_CONFIGS_TRIED = 256
# Entry lookups across one analysis; past this, references stay unresolved.
MAX_LOOKUPS = 100_000


class ArscError(ValueError):
    """Not a resource table, or damaged beyond reading."""


@dataclass(frozen=True)
class _TypeChunk:
    offset: int  # of the chunk header
    header_size: int
    size: int
    flags: int
    entry_count: int
    entries_start: int
    default_config: bool
    # The API level of a configuration that asks for nothing else
    # (values-v23); 0 for the default and for every other configuration.
    sdk_only: int = 0


def _sdk_only(config: bytes) -> int:
    """The sdkVersion of a configuration that is qualified by nothing else.
    ``config`` is a ResTable_config after its size field: imsi, locale,
    screen type, input, screen size (4 bytes each), then the version."""
    if len(config) < 22:
        return 0
    (sdk,) = struct.unpack_from("<H", config, 20)
    rest = config[:20] + config[22:]
    return sdk if sdk and not any(rest) else 0


class ResourceTable:
    def __init__(self, data: bytes) -> None:
        if len(data) < 12 or struct.unpack_from("<H", data, 0)[0] != RES_TABLE:
            raise ArscError("not a resource table")
        self._data = data
        self.strings: StringPool | None = None
        # package id -> resource type id -> its chunks, default configuration first
        self._types: dict[int, dict[int, list[_TypeChunk]]] = {}
        self._lookups = 0
        # The table stops before its end: what it holds was read, and a value
        # it does not give may be in the part that is missing.
        self.truncated = False
        try:
            (declared,) = struct.unpack_from("<I", data, 4)
            self.truncated = declared > len(data)
            self._read_chunks()
        except (struct.error, IndexError, OverflowError) as e:
            raise ArscError(f"the resource table is damaged ({type(e).__name__})") from e
        # The order a value is looked for in: what a current device sees. A
        # resource given again for newer Android (values-v23) is the one in
        # force there, so the newest of those first; then the default; then
        # the configurations for a locale, a screen, a night mode.
        for types in self._types.values():
            for bucket in types.values():
                bucket.sort(
                    key=lambda c: (
                        (0, -c.sdk_only) if c.sdk_only else (1 if c.default_config else 2, 0)
                    )
                )
        if self.strings is None:
            raise ArscError("the resource table has no string pool")

    def _read_chunks(self) -> None:
        data = self._data
        (header_size,) = struct.unpack_from("<H", data, 2)
        pos = max(header_size, 12)
        chunks = 0
        while pos + 8 <= len(data):
            kind, chunk_header, size = struct.unpack_from("<HHI", data, pos)
            if size < 8 or chunk_header < 8 or chunk_header > size or pos + size > len(data):
                self.truncated = True
                break
            chunks += 1
            if kind == 0x0001 and self.strings is None:
                try:
                    self.strings = StringPool(data, pos)
                except AxmlError as e:
                    raise ArscError(str(e)) from e
            elif kind == RES_TABLE_PACKAGE:
                chunks = self._package(pos, chunk_header, size, chunks)
            if chunks > MAX_CHUNKS:
                break
            pos += size

    def _package(self, start: int, header_size: int, size: int, chunks: int) -> int:
        data = self._data
        if header_size < 12:
            return chunks
        (package_id,) = struct.unpack_from("<I", data, start + 8)
        types = self._types.setdefault(package_id & 0xFF, {})
        end = start + size
        pos = start + header_size
        while pos + 8 <= end:
            kind, chunk_header, chunk_size = struct.unpack_from("<HHI", data, pos)
            if (
                chunk_size < 8
                or chunk_header < 8
                or chunk_header > chunk_size
                or pos + chunk_size > end
            ):
                self.truncated = True
                break
            chunks += 1
            if chunks > MAX_CHUNKS:
                break
            if kind == RES_TABLE_TYPE and chunk_header >= 24:
                type_id, flags, _reserved, entry_count, entries_start = struct.unpack_from(
                    "<BBHII", data, pos + 8
                )
                (config_size,) = struct.unpack_from("<I", data, pos + 20)
                config = data[pos + 24 : pos + 20 + min(config_size, chunk_header - 20)]
                chunk = _TypeChunk(
                    offset=pos,
                    header_size=chunk_header,
                    size=chunk_size,
                    flags=flags,
                    entry_count=entry_count,
                    entries_start=entries_start,
                    default_config=not any(config),
                    sdk_only=_sdk_only(config),
                )
                types.setdefault(type_id, []).append(chunk)
            pos += chunk_size
        return chunks

    # ── Lookup ───────────────────────────────────────────────────────────────

    def _entry_offset(self, chunk: _TypeChunk, index: int) -> int | None:
        """Where entry ``index`` starts in the file, or None when this
        configuration has no value for it."""
        data = self._data
        table = chunk.offset + chunk.header_size
        end = chunk.offset + chunk.size
        if chunk.flags & _FLAG_SPARSE:
            # (entry index, offset / 4) pairs, sorted by index: bisect.
            low, high = 0, min(chunk.entry_count, (end - table) // 4)
            while low < high:
                mid = (low + high) // 2
                idx, off = struct.unpack_from("<HH", data, table + mid * 4)
                if idx == index:
                    return chunk.offset + chunk.entries_start + off * 4
                if idx < index:
                    low = mid + 1
                else:
                    high = mid
            return None
        if index >= chunk.entry_count:
            return None
        if chunk.flags & _FLAG_OFFSET16:
            at = table + index * 2
            if at + 2 > end:
                return None
            (off16,) = struct.unpack_from("<H", data, at)
            if off16 == 0xFFFF:
                return None
            return chunk.offset + chunk.entries_start + off16 * 4
        at = table + index * 4
        if at + 4 > end:
            return None
        (off,) = struct.unpack_from("<I", data, at)
        if off == _NO_ENTRY:
            return None
        return chunk.offset + chunk.entries_start + off

    def _value(self, chunk: _TypeChunk, index: int) -> tuple[int, int] | None:
        """(data type, data) of a simple entry; None for a missing or complex one."""
        at = self._entry_offset(chunk, index)
        end = chunk.offset + chunk.size
        if at is None or at < chunk.offset or at + 8 > end:
            return None
        size, flags = struct.unpack_from("<HH", self._data, at)
        if flags & _ENTRY_COMPACT:
            # key in the size field, data type in the flags' high byte.
            (value,) = struct.unpack_from("<I", self._data, at + 4)
            return flags >> 8, value
        if flags & _ENTRY_COMPLEX:
            return None  # a style, array or plural: not a single value
        at += max(size, 8)
        if at + 8 > end:
            return None
        _vsize, _res0, vtype, value = struct.unpack_from("<HBBI", self._data, at)
        return vtype, value

    def _read_value(
        self, chunk: _TypeChunk, res_id: int, depth: int
    ) -> tuple[bool, str | bool | int | None]:
        """(whether this configuration gives ``res_id`` a value, the value —
        None when it cannot be told)."""
        strings = self.strings
        if strings is None:
            return False, None
        try:
            found = self._value(chunk, res_id & 0xFFFF)
        except (struct.error, IndexError):
            found = None  # a damaged entry: as if this configuration had none
        if found is None:
            return False, None
        vtype, value = found
        if vtype == TYPE_STRING:
            try:
                return True, strings.get(value)
            except AxmlError:
                return True, None  # more text than is read: not resolved
        if vtype in (TYPE_REFERENCE, TYPE_DYNAMIC_REFERENCE):
            if value == 0:
                return True, None
            return True, self.resolve(value, depth + 1)
        if vtype == TYPE_INT_BOOLEAN:
            return True, value != 0
        if vtype in (TYPE_INT_DEC, TYPE_INT_HEX):
            return True, value
        return True, None

    def resolve(self, res_id: int, _depth: int = 0) -> str | bool | int | None:
        """The value of a resource id in the default configuration (or the
        first configuration that has one): a string, a file path for a file
        resource, a boolean or an integer. None when it cannot be told."""
        if _depth > MAX_REFERENCE_DEPTH or self.strings is None:
            return None
        chunks = self._types.get(res_id >> 24, {}).get((res_id >> 16) & 0xFF, [])
        for chunk in chunks[:MAX_CONFIGS_TRIED]:
            # A manifest can hold thousands of references and a table hundreds
            # of configurations per type: the product is bounded here.
            self._lookups += 1
            if self._lookups > MAX_LOOKUPS:
                return None
            has, value = self._read_value(chunk, res_id, _depth)
            if has:
                return value
        return None

    def variants(self, res_id: int) -> list[str | bool | int | None]:
        """Every distinct value the configurations of the table give
        ``res_id``, in the order :meth:`resolve` tries them (so the first is
        what it returns). A value that cannot be told is None; [None] when
        nothing could be read.

        A flag the manifest takes from a resource can be false by default and
        true for one locale or one screen size: which a device sees is the
        device's affair, and the caller decides which one to judge."""
        if self.strings is None:
            return [None]
        out: list[str | bool | int | None] = []
        chunks = self._types.get(res_id >> 24, {}).get((res_id >> 16) & 0xFF, [])
        for chunk in chunks[:MAX_CONFIGS_TRIED]:
            self._lookups += 1
            if self._lookups > MAX_LOOKUPS:
                # Not all configurations were asked: what the rest say is unknown.
                if None not in out:
                    out.append(None)
                break
            has, value = self._read_value(chunk, res_id, 0)
            if has and not any(value is v or (value == v and type(value) is type(v)) for v in out):
                out.append(value)
        return out or [None]
