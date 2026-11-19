"""DEX: the compiled code of an Android app (classes.dex, classes2.dex, …).

The checks do not decompile. They read the tables at the front of the file —
which strings, classes, methods and fields the code refers to — and, for a few
precise questions ("does this class's checkServerTrusted do nothing?"), the
first instructions of one method.

Hostile input: every index and offset is checked against the buffer before it
is used, and a table that claims more rows than the file can hold is cut to
what is there.
"""

from __future__ import annotations

import struct
from array import array
from collections.abc import Callable, Iterator
from dataclasses import dataclass

NO_INDEX = 0xFFFFFFFF
MAX_TABLE_ROWS = 65_536
MAX_INTERFACES = 256
MAX_CLASS_MEMBERS = 20_000
MAX_CODE_UNITS = 4_096
MAX_STRING_BYTES = 64 * 1024
# Decoded strings kept for a second look. Past this they are decoded each time.
MAX_CACHED_TEXT = 64 * 1024 * 1024
# What may be decoded again, uncached, once the cache is full.
MAX_UNCACHED_TEXT = 64 * 1024 * 1024
# Interface names read for all classes together.
MAX_INTERFACE_ROWS = 1_000_000


class DexError(ValueError):
    """Not a DEX file, or damaged beyond reading."""


@dataclass(frozen=True)
class ClassDef:
    name: str  # a type descriptor, e.g. "Lcom/example/TrustAll;"
    superclass: str
    interfaces: tuple[str, ...]
    class_data_off: int


@dataclass(frozen=True)
class Method:
    name: str
    index: int  # into the method id table
    code_off: int  # 0 for an abstract or native method


def pretty(descriptor: str) -> str:
    """``Lcom/example/Foo;`` as ``com.example.Foo``."""
    if descriptor.startswith("L") and descriptor.endswith(";"):
        return descriptor[1:-1].replace("/", ".")
    return descriptor


class DexFile:
    def __init__(self, data: bytes) -> None:
        if len(data) < 0x70 or data[:4] != b"dex\n":
            raise DexError("not a DEX file")
        self.data = data
        n = len(data)
        (
            self._string_count,
            self._string_off,
            self._type_count,
            self._type_off,
            _proto_count,
            _proto_off,
            self._field_count,
            self._field_off,
            self._method_count,
            self._method_off,
            self._class_count,
            self._class_off,
        ) = struct.unpack_from("<12I", data, 0x38)
        # Instructions index types, fields and methods with 16 bits, so a real
        # DEX file never holds more than 65,536 of each; more is a lie.
        cap = MAX_TABLE_ROWS
        # Why not all of the file was read, in sentences: a caller that got no
        # finding from a file it could not read whole must not call it clean.
        self.problems: list[str] = []
        (declared,) = struct.unpack_from("<I", data, 0x20)
        if declared != n:
            self._problem(f"it is {n:,} bytes long and its header says {declared:,}")
        claimed = (
            self._string_count,
            self._type_count,
            self._field_count,
            self._method_count,
            self._class_count,
        )
        self._string_count = self._fit(self._string_off, self._string_count, 4, n)
        self._type_count = min(cap, self._fit(self._type_off, self._type_count, 4, n))
        self._field_count = min(cap, self._fit(self._field_off, self._field_count, 8, n))
        self._method_count = min(cap, self._fit(self._method_off, self._method_count, 8, n))
        self._class_count = min(cap, self._fit(self._class_off, self._class_count, 32, n))
        if claimed != (
            self._string_count,
            self._type_count,
            self._field_count,
            self._method_count,
            self._class_count,
        ):
            self._problem("its tables run past the end of the file")
        # By where the string is, not by its index, and only up to a total:
        # a table can point every index at the same long string.
        self._strings: dict[int, str] = {}
        self._decoded = 0
        self._uncached = 0
        # A class defines each of its fields and methods once, so all classes
        # together cannot define more than the file has. A file that says
        # otherwise (sixty thousand classes sharing one long member list) is
        # read up to that many and no further.
        self._members_left = self._field_count + self._method_count
        self._interfaces_left = MAX_INTERFACE_ROWS
        self._types = array("I")
        self._types.frombytes(data[self._type_off : self._type_off + self._type_count * 4])
        if struct.pack("=H", 1) != struct.pack("<H", 1):  # pragma: no cover — big-endian host
            self._types.byteswap()

    def _problem(self, why: str) -> None:
        if why not in self.problems and len(self.problems) < 5:
            self.problems.append(why)

    @staticmethod
    def _fit(offset: int, count: int, row: int, size: int) -> int:
        if offset <= 0 or offset >= size:
            return 0
        return max(0, min(count, (size - offset) // row))

    # ── Strings and types ────────────────────────────────────────────────────

    def string(self, index: int) -> str:
        if index < 0 or index >= self._string_count:
            return ""
        (off,) = struct.unpack_from("<I", self.data, self._string_off + index * 4)
        hit = self._strings.get(off)
        if hit is not None:
            return hit
        if self._decoded > MAX_CACHED_TEXT:
            # The cache is full, so each further string is decoded every time it
            # is asked for. A real file never gets here; one made of tens of
            # thousands of 64 kB names does, and re-reading those for every
            # class and interface took minutes. Past a second budget the rest
            # read as empty, and the file is reported as not fully read.
            if self._uncached > MAX_UNCACHED_TEXT:
                self._problem("it holds more text than can be read")
                return ""
            value = self._string_at(off)
            self._uncached += len(value)
            return value
        value = self._string_at(off)
        self._decoded += len(value)
        self._strings[off] = value
        return value

    def _string_at(self, off: int) -> str:
        data = self.data
        if off <= 0 or off >= len(data):
            return ""
        # utf16 length as uleb128 (skipped), then MUTF-8 up to a NUL.
        for _ in range(5):
            if off >= len(data):
                return ""
            byte = data[off]
            off += 1
            if not byte & 0x80:
                break
        end = data.find(b"\x00", off, off + MAX_STRING_BYTES)
        if end < 0:
            end = min(len(data), off + MAX_STRING_BYTES)
        # MUTF-8 differs from UTF-8 only for NUL and astral characters; neither
        # occurs in the class and method names the checks compare.
        return data[off:end].decode("utf-8", "replace")

    def type_name(self, index: int) -> str:
        if index < 0 or index >= len(self._types):
            return ""
        return self.string(self._types[index])

    # ── References: what the code names ──────────────────────────────────────

    def method_refs(self) -> Iterator[tuple[int, str, str]]:
        """(method index, class descriptor, method name) for every method the
        code refers to — its own and the platform's and libraries' it calls."""
        table = self.data[self._method_off : self._method_off + self._method_count * 8]
        for i, (class_idx, _proto, name_idx) in enumerate(struct.iter_unpack("<HHI", table)):
            yield i, self.type_name(class_idx), self.string(name_idx)

    def methods_named(self, names: frozenset[str]) -> dict[str, list[tuple[int, str]]]:
        """For each wanted method name that the code refers to: the (method
        index, class descriptor) pairs. Only the name is decoded per row."""
        out: dict[str, list[tuple[int, str]]] = {}
        table = self.data[self._method_off : self._method_off + self._method_count * 8]
        wanted_ids: dict[int, str] = {}
        seen: set[int] = set()
        for i, (class_idx, _proto, name_idx) in enumerate(struct.iter_unpack("<HHI", table)):
            if name_idx not in seen:
                seen.add(name_idx)
                name = self.string(name_idx)
                if name in names:
                    wanted_ids[name_idx] = name
            hit = wanted_ids.get(name_idx)
            if hit is not None:
                out.setdefault(hit, []).append((i, self.type_name(class_idx)))
        return out

    def methods_of(self, owners: frozenset[str]) -> dict[tuple[str, str], list[int]]:
        """(class descriptor, method name) -> the method indexes, for every
        method of ``owners`` the code refers to. Only the class is decoded per
        row, and the name of the rows that are theirs."""
        out: dict[tuple[str, str], list[int]] = {}
        table = self.data[self._method_off : self._method_off + self._method_count * 8]
        theirs: dict[int, str] = {}
        for i, (class_idx, _proto, name_idx) in enumerate(struct.iter_unpack("<HHI", table)):
            owner = theirs.get(class_idx)
            if owner is None:
                owner = theirs[class_idx] = self.type_name(class_idx)
            if owner in owners:
                out.setdefault((owner, self.string(name_idx)), []).append(i)
        return out

    def field_refs_of(self, classes: frozenset[str]) -> set[tuple[str, str]]:
        """(class descriptor, field name) for every field of ``classes`` the
        code refers to."""
        out: set[tuple[str, str]] = set()
        table = self.data[self._field_off : self._field_off + self._field_count * 8]
        for class_idx, _type_idx, name_idx in struct.iter_unpack("<HHI", table):
            owner = self.type_name(class_idx)
            if owner in classes:
                out.add((owner, self.string(name_idx)))
        return out

    def type_descriptors(self) -> Iterator[str]:
        for i in range(len(self._types)):
            yield self.string(self._types[i])

    # ── Classes the app defines ──────────────────────────────────────────────

    def classes(self) -> Iterator[ClassDef]:
        table = self.data[self._class_off : self._class_off + self._class_count * 32]
        for row in struct.iter_unpack("<8I", table):
            class_idx, _flags, super_idx, interfaces_off, _src, _ann, class_data_off, _static = row
            yield ClassDef(
                name=self.type_name(class_idx),
                superclass=self.type_name(super_idx) if super_idx != NO_INDEX else "",
                interfaces=self._type_list(interfaces_off),
                class_data_off=class_data_off,
            )

    def _type_list(self, off: int) -> tuple[str, ...]:
        if off <= 0 or off + 4 > len(self.data):
            return ()
        (size,) = struct.unpack_from("<I", self.data, off)
        if size > MAX_INTERFACES:
            self._problem(f"a class lists more than {MAX_INTERFACES} interfaces")
        size = min(size, MAX_INTERFACES, (len(self.data) - off - 4) // 2)
        if size > self._interfaces_left:
            self._problem("its classes list more interfaces than can be read")
            return ()
        self._interfaces_left -= size
        return tuple(
            self.type_name(idx)
            for (idx,) in struct.iter_unpack("<H", self.data[off + 4 : off + 4 + size * 2])
        )

    def _uleb(self, pos: int) -> tuple[int, int]:
        result = 0
        for shift in range(0, 35, 7):
            if pos >= len(self.data):
                raise DexError("a class runs past the end of the file")
            byte = self.data[pos]
            pos += 1
            result |= (byte & 0x7F) << shift
            if not byte & 0x80:
                break
        return result, pos

    def methods(self, cls: ClassDef) -> list[Method]:
        """The methods ``cls`` defines, with where their code is."""
        pos = cls.class_data_off
        if pos <= 0 or pos >= len(self.data):
            return []
        try:
            static_fields, pos = self._uleb(pos)
            instance_fields, pos = self._uleb(pos)
            direct, pos = self._uleb(pos)
            virtual, pos = self._uleb(pos)
            members = static_fields + instance_fields + direct + virtual
            if members > MAX_CLASS_MEMBERS:
                self._problem(f"a class has more than {MAX_CLASS_MEMBERS:,} members")
                return []
            if members > self._members_left:
                self._problem("its classes list more members than the file defines")
                return []
            self._members_left -= members
            for _ in range(static_fields + instance_fields):
                _, pos = self._uleb(pos)
                _, pos = self._uleb(pos)
            out: list[Method] = []
            for group in (direct, virtual):
                index = 0
                for _ in range(group):
                    diff, pos = self._uleb(pos)
                    _access, pos = self._uleb(pos)
                    code_off, pos = self._uleb(pos)
                    index += diff
                    out.append(Method(self._method_name(index), index, code_off))
            return out
        except DexError as e:
            self._problem(str(e))
            return []

    def _method_name(self, index: int) -> str:
        if index < 0 or index >= self._method_count:
            return ""
        (name_idx,) = struct.unpack_from("<I", self.data, self._method_off + index * 8 + 4)
        return self.string(name_idx)

    def code(self, method: Method) -> tuple[int, ...]:
        """The method's instructions as 16-bit code units (the first
        ``MAX_CODE_UNITS`` of them); empty when it has no code."""
        off = method.code_off
        if off <= 0 or off + 16 > len(self.data):
            return ()
        (units,) = struct.unpack_from("<I", self.data, off + 12)
        units = min(units, MAX_CODE_UNITS, (len(self.data) - off - 16) // 2)
        return struct.unpack_from(f"<{units}H", self.data, off + 16)

    def code_spans(
        self, check: Callable[[], None] = lambda: None
    ) -> list[tuple[int, int, str, int]]:
        """Where each method body the file defines is: (first byte of its
        instructions, the byte past the last, the descriptor of its class,
        the method's index), in file order. It is what says which class an instruction found by
        its bytes belongs to. ``check`` is called as the classes are walked
        (the analysis time limit).

        The walk has a member budget of its own, the size of the one
        :meth:`methods` keeps: a caller that opens some classes a second time
        must not find it spent here."""
        data = self.data
        spans: list[tuple[int, int, str, int]] = []
        kept, self._members_left = self._members_left, self._field_count + self._method_count
        try:
            for n, cls in enumerate(self.classes()):
                if n % 256 == 0:
                    check()
                for method in self.methods(cls):
                    off = method.code_off
                    if off <= 0 or off + 16 > len(data):
                        continue
                    (units,) = struct.unpack_from("<I", data, off + 12)
                    end = min(off + 16 + units * 2, len(data))
                    if end > off + 16:
                        spans.append((off + 16, end, cls.name, method.index))
        finally:
            self._members_left = kept
        spans.sort()
        return spans

    def method_name(self, index: int) -> str:
        return self._method_name(index)

    def frame(self, start: int) -> tuple[int, int]:
        """(registers, of them parameters) of the method whose instructions
        start at ``start`` (a span of :meth:`code_spans`). The parameters are
        the last registers, ``this`` first."""
        if start < 16 or start > len(self.data):
            return 0, 0
        registers, ins = struct.unpack_from("<HH", self.data, start - 16)
        return registers, min(ins, registers)

    def instructions(self, start: int, end: int) -> Iterator[tuple[int, int]]:
        """(where, opcode) of each instruction in ``data[start:end]``, stepped
        through by their widths, so an operand that happens to hold an
        opcode's byte is not read as one. The tables a switch or an array
        keeps in the code are stepped over. The first ``MAX_CODE_UNITS``
        units are read, and an instruction cut off by the end is left out."""
        data = self.data
        end = min(end, len(data), start + MAX_CODE_UNITS * 2)
        pos = start
        while pos + 2 <= end:
            op = data[pos]
            if op == 0x00 and data[pos + 1] in (1, 2, 3) and pos + 8 <= end:
                # Data in the code: a switch table, or an array's values.
                (size,) = struct.unpack_from("<H", data, pos + 2)
                if data[pos + 1] == 1:
                    width = size * 2 + 4
                elif data[pos + 1] == 2:
                    width = size * 4 + 2
                else:
                    (count,) = struct.unpack_from("<I", data, pos + 4)
                    width = (min(count, MAX_CODE_UNITS * 2) * size + 1) // 2 + 4
            else:
                width = _WIDTHS[op]
                if pos + width * 2 <= end:
                    yield pos, op
            pos += width * 2

    def const_strings(self, start: int, end: int) -> list[str]:
        """The string constants the instructions in ``data[start:end]`` load
        (``const-string`` and its jumbo form), in order."""
        out: list[str] = []
        for pos, op in self.instructions(start, end):
            if op == 0x1A:
                out.append(self.string(struct.unpack_from("<H", self.data, pos + 2)[0]))
            elif op == 0x1B:
                out.append(self.string(struct.unpack_from("<I", self.data, pos + 2)[0]))
        return out

    def array_data(self, pos: int) -> bytes | None:
        """The bytes a ``fill-array-data`` instruction at ``pos`` writes into
        a byte array; None when it fills another kind of array, or points
        outside the file."""
        data = self.data
        if pos + 6 > len(data):
            return None
        (offset,) = struct.unpack_from("<i", data, pos + 2)
        at = pos + offset * 2
        if at < 0 or at + 8 > len(data) or data[at] != 0x00 or data[at + 1] != 3:
            return None
        width, count = struct.unpack_from("<HI", data, at + 2)
        if width != 1 or count > 4096 or at + 8 + count > len(data):
            return None
        return data[at + 8 : at + 8 + count]

    def invoke_arguments(self, pos: int, op: int) -> tuple[int, list[int]]:
        """(the method's index, the registers passed) of the invoke
        instruction at ``pos``: ``this`` first where there is one."""
        first, index, last = struct.unpack_from("<HHH", self.data, pos)
        if op >= 0x74:  # the /range forms: a count, and the first register
            return index, list(range(last, last + min(first >> 8, 32)))
        count = first >> 12
        registers = [
            last & 0xF,
            (last >> 4) & 0xF,
            (last >> 8) & 0xF,
            last >> 12,
            (first >> 8) & 0xF,
        ]
        return index, registers[: min(count, 5)]

    def written_register(self, pos: int, op: int) -> int | None:
        """The register the instruction at ``pos`` writes, for the
        instructions that write one (a wide value's second half is not
        counted); None for the rest."""
        unit = self.data[pos + 1]
        if op in _WRITES_NIBBLE:
            return unit & 0xF
        if op in _WRITES_BYTE:
            return unit
        if op in (0x03, 0x06, 0x09):  # move/16 and its kin: vAAAA, vBBBB
            return struct.unpack_from("<H", self.data, pos + 2)[0]
        return None


def _ops(*ranges: tuple[int, int]) -> frozenset[int]:
    return frozenset(op for first, last in ranges for op in range(first, last + 1))


# Instructions whose destination is the low four bits of their second byte…
_WRITES_NIBBLE = _ops(
    (0x01, 0x01), (0x04, 0x04), (0x07, 0x07), (0x12, 0x12), (0x20, 0x21), (0x23, 0x23),
    (0x52, 0x58), (0x7B, 0x8F), (0xB0, 0xCF), (0xD0, 0xD7),
)  # fmt: skip
# …and the ones whose destination is that whole byte.
_WRITES_BYTE = _ops(
    (0x02, 0x02), (0x05, 0x05), (0x08, 0x08), (0x0A, 0x0D), (0x13, 0x1C), (0x22, 0x22),
    (0x2D, 0x31), (0x44, 0x4A), (0x60, 0x66), (0x90, 0xAF), (0xD8, 0xE2),
)  # fmt: skip


def _widths() -> bytes:
    """How many 16-bit units each Dalvik instruction takes, by its opcode
    (https://source.android.com/docs/core/runtime/dalvik-bytecode). An opcode
    that is not one takes one."""
    w = [1] * 256
    for first, last, units in (
        (0x02, 0x02, 2), (0x03, 0x03, 3), (0x05, 0x05, 2), (0x06, 0x06, 3),
        (0x08, 0x08, 2), (0x09, 0x09, 3), (0x13, 0x13, 2), (0x14, 0x14, 3),
        (0x15, 0x16, 2), (0x17, 0x17, 3), (0x18, 0x18, 5), (0x19, 0x1A, 2),
        (0x1B, 0x1B, 3), (0x1C, 0x1C, 2), (0x1F, 0x20, 2), (0x22, 0x23, 2),
        (0x24, 0x26, 3), (0x29, 0x29, 2), (0x2A, 0x2C, 3), (0x2D, 0x3D, 2),
        (0x44, 0x6D, 2), (0x6E, 0x72, 3), (0x74, 0x78, 3), (0x90, 0xAF, 2),
        (0xD0, 0xE2, 2), (0xFA, 0xFB, 4), (0xFC, 0xFD, 3), (0xFE, 0xFF, 2),
    ):  # fmt: skip
        for op in range(first, last + 1):
            w[op] = units
    return bytes(w)


_WIDTHS = _widths()
