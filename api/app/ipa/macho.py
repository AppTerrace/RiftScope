"""The header of a Mach-O file: what an iOS executable says of how it was
built, read from its first bytes.

Only what is asked of it is read: which architectures the file holds, and
for the 64-bit ARM one (the first, where there is none) its flags and load
commands — whether it is position-independent, whether its text is encrypted
(as an App Store download is), whether it is signed, which libraries it
loads. Nothing is disassembled, and the file is hostile input: every offset
is checked against the bytes there are, and a header that does not add up
ends the reading rather than the analysis.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

MH_MAGIC, MH_MAGIC_64 = 0xFEEDFACE, 0xFEEDFACF
FAT_MAGIC, FAT_MAGIC_64 = 0xCAFEBABE, 0xCAFEBABF
CPU_ARM64 = 0x0100000C
CPU_NAMES = {7: "x86", 0x01000007: "x86_64", 12: "armv7", CPU_ARM64: "arm64"}
MH_EXECUTE = 2
MH_ALLOW_STACK_EXECUTION = 0x20000
MH_PIE = 0x200000
LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB = 0xC, 0x80000018
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64 = 0x21, 0x2C
MAX_COMMANDS = 4096
MAX_SLICES = 16
MAX_LIBRARIES = 400
# The blob of a code signature that holds the entitlements, as a property list.
_ENTITLEMENTS_MAGIC = b"\xfa\xde\x71\x71"
MAX_ENTITLEMENTS = 256 * 1024


class NotMachO(ValueError):
    """These bytes are not a Mach-O file, or stop before their header ends."""


@dataclass
class MachO:
    architectures: list[str]
    arch: str  # the slice that was read
    filetype: int
    pie: bool
    stack_execution: bool
    # None: the file says nothing of encryption (a build that was never in
    # the App Store's hands).
    encrypted: bool | None
    signed: bool
    libraries: list[str] = field(default_factory=list)
    # The entitlements the signature carries, as the property list's bytes.
    entitlements: bytes = b""
    # Where the slice read begins and ends in the file.
    offset: int = 0
    size: int = 0


def _slices(data: bytes) -> list[tuple[int, int, int]]:
    """(cputype, offset, size) of each architecture a fat file holds."""
    if len(data) < 8:
        raise NotMachO("too short to be a Mach-O file")
    magic, count = struct.unpack_from(">II", data, 0)
    wide = magic == FAT_MAGIC_64
    if count > MAX_SLICES:
        raise NotMachO("more architectures than a fat file holds")
    out = []
    step = 32 if wide else 20
    for index in range(count):
        at = 8 + index * step
        if at + step > len(data):
            raise NotMachO("the list of architectures stops before its end")
        if wide:
            cputype, _sub, offset, size = struct.unpack_from(">iiQQ", data, at)
        else:
            cputype, _sub, offset, size = struct.unpack_from(">iiII", data, at)
        out.append((cputype & 0xFFFFFFFF, offset, size))
    return out


def read(data: bytes) -> MachO:
    """What the file's header says. ``data`` may be the start of a file that
    is longer: what lies beyond it reads as absent, never as an error."""
    if len(data) < 4:
        raise NotMachO("too short to be a Mach-O file")
    magic_be = struct.unpack_from(">I", data, 0)[0]
    architectures: list[str] = []
    offset, size = 0, len(data)
    if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
        slices = _slices(data)
        if not slices:
            raise NotMachO("a fat file with no architecture in it")
        architectures = [CPU_NAMES.get(cpu, f"cpu {cpu:#x}") for cpu, _o, _s in slices]
        cpu, offset, size = next((s for s in slices if s[0] == CPU_ARM64), slices[0])
    if offset + 28 > len(data):
        raise NotMachO("the architecture's header lies beyond what was read")
    magic = struct.unpack_from("<I", data, offset)[0]
    if magic not in (MH_MAGIC, MH_MAGIC_64):
        raise NotMachO("not a Mach-O file")
    wide = magic == MH_MAGIC_64
    cputype, _sub, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
        "<iiIIII", data, offset + 4
    )
    arch = CPU_NAMES.get(cputype & 0xFFFFFFFF, f"cpu {cputype & 0xFFFFFFFF:#x}")
    out = MachO(
        architectures=architectures or [arch],
        arch=arch,
        filetype=filetype,
        pie=bool(flags & MH_PIE),
        stack_execution=bool(flags & MH_ALLOW_STACK_EXECUTION),
        encrypted=None,
        signed=False,
        offset=offset,
        size=size,
    )
    at = offset + (32 if wide else 28)
    end = min(at + sizeofcmds, len(data))
    for _ in range(min(ncmds, MAX_COMMANDS)):
        if at + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from("<II", data, at)
        if cmdsize < 8 or at + cmdsize > end:
            break
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            _off, _size, cryptid = struct.unpack_from("<III", data, at + 8)
            out.encrypted = cryptid != 0
        elif cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            out.signed = True
            sig_off, sig_size = struct.unpack_from("<II", data, at + 8)
            out.entitlements = _entitlements(data, offset + sig_off, sig_size)
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB) and cmdsize >= 24:
            name_at = struct.unpack_from("<I", data, at + 8)[0]
            if 0 < name_at < cmdsize and len(out.libraries) < MAX_LIBRARIES:
                raw = data[at + name_at : at + cmdsize].split(b"\x00", 1)[0]
                out.libraries.append(raw.decode("utf-8", "replace")[:300])
        at += cmdsize
    return out


def _entitlements(data: bytes, start: int, size: int) -> bytes:
    """The entitlements of a code signature: the property list inside the
    blob that carries them. Empty where the signature lies beyond what was
    read, or carries none."""
    blob = data[start : start + size] if 0 <= start < len(data) else b""
    at = blob.find(_ENTITLEMENTS_MAGIC)
    if at < 0 or at + 8 > len(blob):
        return b""
    length = struct.unpack_from(">I", blob, at + 4)[0]
    if not 8 < length <= MAX_ENTITLEMENTS:
        return b""
    return blob[at + 8 : at + length]


def has_symbol(data: bytes, *names: bytes) -> bool:
    """Whether the file names one of these symbols: a string search, which a
    stripped or encrypted file answers with "no" whatever it was built with
    — the caller says so where it matters."""
    return any(name in data for name in names)
