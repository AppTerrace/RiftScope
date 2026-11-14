"""Bounded reads from an APK, which is a ZIP archive and is treated as hostile input.

An uploaded file is whatever the uploader made it: a ZIP bomb, an archive with
a million entries, an entry that claims one size and inflates to another.
Nothing here extracts to disk or trusts a declared size. Every read is capped
per entry, counted against one budget for the whole analysis, and refused once
the analysis deadline has passed.
"""

from __future__ import annotations

import struct
import time
import zipfile
from dataclasses import dataclass
from typing import BinaryIO

MB = 1024 * 1024


class ApkError(Exception):
    """The upload is not an APK this analyser can read. The message is shown to
    the uploader."""


class Incomplete(Exception):
    """A read was refused by a limit; the check that asked is left unfinished
    and says why."""


@dataclass(frozen=True)
class Limits:
    max_entries: int = 100_000
    # One entry, inflated. The largest things read whole are DEX files and
    # native libraries.
    max_entry_bytes: int = 96 * MB
    # Everything read across one analysis, inflated.
    max_total_bytes: int = 1024 * MB
    # A real manifest is well under a megabyte; every attribute read costs memory.
    max_manifest_bytes: int = 4 * MB
    # The resource table. No more than ``max_entry_bytes``: every read is held
    # to that, so a larger number here would never apply.
    max_resources_bytes: int = 96 * MB
    max_dex_files: int = 100
    # Wall-clock budget for one analysis.
    seconds: float = 120.0


_EOCD = b"PK\x05\x06"
_CD_ENTRY = b"PK\x01\x02"
_ZIP64_EOCD = b"PK\x06\x06"
_ZIP64_LOCATOR = b"PK\x06\x07"
_ZIP64_EOCD_SIZE = 56
_ZIP64_LOCATOR_SIZE = 20


def _count_entries(path: str, stop_after: int) -> int:
    try:
        with open(path, "rb") as fh:
            return count_entries(fh, stop_after)
    except OSError:
        return 0


def count_entries(fh: BinaryIO, stop_after: int) -> int:
    """How many entries the archive's central directory lists, counted by
    walking it — up to one past ``stop_after``. 0 when the directory cannot be
    found this way (no end record): zipfile then says what the file is.

    A ZIP64 end record is followed where zipfile follows it. It is what an
    archive with more than 65,535 entries has, so not counting those was not
    counting the only archives the limit is for: a 46 MB file listing a
    million entries cost 430 MB before anything refused it."""
    try:
        fh.seek(0, 2)
        size = fh.tell()
        tail_len = min(size, 65_535 + 22)
        fh.seek(size - tail_len)
        tail = fh.read(tail_len)
        at = tail.rfind(_EOCD)
        if at < 0 or at + 22 > len(tail):
            return 0
        cd_size, cd_offset = struct.unpack_from("<II", tail, at + 12)
        eocd = size - tail_len + at
        cd_end = eocd
        # zipfile looks for the ZIP64 locator right before the end record,
        # and the ZIP64 end record right before that, whatever the 32-bit
        # fields say. So does this.
        if eocd >= _ZIP64_LOCATOR_SIZE + _ZIP64_EOCD_SIZE:
            fh.seek(eocd - _ZIP64_LOCATOR_SIZE - _ZIP64_EOCD_SIZE)
            record = fh.read(_ZIP64_EOCD_SIZE + _ZIP64_LOCATOR_SIZE)
            if (
                len(record) == _ZIP64_EOCD_SIZE + _ZIP64_LOCATOR_SIZE
                and record[:4] == _ZIP64_EOCD
                and record[_ZIP64_EOCD_SIZE : _ZIP64_EOCD_SIZE + 4] == _ZIP64_LOCATOR
            ):
                (cd_size,) = struct.unpack_from("<Q", record, 40)
                cd_end = eocd - _ZIP64_LOCATOR_SIZE - _ZIP64_EOCD_SIZE
            elif cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
                return 0  # says ZIP64, has no ZIP64 record: zipfile's to refuse
        if cd_size > cd_end:
            return 0
        # Where it is, not where it says it is: data may stand in front of
        # the archive, and zipfile allows for that the same way.
        pos = cd_end - cd_size
        count = 0
        while pos + 46 <= cd_end:
            fh.seek(pos)
            header = fh.read(46)
            if len(header) < 46 or header[:4] != _CD_ENTRY:
                break
            count += 1
            if count > stop_after:
                break
            name, extra, comment = struct.unpack_from("<HHH", header, 28)
            pos += 46 + name + extra + comment
        return count
    except (OSError, struct.error):
        return 0


class ApkArchive:
    """The archive, opened read-only, with the limits applied to every read."""

    def __init__(self, path: str, limits: Limits | None = None) -> None:
        self.limits = limits or Limits()
        self._deadline = time.monotonic() + self.limits.seconds
        self._spent = 0
        # Counted before zipfile reads the directory: it builds an object for
        # every entry before anyone can say there are too many.
        listed = _count_entries(path, self.limits.max_entries)
        if listed > self.limits.max_entries:
            raise ApkError(
                f"The archive lists more than {self.limits.max_entries} entries; "
                "that many are not accepted"
            )
        try:
            self._zip = zipfile.ZipFile(path)
        except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError, RuntimeError) as e:
            # NotImplementedError: a "version needed" zipfile does not know.
            raise ApkError("This file is not a ZIP archive, so it is not an APK") from e
        infos = self._zip.infolist()
        if len(infos) > self.limits.max_entries:
            self._zip.close()
            raise ApkError(
                f"The archive holds {len(infos)} entries; at most "
                f"{self.limits.max_entries} are accepted"
            )
        # A name listed twice: the last entry wins, as in zipfile.getinfo().
        self._infos: dict[str, zipfile.ZipInfo] = {}
        # Names the archive lists more than once. Which of them a reader takes
        # is the reader's choice — the last here, not always so on a device —
        # so what was analysed under such a name may not be what runs.
        self.duplicated: set[str] = set()
        for i in infos:
            if i.is_dir():
                continue
            if i.filename in self._infos:
                self.duplicated.add(i.filename)
            self._infos[i.filename] = i
        self.duplicate_names = len(self.duplicated)
        # Where the central directory starts: the APK Signing Block sits just
        # before it (app/apk/signing.py).
        self.central_directory_offset: int = int(getattr(self._zip, "start_dir", 0) or 0)
        self.path = path

    def close(self) -> None:
        self._zip.close()

    def __enter__(self) -> ApkArchive:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @property
    def names(self) -> list[str]:
        return list(self._infos)

    def has(self, name: str) -> bool:
        return name in self._infos

    def declared_size(self, name: str) -> int:
        info = self._infos.get(name)
        return info.file_size if info is not None else 0

    def check_deadline(self) -> None:
        if time.monotonic() > self._deadline:
            raise Incomplete(f"the analysis time limit of {self.limits.seconds:.0f} s was reached")

    def budget_left(self) -> int:
        """How many more inflated bytes this analysis may read."""
        return max(0, self.limits.max_total_bytes - self._spent)

    def charge(self, size: int) -> None:
        """Count ``size`` bytes inflated outside :meth:`read` — the entries of
        an archive inside the APK — against the budget of the analysis."""
        self._spent += max(0, size)

    def read(self, name: str, limit: int | None = None) -> bytes:
        """The inflated bytes of one entry. Raises :class:`Incomplete` when the
        entry is larger than ``limit``, the analysis budget is spent or the
        deadline has passed; :class:`KeyError` when there is no such entry."""
        info = self._infos[name]
        self.check_deadline()
        cap = min(limit or self.limits.max_entry_bytes, self.limits.max_entry_bytes)
        if info.file_size > cap:
            raise Incomplete(f"{name} is larger than {cap // MB} MB")
        left = self.limits.max_total_bytes - self._spent
        if left <= 0:
            raise Incomplete(
                f"more than {self.limits.max_total_bytes // MB} MB of the archive was read"
            )
        want = min(cap, left)
        try:
            with self._zip.open(info) as fh:
                # One byte more than allowed: an entry that inflates past its
                # declared size is caught here, not after it filled memory.
                data = fh.read(want + 1)
        except Incomplete:
            raise
        except Exception as e:  # noqa: BLE001 — corrupt, encrypted or unsupported entry
            raise Incomplete(f"{name} could not be read ({type(e).__name__})") from e
        self._spent += min(len(data), want)
        if len(data) > want:
            if want < cap:
                raise Incomplete(
                    f"more than {self.limits.max_total_bytes // MB} MB of the archive was read"
                )
            raise Incomplete(f"{name} is larger than {cap // MB} MB")
        return data
