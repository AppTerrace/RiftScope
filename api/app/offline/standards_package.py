"""Standards delivered as data: the ``taxonomy`` package.

The Update Server publishes published standards (a new CWE list, a new ATT&CK
version, a new edition of a Top 10) as files of the ``taxonomy`` package, in
the layout ``riftscope-standards/1`` (the Update Server's
docs/taxonomy-package.md)::

    content/standards.json           the index: one entry per file
    content/standards/<name>.json    one file per version of a standard, in
                                     the form app/standards_registry.py reads

This module is the reader that document describes. A package is checked in
the six steps of its section 6 before anything of it is put in use:

1. no index and no file under ``standards/``: the release holds no standards;
   one without the other refuses the package;
2. the index is at most 1 MiB, a JSON object in this format, listing 1 to 500
   entries;
3. every entry has the listed fields and no other, each in its form, and no
   two name the same file or the same version of a standard;
4. no file under ``standards/`` is unlisted, and none that is listed is
   missing;
5. every file has the size and SHA-256 its entry states, and says of itself
   what the entry says;
6. the files are read by the readers the application reads its standards
   with (:func:`trial`), in a process of its own, so that a file one of them
   cannot use refuses the package (code ``validation``) and never reaches the
   running application.

What the reader decides (the same document, section 7):

* **A version this RiftScope ships** is left out. The file that ships stays in
  use: it is the one this release of RiftScope was tested with, and a report's
  manifest keeps naming the same digest.
* **Which version is in use** is not decided here. The registry holds every
  version; what picks one (the newest CWE list, the edition a project chose)
  is the code that reads that standard, and a newer file changes what "the
  newest" is.
* **A standard that is gone** from a newer release is no longer read. A
  report made with it still names it by digest (app/mappings.py).
* **Where the files are kept**: with the release, under the offline data
  directory (app/offline/packages.py); the files are read from there.

A process learns which release is in use from the database
(:func:`keep_in_step`): the one that imported a package at once, the others
within :data:`STEP_SECONDS`.
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app import standards_registry as registry
from app.offline.defs import DefinitionError

log = logging.getLogger("riftscope.standards")

PACKAGE = "taxonomy"
FORMAT = "riftscope-standards/1"
INDEX_FILE = "standards.json"
DIRECTORY = "standards"

MAX_FILES = 500
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_INDEX_BYTES = 1024 * 1024
MAX_TITLE = 300
MAX_SOURCE = 2000

_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}\.json$")
_ID = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
_VERSION = re.compile(r"^\S(?:.{0,118}\S)?$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_TEXT_FIELDS = ("id", "version", "kind", "title", "sha256", "source", "retrieved")
_FIELDS = frozenset({"file", "size", "published", *_TEXT_FIELDS})

# How long the readers may take with a release's files before it is refused.
TRIAL_SECONDS = 300
# How often a process asks the database which release is in use.
STEP_SECONDS = 30.0


@dataclass(frozen=True)
class Entry:
    """One standard file, as the index lists it."""

    file: str  # "standards/<name>.json"
    id: str
    version: str
    kind: str
    title: str
    sha256: str
    size: int
    source: str
    retrieved: str
    published: str = ""

    @property
    def key(self) -> tuple[str, str]:
        return (self.id, self.version)

    @property
    def name(self) -> str:
        return self.file[len(DIRECTORY) + 1 :]


def _day(value: Any) -> str | None:
    """``value`` when it is a calendar date written YYYY-MM-DD, else None."""
    if not isinstance(value, str):
        return None
    try:
        day = date.fromisoformat(value).isoformat()
    except ValueError:
        return None
    return day if day == value else None


def read_index(body: bytes) -> list[Entry]:
    """The entries of a ``standards.json``, each held to its form (steps 2
    and 3). Raises DefinitionError."""
    if len(body) > MAX_INDEX_BYTES:
        raise DefinitionError(f"{INDEX_FILE} is larger than {MAX_INDEX_BYTES // 1024} KB")
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise DefinitionError(f"{INDEX_FILE} is not JSON") from e
    if not isinstance(doc, dict):
        raise DefinitionError(f"{INDEX_FILE} is not a JSON object")
    if doc.get("format") != FORMAT:
        # Another layout is one a newer RiftScope reads.
        raise DefinitionError(
            f"{INDEX_FILE} is not in the format {FORMAT}; this RiftScope cannot read it",
            "schema",
        )
    listed = doc.get("standards")
    if not isinstance(listed, list) or not 0 < len(listed) <= MAX_FILES:
        raise DefinitionError(f"{INDEX_FILE} lists 1 to {MAX_FILES} standards")
    out: list[Entry] = []
    files: set[str] = set()
    keys: set[tuple[str, str]] = set()
    for i, item in enumerate(listed):
        at = f"{INDEX_FILE} standards[{i}]"
        if not isinstance(item, dict):
            raise DefinitionError(f"{at} is not an object")
        unknown = sorted(str(k)[:40] for k in set(item) - _FIELDS)
        if unknown:
            raise DefinitionError(f"{at} has unknown field(s): {', '.join(unknown)}")
        file = item.get("file")
        if (
            not isinstance(file, str)
            or not file.startswith(DIRECTORY + "/")
            or not _NAME.match(file[len(DIRECTORY) + 1 :])
        ):
            raise DefinitionError(f"{at}.file is not {DIRECTORY}/<name>.json")
        for key in _TEXT_FIELDS:
            if not isinstance(item.get(key), str) or not item[key]:
                raise DefinitionError(f"{at}.{key} is not text")
        size = item.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= MAX_FILE_BYTES:
            raise DefinitionError(f"{at}.size is not a file's size")
        if (
            not _ID.match(item["id"])
            or not _VERSION.match(item["version"])
            or item["kind"] not in registry.KINDS
            or not _SHA256.match(item["sha256"])
            or _day(item["retrieved"]) is None
        ):
            raise DefinitionError(f"{at} does not describe a standard file")
        published = item.get("published", "")
        if published != "" and _day(published) is None:
            raise DefinitionError(f"{at}.published is not a date")
        entry = Entry(
            file=file,
            id=item["id"],
            version=item["version"],
            kind=item["kind"],
            title=item["title"],
            sha256=item["sha256"],
            size=size,
            source=item["source"],
            retrieved=item["retrieved"],
            published=published,
        )
        if file in files or entry.key in keys:
            raise DefinitionError(f"{at} repeats a file, or a version of a standard")
        files.add(file)
        keys.add(entry.key)
        out.append(entry)
    return out


def _carried(content_dir: str) -> list[str]:
    """Everything under ``standards/``, as paths of the package."""
    found: list[str] = []
    top = os.path.join(content_dir, DIRECTORY)
    for root, _dirs, files in os.walk(top):
        for name in files:
            rel = os.path.relpath(os.path.join(root, name), content_dir)
            found.append(rel.replace(os.sep, "/"))
    return sorted(found)


def _says(path: Path, entry: Entry) -> None:
    """Hold one file to its entry (step 5)."""
    try:
        size = path.stat().st_size
    except OSError as e:
        raise DefinitionError(f"{entry.file} cannot be read") from e
    if size != entry.size:
        raise DefinitionError(f"{entry.file} is not the file {INDEX_FILE} lists")
    try:
        read = registry.read(path)
    except OSError as e:
        raise DefinitionError(f"{entry.file} cannot be read") from e
    except registry.RegistryError as e:
        raise DefinitionError(f"{entry.file} is not a standard file: {str(e)[:300]}") from e
    if read.sha256 != entry.sha256:
        raise DefinitionError(f"{entry.file} is not the file {INDEX_FILE} lists")
    if len(read.title) > MAX_TITLE or len(read.source) > MAX_SOURCE:
        raise DefinitionError(f"{entry.file}: its title or its source is too long")
    said = (
        read.id,
        read.version,
        read.kind,
        read.title,
        read.source,
        _day(read.retrieved) or "",
        _day(read.document.get("published")) or "",
    )
    listed = (
        entry.id,
        entry.version,
        entry.kind,
        entry.title,
        entry.source,
        entry.retrieved,
        entry.published,
    )
    if said != listed:
        raise DefinitionError(f"{entry.file} does not say what {INDEX_FILE} says of it")


def check(content_dir: str) -> list[Entry]:
    """Steps 1 to 5 on a package's content, or on an installed release.
    Returns the entries; an empty list for content that holds no standards.
    Raises DefinitionError."""
    index = os.path.join(content_dir, INDEX_FILE)
    carried = _carried(content_dir)
    if not os.path.isfile(index):
        if carried:
            raise DefinitionError(f"The package holds {carried[0]} and no {INDEX_FILE}")
        return []
    if os.path.getsize(index) > MAX_INDEX_BYTES:
        raise DefinitionError(f"{INDEX_FILE} is larger than {MAX_INDEX_BYTES // 1024} KB")
    with open(index, "rb") as fh:
        entries = read_index(fh.read(MAX_INDEX_BYTES + 1))
    listed = {e.file for e in entries}
    unlisted = [p for p in carried if p not in listed]
    if unlisted:
        raise DefinitionError(f"{unlisted[0]} is not listed in {INDEX_FILE}")
    if sum(e.size for e in entries) > MAX_TOTAL_BYTES:
        raise DefinitionError(
            f"The standard files hold more than {MAX_TOTAL_BYTES // (1024 * 1024)} MB together"
        )
    for entry in entries:
        path = Path(content_dir, DIRECTORY, entry.name)
        if not path.is_file() or path.is_symlink():
            raise DefinitionError(f"{entry.file} is listed in {INDEX_FILE} and not in the package")
        _says(path, entry)
    return entries


def new_here(entries: list[Entry]) -> list[Entry]:
    """The entries this RiftScope does not ship: the ones that are read."""
    shipped = registry.built_in()
    return [e for e in entries if e.key not in shipped]


# ── step 6: the readers, in a process of their own ───────────────────────────


def _read_like_the_application(paths: list[Path]) -> None:
    """Read ``paths`` with what ships, the way the application does at its
    start and when a finding is filed. Raises whatever a reader raises."""
    # The modules that work something out from the registry.
    from app import (  # noqa: F401
        attack,
        compliance,
        cwe,
        mappings,
        methodology,
        methods,
        provisions,
        top10,
    )

    registry.deliver(paths)
    read = {standard.path for standard in registry.everything()}
    for path in paths:
        if path not in read:
            # Left out by the registry: it could not be read, or says a
            # version that is read from another file.
            raise registry.RegistryError(f"{path.name} is not read")
    registry.warm()
    for which in top10.lists():
        top10.categories(which)
    for edition in top10.editions():
        top10.from_cwe("CWE-79", edition)
    for which in top10.api_lists():
        top10.api_category("CWE-639", which)
    for which in top10.ai_lists():
        top10.ai_ours(which)
    top10.derived("CWE-79", "")
    top10.derived("CWE-639", "", api=True)
    cwe.title()
    cwe.entry(79)
    cwe.still_filed()
    listed = attack.installed()
    if listed is not None:
        for technique_id in list(listed.document.get("techniques") or {})[:50]:
            attack.technique(technique_id)


def trial(content_dir: str, entries: list[Entry]) -> None:
    """Step 6. The files this RiftScope would read are read, with everything
    that ships, by a process started for it: the running application's
    registry is not touched, and a file that stops a reader stops only that
    process. Raises DefinitionError."""
    paths = [os.path.join(content_dir, DIRECTORY, e.name) for e in new_here(entries)]
    if not paths:
        return
    api_root = str(Path(__file__).resolve().parents[2])
    try:
        done = subprocess.run(  # noqa: S603 - our own interpreter and module, no shell
            [sys.executable, "-m", "app.offline.standards_package", *paths],
            cwd=api_root,
            capture_output=True,
            text=True,
            timeout=TRIAL_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        raise DefinitionError(
            f"The standard files were not read within {TRIAL_SECONDS} seconds"
        ) from e
    if done.returncode != 0:
        said = (done.stdout.strip().splitlines() or ["the reader stopped without a reason"])[-1]
        if done.returncode != _REFUSED:
            log.error("reading a standards package failed: %s", done.stderr[-2000:])
            said = "the reader stopped; the application log has the reason"
        raise DefinitionError(f"A standard file cannot be used: {said[:400]}")


_REFUSED = 3


def main(argv: list[str]) -> int:
    """``python -m app.offline.standards_package <file> …``: read the files
    as the application would. Says why not on one line, and exits 3."""
    try:
        _read_like_the_application([Path(p) for p in argv])
    except Exception as exc:  # noqa: BLE001 - whatever a reader raises is the answer
        print(f"{type(exc).__name__}: {' '.join(str(exc).split())[:400]}")  # noqa: T201
        return _REFUSED
    return 0


# ── the release in use ───────────────────────────────────────────────────────


def in_use(release_dir: str) -> list[Path]:
    """The files of an installed release that are read: those it lists, less
    the versions this RiftScope ships. A release whose files no longer are
    what its index says (they were damaged on disk) gives none, which is
    logged: the application then reads what ships, not half a release."""
    try:
        entries = check(release_dir)
    except DefinitionError as e:
        log.error("the standards of the installed %s release are not read: %s", PACKAGE, e)
        return []
    return [Path(release_dir, DIRECTORY, e.name) for e in new_here(entries)]


_lock = threading.Lock()
_mark: tuple[int, str] | None = None
_asked_at = 0.0


def sync(db: Session) -> bool:
    """Read the standards of the release in use, and no other. Returns whether
    the set of files read changed."""
    from app.offline import packages

    global _mark, _asked_at
    row = packages.active_one(db, PACKAGE)
    mark = (row.sequence, row.sha256) if row is not None else None
    with _lock:
        _asked_at = time.monotonic()
        if mark == _mark:
            return False
        files = in_use(packages.path_of(row)) if row is not None else []
        changed = registry.deliver(files)
        _mark = mark
    if changed:
        log.info(
            "standards from the %s package: %d file(s) read (release %s)",
            PACKAGE,
            len(files),
            row.version if row is not None else "none",
        )
    return changed


def keep_in_step(db: Session) -> None:
    """:func:`sync`, at most every :data:`STEP_SECONDS`: how a process that
    did not import a package learns of it. Never at the cost of the request
    or the pass it is part of."""
    if time.monotonic() - _asked_at < STEP_SECONDS:
        return
    try:
        sync(db)
    except Exception:  # noqa: BLE001
        log.exception("could not look up the standards package in use")
        db.rollback()


def forget() -> None:
    """Read only what ships again, until the next :func:`sync` (tests)."""
    global _mark, _asked_at
    with _lock:
        registry.deliver(())
        _mark = None
        _asked_at = 0.0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
