"""Every published standard the product reads, as versioned data.

A standard is a JSON file under ``app/standards``. Nothing in the code names
a file: the loader reads the directory, and a file says of itself what it is.

    id         which standard, the same for every version of it
               (``owasp_top10``)
    version    which version, as its publisher writes it (``2025``, ``4.0.1``)
    kind       how it is read (:data:`KINDS`)
    standard   its title
    source     where it was read
    retrieved  the day it was read (ISO date)

and optionally ``published`` (the day the publisher issued this version),
``published_at`` (the page a reader is sent to), ``license`` and ``note``.
The rest of the file is the standard's content, in the shape its kind has.

So a new version of a standard is a new file. What reads a kind (app/top10.py
for ``weakness_list``) asks here for every version there is, and a version
that was added is read like the ones before it. A file that does not say
these things, or says what another file already says, stops the loader, and
with it the application: a table half read would file findings wrongly
without a word.

A file is known by its digest (SHA-256 of its bytes), which a report's
manifest carries (app/mappings.py): the same version read from a changed
file is a different entry there.

:func:`also_read` adds a directory for the length of a ``with`` block. It is how
the tests show that a made-up version maps findings with no change to code.

:func:`deliver` names files a signed package brought (the ``taxonomy``
package, app/offline/standards_package.py). They are read after the files
that ship, and by other rules: a delivered file that cannot be read is left
out and logged instead of stopping the application, and one that says an id
and version already read is left out, so the file that ships stays in use.

docs/adr/0021-standards-registry.md has the decision.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import logging
import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date
from functools import cache
from pathlib import Path
from typing import Any

BUILT_IN = Path(__file__).parent / "standards"

# How a file is read.
WEAKNESS_LIST = "weakness_list"  # categories, each with the CWEs mapped to it
CONTROLS = "controls"  # a framework's controls, by identifier
REQUIREMENTS = "requirements"  # requirement identifiers by chapter and section
REGULATION = "regulation"  # provisions of a regulator's instrument
CATALOGUE = "catalogue"  # a list of identifiers and names (CWE)
TECHNIQUES = "techniques"  # tactics and techniques (ATT&CK)
PHASES = "phases"  # the phases of a testing method
TESTING_GUIDE = "testing_guide"  # test cases by identifier
CROSSWALK = "crosswalk"  # our own choices between or within standards
KINDS = (
    WEAKNESS_LIST,
    CONTROLS,
    REQUIREMENTS,
    REGULATION,
    CATALOGUE,
    TECHNIQUES,
    PHASES,
    TESTING_GUIDE,
    CROSSWALK,
)

_ID = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
_VERSION = re.compile(r"^\S(?:.{0,118}\S)?$")
_REQUIRED = ("id", "version", "kind", "standard", "source", "retrieved")


class RegistryError(ValueError):
    """A file under a standards directory that cannot be read as one."""


@dataclass(frozen=True)
class Standard:
    id: str
    version: str
    kind: str
    title: str
    source: str
    retrieved: str
    path: Path
    sha256: str
    document: dict[str, Any] = field(repr=False, compare=False, hash=False)

    @property
    def key(self) -> tuple[str, str]:
        return (self.id, self.version)

    @property
    def file(self) -> str:
        """The file as a manifest names it: under the application for one
        that ships with it, by its name alone for one that was added."""
        if self.path.parent == BUILT_IN:
            return f"app/standards/{self.path.name}"
        return self.path.name

    @property
    def published_at(self) -> str:
        """The page a reader is sent to."""
        return str(self.document.get("published_at") or self.source)


log = logging.getLogger("riftscope.standards")

_extra: list[Path] = []
# Files a signed package delivered (app/offline/standards_package.py), read
# after everything else.
_delivered: tuple[Path, ...] = ()
_resets: list[Callable[[], None]] = []
_worked_out: list[Callable[..., Any]] = []


def cached[F: Callable[..., Any]](fn: F) -> F:
    """``functools.cache`` for what is worked out from the registry: emptied
    whenever the set of files read changes."""
    wrapped = cache(fn)
    _resets.append(wrapped.cache_clear)
    _worked_out.append(wrapped)
    return wrapped  # type: ignore[return-value]


def warm() -> None:
    """Work out now everything that is worked out from the registry and takes
    no argument, so that a file one of those readers cannot use is found here
    and not by the first request that needs it. Only the readers whose
    modules were imported are known."""
    everything()
    for fn in list(_worked_out):
        if not inspect.signature(fn).parameters:
            fn()


def reset() -> None:
    """Forget what was read and everything worked out from it."""
    for clear in _resets:
        clear()


def _read(path: Path) -> Standard:
    raw = path.read_bytes()
    try:
        document = json.loads(raw)
    except ValueError as exc:
        raise RegistryError(f"{path.name}: not JSON ({exc})") from exc
    if not isinstance(document, dict):
        raise RegistryError(f"{path.name}: not a JSON object")
    missing = [k for k in _REQUIRED if not str(document.get(k) or "").strip()]
    if missing:
        raise RegistryError(f"{path.name}: does not say its {', '.join(missing)}")
    for key in _REQUIRED:
        if not isinstance(document[key], str):
            raise RegistryError(f"{path.name}: {key} is not text")
    if not _ID.match(document["id"]):
        raise RegistryError(f"{path.name}: id {document['id']!r} is not a lower-case name")
    if not _VERSION.match(document["version"]):
        raise RegistryError(f"{path.name}: version {document['version']!r} cannot be stored")
    if document["kind"] not in KINDS:
        raise RegistryError(f"{path.name}: kind {document['kind']!r} is not one that is read")
    try:
        date.fromisoformat(document["retrieved"])
    except ValueError as exc:
        raise RegistryError(f"{path.name}: retrieved is not a date") from exc
    return Standard(
        id=document["id"],
        version=document["version"],
        kind=document["kind"],
        title=document["standard"],
        source=document["source"],
        retrieved=document["retrieved"],
        path=path,
        sha256=hashlib.sha256(raw).hexdigest(),
        document=document,
    )


@cached
def _all() -> dict[tuple[str, str], Standard]:
    out: dict[tuple[str, str], Standard] = {}
    for directory in (BUILT_IN, *_extra):
        for path in sorted(directory.glob("*.json")):
            standard = _read(path)
            if standard.key in out:
                raise RegistryError(
                    f"{path.name}: {standard.id} {standard.version} is already "
                    f"read from {out[standard.key].path.name}"
                )
            out[standard.key] = standard
    for path in _delivered:
        # A delivered file never stops the application: what cannot be read
        # (it was damaged after its package was checked) is left out and
        # logged, and of a version read already the one read first stays.
        try:
            standard = _read(path)
        except (RegistryError, OSError) as exc:
            log.error("delivered standard %s is not read: %s", path.name, exc)
            continue
        if standard.key not in out:
            out[standard.key] = standard
    return out


def everything() -> list[Standard]:
    """Every standard and version read, by id and then by version."""
    return [standard for _key, standard in sorted(_all().items())]


def get(standard_id: str, version: str) -> Standard:
    try:
        return _all()[(standard_id, version)]
    except KeyError:
        raise RegistryError(f"no {standard_id} {version} is installed") from None


def find(standard_id: str, version: str) -> Standard | None:
    return _all().get((standard_id, version))


def versions(standard_id: str) -> tuple[str, ...]:
    """The versions of one standard, oldest first. Versions are compared as
    their numbers: 4.0.3 is before 5.0.0, and 2021 before 2025."""
    found = [version for sid, version in _all() if sid == standard_id]
    return tuple(sorted(found, key=_ordering))


def of_kind(kind: str) -> list[Standard]:
    return [standard for standard in everything() if standard.kind == kind]


def _ordering(version: str) -> tuple[tuple[int, int | str], ...]:
    parts = re.findall(r"\d+|[^\d.\s]+", version)
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts)


def read(path: Path) -> Standard:
    """One file, read by the rules every file is held to. Raises
    RegistryError."""
    return _read(path)


def built_in() -> frozenset[tuple[str, str]]:
    """The (id, version) of every standard that ships with the application."""
    return frozenset(_shipped())


@cache
def _shipped() -> tuple[tuple[str, str], ...]:
    return tuple(_read(path).key for path in sorted(BUILT_IN.glob("*.json")))


def deliver(paths: Iterator[Path] | tuple[Path, ...] | list[Path]) -> bool:
    """Read these files as well, from now on and in place of what was
    delivered before. Returns whether that changed anything."""
    global _delivered
    wanted = tuple(paths)
    if wanted == _delivered:
        return False
    _delivered = wanted
    reset()
    return True


def delivered() -> tuple[Path, ...]:
    return _delivered


@contextmanager
def also_read(directory: Path) -> Iterator[None]:
    """Read ``directory`` as well, for as long as the block lasts."""
    _extra.append(directory)
    reset()
    try:
        yield
    finally:
        _extra.remove(directory)
        reset()
