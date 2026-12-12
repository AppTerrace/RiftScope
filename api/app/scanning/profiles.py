"""Scan profiles and intensities, read from ``profiles.yaml`` beside this file.

A **profile** (``app.enums.ScanProfile``) says what a scan keeps and how far
it goes:

  ``keeps_cvss_at_least``  the lowest CVSS base score a finding is kept at.
                           0.0 keeps everything. Quick is 7.0: what CVSS
                           rates High or Critical. A finding with no vector
                           (an engine's result that carries only a label) is
                           kept by its label, High or above.
  ``crawls``               ``never``, ``asked`` (only when the scan asks) or
                           ``default`` (also where the installation lets a
                           scan of this profile crawl without being asked).
  ``functions_only``       the scan stays on the functions a person approved
                           from a specification (Focus).

An **intensity** (``app.enums.ScanIntensity``) is the list of built-in checks
that run, each named by its stage (``TestClass``).

The file is data: a change to it changes the plan with no change to the
engine. Every profile and intensity the engine has must be there, and a name
the engine does not have is refused. ``also_read`` lets a test (or an
installation's own file, later) stand in for the built-in one.
"""

from __future__ import annotations

import contextlib
import functools
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from app.enums import BASELINE_TEST_CLASSES, ScanIntensity, ScanProfile, Severity, TestClass

FILE = Path(__file__).with_name("profiles.yaml")
API_VERSION = "defs.riftscope/v1"
KIND = "ScanProfiles"

CRAWLS = ("never", "asked", "default")
# The score from which CVSS rates a finding High (v3.1 and v4.0 alike).
HIGH_FROM = 7.0
# The intensities a file declares. ``safe`` is an older name of ``active``.
_DECLARED = (ScanIntensity.PASSIVE, ScanIntensity.ACTIVE, ScanIntensity.THOROUGH)
_PROFILE_FIELDS = frozenset({"keeps_cvss_at_least", "crawls", "functions_only"})


class ProfilesError(ValueError):
    """The profiles file says something this engine cannot take."""


@dataclass(frozen=True)
class Profile:
    key: ScanProfile
    keeps_cvss_at_least: float
    crawls: str
    functions_only: bool

    @property
    def severity_floor(self) -> Severity:
        """The floor as a label, for what is held to a label (an engine that
        selects its rules by one, a finding that carries no vector)."""
        return Severity.HIGH if self.keeps_cvss_at_least >= HIGH_FROM else Severity.INFO

    @property
    def keeps_everything(self) -> bool:
        return self.keeps_cvss_at_least <= 0.0


@dataclass(frozen=True)
class Profiles:
    version: str
    profiles: dict[ScanProfile, Profile]
    intensities: dict[ScanIntensity, tuple[TestClass, ...]]


def _profile(key: ScanProfile, row: Any) -> Profile:
    where = f"profile {key.value}"
    if not isinstance(row, dict):
        raise ProfilesError(f"{where}: a mapping")
    unknown = set(row) - _PROFILE_FIELDS
    if unknown:
        raise ProfilesError(f"{where}: unknown field(s): {', '.join(sorted(unknown))}")
    floor = row.get("keeps_cvss_at_least")
    if isinstance(floor, bool) or not isinstance(floor, int | float) or not 0.0 <= floor <= 10.0:
        raise ProfilesError(f"{where}: keeps_cvss_at_least is a base score, 0.0 to 10.0")
    crawls = row.get("crawls")
    if crawls not in CRAWLS:
        raise ProfilesError(f"{where}: crawls is one of {', '.join(CRAWLS)}")
    functions_only = row.get("functions_only")
    if not isinstance(functions_only, bool):
        raise ProfilesError(f"{where}: functions_only is true or false")
    if functions_only and crawls != "never":
        raise ProfilesError(f"{where}: a scan that stays on approved functions never crawls")
    return Profile(key, float(floor), crawls, functions_only)


def _intensity(key: ScanIntensity, rows: Any) -> tuple[TestClass, ...]:
    where = f"intensity {key.value}"
    if not isinstance(rows, list) or not rows:
        raise ProfilesError(f"{where}: a list of checks")
    allowed = {t.value: t for t in BASELINE_TEST_CLASSES}
    out: list[TestClass] = []
    for name in rows:
        if name not in allowed:
            raise ProfilesError(
                f"{where}: {name!r} is not a built-in check an intensity can run "
                "(an engine, a network check or an input test is asked for by the scan)"
            )
        if allowed[name] in out:
            raise ProfilesError(f"{where}: {name} twice")
        out.append(allowed[name])
    return tuple(out)


def parse(body: bytes | str) -> Profiles:
    try:
        doc = yaml.safe_load(body)
    except yaml.YAMLError as e:
        raise ProfilesError(f"not YAML: {e}") from e
    if not isinstance(doc, dict) or doc.get("apiVersion") != API_VERSION:
        raise ProfilesError(f"apiVersion is {API_VERSION}")
    if doc.get("kind") != KIND:
        raise ProfilesError(f"kind is {KIND}")
    metadata = doc.get("metadata")
    version = metadata.get("version") if isinstance(metadata, dict) else None
    if not isinstance(version, str) or not version or len(version) > 40:
        raise ProfilesError("metadata.version says which version of the profiles this is")
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        raise ProfilesError("spec holds profiles and intensities")
    given, wanted = spec.get("profiles"), {p.value: p for p in ScanProfile}
    if not isinstance(given, dict) or set(given) != set(wanted):
        raise ProfilesError(f"spec.profiles declares exactly: {', '.join(sorted(wanted))}")
    profiles = {wanted[name]: _profile(wanted[name], row) for name, row in given.items()}
    listed, needed = spec.get("intensities"), {i.value: i for i in _DECLARED}
    if not isinstance(listed, dict) or set(listed) != set(needed):
        raise ProfilesError(f"spec.intensities declares exactly: {', '.join(sorted(needed))}")
    intensities = {needed[name]: _intensity(needed[name], rows) for name, rows in listed.items()}
    return Profiles(version=version, profiles=profiles, intensities=intensities)


_stand_in: list[Path] = []


@functools.cache
def _read(path: Path) -> Profiles:
    return parse(path.read_bytes())


def current() -> Profiles:
    return _read(_stand_in[-1] if _stand_in else FILE)


@contextlib.contextmanager
def also_read(path: Path) -> Iterator[None]:
    """Plan from another profiles file for as long as the block runs."""
    _stand_in.append(Path(path))
    try:
        yield
    finally:
        _stand_in.pop()
        _read.cache_clear()


def get(profile: ScanProfile) -> Profile:
    return current().profiles[ScanProfile(profile)]


def checks_of(intensity: ScanIntensity) -> list[TestClass]:
    """The checks an intensity runs (a copy: the caller may change it)."""
    key = ScanIntensity.ACTIVE if intensity == ScanIntensity.SAFE else ScanIntensity(intensity)
    return list(current().intensities[key])


def keeps(profile_floor: float, cvss_score: float, has_vector: bool, severity: Severity) -> bool:
    """Whether a scan whose profile keeps findings from ``profile_floor`` up
    keeps this one: by its base score where its check filed a vector, by its
    label (High or above) where it carries none."""
    if profile_floor <= 0.0:
        return True
    if has_vector:
        return cvss_score >= profile_floor
    return severity in (Severity.HIGH, Severity.CRITICAL)
