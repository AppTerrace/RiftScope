"""Checks a signed package delivered as data, and the findings they name.

The checks that ship are ``check_registry.yaml`` (app/scanning/check_registry.py).
A definition package can add to them, for what the package itself delivers
as data: entries of the same form, each tied to the delivered files it
describes (app/offline/checks_package.py reads and holds them at import;
docs/plugin-contract.md is the contract).

This module is the engine's side of it:

- :data:`RUN_FROM_DATA` says which kinds of check the engine can run from
  data at all. A delivered entry describes one of those and nothing else: it
  names what an engine that ships already runs, and cannot make it run code.
- :func:`put_in_use` holds the entries of the one release in use, with the
  directory its templates were unpacked to. Nothing here reads a file or the
  database.
- :func:`for_run` gives a run the entries that describe the templates it was
  handed, and :func:`name` files a result under the entry of its template: the
  check's id, its version and the release it came in.

A delivered entry never stands for a check that ships: its id is in a
namespace the shipped registry does not use (:func:`is_delivered_id`), and
``check_registry.get`` and docs/checks.md go on describing the shipped
checks only.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Iterable
from dataclasses import dataclass, field

from app.scanning.check_registry import Check
from app.scanning.normalize import RawFinding

# The contract a delivered entry is written to (docs/plugin-contract.md).
CONTRACT = 1

# What the engine can run from data, by the stage that runs it. A delivered
# entry's ``test_class`` is one of these keys; any other stage is code, and
# code does not arrive in a package.
RUN_FROM_DATA: dict[str, str] = {
    "nuclei": (
        "a Nuclei template of the HTTP protocol carried in the same package, which the "
        "Nuclei engine runs behind the template screen and the scope proxy"
    ),
}
# The second part of a delivered check's id: ``<stage>.pkg.<what it reports>``.
# No check that ships has it (a test holds the shipped registry to that), so
# a delivered id can never be, or become, the id of a shipped check.
NAMESPACE = "pkg"


def is_delivered_id(check_id: str) -> bool:
    """Whether an id is in the namespace of delivered checks."""
    parts = check_id.split(".")
    return len(parts) >= 3 and parts[1] == NAMESPACE


def definitions_of(package: str, release: str) -> str:
    """The definitions version a finding of a delivered check stores: the
    package and its release, as ``nuclei-templates@2026.12.01.1``. A shipped
    check's is the shipped registry's own version (``2026.12.1``)."""
    return f"{package}@{release}"


def release_of(definitions: str) -> tuple[str, str] | None:
    """(package, release) of a definitions version :func:`definitions_of`
    wrote, or None for another (a shipped registry's)."""
    package, at, release = definitions.partition("@")
    return (package, release) if at and package and release else None


@dataclass(frozen=True)
class Delivered:
    """The check entries of one release of a package."""

    package: str
    release: str  # the package's release version
    version: str  # the file's own ``metadata.version``
    checks: dict[str, Check] = field(default_factory=dict)
    # Nuclei template id -> the id of the delivered check that describes it.
    templates: dict[str, str] = field(default_factory=dict)

    @property
    def definitions(self) -> str:
        return definitions_of(self.package, self.release)

    def of_template(self, template_id: str) -> Check | None:
        return self.checks.get(self.templates.get(template_id, ""))


@dataclass(frozen=True)
class InUse:
    delivered: Delivered
    # Where the release's templates were unpacked: its entries describe the
    # templates of this directory and of no other.
    templates_dir: str


_lock = threading.Lock()
_in_use: InUse | None = None


def _real(path: str) -> str:
    return os.path.realpath(path)


def put_in_use(delivered: Delivered | None, templates_dir: str = "") -> bool:
    """These entries are the ones in use from now on, in place of what was
    before; None for none. Returns whether that changed anything."""
    global _in_use
    wanted = InUse(delivered, _real(templates_dir)) if delivered is not None else None
    with _lock:
        if wanted == _in_use:
            return False
        _in_use = wanted
    return True


def in_use() -> InUse | None:
    return _in_use


def get(check_id: str) -> Check | None:
    """A delivered check in use, by id."""
    held = _in_use
    return held.delivered.checks.get(check_id) if held is not None else None


def for_run(templates_dir: str | None) -> Delivered | None:
    """The entries that describe the templates a run was handed, or None: a
    run on an operator's own templates, or on a release that is not the one
    in use, is described by no delivered entry."""
    held = _in_use
    if held is None or not templates_dir or _real(templates_dir) != held.templates_dir:
        return None
    return held.delivered


def name(findings: Iterable[RawFinding], delivered: Delivered) -> int:
    """File each result of a described template under its delivered check.
    Returns how many were.

    The finding then carries the check's id, its version and the release it
    came in (``filed_under``: what is stored), and the entry's references
    ahead of the template's own. Where the entry fixes its weakness or its
    vector (it lists them and names no ``…_from``), the finding's is one of
    the entry's: the template's own where the entry lists it (the importer
    refused a package whose template says another), the entry's first where
    the template names none. A result of a template no entry describes stays
    under the shipped check the engine named."""
    named = 0
    for finding in findings:
        template = str(finding.param or "").split(":", 1)[0].strip()
        check = delivered.of_template(template)
        if check is None:
            continue
        finding.check = check.id
        finding.filed_under = (check.id, str(check.version), delivered.definitions)
        if check.cwe and not check.cwe_from and finding.cwe not in check.cwe:
            finding.cwe = check.cwe[0]
        if check.cvss and not check.cvss_from and finding.cvss_vector.strip() not in check.cvss:
            finding.cvss_vector = check.cvss[0]
        finding.references = list(dict.fromkeys([*check.references, *(finding.references or [])]))
        named += 1
    return named


def forget() -> None:
    """No delivered entry is in use (tests)."""
    put_in_use(None)
