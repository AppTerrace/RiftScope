"""Checks delivered as data: the ``checks.yaml`` of the ``nuclei-templates``
package.

The checks that ship are ``app/scanning/check_registry.yaml``. A release of
the Nuclei templates can carry check entries of its own, for the templates it
delivers (docs/plugin-contract.md, format ``riftscope-checks/1``)::

    content/templates.tar.gz    the templates, as before
    content/checks.yaml         kind ``CheckRegistry``: ``spec.checks`` in the
                                form of the shipped registry, and
                                ``spec.templates``, which ties a template of
                                the archive to one of those checks

A result of a tied template is then filed under that check: the finding
stores the check's id, its version and the release it came in, and its
weakness and vector are the entry's (app/scanning/delivered_checks.py).

The file is checked before anything of the release is put in use, and a
file that does not hold refuses the whole package (code ``validation``, or
``schema`` where it was written for a newer RiftScope):

1. it is at most 512 KB, one YAML document without anchors or aliases, with
   the envelope of a definition file and no part this reader does not know;
2. ``spec.checks`` passes ``check_registry.parse``, the reader of the shipped
   registry, and lists at most 500 checks;
3. no entry has the id of a check that ships: a package cannot replace,
   shadow or change one. Every id is in the namespace of delivered checks,
   ``<stage>.pkg.<what>``, which the shipped registry does not use;
4. every entry is of a kind the engine runs from data
   (``delivered_checks.RUN_FROM_DATA``): today a Nuclei template, so its
   ``test_class`` is ``nuclei``. An entry names what an engine that ships
   already runs; it cannot make the engine run code;
5. its weaknesses are in the installed CWE list, its vectors are ones their
   CVSS version accepts, and its test cases are cases of the installed
   testing guide that the table of test sources names the stage for: what
   the tests hold a shipped entry to;
6. ``spec.templates`` ties 1 to 5000 templates, each once, each to an entry
   of the file, and every entry describes at least one template;
7. every tied template is in the archive, once, is one the template screen
   lets run (app/scanning/nuclei_screen.py), and does not say another
   weakness or vector than its entry fixes.

What the reader decides:

* **In use with its release, and only then.** The entries of the release in
  use describe that release's templates (:func:`sync`), held to the
  standards this process reads now. A newer release is the whole set; a
  withdrawn one takes its entries with it.
* **A scan on other templates is not described.** An operator's upload or a
  mounted directory hides the vendor's templates, and their results are filed
  under the shipped ``nuclei.template`` as before.
* **What a finding was filed under stays readable.** The finding keeps the id
  and the versions; :func:`describe` reads the entry from the release in
  use, or from the copy kept of every release that was in use here
  (:func:`_keep`), and says which.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy.orm import Session

from app import cwe as cwe_list
from app import methodology, standards_registry
from app.offline import defs
from app.offline.defs import DefinitionError
from app.offline.package import API_VERSION
from app.scanning import check_registry, delivered_checks, nuclei_screen
from app.scanning.check_registry import Check
from app.scanning.delivered_checks import Delivered
from app.scanning.normalize import cvss_score

log = logging.getLogger("riftscope.checks")

PACKAGE = "nuclei-templates"
STAGE = "nuclei"
FILE = "checks.yaml"
FORMAT = "riftscope-checks/1"
TEMPLATES_DIR = "templates"  # packages.NUCLEI_DIR

MAX_BYTES = 512 * 1024
MAX_CHECKS = 500
MAX_TEMPLATES = 5000
MAX_TEMPLATE_ID = 120

_TOP = frozenset({"apiVersion", "kind", "metadata", "spec"})
_SPEC = frozenset({"checks", "templates"})
_TIE = frozenset({"id", "check"})
_TEMPLATE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_CWE = re.compile(r"CWE-?(\d+)", re.IGNORECASE)
_RELEASE = re.compile(r"^[0-9][0-9.]{0,39}$")


def _unknown(keys: Any, known: frozenset[str]) -> str:
    return ", ".join(sorted(str(k)[:40] for k in set(keys) - known))


def _held_to_the_standards(check: Check, where: str) -> None:
    """Step 5: what the tests hold a shipped entry to, asked of a delivered
    one at import (api/tests/test_check_registry.py)."""
    for weakness in check.cwe:
        if cwe_list.entry(weakness) is None:
            raise DefinitionError(f"{where}: {weakness} is not in the installed CWE list")
    for vector in check.cvss:
        if cvss_score(vector) is None:
            raise DefinitionError(
                f"{where}: {vector} is not a vector its CVSS version's specification accepts"
            )
    cases = methodology.by_id()
    for case in check.wstg:
        item = cases.get(case)
        if item is None:
            raise DefinitionError(f"{where}: {case} is not a case of the installed testing guide")
        if not any(
            s.kind == methodology.ENGINE and s.key == check.test_class for s in item.sources
        ):
            raise DefinitionError(
                f"{where}: the table of test sources does not name the {check.test_class} "
                f"engine for {case}; a check claims no test case by itself"
            )


def read(body: bytes, *, package: str = PACKAGE, release: str = "") -> Delivered:
    """Steps 1 to 6 on a ``checks.yaml``. Raises DefinitionError."""
    if len(body) > MAX_BYTES:
        raise DefinitionError(f"{FILE} is larger than {MAX_BYTES // 1024} KB")
    try:
        doc = defs.safe_load(body)
    except DefinitionError as e:
        raise DefinitionError(f"{FILE}: {e}", e.code) from e
    if not isinstance(doc, dict) or not isinstance(doc.get("spec"), dict):
        raise DefinitionError(f"{FILE}: a definition file is a mapping with a spec")
    if doc.get("apiVersion") != API_VERSION:
        raise DefinitionError(
            f"{FILE}: apiVersion {doc.get('apiVersion')!r} is not {API_VERSION}; this RiftScope "
            "cannot read it",
            "schema",
        )
    if doc.get("kind") != check_registry.KIND:
        raise DefinitionError(f"{FILE}: kind is {check_registry.KIND}")
    spec = doc["spec"]
    for part, keys, known in (("the file", doc, _TOP), ("spec", spec, _SPEC)):
        if unknown := _unknown(keys, known):
            # A part added to the format later: a newer RiftScope reads it.
            raise DefinitionError(
                f"{FILE}: {part} has a part this RiftScope does not know ({unknown}); "
                "upgrade RiftScope first",
                "schema",
            )
    try:
        parsed = check_registry.parse(body)
    except check_registry.RegistryError as e:
        raise DefinitionError(f"{FILE}: {str(e)[:400]}") from e
    if len(parsed.checks) > MAX_CHECKS:
        raise DefinitionError(f"{FILE}: more than {MAX_CHECKS} checks")
    shipped = check_registry.registry().checks
    prefix = f"{STAGE}.{delivered_checks.NAMESPACE}."
    for check in parsed.checks.values():
        where = f"{FILE}: check {check.id}"
        if check.id in shipped:
            raise DefinitionError(
                f"{where}: is a check this RiftScope ships; a package cannot replace or change it"
            )
        runs = delivered_checks.RUN_FROM_DATA.get(STAGE)
        if check.test_class != STAGE or runs is None:
            raise DefinitionError(
                f"{where}: its test_class is {check.test_class!r}; the {package} package "
                f"delivers checks of the stage {STAGE!r} only, each for {runs or 'nothing'}"
            )
        if not check.id.startswith(prefix):
            raise DefinitionError(f"{where}: the id of a delivered check begins {prefix}")
        _held_to_the_standards(check, where)
    tied = spec.get("templates")
    if not isinstance(tied, list) or not 0 < len(tied) <= MAX_TEMPLATES:
        raise DefinitionError(
            f"{FILE}: spec.templates is a list of 1 to {MAX_TEMPLATES} templates, each tied "
            "to a check of this file"
        )
    templates: dict[str, str] = {}
    for i, item in enumerate(tied):
        at = f"{FILE}: templates[{i}]"
        if not isinstance(item, dict) or _unknown(item, _TIE) or set(item) != _TIE:
            raise DefinitionError(f"{at} is a mapping with an id and a check, and nothing else")
        template, check_id = item["id"], item["check"]
        if (
            not isinstance(template, str)
            or len(template) > MAX_TEMPLATE_ID
            or not _TEMPLATE_ID.match(template)
        ):
            raise DefinitionError(f"{at}.id is not the id of a Nuclei template")
        if not isinstance(check_id, str) or check_id not in parsed.checks:
            raise DefinitionError(f"{at}.check is not a check of this file")
        if template in templates:
            raise DefinitionError(f"{at}: template {template} is tied twice")
        templates[template] = check_id
    described = set(templates.values())
    for check_id in parsed.checks:
        if check_id not in described:
            raise DefinitionError(
                f"{FILE}: check {check_id}: describes no template of this package"
            )
    return Delivered(
        package=package,
        release=release,
        version=parsed.version,
        checks=dict(parsed.checks),
        templates=templates,
    )


def _texts_of(templates_dir: str, wanted: set[str]) -> dict[str, list[str]]:
    """The text of every template of the directory whose id is one of
    ``wanted``: id -> the files that give themselves that id."""
    found: dict[str, list[str]] = {}
    for root, dirs, files in os.walk(templates_dir):
        dirs.sort()
        for filename in sorted(files):
            if not filename.endswith(nuclei_screen.TEMPLATE_SUFFIXES):
                continue
            path = os.path.join(root, filename)
            try:
                if os.path.islink(path) or not os.path.isfile(path):
                    continue
                if os.path.getsize(path) > nuclei_screen.MAX_TEMPLATE_BYTES:
                    continue
                with open(path, "rb") as fh:
                    text = fh.read(nuclei_screen.MAX_TEMPLATE_BYTES + 1).decode("utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            template = nuclei_screen.template_id(text)
            if template in wanted:
                found.setdefault(template, []).append(text)
    return found


def _says(text: str) -> tuple[str, str]:
    """(the weakness, the vector) a template's own classification gives a
    result, read as the engine reads them from Nuclei's output
    (app/scanning/engines.py); "" where it names none.

    Only text is read: a ``cwe-id`` is a text or a list of texts in Nuclei's
    own form for it, and anything else written out as text could be a few
    aliases that expand to gigabytes."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return "", ""
    info = doc.get("info") if isinstance(doc, dict) else None
    classification = info.get("classification") if isinstance(info, dict) else None
    if not isinstance(classification, dict):
        return "", ""
    named = classification.get("cwe-id")
    items = named if isinstance(named, list) else [named]
    weakness = _CWE.search(" ".join(v for v in items if isinstance(v, str)))
    vector = classification.get("cvss-metrics")
    return (
        f"CWE-{int(weakness.group(1))}" if weakness and int(weakness.group(1)) else "",
        vector.strip() if isinstance(vector, str) else "",
    )


def tie(delivered: Delivered, templates_dir: str) -> None:
    """Step 7: hold the ties to the unpacked templates. Raises
    DefinitionError."""
    texts = _texts_of(templates_dir, set(delivered.templates))
    for template, check_id in delivered.templates.items():
        where = f"{FILE}: template {template}"
        files = texts.get(template, [])
        if not files:
            raise DefinitionError(f"{where} is not a template of this package")
        if len(files) > 1:
            raise DefinitionError(
                f"{where}: {len(files)} templates of this package have that id, and Nuclei "
                "runs one for an id"
            )
        # With both keys of the destructive authorization: a template that
        # may run in no scan at all is described by no check.
        why, found = nuclei_screen.judge(files[0], allow_unsafe_methods=True)
        if why is not None or found != template:
            raise DefinitionError(
                f"{where} is held back in every scan (templates that "
                f"{why or nuclei_screen.UNSURE}), so no check describes it"
            )
        check = delivered.checks[check_id]
        weakness, vector = _says(files[0])
        if check.cwe and not check.cwe_from and weakness and weakness not in check.cwe:
            raise DefinitionError(
                f"{where} names {weakness}, which check {check.id} does not declare"
            )
        if check.cvss and not check.cvss_from and vector and vector not in check.cvss:
            raise DefinitionError(
                f"{where} names a CVSS vector that check {check.id} does not declare"
            )


def _file(directory: str) -> str | None:
    """The ``checks.yaml`` of a package's content or of an installed release,
    or None where there is none. Raises DefinitionError for one that is not a
    plain file of a size this reader takes."""
    path = os.path.join(directory, FILE)
    if not os.path.lexists(path):
        return None
    if os.path.islink(path) or not os.path.isfile(path):
        raise DefinitionError(f"{FILE} is not a file")
    if os.path.getsize(path) > MAX_BYTES:
        raise DefinitionError(f"{FILE} is larger than {MAX_BYTES // 1024} KB")
    return path


def check(
    content_dir: str, templates_dir: str | None = None, *, release: str = ""
) -> Delivered | None:
    """Steps 1 to 6 on a package's content or an installed release, and step
    7 where the unpacked templates are given. None for content that carries
    no check entries. Raises DefinitionError."""
    path = _file(content_dir)
    if path is None:
        return None
    try:
        with open(path, "rb") as fh:
            body = fh.read(MAX_BYTES + 1)
    except OSError as e:
        raise DefinitionError(f"{FILE} cannot be read") from e
    delivered = read(body, release=release)
    if templates_dir is not None:
        tie(delivered, templates_dir)
    return delivered


def note(package: str, content_dir: str) -> str:
    """What became of a release's check entries, for the import's result."""
    if package != PACKAGE:
        return ""
    delivered = check(content_dir)
    if delivered is None:
        return ""
    return (
        f"{len(delivered.checks)} check(s) of this release describe "
        f"{len(delivered.templates)} of its templates"
    )


# ── the release in use ───────────────────────────────────────────────────────


def in_use(release_dir: str, release: str) -> Delivered | None:
    """The check entries of an installed release, held to every step again.
    A release whose file no longer holds (it was damaged on disk, or a
    standard it names is no longer installed) gives none, which is logged:
    its templates' results are then filed under the shipped check."""
    templates = os.path.join(release_dir, TEMPLATES_DIR)
    try:
        return check(release_dir, templates, release=release)
    except DefinitionError as e:
        log.error("the checks of the installed %s release are not read: %s", PACKAGE, e)
        return None


_lock = threading.Lock()
_mark: tuple[tuple[int, str] | None, tuple[Path, ...]] | None = None


def sync(db: Session) -> bool:
    """The check entries of the release in use are the ones in use in this
    process, and no other. Asked where a package is imported or withdrawn,
    where a scan resolves the templates it runs, and where a finding's check
    is described; one query when nothing changed. Where the standards this
    process reads changed since (a taxonomy release was put in use or
    withdrawn), the entries are held to every step again, as a process that
    starts now would hold them. Returns whether the set of entries changed."""
    from app.offline import packages

    global _mark
    row = packages.active_one(db, PACKAGE)
    mark = (
        (row.sequence, row.sha256) if row is not None else None,
        standards_registry.delivered(),
    )
    with _lock:
        if mark == _mark:
            return False
        release_dir = packages.path_of(row) if row is not None else ""
        found = in_use(release_dir, row.version) if row is not None else None
        changed = delivered_checks.put_in_use(found, os.path.join(release_dir, TEMPLATES_DIR))
        if found is not None:
            _keep(release_dir, found)
        _mark = mark
    if changed:
        log.info(
            "checks from the %s package: %d in use (release %s)",
            PACKAGE,
            len(found.checks) if found is not None else 0,
            row.version if row is not None else "none",
        )
    return changed


def in_step(db: Session) -> None:
    """:func:`sync`, where a scan or a retest resolves the templates it runs:
    never at their cost. A failure is logged and the entries in use stay as
    they were; they describe the templates of their own release's directory
    and no other (``delivered_checks.for_run``), so a run on another release
    is described by none and its results are filed under the shipped check.
    Nothing is rolled back here: the session is the caller's."""
    try:
        sync(db)
    except Exception:  # noqa: BLE001 - what describes a result must not stop the run
        log.exception("could not look up the check entries of the %s release in use", PACKAGE)


def forget() -> None:
    """No delivered check is in use, until the next :func:`sync` (tests)."""
    global _mark
    with _lock:
        delivered_checks.forget()
        _mark = None


# ── what a finding was filed under, read later ───────────────────────────────


def kept_dir() -> str:
    """Where the ``checks.yaml`` of every release that was in use here is
    kept, by release: beside the installed releases, and not pruned with
    them."""
    from app.offline import packages

    return os.path.join(packages.root_dir(), "checks-filed-under", PACKAGE)


def _keep(release_dir: str, delivered: Delivered) -> None:
    """Keep a copy of the file a release's entries were read from. A finding
    filed under one of them names the release; the copy is what it is read
    from once the release itself is gone from disk."""
    if not _RELEASE.match(delivered.release):
        return
    dest = os.path.join(kept_dir(), f"{delivered.release}.yaml")
    if os.path.exists(dest):
        return
    try:
        os.makedirs(kept_dir(), exist_ok=True)
        fd, staged = tempfile.mkstemp(prefix=".kept-", dir=kept_dir())
        os.close(fd)
        shutil.copyfile(os.path.join(release_dir, FILE), staged)
        os.replace(staged, dest)
    except OSError:
        log.exception("could not keep the checks of %s %s", PACKAGE, delivered.release)


@dataclass(frozen=True)
class Described:
    """What a finding's check is, as far as this installation can say."""

    check: Check
    origin: str  # "shipped" | "delivered"
    # Whether the check is in use now, in the version and under the
    # definitions the finding names.
    in_use: bool
    definitions: str  # the definitions version the entry was read from
    note: str = ""


def _kept(release: str, check_id: str) -> Check | None:
    if not _RELEASE.match(release):
        return None
    try:
        with open(os.path.join(kept_dir(), f"{release}.yaml"), "rb") as fh:
            body = fh.read(MAX_BYTES + 1)
        # The record of what was: read by the registry's own reader, and not
        # held again to the standards installed today.
        return check_registry.parse(body).checks.get(check_id)
    except (OSError, check_registry.RegistryError) as e:
        log.error("the kept checks of %s %s are not read: %s", PACKAGE, release, e)
        return None


def describe(
    db: Session, check_id: str, check_version: str = "", definitions_version: str = ""
) -> Described | None:
    """The entry of the check a finding names (``Finding.check_id``,
    ``check_version``, ``definitions_version``), or None where this
    installation holds none: a finding a person wrote, or one filed before
    the registry.

    A shipped check is read from the shipped registry, which holds its
    current version. A delivered one is read from the release in use where
    that is the release the finding names, else from the copy kept of the
    release it names, and the answer says that the check is no longer in
    use."""
    shipped = check_registry.get(check_id)
    if shipped is not None:
        now = check_registry.definitions_version()
        same = str(shipped.version) == (check_version or str(shipped.version))
        return Described(
            shipped,
            "shipped",
            True,
            now,
            ""
            if same
            else f"the check is at version {shipped.version} now; the finding was filed "
            f"under version {check_version}",
        )
    named = delivered_checks.release_of(definitions_version)
    if named is None or named[0] != PACKAGE:
        return None
    sync(db)
    held = delivered_checks.in_use()
    if held is not None and held.delivered.definitions == definitions_version:
        current = held.delivered.checks.get(check_id)
        if current is not None:
            return Described(current, "delivered", True, definitions_version)
    kept = _kept(named[1], check_id)
    if kept is None:
        return None
    return Described(
        kept,
        "delivered",
        False,
        definitions_version,
        f"delivered in release {named[1]} of the {PACKAGE} package, which is no longer in use",
    )
