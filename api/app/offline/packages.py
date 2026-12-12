"""Installed definition packages: taking them from a v2 bundle or from the
Update Server itself, and telling the engine which release of each is in use.

A v2 bundle (``offline/package.py``) is built by the Update Server for one
license. Importing it goes package by package: each is verified, checked
against the license and this engine, validated the way a scan would read it,
and then installed or refused on its own, with the reason. A package that is
refused changes nothing: the release in use stays in use. Packages downloaded
from the Update Server (``offline/updates.py``) go through the same steps.

What decides whether a package installs, in order:

    unsupported   this engine does not read that package yet
    signature     the package does not verify against a trusted vendor key
    hash          it is not the file the bundle's index lists
    revoked       the vendor withdrew that release (now, or in a list seen before)
    engine        it needs a newer (or older) RiftScope
    entitlement   it was released after the license's update subscription ended
    downgrade     a newer release of the package was installed before, and the
                  vendor has not withdrawn it
    schema        its definitions were written for a newer engine
    validation    its content cannot be read

Both dates of the entitlement rule are vendor-signed, so no clock is involved:
definitions released on or before the subscription's end install for good, and
what is installed stays in use. Definitions freeze; they are not removed.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import date

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app import APP_VERSION
from app.config import get_settings
from app.models import DefinitionPackage, DefinitionRevocation, User
from app.offline import bundle as bundle_mod
from app.offline import defs, hierarchy, trust
from app.offline import package as package_mod

log = logging.getLogger("riftscope.definitions")

CVE_DB = "cve-db"
NUCLEI = "nuclei-templates"
WEB_RULES = "web-rules"
PROBE_LISTS = "probe-lists"
APK_RULES = "apk-rules"
TAXONOMY = "taxonomy"
# The packages this engine reads. The Update Server also publishes
# ``remediation-kb``; what it carries is still code here. Of ``taxonomy`` the
# standard files are read (app/offline/standards_package.py); its YAML
# definitions are not yet.
SUPPORTED = (CVE_DB, WEB_RULES, PROBE_LISTS, APK_RULES, NUCLEI, TAXONOMY)
TITLES = {
    CVE_DB: "CVE database",
    WEB_RULES: "Web rules",
    PROBE_LISTS: "Probe lists",
    APK_RULES: "APK rules",
    NUCLEI: "Nuclei templates",
    TAXONOMY: "Standards",
}
CVE_FILE = "cve-db.jsonl"
NUCLEI_ARCHIVE = "templates.tar.gz"
NUCLEI_DIR = "templates"
INSTALLED_MANIFEST = bundle_mod.INSTALLED_MANIFEST
# Releases of a package kept on disk: the one in use and the three before it.
KEEP_RELEASES = 4
_LOCK_KEY = 0x52534446  # "RSDF": one import at a time


@dataclass
class Result:
    """What happened to one package of a bundle."""

    package: str
    version: str
    sequence: int
    outcome: str  # installed | unchanged | refused
    code: str = ""  # why it was refused (see the module docstring)
    message: str = ""
    # Kinds of definition the package carries that this engine does not read.
    unused: list[str] = field(default_factory=list)


@dataclass
class Withdrawn:
    """A release in use that the vendor withdrew, and what replaced it."""

    package: str
    version: str
    reason: str
    now: str | None  # the version in use now; None = what is built in


@dataclass
class Imported:
    license_id: str
    created_at: str
    results: list[Result]
    withdrawn: list[Withdrawn]


class ImportRefused(Exception):
    """The whole bundle was refused, before any package was looked at."""


def root_dir() -> str:
    return os.path.join(get_settings().offline_data_dir, "packages")


def release_dir(package: str, sequence: int) -> str:
    return os.path.join(root_dir(), package, str(sequence))


def path_of(row: DefinitionPackage) -> str:
    return release_dir(row.package, row.sequence)


def _on_disk(row: DefinitionPackage) -> bool:
    return os.path.isfile(os.path.join(path_of(row), INSTALLED_MANIFEST))


# ── What is installed ────────────────────────────────────────────────────────


def active(db: Session) -> dict[str, DefinitionPackage]:
    """The release of each package that is in use, by package name."""
    rows = db.scalars(select(DefinitionPackage).where(DefinitionPackage.active.is_(True)))
    return {r.package: r for r in rows if _on_disk(r)}


def active_one(db: Session, package: str) -> DefinitionPackage | None:
    row = db.scalar(
        select(DefinitionPackage).where(
            DefinitionPackage.package == package, DefinitionPackage.active.is_(True)
        )
    )
    return row if row is not None and _on_disk(row) else None


def installed(db: Session) -> list[DefinitionPackage]:
    """Every release this install has taken, packages in their usual order,
    newest release first."""
    rows = list(db.scalars(select(DefinitionPackage)))
    order = {name: i for i, name in enumerate(SUPPORTED)}
    return sorted(rows, key=lambda r: (order.get(r.package, len(order)), -r.sequence))


def file_of(row: DefinitionPackage | None, name: str) -> str | None:
    if row is None:
        return None
    path = os.path.join(path_of(row), name)
    return path if os.path.exists(path) else None


# ── The rule layers the engine reads ─────────────────────────────────────────


@dataclass(frozen=True)
class Source:
    """Which release a rule layer comes from."""

    package: str
    version: str
    released_at: date


@dataclass(frozen=True)
class Layer:
    """One package's definitions and where they come from."""

    definitions: defs.Definitions
    source: Source


_PARSED: dict[tuple[str, int, str], defs.Definitions] = {}
_PARSED_LOCK = threading.Lock()


def layer(db: Session, package: str) -> Layer | None:
    """The definitions of the release of ``package`` in use, or None when none
    is installed (the engine then uses what is built into the code). Read from
    disk once per release per process.

    A release that was valid when it was installed and cannot be read now (its
    files were damaged) is not used: the engine falls back to what is built
    in, which is logged, rather than scanning with half a rule set."""
    row = active_one(db, package)
    if row is None:
        return None
    key = (row.package, row.sequence, row.sha256)
    with _PARSED_LOCK:
        parsed = _PARSED.get(key)
        if parsed is None:
            try:
                parsed = defs.parse_dir(package, path_of(row))
            except defs.DefinitionError as e:
                log.error("definitions %s %s cannot be read: %s", package, row.version, e)
                return None
            _PARSED[key] = parsed
    return Layer(parsed, Source(row.package, row.version, row.released_at))


# ── Importing a bundle ───────────────────────────────────────────────────────


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _no_trusted_key() -> None:
    if not trust.trusted():
        from app.offline.service import NO_TRUSTED_KEY

        raise bundle_mod.BadSignature(NO_TRUSTED_KEY)


def _verify_bundle(path: str, today: date) -> package_mod.Verified:
    """A v2 bundle's index against what this installation trusts for bundles
    (app/offline/hierarchy.py), and against the bundle's own expiry."""
    _no_trusted_key()
    return package_mod.verify_bundle(
        path, hierarchy.checker(hierarchy.BUNDLE, at=today), today=today
    )


def _verify_package(path: str, today: date | None = None) -> package_mod.Verified:
    """One package against what this installation trusts for packages. The
    signature is checked before anything is unpacked."""
    _no_trusted_key()
    return package_mod.verify_package(path, hierarchy.checker(hierarchy.PACKAGE, at=today))


def _today(db: Session) -> date:
    """The day expiry is judged against: never earlier than a day this
    installation has already seen (``service.observe_date``)."""
    from app.offline import service

    return service.observe_date(db)


def _refusal(e: bundle_mod.BundleError) -> tuple[str, str]:
    if isinstance(e, bundle_mod.BadSignature):
        return "signature", str(e)
    if isinstance(e, bundle_mod.SchemaIncompatible):
        return "schema", str(e)
    return "hash", str(e)


def _validate(package: str, content_dir: str) -> tuple[defs.Definitions | None, str | None]:
    """Read a package's content the way the engine will. Returns its
    definitions (rule packages), or a directory to add beside the content
    (the unpacked Nuclei templates). Raises DefinitionError."""
    if package == CVE_DB:
        from app.scanning import cve_feed

        # Records, exploitation data (the vulnerability feed's), or both.
        path = os.path.join(content_dir, CVE_FILE)
        exploitation = os.path.join(content_dir, cve_feed.EXPLOITATION_FILE)
        has_records, has_exploitation = os.path.isfile(path), os.path.isfile(exploitation)
        if not has_records and not has_exploitation:
            raise defs.DefinitionError(f"the package holds no {CVE_FILE}")
        if has_records:
            usable, total = cve_feed.usable_entries_file(path)
            if not usable:
                raise defs.DefinitionError(
                    f"{CVE_FILE} holds {total} record(s), none the CVE matcher can use"
                )
        if has_exploitation:
            usable, total = cve_feed.usable_exploitation_file(exploitation)
            if not usable:
                raise defs.DefinitionError(
                    f"{cve_feed.EXPLOITATION_FILE} holds {total} line(s), none of them a CVE "
                    "with exploitation data"
                )
        return None, None
    if package == NUCLEI:
        from app.scanning import nuclei

        archive = os.path.join(content_dir, NUCLEI_ARCHIVE)
        if not os.path.isfile(archive):
            raise defs.DefinitionError(f"the package holds no {NUCLEI_ARCHIVE}")
        # Unpacked now, not on first use during a scan.
        extracted = tempfile.mkdtemp(prefix=".nuclei-", dir=os.path.dirname(content_dir))
        try:
            nuclei.extract_archive(archive, extracted)
            # The check entries the release carries for its own templates
            # (checks.yaml, app/offline/checks_package.py): held to the rules
            # of the shipped registry and to the templates beside them.
            from app.offline import checks_package

            checks_package.check(content_dir, extracted)
        except defs.DefinitionError:
            shutil.rmtree(extracted, ignore_errors=True)
            raise
        except ValueError as e:
            shutil.rmtree(extracted, ignore_errors=True)
            raise defs.DefinitionError(str(e)) from e
        return None, extracted
    if package == TAXONOMY:
        from app.offline import standards_package

        # Published standards as files (riftscope-standards/1): held to their
        # index, then read by the readers the application reads them with.
        entries = standards_package.check(content_dir)
        standards_package.trial(content_dir, entries)
        if entries and not defs.has_definition_files(content_dir):
            # Standards alone: a release need not carry YAML definitions.
            return None, None
    return defs.parse_dir(package, content_dir), None


def _schemas(package: str) -> tuple[str, ...]:
    """The layouts a package of this name may say it was written in."""
    if package == TAXONOMY:
        from app.offline import standards_package

        return (package_mod.API_VERSION, standards_package.FORMAT)
    if package == NUCLEI:
        from app.offline import checks_package

        return (package_mod.API_VERSION, checks_package.FORMAT)
    return (package_mod.API_VERSION,)


def _standards_note(package: str, content_dir: str) -> str:
    """What became of a taxonomy release's standard files, or of the check
    entries of a release of the Nuclei templates, for the result."""
    if package == NUCLEI:
        from app.offline import checks_package

        return checks_package.note(package, content_dir)
    if package != TAXONOMY:
        return ""
    from app.offline import standards_package

    entries = standards_package.check(content_dir)
    if not entries:
        return ""
    read = standards_package.new_here(entries)
    note = f"{len(read)} of {len(entries)} standard file(s) are read from this release"
    if len(read) < len(entries):
        note += "; the others are versions this RiftScope ships, and the shipped files stay in use"
    return note


def _place(verified: package_mod.Verified, extra_dir: str | None, dest: str) -> None:
    """Put a verified package's files at ``dest``, staged beside it and swapped
    in whole: the files its signed manifest lists, the manifest, and (for the
    Nuclei templates) the unpacked archive."""
    parent = os.path.dirname(dest)
    os.makedirs(parent, exist_ok=True)
    staging = tempfile.mkdtemp(prefix=".install-", dir=parent)
    try:
        for f in verified.document["files"]:
            parts = f["path"].split("/")
            target = os.path.join(staging, *parts)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copyfile(os.path.join(verified.content_dir, *parts), target)
        if extra_dir is not None:
            # Beside the package's own files; should one of them sit under the
            # same name, the unpacked archive joins it rather than failing.
            shutil.copytree(extra_dir, os.path.join(staging, NUCLEI_DIR), dirs_exist_ok=True)
        with open(os.path.join(staging, INSTALLED_MANIFEST), "w") as fh:
            json.dump(verified.document, fh)
        if os.path.exists(dest):
            shutil.rmtree(dest)
        os.replace(staging, dest)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def _prune(db: Session, package: str) -> None:
    """Keep the newest KEEP_RELEASES releases of a package on disk."""
    rows = list(
        db.scalars(
            select(DefinitionPackage)
            .where(DefinitionPackage.package == package)
            .order_by(DefinitionPackage.sequence.desc())
        )
    )
    kept = 0
    for row in rows:
        if not os.path.isdir(path_of(row)):
            continue
        kept += 1
        if kept > KEEP_RELEASES and not row.active:
            shutil.rmtree(path_of(row), ignore_errors=True)


def is_withdrawn(db: Session, package: str, sequence: int) -> bool:
    """Whether a signed revocation list seen here withdrew that release."""
    return (
        db.scalar(
            select(DefinitionRevocation.id).where(
                DefinitionRevocation.package == package,
                DefinitionRevocation.sequence == sequence,
            )
        )
        is not None
    )


def _withdraw(db: Session, revocations: list[dict]) -> list[Withdrawn]:
    """Apply the vendor's signed revocation list: a withdrawn release is never
    used again, and if it was in use, the newest release still on disk that
    was not withdrawn takes over (else what is built into the code).

    Every revocation is remembered, also of a release that was never installed
    here: it must not install later from a file made before it was withdrawn,
    and a v1 bundle made from it stops being used (``service.active_content_path``)."""
    out: list[Withdrawn] = []
    for r in revocations:
        if not is_withdrawn(db, r["package"], r["sequence"]):
            db.add(
                DefinitionRevocation(
                    package=r["package"],
                    sequence=r["sequence"],
                    reason=str(r.get("reason") or "")[:2000],
                )
            )
            db.flush()
        row = db.scalar(
            select(DefinitionPackage).where(
                DefinitionPackage.package == r["package"],
                DefinitionPackage.sequence == r["sequence"],
            )
        )
        if row is None or row.revoked:
            continue
        row.revoked = True
        row.revoked_reason = str(r.get("reason") or "")[:2000]
        if not row.active:
            continue
        row.active = False
        db.flush()
        fallback = next(
            (
                c
                for c in db.scalars(
                    select(DefinitionPackage)
                    .where(
                        DefinitionPackage.package == row.package,
                        DefinitionPackage.revoked.is_(False),
                    )
                    .order_by(DefinitionPackage.sequence.desc())
                )
                if _on_disk(c)
            ),
            None,
        )
        if fallback is not None:
            fallback.active = True
            db.flush()
        out.append(
            Withdrawn(
                row.package,
                row.version,
                row.revoked_reason,
                fallback.version if fallback is not None else None,
            )
        )
    return out


def _standing(db: Session, name: str, version: str, sequence: int) -> Result | None:
    """What this install already knows about a release, whatever its file
    holds: withdrawn, older than what was installed, or the one in use. None
    when it is none of these, and so is to be installed.

    "Older" is held against the newest release installed here that the vendor
    has not withdrawn. A withdrawn release does not count: when the vendor
    withdraws #4, the newest release left is #3, and it must install."""
    existing = db.scalar(
        select(DefinitionPackage).where(
            DefinitionPackage.package == name, DefinitionPackage.sequence == sequence
        )
    )
    if (existing is not None and existing.revoked) or is_withdrawn(db, name, sequence):
        return Result(
            name, version, sequence, "refused", "revoked", "The vendor withdrew this release"
        )
    highest = db.scalar(
        select(func.max(DefinitionPackage.sequence)).where(
            DefinitionPackage.package == name, DefinitionPackage.revoked.is_(False)
        )
    )
    if highest is not None and sequence < highest:
        return Result(
            name,
            version,
            sequence,
            "refused",
            "downgrade",
            f"Release #{sequence} is older than #{highest}, which was installed before",
        )
    if existing is not None and existing.active and _on_disk(existing):
        return Result(name, version, sequence, "unchanged", message="Already installed")
    return None


def standing(db: Session, name: str, version: str, sequence: int) -> Result | None:
    """As ``_standing``, for a release that is only offered so far (the Update
    Server's catalog lists it): a Result when there is nothing to fetch."""
    if name not in SUPPORTED:
        return Result(name, version, sequence, "refused", "unsupported", _unsupported(name))
    return _standing(db, name, version, sequence)


def delta_base(db: Session, name: str, offered: list[dict]) -> dict | None:
    """Of the deltas the catalog offers for a package, the one from the newest
    release installed on disk here that the vendor has not withdrawn; None
    when none applies and the full package is the way. The choice only
    decides what is downloaded: whatever a delta builds is verified like the
    full package."""
    rows = {
        r.sequence: r
        for r in db.scalars(
            select(DefinitionPackage).where(
                DefinitionPackage.package == name, DefinitionPackage.revoked.is_(False)
            )
        )
    }
    best: dict | None = None
    for d in offered:
        row = rows.get(d["base_sequence"])
        if (
            row is not None
            and _on_disk(row)
            and (best is None or d["base_sequence"] > best["base_sequence"])
        ):
            best = d
    return best


def _unsupported(name: str) -> str:
    return f"This RiftScope does not read the {name} package yet; what it covers is built in"


def _install_one(
    db: Session,
    actor: User | None,
    entry: dict,
    path: str,
    updates_until: date | None,
    revoked: set[tuple[str, int]],
) -> Result:
    name, version, sequence = entry["package"], entry["version"], entry["sequence"]

    def refused(code: str, message: str) -> Result:
        return Result(name, version, sequence, "refused", code, message)

    if name not in SUPPORTED:
        return refused("unsupported", _unsupported(name))
    try:
        verified = _verify_package(path, _today(db))
    except bundle_mod.BundleError as e:
        return refused(*_refusal(e))
    with verified:
        m = verified.document
        if (m["package"], m["version"], m["sequence"]) != (name, version, sequence):
            return refused("hash", "The package is not the release the bundle's index lists")
        if (name, sequence) in revoked or is_withdrawn(db, name, sequence):
            return refused("revoked", "The vendor withdrew this release")
        if not package_mod.engine_supports(APP_VERSION, m["min_engine"], m.get("max_engine")):
            newer = package_mod.version_key(m["min_engine"]) > package_mod.version_key(APP_VERSION)
            return refused(
                "engine",
                f"Needs RiftScope {m['min_engine']} or later; this is {APP_VERSION}. Upgrade "
                "RiftScope to receive newer definitions"
                if newer
                else f"Made for RiftScope up to {m['max_engine']}; this is {APP_VERSION}",
            )
        unknown = [s for s in m.get("schema", []) if s not in _schemas(name)]
        if unknown:
            return refused(
                "schema",
                f"Written for definitions schema {unknown[0]}; upgrade RiftScope first",
            )
        released = date.fromisoformat(m["released_at"])
        if updates_until is not None and released > updates_until:
            return refused(
                "entitlement",
                f"Released on {released.isoformat()}, after the license's update subscription "
                f"ended ({updates_until.isoformat()}); renew it to install newer definitions",
            )
        known = _standing(db, name, version, sequence)
        if known is not None:
            return known
        existing = db.scalar(
            select(DefinitionPackage).where(
                DefinitionPackage.package == name, DefinitionPackage.sequence == sequence
            )
        )
        try:
            parsed, extra = _validate(name, verified.content_dir)
            note = _standards_note(name, verified.content_dir)
        except defs.DefinitionError as e:
            return refused(e.code, str(e))
        try:
            _place(verified, extra, release_dir(name, sequence))
        finally:
            if extra is not None:
                shutil.rmtree(extra, ignore_errors=True)
        current = db.scalar(
            select(DefinitionPackage).where(
                DefinitionPackage.package == name, DefinitionPackage.active.is_(True)
            )
        )
        if current is not None and current is not existing:
            current.active = False
            db.flush()
        if existing is None:
            existing = DefinitionPackage(
                package=name,
                version=version,
                sequence=sequence,
                released_at=released,
                key_id=m["key_id"],
                # For a directory a delta rebuilt, the full package's hash
                # from the vendor's signed catalog: the same release either way.
                sha256=str(entry["sha256"]) if os.path.isdir(path) else _sha256_file(path),
                counts=m.get("counts") or {},
                notes=str(m.get("notes") or "")[:5000],
                installed_by=actor.id if actor else None,
            )
            db.add(existing)
        existing.active = True
        db.flush()
        _prune(db, name)
        return Result(
            name,
            version,
            sequence,
            "installed",
            message=note,
            unused=[
                defs.KIND_LABELS.get(k, k) for k in (parsed.unused_kinds(name) if parsed else [])
            ],
        )


def import_file(db: Session, path: str, actor: User) -> Imported:
    """Verify a v2 bundle and install the packages it carries, each on its own.
    Raises ImportRefused when the bundle itself cannot be taken (its index does
    not verify, or it was built for another license), or LicenseBlock when the
    license includes no definition updates."""
    from app import entitlements
    from app.offline.service import LicenseBlock

    ent = entitlements.current(db)
    if not ent.has(entitlements.Feature.CONTENT_UPDATES):
        raise LicenseBlock(
            "Definition updates need a license (Standard edition or above); this install "
            "keeps using the definitions it has",
            "entitlement",
        )
    from app.offline import service

    try:
        verified = _verify_bundle(path, _today(db))
    except bundle_mod.BundleError as e:
        raise ImportRefused(str(e)) from e
    with verified:
        index = verified.document
        # The vendor's list of revoked keys and withdrawn licenses comes first:
        # it may withdraw the very license this bundle was built for.
        try:
            taken = service.take_revocations(db, index, verified.signed_by, actor, "bundle")
        except service.OfflineError as e:
            raise ImportRefused(str(e)) from e
        if taken is not None and taken.changed:
            ent = entitlements.current(db)
            if not ent.has(entitlements.Feature.CONTENT_UPDATES):
                raise ImportRefused(
                    f"{ent.message} The revocation list this bundle carried was taken; "
                    "nothing else in it was installed"
                )
        if index["license_id"] != ent.license_id:
            mine = (
                f"this install's license is {ent.license_id}"
                if ent.license_id
                else "this install has no license in force"
            )
            raise ImportRefused(
                f"This bundle was built for license {index['license_id']}; {mine}. A package "
                "bundle installs only under the license it was built for"
            )
        results, withdrawn = apply(
            db,
            actor,
            index.get("revocations", []),
            [(e, os.path.join(verified.content_dir, e["file"])) for e in index["packages"]],
            ent.updates_until,
        )
        return Imported(index["license_id"], index["created_at"], results, withdrawn)


def withdraw(db: Session, revocations: list[dict]) -> list[Withdrawn]:
    """Apply a signed revocation list on its own, before anything is fetched:
    which release is the newest left decides what is worth downloading."""
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_KEY})
    withdrawn = _withdraw(db, revocations)
    _sync_standards(db)
    return withdrawn


def apply(
    db: Session,
    actor: User | None,
    revocations: list[dict],
    items: list[tuple[dict, str]],
    updates_until: date | None,
) -> tuple[list[Result], list[Withdrawn]]:
    """Apply a signed revocation list, then install each package file on its
    own. ``items`` holds what the vendor's signed list says of a package
    (``package``, ``version``, ``sequence``) and the path of its ``.riftdef``.
    ``actor`` is the administrator who asked; None for an automatic check."""
    # One at a time: two would race on which release is in use.
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_KEY})
    withdrawn = _withdraw(db, revocations)
    revoked = {(r["package"], r["sequence"]) for r in revocations}
    results = [
        _install_one(db, actor, entry, path, updates_until, revoked) for entry, path in items
    ]
    _sync_standards(db)
    return results, withdrawn


def _sync_standards(db: Session) -> None:
    """This process reads the standards of the taxonomy release now in use
    (other processes follow: standards_package.keep_in_step)."""
    from app.offline import checks_package, standards_package

    db.flush()
    standards_package.sync(db)
    # …and the check entries of the release of the Nuclei templates in use.
    checks_package.sync(db)


def manifest_signed(body: bytes, signature: bytes) -> bool:
    """Whether a key trusted for packages signed this manifest: asked of a
    delta's manifest before the delta is applied."""
    return hierarchy.accepts(hierarchy.PACKAGE, body, signature)


def preverify(path: str) -> None:
    """Verify a package — a ``.riftdef`` file or a directory a delta rebuilt —
    against the trusted vendor keys, without installing anything. Raises
    bundle_mod.BundleError. The update check runs this on what a delta built,
    so a delta that went wrong falls back to the full download before the
    install step."""
    with _verify_package(path):
        pass


def forget_parsed() -> None:
    """Drop the definitions read into this process (tests)."""
    with _PARSED_LOCK:
        _PARSED.clear()
