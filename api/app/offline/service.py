"""Offline service: install/verify licenses and bundles against the vendor key,
and enforce the license (expiry grace, target cap, module gating).

Enforcement only applies when a license is installed. With no license the
deployment runs open (development / trial), so nothing here changes behaviour
until an org installs their signed license.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from datetime import date

from sqlalchemy import func, or_, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import LicenseRecord, OfflineBundle, SystemState, Target, User
from app.offline import bundle as bundle_mod
from app.offline import license as lic_mod
from app.offline import signing


class OfflineError(Exception):
    """Install/verify failure (bad signature, downgrade, invalid license)."""


class LicenseBlock(Exception):
    """A license limit blocks this action (expired past grace, cap, or module)."""

    def __init__(self, message: str, code: str = "expired") -> None:
        super().__init__(message)
        self.message = message
        self.code = code


def vendor_key() -> bytes:
    return get_settings().vendor_public_key_bytes


# ── Licenses ─────────────────────────────────────────────────────────────────


def active_license(db: Session) -> LicenseRecord | None:
    return db.scalar(select(LicenseRecord).order_by(LicenseRecord.created_at.desc()).limit(1))


def _license_raw(db: Session, rec: LicenseRecord) -> bytes:
    raw = db.scalar(select(LicenseRecord.raw).where(LicenseRecord.id == rec.id))
    return raw.encode("utf-8") if isinstance(raw, str) else (raw or b"")


def observe_date(db: Session, observed: date | None = None) -> date:
    """Fold today's date into the persisted high-water mark and return the date
    license expiry is judged against: the later of the two.

    An air-gapped host has no time source but its own clock, and that clock can
    be set back. Remembering the latest date ever seen means doing so buys
    nothing: the license is evaluated as of the latest date already observed.
    """
    observed = observed or date.today()
    row = db.get(SystemState, 1)
    known = row.clock_high_water if row is not None else None
    if known is not None and known >= observed:
        return known

    # A later date than any seen before. Persist it in its own transaction, so
    # it survives even when the caller's request is refused and rolled back.
    upsert = (
        pg_insert(SystemState)
        .values(id=1, scanning_halted=False, halt_reason="", clock_high_water=observed)
        .on_conflict_do_update(
            index_elements=[SystemState.id],
            set_={"clock_high_water": observed},
            where=or_(
                SystemState.clock_high_water.is_(None), SystemState.clock_high_water < observed
            ),
        )
    )
    try:
        with Session(db.get_bind()) as side:
            side.execute(text("SET LOCAL lock_timeout = '2s'"))
            side.execute(upsert)
            stored = side.scalar(select(SystemState.clock_high_water).where(SystemState.id == 1))
            side.commit()
    except OperationalError:
        # The row is locked, most likely by the caller's own transaction (the
        # kill switch writes the same row). Record the date there instead.
        row = db.get(SystemState, 1)
        if row is None:
            try:
                with db.begin_nested():  # someone else may be creating the row too
                    db.add(SystemState(id=1, scanning_halted=False, clock_high_water=observed))
            except IntegrityError:
                pass
            row = db.get(SystemState, 1)
        if row is None:
            return observed
        if row.clock_high_water is None or row.clock_high_water < observed:
            row.clock_high_water = observed
            db.flush()
        return row.clock_high_water
    if row is not None:
        db.expire(row, ["clock_high_water"])
    return max(observed, stored or observed)


def license_status(db: Session, today: date | None = None) -> lic_mod.LicenseStatus | None:
    """Verify the installed license. None means unlicensed (permissive)."""
    rec = active_license(db)
    if rec is None:
        return None
    observed = today or date.today()
    effective = observe_date(db, observed)
    status = lic_mod.verify(_license_raw(db, rec), vendor_key(), effective)
    if effective > observed and status.license is not None:
        status.message += (
            f" (the system clock reads {observed.isoformat()}, earlier than "
            f"{effective.isoformat()}, which this install has already seen; "
            "the later date is used)"
        )
    return status


def install_license(db: Session, raw: bytes, actor: User) -> lic_mod.LicenseStatus:
    """Verify and install a license. Raises OfflineError when it is invalid,
    already expired, or older than the one in force."""
    status = lic_mod.verify(raw, vendor_key(), observe_date(db))
    if status.state == lic_mod.LicenseState.INVALID or status.license is None:
        raise OfflineError(status.message)
    lic = status.license
    if status.state != lic_mod.LicenseState.VALID:
        raise OfflineError(f"This license expired on {lic.expires_at}; install a current license")
    issued = date.fromisoformat(lic.issued_at)
    current = active_license(db)
    if current is not None and issued < current.issued_at:
        raise OfflineError(
            f"This license was issued on {lic.issued_at}, before the installed one "
            f"({current.issued_at.isoformat()}); an older license cannot replace a newer one"
        )
    rec = LicenseRecord(
        license_id=lic.license_id,
        org=lic.org,
        target_cap=lic.target_cap,
        modules=sorted(lic.modules),
        issued_at=issued,
        expires_at=date.fromisoformat(lic.expires_at),
        grace_days=lic.grace_days,
        key_id=signing.key_id(vendor_key()),
        raw=raw.decode("utf-8"),
        installed_by=actor.id,
    )
    db.add(rec)
    db.flush()
    return status


# ── Content bundles ──────────────────────────────────────────────────────────


def active_bundle(db: Session) -> OfflineBundle | None:
    return db.scalar(
        select(OfflineBundle)
        .where(OfflineBundle.active.is_(True))
        .order_by(OfflineBundle.created_at.desc())
        .limit(1)
    )


def active_content_path(db: Session, kind: str) -> str | None:
    """On-disk path to the active bundle's content file for a kind (e.g. 'nvd_cve',
    'nuclei_templates'), or None when there is no active bundle or no such kind."""
    rec = active_bundle(db)
    if rec is None:
        return None
    base = os.path.join(get_settings().offline_data_dir, rec.bundle_version)
    manifest_path = os.path.join(base, bundle_mod.INSTALLED_MANIFEST)
    if not os.path.exists(manifest_path):
        return None
    try:
        with open(manifest_path) as fh:
            manifest = json.load(fh)
    except (OSError, ValueError):
        return None
    for content in manifest.get("contents", []):
        if content.get("kind") == kind:
            path = os.path.join(base, content.get("path", ""))
            return path if os.path.exists(path) else None
    return None


def _file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _install_content(verified: bundle_mod.VerifiedBundle, dest: str) -> None:
    """Place a verified bundle's content at dest: the files its signed manifest
    lists and nothing else, staged beside dest and swapped in whole."""
    parent = os.path.dirname(dest) or "."
    os.makedirs(parent, exist_ok=True)
    staging = tempfile.mkdtemp(prefix=".import-", dir=parent)
    try:
        for content in verified.manifest["contents"]:
            parts = content["path"].split("/")
            target = os.path.join(staging, *parts)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copyfile(os.path.join(verified.content_dir, *parts), target)
        # Persist the (already signature-verified) manifest beside the content so
        # the scanner can resolve a content kind to its file on disk later.
        with open(os.path.join(staging, bundle_mod.INSTALLED_MANIFEST), "w") as mh:
            json.dump(verified.manifest, mh)
        if os.path.exists(dest):
            shutil.rmtree(dest)
        os.replace(staging, dest)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def import_bundle_file(db: Session, path: str, actor: User) -> OfflineBundle:
    """Verify a bundle file air-gapped and import its content. Raises OfflineError."""
    current = active_bundle(db)
    installed = current.bundle_version if current else None
    try:
        verified = bundle_mod.verify(path, vendor_key(), installed_version=installed)
    except bundle_mod.BundleError as e:
        raise OfflineError(str(e)) from e
    with verified:
        manifest = verified.manifest
        _install_content(
            verified, os.path.join(get_settings().offline_data_dir, verified.bundle_version)
        )
        if current:
            current.active = False
        rec = OfflineBundle(
            bundle_version=verified.bundle_version,
            bundle_date=date.fromisoformat(manifest["created_at"]),
            key_id=manifest["key_id"],
            sha256=_file_sha256(path),
            counts=manifest.get("counts", {}),
            kinds=sorted({c["kind"] for c in manifest["contents"]}),
            active=True,
            imported_by=actor.id,
        )
        db.add(rec)
        db.flush()
        return rec


def import_bundle(db: Session, data: bytes, actor: User) -> OfflineBundle:
    """Verify bundle bytes air-gapped and import the content. Raises OfflineError."""
    fd, tmp_path = tempfile.mkstemp(suffix=".riftbundle")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return import_bundle_file(db, tmp_path, actor)
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)


# ── Enforcement (no-op when unlicensed) ──────────────────────────────────────


def assert_mutations(db: Session, today: date | None = None) -> None:
    status = license_status(db, today)
    if status is not None and not status.allows_mutations:
        raise LicenseBlock(status.message, "expired")


def assert_scanning(db: Session) -> None:
    """Whether traffic may be sent to a target under the installed license: it
    has not run out, and it covers the ``scanning`` module. Asked wherever a
    scan is planned, approved or started and wherever a retest is run — a plan
    made while the license was good is not a way around its end. A no-op when
    unlicensed."""
    assert_mutations(db)
    assert_module(db, "scanning")


def assert_capacity(db: Session, adding: int = 1) -> None:
    rec = active_license(db)
    if rec is None or rec.target_cap <= 0:
        return
    current = db.scalar(select(func.count()).select_from(Target)) or 0
    if current + adding > rec.target_cap:
        raise LicenseBlock(
            f"Target cap reached — this license covers {rec.target_cap} target(s)", "cap"
        )


def assert_module(db: Session, name: str) -> None:
    rec = active_license(db)
    if rec is None or not rec.modules:
        return
    if name not in rec.modules:
        raise LicenseBlock(f"The ‘{name}’ module is not enabled by this license", "module")
