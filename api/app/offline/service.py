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

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import LicenseRecord, OfflineBundle, Target, User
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


def license_status(db: Session, today: date | None = None) -> lic_mod.LicenseStatus | None:
    """Verify the installed license. None means unlicensed (permissive)."""
    rec = active_license(db)
    if rec is None:
        return None
    return lic_mod.verify(_license_raw(db, rec), vendor_key(), today)


def install_license(db: Session, raw: bytes, actor: User) -> lic_mod.LicenseStatus:
    status = lic_mod.verify(raw, vendor_key())
    if status.state == lic_mod.LicenseState.INVALID or status.license is None:
        raise OfflineError(status.message)
    lic = status.license
    rec = LicenseRecord(
        license_id=lic.license_id,
        org=lic.org,
        target_cap=lic.target_cap,
        modules=sorted(lic.modules),
        issued_at=date.fromisoformat(lic.issued_at),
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
    manifest_path = os.path.join(base, "_manifest.json")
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


def import_bundle(db: Session, data: bytes, actor: User) -> OfflineBundle:
    """Verify a bundle air-gapped and import its content. Raises OfflineError."""
    current = active_bundle(db)
    installed = current.bundle_version if current else None

    fd, tmp_path = tempfile.mkstemp(suffix=".riftbundle")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        try:
            verified = bundle_mod.verify(tmp_path, vendor_key(), installed_version=installed)
        except bundle_mod.BundleError as e:
            raise OfflineError(str(e)) from e
        try:
            # Write the verified content into the offline data dir.
            dest = os.path.join(get_settings().offline_data_dir, verified.bundle_version)
            os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
            if os.path.exists(dest):
                shutil.rmtree(dest)
            shutil.copytree(verified.content_dir, dest)
            manifest = verified.manifest
            # Persist the (already signature-verified) manifest beside the content so
            # the scanner can resolve a content kind to its file on disk later.
            with open(os.path.join(dest, "_manifest.json"), "w") as mh:
                json.dump(manifest, mh)
            if current:
                current.active = False
            rec = OfflineBundle(
                bundle_version=verified.bundle_version,
                bundle_date=date.fromisoformat(manifest["created_at"]),
                key_id=manifest["key_id"],
                sha256=hashlib.sha256(data).hexdigest(),
                counts=manifest.get("counts", {}),
                kinds=sorted({c["kind"] for c in manifest.get("contents", [])}),
                active=True,
                imported_by=actor.id,
            )
            db.add(rec)
            db.flush()
            return rec
        finally:
            verified.close()
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)


# ── Enforcement (no-op when unlicensed) ──────────────────────────────────────


def assert_mutations(db: Session, today: date | None = None) -> None:
    status = license_status(db, today)
    if status is not None and not status.allows_mutations:
        raise LicenseBlock(status.message, "expired")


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
