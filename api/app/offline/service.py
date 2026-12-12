"""Offline service: install and verify licenses and content bundles against the
vendor key, and know this installation's id.

What a license allows is decided in app/entitlements.py. Without a license in
force the install runs as Community (docs/licensing.md).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import uuid
from dataclasses import dataclass
from datetime import date
from typing import Any

from sqlalchemy import func, or_, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import LicenseRecord, OfflineBundle, SystemState, User
from app.offline import bundle as bundle_mod
from app.offline import hierarchy, licensekey, trust
from app.offline import license as lic_mod


class OfflineError(Exception):
    """Install/verify failure (bad signature, downgrade, invalid license)."""


class LicenseBlock(Exception):
    """The license does not allow this action. ``code`` is ``feature``, ``limit``
    or ``entitlement``; ``extra`` names what is missing (docs/licensing.md §5)."""

    def __init__(self, message: str, code: str = "feature", **extra: Any) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.extra = extra

    def detail(self) -> dict[str, Any]:
        return {"message": self.message, "code": self.code, **self.extra}


NO_TRUSTED_KEY = (
    "This installation trusts no vendor key, so nothing can be verified: it runs as "
    "Community. A release build has the vendor's key built in; a build from source "
    "takes it from RS_VENDOR_PUBLIC_KEY"
)


def verify_license(
    raw: bytes, today: date, installation: str | None, *, taking: bool = False
) -> tuple[lic_mod.LicenseStatus, str]:
    """Verify a license against what this installation trusts: the status, and
    the id of the key that verified it ("" when none did).

    A license verifies when a trusted vendor key signed it (app/offline/trust.py),
    or a key such a key endorsed for licenses, and neither is revoked
    (app/offline/hierarchy.py). A license the vendor has withdrawn is not valid
    whoever signed it. ``taking`` says the license is being installed now: then
    a role key whose certificate has ended is refused as well, which it is not
    for a license already in use."""
    if not trust.trusted():
        return (
            lic_mod.LicenseStatus(lic_mod.LicenseState.INVALID, None, None, None, NO_TRUSTED_KEY),
            "",
        )
    check = hierarchy.checker(hierarchy.LICENSE, at=today if taking else None)
    status = lic_mod.verify(raw, check, today, installation)
    if status.bad_signature:
        return status, ""
    if status.license is not None:
        withdrawn = hierarchy.license_revoked(status.license.license_id)
        if withdrawn is not None:
            status = lic_mod.LicenseStatus(
                lic_mod.LicenseState.INVALID,
                status.license,
                None,
                None,
                f"The vendor withdrew license {status.license.license_id} {withdrawn.why()}",
                signed_by=status.signed_by,
            )
    return status, status.signed_by


# ── Licenses ─────────────────────────────────────────────────────────────────


def active_license(db: Session) -> LicenseRecord | None:
    return db.scalar(select(LicenseRecord).order_by(LicenseRecord.created_at.desc()).limit(1))


def license_raw(db: Session, rec: LicenseRecord) -> bytes:
    """The installed license document, as it was installed."""
    return _license_raw(db, rec)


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


# ── This installation ────────────────────────────────────────────────────────


def _new_installation_id() -> str:
    return "rsi_" + uuid.uuid4().hex


def installation_id(db: Session) -> str:
    """This installation's id, created once and kept in system_state. A license
    can be bound to it (docs/licensing.md §5)."""
    row = db.get(SystemState, 1)
    if row is not None and row.instance_id:
        return row.instance_id
    new = _new_installation_id()
    upsert = (
        pg_insert(SystemState)
        .values(id=1, scanning_halted=False, halt_reason="", instance_id=new)
        .on_conflict_do_update(
            index_elements=[SystemState.id],
            set_={"instance_id": func.coalesce(SystemState.instance_id, new)},
        )
    )
    try:
        with Session(db.get_bind()) as side:
            side.execute(text("SET LOCAL lock_timeout = '2s'"))
            side.execute(upsert)
            stored = side.scalar(select(SystemState.instance_id).where(SystemState.id == 1))
            side.commit()
    except OperationalError:
        # The caller's own transaction holds the row (see observe_date).
        row = db.get(SystemState, 1)
        if row is None:
            try:
                with db.begin_nested():
                    db.add(
                        SystemState(id=1, scanning_halted=False, halt_reason="", instance_id=new)
                    )
            except IntegrityError:
                pass
            row = db.get(SystemState, 1)
        if row is None:
            return new
        if not row.instance_id:
            row.instance_id = new
            db.flush()
        return row.instance_id
    if row is not None:
        db.expire(row, ["instance_id"])
    return stored or new


def license_status(db: Session, today: date | None = None) -> lic_mod.LicenseStatus | None:
    """Verify the installed license. None means no license is installed."""
    rec = active_license(db)
    if rec is None:
        return None
    observed = today or date.today()
    effective = observe_date(db, observed)
    status, _ = verify_license(_license_raw(db, rec), effective, installation_id(db))
    if effective > observed and status.license is not None:
        status.message += (
            f" (the system clock reads {observed.isoformat()}, earlier than "
            f"{effective.isoformat()}, which this install has already seen; "
            "the later date is used)"
        )
    return status


def install_license(db: Session, raw: bytes, actor: User | None) -> lic_mod.LicenseStatus:
    """Verify and install a license. Raises OfflineError when it is invalid,
    already expired, or older than the one in force. ``actor`` is the
    administrator installing it; None when it arrived with an automatic check
    for definitions (app/offline/agent.py)."""
    status, verified_by = verify_license(raw, observe_date(db), installation_id(db), taking=True)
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
        key_id=verified_by,
        raw=raw.decode("utf-8"),
        installed_by=actor.id if actor else None,
    )
    db.add(rec)
    db.flush()
    return status


def install_license_key(db: Session, text: str, actor: User) -> lic_mod.LicenseStatus:
    """Install a license pasted as a key (``RSK1-…``): the same signed document
    as a license file, checked the same way (docs/licensing.md §8)."""
    try:
        raw = licensekey.decode_license(text)
    except licensekey.LicenseKeyError as e:
        raise OfflineError(str(e)) from e
    return install_license(db, raw, actor)


# ── Activation ───────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Activation:
    """Where the license stands on binding to this installation:
    ``none`` (no license in force), ``not_required``, ``pending`` (works for
    ``days_left`` more days), ``overdue`` (runs as Community until activated) or
    ``activated`` (bound to this installation)."""

    status: str
    days_left: int | None = None


def activation(db: Session, status: lic_mod.LicenseStatus | None) -> Activation:
    if (
        status is None
        or status.license is None
        or status.state not in (lic_mod.LicenseState.VALID, lic_mod.LicenseState.GRACE)
    ):
        return Activation("none")
    lic = status.license
    if lic.instance:  # it verified, so it is bound to this installation
        return Activation("activated")
    if lic.activation != lic_mod.ACTIVATION_REQUIRED:
        return Activation("not_required")
    # The window runs from the day this installation first installed the
    # license (any document of it), judged by the clock high-water mark, so
    # neither reinstalling it nor setting the clock back restarts it.
    first = db.scalar(
        select(func.min(LicenseRecord.created_at)).where(LicenseRecord.license_id == lic.license_id)
    )
    used = (observe_date(db) - first.date()).days if first is not None else 0
    left = lic_mod.ACTIVATION_GRACE_DAYS - used
    return Activation("pending", left) if left > 0 else Activation("overdue", 0)


def activation_request(db: Session) -> str | None:
    """The ``RSR1-…`` request to send the vendor when the installed license
    needs binding to this installation; None when it does not."""
    from app import APP_VERSION

    status = license_status(db)
    if activation(db, status).status not in ("pending", "overdue"):
        return None
    if status is None or status.license is None:  # pending implies both; for the type checker
        return None
    return licensekey.encode_request(
        license_id=status.license.license_id,
        instance=installation_id(db),
        org=status.license.org,
        engine=APP_VERSION,
        requested_at=observe_date(db),
    )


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
    if hierarchy.key_revoked(rec.key_id) is not None:
        # Signed with a key the vendor has since revoked: whoever held that
        # key could have made it. The scan goes without, as with no bundle.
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
            if _source_withdrawn(db, content.get("source")):
                return None
            path = os.path.join(base, content.get("path", ""))
            return path if os.path.exists(path) else None
    return None


def _source_withdrawn(db: Session, source: object) -> bool:
    """Whether a v1 bundle's content was made from a release the vendor has
    since withdrawn. The Update Server names the release each content file
    comes from (``source``: package and sequence), and a v1 bundle carries no
    revocation list of its own, so the lists a v2 bundle or the catalog brought
    decide. Content that names no release (a bundle from before, or one packed
    by hand) is used as it is."""
    if not isinstance(source, dict):
        return False
    package, sequence = source.get("package"), source.get("sequence")
    if not isinstance(package, str) or not isinstance(sequence, int) or isinstance(sequence, bool):
        return False
    from app.offline import packages

    return packages.is_withdrawn(db, package, sequence)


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


def assert_content_entitled(db: Session, created_at: str) -> None:
    """A bundle installs only under a license that includes definition updates,
    and only if it was made on or before that license's update end date (both
    dates are vendor-signed, so no clock is involved). What is installed stays
    in use: definitions freeze, they are not removed."""
    from app import entitlements

    ent = entitlements.current(db)
    if not ent.has(entitlements.Feature.CONTENT_UPDATES):
        raise LicenseBlock(
            "Definition updates need a license (Standard edition or above); this install "
            "keeps using the definitions it has",
            "entitlement",
        )
    made = date.fromisoformat(created_at)
    if ent.updates_until is not None and made > ent.updates_until:
        raise LicenseBlock(
            f"This bundle was made on {made.isoformat()}, after the license's update "
            f"subscription ended ({ent.updates_until.isoformat()}); renew it to install newer "
            "definitions",
            "entitlement",
        )


def _verify_bundle(path: str, installed: str | None, today: date) -> bundle_mod.VerifiedBundle:
    """Verify a bundle against what this installation trusts: a vendor key, or
    a key one endorsed for bundles, neither of them revoked
    (app/offline/hierarchy.py). The signature is checked before anything is
    unpacked. ``today`` is the day the bundle's expiry and its signing key's
    certificate are judged against."""
    if not trust.trusted():
        raise OfflineError(NO_TRUSTED_KEY)
    try:
        return bundle_mod.verify(
            path,
            hierarchy.checker(hierarchy.BUNDLE, at=today),
            installed_version=installed,
            today=today,
        )
    except bundle_mod.BundleError as e:
        raise OfflineError(str(e)) from e


def take_revocations(
    db: Session, document: dict, signed_by: str, actor: User | None, source: str
) -> hierarchy.Taken | None:
    """Take the revocation list a verified bundle carries (None when it carries
    none), and write what it newly revoked to the audit log. The list is a
    root's own signed document: it stands whatever becomes of the bundle
    after this. Raises OfflineError when the list is not one to take, or when
    it revokes the very key that signed the bundle it came in."""
    from app import audit

    wrapper = document.get(hierarchy.BUNDLE_FIELD)
    if wrapper is None:
        return None
    try:
        taken = hierarchy.take_revocations(wrapper)
    except hierarchy.RevocationListError as e:
        raise OfflineError(f"{e}; nothing was imported") from e
    if taken.changed:
        audit.record(
            db,
            actor=actor,
            action="trust.revocations",
            entity_type="revocation_list",
            entity_id=str(taken.sequence),
            details={
                "sequence": taken.sequence,
                "signed_by": taken.signed_by,
                "keys": taken.keys,
                "licenses": taken.licenses,
                "source": source,
            },
        )
        # Kept even if the bundle is refused after this: the list is stored
        # already, and the log should say when it arrived.
        db.commit()
    said = hierarchy.key_revoked(signed_by)
    if said is not None:
        raise OfflineError(
            f"Bundle was signed with key {signed_by}, which the vendor revoked {said.why()}"
        )
    return taken


def import_bundle_file(db: Session, path: str, actor: User) -> OfflineBundle:
    """Verify a bundle file air-gapped and import its content. Raises OfflineError,
    or LicenseBlock when the license does not entitle it."""
    current = active_bundle(db)
    installed = current.bundle_version if current else None
    verified = _verify_bundle(path, installed, observe_date(db))
    with verified:
        manifest = verified.manifest
        # Before the license is asked: the list may withdraw it.
        take_revocations(db, manifest, verified.signed_by, actor, "bundle")
        assert_content_entitled(db, manifest["created_at"])
        _install_content(
            verified, os.path.join(get_settings().offline_data_dir, verified.bundle_version)
        )
        if current:
            current.active = False
        rec = OfflineBundle(
            bundle_version=verified.bundle_version,
            bundle_date=date.fromisoformat(manifest["created_at"]),
            # The key whose signature verified, not the one the manifest names.
            key_id=verified.signed_by,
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
