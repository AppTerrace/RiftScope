"""Phase 7: on-prem & offline API — license and content-bundle status/install.

Everything here verifies against the vendor public key with no network access.
"""

from datetime import date
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import func, select

from app import audit, uploads
from app.config import get_settings
from app.deps import DbSession, client_ip, require
from app.models import OfflineBundle, Target, User
from app.offline import license as lic_mod
from app.offline import service, signing
from app.rbac import Permission
from app.schemas import LicenseStatusOut, OfflineBundleOut, OfflineStatusOut
from app.uploads import read_bounded

router = APIRouter(prefix="/system", tags=["offline"])

Admin = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]

MAX_LICENSE_BYTES = lic_mod.MAX_LICENSE_BYTES


def _license_status_out(db: DbSession) -> LicenseStatusOut:
    targets_used = db.scalar(select(func.count()).select_from(Target)) or 0
    s = service.license_status(db)
    if s is None:
        return LicenseStatusOut(
            installed=False,
            state="unlicensed",
            targets_used=targets_used,
            message="No license installed — running open (development / trial).",
        )
    lic = s.license
    return LicenseStatusOut(
        installed=True,
        state=s.state.value,
        org=lic.org if lic else None,
        license_id=lic.license_id if lic else None,
        target_cap=lic.target_cap if lic else None,
        targets_used=targets_used,
        modules=lic.modules if lic else [],
        issued_at=date.fromisoformat(lic.issued_at) if lic else None,
        expires_at=date.fromisoformat(lic.expires_at) if lic else None,
        days_to_expiry=s.days_to_expiry,
        grace_days_left=s.grace_days_left,
        message=s.message,
    )


# Licence holder, licence id, expiry, target cap, vendor key and installed
# content are the operator's business: the status routes take the same
# permission as the page that shows them, not merely a signed-in user.
@router.get("/offline", response_model=OfflineStatusOut)
def offline_status(user: Admin, db: DbSession) -> OfflineStatusOut:
    s = get_settings()
    ab = service.active_bundle(db)
    return OfflineStatusOut(
        air_gapped=s.air_gapped,
        vendor_key_id=signing.key_id(s.vendor_public_key_bytes),
        dev_vendor_key=s.is_dev_vendor_key,
        license=_license_status_out(db),
        active_bundle=OfflineBundleOut.model_validate(ab) if ab else None,
    )


@router.get("/bundles", response_model=list[OfflineBundleOut])
def list_bundles(user: Admin, db: DbSession) -> list[OfflineBundleOut]:
    rows = db.scalars(select(OfflineBundle).order_by(OfflineBundle.created_at.desc()))
    return [OfflineBundleOut.model_validate(r) for r in rows]


@router.post("/license", response_model=LicenseStatusOut)
async def install_license(
    actor: Admin, db: DbSession, request: Request, file: UploadFile = File(...)
) -> LicenseStatusOut:
    raw = await read_bounded(file, MAX_LICENSE_BYTES, "License file exceeds 64 KB")
    try:
        result = service.install_license(db, raw, actor)
    except service.OfflineError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    lic = result.license
    audit.record(
        db,
        actor=actor,
        action="license.install",
        entity_type="license",
        entity_id=lic.license_id if lic else "",
        ip=client_ip(request),
        details={
            "org": lic.org if lic else "",
            "expires_at": lic.expires_at if lic else "",
            "state": result.state.value,
        },
    )
    db.commit()
    return _license_status_out(db)


@router.post("/bundles", response_model=OfflineBundleOut, status_code=status.HTTP_201_CREATED)
async def import_bundle(
    actor: Admin,
    db: DbSession,
    request: Request,
    file: UploadFile | None = File(None),
    upload: str | None = Form(None, max_length=64),
) -> OfflineBundleOut:
    """Verify and import a signed content bundle: the request's ``file``, or
    the finished upload named by ``upload`` (app/routers/uploads.py)."""
    bundle = uploads.incoming(file, upload, actor, uploads.BUNDLE)
    async with bundle.on_disk(suffix=".riftbundle") as path:
        try:
            # Verifying, unpacking and copying up to two gigabytes: off the
            # event loop, which every other request — the kill switch among
            # them — is served from.
            rec = await run_in_threadpool(service.import_bundle_file, db, path, actor)
        except service.OfflineError as e:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    audit.record(
        db,
        actor=actor,
        action="bundle.import",
        entity_type="bundle",
        entity_id=rec.id,
        ip=client_ip(request),
        details={"version": rec.bundle_version, "kinds": rec.kinds, "counts": rec.counts},
    )
    db.commit()
    return OfflineBundleOut.model_validate(rec)
