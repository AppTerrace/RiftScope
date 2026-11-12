"""Phase 7: on-prem & offline API — license and content-bundle status/install.

Everything here verifies against the vendor public key with no network access.
"""

from datetime import date
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select

from app import audit, entitlements, uploads
from app.config import get_settings
from app.deps import DbSession, client_ip, require
from app.entitlements import Feature, Limit, require_feature
from app.models import OfflineBundle, User
from app.offline import license as lic_mod
from app.offline import licensekey, online, service, trust
from app.rbac import Permission
from app.schemas import (
    ActivationOut,
    EntitlementsOut,
    LicenseStatusOut,
    LimitUsageOut,
    OfflineBundleOut,
    OfflineStatusOut,
    VendorKeyOut,
)
from app.uploads import read_bounded

router = APIRouter(prefix="/system", tags=["offline"])

Admin = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]

MAX_LICENSE_BYTES = lic_mod.MAX_LICENSE_BYTES


def _license_status_out(db: DbSession) -> LicenseStatusOut:
    ent = entitlements.current(db)
    targets_used = entitlements.usage(db, Limit.ACTIVE_TARGETS)
    limits = {k.value: v for k, v in ent.limits.items()}
    s = service.license_status(db)
    if s is None:
        return LicenseStatusOut(
            installed=False,
            state="unlicensed",
            edition=ent.edition.value,
            edition_label=ent.label,
            limits=limits,
            target_cap=ent.limit(Limit.ACTIVE_TARGETS),
            targets_used=targets_used,
            message="No license installed: running as Community edition.",
        )
    lic = s.license
    return LicenseStatusOut(
        installed=True,
        state=s.state.value,
        org=lic.org if lic else None,
        license_id=lic.license_id if lic else None,
        edition=ent.edition.value,
        edition_label=ent.label,
        term=ent.term.value if ent.term else (lic.term if lic else None),
        add_ons=list(ent.add_ons) if ent.licensed else (list(lic.add_ons) if lic else []),
        limits=limits,
        instance=lic.instance if lic else None,
        activation=ent.activation,
        activation_days_left=ent.activation_days_left,
        target_cap=ent.limit(Limit.ACTIVE_TARGETS),
        targets_used=targets_used,
        modules=lic.modules if lic else [],
        issued_at=date.fromisoformat(lic.issued_at) if lic else None,
        expires_at=None if lic is None or lic.perpetual else date.fromisoformat(lic.expires_at),
        updates_until=ent.updates_until,
        days_to_expiry=s.days_to_expiry,
        grace_days_left=s.grace_days_left,
        message=ent.message if not ent.licensed else s.message,
    )


@router.get("/entitlements", response_model=EntitlementsOut)
def get_entitlements(user: entitlements.StaffUser, db: DbSession) -> EntitlementsOut:
    """What the license in force allows, with how much of each limit is used.
    Any staff user may read it: the web app labels what each edition adds."""
    ent = entitlements.current(db)
    used = entitlements.usage_all(db)
    return EntitlementsOut(
        edition=ent.edition.value,
        edition_label=ent.label,
        term=ent.term.value if ent.term else None,
        state=ent.state,
        licensed=ent.licensed,
        activation=ent.activation,
        activation_days_left=ent.activation_days_left,
        features=sorted(f.value for f in ent.features),
        limits={
            limit.value: LimitUsageOut(used=used[limit], max=ent.limit(limit))
            for limit in entitlements.Limit
        },
        needs={f.value: entitlements.needed_edition(f).value for f in entitlements.Feature},
        watermark=ent.watermark,
        message=ent.message,
        expires_at=ent.expires_at,
        updates_until=ent.updates_until,
        days_to_expiry=ent.days_to_expiry,
        grace_days_left=ent.grace_days_left,
    )


# Licence holder, licence id, expiry, target cap, vendor key and installed
# content are the operator's business: the status routes take the same
# permission as the page that shows them, not merely a signed-in user.
@router.get("/offline", response_model=OfflineStatusOut)
def offline_status(user: Admin, db: DbSession) -> OfflineStatusOut:
    s = get_settings()
    keys = trust.trusted(s)
    ab = service.active_bundle(db)
    return OfflineStatusOut(
        air_gapped=s.air_gapped,
        vendor_key_id=keys[0].key_id if keys else "",
        vendor_keys=[VendorKeyOut(key_id=k.key_id, source=k.source) for k in keys],
        dev_vendor_key=any(k.source == trust.DEVELOPMENT for k in keys),
        installation_id=service.installation_id(db),
        license=_license_status_out(db),
        active_bundle=OfflineBundleOut.model_validate(ab) if ab else None,
    )


@router.get("/bundles", response_model=list[OfflineBundleOut])
def list_bundles(user: Admin, db: DbSession) -> list[OfflineBundleOut]:
    rows = db.scalars(select(OfflineBundle).order_by(OfflineBundle.created_at.desc()))
    return [OfflineBundleOut.model_validate(r) for r in rows]


@router.post("/license", response_model=LicenseStatusOut)
async def install_license(
    actor: Admin,
    db: DbSession,
    request: Request,
    file: UploadFile | None = File(None),
    key: str | None = Form(None, max_length=licensekey.MAX_TEXT),
) -> LicenseStatusOut:
    """Install a license: the ``.riftlicense`` file, or the same license pasted
    as a key (``RSK1-…``) — a vendor's activation key is one too."""
    pasted = key.strip() if key else ""
    if (file is None) == (not pasted):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "Send the license as a file or as a key"
        )
    try:
        if pasted:
            result = service.install_license_key(db, pasted, actor)
        elif file is not None:
            raw = await read_bounded(file, MAX_LICENSE_BYTES, "License file exceeds 64 KB")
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
            "edition": (lic.edition or "legacy") if lic else "",
            "term": lic.term if lic else "",
            "expires_at": lic.expires_at if lic else "",
            "state": result.state.value,
            "bound": bool(lic and lic.instance),
            "via": "key" if pasted else "file",
        },
    )
    db.commit()
    return _license_status_out(db)


@router.get("/license/activation", response_model=ActivationOut)
def license_activation(user: Admin, db: DbSession) -> ActivationOut:
    """Whether the installed license needs binding to this installation, and the
    request to send the vendor for it (docs/licensing.md §8)."""
    act = service.activation(db, service.license_status(db))
    rec = service.active_license(db)
    return ActivationOut(
        status=act.status,
        days_left=act.days_left,
        request=service.activation_request(db) if act.status in ("pending", "overdue") else None,
        installation_id=service.installation_id(db),
        license_id=rec.license_id if rec else None,
        online=online.base_url() is not None,
    )


@router.post("/license/activate-online", response_model=LicenseStatusOut)
def activate_license_online(actor: Admin, db: DbSession, request: Request) -> LicenseStatusOut:
    """Register this installation with the vendor's Update Server and install
    the license it answers with, bound to this installation. The only call
    RiftScope makes to the vendor, and only when an administrator asks."""
    if online.base_url() is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Online activation is not set up on this install. Use the activation request and key.",
        )
    try:
        result = online.activate(db, actor)
    except online.OnlineError as e:
        db.rollback()
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(e)) from e
    except service.OfflineError as e:
        db.rollback()
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY,
            f"The license the vendor's server sent was not installed: {e}",
        ) from e
    lic = result.license
    audit.record(
        db,
        actor=actor,
        action="license.activate_online",
        entity_type="license",
        entity_id=lic.license_id if lic else "",
        ip=client_ip(request),
        details={
            "edition": (lic.edition or "legacy") if lic else "",
            "bound": bool(lic and lic.instance),
            "state": result.state.value,
        },
    )
    db.commit()
    return _license_status_out(db)


@router.post(
    "/bundles",
    response_model=OfflineBundleOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[require_feature(Feature.CONTENT_UPDATES)],
)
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
