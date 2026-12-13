"""Phase 7: on-prem & offline API — license and content-bundle status/install.

Everything here verifies against the vendor public key with no network access.
"""

import os
from datetime import date
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select

from app import audit, entitlements, uploads
from app.config import get_settings
from app.deps import DbSession, client_ip, require
from app.entitlements import Feature, Limit, require_feature
from app.models import DefinitionPackage, OfflineBundle, User
from app.offline import (
    agent,
    hierarchy,
    licensekey,
    online,
    packages,
    service,
    trust,
    updates,
)
from app.offline import bundle as bundle_mod
from app.offline import license as lic_mod
from app.offline import package as package_mod
from app.rbac import Permission
from app.schemas import (
    ActivationOut,
    DefinitionPackageOut,
    DefinitionsCheckOut,
    DefinitionsImportOut,
    EntitlementsOut,
    LicenseStatusOut,
    LimitUsageOut,
    OfflineBundleOut,
    OfflineStatusOut,
    PackageResultOut,
    PackageUpdateStatusOut,
    PackageWithdrawnOut,
    RoleKeyOut,
    UpdateSettingsIn,
    UpdateStatusOut,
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
    known = hierarchy.state(s)
    ab = service.active_bundle(db)
    update_state = agent.state(db)
    return OfflineStatusOut(
        air_gapped=s.air_gapped,
        vendor_key_id=keys[0].key_id if keys else "",
        vendor_keys=[
            VendorKeyOut(
                key_id=k.key_id,
                source=k.source,
                revoked=k.key_id in known.revoked_keys,
                scheme=k.scheme,
            )
            for k in keys
        ],
        revocation_list=known.sequence,
        revoked_keys=sorted(known.revoked_keys),
        revoked_licenses=sorted(known.revoked_licenses),
        role_keys=[
            RoleKeyOut(
                key_id=k.key_id,
                roles=sorted(k.roles),
                endorsed_by=k.root_key_id,
                not_after=k.not_after,
                revoked=k.key_id in known.revoked_keys or k.root_key_id in known.revoked_keys,
                scheme=k.scheme,
            )
            for k in known.role_keys.values()
        ],
        # The API does not start with a setting that cannot be read.
        signature_schemes=list(trust.required_schemes(s)),
        signature_schemes_without_key=trust.scheme_gaps(s),
        dev_vendor_key=any(k.source == trust.DEVELOPMENT for k in keys),
        installation_id=service.installation_id(db),
        license=_license_status_out(db),
        active_bundle=OfflineBundleOut.model_validate(ab) if ab else None,
        online_updates=online.base_url(s) is not None,
        update_mode=agent.mode(db, s),
        update_interval_hours=update_state.interval_hours
        if update_state is not None
        else agent.DEFAULT_INTERVAL_HOURS,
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
    the license it answers with, bound to this installation. Made only when
    an administrator asks."""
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


def _package_out(row: DefinitionPackage) -> DefinitionPackageOut:
    out = DefinitionPackageOut.model_validate(row)
    out.title = packages.TITLES.get(row.package, row.package)
    out.on_disk = os.path.isdir(packages.path_of(row))
    return out


@router.get("/definitions", response_model=list[DefinitionPackageOut])
def list_definitions(user: Admin, db: DbSession) -> list[DefinitionPackageOut]:
    """Every release of a definition package this install has taken (from a v2
    bundle), packages in their usual order, newest release first. The one in
    use is ``active``."""
    return [_package_out(r) for r in packages.installed(db)]


def _update_status_out(db: DbSession) -> UpdateStatusOut:
    row = agent.state(db)
    in_force = agent.mode(db)
    in_use = {name: r.sequence for name, r in packages.active(db).items()}
    changed_by = db.get(User, row.changed_by) if row is not None and row.changed_by else None
    return UpdateStatusOut(
        mode=in_force,
        configured_mode=row.mode if row is not None else agent.MANUAL,
        forced_off=agent.forced_off(),
        interval_hours=row.interval_hours if row is not None else agent.DEFAULT_INTERVAL_HOURS,
        changed_by=changed_by.email if changed_by is not None else "",
        changed_at=row.changed_at if row is not None else None,
        next_check_at=row.next_check_at
        if row is not None and in_force == agent.AUTOMATIC
        else None,
        overdue=agent.overdue(row),
        failures=row.failures if row is not None else 0,
        last_check_at=row.last_check_at if row is not None else None,
        last_trigger=row.last_trigger if row is not None else "",
        last_outcome=row.last_outcome if row is not None else "",
        last_error=row.last_error if row is not None else "",
        last_success_at=row.last_success_at if row is not None else None,
        last_summary=row.last_summary if row is not None else {},
        packages=[
            PackageUpdateStatusOut(
                package=p.package,
                title=packages.TITLES.get(p.package, p.package),
                last_check_at=p.last_check_at,
                last_success_at=p.last_success_at,
                last_error_at=p.last_error_at,
                last_error_code=p.last_error_code,
                last_error=p.last_error,
                offered_version=p.offered_version,
                update_available=p.offered_sequence is not None
                and p.offered_sequence > in_use.get(p.package, 0),
            )
            for p in agent.package_status(db)
        ],
    )


@router.get("/definitions/updates", response_model=UpdateStatusOut)
def update_status(user: Admin, db: DbSession) -> UpdateStatusOut:
    """How this install checks the Update Server for definitions (off, manual
    or automatic), and what the last check did, manual or automatic: when, how
    it ended, why it failed, and the same per package."""
    return _update_status_out(db)


@router.put("/definitions/updates", response_model=UpdateStatusOut)
def set_update_settings(
    body: UpdateSettingsIn, actor: Admin, db: DbSession, request: Request
) -> UpdateStatusOut:
    """Choose how definitions are checked for. RiftScope contacts the vendor
    only when an administrator asked: ``automatic`` is never the default, an
    administrator switches it on here, and the change is audited. Refused on
    an install that is air-gapped or has no Update Server, where the mode is
    ``off`` whatever is stored."""
    try:
        agent.configure(db, actor, body.mode, body.interval_hours, ip=client_ip(request))
    except agent.SettingsRefused as e:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e
    db.commit()
    return _update_status_out(db)


@router.post(
    "/definitions/check",
    response_model=DefinitionsCheckOut,
    dependencies=[require_feature(Feature.CONTENT_UPDATES)],
)
def check_for_updates(actor: Admin, db: DbSession, request: Request) -> DefinitionsCheckOut:
    """Ask the vendor's Update Server what is new and install it, each package
    on its own, as a bundle import does (app/offline/updates.py). Made because
    an administrator asked, on an install that is not air-gapped, has an
    Update Server configured, and has not switched checking off. In automatic
    mode the same check is also made on a schedule (app/offline/agent.py);
    either way one runs at a time, and what it did is kept
    (``GET /system/definitions/updates``)."""
    if online.base_url() is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Online updates are not set up on this install. Import a bundle instead.",
        )
    if agent.mode(db) == agent.OFF:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Checking for updates is switched off on this install. Switch it to manual or "
            "automatic under Definition packages, or import a bundle.",
        )
    try:
        checked, reported = agent.check(db, actor, agent.MANUAL, ip=client_ip(request))
    except agent.Busy as e:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "A check for updates is already running. Its result will be shown here when it ends.",
        ) from e
    except updates.UpdateError as e:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(e)) from e
    out = _definitions_out(
        packages.Imported(checked.license_id, checked.issued_at, checked.results, checked.withdrawn)
    )
    return DefinitionsCheckOut(
        **out.model_dump(exclude={"format"}),
        channel=checked.channel,
        updates_state=checked.updates_state,
        updates_until=checked.updates_until,
        license_refreshed=checked.license_refreshed,
        license_note=checked.license_note,
        reported=reported,
    )


def _import_any(db: DbSession, path: str, actor: User) -> OfflineBundle | packages.Imported:
    """Import a bundle file of either format: v1 (one manifest, everything in
    one version) or v2 (definition packages, each on its own)."""
    try:
        fmt = package_mod.bundle_format(path)
    except bundle_mod.BundleError as e:
        raise service.OfflineError(str(e)) from e
    if fmt == "v1":
        return service.import_bundle_file(db, path, actor)
    try:
        return packages.import_file(db, path, actor)
    except packages.ImportRefused as e:
        raise service.OfflineError(str(e)) from e


@router.post(
    "/bundles",
    response_model=OfflineBundleOut | DefinitionsImportOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[require_feature(Feature.CONTENT_UPDATES)],
)
async def import_bundle(
    actor: Admin,
    db: DbSession,
    request: Request,
    file: UploadFile | None = File(None),
    upload: str | None = Form(None, max_length=64),
) -> OfflineBundleOut | DefinitionsImportOut:
    """Verify and import a signed bundle from the vendor: the request's
    ``file``, or the finished upload named by ``upload``
    (app/routers/uploads.py).

    A v1 bundle (the CVE feed and Nuclei templates under one version) installs
    whole or not at all and answers with the bundle. A v2 bundle carries
    definition packages; each installs or is refused on its own, and the
    answer says which and why (app/offline/packages.py)."""
    bundle = uploads.incoming(file, upload, actor, uploads.BUNDLE)
    async with bundle.on_disk(suffix=".riftbundle") as path:
        try:
            # Verifying, unpacking and copying up to two gigabytes: off the
            # event loop, which every other request — the kill switch among
            # them — is served from.
            rec = await run_in_threadpool(_import_any, db, path, actor)
        except service.OfflineError as e:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    if isinstance(rec, packages.Imported):
        return _definitions_imported(db, actor, request, rec)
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


def _definitions_imported(
    db: DbSession, actor: User, request: Request, rec: packages.Imported
) -> DefinitionsImportOut:
    """Audit a v2 import, one entry per package, and answer with what happened."""
    agent.audit_results(db, actor, client_ip(request), rec)
    db.commit()
    return _definitions_out(rec)


def _definitions_out(rec: packages.Imported) -> DefinitionsImportOut:
    return DefinitionsImportOut(
        license_id=rec.license_id,
        created_at=rec.created_at,
        packages=[
            PackageResultOut(
                package=r.package,
                title=packages.TITLES.get(r.package, r.package),
                version=r.version,
                sequence=r.sequence,
                outcome=r.outcome,
                code=r.code,
                message=r.message,
                unused=r.unused,
            )
            for r in rec.results
        ],
        withdrawn=[
            PackageWithdrawnOut(package=w.package, version=w.version, reason=w.reason, now=w.now)
            for w in rec.withdrawn
        ],
    )
