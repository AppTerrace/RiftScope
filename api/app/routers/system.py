import re
import uuid
from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
)
from fastapi import status as http_status
from fastapi.concurrency import run_in_threadpool
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app import audit, uploads
from app import cwe as cwe_list
from app.config import get_settings
from app.deps import CurrentUser, DbSession, HumanOnly, client_ip, require
from app.entitlements import Feature, require_feature
from app.enums import BASELINE_TEST_CLASSES
from app.models import (
    ScanAttackValue,
    ScanSettingsRow,
    ScanWordlistEntry,
    SecurityHeaderRule,
    User,
)
from app.rbac import Permission, has_permission
from app.routers import scan_presets
from app.scanning import (
    attack_values,
    dispatch,
    header_rules,
    killswitch,
    monitor,
    wordlists,
)
from app.scanning import settings as scan_settings
from app.scanning.header_rules import HeaderRule
from app.scanning.normalize import cvss_score
from app.scanning.settings import ScanSettings
from app.schemas import (
    AttackValueIn,
    AttackValueOut,
    AttackValuesOut,
    DefinitionSourceOut,
    HeaderRuleDrift,
    HeaderRuleIn,
    HeaderRuleOut,
    HeaderRulesOut,
    HeaderRuleValues,
    KillSwitchIn,
    ScanConfigExport,
    ScanConfigImportOut,
    ScanMonitorOut,
    ScanSettingsOut,
    SystemCheckOut,
    SystemStateOut,
    WordlistBulkIn,
    WordlistBulkOut,
    WordlistCategoryOut,
    WordlistDefaultToggleIn,
    WordlistEntryIn,
    WordlistEntryOut,
    WordlistEntryPatch,
    WordlistsOut,
)
from app.scoping import closed_projects
from app.serializers import system_state_out

router = APIRouter(prefix="/system", tags=["system"])

Operator = Annotated[User, Depends(require(Permission.SCANS_RUN))]
Reader = Annotated[User, Depends(require(Permission.TARGETS_READ))]
# Probe lists are global scan configuration, so only an Admin may change them.
Manager = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]


@router.get("/scan-state", response_model=SystemStateOut)
def scan_state(user: Reader, db: DbSession) -> SystemStateOut:
    return system_state_out(killswitch.get_state(db), db, user)


@router.get("/scan-monitor", response_model=ScanMonitorOut)
def scan_monitor(
    reader: Operator,
    db: DbSession,
    response: Response,
    strict: Annotated[bool, Query()] = False,
) -> ScanMonitorOut:
    """Whether scanning is healthy right now: the executors and how recently
    each reported, the queue, every running scan with the stage it is in and
    when it last did anything, and the alerts that follow.

    For a person (the Scans page shows it) and for a monitoring system: with
    an API token and ``?strict=true`` the answer is 503 while an alert of
    level ``danger`` stands — no executor to run what is waiting, or one that
    stopped responding with scans in its hands — so a plain HTTP check can
    page on it. The body is the same either way."""
    closed = closed_projects(reader)
    snap = monitor.snapshot(
        db,
        external=dispatch.is_external(),
        timeout=get_settings().scan_executor_timeout_seconds,
        closed=set(db.scalars(closed)) if closed is not None else (),
    )
    if strict and not snap["ok"]:
        response.status_code = http_status.HTTP_503_SERVICE_UNAVAILABLE
    return ScanMonitorOut.model_validate(snap)


@router.get("/checks", response_model=SystemCheckOut)
def system_checks(
    _: Manager,
    db: DbSession,
    response: Response,
    strict: Annotated[bool, Query()] = False,
) -> SystemCheckOut:
    """Whether this installation can do what it is asked to: the database,
    the process that runs scans, the scan's browser and whether it runs with
    its sandbox, the engines, the callback listener, mail, updates, the
    address and the disk — each in a sentence, with what to do about it.

    For an administrator (Admin → System check) and for a monitoring system:
    with ``?strict=true`` the answer is 503 while a check stands at
    ``problem``. Asking starts and stops Chromium once in this process, so it
    takes a few seconds. Nothing is sent to a target."""
    from app import system_check

    found = system_check.run(db)
    if strict and not found["ok"]:
        response.status_code = http_status.HTTP_503_SERVICE_UNAVAILABLE
    return SystemCheckOut.model_validate(found)


@router.post("/kill-switch", response_model=SystemStateOut, status_code=http_status.HTTP_200_OK)
def engage_kill_switch(
    body: KillSwitchIn, actor: Operator, db: DbSession, request: Request
) -> SystemStateOut:
    """Halt ALL scanning immediately. Running scans abort at their next request,
    and scans waiting in the queue are ended: nothing starts later without a
    new approval."""
    from app.scanning import dispatch

    state = killswitch.halt(db, actor, body.reason)
    dispatch.halt_waiting(db, actor, client_ip(request))
    audit.record(
        db,
        actor=actor,
        action="killswitch.engage",
        entity_type="system",
        entity_id="1",
        ip=client_ip(request),
        details={"reason": body.reason},
    )
    db.commit()
    return system_state_out(state, db, actor)


@router.post("/resume", response_model=SystemStateOut, dependencies=[HumanOnly])
def resume_scanning(actor: Operator, db: DbSession, request: Request) -> SystemStateOut:
    """Resume scanning: a Lead or an Admin, or whoever halted it."""
    current = killswitch.get_state(db)
    if (
        current.scanning_halted
        and not has_permission(actor.role, Permission.SCANS_RESUME)
        and current.halted_by != actor.id
    ):
        raise HTTPException(
            http_status.HTTP_403_FORBIDDEN,
            "Only a Lead, an Admin or the person who halted scanning can resume it",
        )
    state = killswitch.resume(db, actor)
    audit.record(
        db,
        actor=actor,
        action="killswitch.resume",
        entity_type="system",
        entity_id="1",
        ip=client_ip(request),
        details={},
    )
    db.commit()
    return system_state_out(state, db, actor)


def _source_out(source) -> DefinitionSourceOut | None:
    """Where a rule layer comes from; None = what is built into the code."""
    if source is None:
        return None
    return DefinitionSourceOut(
        package=source.package, version=source.version, released_at=source.released_at
    )


def _wordlists_payload(db: DbSession) -> WordlistsOut:
    current = wordlists.base(db)
    resolved = wordlists.load(db, current)
    rows = list(db.scalars(select(ScanWordlistEntry).order_by(ScanWordlistEntry.created_at)))
    cats: list[WordlistCategoryOut] = []
    for cat in wordlists.CATEGORIES:
        cats.append(
            WordlistCategoryOut(
                category=cat,
                label=wordlists.LABELS[cat],
                hint=wordlists.HINTS[cat],
                defaults=wordlists.default_values(cat, current.lists),
                effective=wordlists.effective_values(resolved, cat),
                entries=[WordlistEntryOut.model_validate(r) for r in rows if r.category == cat],
                vendor=cat in current.vendor,
            )
        )
    return WordlistsOut(categories=cats, source=_source_out(current.source))


@router.get("/compliance-frameworks")
def compliance_frameworks(_: CurrentUser) -> list[dict]:
    """The compliance frameworks a project can be held to: each with its
    name, whether it is among the four a project is held to that chose
    nothing, and — for a regulator's rules — the instruments it was read in."""
    from app import compliance

    return [
        {
            "key": key,
            "label": fw.label,
            "short": fw.short,
            "default": key in compliance.DEFAULT_FRAMEWORKS,
            "controls": len(compliance.CONTROLS[key]),
            "instruments": [{"title": title, "url": url} for title, url in fw.citation],
        }
        for key, fw in compliance.FRAMEWORKS.items()
    ]


@router.get("/standards")
def installed_standards(_: CurrentUser) -> dict:
    """Every standards file this installation reads (app/standards): which
    standard and version it is, what kind of thing it holds, where and when
    it was read, and the file's digest — the same a report's list of
    standards prints. And which editions of the Top 10 a project can count
    by. Names and versions only: nothing of a project."""
    from app import standards_registry as registry
    from app import top10

    return {
        "standards": [
            {
                "id": read.id,
                "version": read.version,
                "kind": read.kind,
                "title": read.title,
                "source": read.source,
                "published_at": read.published_at,
                "retrieved": read.retrieved,
                "file": read.file,
                "sha256": read.sha256,
                # A table of this product's own (a crosswalk, its choices),
                # not a publisher's list.
                "ours": read.kind == registry.CROSSWALK,
            }
            for read in sorted(registry.everything(), key=lambda s: (s.title.lower(), s.version))
        ],
        "top10": {
            "editions": list(top10.editions()),
            "new_projects_count_by": top10.new_project_edition(),
            "a_project_that_chose_nothing": top10.LEGACY_EDITION,
        },
    }


@router.get("/scan-engines")
def get_scan_engines(_: Operator, db: DbSession) -> dict:
    """Which optional scan engines can actually run here (binary + content)."""
    from app.oast import store as oast_store
    from app.oast import tokens as oast_tokens
    from app.scanning import engines, nuclei, render

    configured = bool(oast_tokens.public_url())
    return {
        "nuclei": nuclei.availability(db),
        "zap": {"available": engines.zap_available()},
        # A crawl can render its pages in a browser where Node and Chromium are.
        "render": {"available": render.available()},
        # The out-of-band check: a callback address is configured, and its
        # listener (python -m app.oast) has reported lately.
        "out_of_band": {
            "available": configured,
            "listening": configured and oast_store.listening(db),
        },
    }


@router.post("/nuclei-templates", dependencies=[require_feature(Feature.SCAN_NUCLEI)])
async def upload_nuclei_templates(
    actor: Manager,
    db: DbSession,
    request: Request,
    file: UploadFile | None = File(None),
    upload: str | None = Form(None, max_length=64),
) -> dict:
    """Upload a Nuclei templates archive (.zip/.tar.gz/.tgz/.tar). It is extracted
    and used by future scans — the easy alternative to a signed bundle or a mount.
    The archive is the request's ``file``, or the finished upload named by
    ``upload`` (app/routers/uploads.py)."""
    from app.scanning import nuclei

    archive = uploads.incoming(file, upload, actor, uploads.NUCLEI_TEMPLATES)
    filename = archive.filename or "templates"
    try:
        suffix = nuclei.upload_suffix(filename)
    except ValueError as e:
        raise HTTPException(http_status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    # On disk, never in memory; an oversized archive is refused before it is
    # read, and the file is removed once it is extracted.
    async with archive.on_disk(suffix=suffix) as path:
        try:
            # Extracting an archive of up to 300 MB: off the event loop.
            meta = await run_in_threadpool(nuclei.store_uploaded_archive_file, path, filename)
        except ValueError as e:
            raise HTTPException(http_status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    audit.record(
        db,
        actor=actor,
        action="nuclei_templates.upload",
        entity_type="system",
        entity_id="nuclei-templates",
        ip=client_ip(request),
        details={"filename": meta["filename"], "count": meta["count"]},
    )
    db.commit()
    return nuclei.availability(db)


@router.delete("/nuclei-templates")
def delete_nuclei_templates(actor: Manager, db: DbSession, request: Request) -> dict:
    """Remove an uploaded Nuclei templates set (a mounted dir or bundle, if any,
    then applies again)."""
    from app.scanning import nuclei

    removed = nuclei.clear_uploaded()
    if removed:
        audit.record(
            db,
            actor=actor,
            action="nuclei_templates.remove",
            entity_type="system",
            entity_id="nuclei-templates",
            ip=client_ip(request),
            details={},
        )
        db.commit()
    return nuclei.availability(db)


def _attack_values_payload(db: DbSession) -> AttackValuesOut:
    from app.scanning import attacks

    held = attack_values.load(db)
    own = {
        (row.tactic, row.text): row
        for row in db.scalars(select(ScanAttackValue).order_by(ScanAttackValue.created_at))
    }
    listed = [
        AttackValueOut(
            id=own[v.key].id if v.key in own and v.source == attack_values.CUSTOM else None,
            tactic=v.tactic,
            text=v.text,
            pair=v.pair,
            context=v.context,
            database=v.database,
            system=v.system,
            source=v.source,
        )
        for v in held
    ]
    # An administrator's own that is switched off is listed too, as off.
    listed += [
        AttackValueOut(
            id=row.id,
            tactic=row.tactic,
            text=row.text,
            pair=row.pair,
            context=row.context,
            database=row.database,
            system=row.system,
            source=attack_values.CUSTOM,
            enabled=False,
        )
        for row in own.values()
        if not row.enabled
    ]
    return AttackValuesOut(
        values=listed,
        tactics=list(attack_values.TACTICS),
        refused=[
            {"tactic": r.value.tactic, "text": r.value.text, "reasons": r.reasons}
            for r in held.refused
        ],
        per_place={
            attack_values.SQL_CONDITION: attacks.MAX_CONDITIONS_PER_POINT,
            attack_values.SQL_PAUSE: attacks.MAX_SQL_PAUSES_PER_POINT,
            attack_values.COMMAND_PRINT: attacks.MAX_PRINTS_PER_POINT,
            attack_values.COMMAND_PAUSE: attacks.MAX_COMMAND_PAUSES_PER_POINT,
            attack_values.TRAVERSAL_FILE: 2,
        },
        digest=held.digest(),
    )


@router.get("/attack-values", response_model=AttackValuesOut)
def get_attack_values(_: Operator, db: DbSession) -> AttackValuesOut:
    """What the attack classes write after a value: the built-in values,
    those of an installed definition package, and the administrator's own —
    each of which passed its tactic's lint (app/scanning/attack_values.py)."""
    return _attack_values_payload(db)


@router.post(
    "/attack-values", response_model=AttackValueOut, status_code=http_status.HTTP_201_CREATED
)
def add_attack_value(
    body: AttackValueIn, actor: Manager, db: DbSession, request: Request
) -> AttackValueOut:
    """Add a value to a tactic's. It is held to what the tactic promises —
    one pause, one echo, a condition joined with AND and nothing else — and
    refused, with the reason, where it breaks that. Adding one makes plans
    that send the class stale: they were approved with the set as it was."""
    value = attack_values.Value(
        body.tactic,
        body.text,
        pair=body.pair,
        context=body.context,
        database=body.database,
        system=body.system,
        source=attack_values.CUSTOM,
    )
    reasons = attack_values.lint(value)
    if reasons:
        raise HTTPException(http_status.HTTP_422_UNPROCESSABLE_ENTITY, "; ".join(reasons))
    if value.key in {v.key for v in attack_values.load(db)}:
        raise HTTPException(http_status.HTTP_409_CONFLICT, "That value is already in the set")
    row = ScanAttackValue(
        tactic=value.tactic,
        text=value.text,
        pair=value.pair,
        context=value.context,
        database=value.database,
        system=value.system,
        created_by=actor.id,
    )
    db.add(row)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(
            http_status.HTTP_409_CONFLICT, "That value is already in the set"
        ) from e
    audit.record(
        db,
        actor=actor,
        action="attack_value.add",
        entity_type="scan_attack_value",
        entity_id=row.id,
        ip=client_ip(request),
        details={"tactic": row.tactic, "text": row.text, "database": row.database},
    )
    db.commit()
    return AttackValueOut(
        id=row.id,
        tactic=row.tactic,
        text=row.text,
        pair=row.pair,
        context=row.context,
        database=row.database,
        system=row.system,
        source=attack_values.CUSTOM,
    )


@router.patch("/attack-values/{value_id}", response_model=AttackValueOut)
def switch_attack_value(
    value_id: uuid.UUID,
    body: WordlistEntryPatch,
    actor: Manager,
    db: DbSession,
    request: Request,
) -> AttackValueOut:
    """Switch one of the administrator's own values on or off."""
    row = db.get(ScanAttackValue, value_id)
    if row is None:
        raise HTTPException(http_status.HTTP_404_NOT_FOUND, "Value not found")
    if body.enabled is not None and body.enabled != row.enabled:
        row.enabled = body.enabled
        audit.record(
            db,
            actor=actor,
            action="attack_value.update",
            entity_type="scan_attack_value",
            entity_id=row.id,
            ip=client_ip(request),
            details={"tactic": row.tactic, "text": row.text, "enabled": row.enabled},
        )
        db.commit()
    return AttackValueOut(
        id=row.id,
        tactic=row.tactic,
        text=row.text,
        pair=row.pair,
        context=row.context,
        database=row.database,
        system=row.system,
        source=attack_values.CUSTOM,
        enabled=row.enabled,
    )


@router.delete("/attack-values/{value_id}", status_code=http_status.HTTP_204_NO_CONTENT)
def remove_attack_value(
    value_id: uuid.UUID, actor: Manager, db: DbSession, request: Request
) -> Response:
    row = db.get(ScanAttackValue, value_id)
    if row is None:
        raise HTTPException(http_status.HTTP_404_NOT_FOUND, "Value not found")
    audit.record(
        db,
        actor=actor,
        action="attack_value.remove",
        entity_type="scan_attack_value",
        entity_id=row.id,
        ip=client_ip(request),
        details={"tactic": row.tactic, "text": row.text},
    )
    db.delete(row)
    db.commit()
    return Response(status_code=http_status.HTTP_204_NO_CONTENT)


@router.get("/scan-wordlists", response_model=WordlistsOut)
def get_scan_wordlists(_: Operator, db: DbSession) -> WordlistsOut:
    """The probe lists each scan uses: built-in defaults, operator edits, and the
    resolved (effective) list per category."""
    return _wordlists_payload(db)


@router.post(
    "/scan-wordlists", response_model=WordlistEntryOut, status_code=http_status.HTTP_201_CREATED
)
def add_scan_wordlist_entry(
    body: WordlistEntryIn, actor: Manager, db: DbSession, request: Request
) -> WordlistEntryOut:
    """Add a probe-list entry (enabled=true) or pin a removal of a default
    (enabled=false with value matching a built-in)."""
    try:
        value = wordlists.clean_value(body.category, body.value)
        signature = wordlists.clean_signature(body.category, body.signature)
    except ValueError as e:
        raise HTTPException(http_status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    entry = ScanWordlistEntry(
        category=body.category,
        value=value,
        signature=signature,
        enabled=body.enabled,
        created_by=actor.id,
    )
    db.add(entry)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(
            http_status.HTTP_409_CONFLICT, "That value is already in this list"
        ) from e
    audit.record(
        db,
        actor=actor,
        action="wordlist.add",
        entity_type="scan_wordlist_entry",
        entity_id=entry.id,
        ip=client_ip(request),
        details={"category": entry.category, "value": entry.value, "enabled": entry.enabled},
    )
    db.commit()
    return WordlistEntryOut.model_validate(entry)


@router.post("/scan-wordlists/bulk", response_model=WordlistBulkOut)
def bulk_add_scan_wordlist_entries(
    body: WordlistBulkIn, actor: Manager, db: DbSession, request: Request
) -> WordlistBulkOut:
    """Add many entries to one probe list. Values already in the list (built-in
    or added earlier) are skipped, invalid ones are reported with the reason,
    and the rest are added — one bad line does not reject the batch."""
    if body.category not in wordlists.CATEGORIES:
        raise HTTPException(http_status.HTTP_422_UNPROCESSABLE_ENTITY, "Unknown wordlist category")
    existing = {
        r.value
        for r in db.scalars(
            select(ScanWordlistEntry).where(ScanWordlistEntry.category == body.category)
        )
    }
    known = existing | set(wordlists.default_values(body.category, wordlists.base(db).lists))
    added: list[str] = []
    skipped: list[str] = []
    invalid: list[dict[str, str]] = []
    for raw in body.values:
        if not raw.strip():
            continue
        try:
            value = wordlists.clean_value(body.category, raw)
        except ValueError as e:
            invalid.append({"value": raw.strip()[:200], "reason": str(e)})
            continue
        if value in known:
            skipped.append(value)
            continue
        known.add(value)
        added.append(value)
        db.add(
            ScanWordlistEntry(
                category=body.category, value=value, enabled=True, created_by=actor.id
            )
        )
    if added:
        audit.record(
            db,
            actor=actor,
            action="wordlist.bulk_add",
            entity_type="scan_wordlist_entry",
            entity_id=body.category,
            ip=client_ip(request),
            details={"category": body.category, "added": len(added), "values": added[:50]},
        )
    db.commit()
    return WordlistBulkOut(added=len(added), skipped=skipped, invalid=invalid)


@router.put("/scan-wordlists/default", response_model=WordlistsOut)
def toggle_scan_wordlist_default(
    body: WordlistDefaultToggleIn, actor: Manager, db: DbSession, request: Request
) -> WordlistsOut:
    """Turn one built-in entry off, or back on. Off is stored as a disabled row
    carrying the built-in's value; on removes that row again."""
    if body.category not in wordlists.CATEGORIES:
        raise HTTPException(http_status.HTTP_422_UNPROCESSABLE_ENTITY, "Unknown wordlist category")
    if body.value not in wordlists.default_values(body.category, wordlists.base(db).lists):
        raise HTTPException(http_status.HTTP_404_NOT_FOUND, "Not a built-in entry of this list")
    row = db.scalar(
        select(ScanWordlistEntry).where(
            ScanWordlistEntry.category == body.category, ScanWordlistEntry.value == body.value
        )
    )
    if body.enabled and row is not None:
        db.delete(row)
    elif not body.enabled and row is None:
        db.add(
            ScanWordlistEntry(
                category=body.category, value=body.value, enabled=False, created_by=actor.id
            )
        )
    elif not body.enabled and row is not None:
        row.enabled = False
    audit.record(
        db,
        actor=actor,
        action="wordlist.default_toggle",
        entity_type="scan_wordlist_entry",
        entity_id=body.category,
        ip=client_ip(request),
        details={"category": body.category, "value": body.value, "enabled": body.enabled},
    )
    db.commit()
    return _wordlists_payload(db)


@router.patch("/scan-wordlists/{entry_id}", response_model=WordlistEntryOut)
def toggle_scan_wordlist_entry(
    entry_id: uuid.UUID, body: WordlistEntryPatch, actor: Manager, db: DbSession, request: Request
) -> WordlistEntryOut:
    entry = db.get(ScanWordlistEntry, entry_id)
    if entry is None:
        raise HTTPException(http_status.HTTP_404_NOT_FOUND, "Wordlist entry not found")
    entry.enabled = body.enabled
    audit.record(
        db,
        actor=actor,
        action="wordlist.toggle",
        entity_type="scan_wordlist_entry",
        entity_id=entry.id,
        ip=client_ip(request),
        details={"category": entry.category, "value": entry.value, "enabled": entry.enabled},
    )
    db.commit()
    return WordlistEntryOut.model_validate(entry)


@router.delete("/scan-wordlists/{entry_id}", status_code=http_status.HTTP_204_NO_CONTENT)
def delete_scan_wordlist_entry(
    entry_id: uuid.UUID, actor: Manager, db: DbSession, request: Request
) -> None:
    entry = db.get(ScanWordlistEntry, entry_id)
    if entry is None:
        raise HTTPException(http_status.HTTP_404_NOT_FOUND, "Wordlist entry not found")
    audit.record(
        db,
        actor=actor,
        action="wordlist.delete",
        entity_type="scan_wordlist_entry",
        entity_id=entry.id,
        ip=client_ip(request),
        details={"category": entry.category, "value": entry.value},
    )
    db.delete(entry)
    db.commit()


# ── Editable security-header rules ───────────────────────────────────────────
#
# The "missing security header" checks are data, not code: an operator can
# override a built-in rule's severity/CWE/OWASP/CVSS/description, disable it, or
# add a new header rule. Deleting an override reverts to the built-in default.

_HEADER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,127}$")
_CWE_RE = re.compile(r"^CWE-\d+$")
_CVSS_RE = re.compile(r"^CVSS:\d\.\d(/[A-Za-z]{1,3}:[A-Za-z]{1,2})+$")


def _values(rule: HeaderRule) -> HeaderRuleValues:
    return HeaderRuleValues(
        header=rule.header,
        title=rule.effective_title,
        severity=rule.severity,
        cwe=rule.cwe,
        owasp=rule.owasp,
        cvss=rule.cvss,
        description=rule.description,
        requires_https=rule.requires_https,
    )


def _view(
    rule: HeaderRule,
    *,
    enabled: bool,
    origin: str,
    default: HeaderRule | None,
    drift: list[dict] | None = None,
) -> HeaderRuleOut:
    return HeaderRuleOut(
        **_values(rule).model_dump(),
        enabled=enabled,
        origin=origin,
        default=_values(default) if default is not None else None,
        drift=[HeaderRuleDrift(**d) for d in drift or []],
    )


def _header_rules_payload(db: DbSession) -> HeaderRulesOut:
    current = header_rules.base(db)
    rows = {
        r.header: r
        for r in db.scalars(select(SecurityHeaderRule).order_by(SecurityHeaderRule.created_at))
    }
    views: list[HeaderRuleOut] = []
    # The base rules first, in their scan order; a row changes or disables one.
    for rule in current.rules:
        row = rows.get(rule.header)
        if row is None:
            # A rule the vendor ships switched off reads as disabled until an
            # operator turns it on.
            on = rule.header not in current.off
            views.append(
                _view(rule, enabled=on, origin="builtin" if on else "disabled", default=rule)
            )
            continue
        effective = header_rules.merged(row, rule)
        drift = header_rules.drift(row, rule)
        if not row.enabled:
            origin = "disabled"
        else:
            # Edited, or switched on where the vendor ships it switched off.
            edited = (
                not header_rules.is_default_values(effective, current) or rule.header in current.off
            )
            origin = "overridden" if edited else "builtin"
        views.append(
            _view(effective, enabled=row.enabled, origin=origin, default=rule, drift=drift)
        )
    # Then the operator's rows for headers the base does not have: rules of
    # their own, and overrides of a rule the vendor has since removed.
    for header, row in rows.items():
        if header in current.by_header:
            continue
        retired = header_rules.is_retired(row, None)
        views.append(
            _view(
                header_rules.rule_from_row(row),
                enabled=row.enabled and not retired,
                origin="retired" if retired else "custom",
                default=None,
            )
        )
    return HeaderRulesOut(rules=views, source=_source_out(current.source))


def _single_view(db: DbSession, header: str) -> HeaderRuleOut:
    for v in _header_rules_payload(db).rules:
        if v.header == header:
            return v
    # A header reverted to a non-existent built-in: synthesise nothing — caller
    # only hits this for a header that is still present.
    raise HTTPException(http_status.HTTP_404_NOT_FOUND, "Header rule not found")


@router.get("/scan-header-rules", response_model=HeaderRulesOut)
def get_header_rules(_: Operator, db: DbSession) -> HeaderRulesOut:
    """Every security-header check: built-in defaults, operator overrides, the
    ones turned off, and any custom rules — with the default values alongside so
    an edited rule can be reset."""
    return _header_rules_payload(db)


def _validate_rule(header: str, body: HeaderRuleIn) -> None:
    if not _HEADER_RE.match(header):
        raise HTTPException(
            http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Header name must be lowercase letters, digits and hyphens",
        )
    if body.cwe and not _CWE_RE.match(body.cwe):
        raise HTTPException(
            http_status.HTTP_422_UNPROCESSABLE_ENTITY, "CWE must look like 'CWE-1021'"
        )
    # Finding.cvss_vector is 100 wide; a longer vector would fail every scan.
    # And the vector has to be one the scorer accepts, not merely shaped like
    # one: "CVSS:3.1/AV:X/…" would file every finding of this rule at 0.0.
    if body.cvss and (
        len(body.cvss) > 100 or not _CVSS_RE.match(body.cvss) or cvss_score(body.cvss) is None
    ):
        raise HTTPException(
            http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            "CVSS vector must be a valid one, like "
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N (at most 100 characters)",
        )


@router.put("/scan-header-rules/{header}", response_model=HeaderRuleOut)
def put_header_rule(
    header: str, body: HeaderRuleIn, actor: Manager, db: DbSession, request: Request
) -> HeaderRuleOut:
    """Create or override the rule for one header. Submitting the exact built-in
    values (enabled) clears the override instead, so the rule tracks the default."""
    header = header.strip().lower()
    _validate_rule(header, body)
    rule = HeaderRule(
        header=header,
        severity=body.severity,
        cwe=body.cwe,
        owasp=body.owasp,
        cvss=body.cvss,
        description=body.description,
        title=body.title,
        requires_https=body.requires_https,
    )
    current = header_rules.base(db)
    base = header_rules.default_rule(header, current)
    existing = db.scalar(select(SecurityHeaderRule).where(SecurityHeaderRule.header == header))
    # A weakness typed here is read against the installed CWE list
    # (app/cwe.py); the one the rule already carries is not refused.
    if body.cwe not in {existing.cwe if existing is not None else "", base.cwe if base else ""}:
        try:
            cwe_list.typed(body.cwe)
        except ValueError as e:
            raise HTTPException(http_status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e

    # Setting a base rule back to exactly what the base says = revert (drop the
    # row), unless that leaves it in a different on/off state than it arrives in.
    arrives_on = header not in current.off
    if (
        base is not None
        and body.enabled == arrives_on
        and header_rules.is_default_values(rule, current)
    ):
        if existing is not None:
            db.delete(existing)
            _audit_header(db, actor, request, "header_rule.reset", header, body.enabled)
            db.commit()
        return _single_view(db, header)

    was_override = existing is not None and header_rules.is_override(existing)
    # Switching a rule on or off, with nothing else changed, is not a decision
    # about its fields: what the row was made against stays as it is, and a
    # field the vendor changed under the override stays flagged.
    if (
        existing is not None
        and was_override
        and base is not None
        and existing.enabled != body.enabled
        and header_rules.values(rule) == header_rules.values(header_rules.merged(existing, base))
    ):
        existing.enabled = body.enabled
        _audit_header(db, actor, request, "header_rule.update", header, body.enabled)
        db.commit()
        return _single_view(db, header)
    if existing is None:
        existing = SecurityHeaderRule(header=header, created_by=actor.id)
        db.add(existing)
    existing.title = body.title
    existing.severity = body.severity
    existing.cwe = body.cwe
    existing.owasp = body.owasp
    existing.cvss = body.cvss
    existing.description = body.description
    existing.requires_https = body.requires_https
    existing.enabled = body.enabled
    # What the base says now is what this row is made against: the fields that
    # equal it follow the vendor from here on, the others are the operator's.
    # Saving a rule the vendor had changed under an override therefore settles
    # it, whichever value each field was saved with.
    if base is not None:
        existing.base = header_rules.values(base)
    elif not was_override:
        existing.base = None
    action = "header_rule.update" if base is not None or was_override else "header_rule.add"
    _audit_header(db, actor, request, action, header, body.enabled)
    db.commit()
    return _single_view(db, header)


@router.delete("/scan-header-rules/{header}", response_model=HeaderRulesOut)
def delete_header_rule(
    header: str, actor: Manager, db: DbSession, request: Request
) -> HeaderRulesOut:
    """Remove the override for a header: reverts a built-in to its default, or
    deletes a custom rule entirely."""
    header = header.strip().lower()
    existing = db.scalar(select(SecurityHeaderRule).where(SecurityHeaderRule.header == header))
    if existing is None:
        raise HTTPException(http_status.HTTP_404_NOT_FOUND, "No override to remove for this header")
    db.delete(existing)
    _audit_header(db, actor, request, "header_rule.delete", header, existing.enabled)
    db.commit()
    return _header_rules_payload(db)


def _audit_header(db, actor, request, action: str, header: str, enabled: bool) -> None:
    audit.record(
        db,
        actor=actor,
        action=action,
        entity_type="security_header_rule",
        entity_id=header,
        ip=client_ip(request),
        details={"header": header, "enabled": enabled},
    )


# ── Engine settings ──────────────────────────────────────────────────────────
#
# How every scan behaves on the wire (rates, timeout, request budget,
# User-Agent), which built-in checks are switched off, and who may approve a
# plan. Read at plan time and frozen into the plan a human approves.

_CHECK_LABELS = {
    "security_headers": "Security headers",
    "banner_disclosure": "Version / banner disclosure",
    "verbose_errors": "Verbose errors",
    "directory_listing": "Directory listing",
    "input_reflection": "Input reflection",
    "insecure_cookies": "Insecure cookies",
    "sensitive_files": "Sensitive files",
    "open_redirect": "Open redirect",
    "cors_misconfig": "CORS misconfiguration",
    "http_methods": "HTTP methods",
    "transport_security": "Transport security",
    "tls_certificate": "TLS certificate & protocols",
    "well_known_files": "security.txt & robots.txt",
    "page_content": "Page content (mixed content, SRI, caching)",
    "api_exposure": "API documentation & GraphQL introspection",
    "client_scripts": "JavaScript files (outdated libraries, credentials, source maps)",
    "host_header": "Forwarded host header",
    "injection_probes": "Injection probes (template, header, path traversal)",
    "out_of_band": "Out-of-band (server-side request forgery, needs the callback listener)",
    "graphql": "GraphQL fields (database errors, stack traces, batching)",
    "access_matrix": "Access matrix (what one account, and nobody, reaches of another's pages)",
    "session_management": "Session handling (renewal at sign-in, logout, one-time code, tokens)",
}


def _settings_payload(db: DbSession) -> ScanSettingsOut:
    row = db.get(ScanSettingsRow, 1)
    return ScanSettingsOut(
        settings=scan_settings.load(db).model_dump(mode="json"),
        defaults=scan_settings.DEFAULTS.model_dump(mode="json"),
        checks=[
            {"id": t.value, "label": _CHECK_LABELS.get(t.value, t.value)}
            for t in BASELINE_TEST_CLASSES
        ],
        updated_at=row.updated_at if row is not None and row.values else None,
    )


def _validation_message(e: ValidationError) -> str:
    parts = []
    for err in e.errors():
        loc = ".".join(str(p) for p in err.get("loc", ()))
        parts.append(f"{loc}: {err.get('msg', 'invalid')}" if loc else err.get("msg", "invalid"))
    return "; ".join(parts)[:1000]


def _apply_settings(db: DbSession, actor: User, request: Request, values: dict) -> int:
    """Validate and store ``values`` as the full settings; returns how many
    fields changed. Raises 422 with the field errors."""
    try:
        new = ScanSettings(**values)
    except ValidationError as e:
        raise HTTPException(
            http_status.HTTP_422_UNPROCESSABLE_ENTITY, _validation_message(e)
        ) from e
    old = scan_settings.load(db).model_dump(mode="json")
    current = new.model_dump(mode="json")
    changed = {k: {"from": old[k], "to": v} for k, v in current.items() if old[k] != v}
    if changed:
        scan_settings.save(db, new, actor.id)
        audit.record(
            db,
            actor=actor,
            action="scan_settings.update",
            entity_type="system",
            entity_id="scan-settings",
            ip=client_ip(request),
            details={"changed": changed},
        )
    return len(changed)


def _keeping_apk_rules(db: DbSession, values: dict) -> dict:
    if "apk_rules" in values:
        return values
    current = scan_settings.load(db).model_dump(mode="json")["apk_rules"]
    return {**values, "apk_rules": current}


@router.get("/scan-settings", response_model=ScanSettingsOut)
def get_scan_settings(_: Operator, db: DbSession) -> ScanSettingsOut:
    return _settings_payload(db)


@router.put("/scan-settings", response_model=ScanSettingsOut)
def put_scan_settings(
    body: dict, actor: Manager, db: DbSession, request: Request
) -> ScanSettingsOut:
    """Replace the engine settings. Send every field (a missing one returns to
    its default); the next planned scan uses them. The APK rules have their own
    endpoints and are left as they are unless the body names them."""
    _apply_settings(db, actor, request, _keeping_apk_rules(db, body))
    db.commit()
    return _settings_payload(db)


@router.delete("/scan-settings", response_model=ScanSettingsOut)
def reset_scan_settings(actor: Manager, db: DbSession, request: Request) -> ScanSettingsOut:
    """Return every engine setting to its built-in default. The APK rules are
    reset rule by rule, on their own tab."""
    _apply_settings(db, actor, request, _keeping_apk_rules(db, {}))
    db.commit()
    return _settings_payload(db)


# ── Export / import the whole scan configuration ─────────────────────────────


@router.get("/scan-config/export", response_model=ScanConfigExport)
def export_scan_config(_: Manager, db: DbSession) -> ScanConfigExport:
    """Everything an admin changed — engine settings, probe-list edits and
    header-rule overrides — as one JSON document. Built-in defaults are not
    included, so importing it elsewhere layers the same edits on that install."""
    row = db.get(ScanSettingsRow, 1)
    lists = db.scalars(
        select(ScanWordlistEntry).order_by(ScanWordlistEntry.category, ScanWordlistEntry.created_at)
    )
    rules = db.scalars(select(SecurityHeaderRule).order_by(SecurityHeaderRule.created_at))
    return ScanConfigExport(
        settings=dict(row.values) if row is not None and row.values else {},
        wordlists=[
            {
                "category": r.category,
                "value": r.value,
                "signature": r.signature,
                "enabled": r.enabled,
            }
            for r in lists
        ],
        header_rules=[
            {
                "header": r.header,
                "title": r.title,
                "severity": r.severity.value,
                "cwe": r.cwe,
                "owasp": r.owasp,
                "cvss": r.cvss,
                "description": r.description,
                "requires_https": r.requires_https,
                "enabled": r.enabled,
                # The vendor's rule the override was made against (null: made
                # against the built-in rule, or a rule of the operator's own).
                **({"base": r.base} if r.base is not None else {}),
            }
            for r in rules
        ],
        presets=scan_presets.export_presets(db),
        based_on=_based_on(db),
    )


def _based_on(db: DbSession) -> dict[str, str] | None:
    """The rule packages in use, package -> version; None when all is built in."""
    from app.offline import packages

    in_use = packages.active(db)
    found = {
        name: in_use[name].version
        for name in (packages.WEB_RULES, packages.PROBE_LISTS, packages.APK_RULES)
        if name in in_use
    }
    return found or None


def _rule_base(item: dict) -> dict | None:
    """The ``base`` an exported header rule carries, when it is one: the
    editable fields of a rule, and nothing else."""
    raw = item.get("base")
    if not isinstance(raw, dict):
        return None
    try:
        base = HeaderRuleIn(**{k: raw[k] for k in header_rules.FIELDS if k in raw})
    except ValidationError:
        return None
    return {**base.model_dump(mode="json", exclude={"enabled"})}


@router.post("/scan-config/import", response_model=ScanConfigImportOut)
def import_scan_config(
    body: ScanConfigExport, actor: Manager, db: DbSession, request: Request
) -> ScanConfigImportOut:
    """Replace the scan configuration with an exported document. All of it is
    validated first; if anything is invalid nothing is changed."""
    if body.version != 1:
        raise HTTPException(
            http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"Unsupported configuration version {body.version}",
        )
    # Validate everything before touching the database.
    entries: dict[tuple[str, str], tuple[str | None, bool]] = {}
    for i, item in enumerate(body.wordlists):
        try:
            category = str(item.get("category", ""))
            value = wordlists.clean_value(category, str(item.get("value", "")))
            signature = wordlists.clean_signature(category, item.get("signature"))
        except ValueError as e:
            raise HTTPException(
                http_status.HTTP_422_UNPROCESSABLE_ENTITY, f"wordlists[{i}]: {e}"
            ) from e
        entries[(category, value)] = (signature, bool(item.get("enabled", True)))
    rules: dict[str, HeaderRuleIn] = {}
    bases: dict[str, dict | None] = {}
    for i, item in enumerate(body.header_rules):
        header = str(item.get("header", "")).strip().lower()
        try:
            rule_in = HeaderRuleIn(**{k: v for k, v in item.items() if k not in ("header", "base")})
        except ValidationError as e:
            raise HTTPException(
                http_status.HTTP_422_UNPROCESSABLE_ENTITY,
                f"header_rules[{i}]: {_validation_message(e)}",
            ) from e
        try:
            _validate_rule(header, rule_in)
        except HTTPException as e:
            raise HTTPException(e.status_code, f"header_rules[{i}]: {e.detail}") from e
        rules[header] = rule_in
        bases[header] = _rule_base(item)
    # A document exported before presets existed has none: leave them alone.
    presets = None
    if body.presets is not None:
        try:
            presets = scan_presets.validate_presets(body.presets)
        except ValueError as e:
            raise HTTPException(http_status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e

    changed = _apply_settings(db, actor, request, body.settings)
    preset_count = (
        scan_presets.replace_presets(db, presets, actor.id) if presets is not None else None
    )
    for row in db.scalars(select(ScanWordlistEntry)):
        db.delete(row)
    for rule_row in db.scalars(select(SecurityHeaderRule)):
        db.delete(rule_row)
    db.flush()
    for (category, value), (signature, enabled) in entries.items():
        db.add(
            ScanWordlistEntry(
                category=category,
                value=value,
                signature=signature,
                enabled=enabled,
                created_by=actor.id,
            )
        )
    for header, r in rules.items():
        db.add(
            SecurityHeaderRule(
                header=header,
                title=r.title,
                severity=r.severity,
                cwe=r.cwe,
                owasp=r.owasp,
                cvss=r.cvss,
                description=r.description,
                requires_https=r.requires_https,
                enabled=r.enabled,
                base=bases[header],
                created_by=actor.id,
            )
        )
    audit.record(
        db,
        actor=actor,
        action="scan_config.import",
        entity_type="system",
        entity_id="scan-config",
        ip=client_ip(request),
        details={
            "settings_changed": changed,
            "wordlist_entries": len(entries),
            "header_rules": len(rules),
            # None = the document carried no presets, so they were kept.
            "presets": preset_count,
            # The rule packages the document was made over, when they are not
            # the ones in use here: the same edits then sit on other rules.
            **(
                {"based_on": body.based_on, "in_use": _based_on(db)}
                if (body.based_on or None) != _based_on(db)
                else {}
            ),
        },
    )
    db.commit()
    # The response keeps its three counts (callers compare it exactly); how
    # many presets were replaced is in the audit entry above, and the caller
    # knows what its own document held.
    return ScanConfigImportOut(
        settings_changed=changed, wordlist_entries=len(entries), header_rules=len(rules)
    )
