"""Import of another tool's results into a target's findings.

``POST /targets/{id}/findings/import`` takes one file: a Burp Suite issues
export, a ZAP report, Nuclei results or a Nessus export (app/imports/ tells
which). Each result goes one of four ways, and the answer counts all four:

- **imported**: a new finding of the target, a person's entry — it says which
  tool it came from and who imported it, is established like a finding
  written by hand (app/triage.py), and has no check the engine could retest;
- **already known**: the target has a finding at the same address, for the
  same parameter and weakness (the fingerprint the engine's store uses). It
  is not added again; the finding records that this tool reported it too;
- **not this target's**: the result is on another host. It is not imported;
- **refused**: the result cannot be read as a finding, and why.

Nothing is sent to anything: an import reads a file. It is one audit entry,
with the counts and the file's hash.
"""

import hashlib
import uuid
from collections import Counter
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi import status as http
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import and_, or_, select

from app import (
    audit,
    evidence_integrity,
    exploitation,
    finding_text,
    imports,
    mappings,
    signoff,
    triage,
    uploads,
)
from app.deps import DbSession, client_ip, require
from app.enums import FindingStatus, ScanEngine, TargetType
from app.imports.common import Item, host_of
from app.models import Finding, FindingExchange, Target, User
from app.rbac import Permission
from app.scanning import cvss4, exchanges
from app.scanning.normalize import (
    MAX_REMEDIATION,
    canonical_cves,
    cvss_base_score,
    fingerprint,
    redact,
    storable,
)
from app.schemas import FindingImportOut, ImportExampleOut
from app.scoping import get_target_or_404

router = APIRouter(tags=["findings"])

# The permission that enters a finding by hand: an import enters many.
Writer = Annotated[User, Depends(require(Permission.FINDINGS_WRITE))]

MAX_EXAMPLES = 20
_NOTE = {tool: f"Kept by {name}" for tool, name in imports.TOOLS.items()}


def _own_hosts(target: Target) -> set[str]:
    """The names the target goes by: its host, and the host of its address."""
    names = {host_of(target.hostname or ""), host_of(target.base_url or "")}
    return {n for n in names if n}


def _known(db: DbSession, target: Target, endpoint: str, param: str, cwe: str) -> Finding | None:
    """The target's finding at this address, for this parameter and
    weakness: by the fingerprint the engine's store files its findings
    under, or — for a person's entry, whose fingerprint is its own — by the
    three values that fingerprint is made of."""
    return db.scalar(
        select(Finding)
        .where(
            Finding.target_id == target.id,
            or_(
                Finding.fingerprint == fingerprint(str(target.id), endpoint, param, cwe),
                and_(Finding.endpoint == endpoint, Finding.param == param, Finding.cwe == cwe),
            ),
        )
        .order_by(Finding.created_at, Finding.id)
        .limit(1)
    )


def _new_finding(target: Target, item: Item, endpoint: str, tool: str, actor: User) -> Finding:
    vector = storable(item.cvss_vector).strip()[:100]
    proposed = cvss4.propose_from_cvss31(vector, item.severity)
    unique = hashlib.sha256(f"import|{tool}|{target.id}|{uuid.uuid4()}".encode()).hexdigest()
    return Finding(
        project_id=target.project_id,
        target_id=target.id,
        # Its own, as a hand-written finding's is: the engine's store never
        # takes an imported finding for one of its own.
        fingerprint=unique,
        title=storable(item.title)[:300] or "Imported finding",
        # A tool quotes what it sent and saw in its description too: masked
        # by the same rules, and not cut.
        description=finding_text.mask(item.description),
        severity=item.severity,
        confidence=item.confidence,
        cvss_vector=vector,
        cvss_score=cvss_base_score(vector),
        owasp_category="",
        cwe=item.cwe[:32],
        cve=canonical_cves(item.cve),
        endpoint=endpoint,
        param=storable(item.param)[:200],
        # Masked by the rules an engine's evidence is masked by.
        evidence=redact(storable(item.evidence)),
        remediation=finding_text.mask(item.remediation).strip()[:MAX_REMEDIATION],
        reference_links=[storable(r) for r in item.references][:10],
        engine=ScanEngine.BASELINE,
        status=FindingStatus.OPEN,
        # Not the engine's: nothing it has a check to retest. Another tool
        # said it, so it is a lead until a person signs it off
        # (app/triage.py, app/signoff.py).
        is_manual=True,
        test_class="",
        cvss4_vector=proposed,
        cvss4_proposed_vector=proposed,
        cvss4_score=cvss4.score(proposed)[0],
        severity_confirmed=False,
        priority=triage.propose_priority(item.severity, item.confidence),
        last_seen_at=datetime.now(UTC),
        source_tool=tool,
        imported_by=actor.id,
    )


def _keep_exchanges(db: DbSession, finding: Finding, item: Item, tool: str) -> None:
    """The requests and answers the tool kept, as the finding's proof: masked
    and cut to size by the function that stores a scan's own."""
    for position, ex in enumerate(item.exchanges[: exchanges.MAX_PER_FINDING]):
        row = exchanges.stored(
            exchanges.Proof(ex, exchanges.PROOF, _NOTE.get(tool, "")), exchanges.no_mask, position
        )
        db.add(
            FindingExchange(
                finding_id=finding.id,
                scan_id=None,
                **evidence_integrity.sealed(row, finding.id),
            )
        )


def _also_reported(finding: Finding, tool: str, actor: User, now: str) -> None:
    """Record on a finding the target already had that ``tool`` reported it
    too: once a tool, with when it was last imported."""
    if finding.source_tool == tool:
        return  # the same tool's result, imported before
    others = [e for e in (finding.also_reported_by or []) if e.get("tool") != tool]
    finding.also_reported_by = [*others, {"tool": tool, "at": now, "by": str(actor.id)}]


@router.post("/targets/{target_id}/findings/import", response_model=FindingImportOut)
async def import_findings(
    target_id: uuid.UUID,
    actor: Writer,
    db: DbSession,
    request: Request,
    file: Annotated[UploadFile, File()],
) -> FindingImportOut:
    """Import a Burp Suite, ZAP, Nuclei or Nessus file into the target's
    findings. The answer says how many results the file held, how many were
    imported, were already known, are on another host, or were refused."""
    target = get_target_or_404(db, actor, target_id)
    data = await uploads.read_bounded(
        file, imports.MAX_BYTES, f"The file exceeds {imports.MAX_BYTES // uploads.MB} MB"
    )
    filename = storable(file.filename or "").strip()[:255] or "import"
    # Parsing is work, and what is parsed is whatever was uploaded: off the
    # event loop, with the storing that follows it.
    return await run_in_threadpool(_import, db, target, actor, data, filename, client_ip(request))


def _import(
    db: DbSession, target: Target, actor: User, data: bytes, filename: str, ip: str
) -> FindingImportOut:
    try:
        parsed = imports.read(data)
    except imports.ImportRefused as e:
        raise HTTPException(http.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    # One import of a target at a time: two at once would each add what the
    # other was adding. A scan's own writes to the target's findings are not
    # held up by this lock.
    db.execute(select(Target.id).where(Target.id == target.id).with_for_update(key_share=True))

    tool = parsed.tool
    own = _own_hosts(target)
    now = datetime.now(UTC).isoformat(timespec="seconds")
    out = FindingImportOut(
        tool=tool,
        filename=filename,
        sha256=hashlib.sha256(data).hexdigest(),
        parsed=parsed.count,
        imported=0,
        already_known=0,
        not_this_target=0,
        refused=len(parsed.refused),
        refused_examples=[
            ImportExampleOut(title=r.title, where=r.where, why=r.why)
            for r in parsed.refused[:MAX_EXAMPLES]
        ],
    )
    other_hosts: Counter[str] = Counter()
    # What the feed in use says of exploitation, read once for the file.
    feed = exploitation.feed(db)

    def example(kept: list[ImportExampleOut], item: Item, **more: object) -> None:
        if len(kept) < MAX_EXAMPLES:
            kept.append(ImportExampleOut(title=item.title[:300], where=item.where[:300], **more))

    for item in parsed.items:
        names = {item.host, *item.aliases} - {""}
        if not names:
            out.refused += 1
            example(out.refused_examples, item, why="It names no host")
            continue
        if not names & own:
            out.not_this_target += 1
            other_hosts[item.host] += 1
            example(out.not_this_target_examples, item, why=f"On {item.host}")
            continue
        endpoint = storable(item.endpoint)
        if item.aliases and endpoint.startswith(item.host):
            # A network result is filed under the target's own name, whichever
            # of the host's names the file used.
            endpoint = target.hostname + endpoint[len(item.host) :]
        endpoint = endpoint[:2048]
        param = storable(item.param)[:200]
        known = _known(db, target, endpoint, param, item.cwe[:32])
        if known is not None:
            out.already_known += 1
            _also_reported(known, tool, actor, now)
            example(out.already_known_examples, item, finding_id=known.id)
            continue
        finding = _new_finding(target, item, endpoint, tool, actor)
        # As a scan's finding: flagged where the feed in use lists one of its
        # CVEs, with the day added, the catalogue and EPSS.
        feed.keep(finding)
        db.add(finding)
        db.flush()
        _keep_exchanges(db, finding, item, tool)
        signoff.refresh(db, [finding])
        mappings.issue(db, finding, api=target.type == TargetType.API)
        out.imported += 1
        example(out.imported_examples, item, finding_id=finding.id)

    out.other_hosts = [host for host, _ in other_hosts.most_common(MAX_EXAMPLES)]
    audit.record(
        db,
        actor=actor,
        action="finding.import",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=ip,
        details={
            "tool": tool,
            "filename": filename,
            "sha256": out.sha256,
            "size": len(data),
            "parsed": out.parsed,
            "imported": out.imported,
            "already_known": out.already_known,
            "not_this_target": out.not_this_target,
            "refused": out.refused,
            "other_hosts": out.other_hosts,
        },
    )
    db.commit()
    return out
