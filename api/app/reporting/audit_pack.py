"""One file per project that an auditor can be handed.

An auditor asks five things of a security test: was it authorized, who
decided each step and when, what was tested, what was found, and what became
of it. Every answer is in the database already — in the project, its
documents, its targets' verification attempts, each scan's plan and
approval, the coverage matrix, the findings and the audit log. This gathers
them into one zip:

  ``manifest.json``        what is in the pack, the SHA-256 and size of each
                           file, and whether the audit chain verified when
                           the pack was made
  ``index.html`` (+ PDF)   the same, for a person
  ``01-authorization/``    the Rules of Engagement as uploaded, who signed
                           and uploaded it, the window, each grant
  ``02-targets/``          per target: how ownership was verified, every
                           attempt, the letter; the kind of login and the
                           accounts by label — never a secret
  ``03-scans/``            per scan: the plan as approved, who asked for it,
                           who approved or rejected it and when, what ran and
                           what it could not do; pentests; AI proposals with
                           who reviewed each
  ``04-coverage/``         the coverage matrix per target, with each mark a
                           person made
  ``05-findings/``         the tracker; each finding with its history from
                           the audit log, its proof and the mappings it was
                           issued under; the standards and versions used
  ``06-reports/``          the newest report of each kind, as generated
  ``07-audit-log/``        the project's audit entries with their hashes

It is built when asked for and not stored: with the documents and the proof
it can be large, and a stored copy would go stale. Making one is itself
audited, with the manifest's hash — a pack shown later can be told from one
that was changed.

One limit, said in the pack too: the audit chain is one chain for the whole
installation. A project's entries are part of it and cannot be verified
alone; the pack carries each entry's hashes and the result of verifying the
whole chain at the moment it was made.

Nothing here reads a stored secret: a target's login is its kind and its
accounts' labels; findings, evidence and proof are as they were stored,
masked.
"""

from __future__ import annotations

import base64
import contextlib
import csv
import hashlib
import html
import io
import json
import re
import uuid
import zipfile
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session, undefer

from app import audit, compliance, evidence_integrity, redaction, target_identities
from app.enums import TargetAuthKind
from app.models import (
    AiProposal,
    AuditLog,
    Document,
    Pentest,
    Project,
    Report,
    Scan,
    Target,
    User,
    VerificationAttempt,
)
from app.reporting import manifest, pdf, tracker
from app.reporting.dataset import build_dataset
from app.reporting.i18n import t

# What one pack holds at most of each kind: an assessment's records, not an
# installation's.
MAX_SCANS = 2000
MAX_AUDIT_ENTRIES = 100_000
MAX_PROPOSALS = 5000
# A fixed time for every entry of the zip: the files' own hashes are what
# says when and what, and two packs of the same records differ only where
# the records do.
_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


def _when(value: datetime | None) -> str | None:
    return value.astimezone(UTC).isoformat() if value is not None else None


def _slug(text: str, fallback: str = "x") -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-.")[:60] or fallback


def _safe_name(filename: str, fallback: str) -> str:
    """A stored file's name as a path inside the pack: its last part, with
    nothing that could leave the folder it is put in."""
    name = re.sub(r"[^A-Za-z0-9._ -]+", "_", filename.replace("\\", "/").rsplit("/", 1)[-1])
    return name.strip(" .")[:120] or fallback


class _People:
    """Who a user id is, as an audit record names a person."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.known: dict[uuid.UUID, str] = {}

    def __call__(self, user_id: uuid.UUID | None) -> str | None:
        if user_id is None:
            return None
        if user_id not in self.known:
            user = self.db.get(User, user_id)
            self.known[user_id] = (
                f"{user.name} <{user.email}>"
                if user is not None and user.name
                else (user.email if user is not None else str(user_id))
            )
        return self.known[user_id]


def _document(doc: Document | None, who: _People) -> dict[str, Any] | None:
    if doc is None:
        return None
    return {
        "filename": doc.filename,
        "content_type": doc.content_type,
        "size": doc.size,
        "sha256": doc.sha256,
        "uploaded_by": who(doc.uploaded_by),
        "uploaded_at": _when(doc.uploaded_at),
    }


def _entry(row: AuditLog, people: dict[uuid.UUID, User]) -> dict[str, Any]:
    """An entry as the pack hands it over. ``actor`` is the address the entry
    was written with, else the account's as it is now, else what an erased
    account is called; the account's id and the pseudonym the entry carries
    are given beside it (app/audit.py)."""
    return {
        "id": row.id,
        "at": _when(row.created_at),
        "actor": audit.actor_address(row, people) or audit.actor_name(row, people),
        "actor_id": str(row.actor_id) if row.actor_id else None,
        "actor_pseudonym": row.actor_pseudonym,
        "action": row.action,
        "entity_type": row.entity_type,
        "entity_id": row.entity_id,
        "target_id": str(row.target_id) if row.target_id else None,
        "ip": row.ip,
        "details": audit.display_details(row),
        "prev_hash": row.prev_hash,
        "hash": row.hash,
    }


class _Pack:
    """The files of a pack, in the order they were added."""

    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}

    def add(self, path: str, data: bytes) -> None:
        # Two stored files of one name do not overwrite each other.
        stem, dot, ext = path.rpartition(".")
        candidate, n = path, 1
        while candidate in self.files:
            n += 1
            candidate = f"{stem}-{n}{dot}{ext}" if dot else f"{path}-{n}"
        self.files[candidate] = data

    def json(self, path: str, doc: Any) -> None:
        self.add(path, json.dumps(doc, indent=2, ensure_ascii=False, default=str).encode())

    def listed(self) -> list[dict[str, Any]]:
        return [
            {"path": path, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
            for path, data in self.files.items()
        ]

    def zipped(self) -> bytes:
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            for path, data in self.files.items():
                info = zipfile.ZipInfo(path, date_time=_ZIP_TIME)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                archive.writestr(info, data)
        return out.getvalue()


def build(db: Session, project: Project, lang: str, actor: User) -> tuple[bytes, dict[str, Any]]:
    """The audit pack of ``project`` as a zip, and its manifest."""
    who = _People(db)
    pack = _Pack()
    targets = list(
        db.scalars(select(Target).where(Target.project_id == project.id).order_by(Target.hostname))
    )
    entries = list(
        db.scalars(
            select(AuditLog)
            .where(
                or_(
                    AuditLog.project_id == project.id,
                    AuditLog.target_id.in_([target.id for target in targets]),
                )
            )
            .order_by(AuditLog.id)
            .limit(MAX_AUDIT_ENTRIES)
        )
    )
    counts = {
        "targets": len(targets),
        "audit_entries": len(entries),
        **_authorization(db, pack, project, entries, who),
        **_targets(db, pack, targets, who),
        **_scans(db, pack, project, who),
        **_coverage_and_findings(db, pack, project, lang, actor, entries),
        **_reports(db, pack, project, who),
    }
    _audit_log(db, pack, entries)
    verified, first_bad, chain_entries = audit.verify_chain(db)
    manifest: dict[str, Any] = {
        "pack": "RiftScope audit pack",
        "version": 1,
        "project": {
            "id": str(project.id),
            "name": project.name,
            "organization": project.organization.name,
            "status": project.status.value,
        },
        "made_at": datetime.now(UTC).isoformat(),
        "made_by": who(actor.id),
        "lang": lang,
        "counts": counts,
        "audit_chain": {
            "verified": verified,
            "entries_in_the_installation": chain_entries,
            "first_entry_that_does_not_verify": first_bad,
            "note": t(lang, "pack.chain_note"),
        },
    }
    page = _index(manifest, pack.listed(), lang)
    pack.add("index.html", page.encode())
    if pdf.available():
        # (The page is in the pack as HTML either way.)
        with contextlib.suppress(Exception):
            pack.add("index.pdf", pdf.html_to_pdf(page))
    # Last, so that it lists everything else — and nothing lists it but the
    # audit entry that records its hash.
    manifest["files"] = pack.listed()
    pack.json("manifest.json", manifest)
    return pack.zipped(), manifest


def manifest_hash(manifest: dict[str, Any]) -> str:
    """The hash an audit entry keeps of a pack: of its manifest as written."""
    body = json.dumps(manifest, indent=2, ensure_ascii=False, default=str).encode()
    return hashlib.sha256(body).hexdigest()


# ── 01 Authorization ─────────────────────────────────────────────────────────


def _authorization(
    db: Session, pack: _Pack, project: Project, entries: list[AuditLog], who: _People
) -> dict[str, int]:
    people = audit.actors(db, entries)
    roe = None
    if project.roe_document_id is not None:
        roe = db.get(Document, project.roe_document_id, options=[undefer(Document.data)])
    pack.json(
        "01-authorization/authorization.json",
        {
            "project": project.name,
            "organization": project.organization.name,
            "status": project.status.value,
            "criticality": project.criticality.value,
            "window": {"start": _when(project.window_start), "end": _when(project.window_end)},
            "rules_of_engagement": {
                "signed_by": project.roe_signed_by,
                "signed_on": project.roe_signed_on.isoformat() if project.roe_signed_on else None,
                "document": _document(roe, who),
            },
            "grants": {
                "destructive_testing": {
                    "granted": project.allow_destructive,
                    "by": who(project.destructive_authorized_by),
                    "at": _when(project.destructive_authorized_at),
                },
                "private_and_internal_addresses": project.allow_private_ips,
                "cloud_metadata_address": project.allow_metadata_ip,
                "port_scan": project.allow_port_scan,
                "screenshots_kept": project.keep_screenshots,
            },
            "compliance_frameworks": list(compliance.chosen(project.compliance_frameworks)),
            # Who changed what of the project, and when: the grants among it.
            "decisions": [
                _entry(e, people)
                for e in entries
                if e.entity_type == "project" or e.action.startswith("project.")
            ],
        },
    )
    if roe is not None:
        pack.add(f"01-authorization/roe/{_safe_name(roe.filename, 'roe')}", roe.data)
    return {"roe_document": int(roe is not None)}


# ── 02 Targets ───────────────────────────────────────────────────────────────


def _targets(db: Session, pack: _Pack, targets: list[Target], who: _People) -> dict[str, int]:
    attempts_in_all = 0
    for target in targets:
        folder = f"02-targets/{_slug(target.hostname, str(target.id))}"
        attempts = list(
            db.scalars(
                select(VerificationAttempt)
                .where(VerificationAttempt.target_id == target.id)
                .order_by(VerificationAttempt.created_at)
            )
        )
        attempts_in_all += len(attempts)
        letter = None
        if target.letter_document_id is not None:
            letter = db.get(Document, target.letter_document_id, options=[undefer(Document.data)])
        pack.json(
            f"{folder}/target.json",
            {
                "id": str(target.id),
                "label": target.label,
                "type": target.type.value,
                "address": target.base_url or target.hostname,
                "status": target.status.value,
                "added_by": who(target.created_by),
                "added_at": _when(target.created_at),
                "ownership": {
                    "status": target.verification_status.value,
                    "method": target.verification_method.value
                    if target.verification_method
                    else None,
                    "verified_by": who(target.verified_by),
                    "verified_at": _when(target.verified_at),
                    "letter": _document(letter, who),
                    "attempts": [
                        {
                            "at": _when(a.created_at),
                            "method": a.method.value,
                            "outcome": a.outcome,
                            "detail": a.detail,
                            "by": who(a.actor_id),
                        }
                        for a in attempts
                    ],
                },
                # How the scans sign in, and as whom — the kind and the
                # labels. No user name, no secret, no login address.
                "login": {
                    "kind": target.auth_kind.value,
                    "set_by": who(target.auth_updated_by),
                    "set_at": _when(target.auth_updated_at),
                    "further_accounts": [
                        {"label": i.label, "rank": i.rank, "kind": i.auth_kind.value}
                        for i in target_identities.all_for(db, target.id)
                        if i.auth_kind != TargetAuthKind.NONE
                    ],
                },
                "scan_settings": target.scan_settings or {},
            },
        )
        if letter is not None:
            pack.add(f"{folder}/letter/{_safe_name(letter.filename, 'letter')}", letter.data)
    return {"verification_attempts": attempts_in_all}


# ── 03 Scans ─────────────────────────────────────────────────────────────────


def _scans(db: Session, pack: _Pack, project: Project, who: _People) -> dict[str, int]:
    scans = list(
        db.scalars(
            select(Scan)
            .where(Scan.project_id == project.id)
            .order_by(Scan.created_at)
            .limit(MAX_SCANS)
        )
    )
    listed = []
    for number, scan in enumerate(scans, start=1):
        plan = dict(scan.plan or {})
        row = {
            "number": number,
            "id": str(scan.id),
            "target_id": str(scan.target_id),
            "status": scan.status.value,
            "profile": scan.profile.value,
            "intensity": scan.intensity.value,
            "destructive": scan.destructive,
            "asked_for_by": who(scan.requested_by),
            "asked_for_at": _when(scan.created_at),
            # Who approved it — or, for one that was rejected, who decided.
            "approved_by": who(scan.approved_by),
            "approved_at": _when(scan.approved_at),
            "decided_by": who(scan.decided_by),
            "decision_note": scan.decision_note,
            "second_approver_required": bool(plan.get("second_approver_required")),
            "started_at": _when(scan.started_at),
            "finished_at": _when(scan.finished_at),
            "requests_sent": scan.requests_made,
            "requests_refused": scan.requests_blocked,
            "findings": scan.findings_total,
            "not_finished_because": scan.partial_reason,
            "blocked_because": list(scan.blocked_reasons or []),
            "error": scan.error,
            "pentest_id": str(scan.pentest_id) if scan.pentest_id else None,
        }
        listed.append(row)
        pack.json(
            f"03-scans/{number:04d}-{scan.id}.json",
            {
                **row,
                # The plan as it was approved: what it would send, in words
                # and in bounds.
                "plan": plan,
                # What ran: per check, class and engine, how it ended.
                "coverage": scan.engines or {},
                "timeline": list(scan.timeline or []),
            },
        )
    pack.json("03-scans/scans.json", listed)
    pentests = list(
        db.scalars(
            select(Pentest).where(Pentest.project_id == project.id).order_by(Pentest.created_at)
        )
    )
    pack.json(
        "03-scans/pentests.json",
        [
            {
                "id": str(p.id),
                "target_id": str(p.target_id),
                "status": p.status,
                "started_by": who(p.started_by),
                "started_at": _when(p.created_at),
                "closed_by": who(p.closed_by),
                "closed_at": _when(p.closed_at),
                "note": redaction.redact(p.note).text,
                "rounds": [r["number"] for r in listed if r["pentest_id"] == str(p.id)],
            }
            for p in pentests
        ],
    )
    proposals = list(
        db.scalars(
            select(AiProposal)
            .where(AiProposal.project_id == project.id)
            .order_by(AiProposal.created_at)
            .limit(MAX_PROPOSALS)
        )
    )
    pack.json(
        "03-scans/ai-proposals.json",
        [
            {
                "id": str(p.id),
                "agent": p.agent.value,
                "about": {"type": p.subject_type, "id": str(p.subject_id)},
                "title": p.title,
                "status": p.status.value,
                # How it was made: by the built-in rules, or by which model —
                # and what was taken out of what the model was shown.
                "made_by": p.mode,
                "model": p.model,
                "redacted_before_the_model": p.redaction or {},
                "asked_for_by": who(p.created_by),
                "asked_for_at": _when(p.created_at),
                "reviewed_by": who(p.reviewed_by),
                "reviewed_at": _when(p.reviewed_at),
                "decision_note": p.decision_note,
            }
            for p in proposals
        ],
    )
    return {"scans": len(scans), "pentests": len(pentests), "ai_proposals": len(proposals)}


# ── 04 Coverage, 05 Findings ─────────────────────────────────────────────────


def _coverage_and_findings(
    db: Session,
    pack: _Pack,
    project: Project,
    lang: str,
    actor: User,
    entries: list[AuditLog],
) -> dict[str, int]:
    people = audit.actors(db, entries)
    dataset = build_dataset(db, project, lang, actor, with_proof=True)
    for matrix in dataset.get("methodology") or []:
        pack.json(f"04-coverage/{_slug(matrix['hostname'], matrix['target_id'])}.json", matrix)
    if not dataset.get("methodology"):
        pack.json("04-coverage/coverage.json", {"note": t(lang, "pack.no_matrix")})
    pack.add("05-findings/tracker.csv", tracker.csv_bytes(dataset, lang))
    pack.add("05-findings/tracker.xlsx", tracker.xlsx_bytes(dataset, lang))
    history: dict[str, list[dict[str, Any]]] = {}
    for e in entries:
        if e.entity_type == "finding":
            history.setdefault(e.entity_id, []).append(_entry(e, people))
    rows = [*dataset["findings"], *dataset["not_observed"]]
    proofs = 0
    index = []
    for row in rows:
        ref = row["ref"]
        kept = {
            key: row.get(key)
            for key in (
                "ref",
                "id",
                "title",
                "severity",
                "confidence",
                "status",
                "priority",
                "cwe",
                "cve",
                "owasp_category",
                "endpoint",
                "param",
                "target_hostname",
                "test_class",
                "engine",
                "is_manual",
                "description",
                "evidence",
                "remediation",
                "assignee",
                "fix_note",
                "triage_note",
                "risk_accepted_until",
                "times_seen",
                "last_seen_at",
                "feed_matched_at",
                "created_at",
                "compliance",
                # Every mapping it was issued under: the standard, its
                # version, the item and where it came from (app/mappings.py).
                "mappings",
                # What stands behind it and who vouched for it
                # (app/signoff.py); ``awaiting`` says what holds a report
                # with it back from release, if anything.
                "evidence_state",
                "signed_off_by",
                "signed_off_at",
                "signed_off_origin",
                "awaiting",
            )
        }
        index.append(
            {
                k: kept[k]
                for k in (
                    "ref",
                    "id",
                    "title",
                    "severity",
                    "status",
                    "evidence_state",
                    "signed_off_by",
                    "signed_off_at",
                    "awaiting",
                )
            }  # fmt: skip
        )
        pack.json(
            f"05-findings/{ref}.json",
            {
                **kept,
                "in_the_latest_scan": row in dataset["findings"],
                # Every change a person or a scan made to it, from the audit
                # log: status, severity, retests, accepted risk and its end.
                "history": history.get(str(row["id"]), []),
                "proof": [
                    {k: v for k, v in exchange.items() if k != "id"}
                    for exchange in row.get("proof") or []
                ],
            },
        )
        proofs += len(row.get("proof") or [])
        shot = row.get("screenshot")
        if isinstance(shot, dict) and shot.get("data"):
            ext = "png" if "png" in str(shot.get("content_type")) else "jpg"
            pack.add(f"05-findings/{ref}.{ext}", base64.b64decode(shot["data"]))
    pack.json("05-findings/findings.json", index)
    # Every standard and version the findings here are mapped to, with where
    # each list was read and the digest of the file shipped (app/mappings.py).
    pack.json("05-findings/standards.json", dataset.get("standards") or [])
    # What an engine reported without being sure and nobody has looked at
    # (triage.is_lead): on record, and not among the findings.
    leads = dataset.get("leads") or []
    pack.json(
        "05-findings/leads.json",
        [
            {
                key: row.get(key)
                for key in (
                    "ref",
                    "id",
                    "title",
                    "severity",
                    "confidence",
                    "engine",
                    "cwe",
                    "endpoint",
                    "param",
                    "target_hostname",
                    "last_seen_at",
                )
            }
            for row in leads
        ],
    )
    return {
        "findings": len(dataset["findings"]),
        "findings_no_longer_observed": len(dataset["not_observed"]),
        "leads_not_confirmed": len(leads),
        "proof_exchanges": proofs,
    }


# ── 06 Reports ───────────────────────────────────────────────────────────────


def _reports(db: Session, pack: _Pack, project: Project, who: _People) -> dict[str, int]:
    """The newest report of each kind, format and language, as generated."""
    rows = list(
        db.scalars(
            select(Report).where(Report.project_id == project.id).order_by(Report.created_at.desc())
        )
    )
    newest: dict[tuple[str, str, str], Report] = {}
    for report in rows:
        newest.setdefault((report.kind.value, report.format.value, report.lang.value), report)
    listed = []
    for report in newest.values():
        data = db.get(Report, report.id, options=[undefer(Report.data)])
        if data is None:
            continue
        name = _safe_name(report.filename, f"{report.kind.value}.{report.format.value}")
        pack.add(f"06-reports/{name}", data.data)
        # A released report goes with this installation's signed statement
        # about it (app/reporting/manifest.py); a draft has none.
        signed = "draft"
        if report.released_at is not None:
            try:
                pack.json(f"06-reports/{name}.manifest.json", manifest.build(db, report, data.data))
                signed = f"{name}.manifest.json"
            except manifest.Changed as e:
                signed = f"not signed: the report is not what the audit log recorded ({e.found_at})"
        listed.append(
            {
                "file": name,
                "kind": report.kind.value,
                "format": report.format.value,
                "lang": report.lang.value,
                "title": report.title,
                "generated_at": _when(report.created_at),
                "generated_by": who(report.generated_by),
                "size": report.size,
                # The digest taken when the report was generated, and whether
                # the file in this pack is still that file (null: a report
                # with no digest on record).
                "sha256_on_record": report.sha256,
                "matches_record": evidence_integrity.file_intact(data.data, report.sha256),
                "released": report.released_at is not None,
                "manifest": signed,
                # The standards and versions it was issued under, as stored
                # when it was generated (null: generated before that was).
                "standards": report.standards,
            }
        )
    pack.json(
        "06-reports/reports.json", {"newest_of_each_kind": listed, "generated_in_all": len(rows)}
    )
    return {"reports": len(listed)}


# ── 07 Audit log ─────────────────────────────────────────────────────────────


def _audit_log(db: Session, pack: _Pack, entries: list[AuditLog]) -> None:
    people = audit.actors(db, entries)
    rows = [_entry(e, people) for e in entries]
    pack.json("07-audit-log/audit-log.json", rows)
    out = io.StringIO()
    writer = csv.writer(out)
    columns = (
        "id",
        "at",
        "actor",
        "actor_id",
        "actor_pseudonym",
        "action",
        "entity_type",
        "entity_id",
        "ip",
        "details",
        "prev_hash",
        "hash",
    )
    writer.writerow(columns)
    for row in rows:
        writer.writerow(
            [
                _cell(json.dumps(row[c], ensure_ascii=False) if c == "details" else row[c])
                for c in columns
            ]
        )
    pack.add("07-audit-log/audit-log.csv", out.getvalue().encode("utf-8-sig"))


def _cell(value: Any) -> str:
    """A value as a spreadsheet cell that is text and nothing else."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


# ── The index ────────────────────────────────────────────────────────────────

_PARTS = (
    ("01-authorization", "pack.part.authorization"),
    ("02-targets", "pack.part.targets"),
    ("03-scans", "pack.part.scans"),
    ("04-coverage", "pack.part.coverage"),
    ("05-findings", "pack.part.findings"),
    ("06-reports", "pack.part.reports"),
    ("07-audit-log", "pack.part.audit"),
)


def _index(manifest: dict[str, Any], files: list[dict[str, Any]], lang: str) -> str:
    e = html.escape
    project, chain, counts = manifest["project"], manifest["audit_chain"], manifest["counts"]
    parts = "".join(
        f"<tr><td><code>{e(folder)}/</code></td><td>{e(t(lang, key))}</td>"
        f"<td>{sum(1 for f in files if f['path'].startswith(folder + '/'))}</td></tr>"
        for folder, key in _PARTS
    )
    listing = "".join(
        f"<tr><td><code>{e(f['path'])}</code></td><td>{f['size']}</td>"
        f"<td><code>{e(f['sha256'])}</code></td></tr>"
        for f in files
    )
    figures = "".join(
        f"<li>{e(t(lang, 'pack.count.' + key))}: <strong>{value}</strong></li>"
        for key, value in counts.items()
    )
    verified = t(lang, "pack.chain_ok" if chain["verified"] else "pack.chain_broken").format(
        n=chain["entries_in_the_installation"], bad=chain["first_entry_that_does_not_verify"]
    )
    return (
        f'<!doctype html><html lang="{e(lang)}"><head><meta charset="utf-8">'
        f"<title>{e(t(lang, 'pack.title'))} — {e(project['name'])}</title>"
        "<style>body{font:14px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;"
        "padding:0 1rem;color:#111}table{border-collapse:collapse;width:100%;margin:.5rem 0 "
        "1.5rem}td,th{border:1px solid #ccc;padding:.3rem .5rem;text-align:left;"
        "vertical-align:top}code{font-size:12px;word-break:break-all}h2{margin-top:2rem}"
        ".note{background:#f4f4f4;padding:.6rem .8rem;border-left:3px solid #888}</style>"
        f"</head><body><h1>{e(t(lang, 'pack.title'))}</h1>"
        f"<p><strong>{e(project['name'])}</strong> — {e(project['organization'])}</p>"
        f"<p>{e(t(lang, 'pack.made'))}: {e(manifest['made_at'])} · {e(str(manifest['made_by']))}</p>"
        f"<p>{e(t(lang, 'pack.intro'))}</p>"
        f"<h2>{e(t(lang, 'pack.contents'))}</h2>"
        f"<table><tr><th>{e(t(lang, 'pack.folder'))}</th><th>{e(t(lang, 'pack.holds'))}</th>"
        f"<th>{e(t(lang, 'pack.files'))}</th></tr>{parts}</table><ul>{figures}</ul>"
        f"<h2>{e(t(lang, 'pack.chain'))}</h2><p>{e(verified)}</p>"
        f'<p class="note">{e(chain["note"])}</p>'
        f"<h2>{e(t(lang, 'pack.every_file'))}</h2><p>{e(t(lang, 'pack.hash_note'))}</p>"
        f"<table><tr><th>{e(t(lang, 'pack.file'))}</th><th>{e(t(lang, 'pack.bytes'))}</th>"
        f"<th>SHA-256</th></tr>{listing}</table></body></html>"
    )
