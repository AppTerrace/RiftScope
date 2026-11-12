"""Issue-tracker sync: connect a project to Jira or GitHub Issues, file a
finding as an issue, and keep the two in step.

What flows where:
  - RiftScope -> tracker: an issue with the finding's title, severity,
    description, a remediation summary and a link back. Raw evidence is left
    out unless the person filing ticks "include evidence". When the finding is
    later closed in RiftScope, a comment says so (best effort).
  - tracker -> RiftScope: the issue's state. When it turns *closed* while the
    finding is in remediation, the finding moves to ``fix_claimed`` through the
    normal transition rules — never to ``closed``: a retest closes a finding.

The API token is encrypted at rest (``app/crypto.py``) and never returned. A
Jira base URL is admin-supplied, so every request goes through the SSRF guard
in ``app/outbound.py``; GitHub is always ``https://api.github.com``.
"""

from __future__ import annotations

import logging
import re
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app import audit, crypto, outbound, triage
from app.config import get_settings
from app.enums import FindingStatus
from app.models import Finding, FindingIssueLink, Target, TrackerConnection, User
from app.trackers.base import CLOSED, IssueDraft, TrackerClient, TrackerError
from app.trackers.github import GitHubClient
from app.trackers.jira import JiraClient

log = logging.getLogger("riftscope.trackers")

PROVIDERS = ("jira", "github")
EVIDENCE_MAX = 4000
TEXT_MAX = 3000
COMMENT_ATTEMPTS = 5

# The sender every client uses. A module attribute so tests can put a fake in
# its place; production sends through the SSRF guard, pinned to the vetted address.
http_sender: outbound.HttpSender = outbound.send

_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$")
_PROJECT_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,31}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_RESOLVED = (FindingStatus.CLOSED, FindingStatus.REMEDIATED)

# From each remediation state, the steps to fix_claimed that the lifecycle
# allows. A finding nobody has confirmed (open) is not moved by a tracker.
_PATH_TO_FIX_CLAIMED: dict[FindingStatus, tuple[FindingStatus, ...]] = {
    FindingStatus.IN_PROGRESS: (FindingStatus.FIX_CLAIMED,),
    FindingStatus.ASSIGNED: (FindingStatus.IN_PROGRESS, FindingStatus.FIX_CLAIMED),
    FindingStatus.REOPENED: (FindingStatus.IN_PROGRESS, FindingStatus.FIX_CLAIMED),
    FindingStatus.CONFIRMED: (
        FindingStatus.ASSIGNED,
        FindingStatus.IN_PROGRESS,
        FindingStatus.FIX_CLAIMED,
    ),
}


# ── Connection settings ──────────────────────────────────────────────────────


def clean_config(provider: str, raw: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalise the non-secret settings; raises ``ValueError``
    with a message for the person filling in the form."""
    if provider == "github":
        repo = str(raw.get("repo") or "").strip().removeprefix("https://github.com/").strip("/")
        if not _REPO_RE.match(repo) or ".." in repo or repo.endswith("/."):
            raise ValueError("Repository must look like owner/name")
        return {"repo": repo}
    if provider == "jira":
        base_url = str(raw.get("base_url") or "").strip().rstrip("/")
        if not base_url:
            raise ValueError("Jira needs a base URL, e.g. https://yourcompany.atlassian.net")
        if "?" in base_url or "#" in base_url:
            raise ValueError("The Jira base URL must not contain a query or fragment")
        try:
            outbound.vet_url(base_url)
        except outbound.OutboundBlocked as e:
            raise ValueError(f"Jira base URL refused: {e}") from e
        project_key = str(raw.get("project_key") or "").strip().upper()
        if not _PROJECT_KEY_RE.match(project_key):
            raise ValueError("Jira project key must look like SEC or APPSEC2")
        email = str(raw.get("email") or "").strip()
        if email and (len(email) > 320 or not _EMAIL_RE.match(email)):
            raise ValueError("That does not look like an email address")
        issue_type = " ".join(str(raw.get("issue_type") or "Bug").split())[:50] or "Bug"
        return {
            "base_url": base_url,
            "project_key": project_key,
            "email": email,
            "issue_type": issue_type,
        }
    raise ValueError("Provider must be jira or github")


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    port = parts.port or {"https": 443, "http": 80}.get(scheme)
    return scheme, (parts.hostname or "").lower().rstrip("."), port


def destination_changed(conn: TrackerConnection, config: dict[str, Any]) -> bool:
    """Whether ``config`` would send the connection's stored token to a server
    other than the one it was saved for. GitHub's is always api.github.com;
    Jira's is whatever the base URL names, so its scheme, host and port count
    (a path may move)."""
    if conn.provider != "jira":
        return False
    return _origin(str((conn.config or {}).get("base_url") or "")) != _origin(
        str(config.get("base_url") or "")
    )


def _github_block(text: str) -> str:
    """``text`` as a fenced block it cannot get out of. Evidence is what the
    target sent: a line of three backticks in it would end a three-backtick
    fence, and the rest would be read as Markdown — mentions that notify
    people, links, images. The fence is one longer than any run inside."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}\n{text}\n{fence}"


def _jira_block(text: str) -> str:
    """The same for Jira's wiki markup, which has no longer fence to reach for:
    the marker itself is broken up wherever the text contains it."""
    safe = re.sub(r"\{(\s*)noformat", r"{\1 noformat", text, flags=re.IGNORECASE)
    return f"{{noformat}}\n{safe}\n{{noformat}}"


def connection_for(db: Session, project_id: uuid.UUID) -> TrackerConnection | None:
    return db.scalar(select(TrackerConnection).where(TrackerConnection.project_id == project_id))


def client_for(db: Session, conn: TrackerConnection) -> TrackerClient:
    """The provider client for a connection, with its decrypted token."""
    secret_enc = db.scalar(
        select(TrackerConnection.secret_enc).where(TrackerConnection.id == conn.id)
    )
    try:
        token = str(crypto.decrypt_json(secret_enc).get("token") or "")
    except crypto.SecretDecryptError as e:
        raise TrackerError("the stored tracker token could not be decrypted; enter it again") from e
    if not token:
        raise TrackerError("the tracker connection has no token")
    timeout = get_settings().notify_timeout_seconds
    cfg = conn.config or {}
    if conn.provider == "github":
        return GitHubClient(repo=cfg["repo"], token=token, sender=_send, timeout=timeout)
    return JiraClient(
        base_url=cfg["base_url"],
        project_key=cfg["project_key"],
        email=cfg.get("email", ""),
        issue_type=cfg.get("issue_type", "Bug"),
        token=token,
        sender=_send,
        timeout=timeout,
    )


def _send(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float):
    # Looked up at call time, so a test's replacement of http_sender applies.
    return http_sender(method, url, headers, body, timeout)


# ── The issue text ───────────────────────────────────────────────────────────


def _finding_url(finding: Finding) -> str:
    return f"{get_settings().public_url.rstrip('/')}/findings?finding={finding.id}"


def _clip(text: str, limit: int) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _remediation_summary(db: Session, finding: Finding, target: Target | None) -> str:
    """The same advice the app and the reports show, shortened to its point."""
    try:
        from app.enums import ResolutionStack
        from app.reporting.dataset import finding_advice

        stack = target.tech_stack if target is not None else ResolutionStack.GENERIC
        advice = finding_advice(db, finding, "en", stack)
        parts = [advice.get("action") or advice.get("summary") or "", advice.get("permanent_fix")]
        text = "\n\n".join(p.strip() for p in parts if p and p.strip())
    except Exception:  # advice is a nicety; never fail the issue over it
        log.exception("could not compute remediation advice for finding %s", finding.id)
        text = ""
    return _clip(text or finding.remediation or "See the finding in RiftScope.", TEXT_MAX)


def build_draft(
    db: Session, finding: Finding, *, include_evidence: bool, markup: str
) -> IssueDraft:
    """The issue for a finding. No raw evidence unless explicitly asked for."""
    target = db.get(Target, finding.target_id)
    jira = markup == "jira"

    def bold(s: str) -> str:
        return f"*{s}*" if jira else f"**{s}**"

    def heading(s: str) -> str:
        return f"h3. {s}" if jira else f"### {s}"

    def code(s: str) -> str:
        return _jira_block(s) if jira else _github_block(s)

    facts = [f"{bold('Severity:')} {finding.severity.value.capitalize()}"]
    if finding.cvss4_score:
        facts[0] += f" (CVSS 4.0 {finding.cvss4_score:.1f})"
    if finding.priority is not None:
        facts.append(f"{bold('Priority:')} {finding.priority.value.upper()}")
    if finding.cwe:
        facts.append(f"{bold('Weakness:')} {finding.cwe}")
    if finding.cve:
        facts.append(f"{bold('CVE:')} {finding.cve}")
    if target is not None:
        facts.append(f"{bold('Target:')} {target.hostname}")
    if finding.endpoint or finding.param:
        where = finding.endpoint or "/"
        if finding.param:
            where += f" (parameter {finding.param})"
        facts.append(f"{bold('Location:')} {where}")

    link = _finding_url(finding)
    lines = [
        "\n".join(facts),
        heading("Description"),
        _clip(finding.description, TEXT_MAX) or "No description recorded.",
        heading("Remediation"),
        _remediation_summary(db, finding, target),
    ]
    if include_evidence and finding.evidence:
        lines += [
            heading("Evidence (as redacted by the scanner)"),
            code(_clip(finding.evidence, EVIDENCE_MAX)),
        ]
    if jira:
        lines += ["----", f"Filed from RiftScope: [open the finding|{link}]"]
    else:
        lines += ["---", f"Filed from RiftScope: [open the finding]({link})"]
    title = f"[{finding.severity.value.capitalize()}] {finding.title}"
    return IssueDraft(title=_clip(title, 250), body="\n\n".join(lines))


# ── Filing and syncing ───────────────────────────────────────────────────────


def link_for(db: Session, finding_id: uuid.UUID) -> FindingIssueLink | None:
    return db.scalar(select(FindingIssueLink).where(FindingIssueLink.finding_id == finding_id))


def create_issue(
    db: Session, finding: Finding, actor: User, *, include_evidence: bool = False, ip: str = ""
) -> FindingIssueLink:
    """File ``finding`` in its project's tracker and store the link. The caller
    commits. Raises :class:`TrackerError` (tracker said no) or ``LookupError``
    (no tracker / already linked)."""
    conn = connection_for(db, finding.project_id)
    if conn is None:
        raise LookupError("This project is not connected to an issue tracker")
    if link_for(db, finding.id) is not None:
        raise LookupError("This finding already has an issue")
    client = client_for(db, conn)
    draft = build_draft(db, finding, include_evidence=include_evidence, markup=client.markup)
    ref = client.create_issue(draft)
    link = FindingIssueLink(
        finding_id=finding.id,
        project_id=finding.project_id,
        provider=conn.provider,
        external_key=ref.key[:100],
        url=ref.url[:2048],
        state=ref.state,
        state_detail=ref.state_detail[:100],
        last_synced_at=datetime.now(UTC),
        created_by=actor.id,
    )
    db.add(link)
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="finding.issue_create",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=ip,
        details={
            "provider": conn.provider,
            "key": link.external_key,
            "url": link.url,
            "include_evidence": include_evidence,
        },
    )
    return link


def _claim_fix(
    db: Session, finding: Finding, link: FindingIssueLink, actor: User | None, ip: str
) -> bool:
    """The external issue was closed: move a finding in remediation to
    ``fix_claimed``, one allowed step at a time. Returns whether it moved."""
    # The tracker was asked over the network since this finding was loaded: a
    # triager may have decided on it meanwhile (accepted the risk, rejected it
    # as a false positive). Judge the status it has now, under its row lock —
    # written from the stale one, "fix claimed" would overwrite that decision.
    db.execute(select(Finding.id).where(Finding.id == finding.id).with_for_update())
    db.refresh(finding)
    path = _PATH_TO_FIX_CLAIMED.get(finding.status)
    if path is None:
        return False
    if finding.status == FindingStatus.CONFIRMED and finding.assignee_id is None:
        return False  # "assigned" needs an assignee, exactly as in the UI
    before = finding.status
    current = before
    for step in path:
        if not triage.can_transition(current, step):
            return False
        current = step
    finding.status = current
    note = f"{link.provider.capitalize()} issue {link.external_key} was closed."
    finding.fix_note = f"{finding.fix_note}\n{note}".strip() if finding.fix_note else note
    audit.record(
        db,
        actor=actor,
        action="finding.fix_claimed_by_tracker",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=ip,
        details={
            "from": before.value,
            "to": current.value,
            "via": [s.value for s in path],
            "provider": link.provider,
            "key": link.external_key,
        },
    )
    return True


def _close_comment(
    db: Session, client: TrackerClient, finding: Finding, link: FindingIssueLink
) -> bool:
    """Tell the external issue that RiftScope closed the finding (best effort,
    a bounded number of tries). Returns whether a comment was posted."""
    if finding.status not in _RESOLVED:
        # Reopened since: a later close deserves a fresh comment.
        if link.closed_comment_at is not None or link.closed_comment_attempts:
            link.closed_comment_at = None
            link.closed_comment_attempts = 0
        return False
    if link.closed_comment_at is not None or link.closed_comment_attempts >= COMMENT_ATTEMPTS:
        return False
    verdict = (
        "a retest no longer reproduces it"
        if finding.retest_reproduced is False
        else "it was closed by a reviewer"
    )
    text = f"RiftScope: this finding is now closed ({verdict}). Details: {_finding_url(finding)}"
    try:
        client.add_comment(link.external_key, text)
    except TrackerError as e:
        link.closed_comment_attempts += 1
        link.sync_error = f"close comment: {e}"[:1000]
        return False
    link.closed_comment_at = datetime.now(UTC)
    audit.record(
        db,
        action="finding.issue_close_comment",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        details={"provider": link.provider, "key": link.external_key},
    )
    return True


def sync_link(
    db: Session,
    link: FindingIssueLink,
    client: TrackerClient,
    *,
    actor: User | None = None,
    ip: str = "",
) -> dict[str, bool]:
    """Refresh one link from the tracker and apply what follows from it. The
    caller commits. Never raises for a tracker failure: the error is stored on
    the link and reported in the result."""
    result = {"synced": False, "closed": False, "moved": False, "commented": False}
    finding = db.get(Finding, link.finding_id)
    if finding is None:
        return result
    previous = link.state
    try:
        ref = client.get_issue(link.external_key)
    except TrackerError as e:
        link.sync_error = str(e)[:1000]
        return result
    link.state = ref.state
    link.state_detail = ref.state_detail[:100]
    link.url = (ref.url or link.url)[:2048]
    link.last_synced_at = datetime.now(UTC)
    link.sync_error = ""
    result["synced"] = True
    # Acted on once, when the issue *becomes* closed — so a retest that reopens
    # the finding is not undone by the next sync of a still-closed issue.
    if ref.state == CLOSED and previous != CLOSED:
        result["closed"] = True
        result["moved"] = _claim_fix(db, finding, link, actor, ip)
    result["commented"] = _close_comment(db, client, finding, link)
    return result


def _tally(total: dict[str, int], result: dict[str, bool], link: FindingIssueLink) -> None:
    total["links"] += 1
    total["synced"] += result["synced"]
    total["closed_externally"] += result["closed"]
    total["moved_to_fix_claimed"] += result["moved"]
    total["comments_posted"] += result["commented"]
    total["errors"] += bool(link.sync_error)


def _empty_tally() -> dict[str, int]:
    return {
        "links": 0,
        "synced": 0,
        "closed_externally": 0,
        "moved_to_fix_claimed": 0,
        "comments_posted": 0,
        "errors": 0,
    }


def sync_project(
    db: Session, project_id: uuid.UUID, *, actor: User | None = None, ip: str = ""
) -> dict[str, int]:
    """Sync every linked finding of one project. Commits after each link, so
    one slow or failing issue does not hold or lose the others."""
    total = _empty_tally()
    conn = connection_for(db, project_id)
    if conn is None:
        return total
    links = list(
        db.scalars(
            select(FindingIssueLink)
            .where(
                FindingIssueLink.project_id == project_id,
                FindingIssueLink.provider == conn.provider,
            )
            .order_by(FindingIssueLink.created_at)
        )
    )
    if not links:
        return total
    try:
        client = client_for(db, conn)
    except TrackerError as e:
        for link in links:
            link.sync_error = str(e)[:1000]
        db.commit()
        total["links"] = total["errors"] = len(links)
        return total
    for link in links:
        result = sync_link(db, link, client, actor=actor, ip=ip)
        _tally(total, result, link)
        db.commit()
    return total


def post_close_comments(db: Session) -> int:
    """Post the "closed in RiftScope" comment for findings closed since the last
    look. Cheap when there is nothing to do, so the sweep runs it every minute;
    returns how many comments were posted. Commits."""
    pending = db.execute(
        select(FindingIssueLink, Finding)
        .join(Finding, Finding.id == FindingIssueLink.finding_id)
        .where(
            Finding.status.in_(_RESOLVED),
            FindingIssueLink.closed_comment_at.is_(None),
            FindingIssueLink.closed_comment_attempts < COMMENT_ATTEMPTS,
        )
        .order_by(FindingIssueLink.created_at)
    ).all()
    # A finding reopened since its comment: forget the marker, so that closing
    # it again is announced again.
    reopened = db.scalars(
        select(FindingIssueLink)
        .join(Finding, Finding.id == FindingIssueLink.finding_id)
        .where(
            Finding.status.not_in(_RESOLVED),
            or_(
                FindingIssueLink.closed_comment_at.is_not(None),
                FindingIssueLink.closed_comment_attempts > 0,
            ),
        )
    )
    for link in reopened:
        link.closed_comment_at = None
        link.closed_comment_attempts = 0
    db.commit()
    posted = 0
    clients: dict[uuid.UUID, TrackerClient | None] = {}
    for link, finding in pending:
        if link.project_id not in clients:
            conn = connection_for(db, link.project_id)
            try:
                usable = conn is not None and conn.provider == link.provider
                clients[link.project_id] = client_for(db, conn) if usable and conn else None
            except TrackerError:
                clients[link.project_id] = None
        client = clients[link.project_id]
        if client is None:
            continue  # disconnected (or another provider now): nothing to tell
        posted += _close_comment(db, client, finding, link)
        db.commit()
    return posted


def sync_all(db: Session) -> dict[str, int]:
    """The periodic sweep's job: sync every connected project."""
    total = _empty_tally()
    project_ids = list(db.scalars(select(TrackerConnection.project_id)))
    for project_id in project_ids:
        try:
            for key, value in sync_project(db, project_id).items():
                total[key] += value
        except Exception:  # one project must not stop the rest
            db.rollback()
            log.exception("tracker sync failed for project %s", project_id)
            total["errors"] += 1
    return total
