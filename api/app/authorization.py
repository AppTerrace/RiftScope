"""A project's authorization record: what the client's signatory allowed.

NIST SP 800-115 section 7.2: "The plan or ROE should be followed unless
specific permission to deviate has been obtained, normally in writing, from
the original signatory." A project's own row says what its team has switched
on. The record (``models.Authorization``) says what was permitted in writing,
and the gate holds the first inside the second (docs/adr/0005):

- a draft project is edited freely; activating it records version 1 from its
  fields, with the signed document;
- on an active project a change that stays inside the record is the team's
  to make (testing less than was permitted needs nobody's signature); a
  change beyond it is refused until an amendment is recorded: a new version,
  with the written permission as its document, by a signed-in person;
- a version is never changed or removed, and is kept when the project is
  deleted.

Everything here but :func:`issue` and :func:`stored_document_intact` is pure:
the gate calls it with rows already loaded.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import func, select
from sqlalchemy.orm import Session, object_session

from app.models import Authorization, Document, Project, Target, TargetIdentity, User

# A technique the Rules of Engagement may permit, and the switch of a project
# that turns it on. The record keeps the technique's name: a switch may be
# renamed, a record may not.
TECHNIQUES: dict[str, str] = {
    "private_addresses": "allow_private_ips",
    "metadata_address": "allow_metadata_ip",
    "port_scan": "allow_port_scan",
    "proof": "allow_proof",
    "filters": "filters_in_scope",
    "model_requests": "allow_model_requests",
    "design_to_model": "allow_design_to_model",
    "destructive": "allow_destructive",
}
LABELS: dict[str, str] = {
    "private_addresses": "testing private addresses",
    "metadata_address": "testing a cloud metadata address",
    "port_scan": "port scans",
    "proof": "proof of impact",
    "filters": "testing the filters in front of the application",
    "model_requests": "requests written by a model",
    "design_to_model": "sending the design document to a model outside the installation",
    "destructive": "destructive testing",
}

ACTIVATION, AMENDMENT, MIGRATION = "activation", "amendment", "migration"

NO_RECORD = "No authorization on record for this project"
AMEND = "record an amendment with the signatory's written permission"

_HOST = re.compile(
    r"^(?=.{1,253}$)(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9-]{1,63}$"
)
_CLOCK = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
MAX_OUT_OF_SCOPE = 200


class Invalid(ValueError):
    """What is wrong with a term somebody entered, as the API says it."""


@dataclass
class Terms:
    """What an activation or an amendment says beyond the project's own
    fields. ``None`` on an amendment: as the version before had it."""

    approver_name: str | None = None
    approver_title: str | None = None
    approver_organization: str | None = None
    approver_contact: str | None = None
    signed_on: date | None = None
    out_of_scope: list[str] | None = None
    sign_in_hosts: list[str] | None = None
    daily_hours: dict[str, Any] | None = None
    # Hours are the one term that can be taken away again: ``True`` says so.
    clear_daily_hours: bool = False
    rate_ceiling: int | None = None
    clear_rate_ceiling: bool = False
    emergency_contact: str | None = None
    data_handling: str | None = None
    note: str = ""
    techniques: dict[str, bool] = field(default_factory=dict)


# ── what somebody entered ────────────────────────────────────────────────────


def _host_entry(value: str) -> str:
    """One host, address or network nothing may be sent to, in one spelling."""
    text = value.strip().lower().rstrip(".")
    if not text:
        raise Invalid("An empty line is not a host")
    try:
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        return str(ipaddress.ip_address(text.strip("[]")))
    except ValueError:
        pass
    if "/" in text or ":" in text or not _HOST.match(text):
        raise Invalid(
            f'"{value.strip()[:80]}" is not a host name, an address or a network '
            "(write a name as app.example.com or *.example.com, without a scheme or a path)"
        )
    return text


_SIGN_IN_NAME = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})*$"
)
MAX_SIGN_IN_HOSTS = 50


def sign_in_names(values: Any) -> list[str]:
    """Sign-in hosts as a record keeps them: exact names, lower-case, without
    a port (a login's settings say which port; the record says whose host),
    no wildcard, no repeats."""
    seen: dict[str, None] = {}
    for value in values if isinstance(values, (list, tuple)) else []:
        entry = str(value).strip().lower().rstrip(".")
        if not entry:
            continue
        name, colon, port = entry.partition(":")
        name = name.rstrip(".")
        if (colon and not port.isdigit()) or not _SIGN_IN_NAME.match(name):
            raise Invalid(
                f'"{str(value).strip()[:80]}" is not a host name: a sign-in host is named '
                "exactly (login.example.com), without a scheme, a path or a wildcard"
            )
        seen.setdefault(name)
    if len(seen) > MAX_SIGN_IN_HOSTS:
        raise Invalid(f"At most {MAX_SIGN_IN_HOSTS} sign-in hosts")
    return list(seen)


def _names_in(config: Any) -> list[str]:
    """The sign-in hosts a stored login names, as names. A stored entry that
    is not a name is skipped: it is refused where it would be used."""
    out: list[str] = []
    for value in (config or {}).get("sign_in_hosts") or []:
        name = str(value).strip().lower().partition(":")[0].rstrip(".")
        if name and name not in out:
            out.append(name)
    return out


def login_hosts(target: Target) -> list[str]:
    """Every host beside the target's own that a login of ``target`` signs
    in at: its own login's, and those of its further accounts."""
    names = _names_in(getattr(target, "auth_config", None))
    session = object_session(target)
    if session is not None:
        for config in session.scalars(
            select(TargetIdentity.auth_config).where(TargetIdentity.target_id == target.id)
        ):
            names += [n for n in _names_in(config) if n not in names]
    return names


def sign_in_hosts_of(db: Session, project: Project) -> list[str]:
    """The sign-in hosts of every login the project's targets have: what an
    activation records, beside the targets themselves."""
    names: list[str] = []
    for target in db.scalars(select(Target).where(Target.project_id == project.id)):
        names += [n for n in login_hosts(target) if n not in names]
    return sorted(names)[:MAX_SIGN_IN_HOSTS]


def login_beyond(project: Project, config: Any) -> list[str]:
    """The sign-in hosts of a login about to be saved that the project's
    authorization in force does not name. A draft has no record yet, and the
    sample project signs in nowhere else."""
    record = project.authorization
    if record is None or project.is_sample:
        return []
    named = set(record.sign_in_hosts or [])
    return [n for n in _names_in(config) if n not in named]


def hosts(values: list[str] | None) -> list[str]:
    """A list of hosts as a record keeps it: one spelling each, no repeats."""
    seen: dict[str, None] = {}
    for value in values or []:
        seen.setdefault(_host_entry(value))
    if len(seen) > MAX_OUT_OF_SCOPE:
        raise Invalid(f"At most {MAX_OUT_OF_SCOPE} hosts")
    return list(seen)


def hours(value: dict[str, Any] | None) -> dict[str, Any] | None:
    """The hours of the day as a record keeps them, or ``None`` for any hour."""
    if not value:
        return None
    start, end = str(value.get("from") or ""), str(value.get("to") or "")
    if not _CLOCK.match(start) or not _CLOCK.match(end):
        raise Invalid("Write the hours as 22:00 and 05:00")
    if start == end:
        raise Invalid("The hours of the day must start and end at different times")
    days = value.get("days")
    if days in (None, []):
        days = [1, 2, 3, 4, 5, 6, 7]
    if not isinstance(days, list) or any(
        not isinstance(d, int) or isinstance(d, bool) or not 1 <= d <= 7 for d in days
    ):
        raise Invalid("Days are numbers from 1 (Monday) to 7 (Sunday)")
    return {"from": start, "to": end, "days": sorted(set(days))}


# ── what the gate asks ───────────────────────────────────────────────────────


def _zone(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name or "UTC")
    except (ZoneInfoNotFoundError, ValueError):
        return ZoneInfo("UTC")


def _clock(text: str) -> time:
    hour, minute = text.split(":")
    return time(int(hour), int(minute))


def within_hours(daily: dict[str, Any] | None, zone: str, now: datetime) -> bool:
    """Whether ``now`` is inside the hours of the day ``daily`` allows. A
    period that runs past midnight ("22:00" to "05:00") belongs to the day it
    starts on: Friday's ends on Saturday morning."""
    if not daily:
        return True
    local = now.astimezone(_zone(zone))
    start, end = _clock(str(daily["from"])), _clock(str(daily["to"]))
    days = set(daily.get("days") or range(1, 8))
    at = local.time().replace(second=0, microsecond=0)
    today, yesterday = local.isoweekday(), (local - timedelta(days=1)).isoweekday()
    if start < end:
        return today in days and start <= at < end
    return (today in days and at >= start) or (yesterday in days and at < end)


def hours_text(daily: dict[str, Any], zone: str) -> str:
    names = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
    days = daily.get("days") or list(range(1, 8))
    on = "" if len(days) == 7 else " on " + ", ".join(names[d - 1] for d in days)
    return f"{daily['from']} to {daily['to']} {zone}{on}"


def host_denied(out_of_scope: list[str] | None, host: str) -> str | None:
    """The entry of ``out_of_scope`` that ``host`` falls under, or ``None``.
    A name matches itself, and every name under a ``*.`` entry; an address
    matches itself and any network it is in."""
    name = host.strip().lower().rstrip(".").strip("[]")
    if not name:
        return None
    try:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(name)
    except ValueError:
        address = None
    for entry in out_of_scope or []:
        if address is not None:
            try:
                if address in ipaddress.ip_network(entry, strict=False):
                    return entry
            except ValueError:
                continue
        elif entry.startswith("*."):
            if name.endswith(entry[1:]):
                return entry
        elif name == entry:
            return entry
    return None


def networks_denied(out_of_scope: list[str] | None, network: str) -> str | None:
    """For a target that is a network range: the entry of ``out_of_scope``
    that covers the whole range, or ``None``. (A part of the range that is
    out of scope is held back address by address, by the transport.)"""
    try:
        wanted = ipaddress.ip_network(network, strict=False)
    except ValueError:
        return None
    for entry in out_of_scope or []:
        try:
            held = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if held.version == wanted.version and wanted.subnet_of(held):  # type: ignore[arg-type]
            return entry
    return None


def _v(record: Authorization) -> str:
    return f"version {record.version}"


def exceeded(project: Project, record: Authorization) -> list[str]:
    """Where the project's own settings go beyond what ``record`` permits.
    Empty on a project changed only through the API, which refuses such a
    change: the gate asks all the same, so that no other path counts."""
    reasons: list[str] = []
    if project.window_start < record.window_start:
        reasons.append(f"The project's window opens before its authorization ({_v(record)}) does")
    if project.window_end > record.window_end:
        reasons.append(f"The project's window closes after its authorization ({_v(record)}) does")
    for technique, switch in TECHNIQUES.items():
        if getattr(project, switch) and not (record.techniques or {}).get(technique):
            reasons.append(
                f"The project allows {LABELS[technique]}, which its authorization "
                f"({_v(record)}) does not cover"
            )
    if project.roe_document_id != record.document_id:
        reasons.append(
            f"The Rules of Engagement on file are not the document its authorization "
            f"({_v(record)}) was recorded with"
        )
    elif record.document is not None and record.document.sha256 != record.document_sha256:
        reasons.append(
            f"The document of the project's authorization ({_v(record)}) is not the one that "
            "was recorded: its hash differs"
        )
    return reasons


def target_reasons(record: Authorization, target: Target) -> list[str]:
    """Why ``record`` does not let ``target`` be tested ([] = it does)."""
    listed = next(
        (s for s in record.scope or [] if str(s.get("target_id")) == str(target.id)), None
    )
    if listed is None:
        return [
            f"This target is not in the scope of the project's authorization ({_v(record)}): "
            + AMEND
            + " to add it"
        ]
    reasons: list[str] = []
    if (listed.get("hostname") or "") != (target.hostname or "") or (
        listed.get("base_url") or ""
    ) != (target.base_url or ""):
        reasons.append(
            f"This target's address is not the one in the project's authorization "
            f"({_v(record)}), which names {listed.get('base_url') or listed.get('hostname')}"
        )
    denied = host_denied(record.out_of_scope, target.hostname or "") or networks_denied(
        record.out_of_scope, target.base_url or ""
    )
    if denied:
        reasons.append(
            f"This target is out of scope by the project's authorization ({_v(record)}): {denied}"
        )
    named = set(record.sign_in_hosts or [])
    unnamed = [h for h in login_hosts(target) if h not in named]
    if unnamed:
        reasons.append(
            f"A login of this target signs in at {', '.join(unnamed[:5])}, which the project's "
            f"authorization ({_v(record)}) does not name as a sign-in host: "
            + AMEND
            + " to add it, or take it out of the login"
        )
    return reasons


def gate_reasons(project: Project, target: Target, now: datetime) -> list[str]:
    """Everything the authorization record has to say about testing
    ``target`` now. The sample project has no client and no record
    (app/practice.py holds it to the practice target)."""
    if project.is_sample:
        return []
    record = project.authorization
    if record is None:
        return [NO_RECORD]
    reasons = exceeded(project, record) + target_reasons(record, target)
    if now < record.window_start or now >= record.window_end:
        reasons.append(f"Outside the window of the project's authorization ({_v(record)})")
    elif not within_hours(record.daily_hours, record.timezone, now):
        reasons.append(
            "Outside the hours of the day the project's authorization allows ("
            + hours_text(record.daily_hours or {}, record.timezone)
            + ")"
        )
    return reasons


def stored_document_intact(db: Session, record: Authorization) -> bool:
    """Whether the bytes of the record's document still have the hash the
    record was made with; asked when a scan is approved and when it starts.
    The document is stored encrypted (app/atrest.py), so the database cannot
    hash it: it is read and hashed here, 15 MiB at most (app/documents.py)."""
    if record.document_id is None:
        return False
    data = db.scalar(select(Document.data).where(Document.id == record.document_id))
    return data is not None and hashlib.sha256(data).hexdigest() == record.document_sha256


TAMPERED = (
    "The signed document of the project's authorization is not the file that was recorded: "
    "its stored bytes no longer have the recorded hash"
)


# ── making a version ─────────────────────────────────────────────────────────


def scope_of(db: Session, project: Project, only: set[uuid.UUID] | None = None) -> list[dict]:
    """The project's targets as a record lists them, by value."""
    rows = db.scalars(
        select(Target).where(Target.project_id == project.id).order_by(Target.created_at, Target.id)
    ).all()
    return [
        {
            "target_id": str(t.id),
            "type": t.type.value if hasattr(t.type, "value") else str(t.type),
            "hostname": t.hostname or "",
            "base_url": t.base_url or "",
        }
        for t in rows
        if only is None or t.id in only
    ]


def techniques_of(project: Project) -> dict[str, bool]:
    return {name: bool(getattr(project, switch)) for name, switch in TECHNIQUES.items()}


def _name(user: User | None) -> str:
    return (user.name or user.email) if user is not None else ""


def issue(
    db: Session,
    project: Project,
    actor: User | None,
    *,
    origin: str,
    document: Document,
    terms: Terms,
    scope: list[dict] | None = None,
    window: tuple[datetime, datetime] | None = None,
) -> Authorization:
    """Record the next version of ``project``'s authorization and put it in
    force. What ``terms`` leaves unsaid stays as the version before had it;
    the first version takes the project's own fields. The caller has checked
    who may do this, writes the audit entry and commits."""
    before = project.authorization
    held = dict(before.techniques or {}) if before is not None else techniques_of(project)
    for name, allowed in terms.techniques.items():
        if name not in TECHNIQUES:
            raise Invalid(f"Not a technique: {name[:40]}")
        held[name] = bool(allowed)
    start, end = window or (
        (before.window_start, before.window_end)
        if before is not None
        else (project.window_start, project.window_end)
    )
    if end <= start:
        raise Invalid("The window must end after it starts")

    def kept(given: Any, attr: str, default: Any) -> Any:
        if given is not None:
            return given
        return getattr(before, attr) if before is not None else default

    daily = None if terms.clear_daily_hours else kept(hours(terms.daily_hours), "daily_hours", None)
    ceiling = None if terms.clear_rate_ceiling else kept(terms.rate_ceiling, "rate_ceiling", None)
    if ceiling is not None and ceiling < 1:
        raise Invalid("The rate ceiling is at least one request a second")
    last = db.scalar(
        select(func.max(Authorization.version)).where(Authorization.project_id == project.id)
    )
    record = Authorization(
        id=uuid.uuid4(),
        project_id=project.id,
        version=(last or 0) + 1,
        origin=origin,
        project_name=project.name,
        organization_name=project.organization.name if project.organization else "",
        approver_name=(kept(terms.approver_name, "approver_name", project.roe_signed_by) or "")[
            :200
        ].strip(),
        approver_title=(kept(terms.approver_title, "approver_title", "") or "")[:200].strip(),
        approver_organization=(
            kept(terms.approver_organization, "approver_organization", "") or ""
        )[:200].strip(),
        approver_contact=(kept(terms.approver_contact, "approver_contact", "") or "")[:200].strip(),
        signed_on=terms.signed_on
        or (project.roe_signed_on if before is None else before.signed_on),
        window_start=start,
        window_end=end,
        timezone=project.timezone,
        daily_hours=daily,
        scope=scope if scope is not None else scope_of(db, project),
        out_of_scope=kept(
            None if terms.out_of_scope is None else hosts(terms.out_of_scope), "out_of_scope", []
        ),
        # Named by whoever records the version; an activation that names
        # none records the ones the targets' logins have at that moment.
        sign_in_hosts=kept(
            None if terms.sign_in_hosts is None else sign_in_names(terms.sign_in_hosts),
            "sign_in_hosts",
            sign_in_hosts_of(db, project),
        ),
        techniques=held,
        rate_ceiling=ceiling,
        emergency_contact=(kept(terms.emergency_contact, "emergency_contact", "") or "")[
            :400
        ].strip(),
        data_handling=(kept(terms.data_handling, "data_handling", "") or "").strip(),
        document_id=document.id,
        document_sha256=document.sha256,
        document_filename=document.filename,
        note=terms.note.strip(),
        created_by=actor.id if actor is not None else None,
        created_by_name=_name(actor),
    )
    db.add(record)
    db.flush()
    project.authorization_id = record.id
    project.authorization = record
    project.roe_document_id = document.id
    return record


def beyond(project: Project, changes: dict[str, Any]) -> list[str]:
    """Of the ``changes`` somebody asks of an active project's fields, the
    ones its authorization does not cover, in words. Empty: the change stays
    inside what was permitted, and is the team's to make."""
    record = project.authorization
    if record is None:
        return []
    out: list[str] = []
    start = changes.get("window_start", project.window_start)
    end = changes.get("window_end", project.window_end)
    if start < record.window_start or end > record.window_end:
        out.append(
            f"a window outside {record.window_start:%Y-%m-%d %H:%M} to "
            f"{record.window_end:%Y-%m-%d %H:%M} UTC"
        )
    for technique, switch in TECHNIQUES.items():
        if changes.get(switch) is True and not (record.techniques or {}).get(technique):
            out.append(LABELS[technique])
    return out
