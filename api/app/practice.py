"""The sample project: a first scan before the paperwork.

A new install shows nothing until a project has a signed RoE and a target
whose ownership is proved. That is right for a client's system and a long
way to a first result. The sample project is the one thing that goes
without: a project the system makes around the *practice target*, an
application that is vulnerable on purpose and comes with the install
(``RS_PRACTICE_TARGET_URL``; the ``practice`` service of compose.yaml).

What keeps this from being a way round the gate:

- It exists only where the install is configured with a practice target, and
  that address must be inside the install: a name without a dot (a service of
  the install's own network) or a loopback or private address. A public name
  or address is not taken.
- Nothing in a request makes a project the sample: ``is_sample`` is set here
  and nowhere else, and there is at most one (a unique index).
- The sample project holds one target, the practice target. No target can be
  added to it, the project cannot be edited, and it takes no RoE, so it can
  never be granted destructive testing.
- The gate (app/gate.py) opens for it only while its target's address is the
  configured one, and a target verified as ``practice`` is refused anywhere
  else. Change or clear the setting and nothing of the sample runs.
- It is no client's: it is left out of the license's counts and no report is
  generated from it.
"""

import ipaddress
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit, verification
from app.config import get_settings
from app.enums import (
    ProjectStatus,
    TargetStatus,
    TargetType,
    VerificationMethod,
    VerificationStatus,
)
from app.models import Organization, Project, Target, User
from app.scanning.policy import ip_category
from app.urls import InvalidTargetUrl, normalize_base_url, same_target_url

ORGANIZATION_NAME = "Practice (sample)"
PROJECT_NAME = "Sample project"
TARGET_LABEL = "Practice target"
# How long the sample's window stays open from the moment it is made.
WINDOW_DAYS = 30

NOT_THE_PRACTICE_TARGET = "The sample project scans only this install's practice target"
SAMPLE_ONLY = "A practice target is scanned only in the sample project"
NOT_CONFIGURED = "This install has no practice target"

# What a sample project refuses, wherever it is asked.
NO_CHANGES = "The sample project cannot be changed; remove it when you are done with it"
NO_TARGETS = "The sample project has one target, the practice target; add yours to a project"
NO_REPORTS = "The sample project is for practice: no report is generated from it"


def _inside_the_install(hostname: str) -> bool:
    """Whether an address can only be this install's own: a name without a dot
    (a service of its network), or a loopback or private address."""
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return "." not in hostname.rstrip(".")
    return ip_category(hostname) in ("loopback", "private")


def address() -> tuple[str, str] | None:
    """(base URL, host) of the practice target this install is configured
    with; None where it has none, or where what is configured is not an
    address inside the install."""
    raw = get_settings().practice_target_url.strip()
    if not raw:
        return None
    try:
        base_url, hostname = normalize_base_url(raw)
    except InvalidTargetUrl:
        return None
    return (base_url, hostname) if _inside_the_install(hostname) else None


def problem() -> str | None:
    """Why the configured practice target is not used, for whoever set it;
    None where none is configured or it is fine."""
    raw = get_settings().practice_target_url.strip()
    if not raw or address() is not None:
        return None
    return (
        "RS_PRACTICE_TARGET_URL is not an address inside this install "
        "(a service name without a dot, or a loopback or private address)"
    )


def is_practice_target(target: Target) -> bool:
    """Whether a target is the practice target, at the address configured now."""
    configured = address()
    return (
        configured is not None
        and target.type == TargetType.WEB_APP
        and same_target_url(target.base_url) == configured[0]
    )


def gate_reasons(target: Target) -> list[str]:
    """What the gate adds for the sample project and the practice target. A
    target verified as the practice target is nothing anywhere else; the
    sample project acts on nothing but that target, at the configured address."""
    eng = target.project
    sample = eng is not None and eng.is_sample
    practice = target.verification_method == VerificationMethod.PRACTICE
    if practice and not sample:
        return [SAMPLE_ONLY]
    if not sample:
        return []
    if address() is None:
        return [NOT_CONFIGURED]
    if not practice or not is_practice_target(target):
        return [NOT_THE_PRACTICE_TARGET]
    return []


def find(db: Session) -> Project | None:
    return db.scalars(select(Project).where(Project.is_sample.is_(True))).first()


class NoPracticeTarget(Exception):
    """The install has no practice target to make a sample project around."""


class SampleExists(Exception):
    def __init__(self, project: Project) -> None:
        self.project = project
        super().__init__("The sample project already exists")


def create(db: Session, actor: User, ip: str = "") -> tuple[Project, Target]:
    """Make the sample project and its one target, ready to scan. The caller
    commits. Raises NoPracticeTarget or SampleExists."""
    configured = address()
    if configured is None:
        raise NoPracticeTarget
    existing = find(db)
    if existing is not None:
        raise SampleExists(existing)
    base_url, hostname = configured
    now = datetime.now(UTC)

    org = db.scalars(select(Organization).where(Organization.is_sample.is_(True))).first()
    if org is None:
        org = Organization(
            name=_free_name(db),
            notes="Made with the sample project. It is no client and is not counted.",
            is_sample=True,
        )
        db.add(org)
        db.flush()

    project = Project(
        organization_id=org.id,
        name=PROJECT_NAME,
        description=(
            "A practice target that comes with this install: an application that is "
            "vulnerable on purpose. Scan it to see how a scan, its findings and their "
            "triage look. Nothing here is a client's, and no report is made from it."
        ),
        status=ProjectStatus.ACTIVE,
        window_start=now,
        window_end=now + timedelta(days=WINDOW_DAYS),
        # The practice target answers at an address inside the install.
        allow_private_ips=True,
        is_sample=True,
        created_by=actor.id,
    )
    db.add(project)
    db.flush()

    target = Target(
        project_id=project.id,
        type=TargetType.WEB_APP,
        label=TARGET_LABEL,
        base_url=base_url,
        hostname=hostname,
        verification_token=verification.new_token(),
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.PRACTICE,
        verified_at=now,
        verified_by=actor.id,
        status=TargetStatus.READY,
        created_by=actor.id,
    )
    db.add(target)
    db.flush()

    audit.record(
        db,
        actor=actor,
        action="sample.create",
        entity_type="project",
        entity_id=project.id,
        project_id=project.id,
        target_id=target.id,
        ip=ip,
        details={
            "name": project.name,
            "practice_target": base_url,
            "note": "no RoE and no ownership proof: the practice target of this install",
        },
    )
    return project, target


def _free_name(db: Session) -> str:
    """The sample organization's name; told apart where a real one has it."""
    taken = set(db.scalars(select(Organization.name)))
    if ORGANIZATION_NAME not in taken:
        return ORGANIZATION_NAME
    return f"{ORGANIZATION_NAME} {uuid.uuid4().hex[:6]}"
