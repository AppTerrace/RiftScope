"""Retention periods per class of data, and the sweep that removes what is
past its period (matrix row E7a; roadmap package P0-13).

UU PDP (Law 27/2022) Pasal 44(1)(a): personal data is destroyed where "telah
habis masa retensinya dan berketerangan dimusnahkan berdasarkan jadwal
retensi arsip". The schedule is the operator's; these tests show that the
product acts on the one it is given, and on nothing else."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app import retention, sweeps, system_check
from app.ai.types import AgentKind
from app.enums import (
    Confidence,
    ProjectStatus,
    ReportFormat,
    ReportKind,
    ReportLang,
    ScanEngine,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    Severity,
)
from app.models import (
    AiConversation,
    AiDecision,
    AiMessage,
    AiProposal,
    AiStep,
    AuditLog,
    Authorization,
    Finding,
    FindingAttachment,
    FindingExchange,
    FindingScreenshot,
    Project,
    Report,
    RetentionSettingsRow,
    Scan,
    Target,
    User,
)
from app.rbac import Role
from tests.test_api_tokens import _bearer
from tests.test_step_up import _aged, _asked

NOW = datetime.now(UTC)
# A sweep run "then" finds every period in force: past the day of grace.
LATER = NOW + timedelta(days=2)


def _count(db, model, *where) -> int:
    return int(db.scalar(select(func.count()).select_from(model).where(*where)) or 0)


def _held(db, project: Project) -> dict[str, int]:
    """What a project holds of each kind the sweep removes."""
    findings = select(Finding.id).where(Finding.project_id == project.id)
    return {
        "findings": _count(db, Finding, Finding.project_id == project.id),
        "exchanges": _count(db, FindingExchange, FindingExchange.finding_id.in_(findings)),
        "screenshots": _count(db, FindingScreenshot, FindingScreenshot.finding_id.in_(findings)),
        "attachments": _count(db, FindingAttachment, FindingAttachment.finding_id.in_(findings)),
        "reports": _count(db, Report, Report.project_id == project.id),
    }


FULL = {"findings": 1, "exchanges": 1, "screenshots": 1, "attachments": 1, "reports": 1}


@pytest.fixture
def filled(db, make_project, make_target):
    """A project with one of everything the sweep removes. ``closed``: how
    many days ago it was closed (None: it is open)."""

    def _make(closed: int | None, name: str = "") -> Project:
        project = make_project(status=ProjectStatus.ACTIVE)
        project.name = name or f"Assessment {uuid.uuid4().hex[:6]}"
        target = make_target(project=project, ready=True)
        user = db.query(User).first()
        scan = Scan(
            project_id=project.id,
            target_id=target.id,
            requested_by=user.id,
            status=ScanStatus.COMPLETED,
            profile=ScanProfile.FULL,
            intensity=ScanIntensity.ACTIVE,
            test_classes=[],
            plan={},
            engines={},
        )
        db.add(scan)
        db.flush()
        finding = Finding(
            project_id=project.id,
            target_id=target.id,
            fingerprint="fp-" + uuid.uuid4().hex[:10],
            title="SQL injection in the login form",
            description="User input reaches the SQL query.",
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            engine=ScanEngine.BASELINE,
            cwe="CWE-89",
            owasp_category="A03:2021",
            endpoint="/login",
            param="username",
            evidence="",
            test_class="input_reflection",
        )
        db.add(finding)
        db.flush()
        file = b"%PDF-1.7 a note"
        db.add_all(
            [
                FindingExchange(
                    finding_id=finding.id,
                    scan_id=scan.id,
                    position=0,
                    role="proof",
                    method="GET",
                    url="https://api.example.test/login?u=1'",
                    status=500,
                    elapsed_ms=41,
                ),
                FindingScreenshot(
                    finding_id=finding.id, content_type="image/png", size=4, data=b"\x89PNG"
                ),
                FindingAttachment(
                    finding_id=finding.id,
                    filename="note.pdf",
                    content_type="application/pdf",
                    size=len(file),
                    sha256=hashlib.sha256(file).hexdigest(),
                    data=file,
                    uploaded_by=user.id,
                ),
                Report(
                    project_id=project.id,
                    kind=ReportKind.TECHNICAL,
                    format=ReportFormat.PDF,
                    lang=ReportLang.EN,
                    filename="report.pdf",
                    content_type="application/pdf",
                    size=len(file),
                    data=file,
                    generated_by=user.id,
                ),
            ]
        )
        if closed is not None:
            project.status = ProjectStatus.CLOSED
            project.closed_at = NOW - timedelta(days=closed)
        db.commit()
        return project

    return _make


def _set(db, make_user, **days) -> User:
    admin = db.scalar(select(User).where(User.role == Role.ADMIN)) or make_user(
        Role.ADMIN, email="keeper@example.test"
    )
    retention.set_periods(db, admin, {kind: days.get(kind, 0) for kind in retention.CLASSES})
    db.commit()
    return admin


def _sweeps(db) -> list[AuditLog]:
    return list(
        db.scalars(
            select(AuditLog).where(AuditLog.action == "retention.sweep").order_by(AuditLog.id)
        )
    )


def test_an_installation_starts_with_no_period_and_removes_nothing(db, filled) -> None:
    old = filled(closed=4000)
    assert db.get(RetentionSettingsRow, 1) is None
    held = retention.periods(db)
    assert [held.days(kind) for kind in retention.CLASSES] == [0, 0, 0, 0] and not held.any
    assert retention.sweep(db, LATER) == {}
    assert sweeps.JOBS["retention"](db) == {}
    assert _held(db, old) == FULL and _sweeps(db) == []


def test_a_period_is_not_acted_on_for_a_day_after_it_was_set(db, filled, make_user) -> None:
    old = filled(closed=400)
    _set(db, make_user, proof=30, report=30, finding=30, ai_log=30)
    assert retention.sweep(db) == {"waiting": 1}
    assert retention.sweep(db, NOW + timedelta(hours=23)) == {"waiting": 1}
    assert _held(db, old) == FULL and _sweeps(db) == []
    # Changing it again starts the day again.
    row = db.get(RetentionSettingsRow, 1)
    row.updated_at = NOW - timedelta(hours=30)
    db.commit()
    _set(db, make_user, proof=30)
    assert retention.sweep(db) == {"waiting": 1}
    assert _held(db, old) == FULL
    # A day later it is.
    assert retention.sweep(db, LATER)[retention.PROOF] == 3
    assert _held(db, old) == {**FULL, "exchanges": 0, "screenshots": 0, "attachments": 0}


def test_proof_goes_after_its_period_and_the_finding_stays(db, filled, make_user) -> None:
    old, recent, still_open = filled(closed=100), filled(closed=10), filled(closed=None)
    _set(db, make_user, proof=90)
    assert retention.sweep(db, LATER) == {retention.PROOF: 3}
    assert _held(db, old) == {**FULL, "exchanges": 0, "screenshots": 0, "attachments": 0}
    assert _held(db, recent) == FULL and _held(db, still_open) == FULL

    (entry,) = _sweeps(db)
    assert entry.project_id == old.id and entry.entity_id == str(old.id)
    assert (entry.actor_id, entry.actor_email, entry.actor_pseudonym) == (None, "", "")
    assert entry.details == {
        "class": "proof",
        "days": 90,
        "removed": {"exchanges": 1, "screenshots": 1, "attachments": 1},
    }
    # A second pass finds nothing and writes nothing.
    assert retention.sweep(db, LATER) == {retention.PROOF: 0}
    assert len(_sweeps(db)) == 1


def test_reports_go_after_their_period(db, filled, make_user) -> None:
    old, recent, still_open = filled(closed=400), filled(closed=300), filled(closed=None)
    _set(db, make_user, report=365)
    assert retention.sweep(db, LATER) == {retention.REPORT: 1}
    assert _held(db, old) == {**FULL, "reports": 0}
    assert _held(db, recent) == FULL and _held(db, still_open) == FULL
    (entry,) = _sweeps(db)
    assert entry.project_id == old.id
    assert entry.details == {"class": "report", "days": 365, "removed": {"reports": 1}}


def test_findings_go_with_their_proof_and_the_project_s_record_stays(db, filled, make_user) -> None:
    old, recent, still_open = filled(closed=800), filled(closed=700), filled(closed=None)
    versions = _count(db, Authorization, Authorization.project_id == old.id)
    assert versions >= 1
    _set(db, make_user, finding=730)
    assert retention.sweep(db, LATER) == {retention.FINDING: 1}
    assert _held(db, old) == {**dict.fromkeys(FULL, 0), "reports": 1}
    assert _held(db, recent) == FULL and _held(db, still_open) == FULL
    # What says the testing happened, and was permitted, is not the sweep's.
    assert db.get(Project, old.id) is not None
    assert _count(db, Target, Target.project_id == old.id) == 1
    assert _count(db, Scan, Scan.project_id == old.id) == 1
    assert _count(db, Authorization, Authorization.project_id == old.id) == versions
    (entry,) = _sweeps(db)
    assert entry.details == {"class": "finding", "days": 730, "removed": {"findings": 1}}


def test_a_project_counts_from_the_day_it_was_closed_not_from_its_age(
    db, filled, make_user
) -> None:
    reopened = filled(closed=500)
    # Reopened: an open project loses nothing, however long ago it was closed.
    reopened.status = ProjectStatus.ACTIVE
    db.commit()
    _set(db, make_user, proof=30, report=30, finding=30)
    assert sum(retention.sweep(db, LATER).values()) == 0
    assert _held(db, reopened) == FULL


def _ai_log(db, project: Project, user: User, days_old: int) -> None:
    scan = db.scalars(select(Scan).where(Scan.project_id == project.id)).first()
    at = NOW - timedelta(days=days_old)
    conversation = AiConversation(
        project_id=project.id, user_id=user.id, title="What is open?", created_at=at, updated_at=at
    )
    db.add_all(
        [
            AiDecision(
                scan_id=scan.id,
                project_id=project.id,
                family="injection",
                tier="active",
                by="model",
                created_at=at,
            ),
            AiStep(scan_id=scan.id, project_id=project.id, created_at=at),
            conversation,
            # A proposal a model answered: what it was sent and what it said.
            AiProposal(
                agent=AgentKind.TRIAGE,
                subject_type="finding",
                subject_id=uuid.uuid4(),
                project_id=project.id,
                mode="self_hosted",
                model="m",
                prompt="what the model was sent",
                answer='{"severity": "low"}',
                prompt_sha256="ab" * 32,
                prompt_version="1@0123456789ab",
                created_by=user.id,
                created_at=at,
            ),
        ]
    )
    db.flush()
    db.add_all(
        [
            AiMessage(conversation_id=conversation.id, position=0, role="user", text="What?"),
            AiMessage(conversation_id=conversation.id, position=1, role="assistant", text="This."),
        ]
    )
    db.commit()
    # ``onupdate`` moved it to now when the messages were added.
    db.execute(
        AiConversation.__table__.update()
        .where(AiConversation.id == conversation.id)
        .values(updated_at=at)
    )
    db.commit()


def test_ai_logs_go_by_their_own_age_in_open_projects_too(db, filled, make_user) -> None:
    project = filled(closed=None)
    user = db.query(User).first()
    _ai_log(db, project, user, days_old=200)
    _ai_log(db, project, user, days_old=20)
    _set(db, make_user, ai_log=180)
    assert retention.due(db, now=LATER)[retention.AI_LOG] == {
        "decisions": 1,
        "steps": 1,
        "conversations": 1,
        "proposal_exchanges": 1,
    }
    assert retention.sweep(db, LATER) == {retention.AI_LOG: 6}
    assert _count(db, AiDecision) == 1 and _count(db, AiStep) == 1
    # A proposal stays, as the record of a decision it is. What the model was
    # sent for the old one and what it answered are gone; their digest and
    # the prompt's version are not.
    old, new = db.scalars(select(AiProposal).order_by(AiProposal.created_at)).all()
    assert (old.prompt, old.answer) == ("", "")
    assert (old.prompt_sha256, old.prompt_version) == ("ab" * 32, "1@0123456789ab")
    assert new.prompt == "what the model was sent" and new.answer
    assert _count(db, AiConversation) == 1 and _count(db, AiMessage) == 2
    assert _held(db, project) == FULL
    (entry,) = _sweeps(db)
    assert entry.project_id is None and entry.entity_type == "system"
    assert entry.details == {
        "class": "ai_log",
        "days": 180,
        "removed": {
            "decisions": 1,
            "steps": 1,
            "proposal_exchanges": 1,
            "messages": 2,
            "conversations": 1,
        },
    }
    # Nothing more to remove: no entry for a pass that removed nothing.
    assert retention.sweep(db, LATER) == {retention.AI_LOG: 0}
    assert len(_sweeps(db)) == 1


def test_a_first_run_on_an_old_installation_ends_over_several_passes(
    db, filled, make_user, monkeypatch
) -> None:
    for _ in range(3):
        filled(closed=100)
    monkeypatch.setattr(retention, "_PROJECTS_PER_PASS", 2)
    _set(db, make_user, report=30)
    assert retention.sweep(db, LATER) == {retention.REPORT: 2}
    assert retention.sweep(db, LATER) == {retention.REPORT: 1}
    assert _count(db, Report) == 0 and len(_sweeps(db)) == 3


# ── The routes ───────────────────────────────────────────────────────────────


BODY = {"proof": 90, "report": 365, "finding": 730, "ai_log": 180}


def test_an_administrator_reads_and_sets_the_periods(client, db, make_user, login, filled) -> None:
    filled(closed=100)
    admin = make_user(Role.ADMIN)
    login(admin)
    first = client.get("/api/system/retention").json()
    assert first == {
        "proof": 0,
        "report": 0,
        "finding": 0,
        "ai_log": 0,
        "updated_at": None,
        "in_force_at": None,
        "request_log_days": first["request_log_days"],
        "due": {},
    }
    done = client.put("/api/system/retention", json=BODY)
    assert done.status_code == 200, done.text
    body = done.json()
    assert {kind: body[kind] for kind in BODY} == BODY
    in_force = datetime.fromisoformat(body["in_force_at"])
    assert in_force - datetime.fromisoformat(body["updated_at"]) == retention.GRACE
    # What is past its period is shown before the day is over, and not touched.
    assert body["due"] == {
        "proof": {"exchanges": 1, "screenshots": 1, "attachments": 1},
        "report": {"reports": 0},
        "finding": {"findings": 0},
        "ai_log": {
            "decisions": 0,
            "steps": 0,
            "conversations": 0,
            "proposal_exchanges": 0,
        },
    }
    assert _count(db, FindingExchange) == 1

    entry = db.scalars(select(AuditLog).where(AuditLog.action == "retention.set")).one()
    assert entry.actor_id == admin.id
    assert entry.details["from"] == dict.fromkeys(BODY, 0) and entry.details["to"] == BODY
    assert datetime.fromisoformat(entry.details["in_force_at"]) == in_force


def test_a_number_is_seen_for_what_it_does_before_it_is_saved(
    client, db, make_user, login, filled
) -> None:
    filled(closed=100)
    login(make_user(Role.ADMIN))
    seen = client.get("/api/system/retention/preview", params={"report": 30, "finding": 365})
    assert seen.status_code == 200
    assert seen.json() == {"report": {"reports": 1}, "finding": {"findings": 0}}
    assert db.get(RetentionSettingsRow, 1) is None and _count(db, Report) == 1


@pytest.mark.parametrize(
    "body",
    [
        {**BODY, "proof": -1},
        {**BODY, "report": retention.MAX_DAYS + 1},
        {"proof": 1, "report": 1, "finding": 1},
        {**BODY, "ai_log": "soon"},
    ],
)
def test_a_period_that_is_no_number_of_days_is_refused(client, db, make_user, login, body) -> None:
    login(make_user(Role.ADMIN))
    assert client.put("/api/system/retention", json=body).status_code == 422
    assert db.get(RetentionSettingsRow, 1) is None


@pytest.mark.parametrize("role", [Role.LEAD, Role.TESTER, Role.DEVELOPER, Role.CLIENT_VIEWER])
def test_the_periods_are_the_administrator_s(client, db, make_user, login, role) -> None:
    login(make_user(role))
    assert client.get("/api/system/retention").status_code == 403
    assert client.get("/api/system/retention/preview").status_code == 403
    assert client.put("/api/system/retention", json=BODY).status_code == 403
    assert db.get(RetentionSettingsRow, 1) is None


def test_setting_a_period_takes_a_person_who_signed_in_just_now(
    client, db, make_user, login
) -> None:
    admin = make_user(Role.ADMIN)
    login(admin)
    made = client.post("/api/tokens", json={"name": "ci"})
    assert made.status_code == 201, made.text
    with_token = _bearer(made.json()["token"])
    assert with_token.get("/api/system/retention").status_code == 200
    assert with_token.put("/api/system/retention", json=BODY).status_code == 403
    _aged(client, admin, 400)
    _asked(client.put("/api/system/retention", json=BODY), "password")
    assert db.get(RetentionSettingsRow, 1) is None


# ── What the system check says of it ─────────────────────────────────────────


def test_the_system_check_says_when_nothing_is_ever_removed(db, filled, make_user) -> None:
    filled(closed=100)
    row = system_check._retention(db)
    assert row.state == system_check.WARNING and "No retention period is set" in row.says
    _set(db, make_user, proof=90)
    row = system_check._retention(db)
    assert row.state == system_check.OK
    assert "proof 90 day(s)" in row.says and "reports kept" in row.says
    assert "3 record(s) are past their period" in row.says
    assert "are acted on from" in row.says
