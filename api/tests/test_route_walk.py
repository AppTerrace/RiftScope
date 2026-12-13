"""Every read route, walked as someone who may not see a project.

Roadmap P0-12, matrix rows E1a and V8 (ASVS 5.0.0 V8.2.2: "data-specific
access is restricted to consumers with explicit permissions to specific data
items"). The audit read the handlers one by one; this asks the running
application instead, for every GET route it has:

  - a route whose address names something of the project (the project, a
    target, a finding, a scan, a report...) must not answer an outsider with
    anything but a refusal;
  - no route at all, a list least of all, may put the project's name, its
    target's address, its finding's title or one of its identifiers in what
    it answers an outsider.

Walked twice: for a project that is restricted, as a Lead who is not one of
its members; and for another client's project, as a Developer pinned to a
different organization. Beside the outsider walks someone who may see the
project, so that a refusal is shown to be about who asks, not about an
address that leads nowhere.

What the walk does not show is written down as two lists the test holds:
the routes it could not fill an address for, and the routes where the one
who may see the project was not answered 200 either. A new route lands in
neither, so it is walked or the test fails.
"""

from __future__ import annotations

import re
import uuid

import pytest
from sqlalchemy import func, select
from starlette.testclient import TestClient

from app import audit
from app.ai.types import AgentKind
from app.main import create_app
from app.models import (
    AiConversation,
    AiProposal,
    ApkAnalysis,
    DesignDocument,
    DesignItem,
    Finding,
    FindingAttachment,
    FindingDraft,
    Organization,
    Pentest,
    PentestRoundReview,
    Project,
    ProjectMember,
    Report,
    RetestRound,
    Scan,
    ScanSchedule,
    SpecDocument,
    SuppressionRule,
    Target,
    TargetFlow,
    TargetIdentity,
    User,
)
from app.rbac import Role
from tests.conftest import PASSWORD
from tests.test_api_tokens import _all_api_routes
from tests.test_atrest_columns import _everything

NAME = "Zephyr Engagement 4471"
HOST = "zephyr-4471.example.test"
TITLE = "Zephyr-4471 reflected input"
MARKS = (NAME, HOST, TITLE, "zephyr-4471")

# Not about a project at all, or not a read of stored data: a sign-in that
# redirects to an identity provider, the health probe.
_NOT_WALKED_BY_NATURE = {
    "/auth/oidc/callback",
    "/auth/oidc/login",
    "/auth/saml/login",
    "/auth/saml/metadata",
    "/health",
    "/live",
    "/ready",
}


def _client_for(user: User) -> TestClient:
    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    r = c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return c


def _try(db, row) -> uuid.UUID | None:
    """Store one more kind of record of the project; None where this fixture
    does not know how (the route that names it is then listed as not walked)."""
    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
    except Exception:
        return None
    return row.id


@pytest.fixture
def project_with_everything(db, make_target):
    """A project with one of every kind of record this test knows how to
    make, each findable by a name no other test data has."""
    target = make_target(ready=True)
    project = target.project
    project.name = NAME
    target.hostname = HOST
    target.base_url = f"https://{HOST}"
    target.label = "zephyr-4471 API"
    db.commit()
    finding = _everything(db, target)
    finding = db.get(Finding, finding.id)
    finding.title = TITLE
    user_id = target.created_by
    scan = db.scalars(select(Scan).where(Scan.target_id == target.id)).first()
    ids: dict[str, uuid.UUID | None] = {
        "project": project.id,
        "target": target.id,
        "finding": finding.id,
        "scan": scan.id,
        "report": db.scalar(select(Report.id).where(Report.project_id == project.id)),
        "attachment": db.scalar(
            select(FindingAttachment.id).where(FindingAttachment.finding_id == finding.id)
        ),
        "spec": db.scalar(select(SpecDocument.id).where(SpecDocument.project_id == project.id)),
        "design": db.scalar(
            select(DesignDocument.id).where(DesignDocument.project_id == project.id)
        ),
        "roe": project.roe_document_id,
    }
    common = {"project_id": project.id, "target_id": target.id}
    ids["pentest"] = _try(db, Pentest(**common))
    ids["round"] = _try(db, RetestRound(project_id=project.id, name="zephyr-4471 round"))
    # Include a saved human review in the pentest list that outsiders cannot read.
    scan.pentest_id = ids["pentest"]
    scan.round = 1
    db.add(
        PentestRoundReview(
            pentest_id=scan.pentest_id,
            scan_id=scan.id,
            reviewer_id=user_id,
            reviewed_at=scan.created_at,
            revision=uuid.uuid4(),
            result_revision="0" * 64,
            outcome="follow_up",
            note="zephyr-4471 review",
        )
    )
    ids["schedule"] = _try(
        db,
        ScanSchedule(
            **common,
            name="zephyr-4471 nightly",
            cadence="daily",
            created_by=user_id,
            changed_by=user_id,
        ),
    )
    ids["flow"] = _try(db, TargetFlow(**common, name="zephyr-4471 checkout"))
    ids["identity"] = _try(db, TargetIdentity(**common, label="zephyr-4471 buyer"))
    ids["analysis"] = _try(
        db,
        ApkAnalysis(
            **common,
            filename="zephyr-4471.apk",
            sha256="0" * 64,
            package="test.zephyr4471",
            uploaded_by=user_id,
        ),
    )
    ids["item"] = _try(db, DesignItem(**common, kind="rule"))
    ids["draft"] = _try(
        db, FindingDraft(**common, owner_id=user_id, payload={"title": "zephyr-4471 draft"})
    )
    ids["conversation"] = _try(db, AiConversation(project_id=project.id, user_id=user_id))
    ids["proposal"] = _try(
        db,
        AiProposal(
            agent=next(iter(AgentKind)),
            subject_type="finding",
            subject_id=finding.id,
            project_id=project.id,
            title="zephyr-4471 proposal",
            created_by=user_id,
        ),
    )
    ids["rule"] = _try(
        db,
        SuppressionRule(
            organization_id=project.organization_id,
            scope="project",
            project_id=project.id,
            title="zephyr-4471 rule",
            reason="a false positive of zephyr-4471",
            created_by=user_id,
        ),
    )
    # What the audit log holds about the project.
    audit.record(
        db,
        action="project.update",
        entity_type="project",
        entity_id=project.id,
        project_id=project.id,
        details={"name": NAME},
    )
    audit.record(
        db,
        action="finding.status",
        entity_type="finding",
        entity_id=finding.id,
        project_id=project.id,
        target_id=target.id,
        details={"title": TITLE},
    )
    db.commit()
    return project, {k: v for k, v in ids.items() if v is not None}


# Which record a name in an address stands for. A name used for more than one
# kind is told apart by the start of the address.
_BY_NAME = {
    "project_id": "project",
    "target_id": "target",
    "finding_id": "finding",
    "scan_id": "scan",
    "a_id": "scan",
    "b_id": "scan",
    "report_id": "report",
    "attachment_id": "attachment",
    "spec_id": "spec",
    "pentest_id": "pentest",
    "round_id": "round",
    "schedule_id": "schedule",
    "flow_id": "flow",
    "identity_id": "identity",
    "analysis_id": "analysis",
    "conversation_id": "conversation",
    "proposal_id": "proposal",
    "rule_id": "rule",
}
_BY_PATH = {
    "/design/{document_id}": {"document_id": "design"},
    "/design/{document_id}/read": {"document_id": "design"},
    "/design/items/{item_id}": {"item_id": "item"},
    "/documents/{document_id}": {"document_id": "roe"},
    "/finding-drafts/{draft_id}/confirm": {"draft_id": "draft"},
    "/finding-drafts/{draft_id}/discard": {"draft_id": "draft"},
}


def _address(
    path: str, ids: dict[str, uuid.UUID], loose: dict[str, str] | None = None
) -> str | None:
    by_path = _BY_PATH.get(path, {})
    for name, value in (loose or {}).items():
        path = path.replace("{" + name + "}", value)
    names = re.findall(r"\{(\w+)\}", path)
    kinds = {n: by_path.get(n) or _BY_NAME.get(n) for n in names}
    if any(k is None or k not in ids for k in kinds.values()):
        return None
    out = path
    for n, k in kinds.items():
        out = out.replace("{" + n + "}", str(ids[k]))  # type: ignore[index]
    return "/api" + out


def _gets() -> list[str]:
    return sorted({r.path for r in _all_api_routes() if "GET" in r.methods} - _NOT_WALKED_BY_NATURE)


def _walk(insider: TestClient, outsider: TestClient, ids: dict[str, uuid.UUID]):
    """(leaks, proven, unproven, not walked) over every GET route."""
    secrets = MARKS + tuple(str(v) for v in ids.values())
    query = "&".join(
        f"{k}_id={ids[k]}" for k in ("project", "target", "finding", "scan") if k in ids
    )
    leaks: list[str] = []
    proven: set[str] = set()
    unproven: dict[str, tuple[int, int]] = {}
    not_walked: set[str] = set()
    shown_to_insider: set[str] = set()

    def told(response) -> bool:
        text = response.content.decode("utf-8", "replace")
        return any(s in text for s in secrets)

    for path in _gets():
        if "{" not in path:
            # A list, or something of the installation: asked plainly, and
            # asked for the project by name.
            for url in (f"/api{path}", f"/api{path}?{query}"):
                out = outsider.get(url)
                if out.status_code < 400 and told(out):
                    leaks.append(f"{url.split('?')[0]} ({out.status_code}) names the project")
                if told(insider.get(url)):
                    shown_to_insider.add(path)
            continue
        url = _address(path, ids)
        if url is None:
            not_walked.add(path)
            continue
        inside, out = insider.get(url), outsider.get(url)
        if out.status_code < 400:
            leaks.append(f"{path} answered {out.status_code}")
        elif told(out):
            leaks.append(f"{path} ({out.status_code}) names the project in its refusal")
        if inside.status_code == 200 and out.status_code == 404:
            proven.add(path)
        elif out.status_code >= 400:
            unproven[path] = (inside.status_code, out.status_code)
    return leaks, proven, unproven, not_walked, shown_to_insider


# The routes whose address this fixture cannot fill: none of them is reached
# through a record the fixture makes.
NOT_WALKED = {
    "/system/scan-config/history/{version_id}/preview",
    # About an account, not a record of the project: what is held about a
    # person, for an administrator only, and an administrator opens every
    # project (tests/test_privacy.py holds what the file says to whom).
    "/users/{user_id}/personal-data",
    # The same: where an account is signed in, for an administrator only
    # (tests/test_sessions.py holds who may read it).
    "/users/{user_id}/sessions",
    # Not a record of any project: a schema file of the release, the same for
    # every reader (tests/test_report_export_schema.py holds who may read it).
    "/report-schemas/{name}/{version}",
}

# Routes that refuse the member too, for a reason other than access (the
# fixture's report has no manifest, its conversation is another person's, its
# proposal is not a plan, a scan is not compared with itself, the risk of its
# finding is not accepted, and what a proposal's model was sent is read by
# whoever manages the system, which a lead does not). There the walk
# shows that an outsider is refused, not that the refusal is the restriction's.
UNPROVEN_RESTRICTED = {
    "/ai/ask/conversations/{conversation_id}",
    "/ai/proposals/{proposal_id}/exchange",
    "/ai/proposals/{proposal_id}/plan",
    "/findings/{finding_id}/risk-acceptance/record",
    "/reports/{report_id}/manifest",
    "/scans/{a_id}/compare/{b_id}",
}


def test_a_restricted_project_is_shown_to_no_one_but_its_members(
    db, make_user, project_with_everything
) -> None:
    project, ids = project_with_everything
    member = make_user(Role.LEAD, email="member@example.test")
    outsider = make_user(Role.LEAD, email="outsider@example.test")
    project.restricted = True
    db.add(ProjectMember(project_id=project.id, user_id=member.id))
    db.commit()

    leaks, proven, unproven, not_walked, shown = _walk(
        _client_for(member), _client_for(outsider), ids
    )
    assert leaks == []
    assert not_walked == NOT_WALKED
    # The walk reaches real records: a member is answered, an outsider is not.
    assert len(proven) >= 60, sorted(unproven.items())
    assert {
        "/projects",
        "/targets",
        "/findings",
        "/scans",
        "/reports",
        "/audit",
        "/audit/export",
        "/authorizations",
        "/suppression-rules",
        "/ai/proposals",
        "/ai/oversight",
    } <= shown, sorted(shown)
    # Where the member was not answered 200 either, the walk shows only that
    # the outsider was refused. Held as a list, so that it does not grow unseen.
    assert set(unproven) == UNPROVEN_RESTRICTED, sorted(unproven.items())


def test_another_client_s_project_is_shown_to_no_one_pinned_elsewhere(
    db, make_user, project_with_everything
) -> None:
    project, ids = project_with_everything
    elsewhere = Organization(name="Elsewhere Ltd", notes="")
    db.add(elsewhere)
    db.commit()
    insider = make_user(
        Role.DEVELOPER, email="dev-here@example.test", organization_id=project.organization_id
    )
    outsider = make_user(
        Role.DEVELOPER, email="dev-elsewhere@example.test", organization_id=elsewhere.id
    )
    leaks, proven, _unproven, not_walked, shown = _walk(
        _client_for(insider), _client_for(outsider), ids
    )
    assert leaks == []
    assert not_walked == NOT_WALKED
    # A Developer may open less than a Lead; what it may open, only its own client's.
    assert len(proven) >= 25
    assert {"/projects", "/targets", "/findings"} <= shown


def test_an_administrator_opens_a_restricted_project_without_being_named(
    db, make_user, project_with_everything
) -> None:
    project, ids = project_with_everything
    project.restricted = True
    db.commit()
    admin = _client_for(make_user(Role.ADMIN, email="root@example.test"))
    assert admin.get(f"/api/projects/{project.id}").status_code == 200
    assert admin.get(f"/api/findings/{ids['finding']}").status_code == 200
    assert NAME in admin.get("/api/projects").text


def test_what_a_restricted_project_refuses_is_what_a_missing_one_does(
    db, make_user, project_with_everything
) -> None:
    """An outsider cannot tell a restricted project from one that was never
    made: the same status and the same words."""
    project, _ids = project_with_everything
    project.restricted = True
    db.commit()
    outsider = _client_for(make_user(Role.LEAD, email="outsider@example.test"))
    there = outsider.get(f"/api/projects/{project.id}")
    never = outsider.get(f"/api/projects/{uuid.uuid4()}")
    assert (
        (there.status_code, there.json())
        == (never.status_code, never.json())
        == (
            404,
            {"detail": "Project not found"},
        )
    )


def _writes() -> list[tuple[str, str]]:
    return sorted(
        (method, r.path)
        for r in _all_api_routes()
        for method in r.methods - {"GET", "HEAD", "OPTIONS"}
        if "{" in r.path
    )


# Writes whose address names nothing of a project: an account, a channel, a
# setting of the installation. Whoever may change those is decided by a
# permission, which is another test's business (tests/test_permission_walk.py).
def _about_a_project(path: str) -> bool:
    return path in _BY_PATH or any(n in _BY_NAME for n in re.findall(r"\{(\w+)\}", path))


def test_nothing_of_a_restricted_project_is_changed_by_someone_outside_it(
    db, make_user, project_with_everything
) -> None:
    """Every route that changes something and names a record of the project
    in its address, asked by a Lead who is not a member, with an empty
    body: none answers with a success, and what was there is still there.

    An empty body is refused by many routes before they look at who asks
    (422). That shows no leak and proves no check; the routes that were
    refused as "not found" are counted, so that the proof does not shrink
    unseen."""
    project, ids = project_with_everything
    outsider_user = make_user(Role.LEAD, email="outsider@example.test")
    project.restricted = True
    db.commit()
    outsider = _client_for(outsider_user)
    before = {
        "targets": db.scalar(select(func.count()).select_from(Target)),
        "findings": db.scalar(select(func.count()).select_from(Finding)),
        "scans": db.scalar(select(func.count()).select_from(Scan)),
        "reports": db.scalar(select(func.count()).select_from(Report)),
    }
    answered: list[str] = []
    refused_as_absent = 0
    asked = 0
    unfilled: set[str] = set()
    for method, path in _writes():
        if not _about_a_project(path):
            continue
        # A second name in the address (a tester of the project, an item of
        # the target's methodology) is filled with an id that leads nowhere:
        # the project is asked about first.
        loose = {
            n: "en" if n in ("section", "lang") else str(uuid.uuid4())
            for n in re.findall(r"\{(\w+)\}", path)
            if n not in _BY_NAME and n not in _BY_PATH.get(path, {})
        }
        url = _address(path, ids, loose)
        if url is None:
            unfilled.add(f"{method} {path}")
            continue
        asked += 1
        r = outsider.request(method, url, json={})
        if r.status_code < 400:
            answered.append(f"{method} {path} answered {r.status_code}")
        elif any(s in r.text for s in MARKS):
            answered.append(f"{method} {path} names the project in its refusal")
        refused_as_absent += r.status_code == 404
    assert answered == []
    print("DBG", asked, refused_as_absent, sorted(unfilled))
    assert asked >= 100, asked
    assert refused_as_absent >= 60, refused_as_absent
    db.expire_all()
    still = db.get(Project, project.id)
    assert still is not None and still.name == NAME and still.restricted
    assert db.get(Finding, ids["finding"]).title == TITLE
    assert before == {
        "targets": db.scalar(select(func.count()).select_from(Target)),
        "findings": db.scalar(select(func.count()).select_from(Finding)),
        "scans": db.scalar(select(func.count()).select_from(Scan)),
        "reports": db.scalar(select(func.count()).select_from(Report)),
    }


# Tables that hold records of a project (they carry the id of a project, a
# target, a finding or a scan) and that this fixture leaves empty. Their
# routes by id are reached through a project or a target the walk does
# cover; a list of them that named a project by itself would not be caught
# here. Held as a list so that the limit is known, and so that a new
# project-bound table is either put in the fixture or added here on purpose.
FIXTURE_LEAVES_EMPTY = {
    "ai_decisions",
    "ai_steps",
    "catalog_functions",
    "engagements",
    "finding_issue_links",
    "finding_retests",
    "methodology_marks",
    "oob_probes",
    "project_members",
    "project_report_texts",
    "project_testers",
    "retest_round_items",
    "scan_checkpoints",
    "scan_code_offers",
    "scan_live_progress",
    "scan_requests",
    "target_facts",
    "tracker_connections",
    "verification_attempts",
}


def test_what_the_fixture_does_not_hold_is_a_known_list(db, project_with_everything) -> None:
    from app.db import Base

    empty = set()
    for table in Base.metadata.sorted_tables:
        bound = {c.name for c in table.columns} & {
            "project_id",
            "target_id",
            "finding_id",
            "scan_id",
        }
        if bound and not db.scalar(select(func.count()).select_from(table)):
            empty.add(table.name)
    assert empty == FIXTURE_LEAVES_EMPTY, sorted(empty ^ FIXTURE_LEAVES_EMPTY)
