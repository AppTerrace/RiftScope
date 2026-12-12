"""What is held about a person: handing it over, erasing it, and deleting a
client organization (matrix rows E7b and E7c; roadmap package P0-13).

The roadmap's proof for the package: "an erased account leaves no e-mail
outside the audit log's kept entries". The search these tests make is their
own, over every text and JSON column the database has, so that a column
added later is searched without being named here.

UU PDP (Law 27/2022) Pasal 13(1) for the export; Pasal 8, 43 and 44 for
erasure. Whether an earlier audit entry may be kept is not decided here
(roadmap decision 7)."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text

from app import audit, privacy
from app.enums import Confidence, ProjectStatus, ScanEngine, ScanStatus, Severity
from app.main import create_app
from app.models import (
    AiConversation,
    AiMessage,
    ApiToken,
    AuditLog,
    Authorization,
    Finding,
    NotificationChannel,
    Organization,
    Project,
    ProjectMember,
    ProjectTester,
    RecoveryCode,
    Scan,
    ScanConfigVersion,
    User,
)
from app.rbac import Role
from tests.conftest import PASSWORD
from tests.test_audit_pseudonym import _earlier_entry
from tests.test_second_factor import _enrol, clock  # noqa: F401  (a fixture)
from tests.test_step_up import _aged, _asked

ADDRESS = "ana.pratama@example.test"


def _signed_in(user: User) -> TestClient:
    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    r = c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return c


def _count(db, model, *where) -> int:
    return int(db.scalar(select(func.count()).select_from(model).where(*where)) or 0)


def _where_it_reads(db, needle: str) -> dict[str, int]:
    """Every column of the database where ``needle`` can be read, with the
    rows: asked of the database's own catalogue, not of the models."""
    columns = db.execute(
        text(
            "SELECT table_name, column_name FROM information_schema.columns "
            "WHERE table_schema = current_schema() "
            "AND (data_type IN ('character varying', 'text', 'json', 'jsonb', 'character') "
            "     OR data_type = 'USER-DEFINED' OR data_type = 'ARRAY')"
        )
    ).all()
    assert len(columns) > 300  # the catalogue was read
    found = {}
    like = "%" + needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    for table, column in columns:
        rows = db.scalar(
            # Names from the database's own catalogue, quoted; the needle is bound.
            text(f'SELECT count(*) FROM "{table}" WHERE "{column}"::text ILIKE :like'),  # noqa: S608
            {"like": like},
        )
        if rows:
            found[f"{table}.{column}"] = int(rows)
    return found


@pytest.fixture
def person(db, client, make_user, make_project, make_target, clock):  # noqa: F811
    """An account that has worked: it is named wherever an account can be."""
    admin = make_user(Role.ADMIN)
    user = make_user(Role.LEAD, email=ADDRESS)
    user.name = "Ana Pratama"
    db.commit()
    project = make_project(status=ProjectStatus.ACTIVE)
    target = make_target(project=project, ready=True)
    earlier = _earlier_entry(db, user, "auth.login")

    own = _signed_in(user)
    assert own.post("/api/tokens", json={"name": "ci"}).status_code == 201
    secret, codes = _enrol(own, clock)

    finding = Finding(
        project_id=project.id,
        target_id=target.id,
        fingerprint="fp-" + uuid.uuid4().hex[:10],
        title="SQL injection in the login form",
        description="User input reaches the SQL query.",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        engine=ScanEngine.BASELINE,
        endpoint="/login",
        evidence="",
        test_class="input_reflection",
        assignee_id=user.id,
        triaged_by=user.id,
    )
    conversation = AiConversation(project_id=project.id, user_id=user.id, title="What is open?")
    project.halted_by = user.id
    project.halted_by_name = "Ana Pratama"
    db.add_all(
        [
            finding,
            conversation,
            ProjectMember(project_id=project.id, user_id=user.id, added_by=admin.id),
            ProjectTester(
                project_id=project.id,
                user_id=user.id,
                role_in_test="Lead tester",
                qualifications="OSCP",
                added_by=admin.id,
            ),
            ScanConfigVersion(
                actor_id=user.id, actor_email=ADDRESS, action="scan_config.update", document={}
            ),
            NotificationChannel(
                name="Leads", kind="email", recipients=[ADDRESS], created_by=admin.id
            ),
        ]
    )
    db.flush()
    db.add_all(
        [
            AiMessage(conversation_id=conversation.id, position=0, role="user", text="What?"),
            AiMessage(
                conversation_id=conversation.id, position=1, role="assistant", text="One finding."
            ),
        ]
    )
    db.commit()
    return {
        "admin": admin,
        "user": user,
        "own": own,
        "project": project,
        "finding": finding,
        "earlier": earlier,
        "secrets": [secret, *codes],
    }


# ── Handing it over ──────────────────────────────────────────────────────────


def test_a_person_takes_the_file_of_what_is_held_about_them(db, person) -> None:
    user, own = person["user"], person["own"]
    r = own.get("/api/auth/personal-data")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/json")
    assert 'filename="my-personal-data.json"' in r.headers["content-disposition"]
    held = r.json()
    assert held["format"] == privacy.FORMAT
    assert held["account"]["email"] == ADDRESS and held["account"]["name"] == "Ana Pratama"
    assert held["account"]["role"] == Role.LEAD.value and held["account"]["erased_at"] is None
    assert held["sign_in"]["password"] is True and held["sign_in"]["second_factor_since"]
    assert [t["name"] for t in held["api_tokens"]] == ["ci"]
    assert [p["project_id"] for p in held["member_of_restricted_projects"]] == [
        str(person["project"].id)
    ]
    assert held["named_as_tester"][0]["qualifications"] == "OSCP"
    referred = {
        (r["table"], r["column"]): r["rows"] for r in held["records_that_refer_to_the_account"]
    }
    assert referred[("findings", "assignee_id")] == 1 and referred[("findings", "triaged_by")] == 1
    assert referred[("api_tokens", "user_id")] == 1
    # Their own conversations, in full.
    assert held["ai_conversations"]["in_all"] == 1
    (conversation,) = held["ai_conversations"]["conversations"]
    assert [m["text"] for m in conversation["messages"]] == ["What?", "One finding."]
    # Audit entries by them or about them: the earlier one and the new ones.
    entries = held["audit"]["entries"]
    assert held["audit"]["entries_in_all"] == len(entries) >= 4
    assert person["earlier"].id in {e["id"] for e in entries}
    assert {"auth.login", "api_token.create"} <= {e["action"] for e in entries}

    # Nothing it signs in with is in the file.
    db.refresh(user)
    token = db.scalars(select(ApiToken)).one()
    for secret in (user.password_hash, token.token_hash, *person["secrets"]):
        assert secret and secret not in r.text

    entry = db.scalars(select(AuditLog).where(AuditLog.action == "user.personal_data_export")).one()
    assert entry.actor_id == user.id and entry.entity_id == str(user.id)
    assert entry.details == {"own": True}


@pytest.mark.parametrize("role", [Role.TESTER, Role.DEVELOPER, Role.CLIENT_VIEWER])
def test_every_account_may_take_its_own_file_and_only_a_person_may(
    client, make_user, login, role
) -> None:
    user = make_user(role)
    login(user)
    assert client.get("/api/auth/personal-data").json()["account"]["id"] == str(user.id)
    assert TestClient(create_app()).get("/api/auth/personal-data").status_code == 401


def test_an_administrator_takes_the_file_for_someone_without_their_conversations(
    db, person
) -> None:
    user, admin = person["user"], person["admin"]
    as_admin = _signed_in(admin)
    r = as_admin.get(f"/api/users/{user.id}/personal-data")
    assert r.status_code == 200, r.text
    assert f'filename="personal-data-{user.id}.json"' in r.headers["content-disposition"]
    held = r.json()
    assert held["account"]["email"] == ADDRESS
    # A conversation is its owner's: counted here, and not copied.
    assert held["ai_conversations"] == {"in_all": 1, "conversations": []}
    assert "One finding." not in r.text
    assert any("counted and not copied" in line for line in held["not_in_this_file"])
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "user.personal_data_export")).one()
    assert entry.actor_id == admin.id and entry.entity_id == str(user.id)
    assert entry.details == {"own": False}

    assert as_admin.get(f"/api/users/{uuid.uuid4()}/personal-data").status_code == 404
    # Managing accounts is the administrator's: a lead reads the list and no more.
    assert person["own"].get(f"/api/users/{admin.id}/personal-data").status_code == 403


# ── Erasing ──────────────────────────────────────────────────────────────────


def _erase(as_admin: TestClient, user_id, confirm: str):
    return as_admin.post(f"/api/users/{user_id}/erase", json={"confirm": confirm})


def test_an_erased_account_leaves_no_address_outside_the_kept_audit_entries(db, person) -> None:
    user, admin, own = person["user"], person["admin"], person["own"]
    before = _where_it_reads(db, ADDRESS)
    assert {"users.email", "audit_log.actor_email", "scan_config_versions.actor_email"} <= set(
        before
    )
    pseudonym = audit.pseudonym(ADDRESS)

    done = _erase(_signed_in(admin), user.id, "  Ana.Pratama@example.test ")
    assert done.status_code == 200, done.text
    said = done.json()

    # The proof: the address reads in the entry written before this version,
    # and in a notification channel, which the answer names.
    assert _where_it_reads(db, ADDRESS) == {
        "audit_log.actor_email": 1,
        "notification_channels.recipients": 1,
    }
    assert said["address_still_found"] == [
        {"table": "notification_channels", "column": "recipients", "rows": 1}
    ]
    assert said["not_searched"] == []
    assert said["kept"]["earlier_audit_entries_with_the_address"] == 1
    assert _where_it_reads(db, "Ana Pratama") == {}

    assert said["removed"] == {
        "api_tokens": 1,
        "recovery_codes": said["removed"]["recovery_codes"],
        "sessions": said["removed"]["sessions"],
        "ai_conversations": 1,
        "unconfirmed_drafts": 0,
        "project_memberships": 1,
        "tester_entries": 1,
    }
    assert said["removed"]["recovery_codes"] >= 8
    assert said["removed"]["sessions"] >= 1
    assert said["rewritten"] == {
        "halted_by_name": 1,
        "scan_config_versions": 1,
        "finding_assignments": 1,
    }
    assert said["pseudonym"] == pseudonym
    for model in (ApiToken, RecoveryCode, AiConversation, AiMessage, ProjectMember, ProjectTester):
        assert _count(db, model) == 0, model.__name__

    # The row stays, and is about nobody.
    db.expire_all()
    row = db.get(User, user.id)
    assert row.email == f"erased-{user.id}@erased.invalid" and row.name == "Erased account"
    assert row.erased_at is not None and row.is_active is False
    assert (row.password_hash, row.totp_secret_enc, row.totp_enabled_at) == (None, None, None)
    assert (row.oidc_subject, row.saml_subject, row.last_login_at) == (None, None, None)
    assert said["user"]["erased_at"] and said["user"]["email"] == row.email
    # What it did still says that an account did it.
    finding = db.get(Finding, person["finding"].id)
    assert finding.triaged_by == user.id and finding.assignee_id is None
    assert db.get(Project, person["project"].id).halted_by_name == "Erased account"
    assert said["kept"]["records_that_refer_to_the_account"] >= 2

    # The entry of the erasure names the account by id and pseudonym.
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "user.erase")).one()
    assert entry.actor_id == admin.id and entry.entity_id == str(user.id)
    assert entry.details["account"] == pseudonym
    assert entry.details["address_still_found_in"] == ["notification_channels.recipients"]
    assert ADDRESS not in json.dumps(entry.details)
    assert audit.verify_chain(db)[0] is True

    # It can no longer be used: not the session it held, not its address.
    assert own.get("/api/auth/me").status_code == 401
    for address in (ADDRESS, row.email):
        r = TestClient(create_app()).post(
            "/api/auth/login",
            json={"email": address, "password": PASSWORD},
            headers={"X-RiftScope-CSRF": "1"},
        )
        assert r.status_code == 401, r.text


def test_an_erased_account_is_shown_as_one_and_cannot_be_changed(db, person) -> None:
    user, admin = person["user"], person["admin"]
    as_admin = _signed_in(admin)
    assert _erase(as_admin, user.id, ADDRESS).status_code == 200
    placeholder = privacy.placeholder_address(user.id)

    row = next(u for u in as_admin.get("/api/users").json() if u["id"] == str(user.id))
    assert row["erased_at"] and row["name"] == "Erased account" and row["is_active"] is False

    # Entries it wrote since this version name nobody; the earlier one is as
    # it was written.
    listed = as_admin.get("/api/audit", params={"limit": 200}).json()["items"]
    by_it = [e for e in listed if e["actor_id"] == str(user.id)]
    assert by_it and {e["actor_name"] for e in by_it} == {"Erased account"}
    assert {e["actor_email"] for e in by_it} == {"", ADDRESS}
    assert [e["id"] for e in by_it if e["actor_email"] == ADDRESS] == [person["earlier"].id]

    for attempt in (
        as_admin.patch(f"/api/users/{user.id}", json={"is_active": True}),
        as_admin.patch(f"/api/users/{user.id}", json={"name": "Ana again"}),
        as_admin.post(f"/api/users/{user.id}/reset-password", json={}),
        _erase(as_admin, user.id, placeholder),
    ):
        assert attempt.status_code == 409, attempt.text
    db.expire_all()
    assert db.get(User, user.id).is_active is False


def test_what_erasing_is_refused_for(db, client, person, make_user) -> None:
    user, admin = person["user"], person["admin"]
    as_admin = _signed_in(admin)
    # The address is typed, as it is: a name or another address is not it.
    assert _erase(as_admin, user.id, "Ana Pratama").status_code == 422
    assert _erase(as_admin, user.id, admin.email).status_code == 422
    assert _erase(as_admin, uuid.uuid4(), ADDRESS).status_code == 404
    # One's own account, which here is also the last administrator's.
    assert _erase(as_admin, admin.id, admin.email).status_code == 409
    # Not a lead's to do, nor a token's, nor an old session's.
    assert _erase(person["own"], admin.id, admin.email).status_code == 403
    _aged(as_admin, admin, 400)
    _asked(_erase(as_admin, user.id, ADDRESS), "password")
    db.expire_all()
    assert db.get(User, user.id).erased_at is None and db.get(User, user.id).email == ADDRESS
    assert _count(db, AuditLog, AuditLog.action == "user.erase") == 0


def test_the_last_administrator_is_not_erased_by_another_account_s_token(db, make_user) -> None:
    """The check is the module's, whoever calls it."""
    only, other = make_user(Role.ADMIN), make_user(Role.LEAD)
    with pytest.raises(Exception) as refused:
        privacy.erase_account(db, only, other)
    assert getattr(refused.value, "status_code", None) == 409
    second = make_user(Role.ADMIN, email="second@example.test")
    assert privacy.erase_account(db, only, second)["pseudonym"]


def test_whoever_holds_the_key_finds_a_person_s_entries_afterwards(db, person, capsys) -> None:
    user, admin = person["user"], person["admin"]
    assert _erase(_signed_in(admin), user.id, ADDRESS).status_code == 200
    assert privacy.main(["pseudonym", ADDRESS.upper()]) == 0
    printed = capsys.readouterr().out.split()
    assert printed == audit.pseudonyms(ADDRESS)
    found = db.scalars(select(AuditLog).where(AuditLog.actor_pseudonym == printed[0])).all()
    assert found and {e.actor_id for e in found} == {user.id}
    assert all(e.actor_email == "" for e in found)


# ── A client organization ────────────────────────────────────────────────────


@pytest.fixture
def client_org(db, make_user):
    """A client with two projects, one of them with a scan, and a viewer of
    its own."""
    admin = make_user(Role.ADMIN)
    org = Organization(name="Kestrel Bank", notes="")
    db.add(org)
    db.flush()
    projects = []
    for name in ("Internet banking", "Mobile app"):
        project = Project(
            organization_id=org.id,
            name=name,
            created_by=admin.id,
            status=ProjectStatus.DRAFT,
            window_start=datetime.now(UTC),
            window_end=datetime.now(UTC) + timedelta(days=7),
        )
        db.add(project)
        projects.append(project)
    viewer = make_user(
        Role.CLIENT_VIEWER, email="ciso@kestrel.example.test", organization_id=org.id
    )
    db.commit()
    return {"admin": admin, "org": org, "projects": projects, "viewer": viewer}


def _delete(c: TestClient, org_id, confirm: str):
    return c.post(f"/api/organizations/{org_id}/delete", json={"confirm": confirm})


def test_a_client_organization_goes_with_its_projects(db, client_org, make_project) -> None:
    admin, org, viewer = client_org["admin"], client_org["org"], client_org["viewer"]
    elsewhere = make_project(status=ProjectStatus.ACTIVE)  # another client's
    kept_versions = _count(db, Authorization, Authorization.project_id == elsewhere.id)
    as_admin = _signed_in(admin)
    org_id, admin_id, viewer_id = org.id, admin.id, viewer.id

    # Its people first: each is erased, or pinned elsewhere.
    refused = _delete(as_admin, org_id, "Kestrel Bank")
    assert refused.status_code == 409 and "1 account(s) are pinned" in refused.json()["detail"]
    assert _count(db, Project, Project.organization_id == org_id) == 2
    assert _erase(as_admin, viewer.id, viewer.email).status_code == 200

    assert _delete(as_admin, org_id, "kestrel bank").status_code == 422  # as it is written
    done = _delete(as_admin, org_id, " Kestrel Bank ")
    assert done.status_code == 200, done.text
    assert done.json() == {"projects": 2, "erased_accounts_unpinned": 1}

    db.expire_all()
    assert db.get(Organization, org_id) is None
    assert _count(db, Project, Project.organization_id == org_id) == 0
    assert db.get(User, viewer_id).organization_id is None
    # Another client's work is where it was.
    assert db.get(Project, elsewhere.id) is not None
    assert _count(db, Authorization, Authorization.project_id == elsewhere.id) == kept_versions

    removed = db.scalars(
        select(AuditLog).where(AuditLog.action == "project.delete").order_by(AuditLog.id)
    ).all()
    assert sorted(e.details["name"] for e in removed) == ["Internet banking", "Mobile app"]
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "organization.delete")).one()
    assert entry.actor_id == admin_id and entry.entity_id == str(org_id)
    assert entry.details == {
        "name": "Kestrel Bank",
        "projects": ["Internet banking", "Mobile app"],
        "erased_accounts_unpinned": 1,
    }
    assert _delete(as_admin, org_id, "Kestrel Bank").status_code == 404


def test_nothing_of_an_organization_goes_while_a_scan_of_it_runs(
    db, client_org, make_target
) -> None:
    admin, org, viewer = client_org["admin"], client_org["org"], client_org["viewer"]
    first, second = client_org["projects"]
    target = make_target(project=second, ready=True)
    db.add(
        Scan(
            project_id=second.id,
            target_id=target.id,
            requested_by=admin.id,
            status=ScanStatus.RUNNING,
            profile="full",
            intensity="active",
            test_classes=[],
            plan={},
            engines={},
        )
    )
    viewer.organization_id = None
    db.commit()
    refused = _delete(_signed_in(admin), org.id, "Kestrel Bank")
    assert refused.status_code == 409 and "scan is running" in refused.json()["detail"]
    db.expire_all()
    # Not the project before it either: all of it, or none.
    assert db.get(Organization, org.id) is not None
    assert db.get(Project, first.id) is not None and db.get(Project, second.id) is not None
    assert _count(db, AuditLog, AuditLog.action == "project.delete") == 0


def test_who_may_delete_an_organization(db, client_org, make_user, login, client) -> None:
    admin, org = client_org["admin"], client_org["org"]
    login(make_user(Role.LEAD))
    assert _delete(client, org.id, "Kestrel Bank").status_code == 403
    as_admin = _signed_in(admin)
    assert _delete(as_admin, uuid.uuid4(), "Kestrel Bank").status_code == 404
    _aged(as_admin, admin, 400)
    _asked(_delete(as_admin, org.id, "Kestrel Bank"), "password")
    db.expire_all()
    assert db.get(Organization, org.id) is not None
