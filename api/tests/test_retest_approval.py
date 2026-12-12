"""An engine retest sends requests to the target, and runs under the approval
a scan runs under (app/scanning/retest_approval.py): a person approves,
never an API token, and a second person where the approval policy asks for
one for every plan. Until then it is a request on record and nothing is
sent — one finding's retest, its verification, and a round's engine part
alike."""

# ruff: noqa: F811 (the fixtures of tests/test_retests.py are imported, then asked for by name)

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.enums import FindingStatus, ScanEngine, TargetAuthKind
from app.models import AuditLog
from app.rbac import Role
from app.scanning import retest_approval
from tests.test_api_tokens import _bearer, _create
from tests.test_retests import (  # noqa: F401
    _filed,
    _round_over,
    _rounds_end,
    _settled,
    site,
)
from tests.test_scans import _ready_scannable_target


def _alert(db, target):
    """A passive ZAP alert a built-in check covers: the engine retests it."""
    return _filed(db, target, engine=ScanEngine.ZAP, test_class="zap", param="zap-10038")


def _always(client) -> None:
    settings = client.get("/api/system/scan-settings").json()["settings"]
    r = client.put("/api/system/scan-settings", json={**settings, "second_approver": "always"})
    assert r.status_code == 200, r.text


def _entries(db, action: str, entity_id) -> list[AuditLog]:
    db.expire_all()
    return list(
        db.scalars(
            select(AuditLog)
            .where(AuditLog.action == action, AuditLog.entity_id == str(entity_id))
            .order_by(AuditLog.id)
        )
    )


def test_a_person_s_call_is_the_approval_and_says_what_was_approved(
    client, db, make_user, login, make_project, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    finding = _alert(db, target)
    lead = make_user(Role.LEAD)
    login(lead)
    r = client.post(f"/api/findings/{finding.id}/retest", json={})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "retest"
    _settled(client, finding.id)
    assert site.hits, "the retest asked the target"
    (start,) = _entries(db, retest_approval.START_ACTION, finding.id)
    approval = start.details["approval"]
    assert approval["approved_by"] == approval["requested_by"] == str(lead.id)
    assert approval["check_id"] == "zap"
    assert approval["impact_classes"] == retest_approval.classes_of(finding, target)
    assert "reads" in approval["impact_classes"]
    assert not {"changes_state", "destructive"} & set(approval["impact_classes"])
    assert _entries(db, retest_approval.REQUEST_ACTION, finding.id) == []


def test_an_api_token_asks_and_a_person_approves(
    client, db, make_user, login, make_project, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    finding = _alert(db, target)
    lead = make_user(Role.LEAD)
    login(lead)
    token = _create(client)["token"]
    asked = _bearer(token).post(f"/api/findings/{finding.id}/retest", json={})
    # On record as a request: nothing was sent, and the finding stays put.
    assert asked.status_code == 202, asked.text
    assert asked.json()["status"] == "open"
    assert site.hits == []
    (request,) = _entries(db, retest_approval.REQUEST_ACTION, finding.id)
    assert request.details["by_token"] is True
    assert request.details["waits_for"] == retest_approval.A_PERSON
    options = client.get(f"/api/findings/{finding.id}/retest-options").json()
    assert options["requested_at"] and options["requested_verify"] is False
    assert "person" in options["waits_for"]
    # A token asking again changes nothing…
    assert _bearer(token).post(f"/api/findings/{finding.id}/retest", json={}).status_code == 202
    assert site.hits == []
    # …and a person's call approves it.
    r = client.post(f"/api/findings/{finding.id}/retest", json={})
    assert r.status_code == 200 and r.json()["status"] == "retest"
    _settled(client, finding.id)
    assert site.hits
    (start,) = _entries(db, retest_approval.START_ACTION, finding.id)
    assert start.details["approval"]["approved_by"] == str(lead.id)
    options = client.get(f"/api/findings/{finding.id}/retest-options").json()
    assert options["requested_at"] is None and options["waits_for"] == ""


def test_where_the_policy_asks_for_two_the_one_who_asked_cannot_approve(
    client, db, make_user, login, make_project, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    finding = _alert(db, target)
    login(make_user(Role.ADMIN))
    _always(client)
    first = make_user(Role.LEAD, email="first@example.test")
    second = make_user(Role.TESTER, email="second@example.test")
    login(first)
    r = client.post(f"/api/findings/{finding.id}/retest", json={})
    assert r.status_code == 202 and r.json()["status"] == "open"
    # Asking twice is not approving.
    assert client.post(f"/api/findings/{finding.id}/retest", json={}).status_code == 202
    assert site.hits == []
    options = client.get(f"/api/findings/{finding.id}/retest-options").json()
    assert options["waits_for"] == retest_approval.SECOND_PERSON
    assert options["requested_by_name"]
    login(second)
    # A second person who asks for something else (to look, not to retest)
    # has asked, not approved.
    assert client.post(f"/api/findings/{finding.id}/verify", json={}).status_code == 202
    assert site.hits == []
    # The first person approves that one: two people, one of them each way.
    login(first)
    r = client.post(f"/api/findings/{finding.id}/verify", json={})
    assert r.status_code == 200, r.text
    _settled(client, finding.id)
    assert site.hits
    (start,) = _entries(db, retest_approval.START_ACTION, finding.id)
    assert start.details["verify"] is True
    assert start.details["approval"]["requested_by"] == str(second.id)
    assert start.details["approval"]["approved_by"] == str(first.id)


def test_a_request_does_not_stand_for_ever(db, make_user, make_project, site) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    finding = _alert(db, target)
    from app import audit

    audit.record(
        db,
        actor=make_user(Role.LEAD),
        action=retest_approval.REQUEST_ACTION,
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        details={},
    )
    db.commit()
    now = datetime.now(UTC)
    assert retest_approval.pending(db, finding, now=now) is not None
    late = now + retest_approval.REQUEST_STANDS + timedelta(hours=1)
    assert retest_approval.pending(db, finding, now=late) is None


def test_the_classes_include_signing_in_where_the_target_has_a_login(
    db, make_project, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    headers = _filed(db, target, test_class="security_headers", param="content-security-policy")
    assert retest_approval.classes_of(headers, target) == ["reads"]
    matrix = _filed(db, target, test_class="access_matrix")
    assert "signs_in" in retest_approval.classes_of(matrix, target)
    target.auth_kind = TargetAuthKind.FORM
    assert "signs_in" in retest_approval.classes_of(headers, target)
    probing = _filed(db, target, test_class="input_reflection", param="q")
    assert "probes" in retest_approval.classes_of(probing, target)


def test_a_round_an_api_token_starts_waits_for_a_person(
    client, db, make_user, login, make_project, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    finding = _alert(db, target)
    lead = make_user(Role.LEAD)
    login(lead)
    token = _create(client)["token"]
    pipeline = _bearer(token)
    r = pipeline.post(
        f"/api/projects/{target.project_id}/retest-rounds",
        json={"finding_ids": [str(finding.id)]},
    )
    assert r.status_code == 201, r.text
    round_id = r.json()["id"]
    assert r.json()["awaiting_approval"] is True
    assert r.json()["items"][0]["state"] == "waiting"
    assert site.hits == []
    # A token does not take it up either.
    refused = pipeline.post(f"/api/retest-rounds/{round_id}/resume", json={})
    assert refused.status_code == 403 and "waits for its approval" in refused.json()["detail"]
    assert site.hits == []
    db.expire_all()
    assert db.get(type(finding), finding.id).status == FindingStatus.OPEN
    # A person does.
    r = client.post(f"/api/retest-rounds/{round_id}/resume", json={})
    assert r.status_code == 200, r.text
    done = _round_over(client, round_id)
    assert done["awaiting_approval"] is False and site.hits
    (approval,) = _entries(db, retest_approval.ROUND_APPROVE_ACTION, round_id)
    assert approval.details["at"] == "resume"
    assert approval.details["approved_by"] == str(lead.id)
    assert "reads" in approval.details["impact_classes"]


def test_a_round_needs_its_second_person_where_the_policy_asks(
    client, db, make_user, login, make_project, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    finding = _alert(db, target)
    login(make_user(Role.ADMIN))
    _always(client)
    first = make_user(Role.LEAD, email="first@example.test")
    second = make_user(Role.TESTER, email="second@example.test")
    login(first)
    r = client.post(
        f"/api/projects/{target.project_id}/retest-rounds",
        json={"finding_ids": [str(finding.id)]},
    )
    assert r.status_code == 201 and r.json()["awaiting_approval"] is True
    round_id = r.json()["id"]
    refused = client.post(f"/api/retest-rounds/{round_id}/resume", json={})
    assert refused.status_code == 403
    assert retest_approval.SECOND_PERSON in refused.json()["detail"]
    assert site.hits == []
    login(second)
    assert client.post(f"/api/retest-rounds/{round_id}/resume", json={}).status_code == 200
    _round_over(client, round_id)
    assert site.hits
    (approval,) = _entries(db, retest_approval.ROUND_APPROVE_ACTION, round_id)
    assert approval.details["requested_by"] == str(first.id)
    assert approval.details["approved_by"] == str(second.id)
    # Approved once, it is taken up again by whoever may run scans.
    login(first)
    assert client.post(f"/api/retest-rounds/{round_id}/resume", json={}).status_code == 200


def test_a_person_s_round_is_approved_at_its_start_where_one_person_may(
    client, db, make_user, login, make_project, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    finding = _alert(db, target)
    lead = make_user(Role.LEAD)
    login(lead)
    r = client.post(
        f"/api/projects/{target.project_id}/retest-rounds",
        json={"finding_ids": [str(finding.id)]},
    )
    assert r.status_code == 201 and r.json()["awaiting_approval"] is False
    _round_over(client, r.json()["id"])
    (approval,) = _entries(db, retest_approval.ROUND_APPROVE_ACTION, r.json()["id"])
    assert approval.details["at"] == "start"
    assert approval.details["approved_by"] == str(lead.id)
