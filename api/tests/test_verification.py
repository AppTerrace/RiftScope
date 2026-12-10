"""Ownership verification: DNS TXT, /.well-known token, and signed letter."""

import io

import pytest

from app import verification
from app.rbac import Role
from tests.conftest import PASSWORD, FakeFetcher, FakeResolver


def _pdf() -> tuple[str, io.BytesIO, str]:
    return ("letter.pdf", io.BytesIO(b"%PDF-1.4 signed letter"), "application/pdf")


def test_instructions_expose_token_and_locations(client, make_user, login, make_target) -> None:
    target = make_target(verified=False)
    login(make_user(Role.LEAD))
    body = client.get(f"/api/targets/{target.id}/verification").json()
    assert body["token"] == "riftscope-site-verification=TESTTOKEN"
    assert body["dns_record_name"] == "_riftscope.api.example.test"
    assert body["well_known_url"] == "https://api.example.test/.well-known/riftscope-challenge.txt"


def test_dns_verification_succeeds(client, make_user, login, make_target, monkeypatch) -> None:
    target = make_target(verified=False)
    monkeypatch.setattr(
        verification,
        "default_resolver",
        FakeResolver({"_riftscope.api.example.test": ["riftscope-site-verification=TESTTOKEN"]}),
    )
    login(make_user(Role.LEAD))
    r = client.post(f"/api/targets/{target.id}/verify/dns")
    assert r.status_code == 200
    assert r.json()["verification_status"] == "verified"
    assert r.json()["verification_method"] == "dns_txt"


def test_dns_verification_fails_without_record(
    client, make_user, login, make_target, monkeypatch
) -> None:
    target = make_target(verified=False)
    monkeypatch.setattr(verification, "default_resolver", FakeResolver({}))
    login(make_user(Role.LEAD))
    r = client.post(f"/api/targets/{target.id}/verify/dns")
    assert r.status_code == 422
    assert "No TXT record" in r.json()["detail"]


def test_well_known_verification_succeeds(
    client, make_user, login, make_target, monkeypatch
) -> None:
    target = make_target(verified=False)
    url = "https://api.example.test/.well-known/riftscope-challenge.txt"
    monkeypatch.setattr(
        verification,
        "default_fetcher",
        FakeFetcher({url: (200, "riftscope-site-verification=TESTTOKEN\n")}),
    )
    login(make_user(Role.LEAD))
    r = client.post(f"/api/targets/{target.id}/verify/well-known")
    assert r.status_code == 200 and r.json()["verification_method"] == "well_known"


def test_well_known_wrong_token_fails(client, make_user, login, make_target, monkeypatch) -> None:
    target = make_target(verified=False)
    url = "https://api.example.test/.well-known/riftscope-challenge.txt"
    monkeypatch.setattr(verification, "default_fetcher", FakeFetcher({url: (200, "nope")}))
    login(make_user(Role.LEAD))
    assert client.post(f"/api/targets/{target.id}/verify/well-known").status_code == 422


def test_verification_requires_verify_permission(client, make_user, login, make_target) -> None:
    target = make_target(verified=False)
    login(make_user(Role.TESTER))  # Tester lacks targets:verify
    assert client.post(f"/api/targets/{target.id}/verify/dns").status_code == 403


def test_letter_flow_with_four_eyes(
    client, make_user, login, make_target, db, make_project
) -> None:
    lead_a = make_user(Role.LEAD, email="lead.a@example.test")
    eng = make_project(status="active")
    target = make_target(project=eng, created_by=lead_a)

    # lead_a uploads the letter.
    login(lead_a)
    r = client.put(f"/api/targets/{target.id}/verify/letter", files={"file": _pdf()})
    assert r.status_code == 200 and r.json()["verification_status"] == "pending_review"

    # lead_a cannot approve their own submission (four-eyes).
    assert client.post(f"/api/targets/{target.id}/verify/letter/approve").status_code == 403

    # A different verifier approves it.
    from fastapi.testclient import TestClient

    from app.main import create_app

    lead_b = make_user(Role.LEAD, email="lead.b@example.test")
    c2 = TestClient(create_app())
    c2.headers["X-RiftScope-CSRF"] = "1"
    c2.post("/api/auth/login", json={"email": lead_b.email, "password": PASSWORD})
    r = c2.post(f"/api/targets/{target.id}/verify/letter/approve")
    assert r.status_code == 200 and r.json()["verification_status"] == "verified"


def test_ready_requires_verified(client, make_user, login, make_target) -> None:
    target = make_target(verified=False)
    login(make_user(Role.LEAD))
    assert client.post(f"/api/targets/{target.id}/ready").status_code == 409


def test_mark_ready_then_revoke_drops_out_of_ready(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(verified=True)
    login(make_user(Role.LEAD))
    assert client.post(f"/api/targets/{target.id}/ready").json()["status"] == "ready"
    r = client.post(f"/api/targets/{target.id}/verification/revoke")
    assert r.status_code == 200
    assert r.json()["status"] == "draft"
    assert r.json()["verification_status"] == "revoked"


def test_attempts_are_recorded(client, make_user, login, make_target, monkeypatch) -> None:
    target = make_target(verified=False)
    monkeypatch.setattr(verification, "default_resolver", FakeResolver({}))
    login(make_user(Role.LEAD))
    client.post(f"/api/targets/{target.id}/verify/dns")  # fails
    attempts = client.get(f"/api/targets/{target.id}/attempts").json()
    assert len(attempts) == 1 and attempts[0]["outcome"] == "failed"


def test_create_target_rejects_bad_url(client, make_user, login, make_project) -> None:
    eng = make_project(status="active")
    login(make_user(Role.LEAD))
    r = client.post(
        f"/api/projects/{eng.id}/targets",
        json={"type": "web_app", "base_url": "ftp://x.example"},
    )
    assert r.status_code == 422


def test_list_all_targets_includes_gate(client, make_user, login, make_target) -> None:
    make_target(ready=True)
    make_target(verified=False)
    login(make_user(Role.TESTER))
    rows = client.get("/api/targets").json()
    assert len(rows) == 2
    assert {r["actionable"] for r in rows} == {True, False}
    assert all("project_name" in r for r in rows)


# ── Four-eyes: the approver must be a second person ──────────────────────────


def _session_for(user):
    from fastapi.testclient import TestClient

    from app.main import create_app

    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    r = c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return c


def test_letter_uploader_cannot_approve_their_own_upload(
    client, make_user, make_target, make_project
) -> None:
    """A second Lead could upload a letter for a colleague's target and approve
    it alone: only the target's creator was refused."""
    lead_a = make_user(Role.LEAD, email="lead.a@example.test")
    lead_b = make_user(Role.LEAD, email="lead.b@example.test")
    lead_c = make_user(Role.LEAD, email="lead.c@example.test")
    target = make_target(project=make_project(status="active"), created_by=lead_a)

    b = _session_for(lead_b)
    r = b.put(f"/api/targets/{target.id}/verify/letter", files={"file": _pdf()})
    assert r.status_code == 200 and r.json()["verification_status"] == "pending_review"

    approve = f"/api/targets/{target.id}/verify/letter/approve"
    assert b.post(approve).status_code == 403  # uploaded it
    assert _session_for(lead_a).post(approve).status_code == 403  # registered the target
    assert b.get(f"/api/targets/{target.id}").json()["verification_status"] == "pending_review"

    r = _session_for(lead_c).post(approve)  # neither: a genuine second pair of eyes
    assert r.status_code == 200 and r.json()["verification_status"] == "verified"


def test_shared_letter_uses_the_same_four_eyes_rule(
    client, make_user, make_target, make_project, db
) -> None:
    lead_a = make_user(Role.LEAD, email="lead.a@example.test")
    lead_b = make_user(Role.LEAD, email="lead.b@example.test")
    lead_c = make_user(Role.LEAD, email="lead.c@example.test")
    project = make_project(status="active")
    t1 = make_target(project=project, created_by=lead_a)
    t1.base_url, t1.hostname = "https://www.example.test", "www.example.test"
    db.commit()  # the fixture's URL is fixed, and unique within a project
    t2 = make_target(project=project, created_by=lead_a)

    b = _session_for(lead_b)
    r = b.put(
        f"/api/projects/{project.id}/verify/letter",
        files={"file": _pdf()},
        data={"target_ids": [str(t1.id), str(t2.id)]},
    )
    assert r.status_code == 200, r.text
    doc_id = r.json()[0]["letter_document_id"]
    shared = f"/api/projects/{project.id}/verify/letter/{doc_id}/approve"
    single = f"/api/targets/{t1.id}/verify/letter/approve"

    # Both routes refuse both the uploader and the registrant.
    for session in (b, _session_for(lead_a)):
        assert session.post(shared).status_code == 403
        assert session.post(single).status_code == 403
    r = _session_for(lead_c).post(shared)
    assert r.status_code == 200
    assert {t["verification_status"] for t in r.json()} == {"verified"}


@pytest.mark.parametrize("route", ["dns", "well-known"])
def test_failed_check_leaves_a_letter_in_review(
    client, make_user, login, make_target, make_project, monkeypatch, route
) -> None:
    """A failed DNS or well-known attempt used to reset the target to "pending",
    silently discarding a letter that was awaiting its reviewer."""
    lead_a = make_user(Role.LEAD, email="lead.a@example.test")
    target = make_target(project=make_project(status="active"), created_by=lead_a)
    monkeypatch.setattr(verification, "default_resolver", FakeResolver({}))
    monkeypatch.setattr(verification, "default_fetcher", FakeFetcher({}))
    login(lead_a)
    client.put(f"/api/targets/{target.id}/verify/letter", files={"file": _pdf()})

    assert client.post(f"/api/targets/{target.id}/verify/{route}").status_code == 422
    after = client.get(f"/api/targets/{target.id}").json()
    assert after["verification_status"] == "pending_review"
    # The reviewer can still approve it.
    lead_b = make_user(Role.LEAD, email="lead.b@example.test")
    r = _session_for(lead_b).post(f"/api/targets/{target.id}/verify/letter/approve")
    assert r.status_code == 200 and r.json()["verification_status"] == "verified"


def test_failed_check_still_marks_a_fresh_target_pending(
    client, make_user, login, make_target, monkeypatch
) -> None:
    target = make_target(verified=False)
    monkeypatch.setattr(verification, "default_resolver", FakeResolver({}))
    login(make_user(Role.LEAD))
    client.post(f"/api/targets/{target.id}/verify/dns")
    assert client.get(f"/api/targets/{target.id}").json()["verification_status"] == "pending"


# ── The well-known fetch obeys the egress policy (SSRF) ───────────────────────

CHALLENGE = "https://api.example.test/.well-known/riftscope-challenge.txt"
PUBLIC_IP = "93.184.216.34"


class _Sender:
    """Stands in for transport.pinned_send; records what would have been sent."""

    def __init__(self, status=200, body="riftscope-site-verification=TESTTOKEN", error=None):
        self.status, self.body, self.error = status, body, error
        self.calls: list[dict] = []

    def __call__(self, method, url, timeout, headers=None, body=None, *, ips=None):
        self.calls.append({"method": method, "url": url, "ips": ips})
        if self.error is not None:
            raise self.error
        return self.status, {}, self.body


def _fetcher(ips, sender=None):
    return verification.HttpxFetcher(resolver=lambda host: list(ips), sender=sender or _Sender())


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.10",
        "172.16.0.1",
        "169.254.10.10",
        "169.254.169.254",
        "::1",
        "fd00:ec2::254",
        "fe80::1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.5",
        "100.100.100.200",
        "0.0.0.0",  # noqa: S104 - an address under test, not a bind
        "not-an-address",
    ],
)
def test_fetcher_refuses_internal_addresses_by_default(ip) -> None:
    sender = _Sender()
    status, reason = _fetcher([ip], sender).get_text(CHALLENGE, verification.FetchPolicy())
    assert (status, reason) == (0, verification.FETCH_REFUSED)
    assert sender.calls == []  # nothing left the host


def test_fetcher_refuses_a_name_with_any_internal_address() -> None:
    sender = _Sender()
    fetcher = _fetcher([PUBLIC_IP, "10.0.0.5"], sender)
    assert fetcher.get_text(CHALLENGE, verification.FetchPolicy())[0] == 0
    assert sender.calls == []


def test_fetcher_sends_to_the_vetted_addresses_only() -> None:
    sender = _Sender()
    status, body = _fetcher([PUBLIC_IP], sender).get_text(CHALLENGE, verification.FetchPolicy())
    assert status == 200 and "TESTTOKEN" in body
    # Pinned: the transport is handed the addresses that were checked, so it
    # cannot resolve the name a second time to something else.
    assert sender.calls == [{"method": "GET", "url": CHALLENGE, "ips": [PUBLIC_IP]}]


def test_private_and_metadata_need_their_own_authorization() -> None:
    policy = verification.FetchPolicy
    private, metadata = _fetcher(["10.0.0.5"]), _fetcher(["169.254.169.254"])
    mapped = _fetcher(["::ffff:169.254.169.254"])

    assert private.get_text(CHALLENGE, policy(allow_private_ips=True))[0] == 200
    # Authorizing internal ranges does not authorize the metadata service…
    assert metadata.get_text(CHALLENGE, policy(allow_private_ips=True))[0] == 0
    assert mapped.get_text(CHALLENGE, policy(allow_private_ips=True))[0] == 0
    # …and the reverse.
    assert metadata.get_text(CHALLENGE, policy(allow_metadata_ip=True))[0] == 200
    assert private.get_text(CHALLENGE, policy(allow_metadata_ip=True))[0] == 0


def test_fetcher_reports_fixed_reasons_not_network_errors() -> None:
    boom = _Sender(error=ConnectionRefusedError("[Errno 111] refused by 10.9.8.7:6379"))
    status, reason = _fetcher([PUBLIC_IP], boom).get_text(CHALLENGE, verification.FetchPolicy())
    assert (status, reason) == (0, verification.FETCH_FAILED)
    assert "10.9.8.7" not in reason and "111" not in reason

    unresolved = _fetcher([]).get_text(CHALLENGE, verification.FetchPolicy())
    assert unresolved == (0, verification.FETCH_UNRESOLVED)


def test_fetcher_caps_what_it_returns() -> None:
    sender = _Sender(body="x" * 50_000)
    _, body = _fetcher([PUBLIC_IP], sender).get_text(CHALLENGE, verification.FetchPolicy())
    assert len(body) == verification.MAX_CHALLENGE_CHARS


def test_well_known_route_refuses_an_internal_target(
    client, make_user, login, make_target, monkeypatch, db
) -> None:
    """End to end: a target that resolves to the metadata service is not fetched,
    and the caller is told nothing about what is there."""
    target = make_target(verified=False)
    sender = _Sender(body="secret-credentials riftscope-site-verification=TESTTOKEN")
    monkeypatch.setattr(verification, "default_fetcher", _fetcher(["169.254.169.254"], sender))
    login(make_user(Role.LEAD))

    r = client.post(f"/api/targets/{target.id}/verify/well-known")
    assert r.status_code == 422
    assert r.json()["detail"] == f"Could not fetch {CHALLENGE}: {verification.FETCH_REFUSED}"
    assert sender.calls == []
    assert client.get(f"/api/targets/{target.id}").json()["verification_status"] == "pending"

    # The project's RoE flags are what open it up, exactly as for a scan.
    project = target.project
    project.allow_private_ips = True
    project.allow_metadata_ip = True
    db.commit()
    r = client.post(f"/api/targets/{target.id}/verify/well-known")
    assert r.status_code == 200 and r.json()["verification_method"] == "well_known"
    assert sender.calls[0]["ips"] == ["169.254.169.254"]


def test_well_known_route_passes_the_project_policy_to_the_fetcher(
    client, make_user, login, make_target, monkeypatch, db
) -> None:
    target = make_target(verified=False)
    fake = FakeFetcher({})
    monkeypatch.setattr(verification, "default_fetcher", fake)
    login(make_user(Role.LEAD))

    client.post(f"/api/targets/{target.id}/verify/well-known")
    target.project.allow_private_ips = True
    db.commit()
    client.post(f"/api/targets/{target.id}/verify/well-known")
    assert fake.policies == [
        verification.FetchPolicy(allow_private_ips=False, allow_metadata_ip=False),
        verification.FetchPolicy(allow_private_ips=True, allow_metadata_ip=False),
    ]


def test_default_fetcher_is_the_policy_enforcing_one() -> None:
    assert isinstance(verification.default_fetcher, verification.HttpxFetcher)
    # With nothing injected it refuses loopback without touching the network.
    status, reason = verification.default_fetcher.get_text(
        "http://127.0.0.1:1/.well-known/riftscope-challenge.txt", verification.FetchPolicy()
    )
    assert (status, reason) == (0, verification.FETCH_REFUSED)


def test_real_fetch_through_the_pinned_transport(vuln_server) -> None:
    """No fakes: the stock fetcher against a local server, which is reachable
    only when the project authorizes private addresses."""
    url = f"http://localhost:{vuln_server}/.well-known/riftscope-challenge.txt"
    fetcher = verification.HttpxFetcher()
    assert fetcher.get_text(url, verification.FetchPolicy()) == (0, verification.FETCH_REFUSED)
    status, body = fetcher.get_text(url, verification.FetchPolicy(allow_private_ips=True))
    assert status == 200 and "home" in body
    # A closed port fails with the fixed reason, not the socket error.
    dead = "http://localhost:1/.well-known/riftscope-challenge.txt"
    assert fetcher.get_text(dead, verification.FetchPolicy(allow_private_ips=True)) == (
        0,
        verification.FETCH_FAILED,
    )


# ── Verified and ready in one act ────────────────────────────────────────────


def _dns_ok(monkeypatch) -> None:
    monkeypatch.setattr(
        verification,
        "default_resolver",
        FakeResolver({"_riftscope.api.example.test": ["riftscope-site-verification=TESTTOKEN"]}),
    )


def _ready_records(db, target) -> list[dict]:
    from sqlalchemy import select

    from app.models import AuditLog

    return [
        row.details
        for row in db.scalars(
            select(AuditLog).where(
                AuditLog.action == "target.ready", AuditLog.target_id == target.id
            )
        )
    ]


def test_a_check_that_verifies_marks_the_target_ready(
    client, make_user, login, make_target, monkeypatch, db
) -> None:
    target = make_target(verified=False)
    _dns_ok(monkeypatch)
    login(make_user(Role.LEAD))
    r = client.post(f"/api/targets/{target.id}/verify/dns")
    assert r.status_code == 200
    assert r.json()["verification_status"] == "verified"
    assert r.json()["status"] == "ready"
    # Recorded as an act of its own, and as made with the verification.
    assert _ready_records(db, target) == [{"with": "verification"}]


def test_a_check_leaves_the_target_in_draft_when_asked_to(
    client, make_user, login, make_target, monkeypatch, db
) -> None:
    target = make_target(verified=False)
    _dns_ok(monkeypatch)
    login(make_user(Role.LEAD))
    r = client.post(f"/api/targets/{target.id}/verify/dns", json={"mark_ready": False})
    assert r.status_code == 200
    assert r.json()["verification_status"] == "verified"
    assert r.json()["status"] == "draft"
    assert _ready_records(db, target) == []
    # Marking it ready is then its own act, as before.
    assert client.post(f"/api/targets/{target.id}/ready").json()["status"] == "ready"


def test_a_failed_check_marks_nothing_ready(
    client, make_user, login, make_target, monkeypatch, db
) -> None:
    target = make_target(verified=False)
    monkeypatch.setattr(verification, "default_resolver", FakeResolver({}))
    login(make_user(Role.LEAD))
    assert client.post(f"/api/targets/{target.id}/verify/dns").status_code == 422
    db.refresh(target)
    assert target.status == "draft"
    assert _ready_records(db, target) == []


def test_a_retired_target_is_verified_but_stays_retired(
    client, make_user, login, make_target, monkeypatch, db
) -> None:
    target = make_target(verified=False)
    target.status = "retired"
    db.commit()
    _dns_ok(monkeypatch)
    login(make_user(Role.LEAD))
    r = client.post(f"/api/targets/{target.id}/verify/dns")
    assert r.status_code == 200
    assert r.json()["status"] == "retired"


def test_approving_a_letter_marks_its_target_ready_unless_asked_not_to(
    client, make_user, make_target, make_project, db
) -> None:
    lead_a = make_user(Role.LEAD, email="lead.a@example.test")
    lead_b = make_user(Role.LEAD, email="lead.b@example.test")
    project = make_project(status="active")
    t1 = make_target(project=project, created_by=lead_a)
    t1.base_url, t1.hostname = "https://www.example.test", "www.example.test"
    db.commit()
    t2 = make_target(project=project, created_by=lead_a)

    a, b = _session_for(lead_a), _session_for(lead_b)
    for t in (t1, t2):
        assert (
            a.put(f"/api/targets/{t.id}/verify/letter", files={"file": _pdf()}).status_code == 200
        )
    r = b.post(f"/api/targets/{t1.id}/verify/letter/approve")
    assert r.status_code == 200 and r.json()["status"] == "ready"
    r = b.post(f"/api/targets/{t2.id}/verify/letter/approve", json={"mark_ready": False})
    assert r.status_code == 200
    assert r.json()["verification_status"] == "verified" and r.json()["status"] == "draft"


def test_approving_a_shared_letter_marks_every_target_ready(
    client, make_user, make_target, make_project, db
) -> None:
    lead_a = make_user(Role.LEAD, email="lead.a@example.test")
    lead_b = make_user(Role.LEAD, email="lead.b@example.test")
    project = make_project(status="active")
    t1 = make_target(project=project, created_by=lead_a)
    t1.base_url, t1.hostname = "https://www.example.test", "www.example.test"
    db.commit()
    t2 = make_target(project=project, created_by=lead_a)
    r = _session_for(lead_a).put(
        f"/api/projects/{project.id}/verify/letter",
        files={"file": _pdf()},
        data={"target_ids": [str(t1.id), str(t2.id)]},
    )
    doc_id = r.json()[0]["letter_document_id"]
    r = _session_for(lead_b).post(f"/api/projects/{project.id}/verify/letter/{doc_id}/approve")
    assert r.status_code == 200
    assert {t["status"] for t in r.json()} == {"ready"}
    assert _ready_records(db, t1) == [{"with": "verification"}]


# ── The approval policy: "Letters need a second approver" ───────────────────


def _letters_need_a_second_approver(db, value: bool) -> None:
    from app.scanning import settings as scan_settings

    scan_settings.save(
        db, scan_settings.load(db).model_copy(update={"letter_second_approver": value}), None
    )
    db.commit()


def test_the_instructions_say_whether_a_letter_can_be_approved_here(
    client, make_user, login, make_target, db
) -> None:
    alone = make_user(Role.ADMIN, email="alone@example.test")
    target = make_target(verified=False, created_by=alone)
    login(alone)
    body = client.get(f"/api/targets/{target.id}/verification").json()
    # The policy as shipped, and nobody else to be the second person.
    assert body["letter_second_approver"] is True
    assert body["letter_other_reviewers"] == 0

    # A tester cannot verify; a lead can; one who was deactivated cannot.
    make_user(Role.TESTER, email="tester@example.test")
    gone = make_user(Role.LEAD, email="gone@example.test")
    gone.is_active = False
    make_user(Role.LEAD, email="lead@example.test")
    db.commit()
    assert (
        client.get(f"/api/targets/{target.id}/verification").json()["letter_other_reviewers"] == 1
    )

    _letters_need_a_second_approver(db, False)
    body = client.get(f"/api/targets/{target.id}/verification").json()
    assert body["letter_second_approver"] is False


def test_with_the_policy_off_the_uploader_approves_and_it_is_recorded_as_their_own(
    client, make_user, login, make_target, db
) -> None:
    from sqlalchemy import select

    from app.models import AuditLog

    alone = make_user(Role.ADMIN, email="alone@example.test")
    target = make_target(verified=False, created_by=alone)
    login(alone)
    assert (
        client.put(f"/api/targets/{target.id}/verify/letter", files={"file": _pdf()}).status_code
        == 200
    )
    # As shipped: refused, and the row and the inbox say so.
    assert client.get(f"/api/targets/{target.id}").json()["can_approve_letter"] is False
    assert client.get("/api/letters").json()[0]["can_approve"] is False
    assert client.post(f"/api/targets/{target.id}/verify/letter/approve").status_code == 403

    _letters_need_a_second_approver(db, False)
    assert client.get(f"/api/targets/{target.id}").json()["can_approve_letter"] is True
    [letter] = client.get("/api/letters").json()
    assert letter["can_approve"] is True and letter["cannot_approve_reason"] == ""
    r = client.post(f"/api/targets/{target.id}/verify/letter/approve")
    assert r.status_code == 200 and r.json()["verification_status"] == "verified"

    # It never reads as reviewed by a second person: the history and the audit log say whose it was.
    attempts = client.get(f"/api/targets/{target.id}/attempts").json()
    approved = next(a for a in attempts if a["outcome"] == "verified")
    assert approved["detail"] == (
        "Authorization letter approved by its uploader: no second approver, by the approval policy"
    )
    record = db.scalar(
        select(AuditLog).where(
            AuditLog.action == "target.verify.letter_approve", AuditLog.target_id == target.id
        )
    )
    assert record.details["second_approver"] is False


def test_with_the_policy_off_a_second_person_s_approval_is_still_recorded_as_one(
    client, make_user, make_target, make_project, db
) -> None:
    from sqlalchemy import select

    from app.models import AuditLog

    lead_a = make_user(Role.LEAD, email="lead.a@example.test")
    lead_b = make_user(Role.LEAD, email="lead.b@example.test")
    project = make_project(status="active")
    target = make_target(project=project, created_by=lead_a)
    _letters_need_a_second_approver(db, False)
    r = _session_for(lead_a).put(
        f"/api/projects/{project.id}/verify/letter",
        files={"file": _pdf()},
        data={"target_ids": [str(target.id)]},
    )
    doc_id = r.json()[0]["letter_document_id"]
    r = _session_for(lead_b).post(f"/api/projects/{project.id}/verify/letter/{doc_id}/approve")
    assert r.status_code == 200
    record = db.scalar(
        select(AuditLog).where(
            AuditLog.action == "target.verify.letter_approve", AuditLog.target_id == target.id
        )
    )
    assert record.details["second_approver"] is True
    attempts = _session_for(lead_b).get(f"/api/targets/{target.id}/attempts").json()
    assert (
        "by its uploader" not in next(a for a in attempts if a["outcome"] == "verified")["detail"]
    )


def test_the_letter_policy_is_not_part_of_a_scan_plan() -> None:
    from app.scanning import plan_basis

    assert "letter_second_approver" in plan_basis._NOT_IN_A_PLAN
