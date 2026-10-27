"""Ownership verification: DNS TXT, /.well-known token, and signed letter."""

import io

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
    client, make_user, login, make_target, db, make_engagement
) -> None:
    lead_a = make_user(Role.LEAD, email="lead.a@example.test")
    eng = make_engagement(status="active")
    target = make_target(engagement=eng, created_by=lead_a)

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


def test_create_target_rejects_bad_url(client, make_user, login, make_engagement) -> None:
    eng = make_engagement(status="active")
    login(make_user(Role.LEAD))
    r = client.post(
        f"/api/engagements/{eng.id}/targets",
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
    assert all("engagement_name" in r for r in rows)
