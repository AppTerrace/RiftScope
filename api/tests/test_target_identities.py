"""A target's further accounts (app/target_identities.py): kept as its own
login is, masked wherever it is, and used by a scan to ask as someone else —
end to end against the roles shop (tests/roles_app.py)."""

import time
import uuid
from datetime import UTC, datetime

from app.ai.redaction import credential_scrubber
from app.crypto import decrypt_json
from app.enums import (
    ProjectStatus,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    TargetStatus,
    TestClass,
    VerificationMethod,
    VerificationStatus,
)
from app.findings_scope import could_reobserve
from app.models import AuditLog, Finding, Scan, ScanRequest, Target, TargetIdentity, User
from app.rbac import Role
from app.scanning import retest
from app.scanning.planner import build_plan
from tests.roles_app import ORDERS, PASSWORDS, Shop, serving


def _target(db, make_project, port: int) -> Target:
    project = make_project(status=ProjectStatus.ACTIVE)
    project.allow_private_ips = True  # the RoE authorizes the loopback host
    db.commit()
    creator = db.query(User).first()
    target = Target(
        project_id=project.id,
        type="web_app",
        label="Roles shop",
        base_url=f"http://127.0.0.1:{port}/",
        hostname="127.0.0.1",
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
    )
    db.add(target)
    db.commit()
    return target


def _login(shop: Shop, user: str, **more) -> dict:
    return {
        "kind": "form",
        "secret": PASSWORDS[user],
        "login_url": f"{shop.url}/login",
        "username": user,
        "logged_in_url": f"{shop.url}/dashboard",
        "logged_in_contains": f"Signed in as {user}",
        **more,
    }


def _account(c, target, shop: Shop, user: str, rank: int = 10) -> dict:
    r = c.post(f"/api/targets/{target.id}/identities", json={"label": user, "rank": rank})
    assert r.status_code == 201, r.text
    r = c.put(f"/api/targets/{target.id}/identities/{r.json()['id']}", json=_login(shop, user))
    assert r.status_code == 200, r.text
    return r.json()


def _finished(c, scan_id: str, timeout: float = 180.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        scan = c.get(f"/api/scans/{scan_id}").json()
        if scan["status"] in ("completed", "failed", "killed", "blocked", "cancelled"):
            return scan
        time.sleep(0.1)
    raise AssertionError(f"scan did not finish: {scan['status']}")


def _scan(c, target, **body) -> dict:
    r = c.post(
        f"/api/targets/{target.id}/scans",
        json={"checks": ["access_matrix", "session_management"], "rate_per_second": 50, **body},
    )
    assert r.status_code == 201, r.text
    return r.json()


# ── keeping accounts ─────────────────────────────────────────────────────────


def test_an_account_is_kept_as_the_targets_own_login_is(
    client, make_user, login, make_project, db
) -> None:
    with serving() as shop:
        target = _target(db, make_project, shop.port)
        c = login(make_user(Role.ADMIN))
        base = f"/api/targets/{target.id}/identities"
        assert c.get(base).json() == []

        created = c.post(base, json={"label": "customer", "rank": 10})
        assert created.status_code == 201, created.text
        account = created.json()
        assert account["label"] == "customer" and account["rank"] == 10
        assert account["kind"] == "none" and account["secret_set"] is False

        saved = c.put(f"{base}/{account['id']}", json=_login(shop, "alice"))
        assert saved.status_code == 200, saved.text
        out = saved.json()
        assert out["kind"] == "form" and out["secret_set"] is True
        assert out["config"]["username"] == "alice"
        # The secret is in no answer, and encrypted where it is kept.
        assert PASSWORDS["alice"] not in saved.text and PASSWORDS["alice"] not in c.get(base).text
        row = db.get(TargetIdentity, uuid.UUID(account["id"]))
        assert PASSWORDS["alice"].encode() not in row.auth_secret_enc
        assert decrypt_json(row.auth_secret_enc) == {"password": PASSWORDS["alice"]}
        # …nor in the audit log, which says who changed what.
        entries = db.query(AuditLog).filter(AuditLog.action.like("target.identity.%")).all()
        assert {e.action for e in entries} == {"target.identity.add", "target.identity.update"}
        assert all(PASSWORDS["alice"] not in str(e.details) for e in entries)

        # An edit that sends no secret keeps the stored one; label and rank change with it.
        kept = c.put(
            f"{base}/{account['id']}",
            json={**_login(shop, "alice"), "secret": None, "label": "buyer", "rank": 20},
        )
        assert kept.status_code == 200 and kept.json()["label"] == "buyer"
        assert kept.json()["rank"] == 20 and kept.json()["secret_set"] is True

        # It signs in — through the same gate and egress boundary a scan uses.
        tested = c.post(f"{base}/{account['id']}/test")
        assert tested.status_code == 200 and tested.json()["ok"] is True, tested.text
        assert PASSWORDS["alice"] not in tested.text
        wrong = c.post(
            f"{base}/{account['id']}/test", json={**_login(shop, "alice"), "secret": "nope"}
        )
        assert wrong.json()["ok"] is False
        assert shop.logins.count("alice") == 1

        # Names that mean something else, and names already taken, are refused.
        for label in ("primary", "Nobody", "anonymous", "buyer"):
            assert c.post(base, json={"label": label}).status_code == 409, label
        assert c.post(base, json={"label": "<b>x</b>"}).status_code == 422
        assert c.post(base, json={"label": "ok", "rank": 1001}).status_code == 422
        # A handful, not a directory.
        for n in range(4):
            assert c.post(base, json={"label": f"extra-{n}"}).status_code == 201
        assert c.post(base, json={"label": "one-too-many"}).status_code == 409

        # Removing it removes its credentials.
        assert c.delete(f"{base}/{account['id']}").status_code == 204
        assert db.query(TargetIdentity).filter_by(id=uuid.UUID(account["id"])).count() == 0
        assert c.get(f"{base}/{account['id']}").status_code == 404


def test_who_may_manage_accounts(client, make_user, login, make_target, db) -> None:
    target = make_target(ready=True)
    tester = login(make_user(Role.TESTER, email="tester@example.test"))
    base = f"/api/targets/{target.id}/identities"
    assert tester.get(base).status_code == 403
    assert tester.post(base, json={"label": "customer"}).status_code == 403
    admin = login(make_user(Role.ADMIN, email="admin@example.test"))
    account = admin.post(base, json={"label": "customer"}).json()
    # Another target's account is not this target's.
    other = Target(
        project_id=target.project_id,
        type="web_app",
        label="Other",
        base_url="https://other.example.test",
        hostname="other.example.test",
        verification_token="x",
        created_by=target.created_by,
    )
    db.add(other)
    db.commit()
    assert admin.get(f"/api/targets/{other.id}/identities/{account['id']}").status_code == 404
    # A target goes with everything kept under it.
    assert admin.delete(f"/api/targets/{target.id}").status_code in (200, 204)
    db.expire_all()
    assert db.query(TargetIdentity).count() == 0


def test_accounts_need_the_edition_that_scans_signed_in(
    client, make_user, login, make_target, community
) -> None:
    target = make_target(ready=True)
    c = login(make_user(Role.ADMIN))
    r = c.post(f"/api/targets/{target.id}/identities", json={"label": "customer"})
    assert r.status_code in (402, 403), r.text


def test_every_accounts_secret_is_masked_before_a_model(
    client, make_user, login, make_project, db
) -> None:
    with serving() as shop:
        target = _target(db, make_project, shop.port)
        c = login(make_user(Role.ADMIN))
        assert (
            c.put(f"/api/targets/{target.id}/auth", json=_login(shop, "admin")).status_code == 200
        )
        _account(c, target, shop, "alice")
        db.expire_all()
        scrub = credential_scrubber(db, target.project_id)
        text = scrub(f"tried {PASSWORDS['alice']} and {PASSWORDS['admin']} as alice")
        assert PASSWORDS["alice"] not in text and PASSWORDS["admin"] not in text
        assert text.count("[REDACTED:credential]") == 2
        # A user name is shown in the app; it is not a secret.
        assert "as alice" in text


# ── asking as them ───────────────────────────────────────────────────────────


def test_a_scan_asks_as_each_account_and_as_nobody(
    client, make_user, login, make_project, db
) -> None:
    with serving(Shop(logout_ends=False)) as shop:
        target = _target(db, make_project, shop.port)
        c = login(make_user(Role.ADMIN))
        assert (
            c.put(f"/api/targets/{target.id}/auth", json=_login(shop, "admin")).status_code == 200
        )
        _account(c, target, shop, "alice")
        _account(c, target, shop, "bob")

        planned = _scan(c, target)
        plan = planned["plan"]
        assert plan["test_classes"] == ["access_matrix", "session_management"]
        assert plan["accounts"] == [
            {"label": "primary", "rank": 100},
            {"label": "alice", "rank": 10},
            {"label": "bob", "rank": 10},
        ]
        notes = " ".join(plan["notes"])
        assert "as each account ('primary', 'alice', 'bob')" in notes
        assert "signed out by the target's logout address" in notes
        assert shop.requests == []  # a plan sends nothing

        assert c.post(f"/api/scans/{planned['id']}/approve", json={}).status_code == 200
        scan = _finished(c, planned["id"])
        assert scan["status"] == "completed", scan
        assert scan["partial_reason"] == "", scan["partial_reason"]
        # Every account signed in by its form: the page's storage was not read,
        # and the run says so for the case that rests on it (app/methodology.py).
        assert scan["engines"]["session_management"]["subtests"] == {
            "storage": "not_run: no account was signed in by the scan's browser",
            "remember_me": "not_run: no login of the run offered to remember the visitor",
            "sign_in_flow": "not_run: no sign-in through an identity provider was traced",
        }

        db.expire_all()
        found = db.query(Finding).filter(Finding.target_id == target.id).all()
        by = {(f.endpoint, f.cwe): f for f in found}
        assert by[("/admin/users", "CWE-862")].test_class == "access_matrix"
        assert ("/admin/reports", "CWE-862") not in by
        assert (f"/orders/{ORDERS['alice']}", "CWE-639") in by
        assert not any(endpoint.startswith("/invoices/") for endpoint, _cwe in by)
        assert by[("/account/export", "CWE-306")].severity.value == "high"
        assert by[("/logout", "CWE-613")].test_class == "session_management"

        # What was asked is on record: for the coverage, and for what a later
        # scan may say is no longer there.
        matrix = scan["engines"]["access_matrix"]
        assert matrix["complete"] is True and matrix["accounts"] == ["primary", "alice", "bob"]
        assert "nobody" in matrix["asked"]["/admin/users"]
        row = db.get(Scan, uuid.UUID(scan["id"]))
        assert could_reobserve(row, by[("/admin/users", "CWE-862")]) is True
        elsewhere = Finding(
            target_id=target.id,
            endpoint="/admin/never-asked",
            test_class="access_matrix",
            cwe="CWE-862",
        )
        assert could_reobserve(row, elsewhere) is False
        # One finding's retest signs in the accounts it names and asks what it
        # was filed for again (tests/test_retest_accounts.py).
        assert retest.is_retestable(by[("/admin/users", "CWE-862")]) is True

        # The request log shows nobody's session, password or user's cookie.
        logged = " ".join(r.url for r in db.query(ScanRequest).filter_by(scan_id=row.id))
        for secret in (*PASSWORDS.values(), *shop.sessions):
            assert secret not in logged
        evidence = " ".join(f"{f.evidence} {f.description}" for f in found)
        for secret in (*PASSWORDS.values(), *shop.sessions):
            assert secret not in evidence
        # Nothing but GETs, and the accounts' logins.
        assert {m for m, path, _w in shop.requests if not path.startswith("/login")} == {"GET"}
        # Each account signed in once; one of the customers once more, to be signed out.
        assert shop.logins.count("admin") == 1 and shop.logouts == 1
        assert shop.logins.count("alice") + shop.logins.count("bob") == 3


def test_an_account_that_cannot_sign_in_is_said_and_the_scan_goes_on(
    client, make_user, login, make_project, db
) -> None:
    with serving() as shop:
        target = _target(db, make_project, shop.port)
        c = login(make_user(Role.ADMIN))
        c.put(f"/api/targets/{target.id}/auth", json=_login(shop, "admin"))
        account = _account(c, target, shop, "alice")
        c.put(
            f"/api/targets/{target.id}/identities/{account['id']}",
            json={**_login(shop, "alice"), "secret": "not-her-password"},
        )
        planned = _scan(c, target, checks=["access_matrix"])
        assert c.post(f"/api/scans/{planned['id']}/approve", json={}).status_code == 200
        scan = _finished(c, planned["id"])
        assert scan["status"] == "completed"
        assert "account 'alice' could not sign in" in scan["partial_reason"]
        assert "not-her-password" not in scan["partial_reason"]
        # The scan's own account was still asked for as nobody.
        assert scan["engines"]["access_matrix"]["accounts"] == ["primary"]
        db.expire_all()
        assert db.query(Finding).filter_by(cwe="CWE-306").count() >= 1


def test_a_plan_is_for_the_accounts_it_was_made_with(
    client, make_user, login, make_project, db
) -> None:
    with serving() as shop:
        target = _target(db, make_project, shop.port)
        c = login(make_user(Role.ADMIN))
        c.put(f"/api/targets/{target.id}/auth", json=_login(shop, "admin"))
        _account(c, target, shop, "alice")
        planned = _scan(c, target)
        # Another account since: nobody has seen who this plan would ask as.
        _account(c, target, shop, "bob")
        r = c.post(f"/api/scans/{planned['id']}/approve", json={})
        assert r.status_code == 409 and "further accounts" in r.text
        db.expire_all()
        assert db.get(Scan, uuid.UUID(planned["id"])).status == ScanStatus.BLOCKED
        assert shop.requests == []
        # A plan that asks as no account is not touched by them.
        other = c.post(
            f"/api/targets/{target.id}/scans",
            json={"checks": ["security_headers"], "rate_per_second": 50},
        ).json()
        assert c.post(f"/api/scans/{other['id']}/approve", json={}).status_code == 200
        _finished(c, other["id"])


def test_the_account_checks_are_planned_only_where_the_scan_signs_in(make_target, db) -> None:
    target = make_target(ready=True)
    anonymous = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, target)
    assert TestClass.ACCESS_MATRIX not in anonymous.test_classes
    assert TestClass.SESSION_MANAGEMENT not in anonymous.test_classes
    assert anonymous.accounts == [] and "accounts" not in anonymous.as_dict()
    named = build_plan(
        ScanProfile.FULL, ScanIntensity.ACTIVE, target, only_checks=[TestClass.ACCESS_MATRIX]
    )
    assert named.test_classes == []
    assert any("no account to ask as" in n for n in named.notes)

    target.auth_kind = "header"
    target.auth_config = {"header_name": "Authorization", "rank": 40}
    signed = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, target)
    assert TestClass.ACCESS_MATRIX in signed.test_classes
    assert TestClass.SESSION_MANAGEMENT in signed.test_classes
    assert signed.accounts == [{"label": "primary", "rank": 40}]
    assert any("This target has one account" in n for n in signed.notes)
    # Passive stays what it was: reads of the base address.
    passive = build_plan(ScanProfile.FULL, ScanIntensity.PASSIVE, target)
    assert TestClass.ACCESS_MATRIX not in passive.test_classes
    # Each further account is counted: its crawl, and its login.
    account = TargetIdentity(
        label="customer",
        rank=10,
        auth_kind="form",
        auth_config={"login_url": "https://api.example.test/login", "prefetch_login": True},
    )
    empty = TargetIdentity(label="unused", rank=5, auth_kind="none", auth_config={})
    with_account = build_plan(
        ScanProfile.FULL, ScanIntensity.ACTIVE, target, accounts=[account, empty]
    )
    assert [a["label"] for a in with_account.accounts] == ["primary", "customer"]
    assert with_account.estimated_requests > signed.estimated_requests
