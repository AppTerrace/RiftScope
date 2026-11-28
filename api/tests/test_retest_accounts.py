"""A finding of a check that asks as an account, retested by the engine
(app/scanning/retest_accounts.py): the accounts it names are signed in and
what it was filed for is asked again — against the roles shop and its fixed
twin (tests/roles_app.py, ``Shop.fixed``)."""

import time
import uuid
from collections import Counter

import pytest
from sqlalchemy import select

from app import retests
from app.enums import Confidence, Severity
from app.models import Finding, FindingExchange, FindingRetest
from app.rbac import Role
from app.scanning import access_matrix, api_objects, design_checks, retest, retest_accounts
from app.scanning.access_matrix import NOBODY, Account
from tests.roles_app import ORDERS, PASSWORDS, Shop, serving
from tests.test_target_identities import _account, _finished, _login, _scan, _target


@pytest.fixture(autouse=True)
def _rounds_end():
    yield
    retests.wait_idle(20)


def _retest(c, finding_id, timeout: float = 30.0) -> dict:
    r = c.post(f"/api/findings/{finding_id}/retest", json={})
    assert r.status_code == 200, r.text
    deadline = time.time() + timeout
    while True:
        f = c.get(f"/api/findings/{finding_id}").json()
        if f["status"] != "retest":
            return f
        assert time.time() < deadline, "the retest did not end"
        time.sleep(0.1)


def _scanned(c, db, make_project, shop: Shop) -> tuple[object, dict]:
    """The shop scanned as admin, alice and bob: its findings by (path, CWE)."""
    target = _target(db, make_project, shop.port)
    assert c.put(f"/api/targets/{target.id}/auth", json=_login(shop, "admin")).status_code == 200
    _account(c, target, shop, "alice")
    _account(c, target, shop, "bob")
    planned = _scan(c, target)
    assert c.post(f"/api/scans/{planned['id']}/approve", json={}).status_code == 200
    assert _finished(c, planned["id"])["status"] == "completed"
    db.expire_all()
    found = db.scalars(select(Finding).where(Finding.target_id == target.id)).all()
    return target, {(f.endpoint, f.cwe): f for f in found}


def _records(db, finding_id) -> list[FindingRetest]:
    db.expire_all()
    return list(
        db.scalars(
            select(FindingRetest)
            .where(FindingRetest.finding_id == finding_id)
            .order_by(FindingRetest.created_at)
        )
    )


def test_a_page_served_to_another_account_is_retested_as_those_accounts(
    client, make_user, login, make_project, db
) -> None:
    with serving(Shop(logout_ends=False)) as shop:
        c = login(make_user(Role.ADMIN))
        _target_, by = _scanned(c, db, make_project, shop)
        users = by[("/admin/users", "CWE-862")]
        assert retest.is_retestable(users) is True
        options = c.get(f"/api/findings/{users.id}/retest-options").json()
        assert options["kind"] == "engine" and options["reason"] == ""

        # Unfixed: asked again as its owner and as the account it was served
        # to — a handful of requests, and no crawl.
        before = len(shop.requests)
        done = _retest(c, users.id)
        assert done["status"] == "reopened" and done["retest_reproduced"] is True
        sent = shop.requests[before:]
        asked = [path for _m, path, _who in sent if not path.startswith("/login")]
        assert Counter(asked)["/admin/users"] == 3  # its owner twice, the other once
        assert len(asked) <= access_matrix.AGAIN_REQUESTS + 4  # and the logged-in checks
        assert {m for m, path, _w in sent if not path.startswith("/login")} == {"GET"}
        record = _records(db, users.id)[-1]
        assert (record.kind, record.outcome) == ("engine", "still_there")
        assert record.status_before == "open" and record.status_after == "reopened"
        assert record.performed_by is not None
        kept = db.scalars(
            select(FindingExchange).where(
                FindingExchange.finding_id == users.id, FindingExchange.role == "retest"
            )
        ).all()
        assert kept and all(PASSWORDS["alice"] not in str(k.request_headers) for k in kept)
        assert not any(sid in str(k.request_headers) for k in kept for sid in shop.sessions)

        # The fixed twin: the page refuses the other account.
        shop.fixed = True
        done = _retest(c, users.id)
        assert done["status"] == "closed" and done["retest_reproduced"] is False
        record = _records(db, users.id)[-1]
        assert (record.kind, record.outcome, record.status_after) == ("engine", "fixed", "closed")
        listed = c.get(f"/api/findings/{users.id}/retests").json()
        assert [r["outcome"] for r in listed] == ["fixed", "still_there"]
        assert listed[0]["performed_by_name"]


def test_an_account_that_can_no_longer_sign_in_makes_the_retest_inconclusive(
    client, make_user, login, make_project, db
) -> None:
    with serving() as shop:
        c = login(make_user(Role.ADMIN))
        target, by = _scanned(c, db, make_project, shop)
        order = next(f for (path, cwe), f in by.items() if path.startswith("/orders/"))
        assert order.cwe == "CWE-639"
        named = retest_accounts.named_in(order, ["alice", "bob"])
        assert sorted(named) == ["alice", "bob"]
        # One of the two accounts the finding names has had its password changed.
        accounts = c.get(f"/api/targets/{target.id}/identities").json()
        alice = next(a for a in accounts if a["label"] == "alice")
        r = c.put(
            f"/api/targets/{target.id}/identities/{alice['id']}",
            json={**_login(shop, "alice"), "secret": "not-her-password"},
        )
        assert r.status_code == 200, r.text
        shop.fixed = True  # even fixed, it is not said to be: nobody could look
        done = _retest(c, order.id)
        assert done["status"] == "open" and done["retest_reproduced"] is None
        assert "account 'alice' could not sign in" in done["triage_note"]
        assert "not-her-password" not in done["triage_note"]
        record = _records(db, order.id)[-1]
        assert (record.kind, record.outcome) == ("engine", "inconclusive")
        assert "alice" in record.note


def test_the_other_kinds_of_account_finding_fixed_and_unfixed(
    client, make_user, login, make_project, db
) -> None:
    with serving(Shop(logout_ends=False)) as shop:
        c = login(make_user(Role.ADMIN))
        _target_, by = _scanned(c, db, make_project, shop)
        export = by[("/account/export", "CWE-306")]  # served to nobody
        logout = by[("/logout", "CWE-613")]  # a session that outlives its logout
        pages = by[("/", "CWE-306")]  # linked only after signing in
        order = by[(f"/orders/{ORDERS['alice']}", "CWE-639")]
        assert pages.param == access_matrix.OPEN_PAGES_PARAM
        for finding in (export, logout, pages, order):
            assert retest.why_not(finding) == "", finding.title
            done = _retest(c, finding.id)
            assert done["status"] == "reopened", (finding.title, done["triage_note"])
        # A logout is sent only for the session that was opened to be ended.
        assert shop.logins.count("admin") >= 1

        shop.fixed = True
        shop.logout_ends = True
        for finding in (export, logout, pages, order):
            done = _retest(c, finding.id)
            assert done["status"] == "closed", (finding.title, done["triage_note"])
            assert done["retest_reproduced"] is False


def test_a_retest_of_a_logout_finding_ends_no_session_but_its_own(
    client, make_user, login, make_project, db
) -> None:
    with serving(Shop(logout_ends=False)) as shop:
        c = login(make_user(Role.ADMIN))
        _target_, by = _scanned(c, db, make_project, shop)
        logouts = shop.logouts
        done = _retest(c, by[("/logout", "CWE-613")].id)
        assert done["status"] == "reopened"
        assert shop.logouts == logouts + 1


# ── The titles the questions are chosen by are the checks' own ───────────────


def test_the_titles_a_question_is_chosen_by_are_the_ones_the_checks_file() -> None:
    owner = Account("primary", 100, session=object(), own=True, name="admin")  # type: ignore[arg-type]
    lower = Account("alice", 10, session=object(), name="alice")  # type: ignore[arg-type]
    peer = Account("second", 100, session=object(), name="second")  # type: ignore[arg-type]

    class _Answer:
        status = 200
        text = ""
        exchange = None

    seen = access_matrix._Seen("http://t.example/admin/users", _Answer())  # type: ignore[arg-type]
    own: Counter[str] = Counter({"a": 1, "b": 1})
    titles = {
        access_matrix._finding(owner, viewer, seen, _Answer(), own).title  # type: ignore[arg-type]
        for viewer in (NOBODY, lower, peer)
    }
    assert titles == retest_accounts.PAGE_TITLES
    by_head = access_matrix._guarded_by_method(owner, lower, seen, _Answer(), _Answer())  # type: ignore[arg-type]
    assert by_head.title == retest_accounts.METHOD_TITLE

    class _Fn:
        path = "/api/orders/{id}"
        role = ""

    objects = {
        api_objects._served(_Fn(), "id", owner, viewer, _Answer(), _Answer(), {}, True).title  # type: ignore[arg-type]
        for viewer in (NOBODY, lower, peer)
    }
    assert objects == retest_accounts.OBJECT_TITLES
    assert design_checks.QUOTES == "Design rule "


def test_a_finding_the_engine_has_no_question_for_says_so(db) -> None:
    odd = Finding(
        id=uuid.uuid4(),
        title="Something of the access checks nobody has a question for",
        test_class="access_matrix",
        endpoint="/x",
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        engine="baseline",
    )
    assert retest_accounts.kind_of(odd) == ""
    assert "no question" in retest.why_not(odd)
    assert retests.how(odd) == ("person", retest.why_not(odd))


def test_a_session_left_idle_goes_to_a_person_and_identifiers_are_asked_with_a_sign_in() -> None:
    """The checks of 28 November, against what a retest can ask again: a
    session left idle is asked only when a long run ends, so a retest would
    always find it gone; how identifiers are made needs the second sign-in's
    identifier beside the account's own."""
    from types import SimpleNamespace

    from app.scanning import retest_accounts, session_checks

    idle = SimpleNamespace(
        test_class="session_management",
        title="Session is still signed in after a stated time without a request",
        evidence="",
    )
    assert retest_accounts.kind_of(idle) == ""
    counted = SimpleNamespace(
        test_class="session_management",
        title="Session identifier counts upwards from one sign-in to the next",
        evidence="",
    )
    assert retest_accounts.kind_of(counted) == retest_accounts.SESSION
    assert session_checks.part_of(counted.title) == session_checks.RENEWAL
    assert (
        session_checks.part_of(
            "Earlier session stays signed in after another sign-in, and no page says so"
        )
        == session_checks.RENEWAL
    )
    # What is read off a session with nothing sent stays the read part.
    assert session_checks.part_of("Session token carries no expiry") == session_checks.READ
