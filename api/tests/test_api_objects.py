"""An object of one account, asked for and written to as another
(app/scanning/api_objects.py), against ``objects_api.py``: what is found in
a function with the weakness, that nothing is found in the one beside it
that is sound, what is refused without both keys, the bounds, and that what
a test changed is put back.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.enums import Confidence, Severity, TargetAuthKind
from app.scanning import api_objects, attacks
from app.scanning.access_matrix import NOBODY, Account
from app.scanning.api_attacks import functions_of
from app.scanning.auth import AuthSession, build_auth_spec
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient
from tests.objects_api import PASSWORDS, Api, scoped, serving

RANK = {"alice": 50, "bob": 50, "root": 100}


def _session(api: Api, name: str) -> AuthSession:
    spec = build_auth_spec(
        kind=TargetAuthKind.FORM,
        config={
            "login_url": f"{api.url}/login",
            "login_format": "json",
            "username_field": "username",
            "password_field": "password",
            "username": name,
            "prefetch_login": False,
            "logged_in_url": f"{api.url}/me",
            "logged_in_contains": name,
        },
        secret={"password": PASSWORDS[name]},
    )
    return AuthSession(spec, api.url)


def _run(api: Api, *names: str, destructive: bool = True, max_requests: int = 0):
    """The scan's client signed in as the first of ``names`` and handed the
    rest as further accounts. (client, accounts)"""
    now = datetime.now(UTC)
    own = _session(api, names[0])
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=destructive,
        ),
        rate_limiter=RateLimiter(1000.0),
        max_requests=max_requests,
        timeout=8.0,
        auth=own,
    )
    client.prepare()
    accounts = [Account("primary", RANK[names[0]], own, own=True, name=names[0])]
    for name in names[1:]:
        session = _session(api, name)
        client.sign_in(session, name)
        accounts.append(Account(name, RANK[name], session, name=name))
    return client, accounts


@pytest.fixture
def api():
    with serving() as served:
        yield served


def _titles(found) -> list[str]:
    return [f.title for f in found]


# ── Reading ──────────────────────────────────────────────────────────────────


def test_an_object_of_one_account_served_to_another_is_found(api) -> None:
    client, accounts = _run(api, "alice", "bob")
    found = list(api_objects.check_reads(client, api.url, functions_of(scoped("notes")), accounts))
    (leak,) = found
    assert leak.title == "Object of one account is served to another by the API"
    assert (leak.cwe, leak.severity, leak.confidence) == ("CWE-639", Severity.HIGH, Confidence.HIGH)
    assert (leak.endpoint, leak.param) == ("/notes/{id}", "id")
    # It names the accounts by their labels and the object's fields — and no
    # value of one: not the note's text, not whose user name it is.
    assert "'primary'" in leak.evidence or "'bob'" in leak.evidence
    assert "id, owner, text, title" in leak.evidence
    for value in ("for alice", "for bob", "Alice's note", "Bob's note"):
        assert value not in leak.evidence + leak.description
    # What showed it: the other account's answer, and the owner's own.
    roles = [(p.role, p.exchange.who) for p in leak.proof]
    assert roles[0][0] == "proof" and roles[1][0] == "compared"
    assert {who for _role, who in roles} == {"", "bob"}
    # Only reads were sent.
    assert {method for method, _path, _who in api.received} <= {"GET", "POST"}
    assert [r for r in api.sent("POST") if r[1] != "/login"] == []


def test_an_object_served_without_a_session_is_found_as_that(api) -> None:
    client, accounts = _run(api, "alice", "bob")
    found = list(api_objects.check_reads(client, api.url, functions_of(scoped("files")), accounts))
    (leak,) = found
    assert leak.title == "Object of an account is served by the API without a session"
    assert (leak.cwe, leak.endpoint) == ("CWE-306", "/files/{id}")
    assert leak.proof[0].exchange.who == "anonymous"
    assert "5550101" not in leak.evidence and "5550102" not in leak.evidence


@pytest.mark.parametrize("kind", ["orders", "teams", "products"])
def test_nothing_is_found_where_the_function_is_sound(api, kind) -> None:
    """An order is served to its owner only; a team two accounts share is
    theirs both; a product is nobody's."""
    client, accounts = _run(api, "alice", "bob")
    limits: list[str] = []
    found = list(
        api_objects.check_reads(
            client, api.url, functions_of(scoped(kind)), accounts, limits=limits
        )
    )
    assert found == []
    if kind == "orders":
        # It was asked: as the other account, and as nobody.
        asked = {who for method, path, who in api.received if path.startswith("/orders/1")}
        assert {"alice", "bob", "nobody"} <= asked or {"bob", "nobody"} <= asked


def test_with_one_account_its_objects_are_still_asked_for_as_nobody(api) -> None:
    client, accounts = _run(api, "alice")
    found = list(
        api_objects.check_reads(client, api.url, functions_of(scoped("files", "notes")), accounts)
    )
    # The file is served to nobody; the note asks for a session, and there is
    # no second account to ask as.
    assert _titles(found) == ["Object of an account is served by the API without a session"]


def test_reading_is_bounded(api) -> None:
    client, accounts = _run(api, "alice", "bob", "root")
    functions = functions_of(scoped("notes", "orders", "files", "teams", "products"))
    before = client.request_count
    list(api_objects.check_reads(client, api.url, functions, accounts))
    assert client.request_count - before <= api_objects.request_bound(len(accounts), functions)
    assert api_objects.request_bound(3, functions) == 5 * (3 + api_objects.MAX_OWNERS * 5)


# ── Writing ──────────────────────────────────────────────────────────────────


def test_a_write_by_another_account_is_found_and_put_back(api) -> None:
    client, accounts = _run(api, "alice", "bob")
    before = api.snapshot()
    found = list(api_objects.check_writes(client, api.url, functions_of(scoped("notes")), accounts))
    changed = [f for f in found if "change an object" in f.title]
    (finding,) = changed
    assert (finding.cwe, finding.severity, finding.confidence) == (
        "CWE-639",
        Severity.HIGH,
        Confidence.HIGH,
    )
    assert (finding.endpoint, finding.param) == ("/notes/{id}", "PUT id")
    assert "Put back as its owner." in finding.evidence
    assert "text" in finding.evidence or "title" in finding.evidence
    # What the test wrote is gone again: every note reads as it did.
    after = api.snapshot()
    assert {k: v for k, v in after["notes"].items() if k in before["notes"]} == before["notes"]
    said = " ".join(attacks.notes_for(client, api_objects._ACCESS))
    assert "sent back what it held" in said


def test_nothing_is_written_where_the_function_checks_whose_the_object_is(api) -> None:
    client, accounts = _run(api, "alice", "bob")
    before = api.snapshot()
    found = list(
        api_objects.check_writes(client, api.url, functions_of(scoped("orders")), accounts)
    )
    assert found == []
    assert api.snapshot()["orders"] == before["orders"]
    # It was tried, and refused.
    assert any(who != "nobody" for _m, path, who in api.sent("PUT", "/orders/"))


def test_a_password_set_by_another_account_is_found_and_set_back(api) -> None:
    client, accounts = _run(api, "alice", "bob")
    found = list(api_objects.check_writes(client, api.url, functions_of(scoped("users")), accounts))
    takeover = [f for f in found if "set another account's password" in f.title]
    (finding,) = takeover
    assert finding.title == "API function lets one account set another account's password"
    assert (finding.severity, finding.cwe) == (Severity.CRITICAL, "CWE-639")
    assert finding.endpoint == "/users/{username}/password"
    assert "Set back; the account signs in again." in finding.evidence
    # Neither password is in what is written of it.
    for secret in PASSWORDS.values():
        assert secret not in finding.evidence + finding.description
    # Every account signs in as it did.
    assert api.snapshot()["passwords"] == PASSWORDS
    # The e-mail beside it was found too, and put back.
    assert any("change an object" in f.title for f in found)
    assert api.snapshot()["emails"]["alice"] == "alice@example.test"
    assert api.snapshot()["emails"]["bob"] == "bob@example.test"


SURVIVES = "Session stays signed in after the account's password is changed"


def test_a_session_that_survives_the_password_change_is_found_between_change_and_restore(
    api,
) -> None:
    """The one place a run changes a password is also where it can ask what
    became of the session opened before (session_lifetime.py)."""
    client, accounts = _run(api, "alice", "bob")
    found = list(api_objects.check_writes(client, api.url, functions_of(scoped("users")), accounts))
    (survived,) = [f for f in found if f.title == SURVIVES]
    assert (survived.cwe, survived.severity) == ("CWE-613", Severity.MEDIUM)
    assert survived.confidence == Confidence.HIGH  # the marker text was there
    assert (survived.endpoint, survived.param) == ("/me", "password-change")
    assert "PUT /users/{username}/password" in survived.evidence
    assert survived.test_class == "api_access_control"
    for secret in (*PASSWORDS.values(), *api.tokens):
        assert secret not in survived.evidence + survived.description
    # Asked with what the session held, sent as it was: nobody was signed in
    # again for the answer, and the password is the account's own again.
    assert api.snapshot()["passwords"] == PASSWORDS


def test_a_password_change_that_ends_the_earlier_sessions_is_not_a_finding() -> None:
    with serving(Api(password_ends_sessions=True)) as api:
        client, accounts = _run(api, "alice", "bob")
        found = list(
            api_objects.check_writes(client, api.url, functions_of(scoped("users")), accounts)
        )
        assert SURVIVES not in _titles(found)
        # The takeover is still found, and still set back.
        assert "API function lets one account set another account's password" in _titles(found)
        assert api.snapshot()["passwords"] == PASSWORDS


def test_a_function_that_writes_to_the_caller_s_own_is_not_a_finding_and_changes_nothing(
    api,
) -> None:
    """``PUT /accounts/{name}/password`` sets the caller's password whoever
    is named. Sent as another account with that account's own password, it
    has set it to what it was."""
    client, accounts = _run(api, "alice", "bob")
    found = list(
        api_objects.check_writes(client, api.url, functions_of(scoped("accounts")), accounts)
    )
    assert found == []
    assert api.snapshot()["passwords"] == PASSWORDS
    assert api.snapshot()["emails"] == {
        "alice": "alice@example.test",
        "bob": "bob@example.test",
        "root": "root@example.test",
    }


def test_only_an_object_the_run_made_is_removed_as_another(api) -> None:
    client, accounts = _run(api, "alice", "bob")
    before = api.snapshot()
    found = list(
        api_objects.check_writes(client, api.url, functions_of(scoped("notes", "orders")), accounts)
    )
    removed = [f for f in found if "remove an object" in f.title]
    (finding,) = removed
    assert finding.endpoint == "/notes/{id}" and finding.cwe == "CWE-639"
    assert "one this run made" in finding.description
    after = api.snapshot()
    # Every note and order that was there before is there still, as it was…
    assert {k: v for k, v in after["notes"].items() if k in before["notes"]} == before["notes"]
    assert {k: v for k, v in after["orders"].items() if k in before["orders"]} == before["orders"]
    # …and what the run made is gone: the note by the one who should not have
    # been able to, the order by the one who made it.
    assert set(after["notes"]) == set(before["notes"])
    assert set(after["orders"]) == set(before["orders"])
    deleted = {path for _m, path, _who in api.sent("DELETE")}
    assert all(int(path.rsplit("/", 1)[1]) > 100 for path in deleted)


def test_without_both_keys_nothing_is_written(api) -> None:
    client, accounts = _run(api, "alice", "bob", destructive=False)
    before = api.snapshot()
    functions = functions_of(scoped("notes", "users", "orders", "accounts"))
    found = list(api_objects.check_writes(client, api.url, functions, accounts))
    assert found == []
    assert api.snapshot() == before
    for method in ("PUT", "PATCH", "DELETE"):
        assert api.sent(method) == []
    assert [r for r in api.sent("POST") if r[1] != "/login"] == []


def test_with_one_account_nothing_is_written_and_the_class_says_so(api) -> None:
    client, accounts = _run(api, "alice")
    found = list(api_objects.check_writes(client, api.url, functions_of(scoped("notes")), accounts))
    assert found == [] and api.sent("PUT") == []
    assert "one account with a session" in " ".join(attacks.notes_for(client, api_objects._ACCESS))


def test_writing_is_bounded(api) -> None:
    client, accounts = _run(api, "alice", "bob", "root")
    functions = functions_of(scoped("notes", "orders", "users", "accounts"))
    before = client.request_count
    list(api_objects.check_writes(client, api.url, functions, accounts))
    assert client.request_count - before <= api_objects.write_bound(functions)


def test_who_an_object_is_asked_for_as() -> None:
    root, alice, bob = (
        Account("root", 100, object(), name="root"),  # type: ignore[arg-type]
        Account("alice", 50, object(), name="alice"),  # type: ignore[arg-type]
        Account("bob", 50, object(), name="bob"),  # type: ignore[arg-type]
    )
    # Nobody first, then the accounts of the same rank and below — never one above.
    assert api_objects._askers(alice, [root, alice, bob]) == [NOBODY, bob]
    assert api_objects._askers(root, [root, alice, bob]) == [NOBODY, alice, bob]
    assert api_objects._split("/users/{name}/email") == ("/users", "name", "/email")
    assert api_objects._split("/a/b") is None and api_objects._split("/a/x{id}") is None


# ── A whole scan ─────────────────────────────────────────────────────────────


def test_a_scan_of_approved_functions_asks_and_writes_as_another_account(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    """The functions of an API are approved in the catalog, the target has a
    second account, and a scan with both keys finds what another account is
    served and may change — says so in its plan first, leaves the sound
    functions alone, and puts back what it changed."""
    from app.rbac import Role
    from tests.objects_api import openapi_document
    from tests.test_destructive import _destructive_target, _wait

    monkeypatch.setattr(attacks, "DELAY_SECONDS", 1)

    def login_of(api: Api, name: str) -> dict:
        return {
            "kind": "form",
            "login_url": f"{api.url}/login",
            "login_format": "json",
            "username_field": "username",
            "password_field": "password",
            "username": name,
            "secret": PASSWORDS[name],
            "prefetch_login": False,
            "logged_in_url": f"{api.url}/me",
            "logged_in_contains": name,
            "rank": RANK[name],
        }

    with serving() as api:
        target = _destructive_target(db, make_project, api.port, granted=True)
        target.base_url = api.url
        target.hostname = "127.0.0.1"
        db.commit()
        login(make_user(Role.LEAD))
        r = client.post(
            f"/api/targets/{target.id}/specs/text",
            json={"filename": "objects.openapi.json", "content": openapi_document()},
        )
        assert r.status_code == 201, r.text
        spec = r.json()
        ids = [f["id"] for f in spec["functions"]]
        assert client.post(f"/api/specs/{spec['id']}/approve", json={}).status_code == 200
        r = client.put(f"/api/targets/{target.id}/auth", json=login_of(api, "alice"))
        assert r.status_code == 200, r.text

        def add_account(name: str) -> None:
            r = client.post(
                f"/api/targets/{target.id}/identities", json={"label": name, "rank": RANK[name]}
            )
            assert r.status_code == 201, r.text
            r = client.put(
                f"/api/targets/{target.id}/identities/{r.json()['id']}", json=login_of(api, name)
            )
            assert r.status_code == 200, r.text

        add_account("bob")

        before = api.snapshot()
        body = {
            "profile": "focus",
            "intensity": "active",
            "destructive": True,
            "function_ids": ids,
            "rate_per_second": 50,
        }
        r = client.post(f"/api/targets/{target.id}/scans", json=body)
        assert r.status_code == 201, r.text
        scan = r.json()
        plan = scan["plan"]
        # The plan is for these accounts, and says what it sends as them.
        assert [a["label"] for a in plan["accounts"]] == ["primary", "bob"]
        notes = "\n".join(plan["notes"])
        assert "Access matrix: 6 approved GET function(s) that name an object" in notes
        assert "Destructive: as another account ('primary', 'bob')" in notes
        assert "only for an object this run made itself" in notes
        assert "PUT /notes/{id}" in notes

        assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
        done = _wait(client, scan["id"], 120)
        assert done["status"] == "completed", done
        found = client.get(f"/api/scans/{scan['id']}/findings").json()
        where = {(f["title"], f["endpoint"]) for f in found}
        for expected in (
            ("Object of one account is served to another by the API", "/notes/{id}"),
            ("Object of an account is served by the API without a session", "/files/{id}"),
            (
                "API function lets another account change an object that is not its own",
                "/notes/{id}",
            ),
            (
                "API function lets one account set another account's password",
                "/users/{username}/password",
            ),
            (
                "API function lets another account remove an object that is not its own",
                "/notes/{id}",
            ),
        ):
            assert expected in where, expected
        # Nothing of the kind at a function that is sound.
        ours = [f for f in found if f["title"].startswith(("Object of", "API function lets"))]
        assert not [f for f in ours if f["endpoint"].startswith(("/orders", "/accounts", "/teams"))]
        # Each traces to nothing it should not, and keeps what showed it.
        leak = next(f for f in found if f["endpoint"] == "/notes/{id}" and "served" in f["title"])
        proof = client.get(f"/api/findings/{leak['id']}/proof").json()["exchanges"]
        assert [p["role"] for p in proof] == ["proof", "compared"]
        assert {p["who"] for p in proof} == {"", "bob"}

        # What the scan changed is as it was: every account signs in with its
        # own password, every object that was there holds what it held.
        after = api.snapshot()
        assert after["passwords"] == before["passwords"]
        assert after["emails"] == before["emails"]
        for kind in ("notes", "orders", "files"):
            assert {k: v for k, v in after[kind].items() if k in before[kind]} == before[kind]

        # The plan was for these accounts: change one, and it is planned again.
        again = client.post(f"/api/targets/{target.id}/scans", json=body).json()
        add_account("root")
        r = client.post(f"/api/scans/{again['id']}/approve", json={})
        assert r.status_code == 409 and "account" in r.text.lower()


def test_a_round_of_a_pentest_asks_for_the_objects_of_the_approved_functions(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    """A pentest's rounds are scoped to no function. Its reconnaissance asks
    as each account all the same — and so asks for the objects under the
    target's approved functions as it asks for its pages, reading only."""
    import time

    from app.rbac import Role
    from tests.objects_api import openapi_document
    from tests.test_destructive import _destructive_target

    monkeypatch.setattr("app.pentests.render.available", lambda: False)

    def login_of(api: Api, name: str) -> dict:
        return {
            "kind": "form",
            "login_url": f"{api.url}/login",
            "login_format": "json",
            "username_field": "username",
            "password_field": "password",
            "username": name,
            "secret": PASSWORDS[name],
            "prefetch_login": False,
            "logged_in_url": f"{api.url}/me",
            "logged_in_contains": name,
            "rank": RANK[name],
        }

    with serving() as api:
        target = _destructive_target(db, make_project, api.port, granted=False)
        target.base_url, target.hostname = api.url, "127.0.0.1"
        db.commit()
        admin = login(make_user(Role.ADMIN, email="admin@example.test"))
        current = admin.get("/api/system/scan-settings").json()
        assert (
            admin.put("/api/system/scan-settings", json={**current, "rate_active": 50}).status_code
            == 200
        )
        r = client.post(
            f"/api/targets/{target.id}/specs/text",
            json={"filename": "objects.openapi.json", "content": openapi_document()},
        )
        assert r.status_code == 201, r.text
        assert client.post(f"/api/specs/{r.json()['id']}/approve", json={}).status_code == 200
        assert (
            client.put(f"/api/targets/{target.id}/auth", json=login_of(api, "alice")).status_code
            == 200
        )
        r = client.post(
            f"/api/targets/{target.id}/identities", json={"label": "bob", "rank": RANK["bob"]}
        )
        assert (
            client.put(
                f"/api/targets/{target.id}/identities/{r.json()['id']}", json=login_of(api, "bob")
            ).status_code
            == 200
        )

        r = client.post(f"/api/targets/{target.id}/pentests")
        assert r.status_code == 201, r.text
        scan_id = r.json()["rounds"][0]["scan_id"]
        plan = client.get(f"/api/scans/{scan_id}").json()["plan"]
        # Scoped to nothing — and the account checks are handed the functions.
        assert plan["scoped_endpoints"] == [] and plan.get("destructive_classes") == []
        assert {e["path"] for e in plan["account_functions"]} >= {"/notes/{id}", "/orders/{id}"}
        assert "approved GET function(s) that name an object" in "\n".join(plan["notes"])
        assert client.post(f"/api/scans/{scan_id}/approve", json={}).status_code == 200
        deadline = time.time() + 180
        while time.time() < deadline:
            done = client.get(f"/api/scans/{scan_id}").json()
            if done["status"] in ("completed", "failed", "killed", "blocked", "cancelled"):
                break
            time.sleep(0.2)
        assert done["status"] == "completed", done
        found = client.get(f"/api/scans/{scan_id}/findings").json()
        where = {(f["title"], f["endpoint"]) for f in found}
        assert ("Object of one account is served to another by the API", "/notes/{id}") in where
        assert not [f for f in found if f["endpoint"].startswith("/orders")]
        # Reading only: nothing was written to, and nothing removed.
        assert {m for m, path, _w in api.received if path != "/login"} == {"GET"}
        # What the objects show beside what their writes offer was noted too.
        assert "unoffered" in done["engines"]["access_matrix"]


def test_a_pentest_of_an_api_sends_the_injection_classes_at_its_functions(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    """A pentest of an API found no pages, so the classes that attack pages
    could not be chosen for a round — though each has a second function for
    an API's functions. They can be now, and are handed the functions."""
    import time

    from app.rbac import Role
    from tests.objects_api import openapi_document
    from tests.test_destructive import _destructive_target

    monkeypatch.setattr("app.pentests.render.available", lambda: False)

    def finished(scan_id: str) -> dict:
        deadline = time.time() + 180
        done: dict = {}
        while time.time() < deadline:
            done = client.get(f"/api/scans/{scan_id}").json()
            if done["status"] in ("completed", "failed", "killed", "blocked", "cancelled"):
                break
            time.sleep(0.2)
        assert done["status"] == "completed", done
        return done

    with serving() as api:
        target = _destructive_target(db, make_project, api.port, granted=True)
        target.base_url, target.hostname = api.url, "127.0.0.1"
        db.commit()
        admin = login(make_user(Role.ADMIN, email="admin@example.test"))
        current = admin.get("/api/system/scan-settings").json()
        assert (
            admin.put("/api/system/scan-settings", json={**current, "rate_active": 50}).status_code
            == 200
        )
        r = client.post(
            f"/api/targets/{target.id}/specs/text",
            json={"filename": "objects.openapi.json", "content": openapi_document()},
        )
        assert r.status_code == 201, r.text
        assert client.post(f"/api/specs/{r.json()['id']}/approve", json={}).status_code == 200

        r = client.post(f"/api/targets/{target.id}/pentests")
        assert r.status_code == 201, r.text
        pentest = r.json()
        first = pentest["rounds"][0]["scan_id"]
        assert client.post(f"/api/scans/{first}/approve", json={}).status_code == 200
        finished(first)

        r = client.post(
            f"/api/pentests/{pentest['id']}/rounds",
            json={"families": ["active_sql_injection", "command_injection"]},
        )
        assert r.status_code == 201, r.text
        second = r.json()["rounds"][1]["scan_id"]
        plan = client.get(f"/api/scans/{second}").json()["plan"]
        assert set(plan["destructive_classes"]) == {"active_sql_injection", "command_injection"}
        # Handed the approved functions, which the plan lists.
        assert {e["path"] for e in plan["scoped_endpoints"]} >= {"/notes/{id}", "/orders/{id}"}
        before = len(api.received)
        r = client.post(f"/api/scans/{second}/approve", json={"confirm_destructive": True})
        assert r.status_code == 200, r.text
        done = finished(second)
        # The functions' parameters were sent what the classes send: more than
        # one value for the placeholder of a path.
        asked = {path for m, path, _w in api.received[before:] if path.startswith("/notes/")}
        assert len(asked) > 3, asked
        assert done["engines"]["active_sql_injection"]["requests"] > 0
        # A sound API: nothing was found by them.
        found = client.get(f"/api/scans/{second}/findings").json()
        assert not [f for f in found if f["cwe"] in ("CWE-89", "CWE-78")]
