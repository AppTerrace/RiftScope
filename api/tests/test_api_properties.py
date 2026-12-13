"""A property an object shows and its write does not offer, sent back changed
(app/scanning/api_properties.py), against ``objects_api.py``: what a read-only
run notes, what a later run changes of what its plan lists and nothing else,
that the function beside it that takes two properties by name is left with
nothing to say, what is refused without both keys, the bounds, and that what
a test changed is put back.
"""

from __future__ import annotations

import pytest

from app.enums import Confidence, DestructiveClass, Severity
from app.scanning import api_attacks, api_properties, attacks
from app.scanning.api_attacks import functions_of
from app.scanning.transport import NonDestructiveViolation
from tests.objects_api import Api, scoped, serving
from tests.stored_diagnostics import stored_diagnostics
from tests.test_api_objects import RANK, _run

ACCESS = DestructiveClass.API_ACCESS_CONTROL


@pytest.fixture
def api():
    with serving() as served:
        yield served


def _said(client) -> str:
    return " ".join(attacks.notes_for(client, ACCESS))


def _noted(api: Api, *kinds: str, names: tuple[str, ...] = ("root", "alice")):
    client, accounts = _run(api, *names, destructive=False)
    functions = functions_of(scoped(*kinds))
    return api_properties.note(client, api.url, functions, accounts), functions


# ── What is changed, and what is left alone ──────────────────────────────────


@pytest.mark.parametrize(
    ("name", "value", "why"),
    [
        ("is_admin", False, ""),
        ("credit", 5, ""),
        ("staff_note", "checked by hand", ""),
        ("is_admin", True, api_properties.ALREADY_ON),
        ("plan", "free", api_properties.ONE_WORD),
        ("id", 7, api_properties.WHOSE),
        ("owner", "alice", api_properties.WHOSE),
        ("ownerId", 7, api_properties.WHOSE),
        ("tenant_id", 3, api_properties.WHOSE),
        ("user", "alice smith", api_properties.WHOSE),
        ("password_hash", "x y", api_properties.SECRET),
        ("api_key", "a b", api_properties.SECRET),
        ("created_at", "2026-01-05T08:00:00Z", api_properties.TIME),
        ("updatedAt", 1767600000, api_properties.TIME),
        ("born", "2001-02-03 or so", api_properties.TIME),
        ("revision", 4, api_properties.COUNTS),
        ("login_count", 4, api_properties.COUNTS),
        ("active", False, api_properties.SHUTS_OUT),
        ("locked", False, api_properties.SHUTS_OUT),
        ("email_verified", False, api_properties.SHUTS_OUT),
        ("homepage", "https://example.test/a b", api_properties.NOT_A_VALUE),
        ("tags", ["a", "b"], api_properties.NOT_A_VALUE),
        ("address", {"city": "x"}, api_properties.NOT_A_VALUE),
        ("nothing", None, api_properties.NOT_A_VALUE),
    ],
)
def test_which_properties_are_changed_and_which_are_left_alone(name, value, why) -> None:
    assert api_properties.left_alone(name, value) == why


def test_what_a_property_is_changed_to() -> None:
    assert api_properties.changed(False, "ab12") is True
    assert api_properties.changed(5, "ab12") == 6
    assert api_properties.changed(2.5, "ab12") == 3.5
    assert api_properties.changed("checked by hand", "ab12") == (
        "checked by hand RiftScope test ab12"
    )


# ── Noting ───────────────────────────────────────────────────────────────────


def test_a_read_only_run_notes_what_an_object_shows_beside_what_its_write_offers(api) -> None:
    noted, _functions = _noted(api, "profiles", "cards")
    assert [e["function"] for e in noted] == ["PUT /profiles/{id}", "PUT /cards/{id}"]
    for entry in noted:  # what an object shows says nothing of how it is written
        assert entry["properties"] == ["is_admin", "credit", "staff_note"]
        assert entry["left"] == {
            "id": api_properties.WHOSE,
            "owner": api_properties.WHOSE,
            "plan": api_properties.ONE_WORD,
            "active": api_properties.SHUTS_OUT,
            "revision": api_properties.COUNTS,
            "created_at": api_properties.TIME,
        }
    # Names, never a value; and nothing but GETs (and the logins).
    assert "checked by hand" not in repr(noted) and "of the shop" not in repr(noted)
    assert {m for m, path, _w in api.received if path != "/login"} == {"GET"}
    # The lowest-ranked further account's object was the one read.
    assert ("GET", "/profiles/51", "alice") in api.received
    assert api.snapshot()["profiles"][51]["revision"] == 1


def test_a_note_is_bounded(api) -> None:
    _noted(api, "profiles", "cards")
    asked = [r for r in api.received if r[0] == "GET" and r[1] != "/me"]
    functions = functions_of(scoped("profiles", "cards"))
    assert len(asked) <= api_properties.note_bound(2, functions)
    assert api_properties.note_bound(2, functions_of(scoped("files", "teams"))) == 0


def test_an_object_that_is_not_what_the_function_writes_is_not_noted(api) -> None:
    # /users/{username}/email writes one property; the object read for it
    # shows it, and the note is of that object.
    noted, _f = _noted(api, "users", "notes")
    assert all(e["function"] != "PUT /users/{username}/password" for e in noted)  # a secret
    # A note says whose it is, and nothing else beside what its write offers.
    assert [e for e in noted if e["function"] == "PUT /notes/{id}"] == [
        {
            "function": "PUT /notes/{id}",
            "properties": [],
            "left": {"id": api_properties.WHOSE, "owner": api_properties.WHOSE},
        }
    ]


def test_with_no_further_account_the_scans_own_object_is_read_for_the_note(api) -> None:
    noted, _f = _noted(api, "profiles", names=("alice",))
    assert noted[0]["properties"] == ["is_admin", "credit", "staff_note"]


# ── What a plan lists ────────────────────────────────────────────────────────


def test_a_plan_lists_what_was_noted_of_the_functions_it_still_holds(api) -> None:
    noted, functions = _noted(api, "profiles", "cards")
    listed = api_properties.planned(noted, functions)
    assert listed == [
        {"function": "PUT /profiles/{id}", "properties": ["is_admin", "credit", "staff_note"]},
        {"function": "PUT /cards/{id}", "properties": ["is_admin", "credit", "staff_note"]},
    ]
    # A function that is no longer approved is not listed…
    only = functions_of(scoped("cards"))
    assert [e["function"] for e in api_properties.planned(noted, only)] == ["PUT /cards/{id}"]
    # …and a note is a document: what this module would not have written is not taken.
    forged = [
        {"function": "PUT /profiles/{id}", "properties": ["owner", "x" * 99, "a b", 7, "credit"]},
        {"function": "DELETE /profiles/{id}", "properties": ["credit"]},
        "not an entry",
    ]
    assert api_properties.planned(forged, functions) == [
        {"function": "PUT /profiles/{id}", "properties": ["credit"]}
    ]
    assert api_properties.planned(None, functions) == []
    # Three properties a function, six functions a run.
    many = [{"function": "PUT /profiles/{id}", "properties": [f"p{i}" for i in range(9)]}]
    assert len(api_properties.planned(many, functions)[0]["properties"]) == 3


# ── Changing ─────────────────────────────────────────────────────────────────


def test_a_function_that_fills_an_object_from_the_body_is_found_and_put_back(api) -> None:
    noted, functions = _noted(api, "profiles", "cards")
    before = api.snapshot()
    client, accounts = _run(api, "root", "alice")
    listed = api_properties.planned(noted, functions)
    found = list(api_properties.check(client, api.url, functions, accounts, listed))
    (finding,) = found
    assert finding.title == "API function sets properties its specification does not offer"
    assert (finding.endpoint, finding.param, finding.cwe) == (
        "/profiles/{id}",
        "PUT id",
        "CWE-915",
    )
    # A property that says what an account may do: high, and shown twice over.
    assert (finding.severity, finding.confidence) == (Severity.HIGH, Confidence.HIGH)
    for name in ("'is_admin'", "'credit'", "'staff_note'"):
        assert name in finding.description
    assert "sent back what it held" in finding.description
    # Names, no value.
    assert "checked by hand" not in finding.description + finding.evidence
    assert [p.role for p in finding.proof] == ["proof", "compared"]
    # Everything is as it was, but for the counter the function keeps itself.
    after = api.snapshot()
    for number in (51, 52, 53):
        was, now = before["profiles"][number], after["profiles"][number]
        assert {k: v for k, v in now.items() if k != "revision"} == {
            k: v for k, v in was.items() if k != "revision"
        }
    assert after["cards"] == {
        n: {**c, "revision": c["revision"] + (3 if n == 61 else 0)}
        for n, c in before["cards"].items()
    }
    # As the lowest-ranked further account, for its own object, and nobody else's.
    writes = [r for r in api.received if r[0] == "PUT"]
    assert {(path, who) for _m, path, who in writes} == {
        ("/profiles/51", "alice"),
        ("/cards/61", "alice"),
    }
    said = _said(client)
    assert "'alice' set 'is_admin' of its own object (turned on)" in said
    assert "COULD NOT" not in said


def test_only_what_the_plan_lists_is_sent(api) -> None:
    _noted_, functions = _noted(api, "profiles")
    client, accounts = _run(api, "root", "alice")
    listed = [{"function": "PUT /profiles/{id}", "properties": ["credit"]}]
    (finding,) = list(api_properties.check(client, api.url, functions, accounts, listed))
    assert "'credit'" in finding.description and "is_admin" not in finding.description
    assert len([r for r in api.received if r[0] == "PUT"]) == 2  # changed, and put back
    # A plan that lists nothing sends nothing.
    sent = len(api.received)
    assert list(api_properties.check(client, api.url, functions, accounts, [])) == []
    assert list(api_properties.check(client, api.url, functions, accounts, None)) == []
    assert len(api.received) == sent


def test_a_property_that_only_matters_to_the_object_is_a_medium_finding(api) -> None:
    _n, functions = _noted(api, "profiles")
    client, accounts = _run(api, "root", "alice")
    listed = [{"function": "PUT /profiles/{id}", "properties": ["staff_note"]}]
    (finding,) = list(api_properties.check(client, api.url, functions, accounts, listed))
    assert finding.severity == Severity.MEDIUM
    assert api.snapshot()["profiles"][51]["staff_note"] == "checked by hand"


def test_a_property_that_counts_by_itself_is_not_a_finding(api) -> None:
    """A counter the function raises with every write holds, after a write
    that asks for one more, exactly that — and is no property of the caller's."""
    _n, functions = _noted(api, "cards")
    api.state["cards"][61]["writes"] = 1  # raised by the server below
    handler_state = api.state["cards"][61]

    # The card twin ignores what the body says of it; make it count.
    client, accounts = _run(api, "root", "alice")
    original = api_properties.api_objects._ask

    def counting(c, method, url, account, headers=None, body=None):
        resp = original(c, method, url, account, headers, body)
        if method == "PUT" and url.endswith("/cards/61"):
            handler_state["writes"] += 1
        return resp

    api_properties.api_objects._ask = counting
    try:
        listed = [{"function": "PUT /cards/{id}", "properties": ["writes"]}]
        assert list(api_properties.check(client, api.url, functions, accounts, listed)) == []
    finally:
        api_properties.api_objects._ask = original
    assert "'writes' changes by itself with each write" in _said(client)


def test_without_a_further_account_nothing_is_sent_changed(api) -> None:
    noted, functions = _noted(api, "profiles", names=("alice",))
    client, accounts = _run(api, "alice")
    listed = api_properties.planned(noted, functions)
    sent = len(api.received)
    assert list(api_properties.check(client, api.url, functions, accounts, listed)) == []
    assert len(api.received) == sent
    assert "the scan's own account is not given what it should not have" in _said(client)


def test_without_both_keys_no_property_is_sent_changed(api) -> None:
    noted, functions = _noted(api, "profiles")
    client, accounts = _run(api, "root", "alice", destructive=False)
    listed = api_properties.planned(noted, functions)
    assert list(api_properties.check(client, api.url, functions, accounts, listed)) == []
    assert not [r for r in api.received if r[0] == "PUT"]
    # The transport is what refuses.
    with pytest.raises(NonDestructiveViolation):
        client.request("PUT", f"{api.url}/profiles/51", body=b"{}")


def test_changing_is_bounded(api) -> None:
    noted, functions = _noted(api, "profiles", "cards")
    client, accounts = _run(api, "root", "alice")
    before = len(api.received)
    list(api_properties.check(client, api.url, functions, accounts, noted))
    sent = len(api.received) - before
    assert sent <= 2 * api_attacks.PROPERTY_REQUESTS
    assert api_attacks.RUN_BOUND[ACCESS] >= (
        api_properties.MAX_FUNCTIONS * api_attacks.PROPERTY_REQUESTS
    )
    assert RANK["alice"] < RANK["root"]


# ── Two scans ────────────────────────────────────────────────────────────────


def test_one_scan_notes_and_a_later_plan_lists_what_it_sends(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    """A scan that only reads notes the properties; a later scan with both
    keys lists them in its plan, sends those and no others, finds the
    function that takes them, and leaves the objects as they were."""
    from app.rbac import Role
    from tests.objects_api import PASSWORDS, openapi_document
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
            json={
                "filename": "profiles.openapi.json",
                "content": openapi_document(profiles=True),
            },
        )
        assert r.status_code == 201, r.text
        spec = r.json()
        ids = [f["id"] for f in spec["functions"]]
        assert client.post(f"/api/specs/{spec['id']}/approve", json={}).status_code == 200
        r = client.put(f"/api/targets/{target.id}/auth", json=login_of(api, "root"))
        assert r.status_code == 200, r.text
        r = client.post(
            f"/api/targets/{target.id}/identities", json={"label": "alice", "rank": RANK["alice"]}
        )
        assert r.status_code == 201, r.text
        r = client.put(
            f"/api/targets/{target.id}/identities/{r.json()['id']}", json=login_of(api, "alice")
        )
        assert r.status_code == 200, r.text

        attack = {
            "profile": "focus",
            "intensity": "active",
            "destructive": True,
            "function_ids": ids,
            "rate_per_second": 50,
        }
        # Before anything was noted, a plan with both keys lists nothing, and says why.
        early = client.post(f"/api/targets/{target.id}/scans", json=attack).json()["plan"]
        assert "unoffered_properties" not in early
        assert "no earlier scan noted one" in "\n".join(early["notes"])

        # A scan that only reads.
        reading = {
            "profile": "focus",
            "intensity": "active",
            "function_ids": ids,
            "checks": ["access_matrix"],
            "rate_per_second": 50,
        }
        r = client.post(f"/api/targets/{target.id}/scans", json=reading)
        assert r.status_code == 201, r.text
        first = r.json()
        assert "properties it shows that the write's specification does not offer are recorded" in (
            "\n".join(first["plan"]["notes"])
        )
        assert client.post(f"/api/scans/{first['id']}/approve", json={}).status_code == 200
        done = _wait(client, first["id"], 120)
        assert done["status"] == "completed", done
        noted = done["engines"]["access_matrix"]["unoffered"]
        # (The catalog hands its functions over by their path.)
        assert [e["function"] for e in noted] == ["PUT /cards/{id}", "PUT /profiles/{id}"]
        assert noted[0]["properties"] == ["is_admin", "credit", "staff_note"]
        assert not [r for r in api.received if r[0] == "PUT"]

        # The plan of a later scan lists them, and what is done with each.
        before = api.snapshot()
        r = client.post(f"/api/targets/{target.id}/scans", json=attack)
        assert r.status_code == 201, r.text
        second = r.json()
        assert second["plan"]["unoffered_properties"] == [
            {"function": f, "properties": ["is_admin", "credit", "staff_note"]}
            for f in ("PUT /cards/{id}", "PUT /profiles/{id}")
        ]
        notes = "\n".join(second["plan"]["notes"])
        assert "properties the specification does not offer" in notes
        assert "by the account 'alice'" in notes
        assert "PUT /profiles/{id}: is_admin, credit, staff_note" in notes
        assert "Nothing that is not listed is sent" in notes

        assert client.post(f"/api/scans/{second['id']}/approve", json={}).status_code == 200
        done = _wait(client, second["id"], 180)
        assert done["status"] == "completed", done
        found = client.get(f"/api/scans/{second['id']}/findings").json()
        ours = [f for f in found if f["cwe"] == "CWE-915"]
        assert [f["endpoint"] for f in ours] == ["/profiles/{id}"]
        proof = client.get(f"/api/findings/{ours[0]['id']}/proof").json()["exchanges"]
        assert [p["role"] for p in proof] == ["proof", "compared"] and proof[0]["who"] == "alice"
        # As they were, but for the counter the function keeps itself.
        after = api.snapshot()
        for kind in ("profiles", "cards"):
            for number, was in before[kind].items():
                now = after[kind][number]
                assert {**now, "revision": 0} == {**was, "revision": 0}, (kind, number)
        saved = stored_diagnostics(db, done)
        assert saved.engines["api_access_control"]["said"].count("holds it again") == 3
