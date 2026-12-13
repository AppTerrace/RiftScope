"""A pentest and the mutations of a GraphQL API: a round that reads the
schema notes which mutations the three tests would send; a later round —
offered only with both keys — lists them by name in the plan a person
approves, and sends those and no other. Against the application of
tests/graphql_app.py with its weaknesses, and beside it the same one
without them."""

import json
import os
import uuid

import pytest

from app.config import get_settings
from app.models import Finding
from app.rbac import Role
from app.scanning import families, render, retest
from app.scanning import graphql_mutations as gm
from app.scanning.families import Situation
from tests.attack_target import serving as serving_a_shop
from tests.graphql_app import serving
from tests.stored_diagnostics import stored_diagnostics
from tests.test_pentest_rounds import _family, _finished, _first_round, _open, _target

NEVER_SENT = {"updateNote", "deleteNote", "createUser", "uploadNote", "sendDigest"}


@pytest.fixture
def quick(client, make_user, login):
    admin = login(make_user(Role.ADMIN, email="admin@example.test"))
    current = admin.get("/api/system/scan-settings").json()
    assert (
        admin.put("/api/system/scan-settings", json={**current, "rate_active": 50}).status_code
        == 200
    )


@pytest.fixture
def no_browser(monkeypatch):
    monkeypatch.setattr("app.pentests.render.available", lambda: False)
    monkeypatch.setattr("app.scanning.runner.render.available", lambda: False)


def _findings(c, target) -> dict[tuple[str, str], dict]:
    rows = c.get(f"/api/targets/{target.id}/findings").json()
    return {(f["param"], f["cwe"]): f for f in rows}


def _round(c, doc: dict, *keys: str) -> dict:
    r = c.post(f"/api/pentests/{doc['id']}/rounds", json={"families": list(keys)})
    assert r.status_code in (200, 201), r.text
    return r.json()["rounds"][-1]


def test_a_round_sends_the_mutations_an_earlier_round_noted_each_named_in_its_plan(
    client, make_user, login, make_project, db, quick, no_browser
) -> None:
    with serving() as app:
        target = _target(db, make_project, app.port)
        c = login(make_user(Role.LEAD))

        # Round 1 looks. It reads the schema, notes the mutations the three
        # tests would send — by name — and sends none of them.
        recon = _first_round(c, target.id)
        noted = recon["engines"]["graphql"]["mutations"]
        assert {(n["test"], n["mutation"]) for n in noted} == {
            ("stored_markup", "createNote"),
            ("stored_markup", "createComment"),
            ("stored_markup", "addBookmark"),
            ("fetch", "addBookmark"),
            ("fetch", "importFeed"),
            ("command", "addBookmark"),
            ("command", "importFeed"),
            ("command", "pingHost"),
        }
        assert recon["engines"]["graphql"]["mutations_left"]["by_name"] == 5
        assert app.sent() == [] and "mutations_sent" not in recon["engines"]["graphql"]

        # The round that sends them is offered, needs both keys, and says
        # what it does to the target.
        doc = _open(c, target.id)
        offered = _family(doc, "graphql_mutations")
        assert offered["available"] is True and offered["both_keys"] is True
        assert offered["suggested"] is True and offered["tries"] == 0
        assert "each by name as the plan lists it and no other" in offered["does"]
        assert "What a mutation makes each time it is sent stays" in offered["does"]

        waiting = _round(c, doc, "graphql_mutations")
        assert [f["key"] for f in waiting["families"]] == ["graphql_mutations"]
        assert waiting["destructive"] is True and waiting["status"] == "awaiting_approval"
        plan = c.get(f"/api/scans/{waiting['scan_id']}").json()["plan"]
        assert plan["test_classes"] == ["graphql"] and plan["crawl"] is False
        # No callback address is configured here: the fetch test is not listed.
        listed = plan["graphql_mutations"]["mutations"]
        assert {(e["test"], e["mutation"]) for e in listed} == {
            ("stored_markup", "createNote"),
            ("stored_markup", "createComment"),
            ("stored_markup", "addBookmark"),
            ("command", "addBookmark"),
            ("command", "importFeed"),
            ("command", "pingHost"),
        }
        # The pages an earlier round was served are the ones read again.
        assert f"{app.url}/notes" in plan["graphql_mutations"]["pages"]
        notes = " ".join(plan["notes"])
        for said in (
            "GraphQL MUTATIONS ARE SENT, each by name as listed here and no other",
            "IS MADE AND STAYS",
            "createNote (title, body); createComment (input.text); addBookmark (label)",
            "addBookmark (url); importFeed (host, path); pingHost (host)",
            "2 mutation(s) would be sent an address",
            "No browser is installed here",
        ):
            assert said in notes, said
        assert app.sent() == []  # planned, not approved: nothing has left

        assert c.post(f"/api/scans/{waiting['scan_id']}/approve", json={}).status_code == 200
        done = _finished(c, waiting["scan_id"])
        assert done["status"] == "completed", done

        found = _findings(c, target)
        title = found[("mutation:createNote.title", "CWE-79")]
        assert title["severity"] == "medium" and title["confidence"] == "high"
        assert ("mutation:createComment.input.text", "CWE-79") in found
        for name in ("importFeed", "pingHost"):
            command = found[(f"mutation:{name}.host", "CWE-78")]
            assert command["severity"] == "critical" and command["confidence"] == "high"
        evidence = c.get(f"/api/findings/{title['id']}").json()["evidence"]
        assert "mutation 'createNote' with title = " in evidence and "GET /notes" in evidence

        # Only the listed mutations arrived, within the plan's estimate.
        sent = app.sent()
        assert set(sent) == {"createNote", "createComment", "addBookmark", "importFeed", "pingHost"}
        assert not NEVER_SENT & set(sent)
        assert sent.count("createNote") == 1 and sent.count("createComment") == 1
        assert done["requests_made"] <= plan["estimated_requests"]
        assert "<script" not in json.dumps(app.mutations)
        record = done["engines"]["graphql"]
        assert record["asked_by"] == "POST"
        assert "stored_markup createNote.title" in record["mutations_sent"]
        assert "command pingHost.host" in record["mutations_sent"]
        assert not [k for k in record["mutations_sent"] if k.startswith("fetch ")]

        # Counted as a try of this family. Without a browser the pages were
        # read and not drawn, which the round says: not taken to its end.
        again = _family(_open(c, target.id), "graphql_mutations")
        assert (again["tries"], again["done"]) == (1, False)
        assert "not drawn" in again["last_detail"]
        assert [f["key"] for f in _open(c, target.id)["rounds"][-1]["families"]] == [
            "graphql_mutations"
        ]

        # A retest does not send a mutation: it says so, and sends nothing.
        before = len(app.mutations)
        row = db.get(Finding, uuid.UUID(title["id"]))
        with pytest.raises(retest.RetestInconclusive, match="a retest does not send"):
            retest.retest_finding(db, row)
        assert len(app.mutations) == before

        # A later round that asks the fields and sends no mutation did not
        # ask about these again: they are not read as gone. Both rounds are
        # the same pentest, so what the earlier one reported is still the
        # latest run's (app/findings_scope.py).
        fields = _round(c, _open(c, target.id), "graphql_fields")
        assert c.post(f"/api/scans/{fields['scan_id']}/approve", json={}).status_code == 200
        assert _finished(c, fields["scan_id"])["status"] == "completed"
        assert len(app.mutations) == before
        later = _findings(c, target)
        for key in (("mutation:createNote.title", "CWE-79"), ("mutation:pingHost.host", "CWE-78")):
            assert later[key]["latest_run"] == "reported", later[key]
            assert later[key]["status"] == "open"


def test_with_a_browser_the_round_sees_what_a_page_s_script_draws(
    client, make_user, login, make_project, db, quick, monkeypatch
) -> None:
    if not render.available():
        pytest.skip("Node is not installed: nothing is drawn here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)
    with serving() as app:
        target = _target(db, make_project, app.port)
        c = login(make_user(Role.LEAD))
        _first_round(c, target.id)
        waiting = _round(c, _open(c, target.id), "graphql_mutations")
        plan = c.get(f"/api/scans/{waiting['scan_id']}").json()["plan"]
        assert "drawn in the scan's browser" in " ".join(plan["notes"])
        assert f"{app.url}/board" in plan["graphql_mutations"]["pages"]
        assert c.post(f"/api/scans/{waiting['scan_id']}/approve", json={}).status_code == 200
        done = _finished(c, waiting["scan_id"])
        assert done["status"] == "completed", done
        record = stored_diagnostics(db, done).engines["graphql"]
        if "browser" in record.get("detail", ""):
            pytest.skip(f"no browser here: {record['detail']}")
        found = _findings(c, target)
        body = found[("mutation:createNote.body", "CWE-79")]
        assert body["confidence"] == "high"
        evidence = c.get(f"/api/findings/{body['id']}").json()["evidence"]
        assert "drawn in the scan's browser" in evidence and "<x> element" in evidence
        # The page's script got its query through; no mutation came from a page.
        assert any('"query board' in post for post in app.posts)
        assert not NEVER_SENT & set(app.sent())
        assert done["requests_made"] <= plan["estimated_requests"]
        # Looked at in full: taken to its end, and not offered again.
        assert record["complete"] is True, record
        again = _family(_open(c, target.id), "graphql_mutations")
        assert (again["tries"], again["done"], again["suggested"]) == (1, True, False)


def test_the_same_application_without_its_weaknesses_is_sent_the_same_and_nothing_is_filed(
    client, make_user, login, make_project, db, quick, no_browser
) -> None:
    with serving(sound=True) as app:
        target = _target(db, make_project, app.port)
        c = login(make_user(Role.LEAD))
        _first_round(c, target.id)
        waiting = _round(c, _open(c, target.id), "graphql_mutations")
        plan = c.get(f"/api/scans/{waiting['scan_id']}").json()["plan"]
        assert c.post(f"/api/scans/{waiting['scan_id']}/approve", json={}).status_code == 200
        done = _finished(c, waiting["scan_id"])
        assert done["status"] == "completed", done
        assert not [key for key in _findings(c, target) if key[0].startswith(gm.PARAM_PREFIX)]
        sent = app.sent()
        assert set(sent) == {"createNote", "createComment", "addBookmark", "importFeed", "pingHost"}
        listed = plan["graphql_mutations"]["mutations"]
        assert len(sent) <= gm.request_bound(listed, len(plan["graphql_mutations"]["pages"]))
        assert done["requests_made"] <= plan["estimated_requests"]
        assert len(app.notes) == 1 and len(app.comments) == 1


def test_chosen_with_a_reconnaissance_the_round_still_reads_the_pages_it_knows(
    client, make_user, login, make_project, db, quick, no_browser
) -> None:
    with serving() as app:
        target = _target(db, make_project, app.port)
        c = login(make_user(Role.LEAD))
        _first_round(c, target.id)
        waiting = _round(c, _open(c, target.id), "recon", "graphql_mutations")
        assert [f["key"] for f in waiting["families"]] == ["recon", "graphql_mutations"]
        plan = c.get(f"/api/scans/{waiting['scan_id']}").json()["plan"]
        # It crawls anew, and the pages read again for a stored value are
        # still the ones the earlier round was served — named in the plan.
        assert plan["crawl"] is True and "pages" not in plan
        assert {f"{app.url}/", f"{app.url}/notes", f"{app.url}/board"} <= set(
            plan["graphql_mutations"]["pages"]
        )
        assert c.post(f"/api/scans/{waiting['scan_id']}/approve", json={}).status_code == 200
        done = _finished(c, waiting["scan_id"])
        assert done["status"] == "completed", done
        assert ("mutation:createNote.title", "CWE-79") in _findings(c, target)
        assert done["requests_made"] <= plan["estimated_requests"]


def test_the_round_is_not_offered_without_both_keys_or_without_a_mutation_to_send(
    client, make_user, login, make_project, db, quick, no_browser
) -> None:
    c = login(make_user(Role.LEAD))
    # Mutations were noted, and the project has not authorized state-changing requests.
    with serving() as app:
        target = _target(db, make_project, app.port, destructive=False)
        _first_round(c, target.id)
        doc = _open(c, target.id)
        held = _family(doc, "graphql_mutations")
        assert held["available"] is False and "destructive authorization" in held["reason"]
        assert not held["suggested"]
        r = c.post(f"/api/pentests/{doc['id']}/rounds", json={"families": ["graphql_mutations"]})
        assert r.status_code == 422
        assert app.sent() == [] and not [1 for method, _p in app.requests if method == "POST"]
    # An application with no GraphQL: nothing to send.
    with serving_a_shop() as shop:
        target = _target(db, make_project, shop.port)
        _first_round(c, target.id)
        missing = _family(_open(c, target.id), "graphql_mutations")
        assert missing["available"] is False
        assert "no round has found a GraphQL endpoint" in missing["reason"]
    # An endpoint, and no mutation in its schema that these tests would send.
    family = families.FAMILIES[families.GRAPHQL_MUTATIONS]
    why = families.unavailable(family, Situation(destructive=True, graphql="/graphql"))
    assert "no round has read" in why and "none of its mutations is one that is sent" in why
    asked = families.plan_arguments(
        [family], Situation(destructive=True, graphql="/graphql", graphql_mutations=2)
    )
    assert asked["graphql_mutations"] is True and asked["destructive"] is True
    held_back = families.plan_arguments(
        [family], Situation(graphql="/graphql", graphql_mutations=2)
    )
    assert held_back["graphql_mutations"] is False and held_back["destructive"] is False
