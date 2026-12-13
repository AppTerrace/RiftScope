"""A pentest and a GraphQL API: the reconnaissance finds the endpoint and asks
it by GET; a round of its own asks it as its pages do, by POST — offered only
where an endpoint was found and both keys can be turned. Against an API whose
fields run for a POST alone, as many do, with its weaknesses and beside it the
same API without them."""

import http.server
import json
import re
import threading
from contextlib import contextmanager
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from app.rbac import Role
from tests.attack_target import serving as serving_a_shop
from tests.stored_diagnostics import stored_diagnostics
from tests.test_graphql_check import GRAPHIQL_PAGE, _field, _ref
from tests.test_pentest_rounds import _family, _finished, _first_round, _open, _target

SCHEMA = {
    "queryType": {"name": "Query"},
    "mutationType": {"name": "Mutation"},
    "types": [
        {
            "name": "Query",
            "kind": "OBJECT",
            "fields": [
                _field("pastes", _ref("Paste", "OBJECT", many=True), filter=_ref("String")),
                _field("search", _ref("Paste", "OBJECT", many=True), keyword=_ref("String")),
                _field("health", _ref("String")),
            ],
        },
        {
            "name": "Mutation",
            "kind": "OBJECT",
            "fields": [_field("createPaste", _ref("Paste", "OBJECT"), title=_ref("String"))],
        },
        {"name": "Paste", "kind": "OBJECT", "fields": []},
    ],
}
SQLITE_ERROR = (
    '(sqlite3.OperationalError) near ""\' or content = \'rs\'"": syntax error\n'
    "[SQL: SELECT pastes.id FROM pastes WHERE title = 'rs'\"' or content = 'rs'\"']"
)
SHELL = '<html><head><title>Pastes</title></head><body><a href="/about">About</a></body></html>'


@contextmanager
def serving(*, sound: bool = False):
    """An application over a GraphQL API at /graphql, on 127.0.0.1 while a
    test runs. ``sound``: its filter is a bound parameter, it takes one query
    a request, and it serves no console."""
    state = SimpleNamespace(requests=[], port=0, url="")

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:
            pass

        def _send(self, status: int, body: str, kind: str = "application/json") -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _answer(self, query: str, posted: bool) -> dict:
            if "__schema" in query:
                return {"data": {"__schema": SCHEMA}}
            if query.replace(" ", "") == "{__typename}":
                return {"data": {"__typename": "Query"}}
            found = re.match(r"\{ (\w+)", query)
            name = found.group(1) if found else ""
            if not posted:
                # A resolver that reads the request's JSON body: no body, no field.
                return {"errors": [{"message": "400 Bad Request"}], "data": {name: None}}
            if name == "pastes" and "'" in query and not sound:
                return {"errors": [{"message": SQLITE_ERROR}], "data": {"pastes": None}}
            return {"data": {name: []}}

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            wants_page = "text/html" in (self.headers.get("Accept") or "")
            state.requests.append(("GET", self.path, ""))
            if parts.path in ("/", "/about"):
                return self._send(200, SHELL, "text/html; charset=utf-8")
            if parts.path == "/graphiql" and wants_page and not sound:
                return self._send(200, GRAPHIQL_PAGE, "text/html; charset=utf-8")
            if parts.path == "/graphql":
                query = parse_qs(parts.query).get("query", [""])[0]
                if not query:
                    return self._send(400, '{"errors":[{"message":"Must provide query string."}]}')
                return self._send(200, json.dumps(self._answer(query, posted=False)))
            return self._send(404, "<html>not found</html>", "text/html")

        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            state.requests.append(("POST", self.path, raw))
            if urlsplit(self.path).path != "/graphql":
                return self._send(404, "<html>not found</html>", "text/html")
            sent = json.loads(raw or "{}")
            if isinstance(sent, list):
                if sound:
                    return self._send(400, '{"errors":[{"message":"batching is not supported"}]}')
                return self._send(
                    200, json.dumps([self._answer(q.get("query", ""), posted=True) for q in sent])
                )
            return self._send(200, json.dumps(self._answer(sent.get("query", ""), posted=True)))

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    state.port = server.server_address[1]
    state.url = f"http://127.0.0.1:{state.port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture(autouse=True)
def _no_browser(monkeypatch):
    monkeypatch.setattr("app.pentests.render.available", lambda: False)


@pytest.fixture
def quick(client, make_user, login):
    admin = login(make_user(Role.ADMIN, email="admin@example.test"))
    current = admin.get("/api/system/scan-settings").json()
    assert (
        admin.put("/api/system/scan-settings", json={**current, "rate_active": 50}).status_code
        == 200
    )


def _findings(c, target) -> dict[str, dict]:
    return {f["param"]: f for f in c.get(f"/api/targets/{target.id}/findings").json()}


def _round_of_its_own(c, doc: dict) -> dict:
    """Plan the round a person chooses: the GraphQL fields, by POST."""
    r = c.post(f"/api/pentests/{doc['id']}/rounds", json={"families": ["graphql_fields"]})
    assert r.status_code in (200, 201), r.text
    return r.json()["rounds"][-1]


def test_a_round_asks_a_graphql_api_as_its_pages_do(
    client, make_user, login, make_project, db, quick
) -> None:
    with serving() as api:
        target = _target(db, make_project, api.port)
        c = login(make_user(Role.LEAD))

        # Round 1 looks, and sends nothing but GET. It finds the endpoint,
        # says that its fields answered nothing but an error — which is not a
        # clean result — and finds the console, which a GET shows.
        recon = _first_round(c, target.id)
        assert {method for method, _p, _b in api.requests} == {"GET"}
        seen = recon["engines"]["graphql"]
        assert (seen["endpoint"], seen["asked_by"]) == ("/graphql", "GET")
        assert (
            seen["complete"] is False
            and "were not tested" in stored_diagnostics(db, recon).engines["graphql"]["detail"]
        )
        found = _findings(c, target)
        assert found["graphql-console"]["title"] == (
            "GraphQL console is served to anyone: /graphiql (GraphiQL)"
        )
        assert "pastes.filter" not in found and "batching" not in found

        # So a round that asks by POST is offered — it needs both keys, and
        # says what it sends.
        doc = _open(c, target.id)
        offered = _family(doc, "graphql_fields")
        assert offered["available"] is True and offered["both_keys"] is True
        assert offered["suggested"] is True and offered["tries"] == 0
        assert "Queries only" in offered["does"] and "by POST" in offered["does"]

        waiting = _round_of_its_own(c, doc)
        assert [f["key"] for f in waiting["families"]] == ["graphql_fields"]
        assert waiting["destructive"] is True and waiting["status"] == "awaiting_approval"
        plan = c.get(f"/api/scans/{waiting['scan_id']}").json()["plan"]
        assert plan["test_classes"] == ["graphql"] and plan["destructive_classes"] == []
        assert plan["crawl"] is False
        note = next(n for n in plan["notes"] if n.startswith("GraphQL:"))
        assert "Queries only — never a mutation" in note and "by POST" in note
        sent_before = len(api.requests)

        assert c.post(f"/api/scans/{waiting['scan_id']}/approve", json={}).status_code == 200
        done = _finished(c, waiting["scan_id"])
        assert done["status"] == "completed", done
        asked = done["engines"]["graphql"]
        assert (asked["endpoint"], asked["asked_by"], asked["complete"]) == (
            "/graphql",
            "POST",
            True,
        )
        # Asked as its pages ask, the filter breaks its statement and the
        # endpoint takes two queries in one request.
        found = _findings(c, target)
        assert found["pastes.filter"]["cwe"] == "CWE-89"
        assert "SQLite" in c.get(f"/api/findings/{found['pastes.filter']['id']}").json()["evidence"]
        assert found["batching"]["title"] == "GraphQL endpoint accepts batched queries"
        # What was posted: queries, and no mutation among them. Within the estimate.
        posted = [body for method, _p, body in api.requests[sent_before:] if method == "POST"]
        queries = [
            q["query"]
            for body in posted
            for q in (json.loads(body) if body.startswith("[") else [json.loads(body)])
        ]
        assert queries and all(q.lstrip().startswith("{") for q in queries)
        assert not any("createPaste" in q for q in queries)
        assert done["requests_made"] <= plan["estimated_requests"]

        # The round says which families it was made of, also where two share
        # a check: chosen with a reconnaissance, both are named.
        assert [f["key"] for f in _open(c, target.id)["rounds"][-1]["families"]] == [
            "graphql_fields"
        ]

        # Taken to its end: not offered again.
        again = _family(_open(c, target.id), "graphql_fields")
        assert (again["tries"], again["done"], again["suggested"]) == (1, True, False)


def test_a_reconnaissance_with_both_keys_that_asked_by_post_counts_as_the_round(
    client, make_user, login, make_project, db, quick
) -> None:
    with serving() as api:
        target = _target(db, make_project, api.port)
        c = login(make_user(Role.LEAD))
        _first_round(c, target.id)
        doc = _open(c, target.id)
        r = c.post(
            f"/api/pentests/{doc['id']}/rounds", json={"families": ["recon", "graphql_fields"]}
        )
        assert r.status_code in (200, 201), r.text
        waiting = r.json()["rounds"][-1]
        # Both are named, though they share the check.
        assert [f["key"] for f in waiting["families"]] == ["recon", "graphql_fields"]
        assert waiting["destructive"] is True
        assert c.post(f"/api/scans/{waiting['scan_id']}/approve", json={}).status_code == 200
        done = _finished(c, waiting["scan_id"])
        assert done["status"] == "completed" and done["engines"]["graphql"]["asked_by"] == "POST"
        assert {"pastes.filter", "batching"} <= set(_findings(c, target))
        again = _family(_open(c, target.id), "graphql_fields")
        assert (again["done"], again["suggested"]) == (True, False)


def test_the_same_api_without_its_weaknesses_is_asked_and_nothing_is_filed(
    client, make_user, login, make_project, db, quick
) -> None:
    with serving(sound=True) as api:
        target = _target(db, make_project, api.port)
        c = login(make_user(Role.LEAD))
        _first_round(c, target.id)
        doc = _open(c, target.id)
        assert _family(doc, "graphql_fields")["available"] is True
        waiting = _round_of_its_own(c, doc)
        assert c.post(f"/api/scans/{waiting['scan_id']}/approve", json={}).status_code == 200
        done = _finished(c, waiting["scan_id"])
        assert done["status"] == "completed" and done["engines"]["graphql"]["asked_by"] == "POST"
        found = _findings(c, target)
        assert not {"pastes.filter", "batching", "graphql-console"} & set(found)
        assert any(method == "POST" for method, _p, _b in api.requests)


def test_the_round_is_not_offered_without_an_endpoint_or_without_both_keys(
    client, make_user, login, make_project, db, quick
) -> None:
    c = login(make_user(Role.LEAD))
    # An application with no GraphQL: nothing to ask.
    with serving_a_shop() as shop:
        target = _target(db, make_project, shop.port)
        _first_round(c, target.id)
        doc = _open(c, target.id)
        missing = _family(doc, "graphql_fields")
        assert missing["available"] is False and not missing["suggested"]
        assert "no round has found a GraphQL endpoint" in missing["reason"]
        r = c.post(f"/api/pentests/{doc['id']}/rounds", json={"families": ["graphql_fields"]})
        assert r.status_code == 422 and "GraphQL" in r.text
    # An endpoint, and a project that has not authorized state-changing requests.
    with serving() as api:
        target = _target(db, make_project, api.port, destructive=False)
        _first_round(c, target.id)
        doc = _open(c, target.id)
        held = _family(doc, "graphql_fields")
        assert held["available"] is False and "destructive authorization" in held["reason"]
        r = c.post(f"/api/pentests/{doc['id']}/rounds", json={"families": ["graphql_fields"]})
        assert r.status_code == 422
        assert not [1 for method, _p, _b in api.requests if method == "POST"]
