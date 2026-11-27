"""A person's word that a function sent by POST only reads: what it takes to
say so, and the one POST a scan without both keys then sends.

Decision 4 of docs/plan-2026-11-26-flexible-attacker.md.
"""

from __future__ import annotations

import json

import pytest
from sqlalchemy import select

from app.enums import CatalogFunctionStatus, TestClass
from app.models import AuditLog, CatalogFunction
from app.rbac import Role
from app.scanning import api_attacks, place_probes, places
from app.scanning.checks import CheckContext
from app.scanning.focus import focus_scope_endpoints
from app.scanning.transport import NonDestructiveViolation

from .test_scan_checks import HOST, _client
from .test_specs import _ingest_text

BASE = f"https://{HOST}"

_SPEC = json.dumps(
    {
        "openapi": "3.0.0",
        "info": {"title": "Shop", "version": "1"},
        "paths": {
            "/api/search": {
                "post": {
                    "summary": "Search products",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["q"],
                                    "properties": {
                                        "q": {"type": "string"},
                                        "limit": {"type": "integer", "minimum": 1},
                                        "sort": {"type": "string", "enum": ["asc", "desc"]},
                                    },
                                }
                            }
                        }
                    },
                }
            },
            "/api/orders": {"get": {"summary": "List"}, "post": {"summary": "Create"}},
            "/api/orders/{id}": {"put": {"summary": "Replace"}},
        },
    }
)


def _functions(client, target) -> dict[tuple[str, str], dict]:
    spec = _ingest_text(client, target.id, "shop.json", _SPEC)
    return {(f["method"], f["path"]): f for f in spec["functions"]}


# ── saying so ────────────────────────────────────────────────────────────────


def test_a_person_marks_a_post_as_only_reading_and_it_is_on_record(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    fns = _functions(client, target)
    search = fns[("POST", "/api/search")]
    assert search["reads_only"] is False  # nobody said so: it is not

    r = client.patch(f"/api/functions/{search['id']}", json={"reads_only": True})
    assert r.status_code == 200 and r.json()["reads_only"] is True
    row = db.get(CatalogFunction, search["id"])
    assert row.reads_only and row.reads_only_by is not None and row.reads_only_at is not None
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "function.reads_only")).one()
    assert entry.details == {"method": "POST", "path": "/api/search", "to": True}
    # Saying it again says nothing new.
    client.patch(f"/api/functions/{search['id']}", json={"reads_only": True})
    assert db.query(AuditLog).filter(AuditLog.action == "function.reads_only").count() == 1

    r = client.patch(f"/api/functions/{search['id']}", json={"reads_only": False})
    assert r.json()["reads_only"] is False
    db.expire_all()
    assert db.get(CatalogFunction, search["id"]).reads_only_by is None
    assert db.query(AuditLog).filter(AuditLog.action == "function.reads_only").count() == 2


@pytest.mark.parametrize("which", [("GET", "/api/orders"), ("PUT", "/api/orders/{id}")])
def test_only_a_post_can_be_marked(client, make_user, login, make_target, which) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    fn = _functions(client, target)[which]
    r = client.patch(f"/api/functions/{fn['id']}", json={"reads_only": True})
    assert r.status_code == 422 and "Only a function sent by POST" in r.json()["detail"]


def test_a_token_cannot_say_it(client, make_user, login, make_target, db) -> None:
    from tests.test_api_tokens import _bearer, _create

    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    search = _functions(client, target)[("POST", "/api/search")]
    ci = _bearer(_create(client)["token"])
    r = ci.patch(f"/api/functions/{search['id']}", json={"reads_only": True})
    assert r.status_code == 403 and "API tokens cannot approve or grant" in r.json()["detail"]
    assert db.get(CatalogFunction, search["id"]).reads_only is False


# ── what a plan carries, and what the client then admits ─────────────────────


def _scoped(db, client, target, *, marked: bool) -> list[dict]:
    fns = _functions(client, target)
    rows = db.scalars(select(CatalogFunction).where(CatalogFunction.target_id == target.id)).all()
    for row in rows:
        row.status = CatalogFunctionStatus.APPROVED
        row.reads_only = marked and (row.method, row.path) == ("POST", "/api/search")
    db.commit()
    return focus_scope_endpoints(db, target, [f["id"] for f in fns.values()])


def test_the_plan_names_what_was_marked_and_nothing_else(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    scoped = _scoped(db, client, target, marked=True)
    by_path = {e["path"]: e for e in scoped}
    assert by_path["/api/search"]["reads_only"] == ["POST"]
    assert by_path["/api/orders"]["reads_only"] == []
    functions = api_attacks.functions_of(scoped)
    marked = [(f.method, f.path) for f in functions if f.reads_only]
    assert marked == [("POST", "/api/search")]
    assert api_attacks.reads_only_addresses(functions, f"{BASE}/shop/") == ["/shop/api/search"]
    # A plan made before the mark existed carries none.
    old = [{k: v for k, v in e.items() if k != "reads_only"} for e in scoped]
    assert not any(f.reads_only for f in api_attacks.functions_of(old))


def test_the_client_sends_a_post_to_a_marked_function_and_to_no_other() -> None:
    asked: list[tuple[str, str]] = []

    def site(m, u, h):
        asked.append((m, u))
        return 200, {"Content-Type": "application/json"}, "{}"

    client = _client(site)
    whole = client.sender
    client.sender = lambda m, u, t, h=None, b=None: (asked.append((m, u)), whole(m, u, t, h, b))[1]
    with pytest.raises(NonDestructiveViolation):
        client.request("POST", f"{BASE}/api/search", body=b"{}")
    client.reads_only = ("/api/search", "/api/items/[^/]+/similar")
    assert client.request("POST", f"{BASE}/api/search", body=b"{}").status == 200
    assert client.request("POST", f"{BASE}/api/items/17/similar", body=b"{}").status == 200
    for method, url in (
        ("POST", f"{BASE}/api/orders"),
        ("POST", f"{BASE}/api/search/export"),  # the whole path, not what it begins with
        ("POST", f"{BASE}/x/api/search"),
        ("PUT", f"{BASE}/api/search"),  # a POST, and nothing else
        ("DELETE", f"{BASE}/api/search"),
    ):
        with pytest.raises(NonDestructiveViolation):
            client.request(method, url, body=b"{}")
    assert [m for m, _u in asked if m != "GET"].count("POST") >= 2
    assert not any(m in ("PUT", "DELETE") for m, _u in asked)


# ── the read-only probes, through a marked POST ──────────────────────────────


def _search_fn(marked: bool) -> api_attacks.ApiFunction:
    return api_attacks.ApiFunction(
        "POST",
        "/api/search",
        function_id="f-1",
        body=(
            api_attacks.BodyField("q", required=True),
            api_attacks.BodyField("limit", type="integer", min=1),
            api_attacks.BodyField("sort", enum=("asc", "desc")),
            api_attacks.BodyField("apiKey", secret=True),
        ),
        reads_only=marked,
    )


def test_the_text_fields_of_a_marked_functions_body_are_places() -> None:
    found = api_attacks.read_only_places(_search_fn(True), BASE)
    assert [(p.kind, p.name, p.method, p.changes_state) for p in found] == [
        ("json", "q", "POST", False)
    ]  # not the number, the choice or the secret
    assert found[0].function_id == "f-1" and found[0].source == places.FUNCTION
    sent = json.loads(found[0].request("x'").body)
    assert sent["q"] == "x'" and set(sent) >= {"q", "sort"}
    assert api_attacks.read_only_places(_search_fn(False), BASE) == []


def test_a_search_sent_by_post_is_asked_about_once_a_person_marked_it() -> None:
    def api(method, url, headers, body=None):
        if method != "POST":
            return 405, {"Content-Type": "application/json"}, "{}"
        q = json.loads(body or b"{}").get("q", "")
        if "'" in q:
            error = 'SQLITE_ERROR: near "x": syntax error'
            return 500, {"Content-Type": "text/html"}, f"<html>{error}</html>"
        return 200, {"Content-Type": "application/json"}, '{"data":[]}'

    def build(marked: bool):
        client = _client(lambda m, u, h: api(m, u, h))
        client.sender = lambda m, u, t, h=None, b=None: api(m, u, h or {}, b)
        fn = _search_fn(marked)
        client.reads_only = tuple(api_attacks.reads_only_addresses([fn], BASE))
        kept = places.Places()
        kept.extend(api_attacks.read_only_places(fn, BASE))
        return client, kept

    client, kept = build(marked=True)
    chosen = place_probes.chosen(kept, client)
    assert [(p.method, p.kind, p.name) for p in chosen] == [("POST", "json", "q")]
    found = list(place_probes.run(TestClass.INPUT_REFLECTION, client, chosen[0], CheckContext()))
    assert len(found) == 1 and found[0].cwe == "CWE-89"
    assert found[0].param == "q (JSON field)" and found[0].endpoint == "/api/search"
    assert found[0].title.startswith("The JSON field q causes a database error")
    # Every request was a POST to the marked function, and nothing else was sent.
    assert {(r.method, r.url) for r in client.records} == {("POST", f"{BASE}/api/search")}

    # Not marked: there is no place to ask about, and nothing is sent.
    client, kept = build(marked=False)
    assert place_probes.chosen(kept, client) == [] and client.records == []
