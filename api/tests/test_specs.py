"""Phase 4 Focus Scan: spec ingest, Function Catalog, approval, and the headline
guarantee — a Focus-scan finding traces back to its spec function and section."""

import json
import time

from app.enums import ProjectStatus
from app.rbac import Role

MARKDOWN_SPEC = """# Shop API

## Accounts
GET /api/users/{id} - fetch a user profile
POST /api/users - create a user (admin only)

## Payments
| Method | Path | Description | Role |
| GET | /api/orders | list orders for the customer | authenticated |
| POST | /api/payments/charge | charge a credit card | admin |
"""

OPENAPI_SPEC = """{
  "openapi": "3.0.0",
  "info": {"title": "Shop", "version": "1.0"},
  "paths": {
    "/orders/{orderId}": {
      "get": {"operationId": "getOrder", "summary": "Get an order", "tags": ["Orders"],
        "parameters": [{"name": "orderId", "in": "path", "required": true}],
        "security": [{"oauth": ["orders:read"]}]}
    },
    "/login": {"post": {"summary": "Authenticate with a password", "security": []}}
  }
}"""


def _ready_scannable_target(db, make_project, vuln_server):
    from datetime import UTC, datetime

    from app.enums import TargetStatus, VerificationMethod, VerificationStatus
    from app.models import Target, User

    eng = make_project(status=ProjectStatus.ACTIVE)
    eng.allow_private_ips = True
    db.commit()
    creator = db.query(User).first()
    t = Target(
        project_id=eng.id,
        type="web_app",
        label="Local test app",
        base_url=f"http://localhost:{vuln_server}",
        hostname="localhost",
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
    )
    db.add(t)
    db.commit()
    return t


def _ingest_text(client, target_id, filename, content):
    r = client.post(
        f"/api/targets/{target_id}/specs/text", json={"filename": filename, "content": content}
    )
    assert r.status_code == 201, r.text
    return r.json()


def _run_scan(client, target_id, *, profile, function_ids=None, intensity="active", timeout=20.0):
    body = {"profile": profile, "intensity": intensity}
    if function_ids is not None:
        body["function_ids"] = function_ids
    r = client.post(f"/api/targets/{target_id}/scans", json=body)
    assert r.status_code == 201, r.text
    scan = r.json()
    r = client.post(f"/api/scans/{scan['id']}/approve", json={})
    assert r.status_code == 200, r.text
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan['id']}").json()
        if s["status"] in ("completed", "failed", "killed", "blocked"):
            return s
        time.sleep(0.2)
    raise AssertionError(f"scan did not finish: {s['status']}")


def test_ingest_markdown_builds_catalog(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    spec = _ingest_text(client, target.id, "shop.md", MARKDOWN_SPEC)

    assert spec["source_format"] == "markdown"
    assert spec["function_count"] == 4
    assert spec["approved_count"] == 0  # nothing approved yet
    fns = {(f["method"], f["path"]): f for f in spec["functions"]}
    assert ("GET", "/api/users/{id}") in fns
    assert ("POST", "/api/payments/charge") in fns
    # Data sensitivity is inferred from the endpoint + section text.
    assert fns[("POST", "/api/payments/charge")]["data_sensitivity"] == "restricted"
    assert fns[("GET", "/api/users/{id}")]["data_sensitivity"] == "confidential"
    # The source section is carried through for traceability.
    assert fns[("GET", "/api/orders")]["source_section"] == "Payments"
    assert fns[("POST", "/api/payments/charge")]["role_required"] == "admin"


def test_ingest_openapi(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    spec = _ingest_text(client, target.id, "shop.json", OPENAPI_SPEC)
    assert spec["source_format"] == "openapi"
    fns = {(f["method"], f["path"]): f for f in spec["functions"]}
    assert fns[("GET", "/orders/{orderId}")]["role_required"] == "orders:read"
    assert fns[("POST", "/login")]["role_required"] == "public"
    assert fns[("POST", "/login")]["data_sensitivity"] == "restricted"  # "password"


def test_ingest_requires_scans_run(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.CLIENT_VIEWER))
    r = client.post(
        f"/api/targets/{target.id}/specs/text", json={"filename": "x.md", "content": "GET /a"}
    )
    assert r.status_code == 403


def test_ingest_rejects_unparseable(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    r = client.post(
        f"/api/targets/{target.id}/specs/text",
        json={"filename": "notes.md", "content": "Just some prose with no endpoints at all."},
    )
    assert r.status_code == 422
    assert "no api functions" in r.json()["detail"].lower()


def test_approve_catalog_subset(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    spec = _ingest_text(client, target.id, "shop.md", MARKDOWN_SPEC)
    keep = [f["id"] for f in spec["functions"] if f["path"] in ("/api/orders", "/api/users/{id}")]

    r = client.post(
        f"/api/specs/{spec['id']}/approve",
        json={"approved_function_ids": keep, "note": "scoping to read endpoints"},
    )
    assert r.status_code == 200, r.text
    detail = r.json()
    assert detail["approved_count"] == 2
    assert detail["approved_at"] is not None
    statuses = {f["path"]: f["status"] for f in detail["functions"]}
    assert statuses["/api/orders"] == "approved"
    assert statuses["/api/payments/charge"] == "excluded"

    # The catalog endpoint returns only approved functions — the Focus pool.
    pool = client.get(f"/api/targets/{target.id}/catalog").json()
    assert {f["path"] for f in pool} == {"/api/orders", "/api/users/{id}"}


def test_update_function_refines_catalog(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    spec = _ingest_text(client, target.id, "shop.md", MARKDOWN_SPEC)
    fid = spec["functions"][0]["id"]
    r = client.patch(
        f"/api/functions/{fid}",
        json={"data_sensitivity": "restricted", "role_required": "admin", "status": "excluded"},
    )
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["data_sensitivity"] == "restricted"
    assert out["role_required"] == "admin"
    assert out["status"] == "excluded"


def test_focus_scan_traces_findings_to_function(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    spec = _ingest_text(client, target.id, "shop.md", MARKDOWN_SPEC)
    orders = next(f for f in spec["functions"] if f["path"] == "/api/orders")
    # Approve just the orders function and scope a Focus scan to it.
    client.post(f"/api/specs/{spec['id']}/approve", json={"approved_function_ids": [orders["id"]]})

    scan = _run_scan(client, target.id, profile="focus", function_ids=[orders["id"]])
    assert scan["profile"] == "focus"
    assert scan["findings_total"] > 0
    assert scan["plan"]["scoped_endpoints"], "plan should record the scoped endpoint"

    rows = client.get(f"/api/targets/{target.id}/findings").json()
    traced = []
    for row in rows:
        detail = client.get(f"/api/findings/{row['id']}").json()
        if detail.get("catalog_function_id"):
            traced.append(detail)
    assert traced, "at least one finding should trace back to the scoped function"
    one = traced[0]
    assert one["catalog_function_id"] == orders["id"]
    assert one["trace"]["path"] == "/api/orders"
    assert one["trace"]["source_section"] == "Payments"
    assert one["trace"]["spec_filename"] == "shop.md"
    assert one["endpoint"] == "/api/orders"


def test_focus_scope_ignores_unapproved_functions(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    spec = _ingest_text(client, target.id, "shop.md", MARKDOWN_SPEC)
    # Approve nothing; try to scope to a (now pending/unapproved) function id.
    fid = spec["functions"][0]["id"]
    scan = _run_scan(client, target.id, profile="focus", function_ids=[fid])
    # Unapproved functions are dropped, so no endpoint is scoped.
    assert scan["plan"]["scoped_endpoints"] == []


def test_spec_audit_trail(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.ADMIN))
    spec = _ingest_text(client, target.id, "shop.md", MARKDOWN_SPEC)
    client.post(f"/api/specs/{spec['id']}/approve", json={})  # no list => approve all
    actions = [e["action"] for e in client.get("/api/audit?limit=50").json()["items"]]
    assert "spec.ingest" in actions and "spec.approve" in actions


def test_approving_an_empty_selection_excludes_everything(
    client, make_user, login, make_target
) -> None:
    """Unticking every function must not approve them all."""
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    spec = _ingest_text(client, target.id, "shop.md", MARKDOWN_SPEC)
    r = client.post(f"/api/specs/{spec['id']}/approve", json={"approved_function_ids": []})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["approved_count"] == 0
    assert {f["status"] for f in out["functions"]} == {"excluded"}


# ── hostile and awkward specs ────────────────────────────────────────────────


def _alias_bomb(levels: int = 9) -> str:
    """The YAML "billion laughs": each anchor is a list of ten of the previous."""
    lines = ["l0: &l0 [x, x, x, x, x, x, x, x, x, x]"]
    for i in range(1, levels + 1):
        lines.append(f"l{i}: &l{i} [" + ", ".join([f"*l{i - 1}"] * 10) + "]")
    return "\n".join(lines) + "\n"


def test_yaml_alias_bomb_is_refused_quickly(client, make_user, login, make_target) -> None:
    """A few hundred bytes of YAML that stand for ten billion values. Loading it
    is cheap (aliases are shared); the parser must refuse to walk or print it."""
    from app.specs.parsers import SpecParseError, detect_and_parse

    openapi_bomb = _alias_bomb() + (
        "openapi: 3.0.0\n"
        "paths:\n"
        "  /users:\n"
        "    get:\n"
        "      operationId: *l9\n"
        "      summary: *l9\n"
        "      tags: [*l9]\n"
        "      parameters: [{name: *l9, in: *l9}]\n"
        "      security: [{oauth: [*l9]}]\n"
    )
    # A collection whose folders nest through aliases: ten billion requests.
    postman_bomb = (
        "info: {name: bomb}\n"
        "r: &l0 [{request: {method: GET, url: 'https://a.example/x'}}]\n"
        + "".join(
            f"f{i}: &l{i} [" + ", ".join([f"{{item: *l{i - 1}}}"] * 10) + "]\n"
            for i in range(1, 11)
        )
        + "item: *l10\n"
    )
    for name, text in (("bomb.yaml", openapi_bomb), ("collection.yml", postman_bomb)):
        assert len(text) < 5000
        started = time.monotonic()
        try:
            detect_and_parse(name, "text/plain", text.encode())
            raise AssertionError("expected SpecParseError")
        except SpecParseError as e:
            assert "anchors and aliases" in str(e)
        assert time.monotonic() - started < 5

    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    r = client.post(
        f"/api/targets/{target.id}/specs/text",
        json={"filename": "bomb.yaml", "content": openapi_bomb},
    )
    assert r.status_code == 422 and "anchors and aliases" in r.json()["detail"]
    # A YAML document that refers to itself never ends; it is refused the same way.
    r = client.post(
        f"/api/targets/{target.id}/specs/text",
        json={"filename": "loop.yaml", "content": "openapi: 3.0.0\npaths: &p\n  /a: *p\n"},
    )
    assert r.status_code == 422


def test_yaml_with_ordinary_anchors_still_parses() -> None:
    from app.specs.parsers import detect_and_parse

    text = (
        "openapi: 3.0.0\n"
        "x-common: &id {name: id, in: path, required: true}\n"
        "paths:\n"
        "  /users/{id}:\n"
        "    get: {operationId: getUser, parameters: [*id]}\n"
        "    delete: {operationId: deleteUser, parameters: [*id]}\n"
    )
    _, fns = detect_and_parse("api.yaml", "text/plain", text.encode())
    assert [(f.method, f.name) for f in fns] == [("GET", "getUser"), ("DELETE", "deleteUser")]
    assert fns[0].params == [{"name": "id", "in": "path", "required": True}]


def test_openapi_names_are_only_taken_from_scalars() -> None:
    """A mapping or list where a name belongs is ignored, never stringified."""
    from app.specs.parsers import parse_openapi

    doc = {
        "openapi": "3.0.0",
        "paths": {
            "/a": {
                "get": {
                    "operationId": {"nested": ["x"] * 50},
                    "summary": ["not", "text"],
                    "description": {"also": "not text"},
                    "tags": [{"name": "obj"}, ["list"], "Real", 7],
                    "parameters": [
                        {"name": {"x": 1}, "in": "query"},
                        {"name": ["a"], "in": "query"},
                        {"name": "ok", "in": ["query"]},
                        {"name": 42, "in": "path"},
                        "not-a-parameter",
                    ],
                    "security": [{"oauth": [{"scope": "x"}, ["y"], "read", 5, True]}],
                }
            },
            "/b": {"post": {"operationId": 12345, "security": "none"}, "x-note": "ignored"},
            7: {"get": {"summary": "numeric path key"}},
        },
    }
    a, b, seven = parse_openapi(doc)
    assert a.name == "GET /a"  # no usable operationId or summary
    assert a.business_rules == ""
    assert a.source_section == "Real · /a"
    assert a.params == [
        {"name": "ok", "in": "query", "required": False},
        {"name": "42", "in": "path", "required": True},
    ]
    assert a.role_required == "read, 5"
    assert b.name == "12345" and b.role_required == ""
    assert seven.path == "7"


def test_long_scope_lists_and_names_fit_their_columns(
    client, make_user, login, make_target
) -> None:
    scopes = [f"https://auth.example.test/scopes/resource{i}.readwrite" for i in range(12)]
    doc = {
        "openapi": "3.0.0",
        "paths": {
            "/reports": {
                "get": {
                    "operationId": "op" * 400,
                    "tags": ["T" * 900],
                    "security": [{"oauth": scopes}],
                    "parameters": [{"name": "p" * 5000, "in": "query"}],
                }
            }
        },
    }
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    spec = _ingest_text(client, target.id, "big.json", json.dumps(doc))
    (fn,) = spec["functions"]
    assert len(fn["role_required"]) <= 100
    assert fn["role_required"].startswith(scopes[0]) and fn["role_required"].endswith(", …")
    assert len(fn["name"]) == 300 and len(fn["source_section"]) == 500
    assert len(fn["params"][0]["name"]) == 200


def test_postman_urls_methods_and_paths(client, make_user, login, make_target) -> None:
    def req(name, method, url):
        return {"name": name, "request": {"method": method, "url": url}}

    collection = {
        "info": {"name": "Shop"},
        "item": [
            req("list users", "GET", "{{baseUrl}}/users"),
            req("one user", "GET", "{{scheme}}://{{host}}/users/:id?expand=orders"),
            req("absolute", "POST", "https://api.example.test:8443/orders?dry_run=1"),
            req("no scheme", "GET", "api.example.test/health"),
            req("raw only", "GET", {"raw": "{{baseUrl}}/reports/{{year}}"}),
            req("segments", "PUT", {"path": ["items", ":itemId"], "query": [{"key": "v"}]}),
            req("root", "GET", "{{baseUrl}}"),
            # Not usable endpoints: skipped, without failing the whole collection.
            req("templated method", "{{method}}", "{{baseUrl}}/skipped-1"),
            req("absurd method", "PROPFINDEVERYTHINGNOW", "{{baseUrl}}/skipped-2"),
            req("absurd path", "GET", "{{baseUrl}}/" + "a" * 3000),
            {"name": "folder", "item": [req("nested", "DELETE", "{{baseUrl}}/users/:id")]},
        ],
    }
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    spec = _ingest_text(client, target.id, "shop.postman_collection.json", json.dumps(collection))
    assert spec["source_format"] == "postman"
    fns = {(f["method"], f["path"]): f for f in spec["functions"]}
    assert set(fns) == {
        ("GET", "/users"),
        ("GET", "/users/:id"),
        ("POST", "/orders"),
        ("GET", "/health"),
        ("GET", "/reports/{{year}}"),
        ("PUT", "/items/:itemId"),
        ("GET", "/"),
        ("DELETE", "/users/:id"),
    }
    one = {(p["name"], p["in"]) for p in fns[("GET", "/users/:id")]["params"]}
    assert one == {("expand", "query"), ("id", "path")}
    assert fns[("DELETE", "/users/:id")]["source_section"] == "folder"

    # When nothing in the collection is a usable endpoint, that is a 422, not a 500.
    only_bad = {"info": {"name": "x"}, "item": [req("m", "X" * 40, "{{baseUrl}}/a")]}
    r = client.post(
        f"/api/targets/{target.id}/specs/text",
        json={"filename": "bad.json", "content": json.dumps(only_bad)},
    )
    assert r.status_code == 422 and "no api functions" in r.json()["detail"].lower()


def test_nul_bytes_are_stripped_not_fatal(client, make_user, login, make_target) -> None:
    doc = {
        "openapi": "3.0.0",
        "paths": {
            "/a\u0000b": {
                "get": {
                    "operationId": "get\u0000Thing",
                    "description": "has a \u0000 NUL",
                    "tags": ["Ta\u0000g"],
                    "parameters": [{"name": "q\u0000", "in": "query"}],
                    "security": [{"oauth": ["read\u0000:all"]}],
                }
            }
        },
    }
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    r = client.post(
        f"/api/targets/{target.id}/specs/text",
        json={"filename": "nul\u0000.json", "content": json.dumps(doc)},
    )
    assert r.status_code == 201, r.text
    spec = r.json()
    assert spec["filename"] == "nul.json"
    (fn,) = spec["functions"]
    assert (fn["path"], fn["name"], fn["role_required"]) == ("/ab", "getThing", "read:all")
    assert fn["params"] == [{"name": "q", "in": "query", "required": False}]
    assert "\x00" not in json.dumps(spec)

    # Markdown with raw NUL bytes, uploaded as a file.
    up = client.post(
        f"/api/targets/{target.id}/specs",
        files={
            "file": ("notes.md", b"# Sec\x00tion\nGET /x\x00y - fetch\x00 it\n", "text/markdown")
        },
    )
    assert up.status_code == 201, up.text
    assert up.json()["functions"][0]["path"] == "/x"  # a NUL ends the path token
    assert "\\u0000" not in up.text

    # The same holds when a function is edited afterwards.
    r = client.patch(f"/api/functions/{fn['id']}", json={"name": "re\u0000named"})
    assert r.status_code == 200 and r.json()["name"] == "renamed"


def test_storage_errors_during_ingest_are_422(
    client, make_user, login, make_target, db, monkeypatch
) -> None:
    """Whatever the parsers let through, a value the database refuses is reported
    as a bad spec and nothing of it is kept."""
    from app.models import SpecDocument
    from app.specs import parsers

    monkeypatch.setattr(parsers, "fit", lambda fn: fn)  # as if a parser forgot to fit
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    doc = {"info": {"name": "x"}, "item": [{"request": {"method": "M" * 40, "url": "/a"}}]}
    r = client.post(
        f"/api/targets/{target.id}/specs/text",
        json={"filename": "wide.json", "content": json.dumps(doc)},
    )
    assert r.status_code == 422 and "cannot be stored" in r.json()["detail"]
    assert db.query(SpecDocument).filter(SpecDocument.filename == "wide.json").count() == 0


def test_patch_function_ignores_explicit_null(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    spec = _ingest_text(client, target.id, "shop.md", MARKDOWN_SPEC)
    before = spec["functions"][0]
    r = client.patch(
        f"/api/functions/{before['id']}",
        json={
            "name": None,
            "role_required": None,
            "data_sensitivity": None,
            "business_rules": None,
            "status": None,
        },
    )
    assert r.status_code == 200, r.text
    assert r.json() == before  # nothing changed, and no decision was recorded
    r = client.patch(
        f"/api/functions/{before['id']}", json={"name": None, "role_required": "auditor"}
    )
    assert r.status_code == 200
    assert r.json()["role_required"] == "auditor" and r.json()["name"] == before["name"]


def test_spec_upload_is_read_with_a_bound(client, make_user, login, make_target, monkeypatch):
    from app.routers import specs as specs_router

    monkeypatch.setattr(specs_router, "MAX_BYTES", 64)
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    big = client.post(
        f"/api/targets/{target.id}/specs",
        files={"file": ("big.md", b"GET /a\n" * 100, "text/markdown")},
    )
    assert big.status_code == 413
    small = client.post(
        f"/api/targets/{target.id}/specs",
        files={"file": ("small.md", b"GET /a\n", "text/markdown")},
    )
    assert small.status_code == 201
