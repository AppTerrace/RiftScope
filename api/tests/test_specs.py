"""Phase 4 Focus Scan: spec ingest, Function Catalog, approval, and the headline
guarantee — a Focus-scan finding traces back to its spec function and section."""

import json
import time

import pytest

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
    # Fast: the parameter probes go through every name on every scoped URL
    # (they no longer stop at the first that hits), which at the default rate
    # is longer than this helper waits.
    body = {"profile": profile, "intensity": intensity, "rate_per_second": 50}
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
    r = client.post(
        f"/api/targets/{target.id}/scans", json={"profile": "focus", "function_ids": [fid]}
    )
    # An unapproved function is not scoped — and a Focus scan of no function
    # is not planned at all (it used to become a scan of the base address).
    assert r.status_code == 422, r.text
    assert r.json()["detail"]["not_usable"] == [fid]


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
    # A path variable (``:id``) is written ``{id}``: the one form a scan fills
    # in. Kept as it was written, it was requested as it was written.
    assert set(fns) == {
        ("GET", "/users"),
        ("GET", "/users/{id}"),
        ("POST", "/orders"),
        ("GET", "/health"),
        ("GET", "/reports/{{year}}"),
        ("PUT", "/items/{itemId}"),
        ("GET", "/"),
        ("DELETE", "/users/{id}"),
    }
    one = {(p["name"], p["in"]) for p in fns[("GET", "/users/{id}")]["params"]}
    assert one == {("expand", "query"), ("id", "path")}
    # What a query parameter was written with is kept as its example.
    by_name = {p["name"]: p for p in fns[("GET", "/users/{id}")]["params"]}
    assert by_name["expand"]["example"] == "orders"
    assert fns[("DELETE", "/users/{id}")]["source_section"] == "folder"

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


# ── What the November 2026 review found a spec could cost ────────────────────


def test_yaml_merge_keys_are_bounded_while_the_document_loads() -> None:
    """Seven hundred bytes of nested ``<<: [*a, *a]``. The node budget is
    checked after loading; this did its copying during it — twenty-four levels
    took twenty-three seconds and 800 MB, thirty would not have finished."""
    import time

    from app.specs.parsers import SpecParseError, detect_and_parse

    bomb = "a0: &a0 {k0: v, k1: v, k2: v, k3: v}\n" + "".join(
        f"a{i}: &a{i} {{<<: [*a{i - 1}, *a{i - 1}], x{i}: v}}\n" for i in range(1, 40)
    )
    doc = bomb + "openapi: 3.0.0\npaths: {/users: {get: {summary: list}}}\n"
    assert len(doc) < 2000
    started = time.monotonic()
    with pytest.raises(SpecParseError, match="merge keys"):
        detect_and_parse("api.yaml", "application/yaml", doc.encode())
    assert time.monotonic() - started < 5

    # An ordinary use of a merge key is read as before.
    ordinary = (
        "defaults: &d {summary: shared}\nopenapi: 3.0.0\n"
        "paths:\n  /users:\n    get: {<<: *d}\n  /orders:\n    get: {<<: *d}\n"
    )
    _fmt, parsed = detect_and_parse("api.yaml", "application/yaml", ordinary.encode())
    assert {(f.method, f.path) for f in parsed} == {("GET", "/users"), ("GET", "/orders")}


def test_a_line_with_thousands_of_mentions_is_read_once_not_once_per_mention() -> None:
    import time

    from app.specs.parsers import MAX_PARSED_FUNCTIONS, parse_prose

    line = " ".join(f"GET /api/items/{i} returns the item and its notes;" for i in range(20_000))
    assert len(line) > 900_000
    started = time.monotonic()
    parsed = parse_prose(line)
    assert time.monotonic() - started < 10
    assert len(parsed) == MAX_PARSED_FUNCTIONS
    assert all(len(f.business_rules) <= 2_000 for f in parsed)


def test_a_word_document_that_inflates_past_the_limit_is_refused_before_it_is_parsed() -> None:
    import io
    import zipfile

    from app.specs import parsers
    from app.specs.parsers import SpecParseError, detect_and_parse

    body = io.BytesIO()
    with zipfile.ZipFile(body, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", b"<w:p>" + b" " * (parsers.MAX_DOCX_INFLATED + 1))
    data = body.getvalue()
    assert len(data) < 200_000  # small on the wire
    with pytest.raises(SpecParseError, match="inflates to"):
        detect_and_parse(
            "spec.docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            data,
        )
    with pytest.raises(SpecParseError, match="not a Word document"):
        detect_and_parse("spec.docx", "application/octet-stream", b"PK\x03\x04 not really")


def test_deciding_on_a_function_needs_a_person_and_is_audited(
    client, make_user, login, make_target, db
) -> None:
    """Approving the catalog needs a signed-in person. One function at a time,
    through PATCH, a token could do the same — and nothing was written down."""
    from app.models import AuditLog
    from tests.test_api_tokens import _bearer, _create

    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    spec = _ingest_text(client, target.id, "shop.md", MARKDOWN_SPEC)
    fn = spec["functions"][0]
    ci = _bearer(_create(client)["token"])

    r = ci.patch(f"/api/functions/{fn['id']}", json={"status": "approved"})
    assert r.status_code == 403 and "API tokens cannot approve or grant" in r.json()["detail"]
    # Refining what a function is said to be is still the token's to do.
    r = ci.patch(f"/api/functions/{fn['id']}", json={"role_required": "admin"})
    assert r.status_code == 200 and r.json()["status"] == fn["status"] == "pending"

    r = client.patch(f"/api/functions/{fn['id']}", json={"status": "approved"})
    assert r.status_code == 200 and r.json()["status"] == "approved"
    entry = db.query(AuditLog).filter(AuditLog.action == "function.decide").one()
    assert entry.details["from"] == "pending" and entry.details["to"] == "approved"
    assert entry.details["path"] == fn["path"] and entry.entity_id == fn["id"]
    # Saying the same again decides nothing, and writes nothing.
    client.patch(f"/api/functions/{fn['id']}", json={"status": "approved"})
    assert db.query(AuditLog).filter(AuditLog.action == "function.decide").count() == 1


# ── Request bodies, and a browser's recording ────────────────────────────────


def test_the_fields_of_a_request_body_are_read_with_the_rules_stated_for_them() -> None:
    from app.specs.parsers import detect_and_parse

    doc = {
        "openapi": "3.0.0",
        "paths": {
            "/orders": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/Order"}}
                        }
                    }
                }
            },
            "/upload": {
                "post": {
                    "requestBody": {
                        "content": {
                            "multipart/form-data": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"file": {"type": "string", "format": "binary"}},
                                }
                            }
                        }
                    }
                }
            },
        },
        "components": {
            "schemas": {
                "Order": {
                    "allOf": [
                        {"$ref": "#/components/schemas/Base"},
                        {
                            "type": "object",
                            "required": ["qty", "ship"],
                            "properties": {
                                "qty": {"type": "integer", "minimum": 1, "maximum": 10},
                                "size": {"enum": ["s", "m"], "example": "m"},
                                "id": {"type": "integer", "readOnly": True},
                                "card_number": {"type": "string", "example": "4111111111111111"},
                                "ship": {
                                    "type": "object",
                                    "required": ["city"],
                                    "properties": {
                                        "city": {"type": "string", "minLength": 2},
                                        # A schema that holds itself is followed a few
                                        # steps and no further.
                                        "again": {"$ref": "#/components/schemas/Order"},
                                    },
                                },
                            },
                        },
                    ]
                },
                "Base": {"type": "object", "properties": {"email": {"format": "email"}}},
            }
        },
    }
    _fmt, fns = detect_and_parse("api.json", "", json.dumps(doc).encode())
    by_path = {f.path: {p["name"]: p for p in f.params} for f in fns}
    order = by_path["/orders"]
    assert order["qty"] == {
        "name": "qty", "in": "body", "required": True, "type": "integer", "min": 1, "max": 10
    }  # fmt: skip
    assert order["size"]["enum"] == ["s", "m"] and order["size"]["example"] == "m"
    assert order["ship.city"]["required"] is True and order["ship.city"]["min_length"] == 2
    assert order["email"]["format"] == "email" and order["email"]["required"] is False
    assert "id" not in order  # the server's to write
    # A secret's example is nobody's to keep.
    assert order["card_number"] == {
        "name": "card_number", "in": "body", "required": False, "type": "string", "secret": True
    }  # fmt: skip
    assert len(order) < 60 and not any(name.count(".") > 2 for name in order)
    # A multipart form keeps its parts as fields — a file one of them, said to
    # be one — in a place of their own: not a JSON property, not a form field.
    assert by_path["/upload"] == {
        "file": {
            "name": "file", "in": "multipart", "required": False, "type": "string",
            "format": "binary",
        }
    }  # fmt: skip


def _recording(host: str) -> dict:
    def entry(method: str, url: str, **more) -> dict:
        return {
            "request": {"method": method, "url": url, "headers": [], **more},
            "response": {"content": {"text": "the customer's own data"}},
        }

    signed_in = [{"name": "Authorization", "value": "Bearer eyJ-a-real-session"}]
    return {
        "log": {
            "entries": [
                entry("GET", f"https://{host}/app.js"),
                entry("GET", f"https://{host}/api/orders/17?expand=items", headers=signed_in),
                entry("GET", f"https://{host}/api/orders/18"),
                entry(
                    "POST",
                    f"https://{host}/api/orders",
                    headers=signed_in,
                    postData={
                        "mimeType": "application/json; charset=utf-8",
                        "text": json.dumps(
                            {"qty": 2, "note": "ring twice", "password": "hunter2-real"}
                        ),
                    },
                ),
                entry(
                    "POST",
                    f"https://{host}/login",
                    postData={
                        "mimeType": "application/x-www-form-urlencoded",
                        "params": [{"name": "user", "value": "ada"}, {"name": "pin", "value": "1"}],
                    },
                ),
                entry("GET", "https://analytics.example.net/collect?id=1"),
                entry("OPTIONS", f"https://{host}/api/orders"),
                "nonsense",
            ]
        }
    }


def test_a_recording_gives_the_shape_of_what_was_asked_and_nothing_that_was_in_it() -> None:
    from app.specs.parsers import detect_and_parse

    data = json.dumps(_recording("api.example.test")).encode()
    fmt, fns = detect_and_parse("session.har", "", data, host="api.example.test")
    assert fmt.value == "har"
    by = {(f.method, f.path): f for f in fns}
    # The target's own, a file left out, two orders as one function.
    assert set(by) == {("GET", "/api/orders/{id}"), ("POST", "/api/orders"), ("POST", "/login")}
    read = by[("GET", "/api/orders/{id}")]
    assert {(p["name"], p["in"]) for p in read.params} == {("id", "path"), ("expand", "query")}
    assert read.role_required == "authenticated"
    made = {p["name"]: p for p in by[("POST", "/api/orders")].params}
    assert made["qty"] == {"name": "qty", "in": "body", "required": False, "type": "integer"}
    assert made["password"]["secret"] is True
    # Nothing a person typed, was sent as, or was answered is in what is kept.
    kept = json.dumps([f.params for f in fns]) + " ".join(f.business_rules for f in fns)
    for value in ("ring twice", "hunter2", "eyJ-a-real", "ada", "customer's own"):
        assert value not in kept


def test_a_recording_is_read_for_the_targets_functions_and_is_not_kept(
    client, make_user, login, make_target, db
) -> None:
    from app.models import SpecDocument

    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    data = json.dumps(_recording(target.hostname)).encode()
    r = client.post(
        f"/api/targets/{target.id}/specs",
        files={"file": ("session.har", data, "application/json")},
    )
    assert r.status_code == 201, r.text
    spec = r.json()
    assert spec["source_format"] == "har" and spec["function_count"] == 3
    assert all(f["status"] == "pending" for f in spec["functions"])  # a person approves
    stored = db.get(SpecDocument, spec["id"])
    assert stored.data == b"" and stored.size == len(data) and len(stored.sha256) == 64

    # Sent in pieces, and named: the same.
    staged = client.post(
        "/api/uploads", json={"kind": "har", "filename": "again.har", "size": len(data)}
    )
    assert staged.status_code == 201, staged.text
    upload_id = staged.json()["id"]
    put = client.put(f"/api/uploads/{upload_id}?offset=0", content=data)
    assert put.status_code == 200, put.text
    again = client.post(f"/api/targets/{target.id}/specs", data={"upload": upload_id})
    assert again.status_code == 201, again.text
    assert again.json()["source_format"] == "har"

    # A recording of some other site has nothing of this target's.
    other = json.dumps(_recording("elsewhere.example.net")).encode()
    r = client.post(
        f"/api/targets/{target.id}/specs", files={"file": ("other.har", other, "application/json")}
    )
    assert r.status_code == 422 and "holds no request to" in r.json()["detail"]
