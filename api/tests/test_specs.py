"""Phase 4 Focus Scan: spec ingest, Function Catalog, approval, and the headline
guarantee — a Focus-scan finding traces back to its spec function and section."""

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
