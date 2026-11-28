"""A person's word that a function takes a prompt, what a plan then carries
and says, and a whole scan with both keys through the runner: the
state-changing tactics of the injection probes at the functions and forms of
an application that has the weaknesses (``body_target.py``) — and nothing of
them in a scan without both keys."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from sqlalchemy import select

from app.enums import (
    CatalogFunctionStatus,
    DestructiveClass,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    TestClass,
)
from app.models import AuditLog, CatalogFunction, Finding, ScanRequest
from app.rbac import Role
from app.scanning import api_attacks, plan_basis, runner, write_tactics
from app.scanning import settings as scan_settings
from app.scanning.focus import focus_scope_endpoints
from app.scanning.planner import build_plan
from app.specs import parsers
from tests.body_target import serving

from .test_scan_engine import _approved_scan
from .test_scans import _ready_scannable_target
from .test_specs import _ingest_text

_SPEC = json.dumps(
    {
        "openapi": "3.0.0",
        "info": {"title": "Notes", "version": "1"},
        "paths": {
            "/api/chat": {
                "post": {
                    "summary": "Ask the assistant",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["message"],
                                    "properties": {"message": {"type": "string"}},
                                }
                            }
                        }
                    },
                }
            },
            "/api/xml": {
                "post": {
                    "summary": "Import an order",
                    "requestBody": {
                        "content": {
                            "application/xml": {"schema": {"type": "object", "xml": {"name": "o"}}}
                        }
                    },
                }
            },
            "/api/import": {
                "post": {
                    "summary": "Import a file",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["title", "source"],
                                    "properties": {
                                        "title": {"type": "string"},
                                        "source": {
                                            "type": "object",
                                            "required": ["file"],
                                            "properties": {
                                                "file": {"type": "string", "example": "readme.txt"}
                                            },
                                        },
                                    },
                                }
                            }
                        }
                    },
                }
            },
            "/api/items/{id}": {"delete": {"summary": "Remove"}},
        },
    }
)


def _functions(client, target) -> dict[tuple[str, str], dict]:
    spec = _ingest_text(client, target.id, "notes.json", _SPEC)
    return {(f["method"], f["path"]): f for f in spec["functions"]}


# ── saying so ────────────────────────────────────────────────────────────────


def test_a_person_marks_a_function_as_taking_a_prompt_and_it_is_on_record(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    chat = _functions(client, target)[("POST", "/api/chat")]
    assert chat["takes_prompt"] is False  # nobody said so: it does not

    r = client.patch(f"/api/functions/{chat['id']}", json={"takes_prompt": True})
    assert r.status_code == 200 and r.json()["takes_prompt"] is True
    row = db.get(CatalogFunction, chat["id"])
    assert row.takes_prompt and row.takes_prompt_by is not None and row.takes_prompt_at
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "function.takes_prompt")).one()
    assert entry.details == {"method": "POST", "path": "/api/chat", "to": True}
    # Saying it again says nothing new; taking it back is on record too.
    client.patch(f"/api/functions/{chat['id']}", json={"takes_prompt": True})
    assert db.query(AuditLog).filter(AuditLog.action == "function.takes_prompt").count() == 1
    r = client.patch(f"/api/functions/{chat['id']}", json={"takes_prompt": False})
    assert r.json()["takes_prompt"] is False
    db.expire_all()
    assert db.get(CatalogFunction, chat["id"]).takes_prompt_by is None
    assert db.query(AuditLog).filter(AuditLog.action == "function.takes_prompt").count() == 2
    # The list of the catalog says it as well.
    client.patch(f"/api/functions/{chat['id']}", json={"takes_prompt": True})
    listed = client.get(f"/api/specs/{chat['spec_document_id']}").json()["functions"]
    assert {f["path"]: f["takes_prompt"] for f in listed} == {
        "/api/chat": True,
        "/api/xml": False,
        "/api/import": False,
        "/api/items/{id}": False,
    }


def test_a_delete_cannot_be_marked_and_a_token_cannot_say_it(
    client, make_user, login, make_target, db
) -> None:
    from tests.test_api_tokens import _bearer, _create

    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    fns = _functions(client, target)
    removes = fns[("DELETE", "/api/items/{id}")]
    r = client.patch(f"/api/functions/{removes['id']}", json={"takes_prompt": True})
    assert r.status_code == 422 and "takes a prompt" in r.json()["detail"]
    chat = fns[("POST", "/api/chat")]
    ci = _bearer(_create(client)["token"])
    r = ci.patch(f"/api/functions/{chat['id']}", json={"takes_prompt": True})
    assert r.status_code == 403 and "API tokens cannot approve or grant" in r.json()["detail"]
    assert db.get(CatalogFunction, chat["id"]).takes_prompt is False


def test_a_client_viewer_of_another_organization_cannot_mark_it(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    chat = _functions(client, target)[("POST", "/api/chat")]
    outsider = login(make_user(Role.CLIENT_VIEWER, email="cv@example.test"))
    r = outsider.patch(f"/api/functions/{chat['id']}", json={"takes_prompt": True})
    assert r.status_code in (403, 404)
    assert db.get(CatalogFunction, chat["id"]).takes_prompt is False


# ── what the catalog keeps of a body, and what a plan carries ────────────────


def test_a_body_stated_as_xml_keeps_its_media_type() -> None:
    parsed = {(f.method, f.path): f for f in parsers.parse_openapi(json.loads(_SPEC))}
    assert parsed[("POST", "/api/xml")].params == [
        {"name": "body", "in": "body", "required": True, "media": "application/xml"}
    ]
    # A body with stated fields is its fields, as before.
    assert all("media" not in p for p in parsed[("POST", "/api/chat")].params)
    # Swagger 2: a body that is taken as XML and as nothing else.
    swagger = {
        "swagger": "2.0",
        "info": {"title": "t", "version": "1"},
        "consumes": ["text/xml"],
        "paths": {
            "/orders": {
                "post": {
                    "parameters": [{"name": "order", "in": "body", "schema": {"type": "object"}}]
                }
            }
        },
    }
    [order] = parsers.parse_openapi(swagger)
    assert order.params == [{"name": "body", "in": "body", "required": True, "media": "text/xml"}]
    # What is not a media type of a document is not kept as one.
    assert parsers._fit_params([{"name": "body", "in": "body", "media": "image/png"}]) == [
        {"name": "body", "in": "body", "required": False}
    ]


def _scoped(db, client, target, *, marked: bool = True) -> list[dict]:
    fns = _functions(client, target)
    rows = db.scalars(select(CatalogFunction).where(CatalogFunction.target_id == target.id)).all()
    for row in rows:
        row.status = CatalogFunctionStatus.APPROVED
        row.takes_prompt = marked and (row.method, row.path) == ("POST", "/api/chat")
    db.commit()
    return focus_scope_endpoints(db, target, [f["id"] for f in fns.values()])


def test_the_plan_carries_what_was_marked_and_says_what_will_be_sent(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    scoped = _scoped(db, client, target)
    by_path = {e["path"]: e for e in scoped}
    assert by_path["/api/chat"]["takes_prompt"] == ["POST"]
    assert by_path["/api/xml"]["media"] == {"POST": "application/xml"}
    assert "takes_prompt" not in by_path["/api/import"] and "media" not in by_path["/api/chat"]
    functions = {(f.method, f.path): f for f in api_attacks.functions_of(scoped)}
    assert functions[("POST", "/api/chat")].takes_prompt
    assert functions[("POST", "/api/xml")].media == "application/xml"
    assert not functions[("DELETE", "/api/items/{id}")].takes_prompt

    quiet = build_plan(ScanProfile.FOCUS, ScanIntensity.ACTIVE, target, scoped_endpoints=scoped)
    loud = build_plan(
        ScanProfile.FOCUS, ScanIntensity.ACTIVE, target, scoped_endpoints=scoped, destructive=True
    )
    said = "\n".join(loud.notes)
    assert "Injection probes, with both keys" in said and "EACH REQUEST DOES WHAT" in said
    assert "marked as taking a prompt (POST /api/chat" in said
    assert "is not sent: no listener is configured" in said
    # Without both keys nothing of it is planned, said or counted.
    assert "with both keys" not in "\n".join(quiet.notes)
    assert "taking a prompt" not in "\n".join(quiet.notes)
    bound = write_tactics.request_bound(functions=2)
    assert f"At most {bound:,} request(s)" in said
    assert loud.estimated_requests - quiet.estimated_requests >= bound
    # Both plans say what a read-only scan measures. A Focus scan stays on its
    # functions: the GraphQL check, which looks for an endpoint on the host,
    # is not in it (checks.FOCUS_LEAVES_OUT), and neither is its note.
    for plan in (quiet, loud):
        assert any(note.startswith("Page sizes: ") for note in plan.notes)
        assert not any(note.startswith("GraphQL limits: ") for note in plan.notes)
    # A plan that holds both keys for something else attacks nothing more.
    spared = build_plan(
        ScanProfile.FOCUS,
        ScanIntensity.ACTIVE,
        target,
        scoped_endpoints=scoped,
        destructive=True,
        attack_classes=False,
    )
    assert "Injection probes, with both keys" not in "\n".join(spared.notes)
    with_listener = build_plan(
        ScanProfile.FOCUS,
        ScanIntensity.ACTIVE,
        target,
        scoped_endpoints=scoped,
        destructive=True,
        oob_available=True,
    )
    assert "once with one that names the callback listener" in "\n".join(with_listener.notes)


def test_a_deployment_that_leaves_every_attack_class_out_is_sent_none_of_it(
    client, make_user, login, make_target, db, monkeypatch
) -> None:
    """What a deployment's Rules of Engagement leave out is not sent another
    way: with every attack class registered as one that sends nothing, a
    plan with both keys plans, says and counts none of these tactics."""
    from app.scanning import destructive

    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    scoped = _scoped(db, client, target)
    quiet = build_plan(ScanProfile.FOCUS, ScanIntensity.ACTIVE, target, scoped_endpoints=scoped)
    for attack in DestructiveClass:
        monkeypatch.setitem(destructive.DESTRUCTIVE_CHECKS, attack, destructive.not_implemented)
    left_out = build_plan(
        ScanProfile.FOCUS, ScanIntensity.ACTIVE, target, scoped_endpoints=scoped, destructive=True
    )
    said = "\n".join(left_out.notes)
    assert "not implemented in this build" in said  # authorized, and said to send nothing
    assert "Injection probes, with both keys" not in said and "taking a prompt" not in said
    assert left_out.estimated_requests == quiet.estimated_requests
    assert not write_tactics.planned([TestClass.INJECTION_PROBES], left_out.destructive_classes)


def test_a_plan_with_these_tactics_goes_stale_when_the_attack_values_change(
    client, make_user, login, make_target, db
) -> None:
    from app.models import ScanAttackValue

    target = make_target(ready=True)
    lead = make_user(Role.LEAD)
    classes = [TestClass.INJECTION_PROBES.value]
    before = plan_basis.fingerprint(db, target, classes)
    db.add(
        ScanAttackValue(
            created_by=lead.id,
            tactic="traversal.file",
            text="../" * 4 + "etc/passwd",
            pair="",
            context="",
            database="",
            system="unix",
            enabled=True,
        )
    )
    db.commit()
    after = plan_basis.fingerprint(db, target, classes)
    assert plan_basis.changed_parts(before, after) == ["attack_values"]


def test_a_later_scan_that_only_read_did_not_look_again_at_what_a_write_found() -> None:
    """A finding in a body was found by a request that changes something. A
    later scan that ran the injection probes without both keys asked nothing
    of that body: the finding is not checked by it — never "no longer
    observed"."""
    from types import SimpleNamespace as NS

    from app.enums import Severity
    from app.findings_scope import could_reobserve

    def scan(entry: dict, scoped: list | None = None):
        return NS(
            test_classes=["injection_probes"],
            engines={"injection_probes": {"available": True, "complete": True, **entry}},
            severity_floor=Severity.INFO,
            plan={"scoped_endpoints": scoped or []},
            target=NS(base_url="http://t.example"),
            destructive=False,
        )

    def finding(endpoint: str, param: str):
        return NS(
            test_class="injection_probes", severity=Severity.HIGH, endpoint=endpoint, param=param
        )

    in_body = finding("/", "body (form field)")
    whole = finding("/api/xml", "XML body")
    prompt = finding("/api/chat", "message (prompt)")
    read_only = scan({})
    assert not any(could_reobserve(read_only, f) for f in (in_body, whole, prompt))
    wrote = scan(
        {"written": [["/", "body (form field)"], ["/api/xml", "XML body"], ["/api/other", "x"]]}
    )
    assert could_reobserve(wrote, in_body) and could_reobserve(wrote, whole)
    assert not could_reobserve(wrote, prompt)  # that run did not get to it
    # What the read-only probes of the same check ask stays theirs to see again:
    # a parameter of a page, and the body of a function marked as only reading.
    assert could_reobserve(read_only, finding("/", "limit"))
    marked = scan({}, [{"path": "/api/search", "methods": ["POST"], "reads_only": ["POST"]}])
    assert could_reobserve(marked, finding("/api/search", "q (JSON field)"))
    assert not could_reobserve(read_only, finding("/api/search", "q (JSON field)"))


# ── a whole scan ─────────────────────────────────────────────────────────────


def _both_keys(db, target) -> None:
    project = target.project
    project.allow_destructive = True
    project.destructive_authorized_at = datetime.now(UTC)
    db.commit()


def _findings(db, target) -> dict[tuple[str, str], Finding]:
    rows = db.query(Finding).filter(Finding.target_id == target.id).all()
    return {(f.cwe, f.endpoint): f for f in rows}


def test_a_scan_with_both_keys_asks_the_functions_and_a_read_only_one_does_not(
    client, make_user, login, make_project, db
) -> None:
    with serving() as app:
        target = _ready_scannable_target(db, make_project, app.port)
        login(make_user(Role.LEAD))
        scoped = _scoped(db, client, target)
        cfg = scan_settings.ScanSettings(rate_active=50)
        only = [TestClass.INJECTION_PROBES]

        # Without both keys: the read-only probes, and not one request with a body.
        plan = build_plan(
            ScanProfile.FOCUS, ScanIntensity.ACTIVE, target, scoped, settings=cfg, only_checks=only
        )
        scan = _approved_scan(db, target, plan)
        runner.execute(db, scan, detach=False)
        assert scan.status == ScanStatus.COMPLETED, scan.error
        methods = {r.method for r in db.query(ScanRequest).filter(ScanRequest.scan_id == scan.id)}
        assert methods <= {"GET", "HEAD", "OPTIONS"} and app.bodies == []
        assert not [k for k in _findings(db, target) if k[0] in ("CWE-1427", "CWE-611")]

        _both_keys(db, target)
        plan = build_plan(
            ScanProfile.FOCUS,
            ScanIntensity.ACTIVE,
            target,
            scoped,
            destructive=True,
            settings=cfg,
            only_checks=only,
            attack_only=[DestructiveClass.API_INPUT_VALIDATION],
        )
        scan = _approved_scan(db, target, plan)
        scan.destructive = True
        db.commit()
        runner.execute(db, scan, detach=False)
        assert scan.status == ScanStatus.COMPLETED, scan.error
        found = _findings(db, target)
        prompt = found[("CWE-1427", "/api/chat")]
        assert prompt.param == "message (prompt)" and prompt.test_class == "injection_probes"
        assert prompt.catalog_function_id is not None  # traced to the function a person marked
        assert found[("CWE-611", "/api/xml")].param == "XML body"
        assert found[("CWE-1336", "/api/import")].param == "title (JSON field)"
        assert found[("CWE-22", "/api/import")].param == "source.file (JSON field)"
        # Every request of it is in the scan's log, under the check it belongs to.
        sent = db.query(ScanRequest).filter(
            ScanRequest.scan_id == scan.id,
            ScanRequest.method == "POST",
            ScanRequest.check == "injection_probes",
        )
        assert sent.count() >= 4 + 2 + 2
        assert sent.count() <= write_tactics.request_bound(functions=2)
        # What the tactics say beside their findings is in the stage's detail.
        # — beside what it could not ask as this deployment is set up.
        stage = next(s for s in scan.timeline if s["key"] == "injection_probes")
        assert "was written to" in stage["detail"]
        assert "no callback address is configured" in stage["detail"]
        # …and the check's coverage names the places that were written to:
        # what "a later run asked about this again" is read from.
        written = scan.engines["injection_probes"]["written"]
        assert ["/api/chat", "message (prompt)"] in written
        assert ["/api/xml", "XML body"] in written
        assert ["/api/import", "source.file (JSON field)"] in written
        assert ["/api/import", "JSON body"] in written


def test_a_scan_with_both_keys_writes_into_the_forms_of_a_page(db, make_project) -> None:
    with serving() as app:
        target = _ready_scannable_target(db, make_project, app.port)
        _both_keys(db, target)
        plan = build_plan(
            ScanProfile.FULL,
            ScanIntensity.ACTIVE,
            target,
            destructive=True,
            settings=scan_settings.ScanSettings(rate_active=50),
            only_checks=[TestClass.INJECTION_PROBES],
            attack_only=[DestructiveClass.FILE_UPLOAD_ABUSE],
        )
        scan = _approved_scan(db, target, plan)
        scan.destructive = True
        db.commit()
        runner.execute(db, scan, detach=False)
        assert scan.status == ScanStatus.COMPLETED, scan.error
        found = _findings(db, target)
        assert found[("CWE-1336", "/comment")].param == "body (form field)"
        assert found[("CWE-22", "/attach")].param == "file (form field)"
        assert ("CWE-1336", "/safe-comment") not in found
        assert ("CWE-22", "/safe-attach") not in found
        # The form named for deleting was never sent.
        assert not [path for path, _body in app.bodies if path == "/notes/delete"]
        # The ledger says of each place how it ended.
        families = scan.ledger["families"]["injection_probes"]
        assert families.get("finding", 0) >= 2 and families.get("clean", 0) >= 1
