"""The rules a design document states, asked of a target and kept in a ledger.

Against ``objects_api.py``: notes are served to anyone signed in (the
weakness), orders to their owner only (the twin that is sound)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from app.design import items as design_items
from app.design import rules as design_rules
from app.enums import (
    CatalogFunctionStatus,
    Confidence,
    ScanEngine,
    ScanStatus,
    Severity,
    SpecFormat,
)
from app.models import CatalogFunction, DesignItem, Finding, Scan, SpecDocument
from app.rbac import Role
from app.scanning import design_checks
from app.scanning.api_attacks import functions_of
from tests.objects_api import scoped, serving
from tests.test_api_objects import _run


@pytest.fixture
def api():
    with serving() as served:
        yield served


def _rule(number: int, kind: str, rule: str, path: str, account: str = "", **more) -> dict:
    return {
        "id": f"rule-{number}",
        "number": number,
        "kind": kind,
        "rule": rule,
        "statement": more.pop("statement", "A rule of the design."),
        "quote": more.pop("quote", "Only administrators read every note."),
        "section": "3. Notes",
        "page": 4,
        "role": more.pop("role", "Administrator"),
        "account": account,
        "functions": [{"method": "GET", "path": path, "function_id": ""}],
        **more,
    }


# ── asked of the target ──────────────────────────────────────────────────────


def test_a_permission_that_is_not_held_is_a_finding_that_quotes_the_rule(api) -> None:
    client, accounts = _run(api, "alice", "bob", "root")
    verdicts: dict = {}
    rules = [
        # Every note is listed to anyone signed in: the rule is broken.
        _rule(1, "permission", "only", "/notes", account="root"),
        # Orders list the caller's own: what alice is shown, bob is not.
        _rule(2, "permission", "only", "/orders", account="primary"),
    ]
    found = list(design_checks.check(client, api.url, rules, accounts, verdicts=verdicts))
    assert len(found) == 1
    finding = found[0]
    assert finding.endpoint == "/notes" and finding.severity == Severity.HIGH
    assert finding.confidence == Confidence.HIGH and finding.test_class == "access_matrix"
    assert 'Design rule 1: "Only administrators read every note." (3. Notes, page 4)' in (
        finding.evidence
    )
    assert "as 'primary'" in finding.evidence and "root" in finding.evidence
    assert verdicts["rule-1"]["verdict"] == "broken"
    assert verdicts["rule-2"]["verdict"] == "held"
    # Nothing was changed: every request was a GET.
    assert {method for method, _path, _who in api.received} <= {"GET", "POST"}
    assert all(path == "/login" for method, path, _ in api.received if method == "POST")


def test_a_rule_whose_account_is_not_in_the_run_is_not_tested_and_says_so(api) -> None:
    client, accounts = _run(api, "alice")
    verdicts: dict = {}
    rules = [
        _rule(1, "permission", "only", "/notes", account="root"),
        _rule(2, "permission", "only", "/notes", account=""),
        _rule(3, "permission", "only", "/nowhere", account="primary"),
        _rule(4, "input_rule", "min", "/notes"),  # not this check's to judge
    ]
    assert list(design_checks.check(client, api.url, rules, accounts, verdicts=verdicts)) == []
    assert verdicts["rule-1"]["verdict"] == "not_tested"
    assert "carries no session" in verdicts["rule-1"]["why"]
    assert verdicts["rule-2"]["verdict"] == "not_tested"
    assert "was not served" in verdicts["rule-3"]["why"]
    assert "rule-4" not in verdicts


def test_someone_who_may_not_is_asked_as_themselves(api) -> None:
    client, accounts = _run(api, "alice", "bob")
    verdicts: dict = {}
    rules = [
        _rule(1, "permission", "deny", "/notes", account="bob", role="Customer"),
        _rule(2, "permission", "deny", "/orders", account="bob", role="Customer"),
    ]
    found = list(design_checks.check(client, api.url, rules, accounts, verdicts=verdicts))
    assert [f.endpoint for f in found] == ["/notes"]
    assert (verdicts["rule-1"]["verdict"], verdicts["rule-2"]["verdict"]) == ("broken", "held")


def test_an_ownership_rule_reads_an_object_of_one_account_as_another(api) -> None:
    client, accounts = _run(api, "alice", "bob")
    functions = functions_of(scoped("notes", "orders"))
    verdicts: dict = {}
    rules = [
        _rule(
            1,
            "ownership",
            "own",
            "/notes/{id}",
            account="primary",
            quote="A user reads only their own notes.",
            role="User",
        ),
        _rule(2, "ownership", "own", "/orders/{id}", account="primary", role="User"),
        _rule(3, "ownership", "own", "/notes", account="primary", role="User"),
    ]
    found = list(
        design_checks.check(client, api.url, rules, accounts, functions, verdicts=verdicts)
    )
    assert len(found) == 1 and found[0].endpoint == "/notes/{id}"
    assert found[0].evidence.startswith('Design rule 1: "A user reads only their own notes."')
    assert verdicts["rule-1"]["verdict"] == "broken"
    assert verdicts["rule-2"]["verdict"] == "held"
    assert "names no object" in verdicts["rule-3"]["why"]
    assert design_checks.request_bound(rules, 2) > 0


def test_a_function_that_writes_is_left_for_both_keys(api) -> None:
    client, accounts = _run(api, "alice", "root")
    verdicts: dict = {}
    rule = _rule(1, "permission", "only", "/notes", account="root")
    rule["functions"] = [{"method": "POST", "path": "/notes", "function_id": ""}]
    before = len(api.received)
    assert list(design_checks.check(client, api.url, [rule], accounts, verdicts=verdicts)) == []
    assert "needs both keys" in verdicts["rule-1"]["why"]
    assert len(api.received) == before


# ── the rules of a target, and their ledger ──────────────────────────────────


def _item(db, target, number, kind, statement, status="approved", **attributes) -> DesignItem:
    links = attributes.pop("links", {})
    item = DesignItem(
        project_id=target.project_id,
        target_id=target.id,
        number=number,
        kind=kind,
        statement=statement,
        quote=statement,
        section_title="3. Rules",
        page=2,
        attributes=attributes,
        links=links,
        status=status,
        source="person",
    )
    db.add(item)
    db.flush()
    return item


def test_only_approved_rules_are_resolved_and_an_account_a_person_confirmed(
    make_user, make_target, db
) -> None:
    target = make_target(ready=True)
    user = make_user(Role.LEAD)
    spec = SpecDocument(
        project_id=target.project_id,
        target_id=target.id,
        filename="api.yaml",
        source_format=SpecFormat.OPENAPI,
        data=b"",
        uploaded_by=user.id,
    )
    db.add(spec)
    db.flush()
    report = CatalogFunction(
        spec_document_id=spec.id,
        project_id=target.project_id,
        target_id=target.id,
        name="Daily report",
        method="GET",
        path="/desk/report",
        status=CatalogFunctionStatus.APPROVED,
    )
    db.add(report)
    db.flush()
    _item(db, target, 1, "role", "Desk staff", role="Desk staff",
          links={"account": "desk", "account_confirmed": True})  # fmt: skip
    _item(db, target, 2, "role", "Customers", role="Customer", links={"account": "cust"})
    _item(db, target, 3, "permission", "Only desk staff open the report.", role="Desk staff",
          rule="only", links={"function_ids": [str(report.id)]})  # fmt: skip
    _item(db, target, 4, "ownership", "A customer sees only their own parcels.",
          role="Customers", rule="own", path="/parcels/{id}", method="GET")  # fmt: skip
    _item(db, target, 5, "input_rule", "Tier is set by the desk.", field="tier",
          rule="set_only_by", value="Desk staff")  # fmt: skip
    _item(db, target, 6, "limit", "A coupon is used once.", status="pending", rule="once")
    _item(db, target, 7, "flow", "A parcel is paid before it is handed over.", rule="before")
    _item(db, target, 8, "technology", "Sessions are JWT.", value="JWT")
    db.commit()

    rules = {r.number: r for r in design_rules.approved(db, target.id)}
    assert set(rules) == {3, 4, 5, 7}  # approved, and a kind that states a rule
    assert rules[3].account == "desk" and rules[3].functions == [
        {"method": "GET", "path": "/desk/report", "function_id": str(report.id)}
    ]
    # An account that was only suggested is not relied on.
    assert rules[4].account == "" and rules[4].functions[0]["path"] == "/parcels/{id}"
    assert rules[5].role == "Desk staff" and rules[5].account == "desk"
    assert [r["number"] for r in design_rules.for_run(db, target.id)] == [3, 4, 5, 7]

    # No scan yet: each rule says why it is not tested.
    ledger = design_rules.ledger(db, target.id)
    by_number = {r["number"]: r for r in ledger["rules"]}
    assert (ledger["total"], ledger["tested"]) == (4, 0)
    assert by_number[3]["verdict"] == "not_tested" and "no scan" in by_number[3]["why"]
    assert "no account stands for its role: Customers" in by_number[4]["why"]
    assert "no function it is about is known" in by_number[5]["why"]
    assert by_number[7]["verdict"] == "for_person"

    # A scan said something of two of them; a finding of the class that
    # tests input rules stands at the third's function.
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=user.id,
        status=ScanStatus.COMPLETED,
        plan={"test_classes": ["access_matrix"]},
        engines={},
        rules={
            rules[3].id: {"verdict": "held", "why": "refused to 2 other asker(s)"},
            rules[4].id: {"verdict": "nonsense"},
        },
        finished_at=datetime.now(UTC),
    )
    db.add(scan)
    db.flush()
    later = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=user.id,
        status=ScanStatus.COMPLETED,
        plan={"test_classes": []},
        engines={},
        rules={rules[3].id: {"verdict": "not_tested", "why": "no session"}},
        finished_at=datetime.now(UTC),
    )
    db.add(later)
    tier = db.get(DesignItem, rules[5].id)
    tier.attributes = {**tier.attributes, "path": "/register", "method": "POST"}
    db.add(
        Finding(
            project_id=target.project_id,
            target_id=target.id,
            fingerprint="fp-tier",
            title="A property the function does not offer is taken",
            description="x",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            engine=ScanEngine.BASELINE,
            endpoint="/register",
            param="tier",
            test_class="api_access_control",
            last_scan_id=scan.id,
        )
    )
    db.commit()
    ledger = design_rules.ledger(db, target.id)
    by_number = {r["number"]: r for r in ledger["rules"]}
    # Held in one round stands over "not tested" in a later one.
    assert by_number[3]["verdict"] == "held" and "refused" in by_number[3]["why"]
    assert by_number[5]["verdict"] == "broken" and len(by_number[5]["finding_ids"]) == 1
    assert ledger["counts"] == {
        "broken": 1, "held": 1, "partly": 0, "not_tested": 1, "for_person": 1,
    }  # fmt: skip
    assert ledger["tested"] == 2


def test_the_ledger_is_served_for_a_target(make_user, login, make_target, db) -> None:
    target = make_target(ready=True)
    c = login(make_user(Role.TESTER))
    _item(db, target, 1, "limit", "A coupon is used once.", rule="once", path="/coupon")
    db.commit()
    out = c.get(f"/api/targets/{target.id}/design/rules")
    assert out.status_code == 200, out.text
    body = out.json()
    assert body["total"] == 1 and body["rules"][0]["verdict"] == "not_tested"
    assert design_items.LIMIT in design_items.RULE_KINDS


# ── the catalog, and the design beside what was seen ─────────────────────────


def _catalog(db, target, user, *functions) -> dict:
    spec = SpecDocument(
        project_id=target.project_id,
        target_id=target.id,
        filename="api.yaml",
        source_format=SpecFormat.OPENAPI,
        data=b"",
        uploaded_by=user.id,
    )
    db.add(spec)
    db.flush()
    out = {}
    for method, path, params in functions:
        fn = CatalogFunction(
            spec_document_id=spec.id,
            project_id=target.project_id,
            target_id=target.id,
            name=f"{method} {path}",
            method=method,
            path=path,
            params=params,
            status=CatalogFunctionStatus.APPROVED,
        )
        db.add(fn)
        out[(method, path)] = fn
    db.flush()
    return out


def test_the_design_fills_in_the_catalog_and_overwrites_nothing(
    make_user, login, make_target, db
) -> None:
    from app.design import catalog as design_catalog
    from app.enums import DataSensitivity

    target = make_target(ready=True)
    user = make_user(Role.LEAD)
    fns = _catalog(
        db,
        target,
        user,
        ("GET", "/desk/report", []),
        ("GET", "/parcels/{id}", []),
        (
            "POST",
            "/parcels",
            [
                {"name": "declared_value", "in": "body", "type": "number", "max": 5000},
                {"name": "weight", "in": "body", "type": "number", "min": 1},
            ],
        ),
    )
    report, parcel, create = (
        fns[("GET", "/desk/report")],
        fns[("GET", "/parcels/{id}")],
        fns[("POST", "/parcels")],
    )
    _item(db, target, 1, "permission", "Only desk staff open the report.", role="Desk staff",
          rule="only", links={"function_ids": [str(report.id)]})  # fmt: skip
    _item(db, target, 2, "ownership", "A customer sees only their own parcels.",
          role="Customer", rule="own", links={"function_ids": [str(parcel.id)]})  # fmt: skip
    _item(db, target, 3, "input_rule", "The declared value is 0 or more.",
          field="declared_value", rule="min", value="0",
          links={"function_ids": [str(create.id)]})  # fmt: skip
    _item(db, target, 4, "input_rule", "The weight is at least 5.", field="weight", rule="min",
          value="5", links={"function_ids": [str(create.id)]})  # fmt: skip
    _item(db, target, 5, "input_rule", "A note is 200 characters at most.", field="note",
          rule="length_max", value="200", links={"function_ids": [str(create.id)]})  # fmt: skip
    _item(db, target, 6, "function", "Customers track a parcel.", method="GET", path="/track")
    _item(db, target, 7, "function", "The report again.", method="GET", path="/desk/report/")
    _item(db, target, 8, "function", "Not approved.", status="pending", method="GET", path="/x")
    db.commit()

    wanted = design_catalog.proposal(db, target.id)
    by_path = {c["path"]: c for c in wanted["functions"]}
    assert by_path["/desk/report"]["role"] == "Desk staff"
    assert by_path["/parcels/{id}"]["sensitivity"] == "confidential"
    fields = {f["name"]: f for f in by_path["/parcels"]["fields"]}
    assert fields["declared_value"]["sets"] == {"min": 0} and not fields["declared_value"]["new"]
    assert "weight" not in fields  # the specification states its minimum already
    assert fields["note"] == {
        "name": "note", "new": True, "sets": {"max_length": 200, "type": "string"}, "rule": 5,
    }  # fmt: skip
    assert [n["path"] for n in wanted["new"]] == ["/track"]

    c = login(user)
    out = c.post(f"/api/targets/{target.id}/design/catalog")
    assert out.status_code == 200, out.text
    assert (out.json()["functions_changed"], out.json()["functions_added"]) == (3, 1)
    db.expire_all()
    assert db.get(CatalogFunction, report.id).role_required == "Desk staff"
    assert "Design rule 1: Only desk staff open the report." in (
        db.get(CatalogFunction, report.id).business_rules
    )
    assert db.get(CatalogFunction, parcel.id).data_sensitivity == DataSensitivity.CONFIDENTIAL
    params = {p["name"]: p for p in db.get(CatalogFunction, create.id).params}
    assert params["declared_value"] == {
        "name": "declared_value", "in": "body", "type": "number", "max": 5000, "min": 0,
    }  # fmt: skip
    assert params["weight"]["min"] == 1 and params["note"]["max_length"] == 200
    added = db.query(CatalogFunction).filter(CatalogFunction.path == "/track").one()
    assert added.status == CatalogFunctionStatus.PENDING  # a person approves it
    # Done once: nothing is left to fill in, and nothing is written twice.
    again = c.post(f"/api/targets/{target.id}/design/catalog").json()
    assert (again["functions_changed"], again["functions_added"]) == (0, 0)
    assert db.get(CatalogFunction, report.id).business_rules.count("Design rule 1") == 1


def test_the_design_is_set_beside_what_was_seen(make_user, login, make_target, db) -> None:
    target = make_target(ready=True)
    user = make_user(Role.LEAD)
    fns = _catalog(db, target, user, ("GET", "/desk/report", []), ("GET", "/debug/dump", []))
    _item(db, target, 1, "role", "Desk staff", role="Desk staff")
    _item(db, target, 2, "role", "Customer", role="Customers",
          links={"account": "cust", "account_confirmed": True})  # fmt: skip
    _item(db, target, 3, "permission", "Only desk staff open the report.", role="Desk staff",
          rule="only",
          links={"function_ids": [str(fns[("GET", "/desk/report")].id)]})  # fmt: skip
    _item(db, target, 4, "function", "An export for auditors.", method="GET", path="/export")
    _item(db, target, 5, "function", "Tracking.", method="GET", path="/track/{code}")
    db.add(
        Scan(
            project_id=target.project_id,
            target_id=target.id,
            requested_by=user.id,
            status=ScanStatus.COMPLETED,
            plan={},
            engines={"crawl": {"pages": ["/", "/track/AB12", "/internal/metrics"]}},
            places={"places": [{"path": "/search", "name": "q", "kind": "query"}]},
            finished_at=datetime.now(UTC),
        )
    )
    db.commit()
    c = login(user)
    out = c.get(f"/api/targets/{target.id}/design/compare")
    assert out.status_code == 200, out.text
    body = out.json()
    # Written in the design; neither in the catalog nor come across.
    assert [e["path"] for e in body["never_seen"]] == ["/export"]
    # Come across or in the catalog; in no item of the design.
    assert {e["path"] for e in body["undocumented"]} == {
        "/debug/dump", "/internal/metrics", "/search",
    }  # fmt: skip
    # A role with no account, and the rule that waits for one.
    assert body["roles_without_account"] == [
        {"item_id": body["roles_without_account"][0]["item_id"], "role": "Desk staff",
         "suggested": "", "rules": [3]}
    ]  # fmt: skip
    assert body["scanned"] is True


def test_a_place_a_rule_names_is_tried_first() -> None:
    from app.scanning import ranking

    rules = [{"functions": [{"method": "GET", "path": "/parcels/{id}"}], "field": "declared_value"}]
    hints = ranking.Hints.of(None, rules)
    places = [
        {"name": "q", "path": "/search", "kind": "query"},
        {"name": "id", "path": "https://target.example/parcels/17?x=1", "kind": "path"},
        {"name": "declaredValue", "path": "/new", "kind": "body"},
    ]
    assert [p["name"] for p in ranking.ordered("x", places, hints)] == ["id", "declaredValue", "q"]
    # With no rule, the order is as it was.
    assert [p["name"] for p in ranking.ordered("x", places)] == ["q", "id", "declaredValue"]
    assert ranking.Hints.of(None).named_by_design(places[1]) is False


def test_a_function_kept_for_a_role_nobody_here_has_must_refuse_everybody(api) -> None:
    """A person said no account of the role was given: every account of the
    run is then one that may not."""
    client, accounts = _run(api, "alice", "bob")
    verdicts: dict = {}
    rules = [
        _rule(1, "permission", "only", "/notes", account="none"),
        # Asked of an address that refuses whoever asks.
        _rule(2, "permission", "only", "/nothing-here", account="none"),
    ]
    found = list(design_checks.check(client, api.url, rules, accounts, verdicts=verdicts))
    assert len(found) == 1 and found[0].confidence == Confidence.MEDIUM
    assert "No account of that role was given" in found[0].description
    assert "as 'primary'" in found[0].evidence
    assert (verdicts["rule-1"]["verdict"], verdicts["rule-2"]["verdict"]) == ("broken", "held")
