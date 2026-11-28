"""The retest plan of a finding on a function of an API: a Focus plan of that
function, with the finding's class and nothing beside it
(app/scanning/retest_plans.py) — against the backend with the weaknesses and
its fixed twin (tests/api_attack_target.py, ``Api.fixed``)."""

import pytest
from sqlalchemy import select

from app import retests
from app.models import Finding
from app.rbac import Role
from app.scanning import attacks
from tests.api_attack_target import serving, token_for
from tests.test_destructive import _destructive_target
from tests.test_retest_plans import _finished, _settled


@pytest.fixture(autouse=True)
def _rounds_end():
    yield
    retests.wait_idle(20)


def _functions(client, target, named: list[dict]) -> list[dict]:
    """``named`` as approved functions of the target's catalog."""
    from app.apk import endpoints as apk_endpoints

    r = client.post(
        f"/api/targets/{target.id}/specs/text",
        json={
            "filename": "shop-endpoints.openapi.json",
            "content": apk_endpoints.openapi_document("Shop", "4.2", named).decode(),
        },
    )
    assert r.status_code == 201, r.text
    spec = r.json()
    ids = [f["id"] for f in spec["functions"]]
    r = client.post(f"/api/specs/{spec['id']}/approve", json={"approved_function_ids": ids})
    assert r.status_code == 200, r.text
    return spec["functions"]


def test_a_finding_on_a_function_is_retested_by_a_focus_plan_of_that_function(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    monkeypatch.setattr(attacks, "DELAY_SECONDS", 1)
    named = [
        {"path": "/api/items/{id}", "methods": ["GET"], "params": []},
        {"path": "/api/users/{id}", "methods": ["GET"], "params": []},
        {"path": "/api/search", "methods": ["GET"], "params": ["q"]},
    ]
    with serving() as api:
        target = _destructive_target(db, make_project, api.port, granted=True)
        c = login(make_user(Role.LEAD))
        functions = _functions(c, target, named)
        r = c.put(
            f"/api/targets/{target.id}/auth",
            json={
                "kind": "header",
                "header_name": "Authorization",
                "secret": f"Bearer {token_for(1)}",
            },
        )
        assert r.status_code == 200, r.text
        r = c.post(
            f"/api/targets/{target.id}/scans",
            json={
                "profile": "focus",
                "intensity": "active",
                "destructive": True,
                "checks": [],
                "function_ids": [f["id"] for f in functions],
                "rate_per_second": 50,
            },
        )
        assert r.status_code == 201, r.text
        assert c.post(f"/api/scans/{r.json()['id']}/approve", json={}).status_code == 200
        assert _finished(c, r.json()["id"])["status"] == "completed"
        db.expire_all()
        found = db.scalars(select(Finding).where(Finding.target_id == target.id)).all()
        by = {(f.test_class, f.endpoint): f for f in found}
        served = by[("api_access_control", "/api/users/{id}")]
        sqli = by[("active_sql_injection", "/api/items/{id}")]
        assert served.cwe == "CWE-639"

        for finding, cls in ((served, "api_access_control"), (sqli, "active_sql_injection")):
            assert c.get(f"/api/findings/{finding.id}/retest-options").json()["kind"] == "plan"
            sent = len(api.requests)
            r = c.post(f"/api/findings/{finding.id}/retest-plan", json={})
            assert r.status_code == 201, r.text
            planned = r.json()
            plan = planned["plan"]
            # A Focus plan of the finding's function, with its class alone.
            assert planned["profile"] == "focus" and plan["focus_only"] is True
            assert [e["path"] for e in plan["scoped_endpoints"]] == [finding.endpoint]
            assert plan["destructive_classes"] == [cls] and plan["test_classes"] == []
            assert plan["retest_of"]["aim"]["path"] == finding.endpoint
            assert len(api.requests) == sent
            assert c.post(f"/api/scans/{planned['id']}/approve", json={}).status_code == 200
            scan = _finished(c, planned["id"])
            assert scan["status"] == "completed", scan
            assert _settled(c, db, finding.id).outcome == "still_there"
            assert c.get(f"/api/findings/{finding.id}").json()["status"] == "reopened"
            # Nothing was asked of the other functions.
            prefix = finding.endpoint.split("{")[0]
            assert all(path.startswith(prefix) for _m, path in api.requests[sent:]), api.requests[
                sent:
            ]

        api.fixed = True
        for finding in (served, sqli):
            r = c.post(f"/api/findings/{finding.id}/retest-plan", json={})
            assert r.status_code == 201, r.text
            assert c.post(f"/api/scans/{r.json()['id']}/approve", json={}).status_code == 200
            assert _finished(c, r.json()["id"])["status"] == "completed"
            record = _settled(c, db, finding.id)
            assert record.outcome == "fixed", (finding.title, record.note)
            assert c.get(f"/api/findings/{finding.id}").json()["status"] == "closed"
