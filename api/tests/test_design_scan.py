"""A design document, from upload to a scan that asks its rules.

Against ``objects_api.py``: its notes are served to anyone signed in, its
orders to their owner only. A person pastes the application's design,
approves what was read, names the account of each role — and a scan without
the destructive authorization then asks the rules, says so in its plan
first, files what is not held with the rule's own sentence, and leaves a
ledger of how each rule stood."""

from __future__ import annotations

from app.design import reader
from app.rbac import Role
from tests.objects_api import PASSWORDS, Api, openapi_document, serving
from tests.test_api_objects import RANK
from tests.test_destructive import _destructive_target, _wait

DESIGN = """# Notes and orders — design

## 1. Roles

There are two roles: a user, and an administrator who looks after the service.
Users register themselves and sign in with a name and a password. An administrator
is appointed by the operator of the service and is never registered from outside.

## 2. Notes

A note belongs to the user who wrote it and holds a title and a text of their own.
A user reads only their own notes at GET /notes/{id}.
Only administrators read every note at GET /notes.

## 3. Orders

An order belongs to the user who placed it, and it is never shown to another user.
A user reads only their own orders at GET /orders/{id}.
"""


def _login_of(api: Api, name: str) -> dict:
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


def test_a_scan_asks_the_rules_of_a_design_a_person_approved(
    client, make_user, login, make_project, db
) -> None:
    with serving() as api:
        target = _destructive_target(db, make_project, api.port, granted=False)
        target.base_url = api.url
        target.hostname = "127.0.0.1"
        db.commit()
        login(make_user(Role.LEAD))
        base = f"/api/targets/{target.id}"

        # The catalog, and two accounts of the same rank.
        spec = client.post(
            f"{base}/specs/text",
            json={"filename": "objects.openapi.json", "content": openapi_document()},
        ).json()
        ids = [f["id"] for f in spec["functions"]]
        assert client.post(f"/api/specs/{spec['id']}/approve", json={}).status_code == 200
        assert client.put(f"{base}/auth", json=_login_of(api, "alice")).status_code == 200
        made = client.post(f"{base}/identities", json={"label": "bob", "rank": RANK["bob"]})
        assert made.status_code == 201, made.text
        assert (
            client.put(
                f"{base}/identities/{made.json()['id']}", json=_login_of(api, "bob")
            ).status_code
            == 200
        )

        # The design, read by the built-in reader: no model is configured.
        doc = client.post(f"{base}/design/text", json={"filename": "design.md", "text": DESIGN})
        assert doc.status_code == 201, doc.text
        reader.wait_idle()
        read = client.get(f"/api/design/{doc.json()['id']}").json()
        assert (read["read_state"], read["reader"]) == ("read", "built-in")

        # A person's review: everything approved, and who is who. The run has
        # two users and no administrator, which is said.
        assert client.post(f"{base}/design/items/decide", json={"status": "approved"}).json()[
            "changed"
        ]
        roles = {
            i["attributes"]["role"].lower(): i
            for i in client.get(f"{base}/design/items", params={"kind": "role"}).json()
        }
        assert {"user", "administrators"} <= set(roles)
        for name, account in (("user", "primary"), ("administrators", "none")):
            out = client.patch(f"/api/design/items/{roles[name]['id']}", json={"account": account})
            assert out.status_code == 200, out.text

        before = client.get(f"{base}/design/rules").json()
        assert before["tested"] == 0 and before["total"] >= 3

        # The plan says the rules will be asked, before anything is sent.
        body = {
            "profile": "focus",
            "intensity": "active",
            "function_ids": ids,
            "rate_per_second": 50,
        }
        r = client.post(f"{base}/scans", json=body)
        assert r.status_code == 201, r.text
        scan = r.json()
        notes = "\n".join(scan["plan"]["notes"])
        assert "rule(s) of the target's design about who may reach what are asked" in notes
        asked_before = len(api.received)

        assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
        done = _wait(client, scan["id"], 120)
        assert done["status"] == "completed", done

        # What is not held is a finding with the rule's own sentence.
        findings = client.get(f"/api/findings?target_id={target.id}").json()
        findings = findings["items"] if isinstance(findings, dict) else findings
        by_rule = [client.get(f"/api/findings/{f['id']}").json() for f in findings]
        quoted = "\n".join(f.get("evidence") or "" for f in by_rule)
        assert "Design rule" in quoted
        assert '"Only administrators read every note at GET /notes."' in quoted
        assert '"A user reads only their own notes at GET /notes/{id}."' in quoted
        assert "their own orders" not in quoted  # the twin that is sound

        ledger = client.get(f"{base}/design/rules").json()
        verdict = {r["statement"]: r["verdict"] for r in ledger["rules"]}
        assert verdict["Only administrators read every note at GET /notes."] == "broken"
        assert verdict["A user reads only their own notes at GET /notes/{id}."] == "broken"
        assert verdict["A user reads only their own orders at GET /orders/{id}."] == "held"
        assert ledger["tested"] >= 3 and ledger["counts"]["broken"] >= 2

        # The coverage matrix reads the rules as a source of their own: the
        # run said of each which kind it is, and what it found quotes a rule.
        matrix = client.get(f"/api/targets/{target.id}/methodology").json()
        rows = {row["id"]: row for row in matrix["items"]}
        for case, kind in (("WSTG-IDNT-01", "permission"), ("WSTG-ATHZ-04", "ownership")):
            [design] = [s for s in rows[case]["sources"] if s["kind"] == "design"]
            assert (design["key"], design["state"]) == (kind, "ran"), case
            assert rows[case]["status"] == "finding", case

        # Without the destructive authorization nothing was changed: every
        # request of the scan was a GET, or a sign-in.
        sent = api.received[asked_before:]
        assert {method for method, _path, _who in sent} <= {"GET", "POST"}
        assert all(path == "/login" for method, path, _who in sent if method == "POST")
