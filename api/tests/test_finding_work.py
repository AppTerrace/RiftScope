"""A finding a person works on (app/routers/finding_work.py): its text
changed with a record, what a person adds, a CVSS 3.1 rating, files attached,
and its removal — and what a report prints of all that."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import uuid
import zlib

import docx
import pytest
from sqlalchemy import select

from app import attachments, methodology
from app.enums import ProjectStatus
from app.models import AuditLog, Finding, FindingAttachment, Project, User
from app.rbac import Role
from app.reporting import docx_report
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from tests.test_api_tokens import _bearer, _create
from tests.test_suppressions import _finding, _other_org_target, _target

SECRET = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.4pcPyMD09olPSyXnrXCjTwXyr4BsezdI1AVTmud2fU4"


def _png(width: int = 2, height: int = 2) -> bytes:
    """A real picture, small: a report's Word renderer reads its size."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    rows = b"".join(b"\x00" + b"\x2a\x9d\x3c" * width for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )


def _manual(client, target, **body) -> dict:
    r = client.post(
        f"/api/targets/{target.id}/findings",
        json={"title": "Order of another customer can be read", "severity": "high", **body},
    )
    assert r.status_code == 201, r.text
    return r.json()


def _edits(db, finding_id) -> list[AuditLog]:
    return list(
        db.scalars(
            select(AuditLog)
            .where(AuditLog.entity_id == str(finding_id), AuditLog.action == "finding.edit")
            .order_by(AuditLog.id)
        )
    )


def _attach(client, finding_id, name: str, data: bytes, caption: str = "", kind: str = ""):
    return client.post(
        f"/api/findings/{finding_id}/attachments",
        files={"file": (name, data, kind or "application/octet-stream")},
        data={"caption": caption},
    )


# ── The text ─────────────────────────────────────────────────────────────────


def test_a_person_rewrites_a_finding_written_by_hand_and_the_record_says_what_changed(
    client, db, make_user, login, make_target, org
) -> None:
    target = make_target(ready=True)
    tester = make_user(Role.TESTER, email="priya@example.test")
    tester.name = "Priya Raman"
    db.commit()
    login(tester)
    made = _manual(client, target, description="Seen once.", endpoint="/orders/7", cwe="CWE-200")
    assert made["editable_fields"][:3] == ["title", "description", "evidence"]

    r = client.patch(
        f"/api/findings/{made['id']}/text",
        json={
            "title": "  Any customer reads any   order ",
            "description": "The order id in the path is not checked against the session.",
            "evidence": f"GET /orders/8 HTTP/1.1\nAuthorization: Bearer {SECRET}\n\n200 OK",
            "cwe": "639",
            "cve": "cve-2021-41773",
            "owasp_category": "A01",
            "endpoint": "/orders/{id}",
            "param": "id",
            "severity": "critical",
        },
    )
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["title"] == "Any customer reads any order"
    assert (out["cwe"], out["cve"], out["endpoint"], out["param"]) == (
        "CWE-639",
        "CVE-2021-41773",
        "/orders/{id}",
        "id",
    )
    # Captured material is masked when it is stored, as an engine's evidence is.
    assert SECRET not in out["evidence"] and "[REDACTED:" in out["evidence"]
    # The severity a person typed re-proposes the rating and the priority.
    assert out["severity"] == "critical" and out["priority"] == "p1"
    assert out["cvss4_score"] >= 9.0 and out["severity_confirmed"] is False

    (entry,) = _edits(db, made["id"])
    assert entry.actor_id == tester.id and entry.project_id == target.project_id
    assert entry.details["changed"] == sorted(
        ["title", "description", "evidence", "cwe", "cve", "owasp_category", "endpoint", "param"]
        + ["severity"]
    )
    assert entry.details["before"]["title"] == "Order of another customer can be read"
    assert entry.details["after"]["title"] == "Any customer reads any order"
    assert entry.details["before"]["severity"] == "high"
    assert entry.details["after"]["severity"] == "critical"
    # The log is never rewritten: the secret must not reach it either.
    assert SECRET not in json.dumps(entry.details)

    # The finding's history shows it, with what each field was and became.
    history = client.get(f"/api/findings/{made['id']}/history").json()
    shown = next(e for e in history if e["action"] == "finding.edit")
    assert shown["actor_name"] == "Priya Raman"
    assert shown["details"]["before"]["cwe"] == "CWE-200"
    assert shown["details"]["after"]["cwe"] == "CWE-639"

    # The same change again is no change: nothing is recorded twice.
    again = client.patch(f"/api/findings/{made['id']}/text", json={"param": "id"})
    assert again.status_code == 200 and len(_edits(db, made["id"])) == 1
    client.post("/api/auth/logout")

    # A client viewer reads which fields changed, not what an earlier draft said.
    viewer = make_user(Role.CLIENT_VIEWER, email="elena@client.test", organization_id=org.id)
    login(viewer)
    seen = client.get(f"/api/findings/{made['id']}/history").json()
    edit = next(e for e in seen if e["action"] == "finding.edit")
    assert "title" in edit["details"]["changed"]
    assert "before" not in edit["details"] and "after" not in edit["details"]


def test_an_engines_finding_takes_what_a_person_adds_and_keeps_what_the_engine_observed(
    client, db, make_user, login, make_project
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "portal.example.test")
    finding = _finding(db, target, evidence="x-frame-options is not sent")
    login(make_user(Role.TESTER))
    url = f"/api/findings/{finding.id}/text"

    # What the engine observed is not rewritten, whichever field is asked.
    for field, value in (
        ("title", "Clickjacking"),
        ("description", "Mine"),
        ("evidence", "Mine"),
        ("cwe", "CWE-79"),
        ("endpoint", "/other"),
        ("param", "other"),
        ("severity", "critical"),
    ):
        r = client.patch(url, json={field: value})
        assert r.status_code == 409, (field, r.text)
        assert "An engine filed this finding" in r.json()["detail"] and field in r.json()["detail"]
    assert _edits(db, finding.id) == []

    r = client.patch(
        url,
        json={
            "title_override": "The portal can be framed by any site",
            "steps_to_reproduce": "1. Open https://attacker.test/frame.html\n2. Click the button",
            "impact": "A signed-in user can be made to approve a transfer.",
            "tester_remediation": "Send frame-ancestors 'none' from the gateway, not the app.",
            "tester_references": [
                {
                    "title": "OWASP Clickjacking",
                    "url": "https://owasp.org/www-community/attacks/Clickjacking",
                }
            ],
            "test_case_id": "wstg-clnt-09",
        },
    )
    assert r.status_code == 200, r.text
    out = r.json()
    # The engine's own title, evidence and proof stay as they were filed.
    assert out["title"] == "Missing security header: x-frame-options"
    assert out["evidence"] == "x-frame-options is not sent"
    assert out["title_override"] == "The portal can be framed by any site"
    assert out["test_case_id"] == "WSTG-CLNT-09"
    assert out["tester_references"] == [
        {
            "title": "OWASP Clickjacking",
            "url": "https://owasp.org/www-community/attacks/Clickjacking",
        }
    ]
    assert out["editable_fields"][0] == "title_override" and "title" not in out["editable_fields"]
    (entry,) = _edits(db, finding.id)
    assert entry.details["before"]["title_override"] == ""
    assert entry.details["after"]["title_override"] == "The portal can be framed by any site"
    # The list shows the title a person gave it.
    row = client.get(f"/api/targets/{target.id}/findings").json()[0]
    assert row["title_override"] == "The portal can be framed by any site"
    # The queue finds it by either title, and not by words of neither.
    for words, found in (("framed by any", 1), ("x-frame-options", 1), ("no such words", 0)):
        assert len(client.get("/api/findings", params={"q": words}).json()) == found, words
    assert row["title"] == "Missing security header: x-frame-options"
    # Taking the title back shows the engine's again.
    assert client.patch(url, json={"title_override": ""}).json()["title_override"] == ""


def test_a_finding_written_by_hand_has_one_title_not_two(
    client, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    made = _manual(client, target)
    r = client.patch(f"/api/findings/{made['id']}/text", json={"title_override": "Another"})
    assert r.status_code == 409 and "change its title itself" in r.json()["detail"]


def test_what_a_person_adds_is_checked(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    made = _manual(client, target)
    url = f"/api/findings/{made['id']}/text"
    r = client.patch(url, json={"test_case_id": "WSTG-NOPE-99"})
    assert r.status_code == 422 and "not a case of the testing-guide catalog" in r.json()["detail"]
    # Every case the catalog holds is accepted, an API one too.
    for case in ("WSTG-INPV-05", "API1:2023"):
        assert case in methodology.by_id()
        assert client.patch(url, json={"test_case_id": case}).json()["test_case_id"] == case
    assert client.patch(url, json={"test_case_id": ""}).json()["test_case_id"] == ""
    # A reference is an address a browser may be sent to.
    for bad in ("javascript:alert(1)", "ftp://example.test/x", "https://exa mple.test"):
        r = client.patch(url, json={"tester_references": [{"title": "x", "url": bad}]})
        assert r.status_code == 422, bad
    r = client.patch(url, json={"tester_references": [{"url": "https://example.test/a"}] * 21})
    assert r.status_code == 422
    assert client.patch(url, json={"cve": "not a cve"}).status_code == 422
    assert client.patch(url, json={"title": "   "}).status_code == 422
    # A field this route does not know is refused, not dropped in silence.
    assert client.patch(url, json={"status": "closed"}).status_code == 422


def test_a_confirmed_rating_is_not_changed_by_typing_a_severity(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    made = _manual(
        client,
        target,
        cvss4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    )
    assert made["severity_confirmed"] is True
    r = client.patch(f"/api/findings/{made['id']}/text", json={"severity": "low"})
    assert r.status_code == 409 and "confirmed CVSS 4.0 rating" in r.json()["detail"]
    db.expire_all()
    assert db.get(Finding, made["id"]).severity.value == "critical"
    # The twin: the same severity is no change, and other text still is one.
    r = client.patch(
        f"/api/findings/{made['id']}/text", json={"severity": "critical", "impact": "All orders."}
    )
    assert r.status_code == 200 and r.json()["impact"] == "All orders."


def test_a_finding_is_written_by_hand_with_its_steps_impact_and_case(
    client, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    made = _manual(
        client,
        target,
        steps_to_reproduce=f"curl -H 'Authorization: Bearer {SECRET}' https://api.example.test/orders/8",
        impact="Every order of every customer.",
        tester_remediation="Check the order's owner against the session.",
        tester_references=[
            {"title": "", "url": "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"}
        ],
        test_case_id="WSTG-ATHZ-04",
    )
    assert made["impact"] == "Every order of every customer."
    assert made["test_case_id"] == "WSTG-ATHZ-04"
    assert SECRET not in made["steps_to_reproduce"]
    r = client.post(
        f"/api/targets/{target.id}/findings", json={"title": "x", "test_case_id": "WSTG-X-1"}
    )
    assert r.status_code == 422


def test_who_may_change_a_findings_text(client, db, make_user, login, make_target, org) -> None:
    target = make_target(ready=True)
    lead = make_user(Role.LEAD)
    login(lead)
    made = _manual(client, target)
    url = f"/api/findings/{made['id']}/text"
    client.post("/api/auth/logout")

    for role, email in (
        (Role.DEVELOPER, "dev@example.test"),
        (Role.CLIENT_VIEWER, "cv@client.test"),
    ):
        login(make_user(role, email=email, organization_id=org.id))
        r = client.patch(url, json={"impact": "x"})
        assert r.status_code == 403, role
        client.post("/api/auth/logout")

    # A tester pinned to another organization cannot tell the finding exists.
    other = _other_org_target(db)
    outsider = make_user(
        Role.TESTER, email="outsider@example.test", organization_id=other.project.organization_id
    )
    login(outsider)
    assert client.patch(url, json={"impact": "x"}).status_code == 404
    assert (
        client.put(
            f"/api/findings/{made['id']}/cvss31",
            json={"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        ).status_code
        == 404
    )
    assert client.get(f"/api/findings/{made['id']}/attachments").status_code == 404
    assert _attach(client, made["id"], "a.png", _png()).status_code == 404
    db.expire_all()
    assert db.get(Finding, made["id"]).impact == ""
    assert _edits(db, made["id"]) == []


# ── Removal ──────────────────────────────────────────────────────────────────


def test_a_lead_removes_a_finding_a_person_wrote_with_a_reason_on_record(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    tester = make_user(Role.TESTER, email="t@example.test")
    lead = make_user(Role.LEAD, email="l@example.test")
    login(tester)
    made = _manual(client, target, endpoint="/orders/7", cwe="CWE-639")
    # Written with something behind it, so it is its writer's finding and
    # not a lead (app/signoff.py).
    kept = _manual(client, target, title="Stays", evidence="Seen with customer 7's session")
    assert _attach(client, made["id"], "shot.png", _png(), "Order 8").status_code == 201
    url = f"/api/findings/{made['id']}"

    # Not a tester's to remove.
    r = client.request("DELETE", url, json={"reason": "Entered twice"})
    assert r.status_code == 403 and "findings:delete" in r.json()["detail"]
    client.post("/api/auth/logout")

    login(lead)
    # Never without a reason.
    assert client.request("DELETE", url, json={}).status_code == 422
    assert client.request("DELETE", url, json={"reason": "   "}).status_code == 422
    assert client.get(url).status_code == 200

    r = client.request("DELETE", url, json={"reason": "Entered twice: see the other one"})
    assert r.status_code == 204, r.text
    assert client.get(url).status_code == 404
    titles = [f["title"] for f in client.get(f"/api/targets/{target.id}/findings").json()]
    assert titles == ["Stays"]
    assert [f["id"] for f in client.get("/api/findings").json()] == [kept["id"]]
    db.expire_all()
    assert db.get(Finding, made["id"]) is None
    assert db.scalars(select(FindingAttachment)).all() == []

    entry = db.scalars(select(AuditLog).where(AuditLog.action == "finding.remove")).one()
    assert entry.actor_id == lead.id and entry.entity_id == made["id"]
    assert entry.details["reason"] == "Entered twice: see the other one"
    assert entry.details["title"] == "Order of another customer can be read"
    assert entry.details["endpoint"] == "/orders/7" and entry.details["cwe"] == "CWE-639"
    assert [a["filename"] for a in entry.details["attachments"]] == ["shot.png"]
    assert entry.details["attachments"][0]["sha256"] == hashlib.sha256(_png()).hexdigest()

    # It has left the report too.
    data = build_dataset(db, db.get(Project, target.project_id), "en", lead, with_proof=True)
    assert [f["title"] for f in data["findings"]] == ["Stays"]


def test_an_engines_finding_is_never_removed(client, db, make_user, login, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "portal.example.test")
    finding = _finding(db, target)
    login(make_user(Role.ADMIN))
    r = client.request(
        "DELETE", f"/api/findings/{finding.id}", json={"reason": "It is a false positive"}
    )
    assert r.status_code == 409 and "Mark it a false positive" in r.json()["detail"]
    db.expire_all()
    assert db.get(Finding, finding.id) is not None
    assert db.scalars(select(AuditLog).where(AuditLog.action == "finding.remove")).all() == []


def test_an_api_token_may_not_remove_a_finding(client, db, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    admin = make_user(Role.ADMIN)
    login(admin)
    made = _manual(client, target)
    token = _create(client)["token"]
    ci = _bearer(token)
    r = ci.request("DELETE", f"/api/findings/{made['id']}", json={"reason": "Clean up"})
    assert r.status_code == 403 and "needs a signed-in person" in r.json()["detail"]
    db.expire_all()
    assert db.get(Finding, made["id"]) is not None
    # The twin: the same token does what a token may — it changes the text.
    r = ci.patch(f"/api/findings/{made['id']}/text", json={"impact": "Written by a pipeline"})
    assert r.status_code == 200
    (entry,) = _edits(db, made["id"])
    assert entry.details["via_token"]
    # And the person, signed in, removes it.
    r = client.request("DELETE", f"/api/findings/{made['id']}", json={"reason": "Clean up"})
    assert r.status_code == 204


def test_a_lead_of_another_organization_cannot_remove_it(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD, email="own@example.test"))
    made = _manual(client, target)
    client.post("/api/auth/logout")
    other = _other_org_target(db)
    login(
        make_user(
            Role.LEAD, email="other@example.test", organization_id=other.project.organization_id
        )
    )
    r = client.request("DELETE", f"/api/findings/{made['id']}", json={"reason": "Not mine"})
    assert r.status_code == 404
    db.expire_all()
    assert db.get(Finding, made["id"]) is not None


# ── CVSS 3.1 ─────────────────────────────────────────────────────────────────


def test_a_person_rates_a_finding_with_a_cvss_31_vector(
    client, db, make_user, login, make_project
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "portal.example.test")
    finding = _finding(db, target, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N")
    finding.cvss_score = 4.3
    db.commit()
    login(make_user(Role.TESTER))

    r = client.get(
        "/api/cvss31/score", params={"vector": "CVSS:3.1/A:N/I:L/C:L/S:C/UI:R/PR:N/AC:L/AV:N"}
    )
    assert r.status_code == 200
    assert r.json() == {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "score": 6.1,
        "severity": "medium",
    }
    bad = client.get("/api/cvss31/score", params={"vector": "CVSS:3.1/AV:N"})
    assert bad.status_code == 422 and "Missing AC" in bad.json()["detail"]

    url = f"/api/findings/{finding.id}/cvss31"
    r = client.put(url, json={"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["person_cvss3_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert out["person_cvss3_score"] == 9.8
    # The engine's own vector and the finding's severity are left as they were.
    assert out["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"
    assert out["cvss_score"] == 4.3 and out["severity"] == "low"
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "finding.cvss31")).one()
    assert entry.details == {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "score": 9.8,
        "band": "critical",
        "previous": "",
    }
    history = client.get(f"/api/findings/{finding.id}/history").json()
    assert history[0]["action"] == "finding.cvss31" and history[0]["details"]["score"] == 9.8

    # A vector the specification does not accept is refused and nothing is stored.
    for wrong in ("CVSS:3.1/AV:N/AC:L", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "9.8"):
        assert client.put(url, json={"vector": wrong}).status_code == 422, wrong
    db.expire_all()
    assert db.get(Finding, finding.id).person_cvss3_score == 9.8
    # An empty vector takes the rating back, with a record.
    cleared = client.put(url, json={"vector": ""}).json()
    assert (cleared["person_cvss3_vector"], cleared["person_cvss3_score"]) == ("", 0.0)
    assert len(db.scalars(select(AuditLog).where(AuditLog.action == "finding.cvss31")).all()) == 2
    client.post("/api/auth/logout")
    # Rating is triage: not a developer's.
    login(make_user(Role.DEVELOPER, email="dev@example.test"))
    assert client.put(url, json={"vector": ""}).status_code == 403


# ── Attachments ──────────────────────────────────────────────────────────────


def test_files_are_attached_listed_downloaded_and_removed_with_a_record(
    client, db, make_user, login, make_target, org
) -> None:
    target = make_target(ready=True)
    tester = make_user(Role.TESTER, email="priya@example.test")
    tester.name = "Priya Raman"
    db.commit()
    login(tester)
    made = _manual(client, target)
    fid = made["id"]
    picture = _png()
    har = json.dumps({"log": {"version": "1.2", "entries": []}}).encode()

    r = _attach(client, fid, "order-8.png", picture, "  Order 8, read as customer 7 ", "image/png")
    assert r.status_code == 201, r.text
    first = r.json()
    assert first["content_type"] == "image/png" and first["size"] == len(picture)
    assert first["sha256"] == hashlib.sha256(picture).hexdigest()
    assert first["caption"] == "Order 8, read as customer 7"
    assert first["uploaded_by_name"] == "Priya Raman"
    for name, data, kind in (
        ("photo.jpg", b"\xff\xd8\xff\xe0" + b"\x00" * 32, "image/jpeg"),
        ("letter.pdf", b"%PDF-1.7\n%%EOF\n", "application/pdf"),
        ("notes.txt", b"Seen at 10:42 with account 7.\n", "text/plain"),
        ("traffic.har", har, "application/json"),
    ):
        r = _attach(client, fid, name, data)
        assert r.status_code == 201, (name, r.text)
        # The type is what the file holds, whatever its sender called it.
        assert r.json()["content_type"] == kind

    listed = client.get(f"/api/findings/{fid}/attachments").json()
    assert [a["filename"] for a in listed] == [
        "order-8.png",
        "photo.jpg",
        "letter.pdf",
        "notes.txt",
        "traffic.har",
    ]
    got = client.get(f"/api/findings/{fid}/attachments/{first['id']}")
    assert got.status_code == 200 and got.content == picture
    assert got.headers["content-type"] == "image/png"
    assert got.headers["x-content-type-options"] == "nosniff"
    assert got.headers["content-disposition"].startswith('attachment; filename="order-8.png"')
    assert got.headers["cache-control"] == "no-store"

    added = db.scalars(
        select(AuditLog).where(AuditLog.action == "finding.attachment_add").order_by(AuditLog.id)
    ).all()
    assert len(added) == 5 and added[0].details["sha256"] == first["sha256"]
    assert added[0].details["filename"] == "order-8.png"

    # An attachment of another finding is not reached through this one.
    other = _manual(client, target, title="Another")
    assert client.get(f"/api/findings/{other['id']}/attachments/{first['id']}").status_code == 404
    assert (
        client.delete(f"/api/findings/{other['id']}/attachments/{first['id']}").status_code == 404
    )

    r = client.delete(f"/api/findings/{fid}/attachments/{listed[2]['id']}")
    assert r.status_code == 204
    assert len(client.get(f"/api/findings/{fid}/attachments").json()) == 4
    removed = db.scalars(
        select(AuditLog).where(AuditLog.action == "finding.attachment_remove")
    ).one()
    assert removed.details["filename"] == "letter.pdf"
    assert removed.details["sha256"] == hashlib.sha256(b"%PDF-1.7\n%%EOF\n").hexdigest()
    history = client.get(f"/api/findings/{fid}/history").json()
    assert history[0]["action"] == "finding.attachment_remove"
    assert history[0]["details"]["filename"] == "letter.pdf"
    client.post("/api/auth/logout")

    # A client viewer reads the attachments of a finding they may read — and
    # is not told who on the team attached them. They attach and remove nothing.
    login(make_user(Role.CLIENT_VIEWER, email="elena@client.test", organization_id=org.id))
    seen = client.get(f"/api/findings/{fid}/attachments")
    assert seen.status_code == 200 and len(seen.json()) == 4
    assert {a["uploaded_by_name"] for a in seen.json()} == {""}
    assert client.get(f"/api/findings/{fid}/attachments/{first['id']}").content == picture
    assert _attach(client, fid, "mine.png", picture).status_code == 403
    assert client.delete(f"/api/findings/{fid}/attachments/{first['id']}").status_code == 403
    client.post("/api/auth/logout")

    # A viewer of another organization cannot tell they exist.
    other_target = _other_org_target(db)
    login(
        make_user(
            Role.CLIENT_VIEWER,
            email="them@other.test",
            organization_id=other_target.project.organization_id,
        )
    )
    assert client.get(f"/api/findings/{fid}/attachments").status_code == 404
    assert client.get(f"/api/findings/{fid}/attachments/{first['id']}").status_code == 404


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("tool.png", b"MZ\x90\x00\x03\x00\x00\x00"),  # a program called a picture
        ("page.html", b"<html><script>alert(1)</script></html>"),
        ("archive.zip", b"PK\x03\x04" + b"\x00" * 20),
        ("vector.svg", b"<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>"),
        ("notes.txt", b"\x00\x01\x02binary"),
        ("traffic.har", b"[1, 2, 3]"),
        ("traffic.har", b"not json"),
        ("noextension", b"plain words"),
    ],
)
def test_a_file_that_is_not_an_accepted_kind_is_refused(
    client, db, make_user, login, make_target, name, data
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    made = _manual(client, target)
    r = _attach(client, made["id"], name, data, kind="image/png")
    assert r.status_code == 415, r.text
    assert "PNG or JPEG picture" in r.json()["detail"]
    assert db.scalars(select(FindingAttachment)).all() == []


def test_attachments_are_held_to_a_size_and_a_number(
    client, db, make_user, login, make_target, monkeypatch
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    made = _manual(client, target)
    fid = made["id"]
    assert _attach(client, fid, "empty.png", b"").status_code == 400

    picture = _png()
    monkeypatch.setattr(attachments, "MAX_BYTES", len(picture))
    assert _attach(client, fid, "fits.png", picture).status_code == 201
    r = _attach(client, fid, "big.png", picture + b"\x00")
    assert r.status_code == 413 and "File exceeds" in r.json()["detail"]

    monkeypatch.setattr(attachments, "MAX_PER_FINDING", 2)
    assert _attach(client, fid, "second.png", picture).status_code == 201
    r = _attach(client, fid, "third.png", picture)
    assert r.status_code == 409 and "takes 2 attachments" in r.json()["detail"]
    assert len(db.scalars(select(FindingAttachment)).all()) == 2
    # Another finding has its own room.
    other = _manual(client, target, title="Another")
    assert _attach(client, other["id"], "first.png", picture).status_code == 201


def test_the_limiter_gives_the_two_upload_routes_their_own_room() -> None:
    from app import body_limit, imports

    one = "0b0e9d0e-2b6f-4d57-9a55-3c1d0c3c9a11"
    assert body_limit.limit_for(f"/api/findings/{one}/attachments") > attachments.MAX_BYTES
    assert body_limit.limit_for(f"/api/targets/{one}/findings/import") > imports.MAX_BYTES
    # A path that only looks like one of them gets the default.
    assert body_limit.limit_for(f"/api/findings/{one}/attachments/x") == body_limit.DEFAULT_LIMIT
    assert body_limit.limit_for(f"/api/findings/{one}/text") == body_limit.DEFAULT_LIMIT


# ── The report ───────────────────────────────────────────────────────────────


def _report(db, target, lang: str = "en") -> tuple[dict, str, str]:
    """The technical report of the target's project: the dataset, the HTML
    page and the text of the Word document."""
    db.expire_all()  # what the requests above stored, not what this session made
    user = db.scalars(select(User)).first()
    data = build_dataset(db, db.get(Project, target.project_id), lang, user, with_proof=True)
    page = html_r.render_html(data, "technical", lang)
    word = docx.Document(io.BytesIO(docx_report.render_docx(data, "technical", lang)))
    text = "\n".join(p.text for p in word.paragraphs)
    text += "\n".join(
        cell.text for table in word.tables for row in table.rows for cell in row.cells
    )
    return data, page, text


def test_the_technical_report_prints_what_a_person_added(
    client, db, make_user, login, make_project
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "portal.example.test")
    finding = _finding(db, target)
    login(make_user(Role.TESTER))
    r = client.patch(
        f"/api/findings/{finding.id}/text",
        json={
            "title_override": "The portal can be framed by any site",
            "steps_to_reproduce": "Open the page of the attacker <b>and click</b>.",
            "impact": "A signed-in user approves a transfer they did not mean to.",
            "tester_remediation": "Send the frame-ancestors directive from the gateway.",
            "tester_references": [{"title": "Clickjacking", "url": "https://example.test/cj"}],
            "test_case_id": "WSTG-CLNT-09",
        },
    )
    assert r.status_code == 200, r.text
    picture = _png()
    assert (
        _attach(client, finding.id, "framed.png", picture, "The portal inside a frame").status_code
        == 201
    )
    assert (
        _attach(client, finding.id, "traffic.txt", b"GET / HTTP/1.1\n", "What was sent").status_code
        == 201
    )
    client.put(
        f"/api/findings/{finding.id}/cvss31",
        json={"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N"},
    )

    data, page, word = _report(db, target)
    (row,) = data["findings"]
    assert row["title"] == "The portal can be framed by any site"
    assert row["engine_title"] == "Missing security header: x-frame-options"
    assert row["cvss3_score"] == 6.5 and row["cvss3_by_person"] is True
    assert row["mitigation"]["source"] == "tester"
    assert (
        row["mitigation"]["permanent_fix"] == "Send the frame-ancestors directive from the gateway."
    )
    assert row["mitigation"]["references"] == ["https://example.test/cj"]
    assert [a["filename"] for a in row["attachments"]] == ["framed.png", "traffic.txt"]

    for text in (page, word):
        assert "The portal can be framed by any site" in text
        # The engine's own title stays visible beside the person's.
        assert "Title given by the engine" in text
        assert "Missing security header: x-frame-options" in text
        assert "Impact" in text and "approves a transfer" in text
        assert "Steps to reproduce" in text
        assert "Testing-guide case" in text and "WSTG-CLNT-09" in text
        assert "https://example.test/cj" in text
        # The tester's fix stands in place of the generated advice, and says so.
        assert "Recommendation by the tester" in text
        assert "the frame-ancestors directive from the gateway" in text
        # A picture is an evidence figure with its caption; another file is
        # listed by name and hash.
        assert "Evidence figures" in text and "The portal inside a frame" in text
        assert "Attached files" in text and "traffic.txt" in text
        assert hashlib.sha256(b"GET / HTTP/1.1\n").hexdigest() in text
    assert "Written by the tester" in page
    assert "CVSS 3.1" in page
    # What a person typed is text, never markup.
    assert "<b>and click</b>" not in page and "&lt;b&gt;and click&lt;/b&gt;" in page
    import base64

    assert f"data:image/png;base64,{base64.b64encode(picture).decode()}" in page
    assert hashlib.sha256(picture).hexdigest() in page

    # The same in Indonesian.
    _, halaman, kata = _report(db, target, "id")
    for text in (halaman, kata):
        assert "Dampak" in text and "Langkah reproduksi" in text
        assert "Rekomendasi penguji" in text and "Gambar bukti" in text
        assert "Kasus panduan pengujian" in text and "Berkas terlampir" in text
    assert "Ditulis oleh penguji" in halaman


def test_a_finding_nobody_added_to_is_printed_as_before(
    client, db, make_user, make_project
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "portal.example.test")
    _finding(db, target)
    data, page, word = _report(db, target)
    (row,) = data["findings"]
    assert row["title"] == "Missing security header: x-frame-options"
    assert row["engine_title"] == "" and row["attachments"] == []
    # The generated advice, not a tester's.
    assert row["mitigation"]["source"] == "header"
    for text in (page, word):
        for label in (
            "Title given by the engine",
            "Steps to reproduce",
            "Testing-guide case",
            "Evidence figures",
            "Attached files",
            "Recommendation by the tester",
        ):
            assert label not in text, label
    assert "Written by the tester" not in page


def test_the_pdf_of_the_technical_report_carries_the_figure_and_what_was_written(
    client, db, make_user, login, make_target
) -> None:
    import pypdf

    from app.reporting import pdf

    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    made = _manual(
        client,
        target,
        impact="Every order of every customer.",
        steps_to_reproduce="Ask for order 8 as customer 7.",
        tester_remediation="Check the owner of the order against the session.",
    )
    assert _attach(client, made["id"], "order-8.png", _png(40, 30), "Order 8").status_code == 201
    _, page, _ = _report(db, target)
    document = pypdf.PdfReader(io.BytesIO(pdf.html_to_pdf(page)))
    text = " ".join((p.extract_text() or "") for p in document.pages)
    text = " ".join(text.split())
    for said in (
        "Every order of every customer.",
        "Ask for order 8 as customer 7.",
        "Check the owner of the order against the session.",
        "Order 8",
        "order-8.png",
    ):
        assert said in text, said
    # The picture itself is in the document, not only its name.
    assert sum(len(p.images) for p in document.pages) >= 1


def test_a_report_prints_so_many_figures_and_lists_the_rest(
    client, db, make_user, login, make_target, monkeypatch
) -> None:
    from app.reporting import dataset

    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    made = _manual(client, target, evidence="Order 8 came back to customer 7's session")
    monkeypatch.setattr(dataset, "MAX_FIGURES", 2)
    for n in range(3):
        assert _attach(client, made["id"], f"shot-{n}.png", _png(2 + n, 2)).status_code == 201
    data, page, _ = _report(db, target)
    files = data["findings"][0]["attachments"]
    assert [bool(a["data"]) for a in files] == [True, True, False]
    assert page.count("data:image/png;base64,") == 2
    assert "shot-2.png" in page and "Attached files" in page
    # The JSON export names every file and carries no picture.
    from app.reporting.machine import json_bytes
    from tests.export_check import whole

    exported = json.loads(json_bytes(whole(data)))
    assert [a["filename"] for a in exported["findings"][0]["attachments"]] == [
        "shot-0.png",
        "shot-1.png",
        "shot-2.png",
    ]
    assert all("data" not in a for a in exported["findings"][0]["attachments"])


def test_a_finding_counts_for_the_case_a_person_says_it_belongs_to(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    made = _manual(client, target, cwe="CWE-837")
    item = methodology.by_id()["WSTG-BUSL-01"]
    finding = db.get(Finding, made["id"])
    # Nothing ties it to the case until a person says so.
    assert methodology._finding_is_of(finding, item) is False
    r = client.patch(f"/api/findings/{made['id']}/text", json={"test_case_id": "WSTG-BUSL-01"})
    assert r.status_code == 200
    db.expire_all()
    finding = db.get(Finding, made["id"])
    assert methodology._finding_is_of(finding, item) is True
    assert methodology._finding_is_of(finding, methodology.by_id()["WSTG-BUSL-02"]) is False


# ── Masking a file at upload (roadmap P0-13) ─────────────────────────────────

TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI3In0.KESTRELsignature0123456789"
SESSION = "s3ss10n-KESTREL-7781-value"
DIGEST = hashlib.sha256(b"kept").hexdigest()


def _masked(client, finding_id, name: str, data: bytes):
    return client.post(
        f"/api/findings/{finding_id}/attachments",
        files={"file": (name, data, "application/octet-stream")},
        data={"caption": "", "mask": "true"},
    )


def test_a_text_file_is_masked_before_it_is_stored_where_that_is_asked(
    client, db, make_user, login, make_target, org
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER, email="priya@example.test"))
    fid = _manual(client, target)["id"]
    notes = (
        "Replayed as customer 7.\n"
        f"Authorization: Bearer {TOKEN}\n"
        f"Cookie: session={SESSION}; theme=dark\n"
        "password: hunter2-KESTREL\n"
        "Reported by ana.pratama@example.test\n"
        f"Body hash {DIGEST} at 2026-01-02T03:04:05Z\n"
    ).encode()

    r = _masked(client, fid, "notes.txt", notes)
    assert r.status_code == 201, r.text
    made = r.json()
    assert made["masked"] == 4
    kept = client.get(f"/api/findings/{fid}/attachments/{made['id']}").content
    assert kept.decode() == (
        "Replayed as customer 7.\n"
        "Authorization: [REDACTED:auth_header]\n"
        "Cookie: [REDACTED:cookie]\n"
        "password: [REDACTED:secret]\n"
        "Reported by [REDACTED:email]\n"
        # What a reader needs to check the evidence is still there.
        f"Body hash {DIGEST} at 2026-01-02T03:04:05Z\n"
    )
    # The size and the hash are of the file that is kept.
    assert made["size"] == len(kept) and made["sha256"] == hashlib.sha256(kept).hexdigest()
    row = db.get(FindingAttachment, uuid.UUID(made["id"]))
    assert row.data == kept
    entry = db.scalars(
        select(AuditLog).where(AuditLog.action == "finding.attachment_add").order_by(AuditLog.id)
    ).all()[-1]
    assert entry.details["masked"] == {"auth_header": 1, "cookie": 1, "secret": 1, "email": 1}
    assert entry.details["sha256"] == made["sha256"]
    for secret in (TOKEN, SESSION, "hunter2-KESTREL", "ana.pratama"):
        assert secret not in json.dumps(entry.details)

    # Not asked for: stored as it was sent, and the answer says nothing of masking.
    plain = _attach(client, fid, "as-sent.txt", notes).json()
    assert plain["masked"] is None and plain["sha256"] == hashlib.sha256(notes).hexdigest()
    listed = client.get(f"/api/findings/{fid}/attachments").json()
    assert [a["masked"] for a in listed] == [None, None]


def test_a_har_recording_is_masked_and_is_still_a_har(
    client, db, make_user, login, make_target, org
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER, email="priya@example.test"))
    fid = _manual(client, target)["id"]
    har = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": f"https://shop.example.test/api/orders/8?token={TOKEN}&page=2",
                        "headers": [
                            {"name": "Authorization", "value": f"Bearer {TOKEN}"},
                            {"name": "Cookie", "value": f"session={SESSION}"},
                            {"name": "Accept", "value": "application/json"},
                        ],
                        "cookies": [{"name": "session", "value": SESSION}],
                        "queryString": [
                            {"name": "token", "value": TOKEN},
                            {"name": "page", "value": "2"},
                        ],
                        "postData": {
                            "mimeType": "application/json",
                            "text": '{"password": "hunter2-KESTREL", "quantity": 3}',
                        },
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Set-Cookie", "value": f"session={SESSION}; Path=/"}],
                        "cookies": [{"name": "session", "value": SESSION, "path": "/"}],
                        "content": {"mimeType": "application/json", "text": '{"order": 8}'},
                    },
                }
            ],
        }
    }
    r = _masked(client, fid, "traffic.har", json.dumps(har).encode())
    assert r.status_code == 201, r.text
    made = r.json()
    assert made["content_type"] == "application/json" and made["masked"] >= 8
    kept = client.get(f"/api/findings/{fid}/attachments/{made['id']}").content
    for secret in (TOKEN, SESSION, "hunter2-KESTREL"):
        assert secret.encode() not in kept
    read = json.loads(kept)
    request = read["log"]["entries"][0]["request"]
    response = read["log"]["entries"][0]["response"]
    # What it recorded can still be read: which request, which headers and
    # cookies by name, how it was answered.
    assert request["method"] == "POST" and response["status"] == 200
    assert request["url"].startswith("https://shop.example.test/api/orders/8?token=")
    assert request["url"].endswith("&page=2")
    assert [h["name"] for h in request["headers"]] == ["Authorization", "Cookie", "Accept"]
    assert request["headers"][2]["value"] == "application/json"
    assert request["cookies"] == [{"name": "session", "value": "[REDACTED:cookie]"}]
    assert request["queryString"][1] == {"name": "page", "value": "2"}
    assert json.loads(request["postData"]["text"])["quantity"] == 3
    assert response["cookies"][0]["path"] == "/"
    assert response["content"]["text"] == '{"order": 8}'
    assert made["sha256"] == hashlib.sha256(kept).hexdigest()


def test_a_picture_or_a_pdf_is_not_taken_for_masked(
    client, db, make_user, login, make_target, org
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER, email="priya@example.test"))
    fid = _manual(client, target)["id"]
    for name, data in (("screen.png", _png()), ("letter.pdf", b"%PDF-1.7\n%%EOF\n")):
        r = _masked(client, fid, name, data)
        assert r.status_code == 422, r.text
        assert "Only a plain-text file or a HAR recording can be masked here" in r.json()["detail"]
    assert client.get(f"/api/findings/{fid}/attachments").json() == []
    assert db.scalars(select(FindingAttachment)).all() == []
