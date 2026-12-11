"""The authorization record (app/authorization.py, docs/adr/0005).

What the client's signatory permitted is recorded in versions that are never
changed: version 1 at activation, the next at each amendment, with the
written permission as its document. The gate holds an active project inside
the version in force, and the record is still there when the project is gone.

Every project here is made and changed through the API. The fixtures' help
for rows written straight to the database (tests/conftest.py) is used only
where a test needs a target's ownership to be verified already.
"""

from __future__ import annotations

import hashlib
import io
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app import authorization
from app.db import get_sessionmaker
from app.enums import TargetStatus, VerificationMethod, VerificationStatus
from app.gate import evaluate_target
from app.main import create_app
from app.models import AuditLog, Authorization, Document, Project, Target
from app.rbac import Role
from app.scanning.policy import EgressContext, evaluate

ROE = b"%PDF-1.4 signed Rules of Engagement"
LETTER = b"%PDF-1.4 signed amendment"


def _file(data: bytes = ROE, name: str = "roe.pdf"):
    return (name, io.BytesIO(data), "application/pdf")


def _draft(client, org, **over) -> dict:
    now = datetime.now(UTC)
    body = {
        "organization_id": str(org.id),
        "name": "Portal assessment",
        "window_start": (now - timedelta(hours=1)).isoformat(),
        "window_end": (now + timedelta(days=7)).isoformat(),
        "timezone": "Asia/Jakarta",
        **over,
    }
    made = client.post("/api/projects", json=body)
    assert made.status_code == 201, made.text
    return made.json()


def _target(db, project_id, host="app.example.test") -> Target:
    """A verified, ready target, written with a session of the test's own:
    no fixture writes a record for it."""
    with get_sessionmaker()() as s:
        creator = s.scalars(select(Project.created_by).where(Project.id == project_id)).one()
        t = Target(
            project_id=project_id,
            type="web_app",
            label=host,
            base_url=f"https://{host}",
            hostname=host,
            verification_token="riftscope-site-verification=T",
            created_by=creator,
            verification_status=VerificationStatus.VERIFIED,
            verification_method=VerificationMethod.SIGNED_LETTER,
            verified_at=datetime.now(UTC),
            verified_by=creator,
            status=TargetStatus.READY,
        )
        s.add(t)
        s.commit()
        return s.get(Target, t.id)


def _activate(client, project_id: str, **terms) -> dict:
    assert client.put(f"/api/projects/{project_id}/roe", files={"file": _file()}).status_code == 200
    signed = client.patch(
        f"/api/projects/{project_id}",
        json={"roe_signed_by": "Jane Client", "roe_signed_on": "2026-12-01"},
    )
    assert signed.status_code == 200, signed.text
    done = client.post(f"/api/projects/{project_id}/activate", json=terms or None)
    assert done.status_code == 200, done.text
    return done.json()


def _amend(client, project_id: str, data: bytes = LETTER, **terms):
    terms.setdefault("note", "The client extended the test by letter.")
    return client.post(
        f"/api/projects/{project_id}/authorization",
        files={"file": _file(data, "amendment.pdf")},
        data={"terms": json.dumps(terms)},
    )


def _gate(target_id) -> list[str]:
    with get_sessionmaker()() as s:
        return evaluate_target(s.get(Target, target_id)).reasons


@pytest.fixture
def lead(make_user, login):
    user = make_user(Role.LEAD)
    login(user)
    return user


# ── activation ───────────────────────────────────────────────────────────────


def test_activation_records_version_one_with_the_document_and_its_hash(
    client, db, org, lead
) -> None:
    project = _draft(client, org)
    assert project["authorization"] is None
    client.patch(f"/api/projects/{project['id']}", json={"allow_port_scan": True})
    target = _target(db, uuid.UUID(project["id"]))
    active = _activate(
        client,
        project["id"],
        approver_title="CISO",
        approver_organization="Acme Corp",
        approver_contact="jane@acme.example",
        emergency_contact="Acme SOC, +62 21 555 0100, soc@acme.example",
        data_handling="Evidence is kept 12 months and stays on the tester's installation.",
        out_of_scope=["Payments.Example.test.", "10.9.0.0/16", "*.legacy.example.test"],
        daily_hours={"from": "22:00", "to": "05:00", "days": [1, 2, 3, 4, 5]},
        rate_ceiling=5,
        techniques={"destructive": True},
    )
    record = active["authorization"]
    assert record["version"] == 1 and record["origin"] == "activation" and record["in_force"]
    assert record["approver_name"] == "Jane Client" and record["signed_on"] == "2026-12-01"
    assert record["approver_title"] == "CISO" and record["rate_ceiling"] == 5
    assert record["document_sha256"] == hashlib.sha256(ROE).hexdigest()
    assert record["document_id"] == active["roe_document"]["id"]
    assert record["window_start"] == active["window_start"]
    assert record["timezone"] == "Asia/Jakarta"
    # One spelling per host; a network is written as a network.
    assert record["out_of_scope"] == [
        "payments.example.test",
        "10.9.0.0/16",
        "*.legacy.example.test",
    ]
    assert record["daily_hours"] == {"from": "22:00", "to": "05:00", "days": [1, 2, 3, 4, 5]}
    assert record["scope"] == [
        {
            "target_id": str(target.id),
            "type": "web_app",
            "hostname": "app.example.test",
            "base_url": "https://app.example.test",
        }
    ]
    # What the project had switched on, and what the document is said to
    # permit beyond that. Permitting is not granting.
    assert record["techniques"]["port_scan"] is True
    assert record["techniques"]["destructive"] is True and active["allow_destructive"] is False
    assert record["techniques"]["private_addresses"] is False
    assert record["created_by_name"] == lead.name
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "project.activate")).one()
    assert entry.details["version"] == 1 and entry.details["sha256"] == record["document_sha256"]
    assert entry.details["techniques"] == ["destructive", "port_scan"]
    # Activating again changes nothing: there is one version.
    again = client.post(f"/api/projects/{project['id']}/activate")
    assert again.status_code == 200 and again.json()["authorization"]["id"] == record["id"]
    listed = client.get(f"/api/projects/{project['id']}/authorizations").json()
    assert [v["version"] for v in listed] == [1]


@pytest.mark.parametrize(
    ("terms", "says"),
    [
        ({"out_of_scope": ["https://app.example.test/admin"]}, "not a host name"),
        ({"out_of_scope": ["   "]}, "not a host"),
        ({"daily_hours": {"from": "22:00", "to": "22:00"}}, "different times"),
        ({"daily_hours": {"from": "22:00", "to": "05:00", "days": [0]}}, "1 (Monday) to 7"),
        ({"techniques": {"lock_picking": True}}, "Not a technique"),
    ],
)
def test_terms_that_cannot_be_read_are_refused_and_nothing_is_activated(
    client, db, org, lead, terms, says
) -> None:
    project = _draft(client, org)
    client.put(f"/api/projects/{project['id']}/roe", files={"file": _file()})
    client.patch(
        f"/api/projects/{project['id']}",
        json={"roe_signed_by": "Jane Client", "roe_signed_on": "2026-12-01"},
    )
    refused = client.post(f"/api/projects/{project['id']}/activate", json=terms)
    assert refused.status_code == 422 and says in refused.text, refused.text
    assert client.get(f"/api/projects/{project['id']}").json()["status"] == "draft"
    assert db.scalar(select(Authorization.id)) is None


def test_a_switch_that_is_on_cannot_be_recorded_as_not_permitted(client, org, lead) -> None:
    project = _draft(client, org)
    client.patch(f"/api/projects/{project['id']}", json={"allow_proof": True})
    client.put(f"/api/projects/{project['id']}/roe", files={"file": _file()})
    client.patch(
        f"/api/projects/{project['id']}",
        json={"roe_signed_by": "Jane Client", "roe_signed_on": "2026-12-01"},
    )
    refused = client.post(
        f"/api/projects/{project['id']}/activate", json={"techniques": {"proof": False}}
    )
    assert refused.status_code == 422 and "proof of impact" in refused.json()["detail"]


# ── an active project stays inside its record ────────────────────────────────


def test_a_change_beyond_the_record_is_refused_and_one_inside_it_is_the_teams(
    client, org, lead
) -> None:
    project = _activate(client, _draft(client, org)["id"], techniques={"proof": True})
    pid = project["id"]
    end = datetime.fromisoformat(project["window_end"].replace("Z", "+00:00"))
    later = client.patch(
        f"/api/projects/{pid}", json={"window_end": (end + timedelta(days=1)).isoformat()}
    )
    assert later.status_code == 409, later.text
    detail = later.json()["detail"]
    assert "authorization (version 1) does not cover this" in detail and "amendment" in detail
    # Testing less than was permitted needs nobody's signature.
    sooner = client.patch(
        f"/api/projects/{pid}", json={"window_end": (end - timedelta(days=1)).isoformat()}
    )
    assert sooner.status_code == 200
    # Back out to the edge of what was permitted, and no further.
    assert (
        client.patch(f"/api/projects/{pid}", json={"window_end": end.isoformat()}).status_code
        == 200
    )
    # A technique the record permits is switched on by a person; one it does
    # not permit is not.
    assert client.patch(f"/api/projects/{pid}", json={"allow_proof": True}).status_code == 200
    refused = client.patch(f"/api/projects/{pid}", json={"allow_port_scan": True})
    assert refused.status_code == 409 and "port scans" in refused.json()["detail"]
    grant = client.post(f"/api/projects/{pid}/destructive-authorization")
    assert grant.status_code == 409 and "destructive testing" in grant.json()["detail"]
    # Who signed, and the document, are the record's.
    signer = client.patch(f"/api/projects/{pid}", json={"roe_signed_by": "Somebody Else"})
    assert signer.status_code == 409 and "part of it" in signer.json()["detail"]
    assert client.patch(f"/api/projects/{pid}", json={"roe_signed_on": None}).status_code == 409
    swapped = client.put(f"/api/projects/{pid}/roe", files={"file": _file(b"%PDF-1.4 another")})
    assert swapped.status_code == 409 and "amendment" in swapped.json()["detail"]
    assert [v["version"] for v in client.get(f"/api/projects/{pid}/authorizations").json()] == [1]


def test_an_api_token_shortens_the_window_and_never_lengthens_it(client, org, lead) -> None:
    project = _activate(client, _draft(client, org)["id"])
    pid = project["id"]
    token = client.post("/api/tokens", json={"name": "ci"}).json()["token"]
    ci = TestClient(create_app())
    ci.headers["Authorization"] = f"Bearer {token}"
    end = datetime.fromisoformat(project["window_end"].replace("Z", "+00:00"))
    shorter = (end - timedelta(days=2)).isoformat()
    assert ci.patch(f"/api/projects/{pid}", json={"window_end": shorter}).status_code == 200
    # Still inside the record, but later than the window stands now: a person's.
    back = ci.patch(f"/api/projects/{pid}", json={"window_end": end.isoformat()})
    assert back.status_code == 403 and "signed-in person" in back.json()["detail"]
    assert (
        client.patch(f"/api/projects/{pid}", json={"window_end": end.isoformat()}).status_code
        == 200
    )
    # And an amendment is a person's act altogether.
    refused = ci.post(
        f"/api/projects/{pid}/authorization",
        files={"file": _file(LETTER)},
        data={"terms": json.dumps({"note": "extend"})},
    )
    assert refused.status_code == 403


def test_a_record_is_made_by_a_signed_in_person_not_an_api_token(client, org, lead) -> None:
    pid = _draft(client, org)["id"]
    assert client.put(f"/api/projects/{pid}/roe", files={"file": _file()}).status_code == 200
    signed = {"roe_signed_by": "Dewi Lestari", "roe_signed_on": "2026-12-01"}
    assert client.patch(f"/api/projects/{pid}", json=signed).status_code == 200
    token = client.post("/api/tokens", json={"name": "ci"}).json()["token"]
    ci = TestClient(create_app())
    ci.headers["Authorization"] = f"Bearer {token}"
    refused = ci.post(f"/api/projects/{pid}/activate")
    assert refused.status_code == 403
    assert client.get(f"/api/projects/{pid}").json()["status"] == "draft"
    assert client.post(f"/api/projects/{pid}/activate").status_code == 200


# ── amendments ───────────────────────────────────────────────────────────────


def test_an_amendment_is_the_next_version_and_the_project_follows_it(client, db, org, lead) -> None:
    project = _activate(client, _draft(client, org)["id"])
    pid = project["id"]
    end = datetime.fromisoformat(project["window_end"].replace("Z", "+00:00"))
    new_end = (end + timedelta(days=3)).isoformat()
    made = _amend(
        client,
        pid,
        window_end=new_end,
        techniques={"port_scan": True, "destructive": True},
        approver_name="Rudi Client",
        signed_on="2026-12-09",
        out_of_scope=["db.example.test"],
        note="Extended by three days and port scans added, by Rudi Client's letter of 9 December.",
    )
    assert made.status_code == 201, made.text
    v2 = made.json()
    assert v2["version"] == 2 and v2["origin"] == "amendment" and v2["in_force"] is True
    assert v2["document_sha256"] == hashlib.sha256(LETTER).hexdigest()
    assert v2["approver_name"] == "Rudi Client" and v2["out_of_scope"] == ["db.example.test"]
    now = client.get(f"/api/projects/{pid}").json()
    # The window named is the project's window; a technique permitted is on,
    # except the destructive grant, which stays a person's separate act.
    assert datetime.fromisoformat(now["window_end"].replace("Z", "+00:00")) == end + timedelta(
        days=3
    )
    assert now["allow_port_scan"] is True and now["allow_destructive"] is False
    assert now["roe_document"]["id"] == v2["document_id"] and now["roe_signed_by"] == "Rudi Client"
    assert client.post(f"/api/projects/{pid}/destructive-authorization").status_code == 200
    versions = client.get(f"/api/projects/{pid}/authorizations").json()
    assert [(v["version"], v["in_force"]) for v in versions] == [(2, True), (1, False)]
    # Version 1 says what it said: the earlier document, the earlier window.
    assert versions[1]["document_sha256"] == hashlib.sha256(ROE).hexdigest()
    assert versions[1]["window_end"] == project["window_end"]
    entry = db.scalars(
        select(AuditLog).where(AuditLog.action == "project.authorization_amend")
    ).one()
    assert entry.details["version"] == 2 and entry.details["replaces_version"] == 1
    assert entry.details["switched"] == {"allow_port_scan": True}
    assert entry.actor_id == lead.id

    # Permission withdrawn: the switch goes off with it, and so does the grant.
    back = _amend(
        client,
        pid,
        techniques={"port_scan": False, "destructive": False},
        note="Withdrawn by phone, confirmed by letter.",
    )
    assert back.status_code == 201
    now = client.get(f"/api/projects/{pid}").json()
    assert now["allow_port_scan"] is False and now["allow_destructive"] is False
    # What was not named stayed: the hosts out of scope, the approver.
    assert back.json()["out_of_scope"] == ["db.example.test"]
    assert back.json()["approver_name"] == "Rudi Client"


def test_an_amendment_needs_its_document_a_note_and_an_active_project(client, org, lead) -> None:
    draft = _draft(client, org)
    early = _amend(client, draft["id"])
    assert early.status_code == 409 and "Only an active project" in early.json()["detail"]
    pid = _activate(client, draft["id"])["id"]
    no_file = client.post(
        f"/api/projects/{pid}/authorization", data={"terms": json.dumps({"note": "extend"})}
    )
    assert no_file.status_code == 422
    assert _amend(client, pid, note="").status_code == 422
    assert _amend(client, pid, techniques={"flying": True}).status_code == 422
    assert _amend(client, pid, target_ids=[str(uuid.uuid4())]).status_code == 422
    unknown = _amend(client, pid, surprise=True)
    assert unknown.status_code == 422 and "surprise" in unknown.json()["detail"]
    start = datetime.now(UTC) + timedelta(days=30)
    assert _amend(client, pid, window_start=start.isoformat()).status_code == 400
    assert [v["version"] for v in client.get(f"/api/projects/{pid}/authorizations").json()] == [1]


# ── the gate ─────────────────────────────────────────────────────────────────


def test_a_target_added_after_activation_waits_for_an_amendment(client, db, org, lead) -> None:
    draft = _draft(client, org)
    first = _target(db, uuid.UUID(draft["id"]))
    pid = _activate(client, draft["id"])["id"]
    assert _gate(first.id) == []
    second = _target(db, uuid.UUID(pid), host="api.example.test")
    reasons = _gate(second.id)
    assert (
        len(reasons) == 1
        and "not in the scope of the project's authorization (version 1)" in reasons[0]
    )
    # An amendment that names only the first target does not add the second.
    assert _amend(client, pid, target_ids=[str(first.id)]).status_code == 201
    assert "version 2" in _gate(second.id)[0]
    assert (
        _amend(client, pid, note="api.example.test added by the client's letter.").status_code
        == 201
    )
    assert _gate(second.id) == [] and _gate(first.id) == []
    # The address authorized is the address tested.
    with get_sessionmaker()() as s:
        moved = s.get(Target, second.id)
        moved.base_url, moved.hostname = "https://other.example.test", "other.example.test"
        s.commit()
    assert "names https://api.example.test" in _gate(second.id)[0]


def test_hosts_out_of_scope_and_the_hours_of_the_day_are_held(client, db, org, lead) -> None:
    draft = _draft(client, org)
    target = _target(db, uuid.UUID(draft["id"]))
    pid = _activate(
        client,
        draft["id"],
        daily_hours={"from": "22:00", "to": "05:00", "days": [1, 2, 3, 4, 5]},
    )["id"]
    with get_sessionmaker()() as s:
        row = s.get(Target, target.id)
        record = row.project.authorization
        day = record.window_start.astimezone(UTC).date() + timedelta(days=1)
        # 22:00 to 05:00 in Jakarta (UTC+7) is 15:00 to 22:00 UTC, on the days
        # the period starts on there.
        inside = [
            datetime(day.year, day.month, day.day, 16, 0, tzinfo=UTC) + timedelta(days=n)
            for n in range(7)
        ]
        seen = {
            when.astimezone(authorization._zone("Asia/Jakarta")).isoweekday(): evaluate_target(
                row, when
            ).reasons
            for when in inside
            if record.window_start <= when < record.window_end
        }
    assert seen, "the window has no day to ask about"
    for weekday, reasons in seen.items():
        if weekday <= 5:
            assert reasons == [], (weekday, reasons)
        else:
            assert (
                "Outside the hours of the day" in reasons[0]
                and "22:00 to 05:00 Asia/Jakarta" in reasons[0]
            )
    assert (
        _amend(client, pid, out_of_scope=["*.example.test"], clear_daily_hours=True).status_code
        == 201
    )
    reasons = _gate(target.id)
    assert (
        len(reasons) == 1
        and "out of scope by the project's authorization (version 2): *.example.test" in reasons[0]
    )


@pytest.mark.parametrize(
    ("daily", "local", "allowed"),
    [
        ({"from": "09:00", "to": "17:00", "days": [1]}, "2026-12-14T09:00", True),  # a Monday
        ({"from": "09:00", "to": "17:00", "days": [1]}, "2026-12-14T17:00", False),
        ({"from": "09:00", "to": "17:00", "days": [1]}, "2026-12-15T10:00", False),
        # Past midnight: Friday's period ends on Saturday morning.
        ({"from": "22:00", "to": "05:00", "days": [5]}, "2026-12-18T23:30", True),
        ({"from": "22:00", "to": "05:00", "days": [5]}, "2026-12-19T04:59", True),
        ({"from": "22:00", "to": "05:00", "days": [5]}, "2026-12-19T05:00", False),
        ({"from": "22:00", "to": "05:00", "days": [5]}, "2026-12-19T23:00", False),
        ({"from": "22:00", "to": "05:00", "days": [5]}, "2026-12-18T04:00", False),
        (None, "2026-12-19T12:00", True),
    ],
)
def test_the_hours_of_the_day_are_read_in_the_projects_zone(daily, local, allowed) -> None:
    zone = authorization._zone("Asia/Jakarta")
    when = datetime.fromisoformat(local).replace(tzinfo=zone)
    assert authorization.within_hours(daily, "Asia/Jakarta", when.astimezone(UTC)) is allowed


@pytest.mark.parametrize(
    ("host", "entry"),
    [
        ("db.example.test", "db.example.test"),
        ("DB.Example.test.", "db.example.test"),
        ("old.legacy.example.test", "*.legacy.example.test"),
        ("legacy.example.test", None),
        ("10.9.3.4", "10.9.0.0/16"),
        ("10.8.3.4", None),
        ("[2001:db8::5]", "2001:db8::/32"),
        ("app.example.test", None),
    ],
)
def test_a_host_out_of_scope_is_matched_by_name_wildcard_and_network(host, entry) -> None:
    listed = authorization.hosts(
        ["db.example.test", "*.legacy.example.test", "10.9.0.0/16", "2001:db8::/32"]
    )
    assert authorization.host_denied(listed, host) == entry


def test_the_transport_refuses_what_the_record_puts_out_of_scope() -> None:
    now = datetime(2026, 12, 14, 3, 0, tzinfo=UTC)  # 10:00 on a Monday in Jakarta
    ctx = EgressContext(
        allowed_hosts=frozenset({"app.example.test", "pay.example.test"}),
        window_start=now - timedelta(days=1),
        window_end=now + timedelta(days=1),
        allow_private_ips=True,  # the documentation addresses below are not public ones
        out_of_scope=("pay.example.test", "203.0.113.0/24"),
        daily_hours=("09:00", "17:00", (1, 2, 3, 4, 5)),
        timezone="Asia/Jakarta",
    )
    assert evaluate(ctx, "app.example.test", ["198.51.100.7"], now, 443).allowed
    by_name = evaluate(ctx, "pay.example.test", ["198.51.100.8"], now, 443)
    assert (
        not by_name.allowed and "out of scope by the project's authorization" in by_name.reasons[0]
    )
    # A name in scope that resolves into a network out of scope is refused too.
    by_address = evaluate(ctx, "app.example.test", ["203.0.113.9"], now, 443)
    assert not by_address.allowed and "203.0.113.9 is out of scope" in by_address.reasons[0]
    late = evaluate(ctx, "app.example.test", ["198.51.100.7"], now + timedelta(hours=8), 443)
    assert late.reasons == ["outside the hours of the day the authorization allows"]


def test_the_gate_asks_the_record_whatever_wrote_the_project(client, db, org, lead) -> None:
    """The API refuses a change beyond the record. A change that reaches the
    row some other way is refused by the gate."""
    draft = _draft(client, org)
    target = _target(db, uuid.UUID(draft["id"]))
    pid = _activate(client, draft["id"])["id"]
    assert _gate(target.id) == []
    with get_sessionmaker()() as s:
        project = s.get(Project, uuid.UUID(pid))
        project.allow_port_scan = True
        project.window_end = project.window_end + timedelta(days=30)
        s.commit()
    reasons = _gate(target.id)
    assert any("window closes after its authorization (version 1)" in r for r in reasons)
    assert any(
        "allows port scans, which its authorization (version 1) does not cover" in r
        for r in reasons
    )
    with get_sessionmaker()() as s:
        project = s.get(Project, uuid.UUID(pid))
        project.allow_port_scan = False
        project.window_end = project.authorization.window_end
        other = Document(
            kind="roe", filename="other.pdf", content_type="application/pdf", size=1,
            sha256=hashlib.sha256(b"x").hexdigest(), data=b"x", uploaded_by=lead.id,
        )  # fmt: skip
        s.add(other)
        s.flush()
        project.roe_document_id = other.id
        s.commit()
    assert (
        "are not the document its authorization (version 1) was recorded with"
        in _gate(target.id)[0]
    )
    # A project that is active with no record at all is refused outright.
    with get_sessionmaker()() as s:
        s.execute(text("UPDATE projects SET authorization_id = NULL WHERE id = :id"), {"id": pid})
        s.commit()
    assert authorization.NO_RECORD in _gate(target.id)


def test_a_document_whose_stored_bytes_changed_stops_an_approval(
    client, db, org, lead, vuln_server
) -> None:
    draft = _draft(client, org)
    client.patch(f"/api/projects/{draft['id']}", json={"allow_private_ips": True})
    with get_sessionmaker()() as s:
        target = Target(
            project_id=uuid.UUID(draft["id"]), type="web_app", label="Local test app",
            base_url=f"http://localhost:{vuln_server}", hostname="localhost",
            verification_token="x", created_by=lead.id,
            verification_status=VerificationStatus.VERIFIED,
            verification_method=VerificationMethod.SIGNED_LETTER,
            verified_at=datetime.now(UTC), verified_by=lead.id, status=TargetStatus.READY,
        )  # fmt: skip
        s.add(target)
        s.commit()
        target_id = target.id
    _activate(client, draft["id"])
    planned = client.post(f"/api/targets/{target_id}/scans", json={"profile": "quick"})
    assert planned.status_code in (200, 201), planned.text
    with get_sessionmaker()() as s:
        record = s.scalars(select(Authorization)).one()
        assert authorization.stored_document_intact(s, record)
        # The file is replaced under the record; its stored hash is left.
        s.execute(
            text("UPDATE documents SET data = :d WHERE id = :id"),
            {"d": b"%PDF-1.4 a different document", "id": record.document_id},
        )
        s.commit()
        assert not authorization.stored_document_intact(s, record)
    refused = client.post(f"/api/scans/{planned.json()['id']}/approve", json={})
    assert refused.status_code == 409, refused.text
    assert authorization.TAMPERED in refused.json()["detail"]["reasons"]
    blocked = db.scalars(select(AuditLog).where(AuditLog.action == "scan.blocked")).one()
    assert blocked.details["at"] == "approval"
    assert blocked.details["recorded_sha256"] == hashlib.sha256(ROE).hexdigest()


def test_an_approval_names_the_plan_and_the_version_it_was_given_under(
    client, db, org, lead, vuln_server
) -> None:
    draft = _draft(client, org)
    client.patch(f"/api/projects/{draft['id']}", json={"allow_private_ips": True})
    with get_sessionmaker()() as s:
        target = Target(
            project_id=uuid.UUID(draft["id"]), type="web_app", label="Local test app",
            base_url=f"http://localhost:{vuln_server}", hostname="localhost",
            verification_token="x", created_by=lead.id,
            verification_status=VerificationStatus.VERIFIED,
            verification_method=VerificationMethod.SIGNED_LETTER,
            verified_at=datetime.now(UTC), verified_by=lead.id, status=TargetStatus.READY,
        )  # fmt: skip
        s.add(target)
        s.commit()
        target_id = target.id
    pid = _activate(client, draft["id"])["id"]
    assert _amend(client, pid, note="Hours agreed by letter.").status_code == 201
    planned = client.post(f"/api/targets/{target_id}/scans", json={"profile": "quick"}).json()
    approved = client.post(f"/api/scans/{planned['id']}/approve", json={})
    assert approved.status_code == 200, approved.text
    from app.models import Scan
    from app.scanning import approval, dispatch

    dispatch.wait_idle(60)
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "scan.approve")).one()
    assert entry.details["authorization_version"] == 2
    with get_sessionmaker()() as s:
        scan = s.get(Scan, uuid.UUID(planned["id"]))
        assert entry.details["plan_sha256"] == approval.plan_hash(scan.plan)
        assert len(entry.details["plan_sha256"]) == 64


# ── a record is kept ─────────────────────────────────────────────────────────


def test_no_version_is_changed_or_removed(client, db, org, lead) -> None:
    _activate(client, _draft(client, org)["id"])
    for statement in (
        "UPDATE authorizations SET approver_name = 'Somebody Else'",
        "UPDATE authorizations SET window_end = window_end + interval '1 year'",
        "DELETE FROM authorizations",
        "TRUNCATE authorizations CASCADE",
    ):
        with get_sessionmaker()() as s, pytest.raises(DBAPIError) as refused:
            s.execute(text(statement))
            s.commit()
        assert "append-only" in str(refused.value)
    assert db.scalars(select(Authorization.approver_name)).one() == "Jane Client"


def test_the_record_and_its_documents_are_kept_when_the_project_is_deleted(
    client, db, org, lead, make_user, login
) -> None:
    pid = _activate(client, _draft(client, org)["id"])["id"]
    assert _amend(client, pid, note="Extended by letter.").status_code == 201
    kept_documents = {
        v["document_id"] for v in client.get(f"/api/projects/{pid}/authorizations").json()
    }
    assert len(kept_documents) == 2
    login(make_user(Role.ADMIN))
    assert client.delete(f"/api/projects/{pid}").status_code == 204
    assert client.get(f"/api/projects/{pid}").status_code == 404
    left = client.get("/api/authorizations", params={"deleted": True}).json()
    assert [(v["version"], v["project_exists"], v["in_force"]) for v in left] == [
        (2, False, False),
        (1, False, False),
    ]
    assert (
        left[0]["project_name"] == "Portal assessment"
        and left[0]["organization_name"] == "Acme Corp"
    )
    assert client.get("/api/authorizations", params={"deleted": False}).json() == []
    for document_id in kept_documents:
        got = client.get(f"/api/documents/{document_id}")
        assert got.status_code == 200 and got.content in (ROE, LETTER)
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "project.delete")).one()
    assert entry.details["kept"] == {"authorization_versions": 2, "documents": 2}


def test_records_across_projects_are_for_those_who_read_the_audit_log(
    client, org, lead, make_user, login
) -> None:
    _activate(client, _draft(client, org)["id"])
    assert [v["version"] for v in client.get("/api/authorizations").json()] == [1]
    login(make_user(Role.TESTER))
    assert client.get("/api/authorizations").status_code == 403


# ── records for the projects that were there before ──────────────────────────


def test_the_migration_gives_an_existing_project_version_one_from_its_fields(db, org, lead) -> None:
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "0078_authorizations.py"
    spec = importlib.util.spec_from_file_location("m0078", path)
    assert spec and spec.loader
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    now = datetime.now(UTC)
    with get_sessionmaker()() as s:
        doc = Document(
            kind="roe", filename="old-roe.pdf", content_type="application/pdf", size=len(ROE),
            sha256=hashlib.sha256(ROE).hexdigest(), data=ROE, uploaded_by=lead.id,
        )  # fmt: skip
        s.add(doc)
        s.flush()
        project = Project(
            organization_id=org.id, name="Before records", created_by=lead.id, status="active",
            window_start=now - timedelta(days=1), window_end=now + timedelta(days=1),
            roe_document_id=doc.id, roe_signed_by="Old Signer", roe_signed_on=now.date(),
            allow_port_scan=True, allow_destructive=True,
        )  # fmt: skip
        s.add(project)
        s.flush()
        s.add(
            Target(
                project_id=project.id,
                type="web_app",
                label="x",
                base_url="https://old.example.test",
                hostname="old.example.test",
                verification_token="t",
                created_by=lead.id,
            )  # fmt: skip
        )
        s.commit()
        pid = project.id
        s.execute(text(migration.BACKFILL.replace("__ONLY__", "AND p.id = :id")), {"id": pid})
        s.execute(text(migration.POINT_PROJECTS))
        s.commit()
    with get_sessionmaker()() as s:
        project = s.get(Project, pid)
        record = project.authorization
        assert record is not None and record.version == 1 and record.origin == "migration"
        assert record.approver_name == "Old Signer" and record.project_name == "Before records"
        assert record.organization_name == "Acme Corp"
        assert record.document_sha256 == hashlib.sha256(ROE).hexdigest()
        assert record.techniques["port_scan"] is True and record.techniques["destructive"] is True
        assert record.techniques["proof"] is False
        assert [t["hostname"] for t in record.scope] == ["old.example.test"]
        assert record.window_end == project.window_end
        assert "Nobody was asked again" in record.note
        # And the gate is content with what the migration wrote.
        assert authorization.exceeded(project, record) == []
