"""A host a login signs in at is named in the authorization on record
(matrix row A2c).

A sign-in host (single sign-on, the address a token is renewed at) is not
the target and has no proof of ownership of its own: it is somewhere the
scan's browser types a password. Which hosts those may be is the client's to
say, so the record says it: collected at activation, added by amendment.
"""

from __future__ import annotations

import importlib.util
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import text

from app import authorization
from app.db import get_sessionmaker
from app.models import Authorization, Project, Target, TargetIdentity
from app.rbac import Role
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import EgressDenied, ScopedHttpClient
from tests.test_authorization import _activate, _amend, _draft, _gate, _target

BROWSER = {
    "kind": "browser",
    "login_url": "https://app.example.test/login",
    "username": "mira",
    "secret": "pw-12345",
}


@pytest.fixture
def lead(make_user, login):
    user = make_user(Role.ADMIN, email="lead@example.test")
    login(user)
    return user


def _record(client, project_id: str) -> dict:
    return client.get(f"/api/projects/{project_id}").json()["authorization"]


def test_activation_records_the_sign_in_hosts_the_logins_have(client, db, org, lead) -> None:
    project = _draft(client, org)
    target = _target(db, project["id"])
    # A draft has no record yet: its logins are set up freely.
    saved = client.put(
        f"/api/targets/{target.id}/auth",
        json={**BROWSER, "sign_in_hosts": ["Login.Example.test", "sso.example.test:8443"]},
    )
    assert saved.status_code == 200, saved.text
    account = client.post(f"/api/targets/{target.id}/identities", json={"label": "auditor"})
    assert account.status_code == 201, account.text
    second = client.put(
        f"/api/targets/{target.id}/identities/{account.json()['id']}",
        json={**BROWSER, "username": "aud", "sign_in_hosts": ["idp.example.test"]},
    )
    assert second.status_code == 200, second.text

    _activate(client, project["id"])
    # Names, without the port: the record says whose host, the login which port.
    assert _record(client, project["id"])["sign_in_hosts"] == [
        "idp.example.test",
        "login.example.test",
        "sso.example.test",
    ]
    assert _gate(target.id) == []


def test_a_login_cannot_sign_in_at_a_host_the_record_does_not_name(client, db, org, lead) -> None:
    project = _draft(client, org)
    target = _target(db, project["id"])
    _activate(client, project["id"])
    assert _record(client, project["id"])["sign_in_hosts"] == []
    address = f"/api/targets/{target.id}/auth"

    refused = client.put(address, json={**BROWSER, "sign_in_hosts": ["login.example.test"]})
    assert refused.status_code == 409, refused.text
    assert "does not name login.example.test as a sign-in host" in refused.json()["detail"]
    assert "amendment" in refused.json()["detail"]
    # Nothing was saved.
    assert client.get(address).json()["kind"] == "none"
    # Without another host the login is the team's to set.
    assert client.put(address, json=BROWSER).status_code == 200

    amended = _amend(client, project["id"], sign_in_hosts=["login.example.test"])
    assert amended.status_code == 201, amended.text
    assert _record(client, project["id"])["sign_in_hosts"] == ["login.example.test"]
    named = client.put(address, json={**BROWSER, "sign_in_hosts": ["login.example.test:8443"]})
    assert named.status_code == 200, named.text
    assert _gate(target.id) == []
    # The same for a further account of the target.
    account = client.post(f"/api/targets/{target.id}/identities", json={"label": "auditor"})
    other = client.put(
        f"/api/targets/{target.id}/identities/{account.json()['id']}",
        json={**BROWSER, "sign_in_hosts": ["elsewhere.example.test"]},
    )
    assert other.status_code == 409 and "elsewhere.example.test" in other.json()["detail"]


def test_the_gate_asks_the_record_about_sign_in_hosts_whatever_wrote_the_login(
    client, db, org, lead
) -> None:
    project = _draft(client, org)
    target = _target(db, project["id"])
    _activate(client, project["id"])
    with get_sessionmaker()() as s:
        row = s.get(Target, target.id)
        row.auth_config = {"sign_in_hosts": ["login.example.test"]}
        s.add(
            TargetIdentity(
                project_id=row.project_id,
                target_id=row.id,
                label="auditor",
                auth_config={"sign_in_hosts": ["idp.example.test:8443"]},
            )
        )
        s.commit()
    reasons = _gate(target.id)
    assert len(reasons) == 1, reasons
    assert "signs in at login.example.test, idp.example.test" in reasons[0]
    assert "(version 1) does not name as a sign-in host" in reasons[0]

    assert (
        _amend(
            client, project["id"], sign_in_hosts=["login.example.test", "idp.example.test"]
        ).status_code
        == 201
    )
    assert _gate(target.id) == []
    # A host the signatory takes back stops the target that still uses it.
    assert _amend(client, project["id"], sign_in_hosts=["idp.example.test"]).status_code == 201
    assert "signs in at login.example.test" in _gate(target.id)[0]


def test_a_sign_in_host_in_a_record_is_an_exact_name(client, db, org, lead) -> None:
    assert authorization.sign_in_names([" Login.Example.com. ", "login.example.com:8443", ""]) == [
        "login.example.com"
    ]
    for bad in ("*.example.com", "https://login.example.com", "login.example.com/path", "a b"):
        with pytest.raises(authorization.Invalid, match="not a host name"):
            authorization.sign_in_names([bad])
    project = _draft(client, org)
    _target(db, project["id"])
    _activate(client, project["id"])
    refused = _amend(client, project["id"], sign_in_hosts=["*.example.test"])
    assert refused.status_code == 422 and "not a host name" in refused.text


def _client_with(permitted: frozenset[str] | None) -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"app.example.test"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allowed_ports=frozenset({443}),
            sign_in_permitted=permitted,
        ),
        rate_limiter=RateLimiter(1000.0),
        timeout=5.0,
        user_agent="RiftScope-test/1.0",
    )


def test_the_transport_admits_a_sign_in_host_only_where_the_record_names_it() -> None:
    asked = frozenset({"login.example.test", "evil.example.test:8443"})
    held = _client_with(frozenset({"login.example.test"}))
    ctx = held.login_context(asked)
    assert ctx.allowed_hosts == {"app.example.test", "login.example.test"}
    # The port of a host the record does not name is not opened either.
    assert ctx.allowed_ports == {443}
    with pytest.raises(EgressDenied) as denied:
        held.admit_login("GET", "https://evil.example.test:8443/authorize", asked)
    assert denied.value.reasons == [
        "a sign-in host the project's authorization on record does not name"
    ]
    with pytest.raises(EgressDenied) as denied:
        held.admit_login("GET", "https://other.example.test/", asked)
    assert denied.value.reasons == ["not the target, and not a sign-in host of its login"]
    # A record that names none admits none.
    assert _client_with(frozenset()).login_context(asked).allowed_hosts == {"app.example.test"}
    # No record to ask (a context made by hand): the login's own settings, as before.
    free = _client_with(None).login_context(asked)
    assert free.allowed_hosts == {"app.example.test", "login.example.test", "evil.example.test"}
    assert free.allowed_ports == {443, 8443}


def test_the_upgrade_adds_the_hosts_of_existing_logins_as_a_new_version(
    client, db, org, lead
) -> None:
    path = (
        Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "0080_sign_in_hosts_on_record.py"
    )
    spec = importlib.util.spec_from_file_location("m0080", path)
    assert spec and spec.loader
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    # Two active projects as an installation has them before the upgrade:
    # one whose logins sign in elsewhere, one whose logins do not.
    first = _draft(client, org, name="Signs in elsewhere")
    with_sso = _target(db, first["id"], host="sso-app.example.test")
    _activate(client, first["id"], rate_ceiling=7, emergency_contact="SOC")
    second = _draft(client, org, name="Signs in at home")
    _target(db, second["id"], host="plain.example.test")
    _activate(client, second["id"])
    with get_sessionmaker()() as s:
        row = s.get(Target, with_sso.id)
        row.auth_config = {"sign_in_hosts": ["Login.Example.test:8443", "idp.example.test"]}
        s.add(
            TargetIdentity(
                project_id=row.project_id,
                target_id=row.id,
                label="auditor",
                auth_config={"sign_in_hosts": ["idp.example.test", "third.example.test"]},
            )
        )
        s.commit()
    assert "does not name as a sign-in host" in _gate(with_sso.id)[0]

    def upgrade() -> None:
        with get_sessionmaker()() as s:
            s.execute(text(migration.NEXT_VERSION), {"note": migration.NOTE})
            s.execute(text(migration.POINT_PROJECTS), {"note": migration.NOTE})
            s.commit()

    upgrade()
    with get_sessionmaker()() as s:
        project = s.get(Project, first["id"])
        record = project.authorization
        assert record.version == 2 and record.origin == "migration"
        assert record.sign_in_hosts == [
            "idp.example.test",
            "login.example.test",
            "third.example.test",
        ]
        assert "Nobody was asked again" in record.note
        # Everything else is the version before, word for word.
        before = s.query(Authorization).filter_by(project_id=project.id, version=1).one()
        for column in (
            "scope", "techniques", "window_start", "window_end", "timezone", "rate_ceiling",
            "emergency_contact", "document_id", "document_sha256", "approver_name", "signed_on",
            "out_of_scope", "daily_hours",
        ):  # fmt: skip
            assert getattr(record, column) == getattr(before, column), column
        assert before.sign_in_hosts == []  # and version 1 is as it was
        # The project whose logins sign in nowhere else got no version.
        assert s.get(Project, second["id"]).authorization.version == 1
    assert _gate(with_sso.id) == []
    # Run again, it adds nothing.
    upgrade()
    with get_sessionmaker()() as s:
        assert s.get(Project, first["id"]).authorization.version == 2
