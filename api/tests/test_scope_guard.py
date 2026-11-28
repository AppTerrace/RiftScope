"""Who may widen what a scan reaches, and what nobody may (T7).

Three things were open. The switches that say a project's Rules of
Engagement allow private addresses, the metadata address, port scans, proof
of impact, a filter's bypass, a model's requests or a design document to a
model were set by one PATCH that an API token could send. Nothing stood
above a project: on an installation that tests other people's systems, a
name the user controls plus the private-address switch pointed the scanner
at the installation's own network. And ownership was proven once and never
asked about again.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app import verification
from app.config import get_settings
from app.enums import VerificationMethod
from app.rbac import Role
from app.scanning.policy import EgressContext, evaluate
from tests.conftest import FakeFetcher, FakeResolver

SWITCHES = (
    "allow_private_ips",
    "allow_metadata_ip",
    "allow_port_scan",
    "allow_proof",
    "filters_in_scope",
    "allow_model_requests",
    "allow_design_to_model",
)


# ── a switch that widens is a person's ───────────────────────────────────────


def _token(client, *, read_only: bool = False) -> str:
    r = client.post("/api/tokens", json={"name": "pipeline", "read_only": read_only})
    assert r.status_code == 201, r.text
    return r.json()["token"]


@pytest.mark.parametrize("switch", SWITCHES)
def test_an_api_token_cannot_turn_a_scope_switch_on(
    switch, client, make_user, login, make_project
) -> None:
    lead = make_user(Role.LEAD)
    project = make_project()
    login(lead)
    token = _token(client)
    client.cookies.clear()
    bearer = {"Authorization": f"Bearer {token}"}
    r = client.patch(f"/api/projects/{project.id}", json={switch: True}, headers=bearer)
    assert r.status_code == 403, r.text
    assert "needs a signed-in person" in r.json()["detail"] and switch in r.json()["detail"]
    # What does not widen, a token still changes.
    renamed = client.patch(f"/api/projects/{project.id}", json={"description": "x"}, headers=bearer)
    assert renamed.status_code == 200, renamed.text


def test_a_person_turns_it_on_and_a_token_may_turn_it_off(
    client, make_user, login, make_project
) -> None:
    lead = make_user(Role.LEAD)
    project = make_project()
    login(lead)
    token = _token(client)
    on = client.patch(f"/api/projects/{project.id}", json={"allow_private_ips": True})
    assert on.status_code == 200 and on.json()["allow_private_ips"] is True
    client.cookies.clear()
    bearer = {"Authorization": f"Bearer {token}"}
    # Sending what is already so widens nothing.
    same = client.patch(
        f"/api/projects/{project.id}", json={"allow_private_ips": True}, headers=bearer
    )
    assert same.status_code == 200
    off = client.patch(
        f"/api/projects/{project.id}", json={"allow_private_ips": False}, headers=bearer
    )
    assert off.status_code == 200 and off.json()["allow_private_ips"] is False


# ── what no project can allow ────────────────────────────────────────────────


@pytest.fixture
def denied(monkeypatch):
    def _set(value: str) -> None:
        monkeypatch.setenv("RS_SCAN_DENIED_NETWORKS", value)
        get_settings.cache_clear()

    yield _set
    get_settings.cache_clear()


def _ctx(**kw) -> EgressContext:
    now = datetime.now(UTC)
    return EgressContext(
        allowed_hosts=frozenset({"app.test"}),
        allowed_ports=frozenset({443}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
        **kw,
    )


def test_the_installations_deny_list_stands_above_a_projects_switch(denied) -> None:
    open_project = _ctx(allow_private_ips=True)
    assert evaluate(open_project, "app.test", ["10.1.2.3"], datetime.now(UTC), 443).allowed
    denied("10.0.0.0/8, fd00::/8")
    refused = evaluate(open_project, "app.test", ["10.1.2.3"], datetime.now(UTC), 443)
    assert not refused.allowed and "no project can allow it" in refused.reasons[0]
    assert not evaluate(open_project, "app.test", ["fd00::1"], datetime.now(UTC), 443).allowed
    # Another private network, and a public address, are judged as before.
    assert evaluate(open_project, "app.test", ["192.168.1.9"], datetime.now(UTC), 443).allowed
    assert evaluate(_ctx(), "app.test", ["93.184.216.34"], datetime.now(UTC), 443).allowed
    # One address of several on the list refuses the request.
    assert not evaluate(
        open_project, "app.test", ["93.184.216.34", "10.9.9.9"], datetime.now(UTC), 443
    ).allowed


def test_a_list_that_cannot_be_read_refuses_everything(denied) -> None:
    denied("10.0.0.0/8, not-a-network")
    assert not evaluate(_ctx(), "app.test", ["93.184.216.34"], datetime.now(UTC), 443).allowed


def test_the_ownership_fetch_is_held_to_the_list_too(denied) -> None:
    policy = verification.FetchPolicy(allow_private_ips=True)
    assert verification.address_allowed("10.1.2.3", policy)
    denied("10.0.0.0/8")
    assert not verification.address_allowed("10.1.2.3", policy)


# ── ownership, asked about again ─────────────────────────────────────────────


def _awaiting(client, target) -> str:
    r = client.post(f"/api/targets/{target.id}/scans", json={})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_a_dns_proof_that_is_gone_refuses_the_approval(
    client, make_user, login, make_target, db, monkeypatch
) -> None:
    target = make_target(ready=True)
    target.verification_method = VerificationMethod.DNS_TXT
    db.commit()
    name = verification.dns_record_name(target.hostname)
    monkeypatch.setattr(
        verification, "default_resolver", FakeResolver({name: [target.verification_token]})
    )
    login(make_user(Role.LEAD))
    # While the record stands, approving is as it was.
    ok = client.post(f"/api/scans/{_awaiting(client, target)}/approve", json={})
    assert ok.status_code == 200, ok.text
    client.post(f"/api/scans/{ok.json()['id']}/stop")

    # The record is taken down: the name may be somebody else's now.
    monkeypatch.setattr(verification, "default_resolver", FakeResolver({}))
    waiting = _awaiting(client, target)
    refused = client.post(f"/api/scans/{waiting}/approve", json={})
    assert refused.status_code == 409, refused.text
    detail = refused.json()["detail"]
    assert detail["message"] == "Ownership of the target could not be proven again"
    assert "No TXT record found" in detail["reasons"][0]
    # The plan is left waiting, not closed: the record put back, it is approved.
    assert client.get(f"/api/scans/{waiting}").json()["status"] == "awaiting_approval"
    monkeypatch.setattr(
        verification, "default_resolver", FakeResolver({name: [target.verification_token]})
    )
    assert client.post(f"/api/scans/{waiting}/approve", json={}).status_code == 200


def test_a_challenge_file_is_asked_for_again_and_a_letter_is_not(
    client, make_user, login, make_target, db, monkeypatch
) -> None:
    by_file = make_target(ready=True)
    by_file.verification_method = VerificationMethod.WELL_KNOWN
    db.commit()
    monkeypatch.setattr(verification, "default_fetcher", FakeFetcher({}))
    login(make_user(Role.LEAD))
    refused = client.post(f"/api/scans/{_awaiting(client, by_file)}/approve", json={})
    assert refused.status_code == 409
    assert "could not be proven again" in refused.json()["detail"]["message"]

    # A signed letter was reviewed by a person and is not a thing to fetch.
    by_letter = make_target(ready=True)
    assert verification.proven_again(by_letter) is None
