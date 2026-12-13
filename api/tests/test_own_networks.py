"""No scan is sent to the installation itself (matrix row A2c).

``RS_SCAN_DENIED_NETWORKS`` is ``auto`` unless the operator says otherwise:
the loopback addresses of the process that scans and, in a container, the
networks it sits on. These tests set it; the others run with ``none``,
because their targets are servers on this machine (tests/conftest.py).
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime, timedelta

import pytest

from app import system_check
from app.config import Settings, get_settings
from app.scanning import own_networks, policy
from app.scanning.policy import EgressContext, evaluate


@pytest.fixture
def denied(monkeypatch):
    def _set(value: str, *, own: tuple[str, ...] | None = None) -> None:
        monkeypatch.setenv("RS_SCAN_DENIED_NETWORKS", value)
        get_settings.cache_clear()
        if own is not None:
            networks = tuple(ipaddress.ip_network(n) for n in own)
            monkeypatch.setattr(own_networks, "own", lambda: networks)

    yield _set
    get_settings.cache_clear()


def _ctx(**kw) -> EgressContext:
    now = datetime.now(UTC)
    return EgressContext(
        allowed_hosts=frozenset({"app.test"}),
        allowed_ports=frozenset({443}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
        allow_private_ips=True,
        **kw,
    )


def _if(*entries: str):
    return [ipaddress.ip_interface(e) for e in entries]


def test_an_installation_denies_its_own_addresses_unless_told_otherwise(monkeypatch) -> None:
    monkeypatch.delenv("RS_SCAN_DENIED_NETWORKS", raising=False)
    assert Settings.model_fields["scan_denied_networks"].default == "auto"


def test_in_a_container_the_networks_it_sits_on_are_the_installations() -> None:
    found = _if("127.0.0.1/8", "172.20.0.5/16", "10.89.3.2/24", "fd12:3456::5/64", "::1/128")
    assert [str(n) for n in own_networks.derive(found, container=True)] == [
        "127.0.0.0/8",
        "::1/128",
        "172.20.0.0/16",
        "10.89.3.0/24",
        "fd12:3456::/64",
    ]


def test_outside_a_container_only_the_machines_own_addresses_are() -> None:
    # The network a machine is plugged into is as often where the targets are.
    found = _if("127.0.0.1/8", "192.168.1.20/24", "2001:db8::20/64")
    assert [str(n) for n in own_networks.derive(found, container=False)] == [
        "127.0.0.0/8",
        "::1/128",
        "192.168.1.20/32",
        "2001:db8::20/128",
    ]


def test_an_interface_whose_network_is_everything_denies_its_own_address_only() -> None:
    assert [str(n) for n in own_networks.derive(_if("203.0.113.9/0"), container=True)][2:] == [
        "203.0.113.9/32"
    ]


def test_this_machines_interfaces_can_be_read() -> None:
    found = own_networks.interfaces()
    assert any(i.ip.is_loopback for i in found), found
    assert own_networks.LOOPBACK[0] in own_networks.derive(found, container=False)


def test_what_the_setting_comes_to(denied) -> None:
    own = ("127.0.0.0/8", "::1/128", "172.20.0.0/16")
    denied("auto", own=own)
    assert [str(n) for n in policy.denied_networks()] == list(own)
    denied("auto, 10.9.0.0/16, 172.20.0.0/16", own=own)
    assert [str(n) for n in policy.denied_networks()] == [
        "10.9.0.0/16",
        "172.20.0.0/16",
        "127.0.0.0/8",
        "::1/128",
    ]
    denied("10.9.0.0/16", own=own)  # a list without auto is the list
    assert [str(n) for n in policy.denied_networks()] == ["10.9.0.0/16"]
    for nothing in ("none", "", " NONE "):
        denied(nothing, own=own)
        assert policy.denied_networks() == ()
    denied("auto, not-a-network", own=own)  # unreadable: every address
    assert policy._denied_here("8.8.8.8") and policy._denied_here("2001:db8::1")


def test_no_project_reaches_the_installation_itself(denied) -> None:
    denied("auto", own=("127.0.0.0/8", "::1/128", "172.20.0.0/16"))
    now = datetime.now(UTC)
    for address in ("127.0.0.1", "172.20.0.3", "::1", "::ffff:172.20.0.3"):
        decision = evaluate(_ctx(), "app.test", [address], now, 443)
        assert not decision.allowed, address
        assert "RS_SCAN_DENIED_NETWORKS" in decision.reasons[0]
        assert "no project can allow it" in decision.reasons[0]
    # A private address that is not the installation's is the project's to allow.
    assert evaluate(_ctx(), "app.test", ["10.0.0.7"], now, 443).allowed


def test_the_sample_projects_practice_target_is_the_installations_own(denied) -> None:
    denied("auto, 10.9.0.0/16", own=("127.0.0.0/8", "::1/128", "172.20.0.0/16"))
    now = datetime.now(UTC)
    assert evaluate(_ctx(practice=True), "app.test", ["172.20.0.3"], now, 443).allowed
    # What the operator listed stands for the sample project too.
    listed = evaluate(_ctx(practice=True), "app.test", ["10.9.0.3"], now, 443)
    assert not listed.allowed and "RS_SCAN_DENIED_NETWORKS" in listed.reasons[0]


def test_the_system_check_says_what_is_denied(denied) -> None:
    denied("auto", own=("127.0.0.0/8", "::1/128", "172.20.0.0/16"))
    facts = system_check.denied_facts()
    assert facts == {"setting": "auto", "networks": ["127.0.0.0/8", "::1/128", "172.20.0.0/16"]}
    check = system_check._denied(facts, "", "denied")
    assert check.state == system_check.OK
    assert "172.20.0.0/16" in check.says and "RS_SCAN_DENIED_NETWORKS=auto" in check.says
    denied("none")
    check = system_check._denied(system_check.denied_facts(), "", "denied")
    assert check.state == system_check.WARNING and "lab" in check.fix


def test_a_process_that_scans_says_at_start_what_a_weakened_setting_removes(
    denied, monkeypatch
) -> None:
    for name in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        monkeypatch.delenv(name, raising=False)
    # The engine hold has a line of its own here (tests/test_engine_hold.py),
    # and the suite runs with it off: this test is of the other two settings.
    monkeypatch.setattr(
        system_check, "hold_facts", lambda: {"mode": "auto", "works": True, "why": ""}
    )
    denied("auto", own=("127.0.0.0/8",))
    assert system_check.egress_warnings() == []
    denied("none")
    (only,) = system_check.egress_warnings()
    assert "RS_SCAN_DENIED_NETWORKS is empty or none" in only and "lab" in only
    # A proxy that scans may go through: what that takes away, by name.
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.internal:3128")
    monkeypatch.setenv("RS_SCAN_ALLOW_ENV_PROXY", "true")
    denied("auto", own=("127.0.0.0/8",))
    (only,) = system_check.egress_warnings()
    assert "RS_SCAN_ALLOW_ENV_PROXY=true with HTTPS_PROXY set" in only
    assert "not held to the address the scan vetted" in only
    assert "RS_SCAN_DENIED_NETWORKS included" in only
    # Refused by default: nothing is taken away, and the system check says so.
    monkeypatch.setenv("RS_SCAN_ALLOW_ENV_PROXY", "false")
    denied("auto", own=("127.0.0.0/8",))
    assert system_check.egress_warnings() == []
