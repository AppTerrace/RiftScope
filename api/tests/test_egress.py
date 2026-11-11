"""The egress policy and scoped transport — the scope boundary."""

from datetime import UTC, datetime, timedelta

import pytest

from app.scanning.policy import EgressContext, evaluate
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    ScopedHttpClient,
)

NOW = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)


def ctx(**kw) -> EgressContext:
    base = dict(
        allowed_hosts=frozenset({"api.example.test"}),
        window_start=NOW - timedelta(hours=1),
        window_end=NOW + timedelta(hours=1),
    )
    base.update(kw)
    return EgressContext(**base)


def test_public_host_in_scope_and_window_is_allowed() -> None:
    d = evaluate(ctx(), "api.example.test", ["93.184.216.34"], NOW)
    assert d.allowed and d.reasons == []


def test_out_of_scope_host_is_denied() -> None:
    d = evaluate(ctx(), "evil.test", ["93.184.216.34"], NOW)
    assert not d.allowed and "not in the project scope" in d.reasons[0]


def test_outside_window_is_denied() -> None:
    d = evaluate(ctx(), "api.example.test", ["93.184.216.34"], NOW + timedelta(days=2))
    assert "outside the authorization window" in d.reasons


@pytest.mark.parametrize(
    "ip", ["10.0.0.5", "192.168.1.1", "172.16.9.9", "127.0.0.1", "169.254.1.2"]
)
def test_private_and_loopback_denied_by_default(ip: str) -> None:
    d = evaluate(ctx(), "api.example.test", [ip], NOW)
    assert not d.allowed


def test_metadata_ip_denied_even_when_private_allowed() -> None:
    d = evaluate(ctx(allow_private_ips=True), "api.example.test", ["169.254.169.254"], NOW)
    assert not d.allowed and "metadata" in d.reasons[0]


def test_private_allowed_when_roe_authorizes() -> None:
    d = evaluate(ctx(allow_private_ips=True), "api.example.test", ["10.0.0.5"], NOW)
    assert d.allowed


def test_metadata_allowed_only_with_explicit_grant() -> None:
    d = evaluate(
        ctx(allow_private_ips=True, allow_metadata_ip=True),
        "api.example.test",
        ["169.254.169.254"],
        NOW,
    )
    assert d.allowed


def test_unresolvable_host_denied() -> None:
    d = evaluate(ctx(), "api.example.test", [], NOW)
    assert not d.allowed and "did not resolve" in d.reasons[0]


# ── Scoped transport ─────────────────────────────────────────────────────────


def _client(**ctxkw) -> ScopedHttpClient:
    rl = RateLimiter(1000, sleep=lambda s: None)
    return ScopedHttpClient(
        ctx(**ctxkw),
        rate_limiter=rl,
        resolver=lambda h: ["93.184.216.34"],
        sender=lambda m, u, t, h=None, b=None: (200, {"Server": "x"}, "ok"),
        now=lambda: NOW,
    )


def test_transport_allows_in_scope_get() -> None:
    r = _client().get("http://api.example.test/")
    assert r.status == 200 and r.headers["server"] == "x"


def test_transport_denies_out_of_scope() -> None:
    with pytest.raises(EgressDenied):
        _client().get("http://evil.test/")


def test_transport_rejects_non_safe_methods() -> None:
    with pytest.raises(NonDestructiveViolation):
        _client().request("POST", "http://api.example.test/")
    with pytest.raises(NonDestructiveViolation):
        _client().request("DELETE", "http://api.example.test/")


def test_transport_records_blocked_requests() -> None:
    c = _client()
    with pytest.raises(EgressDenied):
        c.get("http://evil.test/")
    assert c.records[-1].allowed is False


def test_rate_limiter_spaces_requests() -> None:
    waited: list[float] = []
    clock = iter([0.0, 0.0, 0.0, 0.5, 0.5, 0.5])
    rl = RateLimiter(2, clock=lambda: next(clock), sleep=waited.append)
    rl.acquire("h")  # first, no wait
    rl.acquire("h")  # second, must wait ~0.5s
    assert waited and waited[0] > 0


def test_mapped_and_shared_addresses_are_not_public() -> None:
    from app.scanning.policy import ip_category

    # The metadata address in its IPv4-mapped IPv6 spelling is still metadata.
    assert ip_category("::ffff:169.254.169.254") == "metadata"
    assert ip_category("::ffff:10.0.0.5") == "private"
    assert ip_category("::ffff:127.0.0.1") == "loopback"
    # Shared address space (carrier-grade NAT) is not the public internet, and
    # one provider's metadata service lives in it.
    assert ip_category("100.64.0.1") == "private"
    assert ip_category("100.100.100.200") == "metadata"
    # Ordinary public addresses, in both spellings, stay public.
    assert ip_category("93.184.216.34") is None
    assert ip_category("::ffff:93.184.216.34") is None
    assert ip_category("2606:4700:4700::1111") is None
