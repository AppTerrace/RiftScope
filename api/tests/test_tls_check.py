"""The TLS / certificate check: what it reports, what it must not, and that every
handshake goes through the same guard as a request. Certificates are generated
here; the socket-level tests run against local TLS servers on 127.0.0.1."""

import ssl
import time
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from app.enums import Severity, TestClass
from app.rbac import Role
from app.scanning.checks import HOST_LEVEL_CHECKS, run_check
from app.scanning.normalize import normalize
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.tls_check import MAX_PROBES, certificate_matches
from app.scanning.transport import (
    EgressDenied,
    RequestBudgetExhausted,
    RequestFailed,
    ScanHalted,
    ScopedHttpClient,
    TlsHandshake,
    TlsProbeUnsupported,
    pinned_tls_handshake,
)

from .test_scans import _ready_scannable_target
from .tls_util import https_server, make_cert, write_pem

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
HOST = "shop.example.test"
BASE = f"https://{HOST}/"


def _der(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def _good_cert(names: tuple[str, ...] = (HOST,), **kw):
    """A certificate that is in date as of NOW (the scripted clock)."""
    kw.setdefault("not_before", NOW - timedelta(days=30))
    kw.setdefault("not_after", NOW + timedelta(days=200))
    return make_cert(names, **kw)[0]


class FakeTls:
    """A scripted server: the certificate it presents, whether a verifying
    handshake accepts it, and which legacy versions it still speaks."""

    def __init__(self, cert, *, verify_error=None, legacy=(), not_offered=()):
        self.cert = cert
        self.verify_error = verify_error  # (code, message) or None when trusted
        self.legacy = set(legacy)
        self.not_offered = set(not_offered)
        self.calls: list[tuple[str, int, list[str], bool, str | None]] = []

    def __call__(self, host, port, ips, timeout, verify, version):
        self.calls.append((host, port, ips, verify, version))
        if version is not None:
            if version in self.not_offered:
                return TlsHandshake(False, offered=False, error="NO_PROTOCOLS_AVAILABLE")
            if version in self.legacy:
                return TlsHandshake(True, protocol=version, cipher="AES128-SHA")
            return TlsHandshake(False, error="TLSV1_ALERT_PROTOCOL_VERSION")
        if verify and self.verify_error is not None:
            code, message = self.verify_error
            return TlsHandshake(False, error=message, verify_code=code, verify_message=message)
        return TlsHandshake(
            True, protocol="TLSv1.3", cipher="TLS_AES_256", cert_der=_der(self.cert)
        )


# A certificate for shop.example.test signed with SHA-1 by a throw-away root
# (valid 2026-11-11 to 2126). Made with the openssl CLI: the cryptography
# library will not produce SHA-1 signatures, and the check has to see one.
SHA1_SIGNED_PEM = b"""-----BEGIN CERTIFICATE-----
MIIDMTCCAhmgAwIBAgIULWm/G5Pu9sHOyVjhQuHkQcj1kjAwDQYJKoZIhvcNAQEF
BQAwJTEjMCEGA1UEAwwaUmlmdFNjb3BlIFRlc3QgTGVnYWN5IFJvb3QwIBcNMjYx
MTExMDAzMzU4WhgPMjEyNjEwMTgwMDMzNThaMBwxGjAYBgNVBAMMEXNob3AuZXhh
bXBsZS50ZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArr1vXw/K
R+/4CSGjcBopfMjwKK9VuY8FqaHRVn+SH3rR0MTOUgUf75Tmmj+v2iAmzTNgjzXe
oDllaNGPoB3IjTNU9PJqIv25CZP8rmnkXo+Bzy3fh/N0LrSpNZjfs2dFzmIvezcF
VZHyCZL38PNTAlHBmI0g6hEJxSq58KxibX4rpPAPeQ5nyjlHw5NyeZGAiWYyxi1B
fEzPGYukDl6c7dG/FTi5VYji7DQ+SVn0ILOEGmHYxtn2U8zNrfVMISanIvT3+U0H
owKV2GkI2GTU8y1EBsWaAK8C+wKT1aktDHfmd1vW8mPLCha2q+rM7d522wkZ9rXi
d/92SgA6SpRucwIDAQABo2AwXjAcBgNVHREEFTATghFzaG9wLmV4YW1wbGUudGVz
dDAdBgNVHQ4EFgQU0R/dFHXjX7MBgZlEC9ehWaThmL0wHwYDVR0jBBgwFoAUlbHd
N1P/xgoU0WDH+tHxg1oh/DEwDQYJKoZIhvcNAQEFBQADggEBAJfm/AI7fL6xwXiZ
j2Jzr1T9v91mvLc5zTxrv/bj2+2Zu7d2mn9f434bO/qyRFgrE7UlxCRrBLf4n0P1
LgakEU1dGZm3FblAccrW9rJx0VNDYDWclogFYgu0KouiepEp4y7RP9l5OjwFA0MF
Ck3QmJD4KeCjwPnVDwSCjAf768WfPP0XYq6gAayqdcwp5BgYdcBaSK4bM7yjCKYU
xjPVM0vlzHm7Wgh30FCjughXWYpeGiiPzk/ptVENyvmRLpU5jmrd/gSEabh69e3E
RtWJNxtR7Vchlvg2QUtXX2OukKTT06uSFymnyp8nLfafQj1pqViJq8K5OwkP/Vs9
1++socs=
-----END CERTIFICATE-----
"""


def _client(tls, **kw) -> ScopedHttpClient:
    kw.setdefault(
        "sender", lambda m, u, t, h=None, b=None: pytest.fail("the TLS check sent an HTTP request")
    )
    at = kw.pop("at", NOW)  # the scripted clock
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            allowed_ports=frozenset({443, 80}),
            window_start=at - timedelta(hours=1),
            window_end=at + timedelta(hours=1),
        ),
        rate_limiter=kw.pop("rate_limiter", RateLimiter(1000, sleep=lambda s: None)),
        resolver=lambda h: ["93.184.216.34"],
        now=lambda: at,
        tls_sender=tls,
        **kw,
    )


def _run(tls, base: str = BASE, **kw):
    client = _client(tls, **kw)
    return run_check(TestClass.TLS_CERTIFICATE, client, base), client


# ── What it reports ──────────────────────────────────────────────────────────


def test_a_sound_certificate_and_modern_protocols_are_clean() -> None:
    tls = FakeTls(_good_cert())
    found, client = _run(tls)
    assert found == []
    # One verifying handshake, then one per legacy version — all to the vetted address.
    assert [(c[3], c[4]) for c in tls.calls] == [
        (True, None),
        (False, "TLSv1.0"),
        (False, "TLSv1.1"),
    ]
    assert all(c[:3] == (HOST, 443, ["93.184.216.34"]) for c in tls.calls)
    assert [r.method for r in client.records] == ["TLS", "TLSv1.0", "TLSv1.1"]
    assert all(r.url == f"https://{HOST}:443/" and r.allowed for r in client.records)
    assert client.request_count <= MAX_PROBES


def test_expired_certificate_is_reported_once() -> None:
    cert = _good_cert(not_before=NOW - timedelta(days=400), not_after=NOW - timedelta(days=3))
    # OpenSSL says "certificate has expired": the same fact, not a second finding.
    found, client = _run(FakeTls(cert, verify_error=(10, "certificate has expired")))
    assert [f.param for f in found] == ["certificate-expired"]
    assert found[0].severity == Severity.MEDIUM and found[0].cwe == "CWE-324"
    assert "expired on" in found[0].description and HOST in found[0].evidence
    assert client.request_count == MAX_PROBES  # verify, re-read unverified, two legacy


def test_certificate_expiring_within_30_days_is_low() -> None:
    soon, _ = _run(FakeTls(_good_cert(not_after=NOW + timedelta(days=12, hours=1))))
    assert [f.param for f in soon] == ["certificate-expiring"]
    assert soon[0].severity == Severity.LOW and "in 12 day(s)" in soon[0].description
    assert soon[0].title == "TLS certificate expires soon"  # stable: no day count in the title
    later, _ = _run(FakeTls(_good_cert(not_after=NOW + timedelta(days=31))))
    assert later == []


def test_certificate_not_yet_valid() -> None:
    cert = _good_cert(not_before=NOW + timedelta(days=2))
    found, _ = _run(FakeTls(cert, verify_error=(9, "certificate is not yet valid")))
    assert [f.param for f in found] == ["certificate-not-yet-valid"]


def test_hostname_mismatch_is_reported_even_when_the_chain_is_trusted() -> None:
    cert = _good_cert(("other.example.test", "*.cdn.example.test"))
    found, _ = _run(FakeTls(cert))
    assert [f.param for f in found] == ["hostname-mismatch"]
    assert found[0].cwe == "CWE-297" and "other.example.test" in found[0].description


def test_self_signed_and_unknown_issuer_are_one_stable_finding() -> None:
    self_signed, _ = _run(FakeTls(_good_cert(), verify_error=(18, "self-signed certificate")))
    assert [f.param for f in self_signed] == ["untrusted-chain"]
    assert self_signed[0].title == "TLS certificate is not trusted (self-signed)"
    assert "self-signed certificate" in self_signed[0].evidence

    ca = make_cert(("Private Root",), ca=True)
    issued = _good_cert(issuer=ca)
    unknown, _ = _run(FakeTls(issued, verify_error=(20, "unable to get local issuer certificate")))
    assert [f.param for f in unknown] == ["untrusted-chain"]
    assert unknown[0].title == "TLS certificate is not trusted"
    # Same target, endpoint, param and CWE: one finding across both wordings.
    assert normalize(self_signed[0], "t1").fingerprint == normalize(unknown[0], "t1").fingerprint


def test_several_problems_are_separate_findings() -> None:
    cert = _good_cert(
        ("old.example.test",),
        not_before=NOW - timedelta(days=500),
        not_after=NOW - timedelta(days=1),
    )
    tls = FakeTls(cert, verify_error=(18, "self-signed certificate"), legacy={"TLSv1.0", "TLSv1.1"})
    found, _ = _run(tls)
    assert [f.param for f in found] == [
        "certificate-expired",
        "hostname-mismatch",
        "untrusted-chain",
        "tls1.0",
        "tls1.1",
    ]
    assert len({normalize(f, "t1").fingerprint for f in found}) == 5
    assert all(f.endpoint == "/" and f.owasp_category == "A02:2021" for f in found)


def test_weak_signature_algorithm() -> None:
    cert = x509.load_pem_x509_certificate(SHA1_SIGNED_PEM)
    assert isinstance(cert.signature_hash_algorithm, hashes.SHA1)
    found, _ = _run(FakeTls(cert), at=datetime(2027, 3, 1, tzinfo=UTC))
    assert [f.param for f in found] == ["weak-signature"]
    assert found[0].title == "TLS certificate is signed with a weak algorithm (sha1)"
    assert found[0].cwe == "CWE-328" and "SHA1" in found[0].description

    # A self-signed certificate's own signature is not relied upon: it is
    # reported as untrusted, not (also) as weakly signed.
    class SelfSignedSha1:
        def __getattr__(self, name):
            return getattr(cert, name)

        issuer = cert.subject

    import app.scanning.tls_check as tls_check

    original = tls_check.x509.load_der_x509_certificate
    tls_check.x509.load_der_x509_certificate = lambda der: SelfSignedSha1()
    try:
        found, _ = _run(
            FakeTls(cert, verify_error=(18, "self-signed certificate")),
            at=datetime(2027, 3, 1, tzinfo=UTC),
        )
    finally:
        tls_check.x509.load_der_x509_certificate = original
    assert [f.param for f in found] == ["untrusted-chain"]


def test_legacy_protocols_reported_only_when_a_handshake_completed() -> None:
    accepted, _ = _run(FakeTls(_good_cert(), legacy={"TLSv1.0"}))
    assert [(f.param, f.title) for f in accepted] == [
        ("tls1.0", "Legacy protocol TLS 1.0 is accepted")
    ]
    assert accepted[0].cwe == "CWE-326" and "AES128-SHA" in accepted[0].evidence

    # This host's OpenSSL cannot offer the old versions: that part is skipped,
    # and nothing is claimed either way.
    untestable, client = _run(FakeTls(_good_cert(), not_offered={"TLSv1.0", "TLSv1.1"}))
    assert untestable == []
    assert [r.got_answer for r in client.records] == [True, False, False]


def test_nothing_is_probed_for_a_cleartext_target() -> None:
    tls = FakeTls(_good_cert())
    found, client = _run(tls, base=f"http://{HOST}/")
    assert found == [] and tls.calls == [] and client.records == []


def test_a_failed_handshake_reports_nothing() -> None:
    def refused(host, port, ips, timeout, verify, version):
        return TlsHandshake(False, error="SSLV3_ALERT_HANDSHAKE_FAILURE")

    found, client = _run(refused)
    assert found == [] and client.request_count == 1


def test_wildcards_and_addresses_match_as_browsers_do() -> None:
    assert certificate_matches("shop.example.test", ["shop.example.test"], [])
    assert certificate_matches("Shop.Example.Test.", ["shop.example.test"], [])
    assert certificate_matches("a.example.test", ["*.example.test"], [])
    assert not certificate_matches("a.b.example.test", ["*.example.test"], [])  # one label only
    assert not certificate_matches("example.test", ["*.example.test"], [])
    assert not certificate_matches("shop.example.test", ["sh*.example.test", "*"], [])
    assert not certificate_matches("evil-example.test", ["example.test"], [])
    assert certificate_matches("192.0.2.7", [], ["192.0.2.7"])
    assert certificate_matches("[2001:db8::1]", [], ["2001:db8:0:0:0:0:0:1"])
    assert not certificate_matches("192.0.2.7", ["192.0.2.7"], [])  # an address is not a DNS name


def test_the_check_is_host_level_and_passive() -> None:
    from app.enums import BASELINE_TEST_CLASSES, ScanIntensity, ScanProfile
    from app.scanning.planner import _INTENSITY_CHECKS, estimate_requests
    from app.scanning.wordlists import DEFAULTS

    assert TestClass.TLS_CERTIFICATE in HOST_LEVEL_CHECKS
    assert TestClass.TLS_CERTIFICATE in BASELINE_TEST_CLASSES
    assert all(TestClass.TLS_CERTIFICATE in _INTENSITY_CHECKS[i] for i in ScanIntensity)
    assert ScanProfile.FULL  # (profiles do not select checks)
    # Counted once however many URLs a Focus scan visits.
    assert estimate_requests([TestClass.TLS_CERTIFICATE], DEFAULTS, urls=1) == MAX_PROBES
    assert estimate_requests([TestClass.TLS_CERTIFICATE], DEFAULTS, urls=5) == MAX_PROBES


# ── The probe passes the same guard as a request ─────────────────────────────


def test_probe_is_refused_out_of_scope_and_on_another_port() -> None:
    tls = FakeTls(_good_cert())
    client = _client(tls)
    with pytest.raises(EgressDenied):
        client.tls_probe("https://evil.example.test/")
    with pytest.raises(EgressDenied) as denied:
        client.tls_probe(f"https://{HOST}:8443/")
    assert "port 8443" in denied.value.reasons[0]
    assert tls.calls == []  # no handshake was attempted
    assert [(r.method, r.allowed) for r in client.records] == [("TLS", False), ("TLS", False)]


def test_probe_honours_halt_budget_and_rate_limit() -> None:
    halted = _client(FakeTls(_good_cert()), halt_check=lambda: True)
    with pytest.raises(ScanHalted):
        halted.tls_probe(BASE)

    tls = FakeTls(_good_cert())
    capped = _client(tls, max_requests=1)
    capped.tls_probe(BASE)
    with pytest.raises(RequestBudgetExhausted):
        capped.tls_probe(BASE, version="TLSv1.0")
    assert len(tls.calls) == 1

    waits: list[float] = []
    clock = iter([0.0, 0.0, 0.0, 0.0, 0.0, 0.0])
    limiter = RateLimiter(2, clock=lambda: next(clock), sleep=waits.append)
    paced = _client(FakeTls(_good_cert()), rate_limiter=limiter)
    paced.tls_probe(BASE)
    paced.tls_probe(BASE)
    assert waits == [0.5]  # the second handshake waited its turn


def test_probe_shares_the_budget_with_requests() -> None:
    client = _client(
        FakeTls(_good_cert()),
        sender=lambda m, u, t, h=None, b=None: (200, {}, ""),
        max_requests=2,
    )
    client.get(BASE)
    client.tls_probe(BASE)
    with pytest.raises(RequestBudgetExhausted):
        client.get(BASE)


def test_probe_failures_are_logged_and_typed() -> None:
    def no_route(host, port, ips, timeout, verify, version):
        raise ConnectionRefusedError("connection refused")

    client = _client(no_route)
    with pytest.raises(RequestFailed):
        client.tls_probe(BASE)
    assert client.records[-1].status is None and client.records[-1].got_answer is False
    assert not client.answered

    def behind_proxy(host, port, ips, timeout, verify, version):
        raise TlsProbeUnsupported("a direct TLS handshake is not possible behind an outbound proxy")

    # Not swallowed: the runner reports the check as not finished, never as clean.
    with pytest.raises(TlsProbeUnsupported):
        run_check(TestClass.TLS_CERTIFICATE, _client(behind_proxy), BASE)
    with pytest.raises(ValueError):
        _client(FakeTls(_good_cert())).tls_probe(BASE, version="SSLv3")


def test_a_client_with_a_stand_in_sender_never_handshakes_for_real() -> None:
    client = _client(None, sender=lambda m, u, t, h=None, b=None: (200, {}, ""))
    with pytest.raises(RequestFailed):
        client.tls_probe(BASE)
    assert run_check(TestClass.TLS_CERTIFICATE, client, BASE) == []


def test_a_refused_handshake_counts_as_an_answer() -> None:
    client = _client(FakeTls(_good_cert()))
    client.tls_probe(BASE, version="TLSv1.0")
    rec = client.records[-1]
    assert rec.status is None and rec.reasons == ["TLSV1_ALERT_PROTOCOL_VERSION"]
    assert rec.got_answer is True and client.answered


# ── Real sockets ─────────────────────────────────────────────────────────────


@pytest.fixture
def direct(monkeypatch):
    monkeypatch.setattr("app.scanning.transport._outbound_proxy_applies", lambda url: False)


def test_handshake_reads_the_certificate_and_judges_trust(tmp_path, direct, monkeypatch) -> None:
    cert, key = make_cert(("pinned.test",))
    with https_server(write_pem(tmp_path, cert, key)) as port:
        # The name is never resolved: only the vetted address is dialled.
        seen = pinned_tls_handshake("pinned.test", port, ["127.0.0.1"], 5.0)
        assert seen.established and seen.cert_der == _der(cert)
        assert seen.protocol in ("TLSv1.2", "TLSv1.3")

        untrusted = pinned_tls_handshake("pinned.test", port, ["127.0.0.1"], 5.0, verify=True)
        assert not untrusted.established and untrusted.verify_code == 18
        assert "self-signed" in untrusted.verify_message

        # Trusted through the same store the scanner's requests use.
        monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "cert.pem"))
        trusted = pinned_tls_handshake("pinned.test", port, ["127.0.0.1"], 5.0, verify=True)
        assert trusted.established
        # Trust is about the chain; the name is the check's own judgement.
        other = pinned_tls_handshake("other.test", port, ["127.0.0.1"], 5.0, verify=True)
        assert other.established

        # The first vetted address has no listener; the next one is used.
        assert pinned_tls_handshake("pinned.test", port, ["::1", "127.0.0.1"], 5.0).established
    with pytest.raises(OSError):
        pinned_tls_handshake("pinned.test", 1, ["127.0.0.1"], 2.0)


def test_handshake_is_refused_behind_an_outbound_proxy(monkeypatch) -> None:
    monkeypatch.setattr("app.scanning.transport._outbound_proxy_applies", lambda url: True)
    with pytest.raises(TlsProbeUnsupported):
        pinned_tls_handshake("pinned.test", 443, ["127.0.0.1"], 2.0)


def test_legacy_versions_against_real_servers(tmp_path, direct) -> None:
    if not (ssl.HAS_TLSv1 and ssl.HAS_TLSv1_1):
        pytest.skip("this OpenSSL build has no TLS 1.0/1.1")
    cert, key = make_cert(("legacy.test",), use_rsa=True)
    pem = write_pem(tmp_path, cert, key)
    with https_server(pem, legacy=True) as port:
        for version in ("TLSv1.0", "TLSv1.1"):
            old = pinned_tls_handshake("legacy.test", port, ["127.0.0.1"], 5.0, version=version)
            if not old.offered:
                pytest.skip("the local OpenSSL policy cannot offer TLS 1.0/1.1")
            assert old.established and old.protocol == version.replace("v1.0", "v1")
    with https_server(pem) as port:  # a server with current defaults
        for version in ("TLSv1.0", "TLSv1.1"):
            old = pinned_tls_handshake("legacy.test", port, ["127.0.0.1"], 5.0, version=version)
            assert not old.established and old.offered  # refused by the server: an answer
            assert "PROTOCOL_VERSION" in old.error


def _local_client(port: int) -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"shop.test"}),
            allowed_ports=frozenset({port, 80, 443}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["127.0.0.1"],
        timeout=5.0,
    )


def test_check_end_to_end_against_a_bad_server(tmp_path, direct) -> None:
    now = datetime.now(UTC)
    cert, key = make_cert(
        ("old-name.test",),
        not_before=now - timedelta(days=400),
        not_after=now - timedelta(days=5),
        use_rsa=True,
    )
    with https_server(write_pem(tmp_path, cert, key), legacy=True) as port:
        client = _local_client(port)
        found = run_check(TestClass.TLS_CERTIFICATE, client, f"https://shop.test:{port}/")
    params = [f.param for f in found]
    assert params[:3] == ["certificate-expired", "hostname-mismatch", "untrusted-chain"]
    legacy = [r for r in client.records if r.method.startswith("TLSv1")]
    if all(r.got_answer for r in legacy):  # this host can offer the old versions
        assert params[3:] == ["tls1.0", "tls1.1"]
    assert client.request_count == MAX_PROBES
    assert all(r.url == f"https://shop.test:{port}/" for r in client.records)


def test_check_end_to_end_against_a_good_server(tmp_path, direct, monkeypatch) -> None:
    ca_cert, ca_key = make_cert(("Test Root CA",), ca=True)
    cert, key = make_cert(("shop.test",), issuer=(ca_cert, ca_key))
    monkeypatch.setenv("SSL_CERT_FILE", str(write_pem(tmp_path, ca_cert, ca_key, "ca")))
    with https_server(write_pem(tmp_path, cert, key)) as port:
        client = _local_client(port)
        assert run_check(TestClass.TLS_CERTIFICATE, client, f"https://shop.test:{port}/") == []
    assert client.request_count == 3  # no second read: the first handshake verified


# ── Through the API: scan, request log, retest ───────────────────────────────


def _wait(client, scan_id, timeout=40.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan_id}").json()
        if s["status"] in ("completed", "failed", "killed", "blocked", "cancelled"):
            return s
        time.sleep(0.1)
    raise AssertionError(f"scan did not finish: {s['status']}")


def test_scan_reports_the_certificate_it_was_told_to_accept(
    client, make_user, login, make_project, db, tmp_path, direct
) -> None:
    """With "accept this target's certificate" on, the scan gets through — and
    the TLS check still reports what is wrong with the certificate."""
    from .test_triage import _poll_status

    cert, key = make_cert(("localhost",))  # right name, in date, but self-signed
    with https_server(write_pem(tmp_path, cert, key)) as port:
        target = _ready_scannable_target(db, make_project, port)
        target.base_url = f"https://localhost:{port}"
        db.commit()
        login(make_user(Role.LEAD))
        client.put(
            f"/api/targets/{target.id}/scan-settings", json={"accept_invalid_certificate": True}
        )
        body = {"checks": ["security_headers", "tls_certificate"], "rate_per_second": 50}
        scan = client.post(f"/api/targets/{target.id}/scans", json=body).json()
        assert scan["test_classes"] == ["security_headers", "tls_certificate"]
        assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
        scan = _wait(client, scan["id"])
        assert scan["status"] == "completed", scan

        findings = client.get(f"/api/targets/{target.id}/findings").json()
        tls = [f for f in findings if f["title"].startswith("TLS certificate")]
        assert [f["title"] for f in tls] == ["TLS certificate is not trusted (self-signed)"]
        assert any("security header" in f["title"].lower() for f in findings)  # the page was read

        reqs = client.get(f"/api/scans/{scan['id']}/requests").json()
        probes = [r for r in reqs if r["check"] == "tls_certificate"]
        assert [r["method"] for r in probes] == ["TLS", "TLS", "TLSv1.0", "TLSv1.1"]
        assert all(r["allowed"] and r["url"] == f"https://localhost:{port}/" for r in probes)
        assert scan["engines"]["tls_certificate"]["requests"] == len(probes) <= MAX_PROBES
        assert scan["engines"]["tls_certificate"]["complete"] is True
        assert scan["requests_made"] <= scan["plan"]["estimated_requests"]

        # The certificate has not changed, so a retest reproduces the finding.
        assert client.post(f"/api/findings/{tls[0]['id']}/retest", json={}).status_code == 200
        done = _poll_status(client, tls[0]["id"], ("reopened", "closed"))
        assert done["status"] == "reopened" and done["retest_reproduced"] is True


def test_a_name_entry_that_is_not_one_address_matches_nothing_and_breaks_nothing() -> None:
    assert not certificate_matches("192.0.2.7", [], ["192.0.2.0/24"])
    assert certificate_matches("192.0.2.7", [], ["192.0.2.0/24", "192.0.2.7"])
    assert not certificate_matches("192.0.2.7", [], ["not-an-address"])
