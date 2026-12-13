"""The TLS / certificate check: what it reports, what it must not, and that every
handshake goes through the same guard as a request. Certificates are generated
here; the socket-level tests run against local TLS servers on 127.0.0.1."""

import ssl
import time
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.enums import Severity, TestClass
from app.rbac import Role
from app.scanning.checks import HOST_LEVEL_CHECKS, CheckContext, iter_check, run_check
from app.scanning.normalize import cvss_base_score, normalize, severity_band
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
        resolver=kw.pop("resolver", lambda h: ["93.184.216.34"]),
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
    assert client.request_count == 4  # verify, re-read unverified, two legacy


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


def test_a_handshake_refused_every_way_reports_nothing_and_says_so() -> None:
    def refused(host, port, ips, timeout, verify, version):
        return TlsHandshake(False, error="SSLV3_ALERT_HANDSHAKE_FAILURE")

    client = _client(refused)
    ctx = CheckContext()
    found = list(iter_check(TestClass.TLS_CERTIFICATE, client, BASE, ctx))
    assert found == []
    # Asked again offering everything, and at each legacy version: a server
    # that refuses the first handshake is the one that may speak nothing else.
    assert [r.method for r in client.records] == ["TLS", "TLS-any", "TLSv1.0", "TLSv1.1"]
    assert len(ctx.gaps) == 1 and "no certificate was read" in ctx.gaps[0]
    assert "SSLV3_ALERT_HANDSHAKE_FAILURE" in ctx.gaps[0]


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
    # verify, re-read unverified, the two questions about its key-exchange
    # group, two legacy
    assert client.request_count == 6
    assert all(r.url == f"https://shop.test:{port}/" for r in client.records)


def test_check_end_to_end_against_a_good_server(tmp_path, direct, monkeypatch) -> None:
    ca_cert, ca_key = make_cert(("Test Root CA",), ca=True)
    cert, key = make_cert(("shop.test",), issuer=(ca_cert, ca_key))
    monkeypatch.setenv("SSL_CERT_FILE", str(write_pem(tmp_path, ca_cert, ca_key, "ca")))
    with https_server(write_pem(tmp_path, cert, key)) as port:
        client = _local_client(port)
        assert run_check(TestClass.TLS_CERTIFICATE, client, f"https://shop.test:{port}/") == []
    # No second read: the first handshake verified. Then the two questions
    # about its key-exchange group, and the two legacy versions.
    assert client.request_count == 5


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
        assert [r["method"] for r in probes] == [
            "TLS",
            "TLS",
            "TLS-GROUPS",
            "TLS-GROUPS",
            "TLSv1.0",
            "TLSv1.1",
        ]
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


# ── A server that refuses the first handshake ────────────────────────────────


class Scripted:
    """A server scripted by the kind of handshake asked for: ``answers`` maps
    (verify, version) — or (verify, version, address) — to what it does."""

    def __init__(self, answers: dict) -> None:
        self.answers = answers
        self.calls: list[tuple[bool, str | None, tuple[str, ...]]] = []

    def __call__(self, host, port, ips, timeout, verify, version):
        self.calls.append((verify, version, tuple(ips)))
        for key in ((verify, version, ips[0]), (verify, version), (version,)):
            if key in self.answers:
                answer = self.answers[key]
                return answer(ips[0]) if callable(answer) else answer
        return TlsHandshake(False, error="TLSV1_ALERT_PROTOCOL_VERSION")


def _look(tls, base: str = BASE, **kw):
    """(findings, gaps, client) of one run of the check."""
    client = _client(tls, **kw)
    ctx = CheckContext()
    found = list(iter_check(TestClass.TLS_CERTIFICATE, client, base, ctx))
    return found, ctx.gaps, client


def _shown(cert, protocol="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384", **kw) -> TlsHandshake:
    return TlsHandshake(True, protocol=protocol, cipher=cipher, cert_der=_der(cert), **kw)


REFUSED = TlsHandshake(False, error="TLSV1_ALERT_PROTOCOL_VERSION")


def test_a_server_that_speaks_only_a_legacy_version_is_reported() -> None:
    """The first handshake offers what current clients offer; a TLS 1.0-only
    server refuses it, and the check stopped there: no finding, for the
    server most in need of one."""
    old = _shown(_good_cert(), "TLSv1", "ECDHE-RSA-AES256-SHA")
    tls = Scripted(
        {(True, None): REFUSED, (True, "TLS-any"): old, ("TLSv1.0",): old, ("TLSv1.1",): REFUSED}
    )
    found, gaps, client = _look(tls)
    assert [f.param for f in found] == ["tls1.0", "legacy-only"]
    only = found[1]
    assert only.title == "Only legacy protocol versions are accepted"
    assert only.severity == Severity.HIGH and only.cwe == "CWE-326"
    assert "TLS 1.0 (ECDHE-RSA-AES256-SHA)" in only.evidence
    assert "TLSV1_ALERT_PROTOCOL_VERSION" in only.evidence
    assert gaps == []
    assert [r.method for r in client.records] == ["TLS", "TLS-any", "TLSv1.0", "TLSv1.1"]

    # Its certificate is read through the handshake it does complete, and judged.
    expired = _good_cert(not_before=NOW - timedelta(days=400), not_after=NOW - timedelta(days=3))
    old = _shown(expired, "TLSv1.1", "AES128-SHA")
    tls = Scripted(
        {
            (True, None): REFUSED,
            (True, "TLS-any"): TlsHandshake(
                False, error="x", verify_code=10, verify_message="certificate has expired"
            ),
            (False, "TLS-any"): old,
            ("TLSv1.1",): old,
        }
    )
    found, gaps, client = _look(tls)
    assert [f.param for f in found] == ["certificate-expired", "tls1.1", "legacy-only"]
    assert gaps == [] and client.request_count == 5 <= MAX_PROBES


def test_a_server_with_no_modern_cipher_suite_is_reported() -> None:
    refused = TlsHandshake(False, error="SSLV3_ALERT_HANDSHAKE_FAILURE")
    for cipher, severity, vector_band in (
        ("AES128-SHA", Severity.MEDIUM, Severity.MEDIUM),
        ("NULL-SHA256", Severity.HIGH, Severity.HIGH),
        ("RC4-SHA", Severity.HIGH, Severity.HIGH),
        ("DES-CBC3-SHA", Severity.MEDIUM, Severity.MEDIUM),
    ):
        weak = _shown(_good_cert(), "TLSv1.2", cipher)
        found, gaps, _ = _look(Scripted({(True, None): refused, (True, "TLS-any"): weak}))
        assert [f.param for f in found] == ["weak-ciphers-only"], cipher
        f = found[0]
        assert f.title == "No modern cipher suite is accepted" and f.cwe == "CWE-327"
        assert f.severity == severity and cipher in f.evidence and cipher in f.description
        assert severity_band(cvss_base_score(f.cvss_vector)) == vector_band
        assert gaps == []

    # An anonymous suite: there is no certificate, and that is said.
    anonymous = TlsHandshake(True, protocol="TLSv1.2", cipher="AECDH-AES256-SHA")
    found, gaps, _ = _look(Scripted({(True, None): refused, (True, "TLS-any"): anonymous}))
    assert [(f.param, f.severity) for f in found] == [("weak-ciphers-only", Severity.HIGH)]
    assert len(gaps) == 1 and "without presenting a certificate" in gaps[0]

    # Refused once and then completed with a suite a current client offers:
    # not a weak server, and not a clean one either.
    modern = _shown(_good_cert(), "TLSv1.3", "TLS_AES_256_GCM_SHA384")
    found, gaps, _ = _look(Scripted({(True, None): refused, (True, "TLS-any"): modern}))
    assert found == [] and len(gaps) == 1 and "why the first failed is not known" in gaps[0]
    # …even when it also accepts a legacy version: that is "legacy accepted", not "only".
    old = _shown(_good_cert(), "TLSv1", "AES128-SHA")
    tls = Scripted({(True, None): refused, (True, "TLS-any"): modern, ("TLSv1.0",): old})
    assert [f.param for f in _look(tls)[0]] == ["tls1.0"]


def test_every_tls_finding_is_rated_inside_the_band_of_its_vector() -> None:
    old = _shown(_good_cert(("other.test",), use_rsa=True, rsa_bits=1024), "TLSv1", "AES128-SHA")
    tls = Scripted(
        {
            (True, None): REFUSED,
            (True, "TLS-any"): TlsHandshake(
                False, error="x", verify_code=18, verify_message="self-signed certificate"
            ),
            (False, "TLS-any"): old,
            ("TLSv1.0",): old,
            ("TLSv1.1",): old,
        }
    )
    found, _, _ = _look(tls)
    assert {f.param for f in found} == {
        "hostname-mismatch",
        "untrusted-chain",
        "weak-key",
        "tls1.0",
        "tls1.1",
        "legacy-only",
    }
    for f in found:
        assert severity_band(cvss_base_score(f.cvss_vector)) == f.severity, f.param


def test_weak_servers_against_real_sockets(tmp_path, direct, monkeypatch) -> None:
    ca_cert, ca_key = make_cert(("Test Root CA",), ca=True)
    cert, key = make_cert(("shop.test",), issuer=(ca_cert, ca_key), use_rsa=True)
    monkeypatch.setenv("SSL_CERT_FILE", str(write_pem(tmp_path, ca_cert, ca_key, "ca")))
    pem = write_pem(tmp_path, cert, key)

    def look(port: int):
        client = _local_client(port)
        ctx = CheckContext()
        url = f"https://shop.test:{port}/"
        found = list(iter_check(TestClass.TLS_CERTIFICATE, client, url, ctx))
        return {f.param: f for f in found}, ctx.gaps, client

    with https_server(pem, ciphers="AES128-SHA") as port:
        found, gaps, client = look(port)
        assert list(found) == ["weak-ciphers-only"] and gaps == []
        assert found["weak-ciphers-only"].severity == Severity.MEDIUM
        assert "AES128-SHA" in found["weak-ciphers-only"].evidence
        assert [r.method for r in client.records] == ["TLS", "TLS-any", "TLSv1.0", "TLSv1.1"]
        assert all(r.got_answer for r in client.records)
    try:
        null = https_server(pem, ciphers="NULL-SHA256")
        port = null.__enter__()
    except ssl.SSLError:
        null = None  # this OpenSSL build has no unencrypted suite to serve
    if null is not None:
        try:
            found, gaps, _ = look(port)
            assert list(found) == ["weak-ciphers-only"]
            assert found["weak-ciphers-only"].severity == Severity.HIGH
        finally:
            null.__exit__(None, None, None)

    if not ssl.HAS_TLSv1:
        return  # this OpenSSL build cannot serve TLS 1.0
    with https_server(pem, only=ssl.TLSVersion.TLSv1) as port:
        if not pinned_tls_handshake(
            "shop.test", port, ["127.0.0.1"], 5.0, version="TLSv1.0"
        ).offered:
            return  # the local OpenSSL policy cannot offer TLS 1.0
        # Asked for 1.1, a server that has only 1.0 says so: an answer, and not
        # "this host cannot offer it".
        newer = pinned_tls_handshake("shop.test", port, ["127.0.0.1"], 5.0, version="TLSv1.1")
        assert not newer.established and newer.offered
        found, gaps, client = look(port)
        assert list(found) == ["tls1.0", "legacy-only"] and gaps == []
        assert found["legacy-only"].severity == Severity.HIGH
        assert [r.method for r in client.records] == ["TLS", "TLS-any", "TLSv1.0", "TLSv1.1"]
        assert all(r.got_answer for r in client.records)


# ── What this host could not ask ─────────────────────────────────────────────


def test_a_version_this_host_cannot_offer_is_a_gap_not_a_clean_answer() -> None:
    """Skipped without a word, the check was complete — and a ``tls1.0``
    finding of an earlier scan read as fixed."""
    found, gaps, client = _look(FakeTls(_good_cert(), not_offered={"TLSv1.0", "TLSv1.1"}))
    assert found == []
    assert len(gaps) == 1 and gaps[0].startswith("TLS 1.0 and TLS 1.1 could not be asked for")
    assert f"{HOST}:443" in gaps[0]
    one, gaps, _ = _look(FakeTls(_good_cert(), legacy={"TLSv1.0"}, not_offered={"TLSv1.1"}))
    assert [f.param for f in one] == ["tls1.0"]
    assert len(gaps) == 1 and gaps[0].startswith("TLS 1.1 could not be asked for")
    # Asked and refused is an answer: no gap.
    assert _look(FakeTls(_good_cert()))[1] == []


def test_a_local_inability_is_told_from_a_servers_answer(tmp_path, direct, monkeypatch) -> None:
    from app.scanning import transport

    cert, key = make_cert(("shop.test",))
    with https_server(write_pem(tmp_path, cert, key)) as port:
        # A policy that forbids the version: found out in memory, nothing sent.
        real = transport._tls_context

        def strict(verify, version):
            ctx = real(verify, version)
            if version in transport.TLS_LEGACY_VERSIONS:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=2")
            return ctx

        with monkeypatch.context() as scoped:
            scoped.setattr(transport, "_tls_context", strict)
            dialled: list[tuple] = []
            scoped.setattr(
                transport.socket,
                "create_connection",
                lambda *a, **k: dialled.append(a) or pytest.fail("a connection was opened"),
            )
            for version in ("TLSv1.0", "TLSv1.1"):
                unable = pinned_tls_handshake(
                    "shop.test", port, ["127.0.0.1"], 5.0, version=version
                )
                assert not unable.established and not unable.offered
                assert unable.error == "NO_PROTOCOLS_AVAILABLE"
            assert dialled == []

        # The version compiled out of the build.
        monkeypatch.setattr(transport.ssl, "HAS_TLSv1", False)
        monkeypatch.setattr(transport.ssl, "HAS_TLSv1_1", False)
        client = _local_client(port)
        ctx = CheckContext()
        url = f"https://shop.test:{port}/"
        found = list(iter_check(TestClass.TLS_CERTIFICATE, client, url, ctx))
        assert [f.param for f in found] == ["untrusted-chain"]
        assert len(ctx.gaps) == 1 and "TLS 1.0 and TLS 1.1 could not be asked for" in ctx.gaps[0]
        # The two handshakes and the two group questions were answered; the
        # two legacy versions were never sent.
        assert [r.got_answer for r in client.records] == [True, True, True, True, False, False]


# ── What verification says, and which certificate it is about ────────────────


def _failed(code: int, message: str) -> TlsHandshake:
    return TlsHandshake(False, error=message, verify_code=code, verify_message=message)


def test_a_weak_key_is_reported_as_one_not_as_an_unknown_issuer() -> None:
    """OpenSSL's "EE certificate key too weak" was filed as "issuer private or
    unknown", with no word about the key."""
    ca = make_cert(("Known Root",), ca=True)
    weak = _good_cert(issuer=ca, use_rsa=True, rsa_bits=1024)
    tls = Scripted(
        {(True, None): _failed(66, "EE certificate key too weak"), (False, None): _shown(weak)}
    )
    found, gaps, _ = _look(tls)
    assert [f.param for f in found] == ["weak-key"] and gaps == []
    f = found[0]
    assert f.title == "TLS certificate uses a weak key (RSA 1024 bits)"
    assert f.cwe == "CWE-326" and f.severity == Severity.MEDIUM
    assert "EE certificate key too weak (OpenSSL code 66)" in f.evidence

    # Self-signed as well: both are said, each once.
    own = _good_cert(use_rsa=True, rsa_bits=1024)
    tls = Scripted(
        {(True, None): _failed(66, "EE certificate key too weak"), (False, None): _shown(own)}
    )
    assert [f.param for f in _look(tls)[0]] == ["weak-key", "untrusted-chain"]

    # An authority's key (code 67): the certificate at fault is named.
    small_ca = make_cert(("Small Intermediate",), ca=True, use_rsa=True, rsa_bits=1024)
    leaf = _good_cert(issuer=small_ca)
    shown = _shown(leaf, chain_der=(_der(leaf), _der(small_ca[0])))
    tls = Scripted({(True, None): _failed(67, "CA certificate key too weak"), (False, None): shown})
    found, _, _ = _look(tls)
    assert [f.param for f in found] == ["weak-key"]
    assert "CN=Small Intermediate" in found[0].description
    assert "RSA 1024 bits" in found[0].title
    # Where the chain cannot be read (Python before 3.13), it is still a weak key.
    tls = Scripted(
        {(True, None): _failed(67, "CA certificate key too weak"), (False, None): _shown(leaf)}
    )
    found, _, _ = _look(tls)
    assert [(f.param, f.title) for f in found] == [("weak-key", "TLS certificate uses a weak key")]

    # A short key under a chain that verifies (a lenient local policy) is
    # reported from the certificate itself — an elliptic-curve one too.
    assert [f.param for f in _look(FakeTls(weak))[0]] == ["weak-key"]
    found, _, _ = _look(FakeTls(_good_cert(issuer=ca, curve=ec.SECP192R1())))
    assert [(f.param, f.title) for f in found] == [
        ("weak-key", "TLS certificate uses a weak key (EC 192 bits)")
    ]
    # A key that can be broken with means that exist today is rated above one
    # that is merely shorter than clients accept.
    from app.scanning.tls_check import _key_finding

    assert _key_finding("RSA", 512, "The certificate", "").severity == Severity.HIGH
    assert _key_finding("RSA", 1024, "The certificate", "").severity == Severity.MEDIUM
    # A 2048-bit RSA key and a P-256 key are neither.
    assert _look(FakeTls(_good_cert(use_rsa=True)))[0] == []
    assert _look(FakeTls(_good_cert()))[0] == []


def test_a_weak_signature_is_one_finding_and_names_the_certificate() -> None:
    """A SHA-1 leaf gave two findings (untrusted chain, weak signature); a
    SHA-1 intermediate was never named."""
    at = datetime(2027, 3, 1, tzinfo=UTC)
    sha1 = x509.load_pem_x509_certificate(SHA1_SIGNED_PEM)
    weak_digest = _failed(68, "CA signature digest algorithm too weak")
    found, gaps, _ = _look(
        Scripted({(True, None): weak_digest, (False, None): _shown(sha1)}), at=at
    )
    assert [f.param for f in found] == ["weak-signature"] and gaps == []
    assert found[0].title == "TLS certificate is signed with a weak algorithm (sha1)"
    assert "OpenSSL code 68" in found[0].evidence

    # The server's own certificate is sound; the one above it is signed with SHA-1.
    leaf = _good_cert(issuer=make_cert(("Known Root",), ca=True))
    shown = _shown(leaf, chain_der=(_der(leaf), _der(sha1)))
    found, _, _ = _look(Scripted({(True, None): weak_digest, (False, None): shown}))
    assert [f.param for f in found] == ["weak-signature"]
    assert "A certificate above the one" in found[0].description
    assert "CN=shop.example.test" in found[0].evidence.splitlines()[-1]
    # No chain to read: still one finding, and still the right one.
    found, _, _ = _look(Scripted({(True, None): weak_digest, (False, None): _shown(leaf)}))
    assert [(f.param, f.title) for f in found] == [
        ("weak-signature", "TLS certificate is signed with a weak algorithm")
    ]


def test_an_expired_certificate_above_the_servers_own_is_named() -> None:
    """Reported as "issuer private or unknown" next to the leaf's own,
    in-date, validity."""
    ca = make_cert(
        ("Old Intermediate",),
        ca=True,
        not_before=NOW - timedelta(days=800),
        not_after=NOW - timedelta(days=3),
    )
    leaf = _good_cert(issuer=ca)
    expired = _failed(10, "certificate has expired")
    shown = _shown(leaf, chain_der=(_der(leaf), _der(ca[0])))
    found, gaps, _ = _look(Scripted({(True, None): expired, (False, None): shown}))
    assert [f.param for f in found] == ["chain-expired"] and gaps == []
    f = found[0]
    assert f.title == "TLS certificate chain contains an expired certificate"
    assert "CN=Old Intermediate" in f.description and "is in date" in f.description
    assert f.cwe == "CWE-324" and "OpenSSL code 10" in f.evidence

    # Not in what the server sent (or the chain cannot be read): untrusted,
    # and the text no longer says the issuer is unknown.
    found, _, _ = _look(Scripted({(True, None): expired, (False, None): _shown(leaf)}))
    assert [f.param for f in found] == ["untrusted-chain"]
    assert "outside its validity period" in found[0].description
    assert "private or unknown" not in found[0].description


def test_chain_problems_against_real_sockets(tmp_path, direct, monkeypatch) -> None:
    now = datetime.now(UTC)
    root = make_cert(("Test Root CA",), ca=True)
    monkeypatch.setenv("SSL_CERT_FILE", str(write_pem(tmp_path, *root, "ca")))

    def look(port: int):
        client = _local_client(port)
        ctx = CheckContext()
        url = f"https://shop.test:{port}/"
        return list(iter_check(TestClass.TLS_CERTIFICATE, client, url, ctx)), ctx.gaps

    # A 1024-bit key under a trusted root.
    weak = make_cert(("shop.test",), issuer=root, use_rsa=True, rsa_bits=1024)
    with https_server(write_pem(tmp_path, *weak, "weak"), ciphers="DEFAULT") as port:
        seen = pinned_tls_handshake("shop.test", port, ["127.0.0.1"], 5.0, verify=True)
        found, gaps = look(port)
    if seen.verify_code == 66:  # the local policy refuses the key, as browsers do
        assert [f.param for f in found] == ["weak-key"] and gaps == []
    else:
        assert "weak-key" in [f.param for f in found]

    # A sound certificate under an intermediate that has expired.
    old = make_cert(
        ("Old Intermediate",),
        ca=True,
        issuer=root,
        not_before=now - timedelta(days=800),
        not_after=now - timedelta(days=3),
    )
    leaf = make_cert(("shop.test",), issuer=old)
    pem = write_pem(tmp_path, *leaf, "leaf")
    chain = tmp_path / "chain.pem"
    chain.write_bytes(
        b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (leaf[0], old[0]))
    )
    with https_server(pem, chain=chain) as port:
        shown = pinned_tls_handshake("shop.test", port, ["127.0.0.1"], 5.0)
        found, gaps = look(port)
    if shown.chain_der:  # Python 3.13: the chain the server sent can be read
        assert shown.chain_der == (_der(leaf[0]), _der(old[0]))
        assert [f.param for f in found] == ["chain-expired"]
        assert "CN=Old Intermediate" in found[0].description
    else:
        assert [f.param for f in found] == ["untrusted-chain"]


def test_the_chain_is_read_only_where_python_can() -> None:
    from app.scanning.transport import _presented_chain

    class Before313:
        pass

    class Since313:
        def get_unverified_chain(self):
            return [b"leaf", b"intermediate"]

    class NoChain:
        def get_unverified_chain(self):
            return None

    assert _presented_chain(Before313()) == ()  # type: ignore[arg-type]
    assert _presented_chain(Since313()) == (b"leaf", b"intermediate")  # type: ignore[arg-type]
    assert _presented_chain(NoChain()) == ()  # type: ignore[arg-type]


# ── A certificate the parser cannot read ─────────────────────────────────────


def test_a_certificate_that_cannot_be_read_does_not_end_the_check() -> None:
    """Each of these raised out of the check: the scan lost the TLS check and
    the legacy versions were never asked."""
    cert = _good_cert(use_rsa=True)
    der = _der(cert)
    sha256_rsa = bytes.fromhex("2a864886f70d01010b")
    unknown_algorithm = der.replace(sha256_rsa, bytes.fromhex("2a864886f70d01017f"))
    cases = {
        "unknown signature algorithm": (unknown_algorithm, ["untrusted-chain"], "signature algo"),
        "truncated": (der[: len(der) // 2], [], "could not be parsed"),
        "not a certificate": (b"\x30\x03\x02\x01\x01", [], "could not be parsed"),
    }
    for label, (odd, expected, said) in cases.items():
        tls = Scripted(
            {
                (True, None): _failed(18, "self-signed certificate"),
                (False, None): TlsHandshake(True, protocol="TLSv1.3", cert_der=odd),
                ("TLSv1.0",): TlsHandshake(True, protocol="TLSv1", cipher="AES128-SHA"),
            }
        )
        found, gaps, client = _look(tls)
        # What can be read is judged; the legacy versions are still asked.
        assert [f.param for f in found] == [*expected, "tls1.0"], label
        assert len(gaps) == 1 and said in gaps[0], (label, gaps)
        assert [r.method for r in client.records] == ["TLS", "TLS", "TLSv1.0", "TLSv1.1"]

    # One part unreadable: the rest is still judged, part by part.
    class OddNames:
        def __getattr__(self, name):
            return getattr(cert, name)

        @property
        def extensions(self):
            raise ValueError("a dNSName that is not ASCII")

    import app.scanning.tls_check as tls_check

    old = _good_cert(not_before=NOW - timedelta(days=400), not_after=NOW - timedelta(days=3))
    original = tls_check.x509.load_der_x509_certificate
    tls_check.x509.load_der_x509_certificate = lambda der: OddNames()
    cert = old
    try:
        found, gaps, _ = _look(FakeTls(old, verify_error=(10, "certificate has expired")))
    finally:
        tls_check.x509.load_der_x509_certificate = original
    assert [f.param for f in found] == ["certificate-expired"]  # no made-up name mismatch
    assert len(gaps) == 1 and "(subjectAltName) and was not judged" in gaps[0]
    assert "names: (could not be read)" in found[0].evidence


# ── Every address of the host ────────────────────────────────────────────────


def test_each_address_is_asked_and_each_different_certificate_is_judged() -> None:
    """Only the first reachable address was inspected: a sound certificate
    there and an expired one on the next gave nothing."""
    good = _good_cert()
    bad = _good_cert(
        ("other.example.test",),
        not_before=NOW - timedelta(days=400),
        not_after=NOW - timedelta(days=3),
    )
    addresses = ["93.184.216.34", "93.184.216.35", "93.184.216.36"]
    tls = Scripted(
        {
            (True, None): _shown(good),
            (False, None, "93.184.216.35"): _shown(good),
            (False, None, "93.184.216.36"): _shown(bad),
            (True, None, "93.184.216.36"): _failed(10, "certificate has expired"),
        }
    )
    found, gaps, client = _look(tls, resolver=lambda h: addresses)
    assert [f.param for f in found] == ["certificate-expired", "hostname-mismatch"]
    assert all("shop.example.test:443 at 93.184.216.36" in f.evidence for f in found)
    assert gaps == []
    # One handshake for each further address, and one more to verify the
    # certificate that differs — each to that address alone.
    assert tls.calls == [
        (True, None, tuple(addresses)),
        (False, None, ("93.184.216.35",)),
        (False, None, ("93.184.216.36",)),
        (True, None, ("93.184.216.36",)),
        (False, "TLSv1.0", tuple(addresses)),
        (False, "TLSv1.1", tuple(addresses)),
    ]
    assert client.request_count == 6 <= MAX_PROBES
    assert all(r.url == f"https://{HOST}:443/" and r.allowed for r in client.records)

    # The same problem on two addresses is one finding, not two.
    tls = Scripted(
        {
            (True, None): _failed(10, "certificate has expired"),
            (False, None): _shown(bad),
            (False, None, "93.184.216.35"): _shown(
                _good_cert(not_before=NOW - timedelta(days=90), not_after=NOW - timedelta(days=1))
            ),
            (True, None, "93.184.216.35"): _failed(10, "certificate has expired"),
        }
    )
    found, _, _ = _look(tls, resolver=lambda h: addresses[:2])
    assert [f.param for f in found] == ["certificate-expired", "hostname-mismatch"]


def test_the_addresses_asked_are_bounded_and_one_that_is_silent_is_a_gap() -> None:
    from app.scanning.tls_check import MAX_ADDRESSES

    many = [f"93.184.216.{n}" for n in range(30, 40)]
    different = iter(_good_cert() for _ in range(20))
    tls = Scripted(
        {(True, None): _shown(_good_cert()), (False, None): lambda ip: _shown(next(different))}
    )
    found, gaps, client = _look(tls, resolver=lambda h: many)
    assert found == [] and gaps == []
    asked = [c[2][0] for c in tls.calls if len(c[2]) == 1]
    assert sorted(set(asked)) == many[1:MAX_ADDRESSES]
    # The most a run can make: every further address has its own certificate.
    assert client.request_count == 1 + 2 * (MAX_ADDRESSES - 1) + 2 <= MAX_PROBES

    def silent(host, port, ips, timeout, verify, version):
        if ips == ["93.184.216.31"]:
            raise TimeoutError("timed out")
        return _shown(_good_cert()) if version is None else REFUSED

    found, gaps, client = _look(silent, resolver=lambda h: many[:2])
    assert found == []
    assert gaps == [f"the certificate of {HOST}:443 at 93.184.216.31 was not read (no answer)"]
    assert [r.got_answer for r in client.records] == [True, False, True, True]

    # A single address: nothing more is asked than before.
    tls = FakeTls(_good_cert())
    assert _look(tls)[0] == [] and len(tls.calls) == 3


def test_only_a_vetted_address_is_dialled() -> None:
    tls = FakeTls(_good_cert())
    client = _client(tls, resolver=lambda h: ["93.184.216.34", "93.184.216.35"])
    seen = client.tls_probe(BASE, address="93.184.216.35")
    assert tls.calls[-1][2] == ["93.184.216.35"]
    assert seen.address == "93.184.216.35"
    assert seen.addresses == ("93.184.216.34", "93.184.216.35")
    with pytest.raises(RequestFailed):
        client.tls_probe(BASE, address="10.0.0.5")  # not an address of this host
    assert len(tls.calls) == 1 and client.records[-1].got_answer is False
    with pytest.raises(ValueError):
        client.tls_probe(BASE, version="SSLv3")
    client.tls_probe(BASE, version="TLS-any")
    assert client.records[-1].method == "TLS-any" and len(client.records[-1].method) <= 16


def test_two_addresses_with_different_certificates_on_real_sockets(
    tmp_path, direct, monkeypatch
) -> None:
    now = datetime.now(UTC)
    root = make_cert(("Test Root CA",), ca=True)
    monkeypatch.setenv("SSL_CERT_FILE", str(write_pem(tmp_path, *root, "ca")))
    good = make_cert(("shop.test",), issuer=root)
    bad = make_cert(
        ("other.test",), not_before=now - timedelta(days=400), not_after=now - timedelta(days=5)
    )
    with https_server(write_pem(tmp_path, *good, "good")) as port:
        try:
            second = https_server(write_pem(tmp_path, *bad, "bad"), address="127.0.0.2", port=port)
            second.__enter__()
        except OSError:
            pytest.skip("127.0.0.2 cannot be bound here")
        try:
            client = _local_client(port)
            client.resolver = lambda h: ["127.0.0.1", "127.0.0.2"]
            ctx = CheckContext()
            url = f"https://shop.test:{port}/"
            found = list(iter_check(TestClass.TLS_CERTIFICATE, client, url, ctx))
            first = pinned_tls_handshake("shop.test", port, ["127.0.0.1", "127.0.0.2"], 5.0)
        finally:
            second.__exit__(None, None, None)
    assert [f.param for f in found] == [
        "certificate-expired",
        "hostname-mismatch",
        "untrusted-chain",
    ]
    assert all("at 127.0.0.2" in f.evidence for f in found) and ctx.gaps == []
    assert [r.method for r in client.records] == [
        "TLS",
        "TLS",
        "TLS",
        "TLS-GROUPS",
        "TLS-GROUPS",
        "TLSv1.0",
        "TLSv1.1",
    ]
    assert first.address == "127.0.0.1"


def test_an_address_this_host_has_no_route_to_is_not_asked(monkeypatch) -> None:
    """A scanner without IPv6 reaches none of a target's IPv6 addresses, in
    any check; a handshake "to" one would fail here on every scan."""
    from app.scanning import transport

    assert transport._has_route("127.0.0.1")
    real_socket = transport.socket.socket

    def no_ipv6(family, *args, **kwargs):
        if family == transport.socket.AF_INET6:
            raise OSError(97, "Address family not supported by protocol")
        return real_socket(family, *args, **kwargs)

    monkeypatch.setattr(transport.socket, "socket", no_ipv6)
    assert not transport._has_route("2001:db8::1") and transport._has_route("127.0.0.1")


# ── Names ────────────────────────────────────────────────────────────────────


def test_a_wildcard_over_a_registry_names_no_host() -> None:
    assert not certificate_matches("example.com", ["*.com"], [])
    assert not certificate_matches("example.co.uk", ["*.co.uk"], [])
    assert not certificate_matches("example.com.au", ["*.com.au"], [])
    assert not certificate_matches("intranet.local", ["*.local"], [])
    assert not certificate_matches("localhost", ["*.localhost", "*."], [])
    # Under a name of two labels or more that is somebody's, it does.
    assert certificate_matches("www.example.com", ["*.example.com"], [])
    assert certificate_matches("www.example.co.uk", ["*.example.co.uk"], [])
    assert certificate_matches("shop.EXAMPLE.co.uk.", ["*.example.CO.UK"], [])
    # …and an exact name is an exact name, however short.
    assert certificate_matches("localhost", ["localhost"], [])
