"""The TLS / certificate check.

For an HTTPS target it reads the certificate the server presents and reports,
each as its own finding with a stable ``param``:

  ``certificate-expired`` / ``certificate-not-yet-valid`` / ``certificate-expiring``
                        outside its validity period, or within 30 days of its end;
  ``hostname-mismatch`` the certificate does not name the host being assessed;
  ``untrusted-chain``   self-signed, or issued by an authority the scanner's
                        trust store does not know;
  ``weak-signature``    signed with MD5 or SHA-1;
  ``tls1.0``, ``tls1.1`` the server still completes a handshake at that version.

Every handshake goes through :meth:`ScopedHttpClient.tls_probe`, so it is
scope-checked, rate-limited, budgeted, logged and pinned like a request; this
module never opens a socket. Nothing is sent after a handshake.

The check judges the certificate on its merits whatever the target's "accept
this certificate" setting says — that setting only lets the scanner's own
requests through; the problem is still reported here.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator
from datetime import UTC, timedelta
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from cryptography import x509

from app.enums import Confidence, Severity
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    TLS_LEGACY_VERSIONS,
    EgressDenied,
    RequestFailed,
    ScopedHttpClient,
    TlsHandshake,
)

if TYPE_CHECKING:
    from app.scanning.checks import CheckContext

EXPIRY_WARNING_DAYS = 30
# Upper bound on the handshakes one run of the check makes: one verifying, one
# more to read a certificate that did not verify, and one per legacy version.
MAX_PROBES = 2 + len(TLS_LEGACY_VERSIONS)

_WEAK_HASHES = frozenset({"md2", "md4", "md5", "sha1"})
# OpenSSL verification results that only restate that the certificate is
# outside its validity period (reported on its own, from the certificate).
_V_NOT_YET_VALID, _V_EXPIRED, _V_SELF_SIGNED = 9, 10, 18

_OWASP = "A02:2021"
# An attacker on the network path can read or alter the session.
_CVSS_MITM = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N"
_CVSS_SOON = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L"
_CVSS_LEGACY = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"


def _probe(client: ScopedHttpClient, url: str, **kw) -> TlsHandshake | None:
    try:
        return client.tls_probe(url, **kw)
    except (RequestFailed, EgressDenied):
        return None  # unreachable or out of scope: nothing was learned


def _san(cert: x509.Certificate) -> tuple[list[str], list[str]]:
    """(DNS names, IP addresses) from the subjectAltName extension."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return [], []
    return (
        [str(n) for n in san.get_values_for_type(x509.DNSName)],
        [str(ip) for ip in san.get_values_for_type(x509.IPAddress)],
    )


def _same_address(entry: str, wanted: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """A subjectAltName iPAddress entry against the address asked for. An entry
    that is not one address (a network, as name constraints write them) names
    no host and matches nothing — it must not end the check."""
    try:
        return ipaddress.ip_address(entry) == wanted
    except ValueError:
        return False


def certificate_matches(host: str, dns_names: list[str], ip_addresses: list[str]) -> bool:
    """Whether a certificate with these subjectAltName entries is valid for
    ``host``, by the rules browsers apply (RFC 6125): an exact name, or a
    wildcard standing for exactly one left-most label. The subject's common
    name is not consulted — browsers stopped honouring it."""
    name = host.strip().lower().rstrip(".")
    try:
        wanted = ipaddress.ip_address(name.strip("[]"))
    except ValueError:
        pass
    else:
        return any(_same_address(ip, wanted) for ip in ip_addresses)
    for pattern in dns_names:
        p = pattern.lower().rstrip(".")
        if p == name:
            return True
        if p.startswith("*.") and "*" not in p[1:]:
            suffix = p[1:]  # ".example.com"
            label = name[: -len(suffix)] if name.endswith(suffix) else ""
            if label and "." not in label:
                return True
    return False


def _finding(
    title: str,
    description: str,
    severity: Severity,
    param: str,
    cwe: str,
    cvss: str,
    evidence: str,
    confidence: Confidence = Confidence.HIGH,
) -> RawFinding:
    return RawFinding(
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        cwe=cwe,
        owasp_category=_OWASP,
        cvss_vector=cvss,
        # A property of the site, not of one path: reported once, at the root.
        endpoint="/",
        param=param,
        evidence=evidence,
    )


def _describe(cert: x509.Certificate, shake: TlsHandshake, host: str, port: int) -> str:
    dns, ips = _san(cert)
    names = ", ".join((dns + ips)[:10]) or "(none)"
    algo = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "n/a"
    return (
        f"{host}:{port} — subject: {cert.subject.rfc4514_string()[:200]}\n"
        f"issuer: {cert.issuer.rfc4514_string()[:200]}\n"
        f"valid: {cert.not_valid_before_utc:%Y-%m-%d} to {cert.not_valid_after_utc:%Y-%m-%d}\n"
        f"names: {names}\n"
        f"signature hash: {algo}; negotiated: {shake.protocol or 'n/a'}"
    )


def check_tls_certificate(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    parts = urlsplit(base_url)
    if parts.scheme.lower() != "https":
        return  # no TLS to inspect; the transport check reports cleartext HTTP
    host = (parts.hostname or "").rstrip(".")
    port = parts.port or 443

    # Is the chain trusted? One handshake that verifies it (the name is judged
    # below, from the certificate, so a mismatch does not mask a trust problem).
    verified = _probe(client, base_url, verify=True)
    if verified is None:
        return
    shake = verified
    if not verified.established:
        if verified.verify_code is None:
            # The handshake itself failed: there is no certificate to read, and
            # so nothing this check can say — which is not the same as clean.
            ctx.gaps.append(
                f"the TLS handshake with {host}:{port} failed "
                f"({verified.error or 'no reason given'}); no certificate was read"
            )
            return
        # It did not verify. Read the certificate anyway, to say what is wrong.
        unverified = _probe(client, base_url)
        if unverified is None or not unverified.established:
            if unverified is not None:
                ctx.gaps.append(
                    f"the certificate of {host}:{port} could not be read "
                    f"({unverified.error or 'handshake refused'})"
                )
            return
        shake = unverified
    if not shake.cert_der:
        return
    cert = x509.load_der_x509_certificate(shake.cert_der)
    summary = _describe(cert, shake, host, port)
    now = client.now().astimezone(UTC)
    not_before, not_after = cert.not_valid_before_utc, cert.not_valid_after_utc
    self_signed = cert.issuer == cert.subject

    out_of_period = False
    if now >= not_after:
        out_of_period = True
        yield _finding(
            "TLS certificate has expired",
            f"The certificate {host} presents expired on {not_after:%Y-%m-%d}. Browsers show a "
            "full-page warning, API clients refuse to connect, and anyone taught to click "
            "through the warning can no longer tell the real site from an interception.",
            Severity.MEDIUM,
            "certificate-expired",
            "CWE-324",
            _CVSS_MITM,
            summary,
        )
    elif now < not_before:
        out_of_period = True
        yield _finding(
            "TLS certificate is not yet valid",
            f"The certificate {host} presents is only valid from {not_before:%Y-%m-%d}. "
            "Clients reject it until then, exactly as they would an expired one.",
            Severity.MEDIUM,
            "certificate-not-yet-valid",
            "CWE-324",
            _CVSS_MITM,
            summary,
        )
    elif not_after - now <= timedelta(days=EXPIRY_WARNING_DAYS):
        days = (not_after - now).days
        yield _finding(
            "TLS certificate expires soon",
            f"The certificate {host} presents expires on {not_after:%Y-%m-%d}, in {days} "
            f"day(s). If it is not renewed before then, browsers and API clients will "
            "refuse the site.",
            Severity.LOW,
            "certificate-expiring",
            "CWE-324",
            _CVSS_SOON,
            summary,
        )

    dns_names, ip_addresses = _san(cert)
    if not certificate_matches(host, dns_names, ip_addresses):
        yield _finding(
            "TLS certificate does not match the host name",
            f"The certificate is not issued for {host}: its subjectAltName lists "
            f"{', '.join((dns_names + ip_addresses)[:6]) or 'no names'}. Clients cannot tell "
            "this server from an impostor, so they warn or refuse to connect.",
            Severity.MEDIUM,
            "hostname-mismatch",
            "CWE-297",
            _CVSS_MITM,
            summary,
        )

    if not verified.established:
        code = verified.verify_code
        restates_validity = out_of_period and code in (_V_EXPIRED, _V_NOT_YET_VALID)
        if not restates_validity:
            why = verified.verify_message or "verification failed"
            if self_signed or code == _V_SELF_SIGNED:
                title = "TLS certificate is not trusted (self-signed)"
                detail = (
                    "It is self-signed: no certificate authority vouches for it, so a client "
                    "has nothing to check it against."
                )
            else:
                title = "TLS certificate is not trusted"
                detail = (
                    "Its chain does not lead to a certificate authority clients trust — the "
                    "issuer is private or unknown, or the server does not send the "
                    "intermediate certificates."
                )
            yield _finding(
                title,
                f"The certificate {host} presents cannot be verified ({why}). {detail} "
                "Visitors get a warning they are taught to ignore, which is exactly what an "
                "interception looks like. If this is an internal authority your users "
                "already trust, confirm that and close the finding as expected.",
                Severity.MEDIUM,
                "untrusted-chain",
                "CWE-295",
                _CVSS_MITM,
                f"{summary}\nverification: {why} (OpenSSL code {code})",
            )

    algo = cert.signature_hash_algorithm
    # A self-signed certificate's own signature is not what a client relies on;
    # it is already reported as untrusted.
    if algo is not None and algo.name.lower() in _WEAK_HASHES and not self_signed:
        yield _finding(
            f"TLS certificate is signed with a weak algorithm ({algo.name})",
            f"The certificate is signed using {algo.name.upper()}, a hash for which collisions "
            "are practical. A forged certificate with the same signature could impersonate "
            "the site; current browsers reject such certificates outright.",
            Severity.MEDIUM,
            "weak-signature",
            "CWE-328",
            _CVSS_MITM,
            summary,
        )

    for version in TLS_LEGACY_VERSIONS:
        legacy = _probe(client, base_url, version=version)
        # Reported only when a handshake at that version was actually completed.
        # When the local OpenSSL build cannot offer TLS 1.0/1.1 at all
        # (``offered`` is False: the protocol is compiled out, or its security
        # policy forbids it even at SECLEVEL 0), this part of the check is
        # skipped — it says nothing about the server, so nothing is reported.
        if legacy is None or not legacy.offered or not legacy.established:
            continue
        number = version.removeprefix("TLSv")
        yield _finding(
            f"Legacy protocol TLS {number} is accepted",
            f"The server completes a TLS {number} handshake. TLS 1.0 and 1.1 were withdrawn "
            "in 2021 (RFC 8996): they rely on SHA-1 and MD5 and lack modern cipher suites, "
            "so a client that can be pushed down to them gets weaker protection than the "
            "site otherwise offers.",
            Severity.MEDIUM,
            f"tls{number}",
            "CWE-326",
            _CVSS_LEGACY,
            f"{host}:{port} — a {version} handshake completed"
            + (f" with {legacy.cipher}" if legacy.cipher else ""),
        )
