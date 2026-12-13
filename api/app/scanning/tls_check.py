"""The TLS / certificate check.

For an HTTPS target it reads the certificate the server presents and reports,
each as its own finding with a stable ``param``:

  ``certificate-expired`` / ``certificate-not-yet-valid`` / ``certificate-expiring``
                        outside its validity period, or within 30 days of its end;
  ``hostname-mismatch`` the certificate does not name the host being assessed;
  ``untrusted-chain``   self-signed, or issued by an authority the scanner's
                        trust store does not know;
  ``chain-expired`` / ``chain-not-yet-valid``
                        a certificate above the server's own, in the chain it
                        sends, is outside its validity period;
  ``weak-signature``    the server's certificate, or one above it, is signed
                        with MD5 or SHA-1;
  ``weak-key``          its key, or one above it, is too short to rely on;
  ``tls1.0``, ``tls1.1`` the server still completes a handshake at that version;
  ``legacy-only``       it completes one at no later version;
  ``weak-ciphers-only`` it accepts none of the cipher suites a current client
                        offers.

A host with several addresses is asked on each of them (up to MAX_ADDRESSES):
a load balancer's members do not always carry the same certificate, and a
visitor is sent to any of them.

Every handshake goes through :meth:`ScopedHttpClient.tls_probe`, so it is
scope-checked, rate-limited, budgeted, logged and pinned like a request; this
module never opens a socket. Nothing is sent after a handshake.

The check judges the certificate on its merits whatever the target's "accept
this certificate" setting says — that setting only lets the scanner's own
requests through; the problem is still reported here.

What the check could not look at is said (``ctx.gaps``), so that it does not
read as clean: a part of a certificate that cannot be read, an address that
does not answer, a protocol version this host's TLS library cannot offer.

Beside its findings the check writes down, for the report's cryptographic
inventory (app/crypto_inventory.py), which public-key algorithms it saw: the
key and the signature algorithm of each certificate the server sent, and its
key exchange. For a TLS 1.3 server that is the group it picks, asked with
two ClientHellos that complete no handshake
(:meth:`ScopedHttpClient.tls_group_probe`): one naming only groups that hold
ML-KEM, one naming only classical ones. For a server that speaks TLS 1.2 at
most it is the kind its cipher suite names, and the group is said not to
have been read. None of this is a finding, and none of it changes one.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

from app import crypto_inventory as inventory
from app.enums import Confidence, Severity, TestClass
from app.scanning import tls_groups
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    TLS_LEGACY_VERSIONS,
    TLS_PERMISSIVE,
    EgressDenied,
    RequestFailed,
    ScopedHttpClient,
    TlsHandshake,
    TlsProbeUnsupported,
    modern_cipher_suites,
)

if TYPE_CHECKING:
    from app.scanning.checks import CheckContext

EXPIRY_WARNING_DAYS = 30
# How many of a host's addresses are asked for their certificate.
MAX_ADDRESSES = 4
# Upper bound on the handshakes one run of the check makes: one verifying; one
# more, offering everything, for a server that refuses that one; one to read a
# certificate that did not verify; one per legacy version; and for each
# further address one to read its certificate and, when it is a different
# one, one to verify it; and the ClientHellos that ask a TLS 1.3 server which
# key-exchange group it picks.
GROUP_PROBES = 2
MAX_PROBES = 3 + len(TLS_LEGACY_VERSIONS) + 2 * (MAX_ADDRESSES - 1) + GROUP_PROBES
# The name the run keeps this check's part of the inventory under.
_STAGE = TestClass.TLS_CERTIFICATE.value

_WEAK_HASHES = frozenset({"md2", "md4", "md5", "sha1"})
# The shortest keys clients still accept, and the lengths below which a key
# can be broken with means that exist today.
_MIN_KEY_BITS = {"RSA": 2048, "DSA": 2048, "EC": 224}
_BROKEN_KEY_BITS = {"RSA": 1024, "DSA": 1024, "EC": 160}
# OpenSSL verification results that only restate that the certificate is
# outside its validity period (reported on its own, from the certificate).
_V_NOT_YET_VALID, _V_EXPIRED, _V_SELF_SIGNED = 9, 10, 18
# …and the ones that say what is wrong with a chain that is otherwise known:
# a key (the server's own, an authority's) or a signature too weak to accept.
_V_EE_KEY_TOO_SMALL, _V_CA_KEY_TOO_SMALL, _V_CA_MD_TOO_WEAK = 66, 67, 68
# What a handshake negotiated when it is none of the versions still in use.
_LEGACY_PROTOCOLS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"})
# Cipher suites (OpenSSL's names) that protect nothing: no encryption, no
# authentication, export-grade keys, RC4, single DES, MD5.
_BROKEN_CIPHER = re.compile(r"NULL|ADH|AECDH|EXP|RC4|DES-CBC-|MD5")
# Public suffixes of two labels: "*.co.uk" is a wildcard over a registry, as
# "*.com" is, and names no one's hosts. (The common ones; not the whole list.)
_TWO_LABEL_SUFFIXES = frozenset(
    f"{second}.{country}"
    for country, seconds in {
        "uk": ("co", "org", "ac", "gov", "ltd", "plc", "me", "net", "sch", "nhs"),
        "au": ("com", "net", "org", "edu", "gov", "id"),
        "nz": ("co", "net", "org", "ac", "govt"),
        "jp": ("co", "ne", "or", "ac", "go"),
        "kr": ("co", "ne", "or", "ac", "go"),
        "in": ("co", "net", "org", "ac", "gov"),
        "za": ("co", "net", "org", "ac", "gov"),
        "br": ("com", "net", "org", "gov", "edu"),
        "cn": ("com", "net", "org", "gov", "edu"),
        "tw": ("com", "net", "org", "gov", "edu"),
        "hk": ("com", "net", "org", "gov", "edu"),
        "sg": ("com", "net", "org", "gov", "edu"),
        "my": ("com", "net", "org", "gov", "edu"),
        "mx": ("com", "net", "org", "gob", "edu"),
        "ar": ("com", "net", "org", "gob", "edu"),
        "tr": ("com", "net", "org", "gov", "edu"),
        "ua": ("com", "net", "org", "gov", "edu"),
        "ru": ("com", "net", "org"),
        "il": ("co", "net", "org", "ac", "gov"),
        "id": ("co", "net", "or", "ac", "go"),
        "th": ("co", "net", "or", "ac", "go"),
        "ph": ("com", "net", "org", "gov", "edu"),
        "vn": ("com", "net", "org", "gov", "edu"),
        "pl": ("com", "net", "org"),
        "es": ("com", "nom", "org"),
        "co": ("com", "net", "org"),
    }.items()
    for second in seconds
)

_OWASP = "A02:2021"
# An attacker on the network path can read or alter the session.
_CVSS_MITM = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N"
_CVSS_SOON = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L"
_CVSS_LEGACY = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"
# Every session is on a protocol, a cipher or a key that is broken today.
_CVSS_BROKEN = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"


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


def _wildcard_covers_hosts(suffix: str) -> bool:
    """Whether "*.<suffix>" can name anyone's hosts: the suffix has at least
    two labels, and is not itself a registry's ("*.com" and "*.co.uk" would
    cover every site under them, and no client honours either)."""
    return suffix.count(".") >= 1 and suffix not in _TWO_LABEL_SUFFIXES


def certificate_matches(host: str, dns_names: list[str], ip_addresses: list[str]) -> bool:
    """Whether a certificate with these subjectAltName entries is valid for
    ``host``, by the rules browsers apply (RFC 6125): an exact name, or a
    wildcard standing for exactly one left-most label, under a name of at
    least two labels that is not a public suffix. The subject's common name
    is not consulted — browsers stopped honouring it."""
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
        if p.startswith("*.") and "*" not in p[1:] and _wildcard_covers_hosts(p[2:]):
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
    *,
    check: str,
) -> RawFinding:
    """``check``: the registered check the caller files it as
    (app/scanning/check_registry.yaml): what a certificate, a protocol
    version and a cipher suite show are different things."""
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
        check=check,
    )


# ── Reading a certificate, part by part ──────────────────────────────────────

_UNREAD: Any = object()


@dataclass
class _Certificate:
    """A certificate, read one part at a time. A server decides what it
    presents, and the parser refuses some of it (a signature algorithm it does
    not know, a name that is not ASCII): the part that cannot be read is
    noted and left unjudged, and the rest is still judged."""

    cert: x509.Certificate
    unread: list[str] = field(default_factory=list)

    def read(self, part: str, get: Callable[[x509.Certificate], Any]) -> Any:
        try:
            return get(self.cert)
        except Exception:  # noqa: BLE001 — whatever the parser makes of hostile bytes
            if part not in self.unread:
                self.unread.append(part)
            return _UNREAD

    @property
    def subject(self) -> Any:
        return self.read("subject", lambda c: c.subject.rfc4514_string()[:200])

    @property
    def issuer(self) -> Any:
        return self.read("issuer", lambda c: c.issuer.rfc4514_string()[:200])

    @property
    def self_signed(self) -> bool:
        return self.read("issuer", lambda c: c.issuer == c.subject) is True

    @property
    def validity(self) -> Any:
        """(not before, not after), or _UNREAD."""
        return self.read(
            "validity period", lambda c: (c.not_valid_before_utc, c.not_valid_after_utc)
        )

    @property
    def names(self) -> Any:
        """(DNS names, IP addresses), or _UNREAD."""
        return self.read("subjectAltName", _san)

    @property
    def signature_hash(self) -> Any:
        """The hash its signature is made over ("" when the algorithm uses
        none of its own, as Ed25519), or _UNREAD."""

        def name(c: x509.Certificate) -> str:
            algo = c.signature_hash_algorithm
            return algo.name.lower() if algo is not None else ""

        return self.read("signature algorithm", name)

    @property
    def key(self) -> Any:
        """(kind, bits) of its public key — ("", 0) for a kind with no
        length to judge — or _UNREAD."""

        def strength(c: x509.Certificate) -> tuple[str, int]:
            key = c.public_key()
            if isinstance(key, rsa.RSAPublicKey):
                return "RSA", key.key_size
            if isinstance(key, dsa.DSAPublicKey):
                return "DSA", key.key_size
            if isinstance(key, ec.EllipticCurvePublicKey):
                return "EC", key.curve.key_size
            return "", 0

        return self.read("public key", strength)

    @property
    def weak_key(self) -> tuple[str, int] | None:
        key = self.key
        if key is _UNREAD or key[1] >= _MIN_KEY_BITS.get(key[0], 0):
            return None
        return key


def _load(der: bytes) -> _Certificate | None:
    try:
        return _Certificate(x509.load_der_x509_certificate(der))
    except Exception:  # noqa: BLE001 — not a certificate the parser can open at all
        return None


def _shown(value: Any, unread: str = "(could not be read)") -> str:
    return unread if value is _UNREAD else str(value)


def _describe(cert: _Certificate, shake: TlsHandshake, where: str) -> str:
    names = cert.names
    listed = (
        _shown(names) if names is _UNREAD else ", ".join((names[0] + names[1])[:10]) or "(none)"
    )
    period = cert.validity
    valid = _shown(period) if period is _UNREAD else f"{period[0]:%Y-%m-%d} to {period[1]:%Y-%m-%d}"
    algo = cert.signature_hash
    return (
        f"{where} — subject: {_shown(cert.subject)}\n"
        f"issuer: {_shown(cert.issuer)}\n"
        f"valid: {valid}\n"
        f"names: {listed}\n"
        f"signature hash: {_shown(algo) or 'n/a'}; negotiated: {shake.protocol or 'n/a'}"
    )


def _above(shake: TlsHandshake) -> list[_Certificate]:
    """The certificates the server sent above its own (intermediates, and a
    root when it sends one), where the handshake could say."""
    return [c for c in (_load(der) for der in shake.chain_der[1:8]) if c is not None]


def _key_finding(kind: str, bits: int, whose: str, evidence: str) -> RawFinding:
    broken = bits < _BROKEN_KEY_BITS.get(kind, 0)
    return _finding(
        f"TLS certificate uses a weak key ({kind} {bits} bits)",
        f"{whose} has a {bits}-bit {kind} key; clients expect at least "
        f"{_MIN_KEY_BITS[kind]} bits. "
        + (
            "A key of this length can be recovered with modest means, and whoever does "
            "can impersonate the site or read what was sent to it."
            if broken
            else "A key of this length is within reach of a well-resourced attacker, and "
            "current browsers and libraries refuse the certificate outright."
        ),
        Severity.HIGH if broken else Severity.MEDIUM,
        "weak-key",
        "CWE-326",
        _CVSS_BROKEN if broken else _CVSS_MITM,
        evidence,
        check="tls_certificate.weak_key",
    )


def _signature_finding(algo: str, whose: str, evidence: str) -> RawFinding:
    return _finding(
        f"TLS certificate is signed with a weak algorithm ({algo})",
        f"{whose} is signed using {algo.upper()}, a hash for which collisions "
        "are practical. A forged certificate with the same signature could impersonate "
        "the site; current browsers reject such certificates outright.",
        Severity.MEDIUM,
        "weak-signature",
        "CWE-328",
        _CVSS_MITM,
        evidence,
        check="tls_certificate.weak_signature",
    )


def _judge(
    cert: _Certificate,
    shake: TlsHandshake,
    verified: TlsHandshake | None,
    host: str,
    where: str,
    now: datetime,
) -> Iterator[RawFinding]:
    """What is wrong with one certificate, as presented in ``shake``.
    ``verified`` is the handshake that asked whether its chain is trusted
    (None when that could not be asked)."""
    summary = _describe(cert, shake, where)
    self_signed = cert.self_signed

    out_of_period = False
    period = cert.validity
    if period is not _UNREAD:
        not_before, not_after = period
        if now >= not_after:
            out_of_period = True
            yield _finding(
                "TLS certificate has expired",
                f"The certificate {host} presents expired on {not_after:%Y-%m-%d}. Browsers "
                "show a full-page warning, API clients refuse to connect, and anyone taught to "
                "click through the warning can no longer tell the real site from an "
                "interception.",
                Severity.MEDIUM,
                "certificate-expired",
                "CWE-324",
                _CVSS_MITM,
                summary,
                check="tls_certificate.not_valid_now",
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
                check="tls_certificate.not_valid_now",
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
                check="tls_certificate.expires_soon",
            )

    names = cert.names
    if names is not _UNREAD and not certificate_matches(host, *names):
        yield _finding(
            "TLS certificate does not match the host name",
            f"The certificate is not issued for {host}: its subjectAltName lists "
            f"{', '.join((names[0] + names[1])[:6]) or 'no names'}. Clients cannot tell "
            "this server from an impostor, so they warn or refuse to connect.",
            Severity.MEDIUM,
            "hostname-mismatch",
            "CWE-297",
            _CVSS_MITM,
            summary,
            check="tls_certificate.host_mismatch",
        )

    weak_key = cert.weak_key
    algo = cert.signature_hash
    # A self-signed certificate's own signature is not what a client relies on;
    # it is already reported as untrusted.
    weak_hash = algo is not _UNREAD and algo in _WEAK_HASHES and not self_signed
    key_reported = signature_reported = False

    if verified is not None and not verified.established:
        code = verified.verify_code
        why = verified.verify_message or "verification failed"
        verdict = f"{summary}\nverification: {why} (OpenSSL code {code})"
        above = _above(shake)
        untrusted = True
        if code in (_V_EXPIRED, _V_NOT_YET_VALID):
            # The same fact as the certificate's own dates, when those are it.
            untrusted = not out_of_period
            for other in () if out_of_period else above:
                dates = other.validity
                if dates is _UNREAD or dates[0] <= now < dates[1]:
                    continue
                expired = now >= dates[1]
                yield _finding(
                    "TLS certificate chain contains "
                    + ("an expired certificate" if expired else "a certificate not yet valid"),
                    f"The certificate {host} presents is in date, but one above it in the "
                    f"chain the server sends is not: {_shown(other.subject)} "
                    + (
                        f"expired on {dates[1]:%Y-%m-%d}"
                        if expired
                        else f"is only valid from {dates[0]:%Y-%m-%d}"
                    )
                    + ". Clients reject the whole chain, as they would an expired "
                    "certificate. The server needs the authority's current intermediate "
                    "certificate installed.",
                    Severity.MEDIUM,
                    "chain-expired" if expired else "chain-not-yet-valid",
                    "CWE-324",
                    _CVSS_MITM,
                    f"{verdict}\nin the chain: {_shown(other.subject)}, valid "
                    f"{dates[0]:%Y-%m-%d} to {dates[1]:%Y-%m-%d}",
                    check="tls_certificate.not_valid_now",
                )
                untrusted = False
                break
        elif code in (_V_EE_KEY_TOO_SMALL, _V_CA_KEY_TOO_SMALL):
            # The chain may well lead to a known authority: what OpenSSL
            # refuses is a key in it. Said as that, not as "issuer unknown".
            untrusted = self_signed
            key_reported = True
            if weak_key is not None:
                yield _key_finding(*weak_key, f"The certificate {host} presents", verdict)
            else:
                at_fault = next((c for c in above if c.weak_key is not None), None)
                if at_fault is not None and at_fault.weak_key is not None:
                    yield _key_finding(
                        *at_fault.weak_key,
                        f"A certificate above the one {host} presents, in the chain the "
                        f"server sends ({_shown(at_fault.subject)}),",
                        f"{verdict}\nin the chain: {_shown(at_fault.subject)}",
                    )
                else:
                    yield _finding(
                        "TLS certificate uses a weak key",
                        f"The certificate {host} presents cannot be verified ({why}): a key "
                        "in its chain is shorter than clients accept, so current browsers "
                        "and libraries refuse it outright.",
                        Severity.MEDIUM,
                        "weak-key",
                        "CWE-326",
                        _CVSS_MITM,
                        verdict,
                        check="tls_certificate.weak_key",
                    )
        elif code == _V_CA_MD_TOO_WEAK:
            untrusted = self_signed
            signature_reported = True
            if weak_hash:
                yield _signature_finding(algo, "The certificate", verdict)
            else:
                at_fault = next(
                    (c for c in above if c.signature_hash in _WEAK_HASHES and not c.self_signed),
                    None,
                )
                if at_fault is not None:
                    yield _signature_finding(
                        at_fault.signature_hash,
                        f"A certificate above the one {host} presents, in the chain the "
                        f"server sends ({_shown(at_fault.subject)}),",
                        f"{verdict}\nin the chain: {_shown(at_fault.subject)}",
                    )
                else:
                    yield _finding(
                        "TLS certificate is signed with a weak algorithm",
                        f"The certificate {host} presents cannot be verified ({why}): a "
                        "signature in its chain uses a hash for which collisions are "
                        "practical, so current browsers reject it outright.",
                        Severity.MEDIUM,
                        "weak-signature",
                        "CWE-328",
                        _CVSS_MITM,
                        verdict,
                        check="tls_certificate.weak_signature",
                    )
        if untrusted:
            if self_signed or code == _V_SELF_SIGNED:
                title = "TLS certificate is not trusted (self-signed)"
                detail = (
                    "It is self-signed: no certificate authority vouches for it, so a client "
                    "has nothing to check it against."
                )
            elif code in (_V_EXPIRED, _V_NOT_YET_VALID):
                title = "TLS certificate is not trusted"
                detail = (
                    "The server's own certificate is in date: it is a certificate above it, "
                    "in the chain or in the trust store, that is outside its validity period."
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
                verdict,
                check="tls_certificate.untrusted_chain",
            )

    if weak_hash and not signature_reported:
        yield _signature_finding(algo, "The certificate", summary)
    if weak_key is not None and not key_reported:
        yield _key_finding(*weak_key, f"The certificate {host} presents", summary)


# ── the cryptographic inventory ──────────────────────────────────────────────


def _identifier(cert: _Certificate, get: Callable[[x509.Certificate], Any]) -> tuple[str, str]:
    """(dotted identifier, the name the parser has for it or "") of one of a
    certificate's algorithm identifiers; ("", "") where it cannot be read."""
    try:
        oid = get(cert.cert)
        name = str(getattr(oid, "_name", "") or "")
        return str(oid.dotted_string), "" if name == "Unknown OID" else name
    except Exception:  # noqa: BLE001 — whatever the parser makes of hostile bytes
        return "", ""


def _certificate_inventory(
    book: inventory.Notebook, cert: _Certificate, at: str, seen: str
) -> None:
    """The key and the signature algorithm of one certificate. A key of a
    kind this module has no length for is listed by its identifier all the
    same: what the tables say of it is the inventory's to tell."""
    subject = cert.subject
    whose = "" if subject is _UNREAD else str(subject)
    oid, named = _identifier(cert, lambda c: c.public_key_algorithm_oid)
    key = cert.key
    kind, bits = ("", 0) if key is _UNREAD else key
    if oid or kind:
        book.add(
            _STAGE,
            inventory.CERTIFICATE_KEY,
            kind or named or oid,
            at=at,
            seen=seen,
            detail=whose,
            bits=bits or None,
            oid=oid,
        )
    else:
        book.note(
            _STAGE,
            inventory.CERTIFICATE_PART_NOT_READ,
            at=at,
            detail=f"the public key of {whose or 'a certificate'}",
        )
    oid, named = _identifier(cert, lambda c: c.signature_algorithm_oid)
    if oid:
        book.add(
            _STAGE,
            inventory.CERTIFICATE_SIGNATURE,
            named or oid,
            at=at,
            seen=seen,
            detail=whose,
            oid=oid,
        )
    else:
        book.note(
            _STAGE,
            inventory.CERTIFICATE_PART_NOT_READ,
            at=at,
            detail=f"the signature algorithm of {whose or 'a certificate'}",
        )


def _group_inventory(
    client: ScopedHttpClient, base_url: str, book: inventory.Notebook, at: str, address: str
) -> None:
    """Ask a TLS 1.3 server which group it picks, twice: among the groups
    that hold ML-KEM, and among the classical ones. Which groups those are is
    the inventory's table. A refusal of every group offered is written down
    as that; an exchange that could not be made, as not asked."""
    for offer, groups in inventory.tls_offers().items():
        post_quantum = offer == "post_quantum"
        if not groups:
            continue
        try:
            answer = client.tls_group_probe(base_url, groups, address=address or None)
        except (RequestFailed, EgressDenied, TlsProbeUnsupported) as e:
            book.note(_STAGE, inventory.GROUP_NOT_ASKED, at=at, detail=str(e))
            continue
        offered = ", ".join(inventory.tls_group_name(code) for code in groups)
        if answer.group is not None:
            book.add(
                _STAGE,
                inventory.TLS_KEY_EXCHANGE,
                inventory.tls_group_name(answer.group),
                at=at,
                seen=inventory.OFFERED_POST_QUANTUM
                if post_quantum
                else inventory.OFFERED_CLASSICAL,
                code=answer.group,
                detail="TLS 1.3",
            )
        elif answer.how == tls_groups.NO_GROUP:
            book.note(
                _STAGE,
                inventory.NO_POST_QUANTUM_GROUP if post_quantum else inventory.NO_CLASSICAL_GROUP,
                at=at,
                detail=offered,
            )
        else:
            book.note(
                _STAGE,
                inventory.GROUP_NOT_ASKED,
                at=at,
                detail=answer.detail or f"the server answered with alert {answer.alert}",
            )


def _inventory(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext, at: str, shake: TlsHandshake
) -> None:
    """Write down the public-key algorithms a completed handshake showed.
    One address of the host is asked: the one the handshake was made with."""
    book = ctx.crypto
    # The certificates, as sent: the server's own, then those above it.
    leaf = _load(shake.cert_der) if shake.cert_der else None
    if leaf is not None:
        _certificate_inventory(book, leaf, at, inventory.SERVER_CERTIFICATE)
        for above in _above(shake):
            _certificate_inventory(book, above, at, inventory.CHAIN_CERTIFICATE)
        if len(shake.chain_der) < 2 and not leaf.self_signed:
            book.note(_STAGE, inventory.CHAIN_NOT_SENT, at=at)
    elif shake.cert_der:
        book.note(
            _STAGE,
            inventory.CERTIFICATE_PART_NOT_READ,
            at=at,
            detail="the certificate could not be parsed",
        )
    # The key exchange.
    if shake.protocol == "TLSv1.3":
        _group_inventory(client, base_url, book, at, shake.address)
        return
    shown = inventory.cipher_suite_key_exchange(shake.cipher)
    spoken = ", ".join(p for p in (shake.protocol.replace("TLSv", "TLS "), shake.cipher) if p)
    if shown:
        book.add(
            _STAGE,
            inventory.TLS_KEY_EXCHANGE,
            shown,
            at=at,
            seen=inventory.OF_CIPHER_SUITE,
            cipher=shake.cipher,
            detail=spoken,
        )
        book.note(_STAGE, inventory.GROUP_NOT_READ_TLS12, at=at, detail=spoken)
    else:
        book.note(_STAGE, inventory.KEY_EXCHANGE_NOT_READ, at=at, detail=spoken)


def _only_first(findings: Iterable[RawFinding], reported: set[str]) -> Iterator[RawFinding]:
    """Each kind of finding once: the same problem on a second address is the
    same finding (its identity is the target and the ``param``)."""
    for finding in findings:
        if finding.param not in reported:
            reported.add(finding.param)
            yield finding


def check_tls_certificate(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    parts = urlsplit(base_url)
    if parts.scheme.lower() != "https":
        return  # no TLS to inspect; the transport check reports cleartext HTTP
    host = (parts.hostname or "").rstrip(".")
    port = parts.port or 443
    now = client.now().astimezone(UTC)
    reported: set[str] = set()

    # Is the chain trusted? One handshake that verifies it (the name is judged
    # below, from the certificate, so a mismatch does not mask a trust problem).
    verified = _probe(client, base_url, verify=True)
    if verified is None:
        return
    # The kind of handshake this server completes: the one the scanner's own
    # requests make (None), or only one that offers everything there is.
    mode: str | None = None
    # Why it refused the first, when it did.
    refused = ""
    if not verified.established and verified.verify_code is None:
        # The handshake itself failed. A server that speaks only what current
        # clients no longer offer fails it exactly so — and is the one most
        # worth a finding. Ask again, offering everything this host has.
        refused = verified.error or "no reason given"
        fallback = _probe(client, base_url, verify=True, version=TLS_PERMISSIVE)
        if fallback is None:
            return
        if fallback.established or fallback.verify_code is not None:
            mode, verified = TLS_PERMISSIVE, fallback
        else:
            # There is no certificate to read, and so nothing this check can
            # say about one — which is not the same as clean.
            ctx.gaps.append(
                f"the TLS handshake with {host}:{port} failed ({refused}); "
                + (
                    "no certificate was read"
                    if fallback.offered
                    else "this host's TLS library could not offer the server anything "
                    f"weaker ({fallback.error or 'no reason given'}), so no certificate "
                    "was read"
                )
            )

    shake: TlsHandshake | None = None
    if verified.established:
        shake = verified
    elif verified.verify_code is not None:
        # It did not verify. Read the certificate anyway, to say what is wrong.
        unverified = _probe(client, base_url, version=mode)
        if unverified is not None and unverified.established:
            shake = unverified
        elif unverified is not None:
            ctx.gaps.append(
                f"the certificate of {host}:{port} could not be read "
                f"({unverified.error or 'handshake refused'})"
            )

    # The best protocol version the server would agree to, offered them all.
    best = (shake.protocol or "not stated") if shake is not None and mode is not None else ""
    if shake is not None and mode is not None and best not in _LEGACY_PROTOCOLS:
        # A current protocol version, and still no handshake with what a
        # current client offers: it is the cipher suites.
        if shake.cipher and shake.cipher not in modern_cipher_suites():
            broken = _BROKEN_CIPHER.search(shake.cipher) is not None
            yield from _only_first(
                [
                    _finding(
                        "No modern cipher suite is accepted",
                        f"The server refuses the handshake a current client offers ({refused}) "
                        f"and, offered every suite there is, completes one with {shake.cipher}"
                        + (
                            ", which gives no real protection: anyone on the network path "
                            "can read or alter the session."
                            if broken
                            else ", a suite current clients have stopped offering. Browsers "
                            "and API clients cannot connect, and those that can get weaker "
                            "protection than they ask for."
                        ),
                        Severity.HIGH if broken else Severity.MEDIUM,
                        "weak-ciphers-only",
                        "CWE-327",
                        _CVSS_BROKEN if broken else _CVSS_LEGACY,
                        f"{host}:{port} — the default handshake failed: {refused}\n"
                        f"offered every cipher suite, the server chose {shake.cipher} "
                        f"({shake.protocol or 'version not stated'})",
                        check="tls_certificate.weak_ciphers_only",
                    )
                ],
                reported,
            )
        else:
            ctx.gaps.append(
                f"the first TLS handshake with {host}:{port} failed ({refused}) and a second "
                "one completed; why the first failed is not known"
            )

    if shake is not None and not shake.cert_der:
        if mode is not None:
            ctx.gaps.append(
                f"{host}:{port} completed a handshake without presenting a certificate "
                f"({shake.cipher or 'anonymous cipher suite'}); there was none to read"
            )
        shake = None

    if shake is not None and shake.cert_der:
        cert = _load(shake.cert_der)
        if cert is None:
            ctx.gaps.append(
                f"the certificate {host}:{port} presents could not be parsed; it was not judged"
            )
        else:
            yield from _only_first(
                _judge(cert, shake, verified, host, f"{host}:{port}", now), reported
            )
            if cert.unread:
                ctx.gaps.append(
                    f"part of the certificate {host}:{port} presents could not be read "
                    f"({', '.join(cert.unread)}) and was not judged"
                )
        # The host's other addresses: the same certificate, or another one.
        seen = {hashlib.sha256(shake.cert_der).digest()}
        others = [a for a in shake.addresses if a != shake.address][: MAX_ADDRESSES - 1]
        for address in others:
            at = f"{host}:{port} at {address}"
            other = _probe(client, base_url, version=mode, address=address)
            if other is None or not other.established or not other.cert_der:
                why = "no answer" if other is None else other.error or "handshake refused"
                ctx.gaps.append(f"the certificate of {at} was not read ({why})")
                continue
            fingerprint = hashlib.sha256(other.cert_der).digest()
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            # A different certificate on this address: judged as the first was.
            cert = _load(other.cert_der)
            if cert is None:
                ctx.gaps.append(
                    f"the certificate {at} presents could not be parsed; it was not judged"
                )
                continue
            trusted = _probe(client, base_url, verify=True, version=mode, address=address)
            if trusted is None or (not trusted.established and trusted.verify_code is None):
                ctx.gaps.append(f"whether the certificate of {at} is trusted could not be asked")
                trusted = None
            yield from _only_first(_judge(cert, other, trusted, host, at, now), reported)
            if cert.unread:
                ctx.gaps.append(
                    f"part of the certificate {at} presents could not be read "
                    f"({', '.join(cert.unread)}) and was not judged"
                )

    if shake is not None:
        # Not a finding: what the report's cryptographic inventory lists.
        _inventory(client, base_url, ctx, f"{host}:{port}", shake)

    # Whatever became of the certificate, the legacy versions are still asked:
    # the server that refused the first handshake is the one that may speak
    # nothing else.
    accepted: list[str] = []
    not_offered: list[str] = []
    for version in TLS_LEGACY_VERSIONS:
        legacy = _probe(client, base_url, version=version)
        if legacy is None:
            continue
        number = version.removeprefix("TLSv")
        if not legacy.offered:
            # The local OpenSSL build cannot offer this version at all (the
            # protocol is compiled out, or its security policy forbids it even
            # at SECLEVEL 0). That says nothing about the server — and so it
            # must not read as "the server refuses it".
            not_offered.append(f"TLS {number}")
            continue
        # Reported only when a handshake at that version was actually completed.
        if not legacy.established:
            continue
        accepted.append(f"TLS {number}" + (f" ({legacy.cipher})" if legacy.cipher else ""))
        yield from _only_first(
            [
                _finding(
                    f"Legacy protocol TLS {number} is accepted",
                    f"The server completes a TLS {number} handshake. TLS 1.0 and 1.1 were "
                    "withdrawn in 2021 (RFC 8996): they rely on SHA-1 and MD5 and lack modern "
                    "cipher suites, so a client that can be pushed down to them gets weaker "
                    "protection than the site otherwise offers.",
                    Severity.MEDIUM,
                    f"tls{number}",
                    "CWE-326",
                    _CVSS_LEGACY,
                    f"{host}:{port} — a {version} handshake completed"
                    + (f" with {legacy.cipher}" if legacy.cipher else ""),
                    check="tls_certificate.legacy_protocol",
                )
            ],
            reported,
        )
    if not_offered:
        ctx.gaps.append(
            f"{' and '.join(not_offered)} could not be asked for: this host's TLS library "
            f"does not offer {'them' if len(not_offered) > 1 else 'it'}, so whether "
            f"{host}:{port} still accepts {'them' if len(not_offered) > 1 else 'it'} is not known"
        )

    # Refused what a current client offers, and completed a handshake at a
    # withdrawn version only (at none, offered them all, that is still in use).
    if refused and (best in _LEGACY_PROTOCOLS or (accepted and not best)):
        spoken = ", ".join(accepted) or best
        yield from _only_first(
            [
                _finding(
                    "Only legacy protocol versions are accepted",
                    f"The server refuses the handshake a current client offers ({refused}) and "
                    f"completes one only at a withdrawn protocol version ({spoken}). TLS 1.0 "
                    "and 1.1 were withdrawn in 2021 (RFC 8996); current browsers and "
                    "libraries no longer speak them, so they cannot connect at all, and a "
                    "client that still can has every session on a protocol with known "
                    "attacks.",
                    Severity.HIGH,
                    "legacy-only",
                    "CWE-326",
                    _CVSS_BROKEN,
                    f"{host}:{port} — the default handshake failed: {refused}\ncompleted: {spoken}",
                    check="tls_certificate.legacy_protocol_only",
                )
            ],
            reported,
        )
