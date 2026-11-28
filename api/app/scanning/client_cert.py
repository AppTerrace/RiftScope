"""A client certificate: the scan's side of mutual TLS.

Some applications take no connection that does not present a certificate they
know. A target, and each of its further accounts, may be given one: the
certificate (PEM, with any intermediates after it) and its private key (PEM,
with a passphrase where the key is encrypted). The three are stored encrypted
with the login's other secrets (app/crypto.py) and never returned by the API;
what the API shows is what the certificate says of itself — its subject, its
issuer, when it ends and its fingerprint — which every server it is presented
to is shown anyway.

The key is used in memory. The TLS library reads a certificate and a key from
files only, so they are handed to it through files that exist in memory alone
(``memfd``, Linux) and are gone when it has read them; where that is not to be
had, through files of this user's alone in a directory of its own, removed
straight after.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import ssl
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

MAX_PEM = 64 * 1024
MAX_PASSPHRASE = 1024
_CERT_BLOCK = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")
_KEY_BLOCK = re.compile(
    r"-----BEGIN ((?:RSA |EC |ENCRYPTED )?PRIVATE KEY)-----[\s\S]+?-----END \1-----"
)


def _pem_blocks(pattern: re.Pattern[str], text: str) -> list[str]:
    return [m.group(0).strip() for m in pattern.finditer(text or "")]


def _in_memory(texts: tuple[str, str]) -> list[int] | None:
    """Each text in a file that exists in memory only, by its descriptor —
    or None where this host has no such files (not Linux, no ``/proc``, or
    the call is not allowed here)."""
    make = getattr(os, "memfd_create", None)
    if make is None or not os.path.isdir("/proc/self/fd"):
        return None
    fds: list[int] = []
    try:
        for name, text in zip(("certificate", "key"), texts, strict=True):
            fd = make(f"riftscope-client-{name}", getattr(os, "MFD_CLOEXEC", 0))
            fds.append(fd)
            os.write(fd, text.encode("ascii"))
    except OSError:
        for fd in fds:
            with contextlib.suppress(OSError):
                os.close(fd)
        return None
    return fds


@contextlib.contextmanager
def _as_files(certificate: str, key: str) -> Iterator[tuple[str, str]]:
    """Paths the TLS library can read the certificate and the key from."""
    texts = (certificate + "\n", key + "\n")
    fds = _in_memory(texts)
    if fds is not None:
        try:
            yield f"/proc/self/fd/{fds[0]}", f"/proc/self/fd/{fds[1]}"
        finally:
            for fd in fds:
                with contextlib.suppress(OSError):
                    os.close(fd)
        return
    with tempfile.TemporaryDirectory(prefix="riftscope-client-cert-") as work:
        paths = (os.path.join(work, "certificate.pem"), os.path.join(work, "key.pem"))
        for path, text in zip(paths, texts, strict=True):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(text)
        yield paths


@dataclass(frozen=True)
class ClientCertificate:
    """A certificate with its key, ready to present."""

    certificate: str  # PEM: the certificate, then any intermediates
    key: str  # PEM
    passphrase: str = ""

    @property
    def fingerprint(self) -> str:
        """The SHA-256 of the certificate itself (hex): what tells one
        certificate's connections from another's."""
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(self._leaf)).hexdigest()

    @property
    def _leaf(self) -> str:
        return _pem_blocks(_CERT_BLOCK, self.certificate)[0]

    def load_into(self, context: ssl.SSLContext) -> None:
        """Have ``context`` present this certificate. Raises ``ssl.SSLError``
        when the key does not belong to it or the passphrase is wrong."""
        with _as_files(self.certificate, self.key) as (cert_path, key_path):
            # A passphrase is always given, an empty one too: without one the
            # library would ask for it on the terminal.
            context.load_cert_chain(cert_path, key_path, password=self.passphrase)

    def secrets(self) -> tuple[str, ...]:
        """What of it is masked wherever the scan writes something down: the
        key as it is stored, its body as one line, and the passphrase."""
        body = "".join(
            line.strip() for line in self.key.splitlines() if line and not line.startswith("-----")
        )
        return tuple(s for s in (self.key, body, self.passphrase) if s)


def describe(certificate: str) -> dict[str, Any]:
    """What a certificate says of itself, for whoever looks at a target's
    settings: nothing here is secret."""
    from cryptography import x509

    leaf = x509.load_pem_x509_certificate(_pem_blocks(_CERT_BLOCK, certificate)[0].encode("ascii"))
    return {
        "subject": leaf.subject.rfc4514_string()[:300],
        "issuer": leaf.issuer.rfc4514_string()[:300],
        "not_after": leaf.not_valid_after_utc.isoformat(),
        "sha256": hashlib.sha256(
            ssl.PEM_cert_to_DER_cert(_pem_blocks(_CERT_BLOCK, certificate)[0])
        ).hexdigest(),
        "chain": len(_pem_blocks(_CERT_BLOCK, certificate)),
    }


def checked(certificate: str, key: str, passphrase: str = "") -> ClientCertificate:
    """The certificate and key as given, once they are seen to be usable:
    PEM, a certificate that has not ended, and a key that is the
    certificate's own and opens with the passphrase. Raises ``ValueError``,
    in words for whoever pasted them."""
    certificate, key = (certificate or "").strip(), (key or "").strip()
    if len(certificate) > MAX_PEM or len(key) > MAX_PEM or len(passphrase) > MAX_PASSPHRASE:
        raise ValueError("the certificate or its key is larger than a certificate is")
    certs = _pem_blocks(_CERT_BLOCK, certificate)
    if not certs:
        raise ValueError(
            "the client certificate is not PEM: it begins with -----BEGIN CERTIFICATE-----"
        )
    keys = _pem_blocks(_KEY_BLOCK, key)
    if len(keys) != 1:
        raise ValueError(
            "the client certificate's key is not PEM: it begins with -----BEGIN PRIVATE KEY----- "
            "(or RSA, EC or ENCRYPTED PRIVATE KEY)"
        )
    cert = ClientCertificate("\n".join(certs), keys[0], passphrase)
    try:
        said = describe(cert.certificate)
    except Exception as e:  # noqa: BLE001 — whatever the parser makes of a pasted text
        raise ValueError("the client certificate cannot be read") from e
    if datetime.fromisoformat(said["not_after"]) <= datetime.now(UTC):
        raise ValueError(f"the client certificate ended on {said['not_after'][:10]}")
    try:
        cert.load_into(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    except (ssl.SSLError, OSError, ValueError) as e:
        encrypted = "ENCRYPTED" in keys[0]
        if encrypted and not passphrase:
            why = "the key is encrypted: give its passphrase"
        elif encrypted:
            why = "the key does not open with this passphrase, or is not this certificate's"
        else:
            why = "the key is not this certificate's, or cannot be read"
        raise ValueError(f"the client certificate cannot be used — {why}") from e
    return cert
