"""Throw-away certificates and local TLS servers for the scan tests."""

from __future__ import annotations

import http.server
import ipaddress
import ssl
import threading
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


def make_cert(
    names: tuple[str, ...] = ("localhost",),
    *,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    issuer: tuple[x509.Certificate, object] | None = None,
    ca: bool = False,
    algorithm: hashes.HashAlgorithm | None = None,
    use_rsa: bool = False,
    rsa_bits: int = 2048,
    curve: ec.EllipticCurve | None = None,
) -> tuple[x509.Certificate, object]:
    """A certificate for ``names`` (DNS names, or IP addresses), self-signed unless
    ``issuer`` (certificate, key) signs it. Returns (certificate, private key)."""
    key: object = (
        rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)
        if use_rsa
        else ec.generate_private_key(curve or ec.SECP256R1())
    )
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    sans: list[x509.GeneralName] = []
    for n in names:
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            sans.append(x509.DNSName(n))
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer[0].subject if issuer else subject)
        .public_key(key.public_key())  # type: ignore[attr-defined]
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - timedelta(minutes=5))
        .not_valid_after(not_after or now + timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        # Python's default verification is strict (RFC 5280): a chain without
        # key identifiers does not verify.
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),  # type: ignore[attr-defined]
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                (issuer[1] if issuer else key).public_key()  # type: ignore[attr-defined]
            ),
            critical=False,
        )
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    cert = builder.sign(issuer[1] if issuer else key, algorithm or hashes.SHA256())  # type: ignore[arg-type]
    return cert, key


def write_pem(directory: Path, cert: x509.Certificate, key: object, stem: str = "cert") -> Path:
    """Write ``<stem>.pem`` (certificate) and ``<stem>.key``; returns the cert path."""
    cert_file = directory / f"{stem}.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (directory / f"{stem}.key").write_bytes(
        key.private_bytes(  # type: ignore[attr-defined]
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_file


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html><body>secure home</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_OPTIONS = do_GET


class _QuietServer(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass  # a refused handshake is the point of several tests, not an error


@contextmanager
def https_server(
    cert_file: Path,
    *,
    legacy: bool = False,
    handler: type = _Handler,
    address: str = "127.0.0.1",
    port: int = 0,
    only: ssl.TLSVersion | None = None,
    ciphers: str | None = None,
    chain: Path | None = None,
    group: str | None = None,
) -> Iterator[int]:
    """Serve HTTPS on ``address`` with the certificate at ``cert_file`` (its key
    beside it). ``legacy`` also accepts TLS 1.0 and 1.1; ``only`` accepts that
    one protocol version and no other; ``ciphers`` are the only cipher suites
    it has (an OpenSSL cipher string, TLS 1.2 at most); ``chain`` is a file of
    the certificates it sends, its own first; ``group`` is the one
    key-exchange group it has (an OpenSSL curve name, as "prime256v1"), where
    the default is every group the local OpenSSL offers."""
    server = _QuietServer((address, port), handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        if only is not None or ciphers is not None:
            # Before the certificate is loaded: a weak key or an old version
            # is refused at OpenSSL's default security level.
            tls.set_ciphers(f"{ciphers or 'DEFAULT'}:@SECLEVEL=0")
        if only is not None:
            tls.minimum_version = tls.maximum_version = only
        elif ciphers is not None:
            tls.maximum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(chain or cert_file, cert_file.with_suffix(".key"))
    if group is not None:
        tls.set_ecdh_curve(group)
    if legacy:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            tls.set_ciphers("DEFAULT:@SECLEVEL=0")
            tls.minimum_version = ssl.TLSVersion.TLSv1
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
