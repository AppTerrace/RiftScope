"""Stand-ins for the tests of the ways a scan signs in: a small HTTP server on
a loopback socket whose answers a test writes, with TLS and a demand for a
client certificate where a test asks for them, and certificates made for the
occasion.

Not a test module: tests/test_sign_in_*.py import it.
"""

from __future__ import annotations

import datetime as dt
import http.server
import ssl
import tempfile
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient

HOST = "app.example.test"


# ── certificates ─────────────────────────────────────────────────────────────


@dataclass
class Pem:
    """A certificate and its key, as text."""

    certificate: str
    key: str
    name: str = ""


def _name(common: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])


def _pem_key(key: ec.EllipticCurvePrivateKey, passphrase: str = "") -> str:
    how: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase.encode())
        if passphrase
        else serialization.NoEncryption()
    )
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, how
    ).decode()


class Authority:
    """A certificate authority of a test's own: it signs the stand-in's
    certificate and the client certificates the stand-in then knows."""

    def __init__(self, common: str = "RiftScope test CA") -> None:
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._name = _name(common)
        now = datetime.now(UTC)
        self._cert = (
            x509.CertificateBuilder()
            .subject_name(self._name)
            .issuer_name(self._name)
            .public_key(self._key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            # What a strict verifier (Python 3.13's default) asks of a chain.
            .add_extension(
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
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self._key.public_key()), critical=False
            )
            .sign(self._key, hashes.SHA256())
        )

    @property
    def pem(self) -> str:
        return self._cert.public_bytes(serialization.Encoding.PEM).decode()

    def issue(
        self,
        common: str,
        *,
        server: bool = False,
        passphrase: str = "",
        ends: dt.timedelta = timedelta(days=7),
    ) -> Pem:
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(UTC)
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name(common))
            .issuer_name(self._name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=2))
            .not_valid_after(now + ends)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
            )
        )
        if server:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(common)]), critical=False
            )
        cert = builder.sign(self._key, hashes.SHA256())
        return Pem(
            cert.public_bytes(serialization.Encoding.PEM).decode(),
            _pem_key(key, passphrase),
            common,
        )


# ── the stand-in ─────────────────────────────────────────────────────────────


@dataclass
class Asked:
    """One request the stand-in received."""

    method: str
    path: str
    headers: dict[str, str]
    body: bytes
    connection: int  # which of the stand-in's connections it came on
    presented: str  # the common name of the client certificate, "" for none


# What a test's handler returns: (status, headers, body).
Answer = tuple[int, dict[str, str], bytes | str]
Handler = Callable[[Asked], Answer]


@dataclass
class Standin:
    """An HTTP/1.1 server on 127.0.0.1 that keeps connections open and
    answers each request with what ``handler`` says. With ``authority`` it
    speaks TLS under a certificate that authority issued for :data:`HOST`;
    ``client_certificates`` is then "required", "optional" or "" (not asked
    for)."""

    handler: Handler
    authority: Authority | None = None
    client_certificates: str = ""
    asked: list[Asked] = field(default_factory=list)
    connections: int = 0

    def __post_init__(self) -> None:
        standin = self

        class Serve(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self) -> None:
                super().setup()
                standin.connections += 1
                self.number = standin.connections

            def _one(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                presented = ""
                if isinstance(self.connection, ssl.SSLSocket):
                    for part in (self.connection.getpeercert() or {}).get("subject", ()):
                        for key, value in part:
                            if key == "commonName":
                                presented = value
                asked = Asked(
                    self.command,
                    self.path,
                    {k.lower(): v for k, v in self.headers.items()},
                    body,
                    self.number,
                    presented,
                )
                standin.asked.append(asked)
                status, headers, answer = standin.handler(asked)
                data = answer.encode() if isinstance(answer, str) else answer
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = _one  # noqa: N815

            def log_message(self, *args: object) -> None:
                return None

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Serve)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self.scheme = "http"
        if self.authority is not None:
            self.scheme = "https"
            own = self.authority.issue(HOST, server=True)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            with tempfile.NamedTemporaryFile("w", suffix=".pem") as fh:
                fh.write(own.certificate + own.key)
                fh.flush()
                context.load_cert_chain(fh.name)
            if self.client_certificates:
                context.load_verify_locations(cadata=self.authority.pem)
                context.verify_mode = (
                    ssl.CERT_REQUIRED
                    if self.client_certificates == "required"
                    else ssl.CERT_OPTIONAL
                )
            self._server.socket = context.wrap_socket(self._server.socket, server_side=True)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    @property
    def base(self) -> str:
        return f"{self.scheme}://{HOST}:{self.port}"

    def url(self, path: str = "/") -> str:
        return self.base + path

    def paths(self) -> list[str]:
        return [a.path for a in self.asked]

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def context(*hosts: str, **kw: object) -> EgressContext:
    now = datetime.now(UTC)
    options: dict = {
        "allowed_hosts": frozenset({HOST, *hosts}),
        "window_start": now - timedelta(hours=1),
        "window_end": now + timedelta(hours=1),
        "allow_private_ips": True,
    }
    options.update(kw)
    return EgressContext(**options)


def client(session: object = None, **kw: object) -> ScopedHttpClient:
    """A scan's client that sends for real, to the loopback address every
    name resolves to here."""
    options: dict = {
        "rate_limiter": RateLimiter(10_000),
        "resolver": lambda host: ["127.0.0.1"],
        "auth": session,
        "verify_tls": False,
        "timeout": 5.0,
    }
    ctx = kw.pop("ctx", None) or context()
    options.update(kw)
    return ScopedHttpClient(ctx, **options)  # type: ignore[arg-type]
