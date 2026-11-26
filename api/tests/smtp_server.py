"""A small SMTP server for the tests: real sockets, real TLS, the real
conversation — EHLO, STARTTLS, AUTH PLAIN and LOGIN, MAIL, RCPT, DATA, QUIT.

It is what the standard library's own client (smtplib, which RiftScope sends
mail with) talks to in tests/test_smtp_real.py, in place of a class that only
looks like one. It keeps what it was sent, so a test can read the message a
relay would have accepted, and says how each session went: whether it was
encrypted when the credentials and the message crossed it.
"""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import ipaddress
import socket
import socketserver
import ssl
import threading
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def make_certificate(directory: Path) -> tuple[Path, Path]:
    """A self-signed certificate for localhost and 127.0.0.1: (cert, key)."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "smtp-cert.pem", directory / "smtp-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@dataclass
class Received:
    sender: str
    recipients: list[str]
    data: str
    encrypted: bool
    # The user name the session signed in as ("" = it did not sign in), and
    # whether that crossed an encrypted connection.
    user: str = ""
    credentials_encrypted: bool = False


@dataclass
class SmtpServer:
    """``with SmtpServer(...) as server:`` — ``server.port``, ``server.received``."""

    certificate: tuple[Path, Path] | None = None
    implicit_tls: bool = False
    # (user, password) it accepts; None = it asks for none and offers no AUTH.
    credentials: tuple[str, str] | None = None
    received: list[Received] = field(default_factory=list)
    port: int = 0

    def _context(self) -> ssl.SSLContext:
        assert self.certificate is not None
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.certificate[0]), str(self.certificate[1]))
        return context

    def __enter__(self) -> SmtpServer:
        owner = self

        class Session(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                conn: socket.socket = self.request
                conn.settimeout(10)
                encrypted = False
                try:
                    if owner.implicit_tls:
                        conn = owner._context().wrap_socket(conn, server_side=True)
                        encrypted = True
                    self.talk(conn, encrypted)
                except (OSError, ssl.SSLError, ValueError):
                    pass
                finally:
                    with contextlib.suppress(OSError):
                        conn.close()

            def talk(self, conn: socket.socket, encrypted: bool) -> None:
                rfile = conn.makefile("rb")

                def say(line: str) -> None:
                    conn.sendall(line.encode() + b"\r\n")

                def ehlo() -> None:
                    offers = ["localhost", "8BITMIME"]
                    if owner.certificate is not None and not encrypted:
                        offers.append("STARTTLS")
                    if owner.credentials is not None:
                        offers.append("AUTH PLAIN LOGIN")
                    for i, offer in enumerate(offers):
                        say(f"250{'-' if i < len(offers) - 1 else ' '}{offer}")

                def check(user: str, password: str) -> bool:
                    return owner.credentials == (user, password)

                say("220 localhost ESMTP test")
                sender, recipients = "", []
                user, credentials_encrypted = "", False
                while True:
                    raw = rfile.readline()
                    if not raw:
                        return
                    line = raw.decode("utf-8", "replace").rstrip("\r\n")
                    verb = line.split(" ", 1)[0].upper()
                    if verb in ("EHLO", "HELO"):
                        ehlo()
                    elif verb == "STARTTLS" and owner.certificate is not None and not encrypted:
                        say("220 go ahead")
                        conn = owner._context().wrap_socket(conn, server_side=True)
                        rfile = conn.makefile("rb")
                        encrypted = True
                    elif verb == "AUTH" and owner.credentials is not None:
                        parts = line.split(" ")
                        ok = False
                        if len(parts) >= 2 and parts[1].upper() == "PLAIN":
                            blob = parts[2] if len(parts) > 2 else ""
                            if not blob:
                                say("334 ")
                                blob = rfile.readline().decode().strip()
                            fields = base64.b64decode(blob).split(b"\0")
                            if len(fields) == 3:
                                user = fields[1].decode()
                                ok = check(user, fields[2].decode())
                        elif len(parts) >= 2 and parts[1].upper() == "LOGIN":
                            if len(parts) > 2:
                                user = base64.b64decode(parts[2]).decode()
                            else:
                                say("334 VXNlcm5hbWU6")
                                user = base64.b64decode(rfile.readline().strip()).decode()
                            say("334 UGFzc3dvcmQ6")
                            ok = check(user, base64.b64decode(rfile.readline().strip()).decode())
                        credentials_encrypted = encrypted
                        if ok:
                            say("235 authenticated")
                        else:
                            user = ""
                            say("535 authentication failed")
                    elif verb == "MAIL":
                        if owner.credentials is not None and not user:
                            say("530 authentication required")
                            continue
                        sender = line.split(":", 1)[1].split(" ")[0].strip("<>")
                        recipients = []
                        say("250 ok")
                    elif verb == "RCPT":
                        recipients.append(line.split(":", 1)[1].strip().strip("<>"))
                        say("250 ok")
                    elif verb == "DATA":
                        say("354 end with .")
                        body: list[str] = []
                        while True:
                            part = rfile.readline()
                            if not part or part in (b".\r\n", b".\n"):
                                break
                            text = part.decode("utf-8", "replace")
                            body.append(text[1:] if text.startswith("..") else text)
                        owner.received.append(
                            Received(
                                sender,
                                list(recipients),
                                "".join(body),
                                encrypted,
                                user,
                                credentials_encrypted,
                            )
                        )
                        say("250 queued")
                    elif verb in ("RSET", "NOOP"):
                        say("250 ok")
                    elif verb == "QUIT":
                        say("221 bye")
                        return
                    else:
                        say("502 not implemented")

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = Server(("127.0.0.1", 0), Session)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
