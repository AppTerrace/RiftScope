"""A lab of network services on 127.0.0.1, for the network checks' tests.

Plain socket servers, started by a test and closed by it, each on a port the
kernel picks. Each speaks enough of its protocol to be told from the others
and to accept or refuse a sign-in: an FTP, a Telnet, a Redis and a PostgreSQL
server, and UDP responders for DNS, NTP and SNMP. A service is made weak or
hardened by what it is given (an account with a default password, or one with
a password nobody guesses), so each test has its lab case and its twin.

Each server keeps what it was sent (``received``, ``logins``), so a test can
say what did and did not reach it. They are written from the protocols'
specifications, apart from the product's own encoders.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import os
import socket
import struct
import threading
from collections.abc import Callable

STRONG = "Zk7!vQ2#lab-only-never-a-default"


class TcpService:
    """A TCP service on 127.0.0.1: ``serve`` is given each connection."""

    def __init__(self) -> None:
        self.received = b""
        self.connections = 0
        self.logins: list[tuple[str, bool]] = []  # (account, whether it was let in)
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self.port = self._sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._run, args=(conn,), daemon=True).start()

    def _run(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(5)
            with contextlib.suppress(OSError):
                self.serve(conn)

    def serve(self, conn: socket.socket) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def read(self, conn: socket.socket, size: int = 4096) -> bytes:
        data = conn.recv(size)
        self.received += data
        return data

    def line(self, conn: socket.socket) -> str:
        """One line a client typed, without its line end; "" at the end."""
        got = b""
        while not got.endswith(b"\n"):
            more = self.read(conn, 1)
            if not more:
                break
            got += more
        return got.decode("latin-1").strip("\r\n")

    def close(self) -> None:
        self._sock.close()


class Ftp(TcpService):
    """FTP as far as signing in (RFC 959). ``counting``: answers 421 and
    closes after the first wrong password, as a server that throttles does.
    ``any_password``: lets every account in, whatever it types."""

    def __init__(
        self,
        accounts: dict[str, str],
        *,
        anonymous: bool = False,
        counting: bool = False,
        any_password: bool = False,
    ) -> None:
        self.accounts, self.anonymous, self.counting = accounts, anonymous, counting
        self.any_password = any_password
        self.failed = 0
        super().__init__()

    def serve(self, conn: socket.socket) -> None:
        if self.counting and self.failed:
            conn.sendall(b"421 Too many failed logins, try again later.\r\n")
            return
        conn.sendall(b"220 (vsFTPd 3.0.5)\r\n")
        user = ""
        while text := self.line(conn):
            verb, _, word = text.partition(" ")
            if verb.upper() == "USER":
                user = word
                conn.sendall(b"331 Please specify the password.\r\n")
            elif verb.upper() == "PASS":
                ok = (
                    self.any_password
                    or (self.anonymous and user == "anonymous")
                    or (user in self.accounts and self.accounts[user] == word)
                )
                self.logins.append((user, ok))
                self.failed += 0 if ok else 1
                conn.sendall(b"230 Login successful.\r\n" if ok else b"530 Login incorrect.\r\n")
            elif verb.upper() == "QUIT":
                conn.sendall(b"221 Goodbye.\r\n")
                return
            else:
                conn.sendall(b"530 Please login with USER and PASS.\r\n")


class Telnet(TcpService):
    """A Telnet login: option negotiation, ``login:``, ``Password:``, then a
    shell prompt or ``refusal`` (``Login incorrect`` and the prompt again).
    ``echo``: what is typed is sent back, the password too, as a device that
    keeps its echo on whatever the client asks."""

    def __init__(
        self,
        accounts: dict[str, str],
        *,
        echo: bool = False,
        refusal: bytes = b"Login incorrect\r\n\r\nlab-switch login: ",
    ) -> None:
        self.accounts, self.echo, self.refusal = accounts, echo, refusal
        super().__init__()

    def _typed(self, conn: socket.socket) -> str:
        got = b""
        while not got.endswith(b"\n"):
            more = self.read(conn, 1)
            if not more:
                break
            if more == b"\xff":  # a client's answer to an option: three bytes
                self.read(conn, 1)
                self.read(conn, 1)
                continue
            got += more
        return got.decode("latin-1").strip("\r\n")

    def serve(self, conn: socket.socket) -> None:
        conn.sendall(b"\xff\xfd\x18\xff\xfb\x01\xff\xfb\x03")  # DO TTYPE, WILL ECHO, WILL SGA
        conn.sendall(b"\r\nlab-switch login: ")
        user = self._typed(conn)
        if not user:
            return  # a connection that was opened, listened to and closed
        if self.echo:
            conn.sendall((user + "\r\n").encode())
        conn.sendall(b"Password: ")
        word = self._typed(conn)
        if self.echo:
            conn.sendall((word + "\r\n").encode())
        ok = user in self.accounts and self.accounts[user] == word
        self.logins.append((user, ok))
        if ok:
            conn.sendall(b"\r\nWelcome.\r\nlab-switch# ")
            self.read(conn)
        else:
            conn.sendall(b"\r\n" + self.refusal)


class Redis(TcpService):
    """Redis as far as PING and AUTH. ``password`` None: no password is set."""

    def __init__(self, password: str | None) -> None:
        self.password = password
        super().__init__()

    def _command(self, conn: socket.socket) -> list[str]:
        first = self.line(conn)
        if not first.startswith("*"):
            return first.split()
        words = []
        for _ in range(int(first[1:])):
            self.line(conn)  # $<length>
            words.append(self.line(conn))
        return words

    def serve(self, conn: socket.socket) -> None:
        signed_in = self.password is None
        while words := self._command(conn):
            verb = words[0].upper()
            if verb == "AUTH":
                if self.password is None:
                    conn.sendall(
                        b"-ERR AUTH <password> called without any password configured for "
                        b"the default user. Are you sure your configuration is correct?\r\n"
                    )
                    continue
                signed_in = words[-1] == self.password
                self.logins.append(("default", signed_in))
                conn.sendall(
                    b"+OK\r\n"
                    if signed_in
                    else b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"
                )
            elif not signed_in:
                conn.sendall(b"-NOAUTH Authentication required.\r\n")
            elif verb == "PING":
                conn.sendall(b"+PONG\r\n")
            else:
                conn.sendall(f"-ERR unknown command '{words[0]}'\r\n".encode())


class Postgres(TcpService):
    """PostgreSQL's start-up and authentication (protocol 3.0): ``method`` is
    ``trust``, ``password``, ``md5`` or ``scram``."""

    def __init__(self, users: dict[str, str], method: str = "scram") -> None:
        self.users, self.method = users, method
        super().__init__()

    def _exact(self, conn: socket.socket, size: int) -> bytes:
        got = b""
        while len(got) < size:
            more = self.read(conn, size - len(got))
            if not more:
                raise OSError("closed")
            got += more
        return got

    def _message(self, conn: socket.socket) -> bytes:
        head = self._exact(conn, 5)
        return self._exact(conn, struct.unpack("!I", head[1:])[0] - 4)

    @staticmethod
    def _send(conn: socket.socket, kind: bytes, body: bytes) -> None:
        conn.sendall(kind + struct.pack("!I", len(body) + 4) + body)

    def _refuse(self, conn: socket.socket, user: str) -> None:
        self.logins.append((user, False))
        fields = b"SFATAL\x00C28P01\x00Mpassword authentication failed\x00\x00"
        self._send(conn, b"E", fields)

    def serve(self, conn: socket.socket) -> None:
        size = struct.unpack("!I", self._exact(conn, 4))[0]
        body = self._exact(conn, size - 4)
        if struct.unpack("!I", body[:4])[0] == 80877103:  # SSLRequest
            conn.sendall(b"N")
            size = struct.unpack("!I", self._exact(conn, 4))[0]
            body = self._exact(conn, size - 4)
        words = body[4:].split(b"\x00")
        user = dict(zip(words[::2], words[1::2], strict=False)).get(b"user", b"").decode()
        password = self.users.get(user)
        if self.method == "trust":
            self.logins.append((user, True))
            return self._send(conn, b"R", struct.pack("!I", 0))
        if self.method == "password":
            self._send(conn, b"R", struct.pack("!I", 3))
            ok = self._message(conn).rstrip(b"\x00").decode() == password
        elif self.method == "md5":
            salt = os.urandom(4)
            self._send(conn, b"R", struct.pack("!I", 5) + salt)
            inner = hashlib.md5((password or "").encode() + user.encode()).hexdigest()  # noqa: S324
            want = "md5" + hashlib.md5(inner.encode() + salt).hexdigest()  # noqa: S324
            ok = password is not None and self._message(conn).rstrip(b"\x00").decode() == want
        else:
            ok = self._scram(conn, password)
        if not ok:
            return self._refuse(conn, user)
        self.logins.append((user, True))
        self._send(conn, b"R", struct.pack("!I", 0))
        self._send(conn, b"Z", b"I")
        return None

    def _scram(self, conn: socket.socket, password: str | None) -> bool:
        """SCRAM-SHA-256 from the server's side (RFC 5802 §3)."""
        self._send(conn, b"R", struct.pack("!I", 10) + b"SCRAM-SHA-256\x00\x00")
        first = self._message(conn)
        mechanism, _, rest = first.partition(b"\x00")
        client_first = rest[4:].decode()
        bare = client_first.split(",", 2)[2]
        nonce = dict(i.split("=", 1) for i in bare.split(","))["r"] + "srvNONCE"
        salt, rounds = os.urandom(16), 4096
        server_first = f"r={nonce},s={base64.b64encode(salt).decode()},i={rounds}"
        self._send(conn, b"R", struct.pack("!I", 11) + server_first.encode())
        final = self._message(conn).decode()
        without_proof, _, proof = final.rpartition(",p=")
        salted = hashlib.pbkdf2_hmac("sha256", (password or STRONG).encode(), salt, rounds)
        client_key = hmac.new(salted, b"Client Key", "sha256").digest()
        stored = hashlib.sha256(client_key).digest()
        message = f"{bare},{server_first},{without_proof}".encode()
        signature = hmac.new(stored, message, "sha256").digest()
        sent_key = bytes(a ^ b for a, b in zip(base64.b64decode(proof), signature, strict=True))
        if mechanism != b"SCRAM-SHA-256" or password is None:
            return False
        if hashlib.sha256(sent_key).digest() != stored:
            return False
        server_key = hmac.new(salted, b"Server Key", "sha256").digest()
        verifier = base64.b64encode(hmac.new(server_key, message, "sha256").digest())
        self._send(conn, b"R", struct.pack("!I", 12) + b"v=" + verifier)
        return True


class Http(TcpService):
    """An HTTP server that names itself, on whatever port it was given."""

    def __init__(self, server: str = "lab-httpd/2.4.1", body: bytes = b"ok") -> None:
        self.server, self.body = server, body
        super().__init__()

    def serve(self, conn: socket.socket) -> None:
        while b"\r\n\r\n" not in self.received and self.read(conn):
            pass
        conn.sendall(
            b"HTTP/1.0 200 OK\r\nServer: " + self.server.encode() + b"\r\nContent-Length: "
            + str(len(self.body)).encode() + b"\r\n\r\n" + self.body
        )  # fmt: skip


class UdpService:
    """A UDP service on 127.0.0.1: ``answer`` is given each datagram and
    returns what to send back, or None to say nothing."""

    def __init__(self, answer: Callable[[bytes], bytes | None]) -> None:
        self.answer = answer
        self.received: list[bytes] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                data, peer = self._sock.recvfrom(4096)
            except OSError:
                return
            self.received.append(data)
            reply = self.answer(data)
            if reply is not None:
                self._sock.sendto(reply, peer)

    def close(self) -> None:
        self._sock.close()


def dns(query: bytes) -> bytes | None:
    """A DNS server that refuses every query (RFC 1035 §4.1.1: the id and the
    question come back, QR is set, RCODE 5)."""
    if len(query) < 12:
        return None
    return query[:2] + b"\x80\x05" + b"\x00\x01\x00\x00\x00\x00\x00\x00" + query[12:]


def ntp(request: bytes) -> bytes | None:
    """An NTP server's reply (RFC 5905 §7.3): version 4, mode 4, stratum 2."""
    if len(request) < 48 or request[0] & 0x07 != 3:
        return None
    return b"\x24\x02" + b"\x00" * 46


def _tlv(tag: int, body: bytes) -> bytes:
    assert len(body) < 128  # noqa: S101  (the lab's messages are short)
    return bytes([tag, len(body)]) + body


def _read_tlv(data: bytes, at: int = 0) -> tuple[int, bytes, int]:
    tag, size = data[at], data[at + 1]
    assert size < 128  # noqa: S101
    return tag, data[at + 2 : at + 2 + size], at + 2 + size


def snmp(communities: set[str], *, v3: bool = True, descr: bytes = b"Lab switch, firmware 1.0"):
    """An SNMP agent (RFC 3416, RFC 3414): it answers a v1/v2c GET that
    carries one of ``communities`` with one value, says nothing to any other
    community, and answers a v3 request with no user by a report that names
    its engine."""

    def answer(message: bytes) -> bytes | None:
        try:
            _tag, outer, _ = _read_tlv(message)
            _tag, version, at = _read_tlv(outer)
            if version == b"\x03":
                if not v3:
                    return None
                header_tag, header, at = _read_tlv(outer, at)
                engine = b"\x80\x00\x1f\x88\x80lab"
                usm = _tlv(
                    0x30,
                    _tlv(4, engine) + _tlv(2, b"\x01") + _tlv(2, b"\x05") + _tlv(4, b"") * 3,
                )
                counter = _tlv(0x06, bytes([0x2B, 6, 1, 6, 3, 15, 1, 1, 4, 0])) + _tlv(
                    0x41, b"\x01"
                )
                report = _tlv(
                    0xA8,
                    _tlv(2, b"\x52\x53") + _tlv(2, b"\x00") * 2 + _tlv(0x30, _tlv(0x30, counter)),
                )
                scoped = _tlv(0x30, _tlv(4, engine) + _tlv(4, b"") + report)
                return _tlv(
                    0x30, _tlv(2, b"\x03") + _tlv(header_tag, header) + _tlv(4, usm) + scoped
                )
            _tag, community, at = _read_tlv(outer, at)
            if community.decode() not in communities:
                return None
            _tag, pdu, _ = _read_tlv(outer, at)
            _tag, request_id, at = _read_tlv(pdu)
            _tag, _status, at = _read_tlv(pdu, at)
            _tag, _index, at = _read_tlv(pdu, at)
            _tag, binds, _ = _read_tlv(pdu, at)
            _tag, bind, _ = _read_tlv(binds)
            _tag, oid, _ = _read_tlv(bind)
            bound = _tlv(0x30, _tlv(0x30, _tlv(6, oid) + _tlv(4, descr)))
            response = _tlv(0xA2, _tlv(2, request_id) + _tlv(2, b"\x00") * 2 + bound)
            return _tlv(0x30, _tlv(2, version) + _tlv(4, community) + response)
        except (IndexError, AssertionError, UnicodeDecodeError):
            return None

    return answer


def closed_port(kind: int = socket.SOCK_STREAM) -> int:
    """A port of 127.0.0.1 nothing listens on."""
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
