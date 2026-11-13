"""What a hostile target can make one request cost: time and memory
(app/scanning/transport.py, ``pinned_send``)."""

import gzip
import socket
import threading
import time

import pytest

from app.scanning import transport
from app.scanning.transport import MAX_BODY_BYTES, pinned_send, total_timeout


@pytest.fixture(autouse=True)
def _direct(monkeypatch):
    """These are about our own sockets, whatever proxy the environment names."""
    monkeypatch.setattr(transport, "_outbound_proxy_applies", lambda url: False)


def _serve(handler) -> int:
    """A one-connection TCP server on loopback running ``handler(conn)``."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)

    def loop() -> None:
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=_guarded, args=(handler, conn), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1]


def _guarded(handler, conn) -> None:
    try:
        conn.recv(65536)  # the request
        handler(conn)
    except OSError:
        pass
    finally:
        conn.close()


def _url(port: int) -> str:
    return f"http://localhost:{port}/"


def _drip(conn, data: bytes, every: float, stop: threading.Event) -> None:
    for i in range(len(data)):
        if stop.is_set():
            return
        conn.sendall(data[i : i + 1])
        time.sleep(every)


def test_headers_dripped_a_byte_at_a_time_are_cut_off(monkeypatch) -> None:
    """Each byte arrives inside the socket timeout, so that timeout never fires.
    The request's own limit does."""
    monkeypatch.setattr(transport, "MIN_TOTAL_TIMEOUT", 1.0)
    stop = threading.Event()
    head = b"HTTP/1.1 200 OK\r\n" + b"X-Pad: " + b"a" * 4000 + b"\r\n\r\n"
    port = _serve(lambda conn: _drip(conn, head, 0.1, stop))
    t0 = time.monotonic()
    with pytest.raises(Exception) as caught:
        pinned_send("GET", _url(port), 0.5, ips=["127.0.0.1"])
    took = time.monotonic() - t0
    stop.set()
    assert took < 4, f"held for {took:.1f}s"
    assert "not complete" in str(caught.value) or "timed out" in str(caught.value).lower()


def test_a_dripped_body_is_cut_off_and_what_arrived_is_kept(monkeypatch) -> None:
    monkeypatch.setattr(transport, "MIN_TOTAL_TIMEOUT", 1.0)
    stop = threading.Event()

    def handler(conn) -> None:
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5000\r\n\r\n")
        conn.sendall(b"first-part ")
        _drip(conn, b"z" * 5000, 0.1, stop)

    port = _serve(handler)
    t0 = time.monotonic()
    try:
        status, _headers, text = pinned_send("GET", _url(port), 0.5, ips=["127.0.0.1"])
    except Exception as e:  # cut off inside a read: also a bounded outcome
        status, text = None, str(e)
    took = time.monotonic() - t0
    stop.set()
    assert took < 4, f"held for {took:.1f}s"
    if status is not None:
        assert status == 200 and text.startswith("first-part ")


def test_a_halt_ends_a_request_that_is_waiting(monkeypatch) -> None:
    """Stop and the kill switch were only asked before a request; a slow answer
    held them off until it finished."""
    monkeypatch.setattr(transport, "MIN_TOTAL_TIMEOUT", 30.0)
    stop = threading.Event()
    head = b"HTTP/1.1 200 OK\r\n" + b"X-Pad: " + b"a" * 4000 + b"\r\n\r\n"
    port = _serve(lambda conn: _drip(conn, head, 0.05, stop))
    halted = threading.Event()
    threading.Timer(0.5, halted.set).start()
    t0 = time.monotonic()
    with pytest.raises(Exception, match="halted"):
        pinned_send("GET", _url(port), 5.0, ips=["127.0.0.1"], should_abort=halted.is_set)
    stop.set()
    assert time.monotonic() - t0 < 3


def test_a_compressed_body_is_capped_as_it_is_inflated(monkeypatch) -> None:
    """A small gzip piece that inflates to tens of megabytes must never be held
    in full: the cap applies to what comes out, not to what came in."""
    bomb = gzip.compress(b"\0" * (64 * 1024 * 1024), compresslevel=9)
    assert len(bomb) < 100 * 1024

    def handler(conn) -> None:
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Type: text/plain\r\n"
            + f"Content-Length: {len(bomb)}\r\n\r\n".encode()
            + bomb
        )

    port = _serve(handler)
    biggest = 0
    real = transport.zlib.decompressobj

    class Watched:
        def __init__(self, *a) -> None:
            self._d = real(*a)

        def decompress(self, data, max_length=0):
            nonlocal biggest
            out = self._d.decompress(data, max_length)
            biggest = max(biggest, len(out))
            return out

        eof = property(lambda self: self._d.eof)
        unused_data = property(lambda self: self._d.unused_data)

    monkeypatch.setattr(transport.zlib, "decompressobj", Watched)
    status, _headers, text = pinned_send("GET", _url(port), 3.0, ips=["127.0.0.1"])
    assert status == 200
    assert len(text) == MAX_BODY_BYTES and set(text) == {"\0"}
    assert 0 < biggest <= MAX_BODY_BYTES


def test_ordinary_compressed_and_plain_bodies_read_as_before() -> None:
    page = ("<html><body>" + "héllo wörld " * 200 + "</body></html>").encode()

    def gz(conn) -> None:
        body = gzip.compress(page)
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode()
            + body
        )

    def plain(conn) -> None:
        conn.sendall(
            b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\n"
            b"Set-Cookie: a=1\r\nSet-Cookie: b=2\r\n"
            + f"Content-Length: {len(page)}\r\n\r\n".encode()
            + page
        )

    def lying(conn) -> None:  # says gzip, sends text
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 5\r\n\r\nhello")

    status, headers, text = pinned_send("GET", _url(_serve(gz)), 3.0, ips=["127.0.0.1"])
    assert status == 200 and text == page.decode() and headers["content-encoding"] == "gzip"
    status, headers, text = pinned_send("GET", _url(_serve(plain)), 3.0, ips=["127.0.0.1"])
    assert status == 404 and text == page.decode() and headers["set-cookie"] == "a=1\nb=2"
    # A header that claims an encoding the body never had: the body is what came.
    status, _headers, text = pinned_send("GET", _url(_serve(lying)), 3.0, ips=["127.0.0.1"])
    assert status == 200 and text == "hello"


def test_the_total_limit_follows_the_request_timeout() -> None:
    assert total_timeout(8.0) == 32.0
    assert total_timeout(0.5) == transport.MIN_TOTAL_TIMEOUT
