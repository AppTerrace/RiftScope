"""Requests take turns (app/admission.py): a busy server queues and then
refuses, where it used to deadlock."""

import asyncio

import pytest

from app.admission import BUSY, AdmissionMiddleware
from app.config import Settings


class _App:
    """An application that holds each request until it is released."""

    def __init__(self) -> None:
        self.inside = 0
        self.most = 0
        self.served: list[str] = []
        self.release = asyncio.Event()

    async def __call__(self, scope, receive, send) -> None:
        self.inside += 1
        self.most = max(self.most, self.inside)
        try:
            await self.release.wait()
            self.served.append(scope["path"])
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})
        finally:
            self.inside -= 1


async def _request(gate, path: str = "/api/projects", method: str = "GET", body: bytes = b""):
    sent: list[dict] = []
    read = False

    async def receive():
        nonlocal read
        if read:
            return {"type": "http.disconnect"}
        read = True
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message) -> None:
        sent.append(message)

    await gate({"type": "http", "path": path, "method": method, "headers": []}, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    return start["status"], dict(start["headers"]), sent


async def _settle() -> None:
    for _ in range(5):
        await asyncio.sleep(0)


def test_only_the_limit_is_inside_and_the_rest_wait_their_turn() -> None:
    async def run() -> None:
        app = _App()
        gate = AdmissionMiddleware(app, limit=2, queue_seconds=5)
        tasks = [asyncio.create_task(_request(gate, f"/api/r{i}")) for i in range(5)]
        await _settle()
        assert app.inside == 2 and gate.active == 2
        app.release.set()
        results = await asyncio.gather(*tasks)
        assert [status for status, _, _ in results] == [200] * 5
        assert app.most == 2
        # First come, first served.
        assert app.served == [f"/api/r{i}" for i in range(5)]
        assert gate.active == 0

    asyncio.run(run())


def test_a_request_that_waits_too_long_is_told_the_server_is_busy() -> None:
    async def run() -> None:
        app = _App()
        gate = AdmissionMiddleware(app, limit=1, queue_seconds=0.05)
        first = asyncio.create_task(_request(gate))
        await _settle()
        status, headers, sent = await _request(gate, method="POST", body=b"{}")
        assert status == 503
        assert headers[b"retry-after"] == b"2"
        assert BUSY.encode() in sent[-1]["body"]
        # It never reached the application, and the slot it wanted is intact.
        assert app.most == 1 and gate.active == 1
        app.release.set()
        assert (await first)[0] == 200
        assert gate.active == 0
        assert (await _request(gate))[0] == 200

    asyncio.run(run())


def test_a_full_queue_refuses_at_once() -> None:
    async def run() -> None:
        app = _App()
        gate = AdmissionMiddleware(app, limit=1, queue_seconds=30)
        gate.max_waiting = 1
        held = [asyncio.create_task(_request(gate)) for _ in range(2)]  # one in, one waiting
        await _settle()
        status, _, _ = await asyncio.wait_for(_request(gate), timeout=1)
        assert status == 503
        app.release.set()
        assert [s for s, _, _ in await asyncio.gather(*held)] == [200, 200]

    asyncio.run(run())


@pytest.mark.parametrize("path", ["/api/health", "/api/live", "/api/ready"])
def test_the_health_check_does_not_wait(path: str) -> None:
    async def run() -> None:
        app = _App()
        gate = AdmissionMiddleware(app, limit=1, queue_seconds=30)
        busy = asyncio.create_task(_request(gate))
        await _settle()
        health = asyncio.create_task(_request(gate, path))
        await _settle()
        assert app.inside == 2  # let through beside the request that holds the only slot
        app.release.set()
        assert (await health)[0] == 200 and (await busy)[0] == 200

    asyncio.run(run())


def test_a_request_that_goes_away_while_waiting_leaves_no_slot_behind() -> None:
    async def run() -> None:
        app = _App()
        gate = AdmissionMiddleware(app, limit=1, queue_seconds=30)
        first = asyncio.create_task(_request(gate))
        await _settle()
        gone = asyncio.create_task(_request(gate))
        await _settle()
        gone.cancel()
        with pytest.raises(asyncio.CancelledError):
            await gone
        app.release.set()
        assert (await first)[0] == 200
        assert gate.active == 0
        assert (await _request(gate))[0] == 200

    asyncio.run(run())


def test_the_limit_must_fit_inside_the_connection_pool() -> None:
    assert Settings().capacity_problem is None
    tight = Settings(db_pool_size=5, db_max_overflow=5, max_concurrent_requests=10)
    assert "RS_MAX_CONCURRENT_REQUESTS (10) must be smaller" in (tight.capacity_problem or "")
    fits = Settings(db_pool_size=5, db_max_overflow=6, max_concurrent_requests=10)
    assert fits.capacity_problem is None
    with pytest.raises(ValueError):
        Settings(max_concurrent_requests=40)  # the thread pool has 40 threads


def test_the_gate_is_part_of_the_application(client) -> None:
    from app.main import create_app

    assert any(m.cls is AdmissionMiddleware for m in create_app().user_middleware)
    assert client.get("/api/health").json() == {"status": "ok"}
