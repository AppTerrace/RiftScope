"""The API remains live while database-dependent traffic is stopped."""

from pathlib import Path
from threading import Event

import pytest
import yaml
from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError

from app.routers import health


@pytest.mark.parametrize("path", ["/api/ready", "/api/health"])
def test_database_failure_and_recovery(client, monkeypatch, path) -> None:
    calls = 0

    def unavailable():
        nonlocal calls
        calls += 1
        raise SQLAlchemyError("sensitive connection detail")

    with monkeypatch.context() as patch:
        patch.setattr(health, "get_engine", unavailable)
        assert client.get("/api/live").json() == {"status": "ok"}
        assert calls == 0
        failed = client.get(path)
        assert calls == 1
        assert failed.status_code == 503
        assert failed.json() == {"status": "unavailable"}
        assert failed.headers["Cache-Control"] == "no-store"

    recovered = client.get(path)
    assert recovered.status_code == 200
    assert recovered.json() == {"status": "ok"}


@pytest.mark.parametrize(
    "option", ["-c default_transaction_read_only=on", "-c search_path=pg_catalog"]
)
def test_connected_but_read_only_or_missing_schema_is_unready(client, monkeypatch, option) -> None:
    engine = create_engine(health.get_engine().url, connect_args={"options": option})
    try:
        monkeypatch.setattr(health, "get_engine", lambda: engine)
        assert client.get("/api/ready").status_code == 503
        assert client.get("/api/live").status_code == 200
    finally:
        engine.dispose()


def test_a_probe_stops_waiting_on_a_migration_lock_before_the_http_deadline(client) -> None:
    with health.get_engine().begin() as migration:
        migration.exec_driver_sql("LOCK TABLE users IN ACCESS EXCLUSIVE MODE")
        assert client.get("/api/ready").status_code == 503
        # The database cancels the waiting query even before the HTTP deadline.
        assert health._pending is not None and health._pending.done()
    assert client.get("/api/ready").status_code == 200


def test_a_stalled_check_times_out_and_is_not_queued_again(client, monkeypatch) -> None:
    release = Event()
    calls = 0

    def stalled():
        nonlocal calls
        calls += 1
        return release.wait(timeout=5)

    with monkeypatch.context() as patch:
        patch.setattr(health, "_TIMEOUT_SECONDS", 0.05)
        patch.setattr(health, "_check_database", stalled)
        try:
            assert client.get("/api/ready").status_code == 503
            first = health._pending
            assert first is not None and not first.done()
            assert client.get("/api/health").status_code == 503
            assert health._pending is first
            assert client.get("/api/live").status_code == 200
        finally:
            release.set()
        assert first.result(timeout=2)
        assert calls == 1
    assert client.get("/api/ready").status_code == 200


@pytest.mark.parametrize(
    "stack",
    ["compose.yaml", "deploy/docker-compose.coolify.yml", "deploy/docker-compose.offline.yml"],
)
def test_web_waits_for_api_readiness(stack) -> None:
    services = yaml.safe_load((Path(__file__).resolve().parents[2] / stack).read_text())["services"]
    check = services["api"]["healthcheck"]
    assert check["test"][-1] == "http://127.0.0.1:8000/api/ready"
    assert "--max-time" in check["test"]
    assert services["web"]["depends_on"]["api"]["condition"] == "service_healthy"
