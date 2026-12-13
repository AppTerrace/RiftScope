"""The test harness must refuse a development URL before opening a connection."""

from types import SimpleNamespace

import pytest

from tests import database

BASE = "postgresql+psycopg://localhost/"


@pytest.mark.parametrize(
    ("target", "migration"),
    [
        ("riftscope", ""),
        ("postgres", ""),
        ("riftscope_gate_old", ""),
        ("a" * 63 + "_test", ""),
        ("riftscope_test?dbname=riftscope", ""),
        ("riftscope_test?service=production", ""),
        ("riftscope_test", BASE + "riftscope"),
        ("riftscope_test", BASE + "another_test"),
        ("riftscope_gate_2", "postgresql+psycopg://elsewhere/riftscope_gate_2"),
    ],
)
def test_unsafe_reset_fails_before_connecting(target, migration, monkeypatch) -> None:
    cfg = SimpleNamespace(database_url=BASE + target, migration_database_url=migration)
    monkeypatch.setattr(database, "get_settings", lambda: cfg)
    monkeypatch.setattr(database, "create_engine", lambda *a, **kw: pytest.fail("connected"))
    with pytest.raises(ValueError):
        database.reset_database()


@pytest.mark.parametrize(
    "name",
    [
        "riftscope_test",
        "riftscope_gate_m",
        "riftscope_gate_q",
        "riftscope_gate_1",
        "riftscope_gate_12",
    ],
)
def test_disposable_databases(name) -> None:
    url = BASE + name
    assert database.disposable_url(url, "").database == name
    assert database.disposable_url(url, url).database == name
