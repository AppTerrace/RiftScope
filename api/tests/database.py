"""Shared guard for pytest and the gate's destructive migration round trip."""

import re

from sqlalchemy import create_engine
from sqlalchemy.engine import URL, make_url

from app.config import get_settings


def disposable_url(database_url: str, migration_url: str) -> URL:
    url = make_url(database_url)
    name = url.database or ""
    # PostgreSQL truncates identifiers after 63 bytes. A suffix beyond that
    # limit would give no protection. Keep the allowed names ASCII.
    if (
        url.drivername != "postgresql+psycopg"
        or len(name) > 63
        or not re.fullmatch(r"(?:[a-zA-Z0-9_]+_test|riftscope_gate_(?:[mq]|[1-9][0-9]*))", name)
        or {"dbname", "database", "service", "dsn", "conninfo"}.intersection(url.query)
    ):
        raise ValueError(
            "Refusing to reset this database. Set RS_DATABASE_URL to a dedicated "
            "postgresql+psycopg database ending in _test or a named RiftScope gate database."
        )
    if migration_url and make_url(migration_url) != url:
        raise ValueError(
            "RS_MIGRATION_DATABASE_URL targets a different connection. "
            "Clear it before running tests or the migration gate."
        )
    return url


def reset_database() -> None:
    settings = get_settings()
    url = disposable_url(settings.database_url, settings.migration_database_url)
    admin = create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    try:
        with admin.connect() as conn:
            name = conn.dialect.identifier_preparer.quote_identifier(url.database)
            conn.exec_driver_sql(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
            conn.exec_driver_sql(f"CREATE DATABASE {name}")
    finally:
        admin.dispose()


if __name__ == "__main__":
    reset_database()
