"""Test-only launcher: the unmodified application with a larger database pool.

Used to check one hypothesis from the load test — that the stall under load is the
40-thread request pool waiting on a 15-connection database pool. Nothing in either
repository is changed: this replaces app.db.get_engine before the app is imported.
  APP=pool_fix:app PYTHONPATH=/home/user/loadtest/harness  (POOL_SIZE, POOL_OVERFLOW, POOL_TIMEOUT)
"""
import os
from functools import lru_cache

from sqlalchemy import create_engine

import app.db as db
from app.config import get_settings


@lru_cache
def get_engine():
    return create_engine(
        get_settings().database_url,
        pool_pre_ping=True,
        pool_size=int(os.environ.get("POOL_SIZE", "40")),
        max_overflow=int(os.environ.get("POOL_OVERFLOW", "10")),
        pool_timeout=float(os.environ.get("POOL_TIMEOUT", "30")),
    )


db.get_engine = get_engine
from app.main import app  # noqa: E402,F401
