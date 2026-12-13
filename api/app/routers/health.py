"""Public probes. Liveness never needs a connection or a request thread."""

import asyncio
from concurrent.futures import Future, ThreadPoolExecutor
from threading import Lock
from time import monotonic

from fastapi import APIRouter, Response
from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError

from app.db import get_engine
from app.models import User

router = APIRouter(tags=["health"])
_TIMEOUT_SECONDS = 2.0
_worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="readiness")
_lock = Lock()
_pending: Future[bool] | None = None
_deadline = 0.0


def _check_database() -> bool:
    try:
        with get_engine().connect() as connection:
            # Release a connection promptly even if a migration locks the table.
            connection.execute(text("SET LOCAL statement_timeout = '1500ms'"))
            # Require a writable session and access to the application schema.
            # A fresh installation may have no users yet.
            read_only, _ = connection.execute(
                select(func.current_setting("transaction_read_only"), select(User.id).exists())
            ).one()
            return read_only == "off"
    except (OSError, SQLAlchemyError):
        return False


async def _ready() -> bool:
    # A timeout cannot interrupt a stalled connection. Share one check and
    # one deadline per process. After that deadline, refuse new probes at
    # once until the thread returns, without queuing work or more waiters.
    global _pending, _deadline
    with _lock:
        if _pending is None or _pending.done():
            _deadline = monotonic() + _TIMEOUT_SECONDS
            _pending = _worker.submit(_check_database)
        current = _pending
        remaining = _deadline - monotonic()
    if remaining <= 0:
        return False
    try:
        return await asyncio.wait_for(asyncio.shield(asyncio.wrap_future(current)), remaining)
    except TimeoutError:
        return False


@router.get("/live")
async def live() -> dict[str, str]:
    """The API process can answer HTTP requests."""
    return {"status": "ok"}


@router.get("/ready", responses={503: {"description": "Database unavailable"}})
@router.get("/health", responses={503: {"description": "Database unavailable"}})
async def health(response: Response) -> dict[str, str]:
    """Check the API's database access. /health retains its original success body."""
    if not await _ready():
        response.status_code = 503
        return {"status": "unavailable"}
    return {"status": "ok"}
