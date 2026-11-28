"""A sign-in that needs a person once: the run waits for a code, and a person
types it on the scan's page.

Some sign-ins end with a code that is sent to a person — by SMS, by e-mail —
and that no secret on file can compute. A login set up that way ("the code is
typed by a person", app/scanning/auth.py) makes the run pause where the code
is asked for: the scan's page shows that it waits, a person with the right to
run scans types the code there, and the login goes on.

How the two meet. A running scan publishes what it is doing as its live
progress, and the executor copies that to the database every poll for an API
in another process to read (app/scanning/runner.py, ``publish_progress``). The
wait is part of that progress (``waiting_for``, ``waiting_as``,
``waiting_until``, and ``waiting_again`` when the code typed last for the same
sign-in was turned down: a person may mistype one, and is asked up to three
times). The code comes back the same way round: the API hands it
to the run directly where the run is in its own process, and otherwise leaves
it in ``scan_code_offers``, which the executor's poll reads beside the stop
requests (app/scanning/dispatch.py, ``sync_signals``) and hands to the run.

What becomes of the code. It is typed for one sign-in and is good once. It is
never written to the audit log, the request log or the process log. On its way
to a run in another process it stands in ``scan_code_offers`` encrypted
(app/crypto.py) for the seconds until the executor's next poll takes it, and
the row is deleted as it is read; a row nobody took is deleted when the scan
ends, or after :data:`OFFER_TTL_SECONDS`. In the run it is held in memory for
the login it was typed for, masked in that login's log lines, and dropped.

The wait is bounded (``RS_SIGN_IN_CODE_WAIT_SECONDS``, ten minutes unless set
otherwise), and what ends a run ends the wait: the kill switch, a stop of the
scan, a withdrawn authorization, the run's time limit. A wait nobody answers
fails the sign-in, and the scan with it, as a refused sign-in does.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.crypto import SecretDecryptError, decrypt_bytes, encrypt_bytes
from app.models import ScanCodeOffer
from app.scanning.auth import PERSON_CODE_RE

# What a waiting run shows as its ``waiting_for``.
CODE = "code"
# A code left for a run in another process that no run took is deleted after
# this long, whatever became of the scan.
OFFER_TTL_SECONDS = 900

_LOCK = threading.Lock()
# The scans of this process that wait for a code now: who they sign in as,
# until when they wait, and whether the last code was turned down.
_WAITING: dict[uuid.UUID, dict[str, Any]] = {}
# The code a person typed for each, until the wait takes it.
_OFFERED: dict[uuid.UUID, str] = {}
# What a run's progress says while it waits for nothing.
NOT_WAITING: Mapping[str, Any] = MappingProxyType(
    {"waiting_for": "", "waiting_as": "", "waiting_until": "", "waiting_again": False}
)


def waiting(scan_id: uuid.UUID) -> dict[str, Any] | None:
    """What scan ``scan_id`` waits for in this process (a copy), or None."""
    with _LOCK:
        held = _WAITING.get(scan_id)
        return dict(held) if held is not None else None


def offer(scan_id: uuid.UUID, code: str) -> bool:
    """Hand a code to the run of ``scan_id`` in this process. False when it
    does not wait for one here: the code is then kept nowhere."""
    with _LOCK:
        if scan_id not in _WAITING:
            return False
        _OFFERED[scan_id] = code
        return True


def _take(scan_id: uuid.UUID) -> str | None:
    with _LOCK:
        return _OFFERED.pop(scan_id, None)


def ask(
    scan_id: uuid.UUID,
    label: str,
    wait: Callable[[Callable[[], str | None], float], str | None],
    seconds: float,
    show: Callable[..., None],
    *,
    again: bool = False,
) -> str | None:
    """Wait for a person to type the code the sign-in of ``label`` asks for.

    ``wait`` is the scan's client's (:meth:`ScopedHttpClient.wait_for_code`):
    it looks for the code every moment, and gives way to a halt and to the
    run's time limit. ``show`` puts the wait on the run's live progress —
    and is called at every look, so a run that waits is seen to be alive.
    ``again``: the code typed last for this sign-in was turned down, which
    the scan's page says. The code, or None when nobody typed one in
    ``seconds``."""
    until = datetime.now(UTC) + timedelta(seconds=seconds)
    state: dict[str, Any] = {
        "waiting_for": CODE,
        "waiting_as": label[:80],
        "waiting_until": until.isoformat(),
        "waiting_again": again,
    }
    with _LOCK:
        # A code typed for an earlier wait is not this wait's.
        _OFFERED.pop(scan_id, None)
        _WAITING[scan_id] = state

    def look() -> str | None:
        show(**state)
        return _take(scan_id)

    try:
        return wait(look, seconds)
    finally:
        with _LOCK:
            _WAITING.pop(scan_id, None)
            _OFFERED.pop(scan_id, None)
        show(**NOT_WAITING)


def is_waiting(progress: dict[str, Any] | None) -> bool:
    """Whether a scan's published progress says it waits for a code."""
    return bool(progress) and (progress or {}).get("waiting_for") == CODE


def valid(code: str) -> bool:
    """Whether ``code`` is something a sign-in sends as a code."""
    return bool(PERSON_CODE_RE.match(code))


# ── on the way to a run in another process ──────────────────────────────────


def leave(db: Session, scan_id: uuid.UUID, code: str) -> None:
    """Leave a code for the executor that runs ``scan_id``, encrypted. A code
    left before and not yet taken is replaced. The caller commits."""
    sealed = encrypt_bytes(code.encode("utf-8"))
    db.execute(
        insert(ScanCodeOffer)
        .values(scan_id=scan_id, code_enc=sealed, offered_at=func.now())
        .on_conflict_do_update(
            index_elements=[ScanCodeOffer.scan_id],
            set_={"code_enc": sealed, "offered_at": func.now()},
        )
    )


def collect(db: Session, active: list[uuid.UUID]) -> int:
    """Take the codes left for the scans this process runs and hand each to
    its run; delete every row read, and every row older than
    :data:`OFFER_TTL_SECONDS`. Returns how many were handed over. The caller
    commits."""
    handed = 0
    if active:
        rows = db.execute(
            delete(ScanCodeOffer)
            .where(ScanCodeOffer.scan_id.in_(active))
            .returning(ScanCodeOffer.scan_id, ScanCodeOffer.code_enc)
        ).all()
        for scan_id, sealed in rows:
            try:
                code = decrypt_bytes(bytes(sealed)).decode("utf-8")
            except (SecretDecryptError, UnicodeDecodeError):
                continue
            if valid(code) and offer(scan_id, code):
                handed += 1
    age = func.extract("epoch", func.clock_timestamp() - ScanCodeOffer.offered_at)
    db.execute(delete(ScanCodeOffer).where(age > OFFER_TTL_SECONDS))
    return handed


def forget(db: Session, scan_id: uuid.UUID) -> None:
    """Drop a code left for a scan that has ended. The caller commits."""
    db.execute(delete(ScanCodeOffer).where(ScanCodeOffer.scan_id == scan_id))


def left(db: Session, scan_id: uuid.UUID) -> bool:
    """Whether a code stands for ``scan_id`` that no run has taken yet."""
    return (
        db.scalar(select(ScanCodeOffer.scan_id).where(ScanCodeOffer.scan_id == scan_id)) is not None
    )
