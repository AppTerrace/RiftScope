"""The update agent: when RiftScope checks the Update Server for definitions,
and what it remembers of each check.

A check itself is ``offline/updates.py``. This module decides whether one may
run, runs exactly one at a time, and records what it did.

**Modes.** An administrator chooses one (``system:manage``, audited as
``updates.settings``):

    off        definitions arrive as bundle files only; nothing is asked of the
               vendor's server for them
    manual     a check when an administrator presses Check for updates. What a
               new install does.
    automatic  that, and a check every ``interval_hours`` (6 by default) with
               nobody asking

An install that is air-gapped (``RS_AIR_GAPPED``) or has no Update Server
(``RS_UPDATE_SERVER_URL``) is ``off`` whatever was chosen, and cannot be
switched to automatic. RiftScope does not contact the vendor unless an
administrator asked for it: automatic is never the default, and it is an
administrator who switches it on.

**Who an automatic check is.** Nobody. No user pressed anything, so the
releases and the license it installs name no user (``installed_by`` is empty)
and its audit entries have no actor; their details say ``trigger: automatic``
and name the administrator who last changed the update settings
(``enabled_by``), the person answerable for it running. A manual check is the
administrator who pressed the button, as before.

**One at a time.** Every process that executes scans ticks (the API when
``RS_SCAN_WORKER=embedded``, each worker when ``external``:
``scanning/dispatch.py``). Two things keep that to one check per deployment:

- the due check is *claimed*: the settings row is locked (``FOR UPDATE SKIP
  LOCKED``) and its ``next_check_at`` moved on before the check starts, as a
  scan schedule is fired (``scanning/schedules.py``). One process gets it; and
  a check that takes its process down is not started again at once.
- a check, manual or automatic, holds a PostgreSQL advisory lock from its
  first request to its report. It is a session lock on a connection of its
  own, because a check commits on the way (the instance token); a process
  that dies lets go of it with its connection. (Behind a pooler that hands
  out a connection per transaction a session lock means nothing; the claim
  above still keeps automatic checks to one.)

**When.** After a check that worked, the next is one interval away, give or
take a tenth (so installs do not all ask at the same minute). After one that
failed, automatic checks back off: five minutes, then double each time up to a
day, give or take a fifth, and never sooner than the server's ``Retry-After``.
There is no tight loop: nothing is retried sooner than five minutes.

**What is kept.** The time, trigger, outcome and error of the last check, when
a check last worked, and per package the last check, last success and last
refusal (``definition_update_state``, ``definition_package_status``). The
Licensing page reads them: a check nobody watched still says what it did.
"""

from __future__ import annotations

import logging
import secrets
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app import audit, entitlements
from app.config import Settings, get_settings
from app.models import DefinitionPackageStatus, DefinitionUpdateState, User
from app.offline import online, packages, service, updates

log = logging.getLogger("riftscope.updates")

OFF, MANUAL, AUTOMATIC = "off", "manual", "automatic"
MODES = (OFF, MANUAL, AUTOMATIC)

DEFAULT_INTERVAL_HOURS = 6
MIN_INTERVAL_HOURS = 1
MAX_INTERVAL_HOURS = 24 * 7
# The next check is one interval away, give or take this share of it.
INTERVAL_JITTER = 0.1
# After a failed automatic check: this long, doubled per failure in a row, up
# to the maximum, give or take the jitter.
BACKOFF_BASE_SECONDS = 5 * 60.0
BACKOFF_MAX_SECONDS = 24 * 3600.0
BACKOFF_JITTER = 0.2
# An automatic check has no browser waiting on it, so it may download for
# longer than a manual one (updates.DOWNLOAD_BUDGET_SECONDS).
AUTOMATIC_BUDGET_SECONDS = 30 * 60.0
# A due check that nobody has taken for this long has nobody to take it: the
# process that executes scans is not running, or cannot be asked (it is
# air-gapped, or has no RS_UPDATE_SERVER_URL of its own). The page says so.
OVERDUE_SECONDS = 15 * 60.0
_LOCK_KEY = 0x52535543  # "RSUC": one check of the Update Server at a time

OK, PARTIAL, FAILED = "ok", "partial", "failed"

_random = secrets.SystemRandom()
SessionFactory = Callable[[], Session]


class Busy(Exception):
    """Another check is running, here or in another process."""


class SettingsRefused(Exception):
    """The update settings asked for cannot be had on this install."""


def _spread(share: float) -> float:
    """A factor around 1, ``share`` either way. Tests pin it."""
    return _random.uniform(1.0 - share, 1.0 + share)


# ── Settings ─────────────────────────────────────────────────────────────────


def forced_off(settings: Settings | None = None) -> str:
    """Why this install checks nothing whatever its settings say: it is
    ``air_gapped``, or has ``no_server``. "" when neither."""
    s = settings or get_settings()
    if s.air_gapped:
        return "air_gapped"
    if online.base_url(s) is None:
        return "no_server"
    return ""


def state(db: Session) -> DefinitionUpdateState | None:
    return db.get(DefinitionUpdateState, 1)


def _state_for_update(db: Session) -> DefinitionUpdateState:
    """The settings row, made if this is the first time it is written, and
    locked: two writers must not both think they made it."""
    row = db.scalar(
        select(DefinitionUpdateState).where(DefinitionUpdateState.id == 1).with_for_update()
    )
    if row is None:
        db.execute(
            text("INSERT INTO definition_update_state (id) VALUES (1) ON CONFLICT (id) DO NOTHING")
        )
        row = db.scalar(
            select(DefinitionUpdateState).where(DefinitionUpdateState.id == 1).with_for_update()
        )
    if row is None:  # it was inserted a statement ago
        raise RuntimeError("definition_update_state has no row")
    return row


def configured_mode(db: Session) -> str:
    row = state(db)
    return row.mode if row is not None else MANUAL


def mode(db: Session, settings: Settings | None = None) -> str:
    """The mode in force: what was chosen, unless this install is air-gapped
    or has no Update Server, where it is ``off``."""
    return OFF if forced_off(settings) else configured_mode(db)


def interval_seconds(row: DefinitionUpdateState) -> float:
    return float(row.interval_hours) * 3600.0


def configure(
    db: Session,
    actor: User,
    new_mode: str,
    interval_hours: int,
    *,
    ip: str = "",
    now: datetime | None = None,
) -> DefinitionUpdateState:
    """Set the mode and the interval, and record who did. The caller commits.
    Raises SettingsRefused, or service.LicenseBlock when automatic is asked for
    under a license without definition updates."""
    now = now or datetime.now(UTC)
    if new_mode not in MODES:
        raise SettingsRefused(f"The mode is one of: {', '.join(MODES)}")
    if not MIN_INTERVAL_HOURS <= interval_hours <= MAX_INTERVAL_HOURS:
        raise SettingsRefused(
            f"The interval is between {MIN_INTERVAL_HOURS} and {MAX_INTERVAL_HOURS} hours"
        )
    if new_mode == AUTOMATIC:
        why = forced_off()
        if why == "air_gapped":
            raise SettingsRefused(
                "This install is air-gapped (RS_AIR_GAPPED): it never contacts the vendor, so "
                "it cannot check for updates by itself. Definitions arrive as bundles."
            )
        if why:
            raise SettingsRefused(
                "No Update Server is configured (RS_UPDATE_SERVER_URL), so there is nothing "
                "to check. Definitions arrive as bundles."
            )
        if problem := online.problem():
            raise SettingsRefused(problem)
        # What the manual check asks of the license, asked before the mode is
        # stored: an automatic check that can never run is not switched on.
        entitlements.assert_feature(entitlements.current(db), entitlements.Feature.CONTENT_UPDATES)
    row = _state_for_update(db)
    before = {"mode": row.mode, "interval_hours": row.interval_hours}
    was_automatic = row.mode == AUTOMATIC
    row.mode = new_mode
    row.interval_hours = interval_hours
    row.changed_by = actor.id
    row.changed_at = now
    if new_mode != AUTOMATIC:
        row.next_check_at = None
        row.failures = 0
    elif not was_automatic:
        # Switched on: the first check is due at the next tick.
        row.next_check_at = now
        row.failures = 0
    else:
        # A shorter interval brings the next check forward; nothing pushes a
        # check that is due, or a back-off, further away.
        horizon = now + timedelta(seconds=interval_seconds(row))
        if row.next_check_at is None or row.next_check_at > horizon:
            row.next_check_at = horizon
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="updates.settings",
        entity_type="definitions",
        entity_id="updates",
        ip=ip,
        details={
            "before": before,
            "after": {"mode": row.mode, "interval_hours": row.interval_hours},
        },
    )
    return row


# ── One check at a time ──────────────────────────────────────────────────────


@contextmanager
def _exclusive(db: Session) -> Iterator[bool]:
    """Hold the lock of the update check for the block; False when another
    check holds it. A session lock on a connection of its own: it outlives the
    commits a check makes, and goes with the connection if the process dies."""
    conn = db.get_bind().engine.connect()
    got = False
    try:
        got = bool(conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": _LOCK_KEY}).scalar())
        conn.commit()  # the lock stays; the connection does not sit in a transaction
        yield got
    finally:
        try:
            if got:
                conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": _LOCK_KEY})
                conn.commit()
            conn.close()
        except Exception:
            # A connection that may still hold the lock must not go back to
            # the pool: closing it for good releases the lock.
            log.exception("could not release the update check lock; dropping its connection")
            conn.invalidate()
            conn.close()


# ── Recording ────────────────────────────────────────────────────────────────


def _counts(checked: updates.Checked) -> dict[str, Any]:
    results = checked.results
    return {
        "offered": len(results),
        "installed": sum(1 for r in results if r.outcome == "installed"),
        "refused": sum(1 for r in results if r.outcome == "refused" and r.code != "unsupported"),
        "withdrawn": len(checked.withdrawn),
    }


def _enabled_by(db: Session) -> str:
    row = state(db)
    user = db.get(User, row.changed_by) if row is not None and row.changed_by else None
    return user.email if user is not None else ""


def audit_results(
    db: Session,
    actor: User | None,
    ip: str,
    rec: packages.Imported,
    extra: dict[str, Any] | None = None,
) -> None:
    """One audit entry per package a bundle import or a check installed,
    refused or saw withdrawn. The caller commits."""
    extra = extra or {}
    for w in rec.withdrawn:
        audit.record(
            db,
            actor=actor,
            action="definitions.revoked",
            entity_type="definitions",
            entity_id=w.package,
            ip=ip,
            details={
                "version": w.version,
                "reason": w.reason,
                "now": w.now or "built in",
                **extra,
            },
        )
    for r in rec.results:
        if r.outcome == "unchanged":
            continue
        installed = r.outcome == "installed"
        audit.record(
            db,
            actor=actor,
            action="definitions.install" if installed else "definitions.reject",
            entity_type="definitions",
            entity_id=r.package,
            ip=ip,
            details={
                "version": r.version,
                "sequence": r.sequence,
                "license_id": rec.license_id,
                **({} if installed else {"reason": r.code, "message": r.message[:300]}),
                **extra,
            },
        )


def _audit_check(
    db: Session, actor: User | None, ip: str, trigger: str, checked: updates.Checked
) -> None:
    # An automatic check has no actor; its entries say who switched it on.
    extra: dict[str, Any] = (
        {"trigger": AUTOMATIC, "enabled_by": _enabled_by(db)} if trigger == AUTOMATIC else {}
    )
    if checked.license_refreshed:
        refreshed = service.license_status(db)
        current = refreshed.license if refreshed is not None else None
        audit.record(
            db,
            actor=actor,
            action="license.install",
            entity_type="license",
            entity_id=checked.license_id,
            ip=ip,
            details={
                "via": "update_check",
                "expires_at": current.expires_at if current else "",
                "updates_until": (current.updates_until or "") if current else "",
                "bound": bool(current and current.instance),
                **extra,
            },
        )
    audit.record(
        db,
        actor=actor,
        action="definitions.check",
        entity_type="definitions",
        entity_id=checked.license_id,
        ip=ip,
        details={
            "channel": checked.channel,
            **_counts(checked),
            "updates_state": checked.updates_state,
            "trigger": trigger,
            **extra,
        },
    )
    audit_results(
        db,
        actor,
        ip,
        packages.Imported(
            checked.license_id, checked.issued_at, checked.results, checked.withdrawn
        ),
        extra,
    )


def _record_packages(db: Session, checked: updates.Checked, now: datetime) -> None:
    for r in checked.results:
        if r.code == "unsupported":
            continue  # not a package this engine runs on: what it covers is built in
        row = db.get(DefinitionPackageStatus, r.package)
        if row is None:
            row = DefinitionPackageStatus(package=r.package, last_check_at=now)
            db.add(row)
        row.last_check_at = now
        row.offered_version = r.version
        row.offered_sequence = r.sequence
        if r.outcome == "refused":
            row.last_error_at = now
            row.last_error_code = r.code[:32]
            row.last_error = r.message[:1000]
        else:
            row.last_success_at = now
    db.flush()


def _record_checked(db: Session, trigger: str, checked: updates.Checked, now: datetime) -> str:
    """Remember a check that reached the catalog. Returns its outcome."""
    counts = _counts(checked)
    outcome = PARTIAL if counts["refused"] else OK
    row = _state_for_update(db)
    row.last_check_at = now
    row.last_trigger = trigger
    row.last_outcome = outcome
    row.last_error = ""
    row.last_success_at = now
    row.last_summary = {
        **counts,
        "channel": checked.channel,
        "updates_state": checked.updates_state,
        "license_refreshed": checked.license_refreshed,
    }
    # The server was reached and answered, by whoever asked: the back-off is
    # over, and the next automatic check is one interval from now.
    row.failures = 0
    if row.mode == AUTOMATIC:
        row.next_check_at = now + timedelta(
            seconds=interval_seconds(row) * _spread(INTERVAL_JITTER)
        )
    _record_packages(db, checked, now)
    return outcome


def backoff_seconds(failures: int, retry_after: float | None = None) -> float:
    """How long to wait after the ``failures``-th automatic check in a row
    that failed: exponential, capped, spread, and at least what the server
    asked for (its ``Retry-After``, itself capped: a server is not believed
    about a wait of weeks)."""
    exponent = min(max(failures, 1) - 1, 16)
    wait = min(BACKOFF_BASE_SECONDS * (2**exponent), BACKOFF_MAX_SECONDS)
    wait *= _spread(BACKOFF_JITTER)
    if retry_after is not None and retry_after > 0:
        wait = max(wait, min(retry_after, BACKOFF_MAX_SECONDS))
    return wait


def _failure_message(error: BaseException) -> str:
    if isinstance(error, (updates.UpdateError, service.LicenseBlock, service.OfflineError)):
        return str(error)[:1000]
    # Not a refusal with words of its own: name what it was.
    return f"{type(error).__name__}: {error}"[:1000]


def _record_failed(
    db: Session, actor: User | None, ip: str, trigger: str, error: BaseException, now: datetime
) -> None:
    """Remember a check that could not be made, and push the next automatic
    one back. The caller commits."""
    message = _failure_message(error)
    row = _state_for_update(db)
    row.last_check_at = now
    row.last_trigger = trigger
    row.last_outcome = FAILED
    row.last_error = message
    details: dict[str, Any] = {"trigger": trigger, "outcome": FAILED, "error": message[:300]}
    if trigger == AUTOMATIC:
        row.failures += 1
        wait = backoff_seconds(row.failures, getattr(error, "retry_after", None))
        if row.mode == AUTOMATIC:
            row.next_check_at = now + timedelta(seconds=wait)
        details |= {
            "enabled_by": _enabled_by(db),
            "failures": row.failures,
            "retry_in_seconds": round(wait),
        }
    db.flush()
    rec = service.active_license(db)
    audit.record(
        db,
        actor=actor,
        action="definitions.check",
        entity_type="definitions",
        entity_id=rec.license_id if rec is not None else "",
        ip=ip,
        details=details,
    )


# ── Checking ─────────────────────────────────────────────────────────────────


def check(
    db: Session,
    actor: User | None,
    trigger: str,
    *,
    ip: str = "",
    now: datetime | None = None,
) -> tuple[updates.Checked, bool]:
    """One check of the Update Server, under the lock, recorded and audited
    whether it worked or not. Returns what it did and whether the vendor got
    the report. Commits.

    Raises Busy when another check is running (nothing is recorded), and what
    ``updates.check`` raises when the check could not be made: by then that is
    recorded, and an automatic check has backed off."""

    def clock() -> datetime:
        # Read when the check ends: that is when it is recorded.
        return now or datetime.now(UTC)

    budget = AUTOMATIC_BUDGET_SECONDS if trigger == AUTOMATIC else updates.DOWNLOAD_BUDGET_SECONDS
    with _exclusive(db) as mine:
        if not mine:
            raise Busy("A check for updates is already running")
        try:
            checked = updates.check(db, actor, budget=budget)
        except Exception as e:
            db.rollback()
            _record_failed(db, actor, ip, trigger, e, clock())
            db.commit()
            raise
        # The settings row before the audit log, as configure() takes them:
        # two transactions that lock both never wait on each other.
        _record_checked(db, trigger, checked, clock())
        _audit_check(db, actor, ip, trigger, checked)
        db.commit()
        # After the commit: the report says what is in use now.
        reported = updates.report(db, checked, mode=trigger)
    return checked, reported


@dataclass
class Ticked:
    """What a due automatic check came to."""

    outcome: str  # ok | partial | failed | busy
    error: str = ""
    checked: updates.Checked | None = None


def claim(sm: SessionFactory, now: datetime | None = None) -> bool:
    """Take the automatic check that is due, if one is and no other process
    has: its next time is moved on before anything else happens, so it is
    taken once. False on an install that is off, without touching the
    database or the network."""
    if forced_off():
        return False
    now = now or datetime.now(UTC)
    with sm() as db:
        row = db.scalar(
            select(DefinitionUpdateState)
            .where(
                DefinitionUpdateState.id == 1,
                DefinitionUpdateState.mode == AUTOMATIC,
                DefinitionUpdateState.next_check_at.is_not(None),
                DefinitionUpdateState.next_check_at <= now,
            )
            .with_for_update(skip_locked=True)
        )
        if row is None:
            db.rollback()
            return False
        row.next_check_at = now + timedelta(
            seconds=interval_seconds(row) * _spread(INTERVAL_JITTER)
        )
        db.commit()
    return True


def run_claimed(sm: SessionFactory, now: datetime | None = None) -> Ticked:
    """Make the automatic check that was claimed. Never raises: a check that
    fails is recorded, and the next one is further away."""
    with sm() as db:
        try:
            checked, _ = check(db, None, AUTOMATIC, now=now)
        except Busy:
            # An administrator's check is running. If it works, it sets the
            # next time itself; if not, look again soon rather than in hours.
            db.rollback()
            row = _state_for_update(db)
            if row.mode == AUTOMATIC:
                row.next_check_at = (now or datetime.now(UTC)) + timedelta(
                    seconds=BACKOFF_BASE_SECONDS
                )
            db.commit()
            return Ticked("busy")
        except (updates.UpdateError, service.LicenseBlock, service.OfflineError) as e:
            log.warning("automatic check for definitions failed: %s", e)
            return Ticked(FAILED, str(e))
        except Exception as e:
            log.exception("automatic check for definitions failed")
            return Ticked(FAILED, _failure_message(e))
        counts = _counts(checked)
        log.info(
            "automatic check for definitions: %d offered, %d installed, %d refused, %d withdrawn",
            counts["offered"],
            counts["installed"],
            counts["refused"],
            counts["withdrawn"],
        )
        return Ticked(PARTIAL if counts["refused"] else OK, checked=checked)


def tick(sm: SessionFactory, now: datetime | None = None) -> Ticked | None:
    """Make the automatic check if one is due. None when none is: the mode is
    not automatic, it is not time yet, or another process took it."""
    if not claim(sm, now):
        return None
    return run_claimed(sm, now)


_thread: threading.Thread | None = None
_thread_lock = threading.Lock()


def tick_in_background(sm: SessionFactory, now: datetime | None = None) -> threading.Thread | None:
    """What the scan executor's loop calls on its tick: claim the due check
    here (one short query) and make it in a thread of its own. A check
    downloads for minutes, and the loop that calls this is the one that
    carries the kill switch and Stop to running scans."""
    global _thread
    with _thread_lock:
        if _thread is not None and _thread.is_alive():
            return None  # this process is still making the last one
        if not claim(sm, now):
            return None
        _thread = threading.Thread(
            target=run_claimed, args=(sm, now), daemon=True, name="definition-updates"
        )
        _thread.start()
        return _thread


def wait_idle(timeout: float = 30.0) -> bool:
    """Wait for this process's automatic check, if one is running (tests)."""
    thread = _thread
    if thread is not None and thread is not threading.current_thread():
        thread.join(timeout)
        return not thread.is_alive()
    return True


# ── What the page shows ──────────────────────────────────────────────────────


def overdue(row: DefinitionUpdateState | None, now: datetime | None = None) -> bool:
    """An automatic check has been due for a while and no process took it."""
    if row is None or row.mode != AUTOMATIC or row.next_check_at is None or forced_off():
        return False
    late = (now or datetime.now(UTC)) - row.next_check_at
    # Never sooner than a couple of ticks: a long tick is not a missing process.
    patience = max(OVERDUE_SECONDS, 2 * get_settings().schedule_tick_seconds)
    return late.total_seconds() > patience


def package_status(db: Session) -> list[DefinitionPackageStatus]:
    rows = {r.package: r for r in db.scalars(select(DefinitionPackageStatus))}
    ordered = [rows.pop(name) for name in packages.SUPPORTED if name in rows]
    return ordered + [rows[name] for name in sorted(rows)]
