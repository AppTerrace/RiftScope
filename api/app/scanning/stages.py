"""The stages of one scan run, as they happen.

What a run will do is settled before it sends anything: log in (a target with
credentials), crawl (when the plan opted in), each built-in check, each
external engine, the destructive classes (a two-key scan), then store what was
found. :class:`RunStages` holds that sequence and records, for each stage,
when it began, how long it took, how many requests it sent and how it ended.

It serves two readers. While the scan runs, the list rides on its live
progress, so the scan detail can draw the whole run — done, at work, still to
come — rather than name one check. When the run ends it is stored on the scan
(``Scan.timeline``), and says afterwards where the time went and where a run
that did not finish broke off.

A stage's ``key`` is the name the request log files its requests under
(``auth.login``, ``crawl``, a test class, an engine), so a stage and its
requests can be shown together.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

# How a stage stands. Every stage ends in one of the last five.
PENDING = "pending"
RUNNING = "running"
DONE = "done"  # ran to its end and saw what it asked for
PARTIAL = "partial"  # ran to its end, but not everything was answered (or in time)
FAILED = "failed"  # broke off on an error
STOPPED = "stopped"  # cut short: kill switch, a stop, the request budget
SKIPPED = "skipped"  # never began

ENDED = (DONE, PARTIAL, FAILED, STOPPED, SKIPPED)

# What a stage is, for the reader that draws it.
AUTH = "auth"
CRAWL = "crawl"
CHECK = "check"
ENGINE = "engine"
DESTRUCTIVE = "destructive"
STORE = "store"

# The stage that normalizes, de-duplicates and stores the findings.
STORE_KEY = "store"
LOGIN_KEY = "auth.login"
CRAWL_KEY = "crawl"

_DETAIL_MAX = 300


@dataclass
class Stage:
    key: str
    kind: str
    state: str = PENDING
    started_at: datetime | None = None
    seconds: float | None = None
    requests: int = 0
    detail: str = ""
    _t0: float | None = None

    def as_dict(self) -> dict:
        return {
            "key": self.key,
            "kind": self.kind,
            "state": self.state,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "seconds": self.seconds,
            "requests": self.requests,
            "detail": self.detail,
        }


class RunStages:
    """The planned stages of one run and what became of each.

    Used from the scan's own thread only. :meth:`as_list` returns new objects
    every time, so what it hands out can be read from another thread."""

    def __init__(
        self,
        planned: list[tuple[str, str]],
        *,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._clock = clock
        self._now = now
        self._sent_by: Mapping[str, Mapping[str, int]] | None = None
        self._impact_of: Callable[[str], str] | None = None
        self._stages: list[Stage] = []
        for key, kind in planned:
            if self._find(key) is None:
                self._stages.append(Stage(key, kind))

    def _find(self, key: str) -> Stage | None:
        return next((s for s in self._stages if s.key == key), None)

    def begin(self, key: str, kind: str = CHECK) -> None:
        """A stage starts. One the plan did not list is added where it happens."""
        stage = self._find(key)
        if stage is None:
            stage = Stage(key, kind)
            self._stages.append(stage)
        stage.state = RUNNING
        stage.started_at = self._now()
        stage._t0 = self._clock()
        stage.seconds = None

    def end(self, key: str, state: str = DONE, *, requests: int = 0, detail: str = "") -> None:
        """A stage is over. Ending one that never began records it as it is
        given (a stage skipped outright has no start and no duration)."""
        stage = self._find(key)
        if stage is None:
            stage = Stage(key, CHECK)
            self._stages.append(stage)
        if stage._t0 is not None:
            stage.seconds = round(max(0.0, self._clock() - stage._t0), 3)
        stage.state = state
        stage.requests = requests
        stage.detail = detail[:_DETAIL_MAX]

    def skip(self, key: str, detail: str = "") -> None:
        self.end(key, SKIPPED, detail=detail)

    def close(self, state: str, detail: str = "", *, requests: int = 0) -> None:
        """The run is over, however it ended: the stage at work ends as
        ``state`` and whatever had not begun is skipped, both for ``detail``.
        Stages that already ended keep what they recorded."""
        for stage in self._stages:
            if stage.state == RUNNING:
                self.end(stage.key, state, requests=requests, detail=detail)
            elif stage.state == PENDING:
                self.skip(stage.key, f"not run — {detail}" if detail else "")

    def is_open(self, key: str) -> bool:
        stage = self._find(key)
        return stage is not None and stage.state == RUNNING

    @property
    def current(self) -> str | None:
        """The key of the stage at work, if one is."""
        return next((s.key for s in self._stages if s.state == RUNNING), None)

    @property
    def total(self) -> int:
        return len(self._stages)

    @property
    def step(self) -> int:
        """1-based number of the stage at work; with none at work, how many
        have ended."""
        for i, stage in enumerate(self._stages, start=1):
            if stage.state == RUNNING:
                return i
        return sum(1 for s in self._stages if s.state in ENDED)

    def account(
        self, sent_by: Mapping[str, Mapping[str, int]], impact_of: Callable[[str], str]
    ) -> None:
        """Have each stage say its impact class in this plan, and what was
        sent under each class while it ran (app/scanning/impact.py):
        ``sent_by`` is the run's client's own count, read each time the
        stages are listed; ``impact_of`` gives a stage's class by its key
        ("" for a stage that sends nothing)."""
        self._sent_by = sent_by
        self._impact_of = impact_of

    def as_list(self) -> list[dict]:
        out = []
        for s in self._stages:
            entry = s.as_dict()
            if self._impact_of is not None and (declared := self._impact_of(s.key)):
                entry["impact"] = declared
            # (Copied: what is handed out is read from another thread.)
            sent = dict((self._sent_by or {}).get(s.key) or {})
            if sent:
                entry["sent"] = sent
            out.append(entry)
        return out


def check_state(*, failed: bool, detail: str) -> str:
    """How a built-in check's stage ended, from what the coverage report says
    about it: it raised, it was cut short, it ran but saw less than it asked
    for, or it simply ran."""
    if failed:
        return FAILED
    if detail.startswith("stopped"):
        return STOPPED
    if detail.startswith("not run"):
        return SKIPPED
    return PARTIAL if detail else DONE


def engine_state(entry: dict, ran_fully: bool) -> str:
    """How an external engine's stage ended, from its coverage entry."""
    if not entry.get("available"):
        return SKIPPED  # not installed, or nothing to run it with
    if ran_fully:
        return DONE
    if entry.get("failed"):
        return FAILED
    if entry.get("partial"):
        return PARTIAL  # its time limit, findings kept
    detail = str(entry.get("detail", ""))
    if detail.startswith("not run"):
        return SKIPPED
    return STOPPED if "stopped" in detail else FAILED
