"""What one scan planted, and what came back for it.

A check asks for an address to hand the target (:meth:`OobSession.plant`),
sends its probe, and later asks what was heard (:meth:`OobSession.heard`).
The session keeps which probe each token belongs to — the page, the parameter
or header, when it was sent — in this process only: a callback that arrives
after the scan has ended is in the table, and belongs to nothing any more.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from app.oast import store, tokens


@dataclass(frozen=True)
class Planted:
    token: str
    url: str  # the address the target was handed
    endpoint: str  # the page the probe was sent to (its path)
    param: str  # the finding's param: a parameter's name, or "header:<Name>"
    sent: str  # how it was sent, for the evidence
    at: datetime = field(default_factory=lambda: datetime.now(UTC))
    # Which test planted it ("" = the out-of-band check). One run's tests
    # share a session, and each asks after its own: a callback is filed by
    # the test that handed the address over, in that test's words.
    owner: str = ""


class OobSession:
    """``read`` returns the hits of the tokens it is given and ``listening``
    whether anybody is there to hear one; both are how this reaches the
    database, so that a check needs none. ``grace`` is how long the last probe
    is given to be answered."""

    def __init__(
        self,
        public_url: str,
        read: Callable[[list[str]], dict[str, list[store.Hit]]],
        listening: Callable[[], bool],
        *,
        grace: float = 6.0,
        sleep: Callable[[float], None] = time.sleep,
        halted: Callable[[], bool] | None = None,
    ) -> None:
        self.public_url = public_url.rstrip("/")
        self._read = read
        self._listening = listening
        self.grace = grace
        self._sleep = sleep
        self._halted = halted
        self.planted: dict[str, Planted] = {}
        self._reported: set[str] = set()
        self._heard_listener: bool | None = None
        self._last_sent = 0.0

    def listening(self) -> bool:
        """Asked once per run: a listener that goes away mid-scan is a gap
        nobody could have seen from here anyway."""
        if self._heard_listener is None:
            self._heard_listener = bool(self._listening())
        return self._heard_listener

    def plant(self, endpoint: str, param: str, sent: str, *, owner: str = "") -> Planted:
        """An address for one probe. ``sent`` says how the probe carries it,
        with ``{url}`` where the address goes; ``owner``, which test it is."""
        token = tokens.mint()
        url = tokens.url_for(token, self.public_url)
        planted = Planted(token, url, endpoint, param, sent.replace("{url}", url), owner=owner)
        self.planted[token] = planted
        self._last_sent = time.monotonic()
        return planted

    def heard(self, owner: str = "") -> list[tuple[Planted, list[store.Hit]]]:
        """The probes of ``owner`` that have been called back since this was
        last asked. Another test's are left for it to ask after."""
        waiting = [
            t for t, p in self.planted.items() if t not in self._reported and p.owner == owner
        ]
        if not waiting:
            return []
        out: list[tuple[Planted, list[store.Hit]]] = []
        for token, hits in self._read(waiting).items():
            if token in self.planted and hits:
                self._reported.add(token)
                out.append((self.planted[token], hits))
        return out

    def wait(self) -> None:
        """Give the last probe its grace, in steps a halt can end."""
        left = self.grace - (time.monotonic() - self._last_sent) if self._last_sent else 0.0
        while left > 0:
            if self._halted is not None and self._halted():
                return
            step = min(left, 0.5)
            self._sleep(step)
            left -= step

    @property
    def unanswered(self) -> int:
        return len(self.planted) - len(self._reported)

    def unanswered_of(self, owner: str = "") -> int:
        """How many of ``owner``'s probes have not been called back yet."""
        return sum(
            1 for t, p in self.planted.items() if p.owner == owner and t not in self._reported
        )


def from_database(
    sessionmaker: Callable, *, grace: float | None = None, halted: Callable[[], bool] | None = None
) -> OobSession | None:
    """A session that reads the hits from the database through ``sessionmaker``
    (a connection is held for the length of one query), or None when no
    callback address is configured."""
    from app.config import get_settings

    url = tokens.public_url()
    if not url:
        return None

    def read(wanted: list[str]) -> dict[str, list[store.Hit]]:
        with sessionmaker() as db:
            return store.hits_for(db, wanted)

    def listening() -> bool:
        with sessionmaker() as db:
            return store.listening(db)

    return OobSession(
        url,
        read,
        listening,
        grace=get_settings().oast_grace_seconds if grace is None else grace,
        halted=halted,
    )
