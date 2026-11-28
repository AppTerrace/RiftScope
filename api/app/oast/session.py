"""What one scan planted, and what came back for it.

A check asks for an address to hand the target (:meth:`OobSession.plant`),
sends its probe, and later asks what was heard (:meth:`OobSession.heard`).
The session keeps which probe each token belongs to — the page, the parameter
or header, when it was sent — and writes the same down in the database
(app/oast/store.py, ``oob_probes``), for as long as callbacks are kept: a
callback that arrives after the scan has ended still belongs to its probe, and
is filed by the pass that looks for those (app/oast/late.py).

Two kinds of callback come back. A request for the address (``http``) shows
that something fetched it. A lookup of the address's name (``dns``, where a
zone is configured — app/oast/dns.py) shows only that something resolved the
name: it is weaker, and a probe that was only looked up is reported once the
run has stopped waiting for the request that would say more.
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from app.oast import store, tokens

log = logging.getLogger("riftscope.oast")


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
    is given to be answered.

    ``remember`` writes down what a token is for, and ``mark`` that a finding
    was filed for it (and from which addresses the target answered the run);
    without them the session keeps what it planted in memory only, as a test
    of a check does. ``zone`` is the DNS zone callback names are made under
    ("" = none: the listener's own address is handed over), and
    ``zone_answered`` whether its responder is there to answer for it."""

    def __init__(
        self,
        public_url: str,
        read: Callable[[list[str]], dict[str, list[store.Hit]]],
        listening: Callable[[], bool],
        *,
        grace: float = 6.0,
        sleep: Callable[[float], None] = time.sleep,
        halted: Callable[[], bool] | None = None,
        zone: str = "",
        zone_answered: Callable[[], bool] | None = None,
        remember: Callable[[Planted], None] | None = None,
        mark: Callable[[list[str], str, list[str]], None] | None = None,
    ) -> None:
        self.public_url = public_url.rstrip("/")
        self._zone = zone
        self._zone_answered = zone_answered
        self._zone_known: str | None = None
        self._read = read
        self._listening = listening
        self.grace = grace
        self._sleep = sleep
        self._halted = halted
        self._remember = remember
        self._mark = mark
        self.planted: dict[str, Planted] = {}
        self._reported: set[str] = set()
        # Reported as looked up only: still waited for, for the request.
        self._reported_dns: set[str] = set()
        self._heard_listener: bool | None = None
        self._last_sent = 0.0

    def listening(self) -> bool:
        """Asked once per run: a listener that goes away mid-scan is a gap
        nobody could have seen from here anyway."""
        if self._heard_listener is None:
            self._heard_listener = bool(self._listening())
        return self._heard_listener

    @property
    def zone(self) -> str:
        """The zone names are made under in this run ("" = none). Asked once,
        like the listener: a zone is used only while its responder reports
        that it answers — a name nobody resolves would not be fetched either."""
        if self._zone_known is None:
            answered = self._zone_answered is None or bool(self._zone_answered())
            self._zone_known = self._zone if answered else ""
        return self._zone_known

    def plant(self, endpoint: str, param: str, sent: str, *, owner: str = "") -> Planted:
        """An address for one probe. ``sent`` says how the probe carries it,
        with ``{url}`` where the address goes; ``owner``, which test it is."""
        token = tokens.mint()
        url = tokens.url_for(token, self.public_url, self.zone)
        planted = Planted(token, url, endpoint, param, sent.replace("{url}", url), owner=owner)
        self.planted[token] = planted
        self._last_sent = time.monotonic()
        if self._remember is not None:
            try:
                self._remember(planted)
            except Exception:
                # The run goes on: what it loses is the late match, not the probe.
                log.exception("what a callback token is for could not be written down")
        return planted

    def heard(
        self,
        owner: str = "",
        *,
        settled: bool = False,
        target_ips: set[str] | frozenset[str] = frozenset(),
    ) -> list[tuple[Planted, list[store.Hit]]]:
        """The probes of ``owner`` that have been called back since this was
        last asked. Another test's are left for it to ask after.

        A probe whose address was fetched is reported once. One whose name
        was only looked up is reported once too, but not before ``settled``
        — the caller has given the last probe its time — since the request
        usually follows the lookup by a moment and says more; and it is
        reported again if the request does come.

        ``target_ips``: the addresses the target answered the run from, kept
        with the tokens reported here for the pass that files late callbacks."""
        waiting = [
            t for t, p in self.planted.items() if t not in self._reported and p.owner == owner
        ]
        if not waiting:
            return []
        out: list[tuple[Planted, list[store.Hit]]] = []
        by_kind: dict[str, list[str]] = {store.HTTP: [], store.DNS: []}
        for token, hits in self._read(waiting).items():
            if token not in self.planted or not hits:
                continue
            if any(h.kind == store.HTTP for h in hits):
                self._reported.add(token)
                by_kind[store.HTTP].append(token)
            elif settled and token not in self._reported_dns:
                self._reported_dns.add(token)
                by_kind[store.DNS].append(token)
            else:
                continue
            out.append((self.planted[token], hits))
        if self._mark is not None:
            for kind, reported in by_kind.items():
                if not reported:
                    continue
                try:
                    self._mark(reported, kind, sorted(target_ips)[:50])
                except Exception:
                    log.exception("that a callback was reported could not be written down")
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
    sessionmaker: Callable,
    *,
    grace: float | None = None,
    halted: Callable[[], bool] | None = None,
    target_id: uuid.UUID | None = None,
    scan_id: uuid.UUID | None = None,
    mask: Callable[[str], str] | None = None,
) -> OobSession | None:
    """A session that reads the hits from the database through ``sessionmaker``
    (a connection is held for the length of one query), or None when no
    callback address is configured.

    With ``target_id`` what each token is for is written down as it is
    planted (``scan_id``: the scan that plants it; None for a retest), so
    that a callback after the run still belongs to something. ``mask`` is the
    run's own mask for what it logs: what is written down passes through it."""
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

    def remember(planted: Planted) -> None:
        with sessionmaker() as db:
            store.remember(
                db,
                planted.token,
                target_id=target_id,
                scan_id=scan_id,
                owner=planted.owner,
                endpoint=planted.endpoint,
                param=planted.param,
                sent=planted.sent,
                sent_at=planted.at,
                mask=mask,
            )

    def mark(reported: list[str], kind: str, ips: list[str]) -> None:
        with sessionmaker() as db:
            store.mark_filed(db, reported, kind, ips)

    def zone_answered() -> bool:
        with sessionmaker() as db:
            return store.answering_dns(db)

    return OobSession(
        url,
        read,
        listening,
        grace=get_settings().oast_grace_seconds if grace is None else grace,
        halted=halted,
        zone=tokens.dns_zone(),
        zone_answered=zone_answered,
        remember=remember if target_id is not None else None,
        mark=mark if target_id is not None else None,
    )
