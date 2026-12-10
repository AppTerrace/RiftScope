"""What one scan saw, as keys that can be set against another scan's.

"Something new appeared" is a comparison of two runs: a host that answers
now and did not, a port that is open now and was not, a call the pages make
now and did not. The findings cannot give it — a host's inventory is one
finding whose evidence each scan rewrites — but each scan keeps, by itself,
what it saw:

    hosts        the hosts of a range that answered
                 (``scans.engines[…]["hosts"]``), and any host a connection
                 of this scan was accepted by
    ports        the connection attempts of the scan's request log that were
                 accepted (``scan_requests``: method ``TCP``, allowed,
                 status 0)
    functions    the calls its browser saw the pages' scripts make
                 (``scans.seen_api``), by method and folded path

A scan that did not look for a kind of thing says nothing of it: a scan
with no port scan has no ports, which is not "every port closed".
:attr:`AssetSnapshot.looked_for` says which kinds a scan looked for, and
:func:`new_assets` compares only what both scans did.

Nothing here writes, and nothing here is asked of a target.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.assets import reading
from app.enums import TestClass
from app.models import Scan, ScanRequest

HOSTS, PORTS, FUNCTIONS = "hosts", "ports", "functions"
KINDS = (HOSTS, PORTS, FUNCTIONS)


@dataclass(frozen=True)
class AssetSnapshot:
    """The assets one scan saw. Each key is stable from scan to scan:
    ``host:10.0.0.5``, ``port:10.0.0.5:22/tcp``,
    ``function:GET /api/orders/{n}``."""

    scan_id: uuid.UUID
    hosts: frozenset[str] = frozenset()
    ports: frozenset[str] = frozenset()
    functions: frozenset[str] = frozenset()
    # The kinds this scan looked for (of KINDS): a kind that is not here was
    # not looked for, and its empty set says nothing.
    looked_for: frozenset[str] = frozenset()

    def of(self, kind: str) -> frozenset[str]:
        return {HOSTS: self.hosts, PORTS: self.ports, FUNCTIONS: self.functions}[kind]

    @property
    def keys(self) -> frozenset[str]:
        return self.hosts | self.ports | self.functions


def _ran(engines: Any, check: str) -> bool:
    """Whether the scan's coverage has an entry for ``check`` that sent
    something or finished: a check that was planned and never came to its
    turn looked for nothing."""
    entry = engines.get(check) if isinstance(engines, dict) else None
    if not isinstance(entry, dict):
        return False
    return bool(entry.get("complete")) or bool(entry.get("requests"))


def assets_as_of_scan(db: Session, scan: Scan) -> AssetSnapshot:
    """The hosts, open ports and API functions ``scan`` itself saw."""
    engines = scan.engines if isinstance(scan.engines, dict) else {}
    looked: set[str] = set()
    hosts: set[str] = set()
    ports: set[str] = set()
    functions: set[str] = set()

    discovery = engines.get(TestClass.HOST_DISCOVERY.value)
    services = engines.get(TestClass.NETWORK_SERVICES.value)
    if _ran(engines, TestClass.HOST_DISCOVERY.value):
        looked.add(HOSTS)
    for entry in (discovery, services):
        live = entry.get("hosts") if isinstance(entry, dict) else None
        for host in live if isinstance(live, list) else []:
            if isinstance(host, str) and host:
                hosts.add(reading.host_key(host))

    if _ran(engines, TestClass.NETWORK_SERVICES.value):
        looked.add(PORTS)
        accepted = db.scalars(
            select(ScanRequest.url).where(
                ScanRequest.scan_id == scan.id,
                ScanRequest.method == "TCP",
                ScanRequest.allowed.is_(True),
                ScanRequest.status == 0,
                # Discovery asks a few ports to learn whether a host is
                # there; the ports a scan lists are the services check's.
                ScanRequest.check == TestClass.NETWORK_SERVICES.value,
            )
        )
        for url in accepted:
            at = reading.tcp_address(url)
            if at is not None:
                ports.add(reading.port_key(*at))
                hosts.add(reading.host_key(at[0]))

    # A scan that rendered pages kept what their scripts called, or kept
    # nothing because they called nothing: its crawl's coverage says which.
    crawl = engines.get("crawl")
    if scan.seen_api is not None or (isinstance(crawl, dict) and "rendered" in crawl):
        looked.add(FUNCTIONS)
    for method, url in reading.calls(scan.seen_api):
        try:
            path = urlsplit(url).path or "/"
        except ValueError:
            continue
        functions.add(reading.function_key(method, reading.folded(path)))

    return AssetSnapshot(
        scan_id=scan.id,
        hosts=frozenset(hosts),
        ports=frozenset(ports),
        functions=frozenset(functions),
        looked_for=frozenset(looked),
    )


def new_assets(later: AssetSnapshot, earlier: AssetSnapshot) -> dict[str, list[str]]:
    """What ``later`` saw that ``earlier`` did not, by kind, sorted — of the
    kinds both scans looked for. A kind one of them did not look for is not
    compared: its list is empty, and it is named under ``not_compared``."""
    out: dict[str, list[str]] = {}
    skipped: list[str] = []
    for kind in KINDS:
        if kind in later.looked_for and kind in earlier.looked_for:
            out[kind] = sorted(later.of(kind) - earlier.of(kind))
        else:
            out[kind] = []
            skipped.append(kind)
    out["not_compared"] = skipped
    return out
