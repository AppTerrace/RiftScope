"""A target's map: what is under its address, and how the newest run left it.

A scan's page says what one scan did; the coverage matrix says which test
cases were run. Neither answers the question a tester asks of a target as a
whole: *which part of this application has nobody looked at?* The map does:

    origin → pages and API functions → places → findings

with, on every place, how the ledger says it ended (app/scanning/ledger.py):
a finding, asked and clean, asked with its page, cut short, not sent — and
why. What holds places says how many of them a test got through at.

The run it is read from is the target's newest pentest that has a finished
round — its rounds read together, so that a place an early round asked at
is not untested for a later, narrower one — or, where it has no pentest, its
newest completed scan. Which stored field each node is read from is in the
package's docstring (app/assets/__init__.py).

The whole tree is built on request and sent at once: it is bounded by what a
scan keeps (800 places a round, 400 calls), and by the bounds below for what
a scan does not bound (pages, hosts, what an app names). What a bound leaves
out is counted, and said.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.assets import reading
from app.assets.shapes import (
    MapBasisOut,
    MapCountsOut,
    MapFindingOut,
    MapNodeOut,
    MapOut,
)
from app.enums import (
    OPEN_FINDING_STATUSES,
    TERMINAL_SCAN_STATUSES,
    ScanStatus,
    Severity,
    TargetType,
    TestClass,
)
from app.models import ApkAnalysis, CatalogFunction, Finding, Pentest, Scan, Target
from app.scanning import followups, ledger, netscan

# Pages, forms, functions and addresses under one origin.
MAX_NODES = 2500
# Places in one map: a pentest of many rounds can know more than one scan's 800.
MAX_PLACES = 6000
MAX_FINDINGS_A_NODE = 50
MAX_HOSTS = 1024
MAX_SERVICES_A_HOST = 300
MAX_SERVICES = 6000
MAX_NAMED_HOSTS = 200
MAX_NAMED_PATHS = 60

_NETWORK = (TestClass.HOST_DISCOVERY.value, TestClass.NETWORK_SERVICES.value)
_TESTED = ledger.TESTED
_SEVERITY_RANK = {
    s: i
    for i, s in enumerate(
        (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
    )
}
_NODE_ORDER = {"page": 0, "form": 1, "function": 2, "address": 3}
_PLATFORM = {"android": "Android", "ios": "iOS"}

Spot = tuple[str, str, str, str]


@dataclass
class _Place:
    spot: Spot
    state: str
    why: str = ""
    holds: str = ""
    source: str = ""
    changes_state: bool = False
    findings: list[MapFindingOut] = field(default_factory=list)
    findings_total: int = 0


@dataclass
class _Node:
    kind: str
    method: str
    path: str
    detail: str = ""
    http_status: int | None = None
    catalog_id: uuid.UUID | None = None
    catalog_status: str = ""
    seen_called: bool = False
    places: dict[Spot, _Place] = field(default_factory=dict)
    findings: list[MapFindingOut] = field(default_factory=list)
    findings_total: int = 0


def _attach(holder: _Node | _Place, found: MapFindingOut) -> None:
    holder.findings_total += 1
    if len(holder.findings) < MAX_FINDINGS_A_NODE:
        holder.findings.append(found)


# ── which run ────────────────────────────────────────────────────────────────

_SCAN_COLUMNS = (
    Scan.id,
    Scan.finished_at,
    Scan.site_map,
    Scan.seen_api,
    Scan.places,
    Scan.ledger,
    func.coalesce(
        Scan.engines[(TestClass.HOST_DISCOVERY.value, "hosts")],
        Scan.engines[(TestClass.NETWORK_SERVICES.value, "hosts")],
    ).label("hosts"),
)


def _basis(db: Session, target: Target) -> tuple[MapBasisOut, list[Any]]:
    """The scans the map is read from, oldest first, and what to call them."""
    pentest_id = db.scalar(
        select(Scan.pentest_id)
        .join(Pentest, Pentest.id == Scan.pentest_id)
        .where(
            Scan.target_id == target.id,
            Scan.started_at.is_not(None),
            Scan.status.in_(TERMINAL_SCAN_STATUSES),
        )
        .order_by(Pentest.created_at.desc())
        .limit(1)
    )
    if pentest_id is not None:
        scans = list(
            db.execute(
                select(*_SCAN_COLUMNS)
                .where(
                    Scan.pentest_id == pentest_id,
                    Scan.started_at.is_not(None),
                    Scan.status.in_(TERMINAL_SCAN_STATUSES),
                )
                .order_by(Scan.round.asc().nulls_last(), Scan.created_at.asc())
            ).all()
        )
        kind = "pentest"
    else:
        scans = list(
            db.execute(
                select(*_SCAN_COLUMNS)
                .where(Scan.target_id == target.id, Scan.status == ScanStatus.COMPLETED)
                .order_by(Scan.finished_at.desc().nulls_last(), Scan.created_at.desc())
                .limit(1)
            ).all()
        )
        kind = "scan" if scans else "none"
    finished = [s.finished_at for s in scans if s.finished_at is not None]
    return (
        MapBasisOut(
            kind=kind,
            pentest_id=pentest_id,
            scan_ids=[s.id for s in scans],
            rounds=len(scans) if pentest_id is not None else 0,
            as_of=max(finished) if finished else None,
            has_ledger=any(isinstance(s.ledger, dict) for s in scans),
        ),
        scans,
    )


# ── findings ─────────────────────────────────────────────────────────────────


def _findings(db: Session, target: Target) -> list[Any]:
    """The target's open findings, the most severe first. Of the evidence
    only its first line is read: where a follow-up reached the finding, that
    line says what led to it."""
    rows = db.execute(
        select(
            Finding.id,
            Finding.title,
            Finding.title_override,
            Finding.severity,
            Finding.status,
            Finding.test_class,
            Finding.endpoint,
            Finding.param,
            Finding.catalog_function_id,
            func.split_part(Finding.evidence, "\n", 1).label("first_line"),
        ).where(Finding.target_id == target.id, Finding.status.in_(OPEN_FINDING_STATUSES))
    ).all()
    return sorted(rows, key=lambda f: (_SEVERITY_RANK.get(f.severity, 9), f.title))


def _finding_out(f: Any) -> MapFindingOut:
    return MapFindingOut(
        id=f.id,
        title=f.title_override or f.title,
        severity=f.severity,
        status=getattr(f.status, "value", str(f.status)),
        test_class=f.test_class or "",
        param=f.param or "",
        led_by=followups.led_by(f.first_line),
    )


def _finding_path(endpoint: str) -> str | None:
    """The path a finding's endpoint names; None where it names no address
    (a certificate, a host as a whole)."""
    endpoint = (endpoint or "").strip()
    if endpoint.startswith("/"):
        return reading.folded(endpoint.split("?", 1)[0].split("#", 1)[0])
    if "://" in endpoint:
        try:
            return reading.folded(urlsplit(endpoint).path or "/")
        except ValueError:
            return None
    return None


# ── states and counts ────────────────────────────────────────────────────────


def _place_out(place: _Place) -> MapNodeOut:
    method, path, kind, name = place.spot
    tested = place.state in _TESTED
    return MapNodeOut(
        id=f"place:{method} {path} {kind} {name}",
        kind="place",
        label=name,
        method=method,
        detail=place.holds,
        state=place.state,
        why=place.why,
        counts=MapCountsOut(
            places=1,
            tested=1 if tested else 0,
            untested=1 if place.state in (ledger.CUT_SHORT, ledger.NOT_SENT) else 0,
            unknown=1 if place.state == "unknown" else 0,
            findings=place.findings_total,
        ),
        place_kind=kind,
        source=place.source,
        changes_state=place.changes_state,
        findings=place.findings,
    )


def _total(children: list[MapNodeOut], own_findings: int = 0) -> MapCountsOut:
    return MapCountsOut(
        places=sum(c.counts.places for c in children),
        tested=sum(c.counts.tested for c in children),
        untested=sum(c.counts.untested for c in children),
        unknown=sum(c.counts.unknown for c in children),
        findings=sum(c.counts.findings for c in children) + own_findings,
    )


def _state_of(counts: MapCountsOut, found: bool) -> str:
    """How something that holds places stands, from what is under it."""
    if found:
        return "finding"
    if counts.places == 0:
        return "no_places"
    if counts.unknown == counts.places:
        return "unknown"
    if counts.untested == 0 and counts.unknown == 0:
        return "clean"
    return "untested" if counts.tested == 0 else "partly"


def _node_out(node: _Node) -> MapNodeOut:
    places = sorted(node.places.values(), key=lambda p: (p.spot[2], p.spot[3]))
    children = [_place_out(p) for p in places]
    counts = _total(children, node.findings_total)
    found = counts.findings > 0 or any(c.state == ledger.FINDING for c in children)
    return MapNodeOut(
        id=f"{node.kind}:{' '.join(p for p in (node.method, node.path) if p)}",
        kind=node.kind,
        label=node.path,
        method=node.method,
        detail=node.detail,
        state=_state_of(counts, found),
        counts=counts,
        catalog_function_id=node.catalog_id,
        catalog_status=node.catalog_status,
        seen_called=node.seen_called,
        http_status=node.http_status,
        findings=node.findings,
        children=children,
    )


# ── a web application or an API ──────────────────────────────────────────────


def _web_nodes(
    db: Session, target: Target, scans: list[Any], findings: list[Any], left_out: dict[str, int]
) -> tuple[list[MapNodeOut], list[MapFindingOut], dict[str, int]]:
    """The pages, forms, functions and addresses under the target's origin;
    the findings that are about the origin itself; and why places were not
    asked at, by reason."""
    base = target.base_url
    prefix = reading.base_path(base)
    nodes: dict[tuple[str, str], _Node] = {}
    by_function: dict[str, _Node] = {}
    by_path: dict[str, list[_Node]] = {}

    def node_at(method: str, path: str, kind: str) -> _Node | None:
        held = nodes.get((method, path))
        if held is None:
            if len(nodes) >= MAX_NODES:
                left_out["nodes"] = left_out.get("nodes", 0) + 1
                return None
            held = nodes[(method, path)] = _Node(kind, method, path)
            by_path.setdefault(path, []).append(held)
        return held

    newest_first = list(reversed(scans))
    for scan in newest_first:
        for page in reading.pages(scan.site_map):
            if not reading.same_origin(page["url"], base):
                left_out["other_origin"] = left_out.get("other_origin", 0) + 1
                continue
            held = node_at("GET", reading.folded(page["path"]), "page")
            if held is not None and held.http_status is None:
                held.http_status = page["status"]

    for fn in db.execute(
        select(
            CatalogFunction.id,
            CatalogFunction.method,
            CatalogFunction.path,
            CatalogFunction.name,
            CatalogFunction.status,
        )
        .where(CatalogFunction.target_id == target.id)
        .order_by(CatalogFunction.path, CatalogFunction.method)
    ):
        path = reading.folded(f"{prefix}/{(fn.path or '').lstrip('/')}")
        held = node_at((fn.method or "GET").upper(), path, "function")
        if held is None:
            continue
        status = getattr(fn.status, "value", str(fn.status))
        # Two documents may describe one function: the approved one stands.
        if held.catalog_id is None or (status == "approved" and held.catalog_status != "approved"):
            held.kind = "function"
            held.catalog_id, held.catalog_status = fn.id, status
            held.detail = reading.text(fn.name, 200)
        by_function[str(fn.id)] = held

    for scan in newest_first:
        for method, url in reading.calls(scan.seen_api):
            if not reading.same_origin(url, base):
                continue
            try:
                path = reading.folded(urlsplit(url).path or "/")
            except ValueError:
                continue
            held = node_at(method, path, "function")
            if held is not None:
                # A page the crawl was served that a script also calls is a function.
                held.kind, held.seen_called = "function", True

    stands = ledger.standing((scan.places, scan.ledger) for scan in scans)
    reasons: dict[str, int] = {}
    kept = 0
    seen_spots: set[Spot] = set()
    for scan in newest_first:
        for shape in reading.place_shapes(scan.places):
            if not isinstance(shape, dict):
                continue
            spot: Spot = (
                str(shape.get("method", "")),
                str(shape.get("path", "")),
                str(shape.get("kind", "")),
                str(shape.get("name", "")),
            )
            if spot in seen_spots:
                continue
            seen_spots.add(spot)
            verdict, why = stands.get(spot, ("unknown", ""))
            state = verdict or ledger.NOT_SENT
            if state in (ledger.CUT_SHORT, ledger.NOT_SENT):
                reasons[why] = reasons.get(why, 0) + 1
            if kept >= MAX_PLACES:
                left_out["places"] = left_out.get("places", 0) + 1
                continue
            method, path, _kind, _name = spot
            source = str(shape.get("source", ""))
            held = by_function.get(str(shape.get("function_id") or "")) or nodes.get((method, path))
            if held is None:
                kind = (
                    "function"
                    if source in ("browser", "function")
                    else "page"
                    if method == "GET"
                    else "form"
                )
                held = node_at(method, path, kind)
            if held is None:
                left_out["places"] = left_out.get("places", 0) + 1
                continue
            kept += 1
            held.places[spot] = _Place(
                spot,
                state,
                why if state in (ledger.CUT_SHORT, ledger.NOT_SENT) else "",
                reading.text(shape.get("holds"), 60),
                source,
                bool(shape.get("changes_state")),
            )

    of_origin: list[MapFindingOut] = []
    for f in findings:
        if f.test_class in _NETWORK:
            continue  # under its host, below
        out = _finding_out(f)
        held = by_function.get(str(f.catalog_function_id)) if f.catalog_function_id else None
        candidates: list[_Node] = [held] if held is not None else []
        where = _finding_path(f.endpoint)
        if not candidates and where is not None:
            candidates = sorted(by_path.get(where, []), key=lambda n: _NODE_ORDER.get(n.kind, 9))
            if not candidates and where not in ("/", prefix or "/"):
                made = node_at("", where, "address")
                candidates = [made] if made is not None else []
        if not candidates:
            # About the origin as a whole: a certificate, a header of the
            # first page where the crawl kept no page for it.
            if len(of_origin) < MAX_FINDINGS_A_NODE:
                of_origin.append(out)
            else:
                left_out["findings"] = left_out.get("findings", 0) + 1
            continue
        there: _Place | None = None
        if f.param:
            matches = [p for n in candidates for p in n.places.values() if p.spot[3] == f.param]
            # Where two places share a name, the one the ledger says a
            # finding was reported at.
            there = next((p for p in matches if p.state == ledger.FINDING), None) or (
                matches[0] if matches else None
            )
        _attach(there if there is not None else candidates[0], out)

    ordered = sorted(nodes.values(), key=lambda n: (_NODE_ORDER.get(n.kind, 9), n.path, n.method))
    return [_node_out(n) for n in ordered], of_origin, reasons


# ── hosts and their services ─────────────────────────────────────────────────


def _network_found(
    scans: list[Any], findings: list[Any]
) -> tuple[dict[str, dict[int, tuple[str, list[MapFindingOut]]]], dict[str, list[MapFindingOut]]]:
    """Per host, the ports a finding is about (each with its findings), and
    the findings about the host as a whole."""
    ports: dict[str, dict[int, tuple[str, list[MapFindingOut]]]] = {}
    of_host: dict[str, list[MapFindingOut]] = {}
    for scan in scans:
        for host in scan.hosts if isinstance(scan.hosts, list) else []:
            if isinstance(host, str) and host:
                ports.setdefault(host.lower(), {})
    for f in findings:
        if f.test_class not in _NETWORK or f.param == "hosts":
            continue
        host = netscan.host_of(f.endpoint).lower()
        if not host:
            continue
        listed = ports.setdefault(host, {})
        port = netscan.port_of(f.param)
        if port is None:
            of_host.setdefault(host, []).append(_finding_out(f))
        else:
            listed.setdefault(port, ("", []))[1].append(_finding_out(f))
    return ports, of_host


def _network_branch(
    db: Session, target: Target, scans: list[Any], findings: list[Any], left_out: dict[str, int]
) -> list[MapNodeOut]:
    """The hosts a run found and the services listed on each. The ledger
    says nothing of a host or a port: each is *listed*, or carries a
    finding that is more than its listing."""
    ports, of_host = _network_found(scans, findings)
    if not ports:
        return []
    # What each open port carries is in its host's inventory, whose evidence
    # is the one long text read here: one finding a host.
    for endpoint, evidence in db.execute(
        select(Finding.endpoint, Finding.evidence).where(
            Finding.target_id == target.id,
            Finding.test_class == TestClass.NETWORK_SERVICES.value,
            Finding.param == "tcp/open-ports",
        )
    ):
        host = netscan.host_of(endpoint).lower()
        listed = ports.setdefault(host, {})
        for line in reading.open_ports(evidence):
            name = line.service if line.known else f"{line.service} (by its port)"
            listed[line.port] = (name, listed.get(line.port, ("", []))[1])

    def order(host: str) -> tuple[int, Any]:
        try:
            return (0, int(netscan.ipaddress.ip_address(host)))
        except ValueError:
            return (1, host)

    out: list[MapNodeOut] = []
    kept = 0
    for host in sorted(ports, key=order):
        if len(out) >= MAX_HOSTS:
            left_out["hosts"] = left_out.get("hosts", 0) + 1
            continue
        services: list[MapNodeOut] = []
        dropped = 0
        for port in sorted(ports[host]):
            if len(services) >= MAX_SERVICES_A_HOST or kept >= MAX_SERVICES:
                dropped += 1
                continue
            kept += 1
            name, found = ports[host][port]
            more = any(f.severity != Severity.INFO for f in found)
            services.append(
                MapNodeOut(
                    id=f"service:{netscan.endpoint(host, port)}",
                    kind="service",
                    label=f"{port}/tcp",
                    detail=name,
                    state="finding" if more else "listed",
                    counts=MapCountsOut(findings=len(found)),
                    port=port,
                    findings=found[:MAX_FINDINGS_A_NODE],
                )
            )
        if dropped:
            left_out["services"] = left_out.get("services", 0) + dropped
        own = of_host.get(host, [])
        open_ports = len(services) + dropped
        counts = _total(services, len(own))
        raised = any(f.severity != Severity.INFO for f in own) or any(
            s.state == "finding" for s in services
        )
        out.append(
            MapNodeOut(
                id=f"host:{host}",
                kind="host",
                label=host,
                detail=f"{open_ports} open port{'' if open_ports == 1 else 's'}",
                state="finding" if raised else "listed",
                counts=counts,
                findings=own[:MAX_FINDINGS_A_NODE],
                children=services,
                children_left_out=dropped,
            )
        )
    return out


# ── a mobile app ─────────────────────────────────────────────────────────────


def _app_map(db: Session, target: Target, findings: list[Any]) -> MapOut:
    build = db.execute(
        select(
            ApkAnalysis.id,
            ApkAnalysis.created_at,
            ApkAnalysis.platform,
            ApkAnalysis.app_label,
            ApkAnalysis.version_name,
            ApkAnalysis.endpoints,
        )
        .where(ApkAnalysis.target_id == target.id)
        .order_by(ApkAnalysis.created_at.desc())
        .limit(1)
    ).first()
    left_out: dict[str, int] = {}
    children: list[MapNodeOut] = []
    named = build.endpoints if build is not None and isinstance(build.endpoints, dict) else {}
    registered = {
        (hostname or "").lower()
        for (hostname,) in db.execute(
            select(Target.hostname).where(
                Target.project_id == target.project_id,
                Target.type.in_((TargetType.WEB_APP, TargetType.API, TargetType.HOST)),
            )
        )
    }

    def paths_of(listed: Any, at: str) -> tuple[list[MapNodeOut], int]:
        kept: list[MapNodeOut] = []
        dropped = 0
        for item in listed if isinstance(listed, list) else []:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                continue
            if len(kept) >= MAX_NAMED_PATHS:
                dropped += 1
                continue
            methods = [m for m in item.get("methods") or [] if isinstance(m, str) and m]
            kept.append(
                MapNodeOut(
                    id=f"named_path:{at} {item['path']}",
                    kind="named_path",
                    label=reading.text(item["path"], 300),
                    method=", ".join(methods[:4]),
                    state="named",
                )
            )
        return kept, dropped

    hosts = named.get("hosts")
    for entry in hosts if isinstance(hosts, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("host"), str):
            continue
        if len(children) >= MAX_NAMED_HOSTS:
            left_out["named_hosts"] = left_out.get("named_hosts", 0) + 1
            continue
        host = entry["host"].lower()
        kept, dropped = paths_of(entry.get("paths"), host)
        ours = host in registered or host.split(":", 1)[0] in registered
        children.append(
            MapNodeOut(
                id=f"named_host:{host}",
                kind="named_host",
                label=host,
                detail="A target of this project" if ours else "",
                state="named",
                children=kept,
                children_left_out=dropped,
            )
        )
    kept, dropped = paths_of(named.get("relative"), "")
    if kept:
        children.append(
            MapNodeOut(
                id="named_host:",
                kind="named_host",
                label="Paths with no host",
                state="named",
                children=kept,
                children_left_out=dropped,
            )
        )

    own = [_finding_out(f) for f in findings]
    if len(own) > MAX_FINDINGS_A_NODE:
        left_out["findings"] = len(own) - MAX_FINDINGS_A_NODE
    said = ""
    if build is not None:
        said = " · ".join(
            part
            for part in (
                " ".join(p for p in (build.app_label, build.version_name) if p),
                _PLATFORM.get(build.platform, build.platform),
            )
            if part
        )
    root = MapNodeOut(
        id=f"app:{target.hostname}",
        kind="app",
        label=target.hostname,
        detail=said,
        state="finding" if own else "named",
        counts=MapCountsOut(findings=len(own)),
        findings=own[:MAX_FINDINGS_A_NODE],
        children=children,
    )
    return MapOut(
        target_id=target.id,
        target_type=target.type.value,
        basis=MapBasisOut(
            kind="build" if build is not None else "none",
            build_id=build.id if build is not None else None,
            as_of=build.created_at if build is not None else None,
        ),
        root=root,
        left_out=left_out,
    )


# ── the map ──────────────────────────────────────────────────────────────────


def target_map(db: Session, target: Target) -> MapOut:
    """The map of ``target``. The caller has checked that its reader may see
    the target."""
    findings = _findings(db, target)
    if target.type == TargetType.MOBILE_APP:
        return _app_map(db, target, findings)

    basis, scans = _basis(db, target)
    left_out: dict[str, int] = {}
    hosts = _network_branch(db, target, scans, findings, left_out)

    if target.type == TargetType.NETWORK_RANGE:
        # The hosts are the range's own: the finding that lists them is its.
        own = [
            _finding_out(f) for f in findings if f.param == "hosts" or f.test_class not in _NETWORK
        ]
        counts = _total(hosts, len(own))
        root = MapNodeOut(
            id=f"range:{target.base_url}",
            kind="range",
            label=target.base_url,
            detail=f"{len(hosts)} host{'' if len(hosts) == 1 else 's'} answered",
            state="finding" if any(h.state == "finding" for h in hosts) else "listed",
            counts=counts,
            findings=own[:MAX_FINDINGS_A_NODE],
            children=hosts,
            children_left_out=left_out.get("hosts", 0),
        )
        return MapOut(
            target_id=target.id,
            target_type=target.type.value,
            basis=basis,
            root=root,
            left_out=left_out,
        )

    children, of_origin, reasons = _web_nodes(db, target, scans, findings, left_out)
    children += hosts
    counts = _total(children, len(of_origin))
    found = counts.findings > 0 or any(c.state == "finding" for c in children)
    at = reading.origin(target.base_url)
    root = MapNodeOut(
        id=f"origin:{target.base_url}",
        kind="origin",
        label=target.base_url,
        detail=target.label,
        state=_state_of(counts, found),
        counts=counts,
        port=at[2] if at is not None and at[2] else None,
        findings=of_origin,
        children=children,
        children_left_out=left_out.get("nodes", 0),
    )
    return MapOut(
        target_id=target.id,
        target_type=target.type.value,
        basis=basis,
        root=root,
        why_not=dict(sorted(reasons.items(), key=lambda kv: -kv[1])),
        left_out=left_out,
    )
