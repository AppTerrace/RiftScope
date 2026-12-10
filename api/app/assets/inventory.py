"""A project's assets: one row per thing found.

What a project knows of is more than its list of targets. A port scan lists
the services around an application, a range's scan the hosts in it, a page
names the bucket its pictures live in, an app the backends it talks to. Here
they are one list, each row saying what it is, when a run first and last saw
it, and whether it is a registered target, inside one, or only seen.

Which stored field each row is read from is in the package's docstring
(app/assets/__init__.py). The whole list is built from a fixed number of
queries, however many targets, scans and findings the project has.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import cast, func, select
from sqlalchemy.dialects.postgresql import JSONPATH
from sqlalchemy.orm import Session

from app.assets import reading
from app.assets.shapes import AssetOut, AssetsOut, SeenByOut
from app.enums import OPEN_FINDING_STATUSES, Severity, TargetType, TestClass
from app.models import ApkAnalysis, CatalogFunction, Finding, Scan, Target, TargetFact
from app.scanning import facts, netscan

# The rows one answer carries. A range of a thousand hosts with a long port
# list can hold more services than a page should be sent; the counts say how
# many there are, and the rows kept are the registered and the in-scope first.
MAX_ASSETS = 5000
MAX_TECHNOLOGY = 8

_NETWORK = (TestClass.HOST_DISCOVERY.value, TestClass.NETWORK_SERVICES.value)
_KIND_OF_TARGET = {
    TargetType.WEB_APP: "application",
    TargetType.API: "api",
    TargetType.HOST: "host",
    TargetType.MOBILE_APP: "mobile_app",
    TargetType.NETWORK_RANGE: "network_range",
}
_SCOPE_ORDER = {"registered": 0, "within_target": 1, "seen": 2}
_KIND_ORDER = {
    k: i
    for i, k in enumerate(
        ("application", "api", "mobile_app", "network_range", "host", "service", "storage")
    )
}
_PLATFORM = {"android": "Android", "ios": "iOS"}


@dataclass
class _Seen:
    """When something was first and last seen, and by which run."""

    first_at: datetime | None = None
    first_by: tuple[str, uuid.UUID] | None = None
    last_at: datetime | None = None
    last_by: tuple[str, uuid.UUID] | None = None

    def note(self, kind: str, run_id: uuid.UUID | None, at: datetime | None) -> None:
        if run_id is None or at is None:
            return
        if self.first_at is None or at < self.first_at:
            self.first_at, self.first_by = at, (kind, run_id)
        if self.last_at is None or at > self.last_at:
            self.last_at, self.last_by = at, (kind, run_id)

    def take(self, other: _Seen) -> None:
        if other.first_by is not None:
            self.note(*other.first_by, other.first_at)
        if other.last_by is not None:
            self.note(*other.last_by, other.last_at)

    def first(self) -> SeenByOut | None:
        if self.first_by is None:
            return None
        return SeenByOut(kind=self.first_by[0], id=self.first_by[1], at=self.first_at)

    def last(self) -> SeenByOut | None:
        if self.last_by is None:
            return None
        return SeenByOut(kind=self.last_by[0], id=self.last_by[1], at=self.last_at)


@dataclass
class _Found:
    """A host or a service a run saw, as it is put together."""

    seen: _Seen = field(default_factory=_Seen)
    # The target whose run saw it first.
    by_target: uuid.UUID | None = None
    source: str = "port_scan"
    detail: str = ""
    technology: list[str] = field(default_factory=list)
    open: dict[Severity, int] = field(default_factory=dict)

    def count(self, severity: Severity) -> None:
        self.open[severity] = self.open.get(severity, 0) + 1


@dataclass(frozen=True)
class _Registered:
    """What the project's targets cover, for telling what is in scope."""

    # hostname → the target that is that host (a host target), and the
    # applications served there.
    hosts: dict[str, uuid.UUID]
    applications: dict[str, uuid.UUID]
    # (hostname, port) → the application served on it.
    ports: dict[tuple[str, int], uuid.UUID]
    ranges: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, uuid.UUID]]

    def range_of(self, host: str) -> uuid.UUID | None:
        return next((tid for net, tid in self.ranges if reading.in_network(host, net)), None)

    def covering_host(self, host: str) -> uuid.UUID | None:
        """The registered target a host is inside of, where there is one."""
        bare = host.split(":", 1)[0] if host.count(":") == 1 else host
        return (
            self.hosts.get(host)
            or self.hosts.get(bare)
            or self.applications.get(host)
            or self.applications.get(bare)
            or self.range_of(bare)
        )

    def covering_port(self, host: str, port: int) -> uuid.UUID | None:
        return self.ports.get((host, port)) or self.hosts.get(host) or self.range_of(host)


def _registered(targets: list[Any]) -> _Registered:
    hosts: dict[str, uuid.UUID] = {}
    applications: dict[str, uuid.UUID] = {}
    ports: dict[tuple[str, int], uuid.UUID] = {}
    ranges: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, uuid.UUID]] = []
    for t in targets:
        name = (t.hostname or "").lower()
        if t.type == TargetType.NETWORK_RANGE:
            network = reading.network_of(t.base_url)
            if network is not None:
                ranges.append((network, t.id))
        elif t.type == TargetType.HOST:
            hosts.setdefault(name, t.id)
        elif t.type in (TargetType.WEB_APP, TargetType.API):
            applications.setdefault(name, t.id)
        if t.type in (TargetType.WEB_APP, TargetType.API, TargetType.HOST):
            at = reading.origin(t.base_url)
            if at is not None and at[2]:
                ports.setdefault((at[1], at[2]), t.id)
    return _Registered(hosts, applications, ports, ranges)


def _target_name(t: Any) -> str:
    return t.label or t.hostname


def project_assets(db: Session, project_id: uuid.UUID) -> AssetsOut:
    """Everything the project's runs have found, the registered targets
    first. The caller has checked that its reader may see the project."""
    targets = list(
        db.execute(
            select(Target.id, Target.type, Target.label, Target.base_url, Target.hostname)
            .where(Target.project_id == project_id)
            .order_by(Target.created_at)
        ).all()
    )
    if not targets:
        return AssetsOut(assets=[], total=0)
    ids = [t.id for t in targets]
    by_id = {t.id: t for t in targets}
    names = {t.id: _target_name(t) for t in targets}
    covered = _registered(targets)

    # Open findings of each target, by severity.
    open_counts: dict[uuid.UUID, dict[Severity, int]] = {}
    for target_id, severity, n in db.execute(
        select(Finding.target_id, Finding.severity, func.count())
        .where(Finding.project_id == project_id, Finding.status.in_(OPEN_FINDING_STATUSES))
        .group_by(Finding.target_id, Finding.severity)
    ):
        open_counts.setdefault(target_id, {})[severity] = n

    # When each target was first and last looked at: its scans that ran, and
    # for a mobile app its analyses.
    seen: dict[uuid.UUID, _Seen] = {tid: _Seen() for tid in ids}
    for target_id, scan_id, started in db.execute(
        select(Scan.target_id, Scan.id, Scan.started_at).where(
            Scan.project_id == project_id, Scan.started_at.is_not(None)
        )
    ):
        if target_id in seen:
            seen[target_id].note("scan", scan_id, started)

    # What the facts name of each target, and where its files are kept.
    technology: dict[uuid.UUID, list[str]] = {}
    storage: dict[str, _Found] = {}
    for fact in db.scalars(
        select(TargetFact)
        .where(
            TargetFact.target_id.in_(ids),
            TargetFact.kind.in_((facts.TECHNOLOGY, facts.DATABASE, facts.STORAGE)),
        )
        .order_by(TargetFact.first_seen_at, TargetFact.kind, TargetFact.value)
    ):
        if fact.kind == facts.STORAGE:
            provider, _, address = fact.value.partition(": ")
            address = (address or provider).strip()
            held = storage.setdefault(address, _Found(source="page"))
            held.detail = held.detail or (provider if address != provider else "")
            held.by_target = held.by_target or fact.target_id
            held.seen.note("scan", fact.first_scan_id, fact.first_seen_at)
            held.seen.note("scan", fact.last_scan_id, fact.last_seen_at)
            continue
        known = technology.setdefault(fact.target_id, [])
        if fact.value not in known and len(known) < MAX_TECHNOLOGY:
            known.append(fact.value)

    hosts: dict[str, _Found] = {}
    services: dict[tuple[str, int], _Found] = {}

    # The hosts of a range that answered, scan by scan.
    range_ids = [t.id for t in targets if t.type == TargetType.NETWORK_RANGE]
    if range_ids:
        answered = func.coalesce(
            Scan.engines[(TestClass.HOST_DISCOVERY.value, "hosts")],
            Scan.engines[(TestClass.NETWORK_SERVICES.value, "hosts")],
        )
        for scan_id, target_id, started, live in db.execute(
            select(Scan.id, Scan.target_id, Scan.started_at, answered)
            .where(Scan.target_id.in_(range_ids), Scan.started_at.is_not(None))
            .order_by(Scan.started_at)
        ):
            for host in live if isinstance(live, list) else []:
                if not isinstance(host, str) or not host:
                    continue
                held = hosts.setdefault(host.lower(), _Found(source="discovery"))
                held.by_target = held.by_target or target_id
                held.seen.note("scan", scan_id, started)

    # The network findings: a host's inventory of open ports, and what was
    # filed about one port.
    for f in db.execute(
        select(
            Finding.target_id,
            Finding.endpoint,
            Finding.param,
            Finding.severity,
            Finding.status,
            Finding.evidence,
            Finding.first_scan_id,
            Finding.last_scan_id,
            Finding.created_at,
            Finding.last_seen_at,
        )
        .where(Finding.project_id == project_id, Finding.test_class.in_(_NETWORK))
        .order_by(Finding.created_at)
    ):
        if f.param == "hosts":
            continue  # the range's own list of hosts: read from the scans above
        host = netscan.host_of(f.endpoint).lower()
        if not host:
            continue
        is_open = f.status in OPEN_FINDING_STATUSES
        held = hosts.setdefault(host, _Found(source="port_scan"))
        held.by_target = held.by_target or f.target_id
        held.seen.note("scan", f.first_scan_id, f.created_at)
        held.seen.note("scan", f.last_scan_id, f.last_seen_at)
        if is_open:
            held.count(f.severity)
        if f.param == "tcp/open-ports":
            for line in reading.open_ports(f.evidence):
                service = services.setdefault((host, line.port), _Found())
                service.by_target = service.by_target or f.target_id
                service.detail = line.service if line.known else f"{line.service} (by its port)"
                # The inventory is one finding a scan rewrites: its dates are
                # the host's, and stand for a port that has none of its own.
                service.seen.note("scan", f.first_scan_id, f.created_at)
                service.seen.note("scan", f.last_scan_id, f.last_seen_at)
            continue
        port = netscan.port_of(f.param)
        if port is None:
            continue
        service = services.setdefault((host, port), _Found())
        service.by_target = service.by_target or f.target_id
        service.seen.note("scan", f.first_scan_id, f.created_at)
        service.seen.note("scan", f.last_scan_id, f.last_seen_at)
        if is_open:
            service.count(f.severity)
        _, _, product = f.param.partition(":banner:")
        if product and product not in service.technology:
            service.technology.append(product[:80])

    # A mobile app's analyses: when it was looked at, what it is, and the
    # hosts it names.
    app_detail: dict[uuid.UUID, str] = {}
    for build in db.execute(
        select(
            ApkAnalysis.id,
            ApkAnalysis.target_id,
            ApkAnalysis.created_at,
            ApkAnalysis.platform,
            ApkAnalysis.app_label,
            ApkAnalysis.version_name,
            func.jsonb_path_query_array(ApkAnalysis.endpoints, cast("$.hosts[*].host", JSONPATH)),
        )
        .where(ApkAnalysis.project_id == project_id)
        .order_by(ApkAnalysis.created_at)
    ):
        build_id, target_id, at, platform, label, version, named = build
        if target_id in seen:
            seen[target_id].note("build", build_id, at)
        said = " ".join(part for part in (label, version) if part)
        app_detail[target_id] = " · ".join(
            part for part in (said, _PLATFORM.get(platform, platform)) if part
        )
        for host in named if isinstance(named, list) else []:
            if not isinstance(host, str) or not host:
                continue
            held = hosts.setdefault(host.lower(), _Found(source="app"))
            held.by_target = held.by_target or target_id
            held.seen.note("build", build_id, at)

    # The API an application's own pages call: what the newest scan that
    # watched a browser saw, a description the target served, and how many
    # functions its catalog holds.
    apis: dict[uuid.UUID, _Found] = {}
    calls_seen: dict[uuid.UUID, int] = {}
    described: dict[uuid.UUID, str] = {}
    for scan_id, target_id, started, n_calls, spec_path in db.execute(
        select(
            Scan.id,
            Scan.target_id,
            Scan.started_at,
            func.jsonb_array_length(Scan.seen_api[("log", "entries")]),
            Scan.found_spec["path"].astext,
        )
        .where(
            Scan.project_id == project_id,
            Scan.started_at.is_not(None),
            (Scan.seen_api.is_not(None)) | (Scan.found_spec.is_not(None)),
        )
        .order_by(Scan.started_at)
    ):
        t = by_id.get(target_id)
        if t is None or t.type != TargetType.WEB_APP:
            continue  # an API target is its own row
        held = apis.setdefault(target_id, _Found(source="browser"))
        held.seen.note("scan", scan_id, started)
        if n_calls:
            calls_seen[target_id] = int(n_calls)
        if spec_path:
            described[target_id] = str(spec_path)[:200]
    in_catalog: dict[uuid.UUID, int] = {
        target_id: n
        for target_id, n in db.execute(
            select(CatalogFunction.target_id, func.count())
            .where(CatalogFunction.project_id == project_id)
            .group_by(CatalogFunction.target_id)
        )
    }

    rows: list[AssetOut] = []
    for t in targets:
        kind = _KIND_OF_TARGET.get(t.type, "application")
        host = (t.hostname or "").lower()
        at = reading.origin(t.base_url) if kind in ("application", "api", "host") else None
        merged = hosts.pop(host, None) if kind == "host" else None
        stamp = seen[t.id]
        if merged is not None:
            # A host target a port scan was run around: one row, not two.
            stamp.take(merged.seen)
        rows.append(
            AssetOut(
                key=f"target:{t.id}",
                kind=kind,
                name=t.hostname if kind in ("host", "mobile_app") else t.base_url,
                detail=app_detail.get(t.id, "") if kind == "mobile_app" else t.label,
                host="" if kind in ("mobile_app", "network_range") else host,
                port=at[2] if at is not None and at[2] else None,
                scope="registered",
                source="target",
                target_id=t.id,
                target_name=names[t.id],
                first_seen=stamp.first(),
                last_seen=stamp.last(),
                technology=technology.get(t.id, []),
                open_findings=open_counts.get(t.id, {}),
            )
        )

    for target_id, held in apis.items():
        t = by_id[target_id]
        parts = []
        if calls_seen.get(target_id):
            n = calls_seen[target_id]
            parts.append(f"{n} call{'' if n == 1 else 's'} seen")
        if described.get(target_id):
            parts.append(f"described at {described[target_id]}")
        if in_catalog.get(target_id):
            n = in_catalog[target_id]
            parts.append(f"{n} function{'' if n == 1 else 's'} in the catalog")
        if not parts:
            continue
        at = reading.origin(t.base_url)
        rows.append(
            AssetOut(
                key=f"api:{t.id}",
                kind="api",
                name=t.base_url,
                detail=" · ".join(parts),
                host=(t.hostname or "").lower(),
                port=at[2] if at is not None and at[2] else None,
                scope="within_target",
                source="browser",
                target_id=t.id,
                target_name=names[t.id],
                first_seen=held.seen.first(),
                last_seen=held.seen.last(),
            )
        )

    for host, held in hosts.items():
        inside = covered.covering_host(host)
        owner = inside or held.by_target
        if owner is None:
            continue
        rows.append(
            AssetOut(
                key=reading.host_key(host),
                kind="host",
                name=host,
                detail="Named by an app" if held.source == "app" else "",
                host=host,
                scope="within_target" if inside is not None else "seen",
                source=held.source,
                target_id=owner,
                target_name=names.get(owner, ""),
                first_seen=held.seen.first(),
                last_seen=held.seen.last(),
                open_findings=held.open,
            )
        )

    for (host, port), held in services.items():
        inside = covered.covering_port(host, port)
        owner = inside or held.by_target
        if owner is None:
            continue
        rows.append(
            AssetOut(
                key=reading.port_key(host, port),
                kind="service",
                name=netscan.endpoint(host, port),
                detail=held.detail,
                host=host,
                port=port,
                scope="within_target" if inside is not None else "seen",
                source="port_scan",
                target_id=owner,
                target_name=names.get(owner, ""),
                first_seen=held.seen.first(),
                last_seen=held.seen.last(),
                technology=held.technology[:MAX_TECHNOLOGY],
                open_findings=held.open,
            )
        )

    for address, held in storage.items():
        if held.by_target is None:
            continue
        rows.append(
            AssetOut(
                key=f"storage:{address}",
                kind="storage",
                name=address,
                detail=held.detail,
                # Another party's server: named by the target's pages, never
                # a target of this project by being named.
                scope="seen",
                source="page",
                target_id=held.by_target,
                target_name=names.get(held.by_target, ""),
                first_seen=held.seen.first(),
                last_seen=held.seen.last(),
            )
        )

    rows.sort(
        key=lambda r: (_SCOPE_ORDER[r.scope], _KIND_ORDER[r.kind], r.host, r.port or 0, r.name)
    )
    by_kind: dict[str, int] = {}
    by_scope: dict[str, int] = {}
    for row in rows:
        by_kind[row.kind] = by_kind.get(row.kind, 0) + 1
        by_scope[row.scope] = by_scope.get(row.scope, 0) + 1
    return AssetsOut(
        assets=rows[:MAX_ASSETS],
        total=len(rows),
        by_kind=by_kind,
        by_scope=by_scope,
        left_out=max(0, len(rows) - MAX_ASSETS),
    )
