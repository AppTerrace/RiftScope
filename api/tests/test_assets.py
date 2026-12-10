"""Assets and the map (app/assets): what a project's runs have found, read
together, and a target as a tree with the ledger's word on every place.

The fixtures are stored the way a run stores them: places and a ledger
through ``Places.document`` and ``Ledger.document``, facts through
``facts.store``, a recording through ``seen_api.document``, a host's
inventory through ``netscan.findings_for``. Two tests at the end run a real
scan and read what it kept.
"""

# ruff: noqa: F811 — the fixtures of the network and places tests are used by name.

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import event

from app import assets
from app.assets import reading
from app.assets.snapshot import FUNCTIONS, HOSTS, PORTS
from app.enums import (
    CatalogFunctionStatus,
    Confidence,
    FindingStatus,
    ProjectStatus,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    Severity,
    SpecFormat,
    TargetStatus,
    TargetType,
    VerificationMethod,
    VerificationStatus,
)
from app.models import (
    ApkAnalysis,
    CatalogFunction,
    Finding,
    Organization,
    Pentest,
    Project,
    Scan,
    ScanRequest,
    SpecDocument,
    Target,
    User,
)
from app.rbac import Role
from app.scanning import facts, followups, ledger, netscan, places, runner, seen_api
from app.scanning import settings as scan_settings
from app.scanning.planner import build_plan

from .test_netscan import (  # noqa: F401
    SSH_BANNER,
    _finish,
    _ready_target,
    services,
)
from .test_places import reading_server  # noqa: F401
from .test_scan_engine import _approved_scan
from .test_scans import _ready_scannable_target

BASE = "https://shop.example.test"
T0 = datetime(2026, 11, 2, 9, 0, tzinfo=UTC)


# ── fixtures, stored as a run stores them ────────────────────────────────────


def _target(
    db, project: Project, *, type=TargetType.WEB_APP, base_url=BASE, hostname=None, label=""
) -> Target:
    creator = db.query(User).first()
    target = Target(
        project_id=project.id,
        type=type,
        label=label,
        base_url=base_url,
        hostname=hostname or reading.origin(base_url)[1],  # type: ignore[index]
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
    )
    db.add(target)
    db.commit()
    return target


def _scan(db, target: Target, *, day: int = 0, **over) -> Scan:
    creator = db.query(User).first()
    at = T0 + timedelta(days=day)
    fields = {
        "project_id": target.project_id,
        "target_id": target.id,
        "requested_by": creator.id,
        "status": ScanStatus.COMPLETED,
        "profile": ScanProfile.FULL,
        "intensity": ScanIntensity.ACTIVE,
        "test_classes": [],
        "plan": {},
        "engines": {},
        "created_at": at,
        "started_at": at,
        "finished_at": at + timedelta(minutes=10),
    }
    scan = Scan(**{**fields, **over})
    db.add(scan)
    db.commit()
    return scan


def _finding(db, target: Target, scan: Scan | None = None, **over) -> Finding:
    fields = {
        "project_id": target.project_id,
        "target_id": target.id,
        "fingerprint": hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
        "title": "Finding",
        "severity": Severity.MEDIUM,
        "confidence": Confidence.MEDIUM,
        "cwe": "CWE-79",
        "endpoint": "/",
        "param": "",
        "engine": "baseline",
        "status": FindingStatus.OPEN,
        "test_class": "input_reflection",
        "created_at": scan.started_at if scan else T0,
        "last_seen_at": scan.started_at if scan else T0,
        "first_scan_id": scan.id if scan else None,
        "last_scan_id": scan.id if scan else None,
    }
    f = Finding(**{**fields, **over})
    db.add(f)
    db.commit()
    return f


def _network_findings(db, target: Target, scan: Scan, host: str, ports: list[netscan.OpenPort]):
    """A host's findings as the services check files them."""
    made = []
    for raw in netscan.findings_for(host, ports, asked=len(ports)):
        made.append(
            _finding(
                db,
                target,
                scan,
                title=raw.title,
                severity=raw.severity,
                cwe=raw.cwe,
                endpoint=raw.endpoint,
                param=raw.param,
                evidence=raw.evidence,
                test_class="network_services",
            )
        )
    return made


def _kept(*found: list[places.Place]) -> places.Places:
    kept = places.Places()
    for some in found:
        kept.extend(some)
    return kept


def _calls(*calls: tuple[str, str]) -> dict:
    seen = seen_api.Seen(lambda url: True)
    for method, url in calls:
        seen.add(method, url)
    doc = seen_api.document(seen, masked=lambda text: text)
    assert doc is not None
    return doc


def _by_key(out: assets.AssetsOut) -> dict[str, assets.AssetOut]:
    return {row.key: row for row in out.assets}


def _walk(node: assets.MapNodeOut):
    yield node
    for child in node.children:
        yield from _walk(child)


def _node(root: assets.MapNodeOut, node_id: str) -> assets.MapNodeOut:
    found = next((n for n in _walk(root) if n.id == node_id), None)
    assert found is not None, sorted(n.id for n in _walk(root))
    return found


# ── the stored shapes are read as they are written ───────────────────────────


def test_a_hosts_inventory_is_read_back_as_netscan_writes_it() -> None:
    said = netscan.read(type("P", (), {"port": 2222, "banner": SSH_BANNER})())
    by_port = netscan.read(type("P", (), {"port": 6379, "banner": b""})())
    unknown = netscan.read(type("P", (), {"port": 40123, "banner": b""})())
    inventory = next(iter(netscan.findings_for("10.0.0.5", [said, by_port, unknown], asked=3)))
    assert inventory.param == "tcp/open-ports"
    read = {line.port: line for line in reading.open_ports(inventory.evidence)}
    assert set(read) == {2222, 6379, 40123}
    assert (read[2222].service, read[2222].known) == ("SSH", True)
    # Named by where it listens: said as an assumption.
    assert read[6379].known is False and read[6379].service == by_port.service
    assert read[40123].service == "unknown service"
    # What the service said is the target's own text: it is not what is read.
    assert all("OpenSSH" not in line.service for line in read.values())
    assert reading.open_ports("not a port line\n70000/tcp  nothing") == []
    assert reading.open_ports(None) == []


def test_addresses_and_paths_are_folded_one_way() -> None:
    assert reading.folded("/orders/17") == reading.folded("/orders/{orderId}") == "/orders/{n}"
    assert reading.folded("") == "/"
    assert reading.origin("https://Shop.Example.test/x") == ("https", "shop.example.test", 443)
    assert reading.origin("http://localhost:8080") == ("http", "localhost", 8080)
    assert reading.origin("10.0.0.0/24") is None
    assert reading.same_origin(f"{BASE}/a?b=1", BASE)
    assert not reading.same_origin("https://elsewhere.example/a", BASE)
    assert reading.base_path("https://api.example.test/v2/") == "/v2"
    assert reading.tcp_address("tcp://10.0.0.5:22") == ("10.0.0.5", 22)
    assert reading.tcp_address("tcp://[::1]:8080") == ("::1", 8080)
    assert reading.tcp_address("https://10.0.0.5:22") is None
    assert reading.port_key("10.0.0.5", 22) == "port:10.0.0.5:22/tcp"
    net = reading.network_of("10.0.0.0/24")
    assert net is not None and reading.in_network("10.0.0.9", net)
    assert not reading.in_network("shop.example.test", net)


def test_documents_of_another_shape_read_as_nothing() -> None:
    assert list(reading.pages(None)) == list(reading.pages({"pages": "no"})) == []
    assert list(reading.pages({"pages": [7, {"url": "", "path": "/"}]})) == []
    assert list(reading.calls({"log": {"entries": [{"request": {"method": 1}}, None]}})) == []
    assert reading.place_shapes([1, 2]) == []
    doc = _calls(("get", f"{BASE}/api/orders/17?expand=lines"))
    assert list(reading.calls(doc)) == [("GET", f"{BASE}/api/orders/17?expand=")]


# ── a project's assets ───────────────────────────────────────────────────────


def test_a_project_with_no_target_has_no_assets(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    out = assets.project_assets(db, project.id)
    assert out.assets == [] and out.total == 0 and out.left_out == 0


def test_a_target_nothing_has_run_against_is_a_row_with_no_dates(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, label="Shop")
    (row,) = assets.project_assets(db, project.id).assets
    assert (row.kind, row.scope, row.source) == ("application", "registered", "target")
    assert (row.name, row.detail, row.host, row.port) == (BASE, "Shop", "shop.example.test", 443)
    assert row.target_id == target.id and row.target_name == "Shop"
    assert row.first_seen is None and row.last_seen is None
    assert row.technology == [] and row.open_findings == {}


def test_what_a_projects_runs_found_is_one_list(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    shop = _target(db, project, label="Shop")
    api = _target(db, project, type=TargetType.API, base_url="https://api.example.test/v2")
    first, second = _scan(db, shop, day=0), _scan(db, shop, day=7)

    # What the facts name, and where the shop keeps its pictures.
    facts.store(
        db,
        shop.id,
        first.id,
        [
            {"kind": "technology", "value": "server: nginx", "place": "", "by": "response header"},
            {"kind": "database", "value": "MySQL", "place": "GET /shop (cookie currency)"},
            {"kind": "storage", "value": "Amazon S3: shop-img.s3.amazonaws.com", "place": "/"},
            {"kind": "credential", "value": "aws_access_key", "place": "/static/app.js"},
        ],
    )
    facts.store(db, shop.id, second.id, [{"kind": "technology", "value": "server: nginx"}])
    db.commit()

    # A port scan around the shop: its own port, and two nobody registered.
    web = netscan.read(type("P", (), {"port": 443, "banner": b""})())
    ssh = netscan.read(type("P", (), {"port": 22, "banner": SSH_BANNER})())
    redis = netscan.read(type("P", (), {"port": 6379, "banner": b""})())
    made = _network_findings(db, shop, first, "shop.example.test", [web, ssh, redis])
    exposed = next(f for f in made if f.param.startswith("tcp/6379:"))
    assert exposed.severity != Severity.INFO
    for f in made:  # the second scan saw them again
        f.last_scan_id, f.last_seen_at = second.id, second.started_at
    _finding(db, shop, second, severity=Severity.HIGH, endpoint="/search", param="q")
    _finding(db, shop, second, severity=Severity.HIGH, status=FindingStatus.CLOSED)
    db.commit()

    rows = _by_key(assets.project_assets(db, project.id))
    row = rows[f"target:{shop.id}"]
    assert row.first_seen is not None and row.last_seen is not None
    assert (row.first_seen.kind, row.first_seen.id) == ("scan", first.id)
    assert (row.last_seen.id, row.last_seen.at) == (second.id, second.started_at)
    # A credential's kind is not a technology; a closed finding is not open.
    assert row.technology == ["MySQL", "server: nginx"]
    # Every open finding of the target counts on its own row, those a port
    # scan filed among them.
    assert sum(row.open_findings.values()) == len(made) + 1
    assert row.open_findings[Severity.HIGH] >= 1
    assert rows[f"target:{api.id}"].kind == "api" and rows[f"target:{api.id}"].port == 443

    # The host the application runs on, and the port it is served on, are
    # inside a registered target; the other two ports are only seen.
    host = rows["host:shop.example.test"]
    assert (host.kind, host.scope, host.source) == ("host", "within_target", "port_scan")
    assert host.target_id == shop.id and sum(host.open_findings.values()) == len(made)
    served = rows["port:shop.example.test:443/tcp"]
    assert (served.scope, served.target_id, served.port) == ("within_target", shop.id, 443)
    ssh_row = rows["port:shop.example.test:22/tcp"]
    assert (ssh_row.kind, ssh_row.scope, ssh_row.detail) == ("service", "seen", "SSH")
    assert ssh_row.name == "shop.example.test:22/tcp" and ssh_row.open_findings == {}
    assert ssh_row.first_seen.id == first.id and ssh_row.last_seen.id == second.id
    redis_row = rows["port:shop.example.test:6379/tcp"]
    assert redis_row.scope == "seen" and redis_row.detail.endswith("(by its port)")
    assert redis_row.open_findings == {exposed.severity: 1}

    bucket = rows["storage:shop-img.s3.amazonaws.com"]
    assert (bucket.kind, bucket.scope, bucket.detail) == ("storage", "seen", "Amazon S3")
    assert bucket.target_id == shop.id and bucket.first_seen.id == first.id

    out = assets.project_assets(db, project.id)
    assert out.total == len(out.assets) == 7 and out.left_out == 0
    assert out.by_kind == {"application": 1, "api": 1, "host": 1, "service": 3, "storage": 1}
    assert out.by_scope == {"registered": 2, "within_target": 2, "seen": 3}
    # The registered first, then what is inside one, then what was only seen.
    assert [r.scope for r in out.assets] == sorted(
        (r.scope for r in out.assets), key=["registered", "within_target", "seen"].index
    )
    # No evidence, and nothing a service said, is in the answer.
    assert "OpenSSH" not in out.model_dump_json()


def test_a_port_with_a_finding_of_its_own_names_its_technology(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    host = _target(db, project, type=TargetType.HOST, base_url="http://files.example.test:8080")
    scan = _scan(db, host)
    _finding(
        db,
        host,
        scan,
        test_class="network_services",
        endpoint="files.example.test:22/tcp",
        param="tcp/22:banner:openssh",
        severity=Severity.HIGH,
    )
    rows = _by_key(assets.project_assets(db, project.id))
    # A host target a port scan was run around is one row, not two.
    assert "host:files.example.test" not in rows
    assert rows[f"target:{host.id}"].kind == "host"
    service = rows["port:files.example.test:22/tcp"]
    assert service.technology == ["openssh"] and service.open_findings == {Severity.HIGH: 1}
    # Every port of a host that is itself a target is inside that target.
    assert service.scope == "within_target" and service.target_id == host.id


def test_the_hosts_of_a_range_are_inside_it(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    net = _target(
        db,
        project,
        type=TargetType.NETWORK_RANGE,
        base_url="10.20.30.0/29",
        hostname="10.20.30.0/29",
    )
    hosts = {"hosts": ["10.20.30.1", "10.20.30.2"]}
    first = _scan(db, net, day=0, engines={"host_discovery": hosts, "network_services": hosts})
    later = {"hosts": ["10.20.30.2", "10.20.30.5"]}
    second = _scan(db, net, day=3, engines={"host_discovery": later, "network_services": later})
    _network_findings(
        db, net, second, "10.20.30.5", [netscan.read(type("P", (), {"port": 23, "banner": b""})())]
    )
    out = assets.project_assets(db, project.id)
    rows = _by_key(out)
    assert rows[f"target:{net.id}"].kind == "network_range"
    assert rows[f"target:{net.id}"].name == "10.20.30.0/29" and rows[f"target:{net.id}"].host == ""
    assert {k for k in rows if k.startswith("host:")} == {
        "host:10.20.30.1",
        "host:10.20.30.2",
        "host:10.20.30.5",
    }
    one, two, five = (rows[f"host:10.20.30.{n}"] for n in (1, 2, 5))
    assert {r.scope for r in (one, two, five)} == {"within_target"}
    assert (one.source, one.target_id) == ("discovery", net.id)
    # Seen by the first scan only; by both; by the second only.
    assert (one.first_seen.id, one.last_seen.id) == (first.id, first.id)
    assert (two.first_seen.id, two.last_seen.id) == (first.id, second.id)
    assert five.first_seen.id == second.id
    telnet = rows["port:10.20.30.5:23/tcp"]
    assert telnet.scope == "within_target" and telnet.open_findings


def test_what_an_app_names_is_seen_and_not_in_scope(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    shop = _target(db, project, label="Shop")
    app = _target(
        db,
        project,
        type=TargetType.MOBILE_APP,
        base_url="android://com.example.shop",
        hostname="com.example.shop",
    )
    uploader = db.query(User).first()

    def build(day: int, hosts: list[str], version: str) -> ApkAnalysis:
        row = ApkAnalysis(
            project_id=project.id,
            target_id=app.id,
            filename="shop.apk",
            sha256="0" * 64,
            package="com.example.shop",
            app_label="Shop",
            version_name=version,
            uploaded_by=uploader.id,
            created_at=T0 + timedelta(days=day),
            endpoints={
                "hosts": [
                    {
                        "host": h,
                        "schemes": ["https"],
                        "target_id": None,
                        "paths": [{"path": "/v1/x"}],
                    }
                    for h in hosts
                ]
            },
        )
        db.add(row)
        db.commit()
        return row

    old = build(0, ["shop.example.test", "tracker.thirdparty.example"], "1.0")
    new = build(5, ["shop.example.test", "cdn.thirdparty.example:8443"], "1.1")
    rows = _by_key(assets.project_assets(db, project.id))
    row = rows[f"target:{app.id}"]
    assert (row.kind, row.name, row.detail) == (
        "mobile_app",
        "com.example.shop",
        "Shop 1.1 · Android",
    )
    assert (row.first_seen.kind, row.first_seen.id, row.last_seen.id) == ("build", old.id, new.id)
    tracker = rows["host:tracker.thirdparty.example"]
    assert (tracker.scope, tracker.source, tracker.target_id) == ("seen", "app", app.id)
    assert (tracker.first_seen.id, tracker.last_seen.id) == (old.id, old.id)
    assert rows["host:cdn.thirdparty.example:8443"].scope == "seen"
    # The app's own backend is a registered target's host.
    ours = rows["host:shop.example.test"]
    assert (ours.scope, ours.target_id, ours.last_seen.id) == ("within_target", shop.id, new.id)


def test_the_api_an_applications_pages_call_is_a_row(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    shop = _target(db, project)
    quiet = _target(db, project, base_url="https://quiet.example.test")
    _scan(db, quiet)
    _scan(db, shop, day=0, found_spec={"path": "/openapi.json", "text": "{}", "sha256": "x"})
    rendered = _scan(
        db,
        shop,
        day=2,
        seen_api=_calls(("GET", f"{BASE}/api/orders/17"), ("POST", f"{BASE}/api/orders")),
    )
    spec = SpecDocument(
        project_id=project.id,
        target_id=shop.id,
        filename="api.yaml",
        source_format=SpecFormat.OPENAPI,
        data=b"",
        uploaded_by=db.query(User).first().id,
    )
    db.add(spec)
    db.flush()
    db.add(
        CatalogFunction(
            spec_document_id=spec.id,
            project_id=project.id,
            target_id=shop.id,
            method="GET",
            path="/api/orders/{id}",
        )
    )
    db.commit()
    rows = _by_key(assets.project_assets(db, project.id))
    api = rows[f"api:{shop.id}"]
    assert (api.kind, api.scope, api.source, api.name) == ("api", "within_target", "browser", BASE)
    assert api.detail == "2 calls seen · described at /openapi.json · 1 function in the catalog"
    assert api.last_seen.id == rendered.id
    assert f"api:{quiet.id}" not in rows


def test_a_long_list_is_cut_and_says_by_how_much(db, make_project, monkeypatch) -> None:
    from app.assets import inventory

    project = make_project(status=ProjectStatus.ACTIVE)
    net = _target(
        db, project, type=TargetType.NETWORK_RANGE, base_url="10.9.0.0/24", hostname="10.9.0.0/24"
    )
    hosts = {"hosts": [f"10.9.0.{n}" for n in range(1, 21)]}
    _scan(db, net, engines={"host_discovery": hosts})
    monkeypatch.setattr(inventory, "MAX_ASSETS", 5)
    out = assets.project_assets(db, project.id)
    assert len(out.assets) == 5 and out.total == 21 and out.left_out == 16
    assert out.by_kind == {"network_range": 1, "host": 20}  # the counts are of all of them
    assert out.assets[0].kind == "network_range"  # the registered first


# ── a target's map ───────────────────────────────────────────────────────────


def _pentest(db, target: Target) -> Pentest:
    pentest = Pentest(project_id=target.project_id, target_id=target.id, status="open")
    db.add(pentest)
    db.commit()
    return pentest


def _mapped_shop(db, make_project) -> dict:
    """A shop two rounds of a pentest looked at."""
    project = make_project(status=ProjectStatus.ACTIVE)
    shop = _target(db, project, label="Shop")
    pentest = _pentest(db, shop)
    kept = _kept(
        places.of_address(f"{BASE}/list?sort=asc&page=2"),
        places.of_cookies(f"{BASE}/", "theme=dark"),
        places.of_path(f"{BASE}/orders/17"),
        places.of_json("POST", f"{BASE}/api/orders", {"note": "x"}),
    )
    sort = next(p for p in kept if p.name == "sort")
    page = next(p for p in kept if p.name == "page")
    theme = kept.of_kind(places.COOKIE)[0]
    segment = kept.of_kind(places.PATH)[0]
    note = kept.of_kind(places.JSON)[0]
    stored = kept.document()

    one, two = ledger.Ledger(), ledger.Ledger()
    one.say("input_reflection", sort, ledger.CLEAN)
    one.say("input_reflection", page, ledger.NOT_SENT, "beyond the bound")
    # A later, narrower round: it found something at one place, was cut
    # short at another, and did not come back to the first.
    two.say("input_reflection", sort, ledger.NOT_SENT, "beyond the bound")
    two.say("active_sql_injection", page, ledger.FINDING)
    two.say("input_reflection", theme, ledger.CUT_SHORT)
    two.say("injection_probes", note, ledger.NOT_SENT, "needs both keys")
    site = {
        "pages": [
            {"url": f"{BASE}/", "path": "/", "status": 200, "params": []},
            {"url": f"{BASE}/list?sort=asc", "path": "/list", "status": 200, "params": ["sort"]},
            {"url": f"{BASE}/orders/17", "path": "/orders/17", "status": 200, "params": []},
            {"url": f"{BASE}/orders/18", "path": "/orders/18", "status": 200, "params": []},
            {"url": f"{BASE}/gone", "path": "/gone", "status": 404, "params": []},
            {"url": "https://elsewhere.example/x", "path": "/x", "status": 200, "params": []},
        ]
    }
    first = _scan(
        db, shop, day=0, pentest_id=pentest.id, round=1,
        site_map=site, places=stored, ledger=one.document(kept),
    )  # fmt: skip
    second = _scan(
        db, shop, day=1, pentest_id=pentest.id, round=2,
        places=stored, ledger=two.document(kept),
        seen_api=_calls(("POST", f"{BASE}/api/orders"), ("GET", f"{BASE}/api/orders/17")),
    )  # fmt: skip
    return {
        "project": project,
        "shop": shop,
        "pentest": pentest,
        "first": first,
        "second": second,
        "segment": segment,
    }


def test_the_rounds_of_a_pentest_are_one_map(db, make_project) -> None:
    made = _mapped_shop(db, make_project)
    shop, first, second = made["shop"], made["first"], made["second"]
    sqli = _finding(
        db,
        shop,
        second,
        title="SQL injection",
        severity=Severity.HIGH,
        test_class="active_sql_injection",
        endpoint=f"{BASE}/list?page=2",
        param="page",
        evidence=followups.reached("page=2' -> error", "database: MySQL"),
    )
    header = _finding(db, shop, first, title="No CSP", test_class="security_headers", endpoint="/")
    exposed = _finding(db, shop, first, title="Exposed .git", endpoint="/.git/config")
    cert = _finding(db, shop, first, title="Certificate expires", endpoint="shop.example.test:443")
    _finding(db, shop, first, title="Closed", endpoint="/list", status=FindingStatus.CLOSED)

    out = assets.target_map(db, shop)
    assert out.basis.kind == "pentest" and out.basis.pentest_id == made["pentest"].id
    assert out.basis.scan_ids == [first.id, second.id] and out.basis.rounds == 2
    assert out.basis.has_ledger and out.basis.as_of == second.finished_at
    root = out.root
    assert (root.kind, root.label, root.detail, root.port) == ("origin", BASE, "Shop", 443)

    # Pages of one kind are one page; another origin's address is left out.
    assert [n.id for n in root.children] == [
        "page:GET /",
        "page:GET /gone",
        "page:GET /list",
        "page:GET /orders/{n}",
        "function:POST /api/orders",
        "function:GET /api/orders/{n}",
        "address:/.git/config",
    ]
    assert out.left_out == {"other_origin": 1}
    assert _node(root, "page:GET /gone").http_status == 404

    # Each place says how the rounds, read together, left it.
    state = {n.id: n.state for n in _walk(root) if n.kind == "place"}
    assert state == {
        "place:GET /list query sort": "clean",  # asked by round 1: not undone by round 2
        "place:GET /list query page": "finding",
        "place:GET / cookie theme": "cut_short",
        "place:GET /orders/{n} path path segment 2": "not_sent",  # no family fitted it
        "place:POST /api/orders json note": "not_sent",
    }
    note = _node(root, "place:POST /api/orders json note")
    assert (note.why, note.place_kind, note.changes_state) == ("needs both keys", "json", True)
    assert note.source == "browser" and note.detail == "a word"
    assert _node(root, "place:GET /orders/{n} path path segment 2").why == ledger.NO_FAMILY_FITS
    assert out.why_not == {
        "needs both keys": 1,
        ledger.NO_FAMILY_FITS: 1,
        ledger.NO_REQUEST: 1,
    }
    # The same reading of the rounds the pentest's own counts are made by.
    together = ledger.across((s.places, s.ledger) for s in (first, second))
    assert out.why_not == together["why_not"]
    assert (root.counts.tested, root.counts.untested) == (
        together["tested"],
        together["not_tested"],
    )

    # What holds places says how far a test got.
    listing = _node(root, "page:GET /list")
    assert listing.state == "finding" and listing.counts.model_dump() == {
        "places": 2, "tested": 2, "untested": 0, "unknown": 0, "findings": 1,
    }  # fmt: skip
    assert _node(root, "page:GET /orders/{n}").state == "untested"
    assert _node(root, "page:GET /gone").state == "no_places"
    assert _node(root, "function:POST /api/orders").seen_called
    assert root.counts.model_dump() == {
        "places": 5, "tested": 2, "untested": 3, "unknown": 0, "findings": 4,
    }  # fmt: skip
    assert root.state == "finding"

    # A finding hangs where it was found, with what led to it.
    (at_page,) = _node(root, "place:GET /list query page").findings
    assert (at_page.id, at_page.title, at_page.led_by) == (
        sqli.id,
        "SQL injection",
        "database: MySQL",
    )
    assert [f.id for f in _node(root, "page:GET /").findings] == [header.id]
    assert _node(root, "page:GET /").findings[0].led_by == ""
    git = _node(root, "address:/.git/config")
    assert [f.id for f in git.findings] == [exposed.id] and git.state == "finding"
    # One that names no address is the origin's own; a closed one is nowhere.
    assert [f.id for f in root.findings] == [cert.id]
    assert "Closed" not in out.model_dump_json()
    # No evidence beyond what led to a finding is in the answer.
    assert "page=2' -> error" not in out.model_dump_json()


def test_a_place_and_a_finding_hang_under_their_catalog_function(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    api = _target(db, project, type=TargetType.API, base_url="https://api.example.test/v2")
    spec = SpecDocument(
        project_id=project.id,
        target_id=api.id,
        filename="api.yaml",
        source_format=SpecFormat.OPENAPI,
        data=b"",
        uploaded_by=db.query(User).first().id,
    )
    db.add(spec)
    db.flush()
    approved = CatalogFunction(
        spec_document_id=spec.id, project_id=project.id, target_id=api.id,
        name="Read an order", method="GET", path="/orders/{orderId}",
        status=CatalogFunctionStatus.APPROVED,
    )  # fmt: skip
    pending = CatalogFunction(
        spec_document_id=spec.id, project_id=project.id, target_id=api.id,
        name="Make an order", method="POST", path="/orders",
    )  # fmt: skip
    db.add_all([approved, pending])
    db.commit()
    kept = _kept(
        [
            places.Place(
                "GET",
                "https://api.example.test/v2/orders/1",
                places.QUERY,
                "expand",
                source=places.FUNCTION,
                function_id=str(approved.id),
            )  # fmt: skip
        ]
    )
    held = ledger.Ledger()
    held.say("injection_probes", next(iter(kept)), ledger.WITH_PAGE)
    scan = _scan(
        db, api, places=kept.document(), ledger=held.document(kept),
        seen_api=_calls(("GET", "https://api.example.test/v2/orders/9")),
    )  # fmt: skip
    found = _finding(db, api, scan, title="Another's order", catalog_function_id=approved.id)

    out = assets.target_map(db, api)
    assert out.basis.kind == "scan" and out.basis.scan_ids == [scan.id] and out.basis.rounds == 0
    # The function's path is under the target's base path, and the call the
    # browser made is that function, not another node.
    assert [n.id for n in out.root.children] == [
        "function:POST /v2/orders",
        "function:GET /v2/orders/{n}",
    ]
    make, read = out.root.children
    assert (read.detail, read.catalog_status, read.seen_called) == (
        "Read an order",
        "approved",
        True,
    )
    assert read.catalog_function_id == approved.id
    assert [(p.label, p.state) for p in read.children] == [("expand", "with_page")]
    assert [f.id for f in read.findings] == [found.id] and read.state == "finding"
    assert (make.catalog_status, make.seen_called, make.state) == ("pending", False, "no_places")


def test_without_a_pentest_the_newest_completed_scan_is_read(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    shop = _target(db, project)
    kept = _kept(places.of_cookies(f"{BASE}/", "theme=dark"))
    stored = kept.document()
    older = _scan(db, shop, day=0, places=stored)  # made before the ledger
    out = assets.target_map(db, shop)
    assert out.basis.scan_ids == [older.id] and out.basis.has_ledger is False
    (place,) = [n for n in _walk(out.root) if n.kind == "place"]
    assert place.state == "unknown" and out.root.counts.unknown == 1
    assert out.root.children[0].state == "unknown"

    held = ledger.Ledger()
    held.say("input_reflection", next(iter(kept)), ledger.CLEAN)
    newer = _scan(db, shop, day=2, places=stored, ledger=held.document(kept))
    _scan(db, shop, day=3, status=ScanStatus.RUNNING, finished_at=None)  # not finished
    out = assets.target_map(db, shop)
    assert out.basis.scan_ids == [newer.id] and out.basis.has_ledger
    assert [n.state for n in _walk(out.root) if n.kind == "place"] == ["clean"]
    assert out.root.state == "clean"

    # A pentest with a finished round is read in place of a later scan.
    pentest = _pentest(db, shop)
    round_one = _scan(db, shop, day=1, pentest_id=pentest.id, round=1, places=stored)
    out = assets.target_map(db, shop)
    assert (out.basis.kind, out.basis.scan_ids) == ("pentest", [round_one.id])


def test_a_target_with_no_scan_has_an_origin_and_nothing_under_it(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    shop = _target(db, project)
    _scan(db, shop, status=ScanStatus.AWAITING_APPROVAL, started_at=None, finished_at=None)
    out = assets.target_map(db, shop)
    assert out.basis.kind == "none" and out.basis.scan_ids == [] and out.basis.as_of is None
    assert (out.root.kind, out.root.children, out.root.state) == ("origin", [], "no_places")
    assert out.why_not == {} and out.left_out == {}


def test_a_ranges_map_is_its_hosts_and_their_services(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    net = _target(
        db,
        project,
        type=TargetType.NETWORK_RANGE,
        base_url="10.20.30.0/29",
        hostname="10.20.30.0/29",
    )
    live = {"hosts": ["10.20.30.2", "10.20.30.10", "10.20.30.1"]}
    scan = _scan(db, net, engines={"host_discovery": live, "network_services": live})
    listed = _finding(
        db, net, scan, title="3 host(s) answer in 10.20.30.0/29", severity=Severity.INFO,
        test_class="host_discovery", endpoint="10.20.30.0/29", param="hosts",
    )  # fmt: skip
    ssh = netscan.read(type("P", (), {"port": 22, "banner": SSH_BANNER})())
    telnet = netscan.read(type("P", (), {"port": 23, "banner": b""})())
    _network_findings(db, net, scan, "10.20.30.2", [ssh, telnet])

    out = assets.target_map(db, net)
    root = out.root
    assert (root.kind, root.label, root.detail) == ("range", "10.20.30.0/29", "3 hosts answered")
    assert out.basis.kind == "scan" and [f.id for f in root.findings] == [listed.id]
    # By address, not by spelling.
    assert [h.label for h in root.children] == ["10.20.30.1", "10.20.30.2", "10.20.30.10"]
    quiet, busy, _ = root.children
    assert (quiet.state, quiet.detail, quiet.children) == ("listed", "0 open ports", [])
    assert [(s.label, s.detail, s.state) for s in busy.children] == [
        ("22/tcp", "SSH", "listed"),
        ("23/tcp", f"{telnet.service} (by its port)", "finding"),
    ]
    assert busy.state == "finding" and root.state == "finding"
    assert busy.children[1].findings[0].title.startswith(telnet.exposure.title)
    # Its inventory is the host's own finding: a listing, not a weakness.
    assert [f.param for f in busy.findings] == ["tcp/open-ports"]
    assert "OpenSSH" not in out.model_dump_json()


def test_a_mobile_apps_map_is_what_its_newest_build_names(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    _target(db, project, label="Shop")
    app = _target(
        db,
        project,
        type=TargetType.MOBILE_APP,
        base_url="ios://com.example.shop",
        hostname="com.example.shop",
    )
    assert assets.target_map(db, app).basis.kind == "none"  # nothing analysed yet
    uploader = db.query(User).first()
    build = ApkAnalysis(
        project_id=project.id,
        target_id=app.id,
        filename="shop.ipa",
        sha256="0" * 64,
        package="com.example.shop",
        platform="ios",
        app_label="Shop",
        version_name="2.0",
        uploaded_by=uploader.id,
        endpoints={
            "hosts": [
                {
                    "host": "shop.example.test",
                    "paths": [
                        {"path": "/api/orders", "methods": ["GET", "POST"]},
                        {"path": "/api/me"},
                    ],
                },
                {"host": "tracker.thirdparty.example", "paths": []},
            ],
            "relative": [{"path": "v1/login", "methods": ["POST"]}],
        },
    )
    db.add(build)
    db.commit()
    found = _finding(
        db, app, title="Cleartext traffic allowed", engine="apk", endpoint="Info.plist"
    )
    out = assets.target_map(db, app)
    assert (out.basis.kind, out.basis.build_id, out.basis.scan_ids) == ("build", build.id, [])
    root = out.root
    assert (root.kind, root.label, root.detail) == ("app", "com.example.shop", "Shop 2.0 · iOS")
    assert root.state == "finding" and [f.id for f in root.findings] == [found.id]
    ours, theirs, loose = root.children
    assert (ours.label, ours.detail, ours.state) == (
        "shop.example.test",
        "A target of this project",
        "named",
    )
    assert [(p.method, p.label) for p in ours.children] == [
        ("GET, POST", "/api/orders"),
        ("", "/api/me"),
    ]
    assert (theirs.label, theirs.detail, theirs.children) == ("tracker.thirdparty.example", "", [])
    assert loose.label == "Paths with no host" and loose.children[0].label == "v1/login"


def test_what_a_bound_leaves_out_is_counted(db, make_project, monkeypatch) -> None:
    from app.assets import tree

    made = _mapped_shop(db, make_project)
    monkeypatch.setattr(tree, "MAX_NODES", 3)
    monkeypatch.setattr(tree, "MAX_PLACES", 2)
    out = assets.target_map(db, made["shop"])
    assert len(out.root.children) == 3 and out.root.children_left_out == out.left_out["nodes"] > 0
    assert len([n for n in _walk(out.root) if n.kind == "place"]) <= 2
    assert out.left_out["places"] >= 3
    # Why places were not asked at is counted over all of them all the same.
    assert sum(out.why_not.values()) == 3


def test_the_services_of_a_map_are_bounded_as_a_whole(db, make_project, monkeypatch) -> None:
    from app.assets import tree

    project = make_project(status=ProjectStatus.ACTIVE)
    net = _target(
        db,
        project,
        type=TargetType.NETWORK_RANGE,
        base_url="10.20.30.0/29",
        hostname="10.20.30.0/29",
    )
    scan = _scan(db, net)
    open_ports = [netscan.read(type("P", (), {"port": p, "banner": b""})()) for p in (22, 80, 443)]
    for host in ("10.20.30.1", "10.20.30.2"):
        _network_findings(db, net, scan, host, open_ports)
    monkeypatch.setattr(tree, "MAX_SERVICES", 4)
    out = assets.target_map(db, net)
    one, two = out.root.children
    assert (len(one.children), one.children_left_out) == (3, 0)
    assert (len(two.children), two.children_left_out, two.detail) == (1, 2, "3 open ports")
    assert out.left_out == {"services": 2}


def _queries(db, read) -> int:
    seen = 0

    def count(*_args, **_kwargs) -> None:
        nonlocal seen
        seen += 1

    engine = db.get_bind()
    event.listen(engine, "before_cursor_execute", count)
    try:
        db.expire_all()
        read()
    finally:
        event.remove(engine, "before_cursor_execute", count)
    return seen


def test_what_is_stored_does_not_add_queries(db, make_project) -> None:
    """Both views are assembled on request, from a number of queries that
    does not grow with the targets, scans, findings or places there are."""
    project = make_project(status=ProjectStatus.ACTIVE)
    shop = _target(db, project)
    kept = _kept(places.of_address(f"{BASE}/list?sort=asc"))
    scan = _scan(db, shop, places=kept.document(), ledger=ledger.Ledger().document(kept))
    few = _queries(db, lambda: assets.project_assets(db, project.id))
    few_map = _queries(db, lambda: assets.target_map(db, shop))

    for n in range(6):
        other = _target(db, project, base_url=f"https://app{n}.example.test")
        for day in range(3):
            run = _scan(db, other, day=day, seen_api=_calls(("GET", f"{other.base_url}/api/x")))
            facts.store(db, other.id, run.id, [{"kind": "technology", "value": f"product {day}"}])
        _network_findings(
            db,
            other,
            run,
            other.hostname,
            [netscan.read(type("P", (), {"port": 22, "banner": b""})())],
        )
    for n in range(40):
        _finding(db, shop, scan, endpoint=f"/list?sort={n}", param="sort", title=f"Finding {n}")
    db.commit()
    assert _queries(db, lambda: assets.project_assets(db, project.id)) == few
    assert _queries(db, lambda: assets.target_map(db, shop)) == few_map
    assert few <= 12 and few_map <= 8


# ── a comparable snapshot of what one scan saw ───────────────────────────────


def _log(db, scan: Scan, *rows: tuple[str, str, bool, int | None]) -> None:
    for seq, (check, url, allowed, status) in enumerate(rows, start=1):
        db.add(
            ScanRequest(
                scan_id=scan.id,
                seq=seq,
                check=check,
                method="TCP",
                url=url,
                allowed=allowed,
                status=status,
                reasons=[],
            )  # fmt: skip
        )
    db.commit()


def test_a_scans_assets_are_what_that_scan_saw(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    net = _target(
        db,
        project,
        type=TargetType.NETWORK_RANGE,
        base_url="10.20.30.0/29",
        hostname="10.20.30.0/29",
    )
    ran = {"complete": True, "requests": 12}
    first = _scan(
        db, net, day=0,
        engines={
            "host_discovery": {**ran, "hosts": ["10.20.30.1"]},
            "network_services": {**ran, "hosts": ["10.20.30.1"]},
        },
    )  # fmt: skip
    _log(
        db,
        first,
        ("host_discovery", "tcp://10.20.30.1:443", True, 0),  # discovery's own question
        ("network_services", "tcp://10.20.30.1:22", True, 0),
        ("network_services", "tcp://10.20.30.1:23", True, None),  # closed
        ("network_services", "tcp://10.20.30.9:22", False, None),  # refused by the policy
    )
    second = _scan(
        db, net, day=7,
        engines={
            "host_discovery": {**ran, "hosts": ["10.20.30.1", "10.20.30.5"]},
            "network_services": {**ran, "hosts": ["10.20.30.1", "10.20.30.5"]},
        },
    )  # fmt: skip
    _log(
        db,
        second,
        ("network_services", "tcp://10.20.30.1:22", True, 0),
        ("network_services", "tcp://10.20.30.5:8080", True, 0),
    )
    before, after = assets.assets_as_of_scan(db, first), assets.assets_as_of_scan(db, second)
    assert before.scan_id == first.id and before.looked_for == {HOSTS, PORTS}
    assert before.hosts == {"host:10.20.30.1"}
    assert before.ports == {"port:10.20.30.1:22/tcp"} and before.functions == frozenset()
    assert before.keys == {"host:10.20.30.1", "port:10.20.30.1:22/tcp"}
    assert after.of(PORTS) == {"port:10.20.30.1:22/tcp", "port:10.20.30.5:8080/tcp"}
    assert assets.new_assets(after, before) == {
        "hosts": ["host:10.20.30.5"],
        "ports": ["port:10.20.30.5:8080/tcp"],
        "functions": [],
        "not_compared": ["functions"],
    }
    # Nothing is new the other way round, and a scan against itself.
    assert assets.new_assets(before, after)["ports"] == []
    assert assets.new_assets(after, after)["hosts"] == []


def test_the_calls_a_browser_saw_are_functions_by_their_folded_path(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    shop = _target(db, project)
    crawl = {"crawl": {"complete": True, "rendered": 4}}
    first = _scan(
        db, shop, day=0, engines=crawl,
        seen_api=_calls(("GET", f"{BASE}/api/orders/17"), ("GET", f"{BASE}/api/orders/18?x=1")),
    )  # fmt: skip
    second = _scan(
        db, shop, day=7, engines=crawl,
        seen_api=_calls(("GET", f"{BASE}/api/orders/99"), ("DELETE", f"{BASE}/api/orders/99")),
    )  # fmt: skip
    before, after = assets.assets_as_of_scan(db, first), assets.assets_as_of_scan(db, second)
    assert before.functions == {"function:GET /api/orders/{n}"} and before.looked_for == {FUNCTIONS}
    assert assets.new_assets(after, before) == {
        "hosts": [],
        "ports": [],
        "functions": ["function:DELETE /api/orders/{n}"],
        "not_compared": ["hosts", "ports"],
    }
    # A scan that rendered and saw no call looked, and saw none…
    quiet = assets.assets_as_of_scan(db, _scan(db, shop, day=8, engines=crawl))
    assert quiet.looked_for == {FUNCTIONS} and quiet.functions == frozenset()
    # …and one that did not render says nothing: nothing is "new" after it.
    blind = assets.assets_as_of_scan(
        db, _scan(db, shop, day=9, engines={"crawl": {"complete": True}})
    )
    assert blind.looked_for == frozenset()
    assert assets.new_assets(after, blind)["functions"] == []
    assert "functions" in assets.new_assets(after, blind)["not_compared"]


def test_a_check_that_never_came_to_its_turn_looked_for_nothing(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    host = _target(db, project, type=TargetType.HOST, base_url="http://files.example.test:8080")
    planned = _scan(db, host, engines={"network_services": {"complete": False, "requests": 0}})
    assert assets.assets_as_of_scan(db, planned).looked_for == frozenset()
    cut = _scan(db, host, engines={"network_services": {"complete": False, "requests": 3}})
    _log(db, cut, ("network_services", "tcp://files.example.test:22", True, 0))
    seen = assets.assets_as_of_scan(db, cut)
    assert seen.looked_for == {PORTS} and seen.ports == {"port:files.example.test:22/tcp"}
    assert seen.hosts == {"host:files.example.test"}


# ── the routes ───────────────────────────────────────────────────────────────


def test_who_may_read_scans_may_read_the_assets_and_the_map(
    client, db, make_project, make_user, login
) -> None:
    made = _mapped_shop(db, make_project)
    project, shop = made["project"], made["shop"]
    _finding(db, shop, made["first"], title="No CSP", endpoint="/")
    urls = (f"/api/projects/{project.id}/assets", f"/api/targets/{shop.id}/map")
    for url in urls:
        assert client.get(url).status_code == 401
    for role in (Role.ADMIN, Role.LEAD, Role.TESTER, Role.DEVELOPER):
        login(make_user(role, email=f"{role.value.lower()}@staff.test"))
        listed = client.get(urls[0])
        assert listed.status_code == 200, listed.text
        assert listed.json()["assets"][0]["key"] == f"target:{shop.id}"
        assert listed.json()["assets"][0]["open_findings"] == {"medium": 1}
        drawn = client.get(urls[1])
        assert drawn.status_code == 200, drawn.text
        assert drawn.json()["basis"]["kind"] == "pentest"
        assert drawn.json()["root"]["counts"]["places"] == 5
        # A field at its default is left out of a map: thousands of nodes.
        gone = next(n for n in drawn.json()["root"]["children"] if n["id"] == "page:GET /gone")
        assert gone == {
            "id": "page:GET /gone",
            "kind": "page",
            "label": "/gone",
            "method": "GET",
            "state": "no_places",
            "http_status": 404,
        }
        assert assets.MapOut.model_validate(drawn.json()) == assets.target_map(db, shop)
    assert client.get(f"/api/projects/{uuid.uuid4()}/assets").status_code == 404
    assert client.get(f"/api/targets/{uuid.uuid4()}/map").status_code == 404


def test_a_client_viewer_reads_neither(client, db, make_project, make_user, login, org) -> None:
    """A client viewer reads findings and reports, not scans or their
    coverage (``GET /scans``, ``/scans/{id}/ledger`` and ``/targets/{id}/
    facts`` refuse them): the assets and the map are no wider."""
    made = _mapped_shop(db, make_project)
    login(make_user(Role.CLIENT_VIEWER, email="v@client.test", organization_id=org.id))
    assert client.get(f"/api/scans/{made['first'].id}/ledger").status_code == 403
    assert client.get(f"/api/projects/{made['project'].id}/assets").status_code == 403
    assert client.get(f"/api/targets/{made['shop'].id}/map").status_code == 403


def test_a_user_pinned_to_a_client_reads_that_clients_only(
    client, db, make_project, make_user, login, org
) -> None:
    made = _mapped_shop(db, make_project)
    other = Organization(name="Other Corp", notes="")
    db.add(other)
    db.commit()
    theirs = Project(
        organization_id=other.id,
        name="Theirs",
        window_start=T0,
        window_end=T0 + timedelta(days=30),
        created_by=db.query(User).first().id,
    )
    db.add(theirs)
    db.commit()
    elsewhere = _target(db, theirs, base_url="https://elsewhere.example.test")

    login(make_user(Role.TESTER, email="pinned@client.test", organization_id=org.id))
    assert client.get(f"/api/projects/{made['project'].id}/assets").status_code == 200
    assert client.get(f"/api/targets/{made['shop'].id}/map").status_code == 200
    # Another client's project and target are not there for them.
    assert client.get(f"/api/projects/{theirs.id}/assets").status_code == 404
    assert client.get(f"/api/targets/{elsewhere.id}/map").status_code == 404
    client.post("/api/auth/logout")
    login(make_user(Role.DEVELOPER, email="dev@other.test", organization_id=other.id))
    assert client.get(f"/api/projects/{theirs.id}/assets").status_code == 200
    assert client.get(f"/api/projects/{made['project'].id}/assets").status_code == 404
    assert client.get(f"/api/targets/{made['shop'].id}/map").status_code == 404


def test_the_routes_answer_in_the_free_edition(
    client, db, make_project, make_user, login, community
) -> None:
    made = _mapped_shop(db, make_project)
    login(make_user(Role.TESTER, email="t@staff.test"))
    assert client.get(f"/api/projects/{made['project'].id}/assets").status_code == 200
    assert client.get(f"/api/targets/{made['shop'].id}/map").status_code == 200


def test_the_two_routes_only_read() -> None:
    """Neither changes anything: both are GET, and nothing else is offered
    under their paths."""
    from app.routers import assets as routes

    assert {(tuple(r.methods), r.path) for r in routes.router.routes} == {
        (("GET",), "/projects/{project_id}/assets"),
        (("GET",), "/targets/{target_id}/map"),
    }


# ── what a real run keeps ────────────────────────────────────────────────────


def test_the_map_of_a_scan_that_ran(db, make_project, make_user, login, reading_server) -> None:
    target = _ready_scannable_target(db, make_project, reading_server)
    plan = build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        target,
        settings=scan_settings.ScanSettings(rate_active=50, crawl_max_pages=10),
        crawl=True,
    )
    scan = _approved_scan(db, target, plan)
    runner.execute(db, scan, detach=False)
    assert scan.status == ScanStatus.COMPLETED, scan.error

    reader = login(make_user(Role.TESTER))
    out = reader.get(f"/api/targets/{target.id}/map").json()
    assert out["basis"] == {
        "kind": "scan",
        "scan_ids": [str(scan.id)],
        "as_of": out["basis"]["as_of"],
        "has_ledger": True,
    }
    root = assets.MapOut.model_validate(out).root
    held = reader.get(f"/api/scans/{scan.id}/ledger").json()
    # The map counts what the scan's own ledger counts.
    assert root.counts.places == held["places"] > 0
    assert root.counts.tested == held["tested"] and root.counts.untested == held["not_tested"]
    assert out.get("why_not", {}) == held["why_not"]
    pages = {n.label for n in root.children if n.kind == "page"}
    assert {"/", "/list", "/orders/{n}"} <= pages
    # The Referer header is written into the page: a finding at that place.
    referer = [n for n in _walk(root) if n.kind == "place" and n.label == "Referer"]
    assert referer and any(n.state == "finding" for n in referer)
    assert any(n.findings for n in referer) or root.counts.findings > 0
    assert "asc" not in str(out) and "light" not in str(out)  # no value is kept


def test_the_assets_of_a_port_scan_that_ran(
    client, make_user, login, make_project, db, vuln_server, services
) -> None:
    ssh, silent = services
    target = _ready_target(
        db,
        make_project,
        type=TargetType.WEB_APP,
        base_url=f"http://localhost:{vuln_server}",
        hostname="localhost",
    )
    login(make_user(Role.TESTER))
    r = client.post(
        f"/api/targets/{target.id}/scans",
        json={
            "intensity": "passive",
            "checks": ["security_headers"],
            "port_scan": True,
            "ports": f"{ssh.port},{silent.port},{vuln_server}",
            "rate_per_second": 50,
        },
    )
    assert r.status_code == 201, r.text
    done = _finish(client, r.json()["id"])
    assert done["status"] == "completed", done

    listed = client.get(f"/api/projects/{target.project_id}/assets").json()
    rows = {row["key"]: row for row in listed["assets"]}
    assert rows[f"target:{target.id}"]["last_seen"]["id"] == done["id"]
    assert rows["host:localhost"]["scope"] == "within_target"
    # The port the application is served on, and two no target is.
    assert rows[f"port:localhost:{vuln_server}/tcp"]["scope"] == "within_target"
    assert rows[f"port:localhost:{ssh.port}/tcp"]["scope"] == "seen"
    assert rows[f"port:localhost:{ssh.port}/tcp"]["detail"] == "SSH"
    assert rows[f"port:localhost:{silent.port}/tcp"]["first_seen"]["id"] == done["id"]
    assert "OpenSSH" not in str(listed)

    drawn = client.get(f"/api/targets/{target.id}/map").json()
    host = next(n for n in drawn["root"]["children"] if n["kind"] == "host")
    assert host["label"] == "localhost"
    assert {s["port"] for s in host["children"]} == {ssh.port, silent.port, vuln_server}

    seen = assets.assets_as_of_scan(db, db.get(Scan, uuid.UUID(done["id"])))
    assert seen.ports == {f"port:localhost:{p}/tcp" for p in (ssh.port, silent.port, vuln_server)}
    assert seen.hosts == {"host:localhost"} and PORTS in seen.looked_for
