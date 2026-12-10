"""Something new appeared: what a completed scan saw that the target's
earlier scans had not, kept with its change summary and told to the channels.

Every scan here is stored as a run stores it; nothing is sent to a target."""

import json

import pytest

from app import notify, notify_layout
from app.db import get_sessionmaker
from app.enums import ProjectStatus, ScanStatus, TargetType
from app.models import Scan
from app.scanning import appeared, dispatch

from .test_assets import BASE, _calls, _log, _scan, _target
from .test_notification_formats import _admin, _webhook
from .test_notifications import FakeHttp, _deliveries

RAN = {"complete": True, "requests": 12}
SUMMARY = {
    "previous_scan_id": None,
    "previous_finished_at": None,
    "counts": {"new": 0, "reopened": 0, "no_longer_observed": 0, "unchanged": 0, "not_checked": 0},
    "new": [],
    "reopened": [],
    "no_longer_observed": [],
}


@pytest.fixture
def fake_http(monkeypatch) -> FakeHttp:
    fake = FakeHttp(200)
    monkeypatch.setattr(notify, "http_send", fake)
    return fake


@pytest.fixture
def public_dns(monkeypatch):
    monkeypatch.setattr("app.scanning.transport._resolve", lambda host: ["93.184.216.34"])


def _range(db, make_project):
    project = make_project(status=ProjectStatus.ACTIVE)
    return _target(
        db,
        project,
        type=TargetType.NETWORK_RANGE,
        base_url="10.20.30.0/29",
        hostname="10.20.30.0/29",
    )


def _net_scan(db, target, *, day: int, hosts: list[str], ports: list[str], **over) -> Scan:
    """A scan of a range that found ``hosts`` and, on them, ``ports``
    (``host:port``)."""
    scan = _scan(
        db, target, day=day,
        engines={
            "host_discovery": {**RAN, "hosts": hosts},
            "network_services": {**RAN, "hosts": hosts},
        },
        **over,
    )  # fmt: skip
    _log(db, scan, *(("network_services", f"tcp://{at}", True, 0) for at in ports))
    return scan


# ── the comparison ───────────────────────────────────────────────────────────


def test_what_a_scan_saw_that_the_earlier_ones_had_not(db, make_project) -> None:
    net = _range(db, make_project)
    _net_scan(db, net, day=0, hosts=["10.20.30.1"], ports=["10.20.30.1:22"])
    second = _net_scan(
        db, net, day=7,
        hosts=["10.20.30.1", "10.20.30.5"],
        ports=["10.20.30.1:22", "10.20.30.5:8080", "10.20.30.1:3306"],
    )  # fmt: skip
    assert appeared.compare(db, second) == {
        "compared_scans": 1,
        "counts": {"hosts": 1, "ports": 2, "functions": 0},
        "not_compared": ["functions"],
        "hosts": ["10.20.30.5"],
        "ports": ["10.20.30.1:3306/tcp", "10.20.30.5:8080/tcp"],
        "functions": [],
    }
    assert appeared.total(appeared.compare(db, second)) == 3


def test_a_first_scan_a_retest_and_a_run_that_did_not_complete_say_nothing(
    db, make_project
) -> None:
    net = _range(db, make_project)
    first = _net_scan(db, net, day=0, hosts=["10.20.30.1"], ports=["10.20.30.1:22"])
    # Nothing to be compared with: everything a first scan found is new.
    assert appeared.compare(db, first) is None
    retest = _net_scan(
        db, net, day=1, hosts=["10.20.30.2"], ports=["10.20.30.2:22"],
        plan={"retest_of": {"finding_id": "f1"}},
    )  # fmt: skip
    assert appeared.compare(db, retest) is None
    failed = _net_scan(
        db, net, day=2, hosts=["10.20.30.3"], ports=[], status=ScanStatus.FAILED
    )  # fmt: skip
    assert appeared.compare(db, failed) is None
    assert appeared.total(None) == 0 and appeared.total({"counts": "x"}) == 0


def test_the_earlier_scans_are_read_together_and_a_retest_is_not_one(db, make_project) -> None:
    net = _range(db, make_project)
    _net_scan(db, net, day=0, hosts=["10.20.30.1", "10.20.30.4"], ports=["10.20.30.4:443"])
    # The run before saw less: the host that was away that day is not "new".
    _net_scan(db, net, day=7, hosts=["10.20.30.1"], ports=[])
    # A retest looked at one thing; what it saw is not what the target had.
    _net_scan(
        db, net, day=8, hosts=["10.20.30.6"], ports=["10.20.30.6:22"],
        plan={"retest_of": {"finding_id": "f1"}},
    )  # fmt: skip
    third = _net_scan(
        db, net, day=14,
        hosts=["10.20.30.1", "10.20.30.4", "10.20.30.6"],
        ports=["10.20.30.4:443", "10.20.30.6:22"],
    )  # fmt: skip
    out = appeared.compare(db, third)
    assert out is not None and out["compared_scans"] == 2
    assert out["hosts"] == ["10.20.30.6"] and out["ports"] == ["10.20.30.6:22/tcp"]


def test_only_the_last_scans_are_read_and_a_long_list_is_cut(db, make_project, monkeypatch) -> None:
    monkeypatch.setattr(appeared, "LOOK_BACK", 2)
    monkeypatch.setattr(appeared, "LISTED", 3)
    net = _range(db, make_project)
    _net_scan(db, net, day=0, hosts=["10.20.30.1"], ports=[])
    _net_scan(db, net, day=1, hosts=["10.20.30.2"], ports=[])
    _net_scan(db, net, day=2, hosts=["10.20.30.2"], ports=[])
    hosts = [f"10.20.30.{n}" for n in range(1, 7)]
    last = _net_scan(db, net, day=3, hosts=hosts, ports=[])
    out = appeared.compare(db, last)
    assert out is not None and out["compared_scans"] == 2
    # 10.20.30.1 was last seen three scans ago: it is new again; five in all,
    # three of them named.
    assert out["counts"]["hosts"] == 5
    assert out["hosts"] == ["10.20.30.1", "10.20.30.3", "10.20.30.4"]


def test_a_call_the_pages_make_now_is_a_new_function(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    shop = _target(db, project)
    crawl = {"crawl": {"complete": True, "rendered": 4}}
    _scan(db, shop, day=0, engines=crawl, seen_api=_calls(("GET", f"{BASE}/api/orders/17")))
    # A run that rendered nothing says nothing of the calls…
    _scan(db, shop, day=1, engines={"crawl": {"complete": True}})
    second = _scan(
        db, shop, day=7, engines=crawl,
        seen_api=_calls(("GET", f"{BASE}/api/orders/99"), ("DELETE", f"{BASE}/api/orders/99")),
    )  # fmt: skip
    out = appeared.compare(db, second)
    assert out is not None
    assert out["functions"] == ["DELETE /api/orders/{n}"]
    assert out["counts"] == {"hosts": 0, "ports": 0, "functions": 1}
    assert out["not_compared"] == ["hosts", "ports"]
    # …and a scan with only such a run before it compares no kind at all.
    only = _target(db, project, base_url="https://other.example.test")
    _scan(db, only, day=0, engines={"crawl": {"complete": True}})
    later = _scan(db, only, day=7, engines=crawl, seen_api=_calls(("GET", f"{BASE}/api/x")))
    blind = appeared.compare(db, later)
    assert blind is not None and appeared.total(blind) == 0
    assert blind["not_compared"] == ["hosts", "ports", "functions"]


# ── kept with the summary, and told ──────────────────────────────────────────


def test_it_is_kept_with_the_change_summary_and_one_notification_goes_out(
    client, db, make_project, make_user, login, public_dns, fake_http
) -> None:
    _admin(make_user, login)
    _webhook(client, format="slack", events=["assets.appeared", "scan.finished"])
    net = _range(db, make_project)
    _net_scan(db, net, day=0, hosts=["10.20.30.1"], ports=["10.20.30.1:22"])
    second = _net_scan(
        db, net, day=7,
        hosts=["10.20.30.1", "10.20.30.5"],
        ports=["10.20.30.1:22", "10.20.30.5:8080"],
        summary=SUMMARY,
    )  # fmt: skip

    # As a run ends: the hooks, in their order.
    names = [hook.__name__ for hook in dispatch.FINISH_HOOKS]
    assert names.index("_note_appeared") < names.index("_notify_finished")
    dispatch._run_finish_hooks(get_sessionmaker(), second.id)

    db.expire_all()
    kept = db.get(Scan, second.id).summary
    assert kept["counts"] == SUMMARY["counts"]  # the change summary is as it was
    assert kept["appeared"]["counts"] == {"hosts": 1, "ports": 1, "functions": 0}
    assert kept["appeared"]["ports"] == ["10.20.30.5:8080/tcp"]

    told = _deliveries(db, "assets.appeared")
    assert len(told) == 1
    payload = told[0].payload
    assert payload["counts"] == {"hosts": 1, "ports": 1, "functions": 0}
    assert payload["appeared"] == {"hosts": ["10.20.30.5"], "ports": ["10.20.30.5:8080/tcp"]}
    assert payload["scan"]["id"] == str(second.id) and payload["url"].endswith(
        f"/scans/{second.id}"
    )
    assert notify._subject(told[0]) == "[RiftScope] Something new appeared on 10.20.30.0/29"
    # The run's own notification still goes out, once.
    assert len(_deliveries(db, "scan.finished")) == 1

    # A second pass of the hooks finds the same and keeps one document.
    notify.deliver_due(db)
    sent = [json.loads(r["body"]) for r in fake_http.requests]
    assert any("Something new appeared" in json.dumps(body) for body in sent)


def test_nothing_new_is_kept_and_not_told(
    client, db, make_project, make_user, login, public_dns
) -> None:
    _admin(make_user, login)
    _webhook(client, events=["assets.appeared"])
    net = _range(db, make_project)
    _net_scan(db, net, day=0, hosts=["10.20.30.1"], ports=["10.20.30.1:22"])
    same = _net_scan(
        db, net, day=7, hosts=["10.20.30.1"], ports=["10.20.30.1:22"], summary=SUMMARY
    )  # fmt: skip
    out = appeared.note(db, same)
    db.commit()
    assert out is not None and appeared.total(out) == 0
    assert db.get(Scan, same.id).summary["appeared"]["counts"] == {
        "hosts": 0,
        "ports": 0,
        "functions": 0,
    }
    assert _deliveries(db, "assets.appeared") == []
    # A first scan keeps nothing at all.
    first = _net_scan(db, _range(db, make_project), day=0, hosts=[], ports=[], summary=SUMMARY)
    assert appeared.note(db, first) is None and "appeared" not in first.summary


def test_a_run_with_no_change_summary_is_told_and_keeps_none(
    client, db, make_project, make_user, login, public_dns
) -> None:
    _admin(make_user, login)
    _webhook(client, events=["assets.appeared"])
    net = _range(db, make_project)
    _net_scan(db, net, day=0, hosts=["10.20.30.1"], ports=[])
    bare = _net_scan(db, net, day=7, hosts=["10.20.30.1", "10.20.30.2"], ports=[])
    assert bare.summary is None
    appeared.note(db, bare)
    db.commit()
    # Its readers expect a whole change summary or none.
    assert db.get(Scan, bare.id).summary is None
    assert len(_deliveries(db, "assets.appeared")) == 1


# ── what a chat channel is shown ─────────────────────────────────────────────


def test_the_functions_are_counted_and_not_named_outside(db, make_project, make_user) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    shop = _target(db, project)
    scan = _scan(db, shop, day=0)
    queued = notify.assets_appeared(
        db,
        scan,
        {
            "compared_scans": 2,
            "counts": {"hosts": 0, "ports": 0, "functions": 3},
            "hosts": [],
            "ports": [],
            "functions": ["GET /reset/tok_live_abc", "GET /a", "GET /b"],
            "not_compared": ["hosts", "ports"],
        },
    )
    assert queued == 0  # no channel asked for it
    assert notify.assets_appeared(db, scan, {"counts": {"hosts": 0}}) == 0


def test_the_layout_names_hosts_and_ports_and_counts_the_rest() -> None:
    view = notify_layout.layout(
        "assets.appeared",
        "[RiftScope] Something new appeared on 10.20.30.0/29",
        {
            "target": {"hostname": "10.20.30.0/29"},
            "counts": {"hosts": 12, "ports": 1, "functions": 4},
            "compared_scans": 3,
            "appeared": {"hosts": ["10.20.30.5", "10.20.30.6"], "ports": ["10.20.30.5:8080/tcp"]},
            "url": "https://rs.example.test/scans/s1",
        },
        "d1",
    )
    assert ("New hosts", "12") in view.facts and ("New open ports", "1") in view.facts
    assert ("New API functions", "4") in view.facts
    assert ("Compared with", "the target's last 3 completed scan(s)") in view.facts
    assert [(i.text, i.note) for i in view.items] == [
        ("10.20.30.5", "host"),
        ("10.20.30.6", "host"),
        ("10.20.30.5:8080/tcp", "open port"),
    ]
    # Thirteen hosts and ports in all, three of them named.
    assert view.more == 10
    assert "10.20.30.5:8080/tcp" in json.dumps(notify_layout.slack(view))
    assert "10.20.30.5:8080/tcp" in json.dumps(notify_layout.teams(view))
