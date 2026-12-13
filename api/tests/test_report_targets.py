"""A report covers the targets it was asked for: one, some, or every target
registered in the project."""

import csv
import io
import json
import uuid

from app.enums import FindingStatus
from app.models import Target, User
from app.rbac import Role
from tests.test_report_integrity import _download, _finding


def _second_target(db, first: Target, hostname: str = "shop.example.test") -> Target:
    t = Target(
        project_id=first.project_id,
        type="web_app",
        label="Shop",
        base_url=f"https://{hostname}",
        hostname=hostname,
        verification_token="riftscope-site-verification=OTHER",
        created_by=db.query(User).first().id,
    )
    db.add(t)
    db.commit()
    return t


def _gen(client, project_id, kind, fmt, targets=None, base=None):
    body = {"kind": kind, "format": fmt}
    if targets is not None:
        body["target_ids"] = [str(t.id) for t in targets]
    if base:
        body["base_report_id"] = base
    return client.post(f"/api/projects/{project_id}/reports", json=body)


def _two_targets(db, make_target):
    api = make_target(ready=True)
    shop = _second_target(db, api)
    on_api = [_finding(db, api, "API issue one"), _finding(db, api, "API issue two")]
    on_shop = [_finding(db, shop, "Shop issue")]
    return api, shop, on_api, on_shop


def test_report_for_one_target_holds_only_its_findings(client, make_user, login, make_target, db):
    login(make_user(Role.LEAD))
    api, shop, on_api, on_shop = _two_targets(db, make_target)
    pid = api.project_id

    r = _gen(client, pid, "technical", "json", targets=[shop])
    assert r.status_code == 201, r.text
    meta = r.json()
    assert meta["finding_count"] == 1
    assert meta["targets"] == [{"id": str(shop.id), "hostname": "shop.example.test"}]
    assert "shop-example-test" in meta["filename"]

    data = json.loads(_download(client, meta["id"]))
    assert [f["id"] for f in data["findings"]] == [str(on_shop[0].id)]
    assert [t["hostname"] for t in data["targets"]] == ["shop.example.test"]
    assert [t["hostname"] for t in data["coverage"]["targets"]] == ["shop.example.test"]
    assert data["stats"]["total"] == 1
    assert data["scope"] == {
        "all_targets": False,
        "targets_in_report": 1,
        "targets_in_project": 2,
    }

    # The same narrowing reaches every format, not just the JSON dump.
    rows = _gen(client, pid, "tracker", "csv", targets=[api]).json()
    text = _download(client, rows["id"]).decode("utf-8-sig")
    assert len(list(csv.reader(io.StringIO(text)))) == len(on_api) + 1  # + header
    assert _gen(client, pid, "executive", "pdf", targets=[api]).status_code == 201


def test_no_selection_and_every_target_are_both_the_whole_project(
    client, make_user, login, make_target, db
):
    login(make_user(Role.LEAD))
    api, shop, _, _ = _two_targets(db, make_target)
    pid = api.project_id

    for version, targets in enumerate((None, [], [api, shop]), start=1):
        meta = _gen(client, pid, "technical", "json", targets=targets).json()
        assert meta["finding_count"] == 3
        assert meta["targets"] == []  # stored one way: the whole project
        # And so one deliverable: each is the next version of the one before.
        assert meta["version"] == version
        issue = "" if version == 1 else f"-v{version}"
        assert meta["filename"] == f"riftscope-q4-external-assessment-technical-en{issue}.json"

    listed = client.get(f"/api/projects/{pid}/reports").json()
    assert all(r["targets"] == [] for r in listed)


def test_several_of_many_targets(client, make_user, login, make_target, db):
    login(make_user(Role.LEAD))
    api, shop, _, _ = _two_targets(db, make_target)
    third = _second_target(db, api, "admin.example.test")
    _finding(db, third, "Admin issue")

    meta = _gen(client, api.project_id, "technical", "json", targets=[shop, api]).json()
    assert meta["finding_count"] == 3
    # Named in hostname order whatever order they were asked for in.
    assert [t["hostname"] for t in meta["targets"]] == ["api.example.test", "shop.example.test"]
    assert "-2-targets-" in meta["filename"]


def test_a_target_of_another_project_is_refused(
    client, make_user, login, make_target, make_project, db
):
    login(make_user(Role.LEAD))
    api, _, _, _ = _two_targets(db, make_target)
    from app.enums import ProjectStatus

    other = make_project(status=ProjectStatus.ACTIVE)
    foreign = Target(
        project_id=other.id,
        type="web_app",
        label="Elsewhere",
        base_url="https://elsewhere.example.test",
        hostname="elsewhere.example.test",
        verification_token="riftscope-site-verification=ELSE",
        created_by=db.query(User).first().id,
    )
    db.add(foreign)
    db.commit()

    for bad in (str(foreign.id), str(uuid.uuid4())):
        r = client.post(
            f"/api/projects/{api.project_id}/reports",
            json={"kind": "technical", "format": "json", "target_ids": [str(api.id), bad]},
        )
        assert r.status_code == 404, r.text
    assert client.get(f"/api/projects/{api.project_id}/reports").json() == []


def test_delta_for_one_target_ignores_the_other_targets_of_the_base(
    client, make_user, login, make_target, db
):
    """Against a whole-project base, a one-target delta must not report the other
    targets' open findings as gone."""
    login(make_user(Role.LEAD))
    api, shop, on_api, on_shop = _two_targets(db, make_target)
    pid = api.project_id
    base = _gen(client, pid, "tracker", "json").json()  # whole project: 3 open

    on_api[0].status = FindingStatus.CLOSED
    db.commit()
    fresh = _finding(db, api, "API issue found since")
    _finding(db, shop, "Shop issue found since")

    meta = _gen(client, pid, "delta", "json", targets=[api], base=base["id"])
    assert meta.status_code == 201, meta.text
    d = json.loads(_download(client, meta.json()["id"]))["delta"]
    assert [f["id"] for f in d["new"]] == [str(fresh.id)]
    assert [f["id"] for f in d["newly_resolved"]] == [str(on_api[0].id)]
    assert [f["id"] for f in d["still_open"]] == [str(on_api[1].id)]
    assert d["counts"]["removed"] == 0
    assert (d["open_base"], d["open_now"], d["net_change"]) == (2, 2, 0)


def test_delta_reads_base_snapshots_stored_before_targets_were_recorded(
    client, make_user, login, make_target, db
):
    from app.models import Report

    login(make_user(Role.LEAD))
    api, shop, on_api, _ = _two_targets(db, make_target)
    pid = api.project_id
    base = _gen(client, pid, "tracker", "json").json()
    stored = db.get(Report, uuid.UUID(base["id"]))
    stored.snapshot = {
        fid: {k: v for k, v in entry.items() if k != "target_id"}
        for fid, entry in stored.snapshot.items()
    }
    db.commit()

    d = json.loads(
        _download(client, _gen(client, pid, "delta", "json", targets=[api]).json()["id"])
    )["delta"]
    assert sorted(f["id"] for f in d["still_open"]) == sorted(str(f.id) for f in on_api)
    assert (d["open_base"], d["net_change"], d["counts"]["removed"]) == (2, 0, 0)


def test_delta_base_must_cover_the_selected_targets(client, make_user, login, make_target, db):
    login(make_user(Role.LEAD))
    api, shop, _, _ = _two_targets(db, make_target)
    pid = api.project_id
    only_api = _gen(client, pid, "tracker", "json", targets=[api]).json()

    # A report on the API says nothing about the shop, nor about the whole project.
    for targets in ([shop], None):
        r = _gen(client, pid, "delta", "json", targets=targets, base=only_api["id"])
        assert r.status_code == 400, r.text
        assert "cover" in r.json()["detail"]
    assert _gen(client, pid, "delta", "json", targets=[api], base=only_api["id"]).status_code == 201


def test_default_delta_base_is_the_latest_report_covering_the_targets(
    client, make_user, login, make_target, db
):
    login(make_user(Role.LEAD))
    api, shop, _, _ = _two_targets(db, make_target)
    pid = api.project_id
    whole = _gen(client, pid, "tracker", "json").json()
    only_api = _gen(client, pid, "tracker", "json", targets=[api]).json()

    # Newest first: the API-only report serves an API delta, not a shop one.
    assert (
        _gen(client, pid, "delta", "json", targets=[api]).json()["base_report_id"]
        == (only_api["id"])
    )
    assert (
        _gen(client, pid, "delta", "json", targets=[shop]).json()["base_report_id"] == (whole["id"])
    )


def test_audit_log_names_the_targets(client, make_user, login, make_target, db):
    login(make_user(Role.ADMIN))
    api, shop, _, _ = _two_targets(db, make_target)
    _gen(client, api.project_id, "technical", "json", targets=[shop])
    _gen(client, api.project_id, "technical", "json")

    entries = [
        e["details"]["targets"]
        for e in client.get("/api/audit?limit=50").json()["items"]
        if e["action"] == "report.generate"
    ]
    assert sorted(entries, key=str) == [["shop.example.test"], "all"]


def test_a_report_is_up_to_date_until_what_it_lists_changes(
    client, make_user, login, make_target, db
):
    """A report says whether a report of the same scope generated now would
    list the same findings in the same state."""
    login(make_user(Role.LEAD))
    api, shop, on_api, on_shop = _two_targets(db, make_target)
    pid = api.project_id
    whole = _gen(client, pid, "technical", "json").json()
    of_shop = _gen(client, pid, "tracker", "csv", targets=[shop]).json()
    assert whole["up_to_date"] is True and of_shop["up_to_date"] is True

    def fresh() -> dict[str, bool]:
        rows = client.get(f"/api/projects/{pid}/reports").json()
        return {r["id"]: r["up_to_date"] for r in rows}

    assert fresh() == {whole["id"]: True, of_shop["id"]: True}

    # A triage decision on the API target: the whole-project report is behind;
    # the one of the shop alone is not.
    on_api[0].status = FindingStatus.CONFIRMED
    db.commit()
    assert fresh() == {whole["id"]: False, of_shop["id"]: True}
    assert client.get(f"/api/reports/{whole['id']}").json()["up_to_date"] is False

    # A new finding on the shop: now that one is behind too.
    _finding(db, shop, "Another shop issue")
    assert fresh() == {whole["id"]: False, of_shop["id"]: False}

    # Generated again, it is up to date.
    again = _gen(client, pid, "technical", "json").json()
    assert again["up_to_date"] is True and fresh()[again["id"]] is True


def test_saved_edits_and_new_signatures_age_only_reports_in_scope(
    client, make_user, login, make_target, db
):
    from datetime import timedelta

    login(make_user(Role.LEAD))
    api, shop, on_api, _ = _two_targets(db, make_target)
    pid = api.project_id
    other = _gen(client, pid, "tracker", "csv", targets=[shop]).json()["id"]
    first = _gen(client, pid, "technical", "json").json()["id"]
    assert client.post(f"/api/reports/{first}/release").status_code == 200
    original = _download(client, first)
    assert b"revision_v1" not in original and b"wording_refusal" not in original

    def fresh():
        return {r["id"]: r["up_to_date"] for r in client.get(f"/api/projects/{pid}/reports").json()}

    assert fresh() == {first: True, other: True}
    edited = client.patch(
        f"/api/findings/{on_api[0].id}/text", json={"impact": "Payment details unavailable."}
    )
    assert edited.status_code == 200, edited.text
    assert fresh() == {first: False, other: True}
    assert client.get(f"/api/reports/{first}").json()["up_to_date"] is False
    second = _gen(client, pid, "technical", "json").json()["id"]
    assert fresh()[second] is True

    # Both versions have a signature and the same evidence state.
    db.expire_all()
    on_api[1].signed_off_at += timedelta(seconds=1)
    db.commit()
    assert fresh() == {first: False, second: False, other: True}
    assert _download(client, first) == original
