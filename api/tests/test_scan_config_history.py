"""Scan configuration history: every change leaves a version (the export
document, who, when, what changed), and a version can be reverted to."""

from sqlalchemy import select
from sqlalchemy.orm import undefer

from app import scan_config_history as history
from app.models import AuditLog, ScanConfigVersion
from app.rbac import Role

HISTORY = "/api/system/scan-config/history"
EXPORT = "/api/system/scan-config/export"


def _versions(db) -> list[ScanConfigVersion]:
    db.expire_all()
    return list(
        db.scalars(
            select(ScanConfigVersion)
            .options(undefer(ScanConfigVersion.document))
            .order_by(ScanConfigVersion.id)
        )
    )


def _settings(client, **changes) -> None:
    current = client.get("/api/system/scan-settings").json()["settings"]
    r = client.put("/api/system/scan-settings", json={**current, **changes})
    assert r.status_code == 200, r.text


def test_every_kind_of_change_leaves_a_version(client, db, make_user, login) -> None:
    admin = make_user(Role.ADMIN)
    login(admin)
    assert client.get(HISTORY).json() == []

    exports: list[dict] = []

    def step(expected_action: str) -> None:
        """After each change: one more version, holding exactly the export."""
        exports.append(client.get(EXPORT).json())
        versions = _versions(db)
        assert len(versions) == len(exports), expected_action
        newest = versions[-1]
        assert newest.action == expected_action
        assert newest.document == exports[-1]
        # Named by account; the address is looked up when the list is read.
        assert newest.actor_id == admin.id and newest.actor_email == ""
        assert newest.summary, expected_action

    _settings(client, rate_active=6.0, user_agent="AcmeScan/1.0")
    step("scan_settings.update")

    r = client.post("/api/system/scan-wordlists", json={"category": "dir", "value": "/ops/"})
    assert r.status_code == 201, r.text
    entry_id = r.json()["id"]
    step("wordlist.add")

    r = client.post(
        "/api/system/scan-wordlists/bulk",
        json={"category": "dir", "values": ["/one/", "/two/"]},
    )
    assert r.status_code == 200 and r.json()["added"] == 2
    step("wordlist.bulk_add")

    builtin = client.get("/api/system/scan-wordlists").json()["categories"][0]
    r = client.put(
        "/api/system/scan-wordlists/default",
        json={"category": builtin["category"], "value": builtin["defaults"][0], "enabled": False},
    )
    assert r.status_code == 200, r.text
    step("wordlist.default_toggle")

    assert (
        client.patch(f"/api/system/scan-wordlists/{entry_id}", json={"enabled": False}).status_code
        == 200
    )
    step("wordlist.toggle")

    assert client.delete(f"/api/system/scan-wordlists/{entry_id}").status_code == 204
    step("wordlist.delete")

    rule = {
        "title": "",
        "severity": "high",
        "cwe": "CWE-693",
        "owasp": "A05:2021",
        "cvss": "",
        "description": "Custom rule",
        "requires_https": False,
        "enabled": True,
    }
    assert client.put("/api/system/scan-header-rules/x-custom-guard", json=rule).status_code == 200
    step("header_rule.add")

    assert client.delete("/api/system/scan-header-rules/x-custom-guard").status_code == 200
    step("header_rule.delete")

    assert client.delete("/api/system/scan-settings").status_code == 200
    step("scan_settings.update")

    imported = {**exports[0], "wordlists": [{"category": "dir", "value": "/imported/"}]}
    assert client.post("/api/system/scan-config/import", json=imported).status_code == 200
    step("scan_config.import")

    # The list is newest first, says who and what, and marks the one in force.
    listed = client.get(HISTORY).json()
    assert len(listed) == len(exports)
    assert listed[0]["current"] is True and not any(v["current"] for v in listed[1:])
    assert listed[0]["action_label"] == "Configuration imported"
    assert all(v["actor_email"] == admin.email and v["actor_name"] == "Admin" for v in listed)
    first = listed[-1]
    assert any("rate_active" in line and "6.0" in line for line in first["summary"])
    assert any("user_agent" in line and "AcmeScan/1.0" in line for line in first["summary"])
    added = next(v for v in listed if v["action"] == "wordlist.add")
    assert added["summary"] == ["Probe lists: added dir /ops/"]
    toggled = next(v for v in listed if v["action"] == "wordlist.toggle")
    assert toggled["summary"] == ["Probe lists: changed dir /ops/ (enabled true → false)"]
    removed = next(v for v in listed if v["action"] == "wordlist.delete")
    assert removed["summary"] == ["Probe lists: removed dir /ops/"]
    # No document in the list (it can be large); it is not needed to read history.
    assert "document" not in listed[0]


def test_no_version_without_a_change(client, db, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    _settings(client, rate_active=6.0)
    assert len(_versions(db)) == 1

    # Saving the same settings again changes nothing.
    _settings(client, rate_active=6.0)
    # An invalid import changes nothing (all or nothing).
    bad = {"version": 1, "wordlists": [{"category": "dir", "value": "no-slash"}]}
    assert client.post("/api/system/scan-config/import", json=bad).status_code == 422
    # A duplicate entry is refused.
    assert (
        client.post(
            "/api/system/scan-wordlists", json={"category": "dir", "value": "/dup/"}
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/system/scan-wordlists", json={"category": "dir", "value": "/dup/"}
        ).status_code
        == 409
    )
    # The kill switch is not scan configuration.
    assert client.post("/api/system/kill-switch", json={"reason": "drill"}).status_code == 200
    assert client.post("/api/system/resume").status_code == 200

    versions = _versions(db)
    assert [v.action for v in versions] == ["scan_settings.update", "wordlist.add"]


def test_revert_restores_a_version_and_is_itself_a_version(client, db, make_user, login) -> None:
    admin = make_user(Role.ADMIN)
    login(admin)
    _settings(client, rate_active=6.0, disabled_checks=["open_redirect"])
    client.post("/api/system/scan-wordlists", json={"category": "dir", "value": "/keep/"})
    good = client.get(EXPORT).json()
    good_id = client.get(HISTORY).json()[0]["id"]

    # Later changes we will want to undo.
    _settings(client, rate_active=1.0, disabled_checks=[], second_approver="always")
    client.post("/api/system/scan-wordlists", json={"category": "dir", "value": "/oops/"})
    assert client.get(EXPORT).json() != good
    before = len(_versions(db))

    preview = client.get(f"{HISTORY}/{good_id}/preview").json()
    assert preview["identical"] is False
    assert "Probe lists: removed dir /oops/" in preview["changes"]
    assert any("rate_active" in line for line in preview["changes"])
    assert len(_versions(db)) == before  # a preview changes nothing

    r = client.post(f"{HISTORY}/{good_id}/revert")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["action"] == "scan_config.revert" and body["current"] is True
    assert body["details"] == {"reverted_to": good_id}
    assert body["action_label"] == "Reverted to an earlier version"

    # The configuration is exactly the old document again…
    assert client.get(EXPORT).json() == good
    effective = client.get("/api/system/scan-settings").json()["settings"]
    assert effective["rate_active"] == 6.0 and effective["second_approver"] == "off"
    assert effective["disabled_checks"] == ["open_redirect"]
    # …and the revert is one new version on top; the old ones are all still there.
    versions = _versions(db)
    assert len(versions) == before + 1
    assert versions[-1].document == good and versions[-1].actor_id == admin.id

    # Audited, with what it changed.
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "scan_config.revert")).one()
    assert entry.details["version"] == good_id
    assert "Probe lists: removed dir /oops/" in entry.details["changes"]
    assert client.get("/api/audit/verify").json()["ok"] is True

    # Reverting to what is already in force is refused, and adds nothing.
    assert client.post(f"{HISTORY}/{good_id}/revert").status_code == 409
    assert client.post(f"{HISTORY}/{body['id']}/revert").status_code == 409
    assert client.post(f"{HISTORY}/999999/revert").status_code == 404
    assert len(_versions(db)) == before + 1

    # A revert can itself be undone.
    undo = client.get(HISTORY).json()[1]["id"]
    assert client.post(f"{HISTORY}/{undo}/revert").status_code == 200
    assert client.get("/api/system/scan-settings").json()["settings"]["rate_active"] == 1.0


def test_revert_goes_through_import_validation(client, db, make_user, login) -> None:
    """A stored document that no longer validates changes nothing."""
    login(make_user(Role.ADMIN))
    _settings(client, rate_active=6.0)
    _settings(client, rate_active=7.0)
    old = _versions(db)[0]
    old.document = {**old.document, "wordlists": [{"category": "dir", "value": "bad"}]}
    db.commit()
    current = client.get(EXPORT).json()

    r = client.post(f"{HISTORY}/{old.id}/revert")
    assert r.status_code == 422 and "wordlists[0]" in r.json()["detail"]
    assert client.get(EXPORT).json() == current
    assert len(_versions(db)) == 2
    assert db.scalars(select(AuditLog).where(AuditLog.action == "scan_config.revert")).all() == []


def test_history_permissions(client, db, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    _settings(client, rate_active=6.0)
    _settings(client, rate_active=7.0)
    first = client.get(HISTORY).json()[-1]["id"]
    client.post("/api/auth/logout")

    # Anyone who runs scans can read the history; only an admin can revert.
    login(make_user(Role.TESTER))
    assert len(client.get(HISTORY).json()) == 2
    assert client.get(f"{HISTORY}/{first}/preview").status_code == 200
    assert client.post(f"{HISTORY}/{first}/revert").status_code == 403
    client.post("/api/auth/logout")

    login(make_user(Role.CLIENT_VIEWER))
    assert client.get(HISTORY).status_code == 403
    assert client.post(f"{HISTORY}/{first}/revert").status_code == 403
    assert client.get("/api/system/scan-settings").status_code == 403
    assert len(_versions(db)) == 2


def test_only_the_most_recent_versions_are_kept(client, db, make_user, login, monkeypatch) -> None:
    monkeypatch.setattr(history, "KEEP_VERSIONS", 3)
    login(make_user(Role.ADMIN))
    for rate in (1.0, 2.0, 3.0, 5.0, 6.0):
        _settings(client, rate_active=rate)
    versions = _versions(db)
    assert len(versions) == 3
    assert [v.document["settings"]["rate_active"] for v in versions] == [3.0, 5.0, 6.0]


def test_history_is_generic_over_the_export_document(db, make_user, monkeypatch) -> None:
    """A key the export gains later (presets, new settings) is stored, compared
    and summarised with no change to the history code."""
    admin = make_user(Role.ADMIN)
    doc = {
        "version": 1,
        "settings": {"max_concurrent_scans": 2},
        "wordlists": [],
        "header_rules": [],
        "presets": [{"name": "Weekly light", "profile": "quick", "rate": 2}],
    }
    monkeypatch.setattr(history, "current_document", lambda _db: doc)
    v1 = history.record_version(db, action="scan_preset.add", actor_id=admin.id)
    assert v1 is not None and v1.document == doc
    assert "Presets: added Weekly light" in v1.summary
    assert "Engine settings: max_concurrent_scans set to 2" in v1.summary
    # Unchanged document: no second version.
    assert history.record_version(db, action="scan_preset.add") is None

    doc2 = {
        **doc,
        "presets": [
            {"name": "Weekly light", "profile": "quick", "rate": 4},
            {"name": "Pre-release full", "profile": "full", "rate": 8},
        ],
        "schedule_defaults": {"window": "night"},
    }
    monkeypatch.setattr(history, "current_document", lambda _db: doc2)
    v2 = history.record_version(db, action="scan_preset.update")
    assert v2 is not None
    assert v2.summary == [
        "Presets: added Pre-release full",
        "Presets: changed Weekly light (rate 2 → 4)",
        "Schedule defaults: window set to night",
    ]
    # An audit action for a new kind of configuration is recognised by prefix.
    assert history.is_config_change("scan_preset.delete", "system")
    assert not history.is_config_change("killswitch.engage", "system")
    assert not history.is_config_change("finding.update", "finding")
    db.rollback()


def test_summaries_are_bounded() -> None:
    old = {"wordlists": [{"category": "dir", "value": f"/p{i}/"} for i in range(40)]}
    new = {"settings": {f"k{i}": i for i in range(30)}, "wordlists": []}
    lines = history.summarize(old, new)
    assert len(lines) == 13 and lines[-1].startswith("… and ")
    assert all(len(line) <= 300 for line in lines)
    removed = history.summarize(old, {"wordlists": []})
    assert removed == ["Probe lists: removed dir /p0/, dir /p1/, dir /p2/ and 37 more"]
    assert history.summarize(old, old) == []


def test_baseline_is_recorded_once(client, db, make_user, login) -> None:
    """Startup records the configuration as it stands, so the first change
    made afterwards can say what it changed."""
    admin = make_user(Role.ADMIN)
    login(admin)
    assert history.ensure_baseline(db) is True
    db.commit()
    assert history.ensure_baseline(db) is False
    baseline = _versions(db)[0]
    assert baseline.action == "baseline" and baseline.actor_id is None
    assert baseline.summary == ["The configuration when history began"]

    _settings(client, rate_active=6.0)
    listed = client.get(HISTORY).json()
    assert [v["action"] for v in listed] == ["scan_settings.update", "baseline"]
    assert listed[0]["summary"] == ["Engine settings: rate_active set to 6.0"]
    assert listed[1]["action_label"] == "History started"
    # Reverting to the baseline returns to the untouched configuration.
    assert client.post(f"{HISTORY}/{listed[1]['id']}/revert").status_code == 200
    assert client.get(EXPORT).json()["settings"] == {}
