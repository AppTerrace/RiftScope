"""Scan presets: who may use and change them, validation, and their place in
the scan-configuration export/import."""

from sqlalchemy import select

from app.models import AuditLog, ScanPreset
from app.rbac import Role
from tests.conftest import PASSWORD

WEEKLY = {
    "name": "Weekly light",
    "description": "Headers and cookies, gently",
    "profile": "full",
    "intensity": "passive",
    "checks": ["insecure_cookies", "security_headers"],
    "rate_per_second": 1.0,
    "use_nuclei": False,
    # An option this version does not know: stored and returned as given.
    "options": {"crawl": {"enabled": True, "max_pages": 50}},
}


def _client_for(user):
    from fastapi.testclient import TestClient

    from app.main import create_app

    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    assert (
        c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD}).status_code
        == 200
    )
    return c


def test_admin_manages_presets_and_testers_use_them(client, make_user, login, db) -> None:
    login(make_user(Role.ADMIN))
    r = client.post("/api/system/scan-presets", json=WEEKLY)
    assert r.status_code == 201, r.text
    preset = r.json()
    assert preset["checks"] == ["security_headers", "insecure_cookies"]  # stable order
    assert preset["options"] == {"crawl": {"enabled": True, "max_pages": 50}}
    assert preset["rate_per_second"] == 1.0 and preset["profile"] == "full"
    full = client.post(
        "/api/system/scan-presets", json={"name": "Pre-release full", "intensity": "thorough"}
    ).json()
    assert full["checks"] is None and full["options"] == {} and full["rate_per_second"] is None

    # Names are unique, whatever the case.
    dup = client.post("/api/system/scan-presets", json={**WEEKLY, "name": "weekly LIGHT"})
    assert dup.status_code == 409

    updated = client.put(
        f"/api/system/scan-presets/{preset['id']}",
        json={**WEEKLY, "intensity": "active", "checks": None, "options": {}},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["intensity"] == "active" and updated.json()["checks"] is None
    clash = client.put(
        f"/api/system/scan-presets/{preset['id']}", json={**WEEKLY, "name": "Pre-release full"}
    )
    assert clash.status_code == 409

    # Anyone who runs scans can list them; only an admin can change them.
    tester = _client_for(make_user(Role.TESTER))
    names = [p["name"] for p in tester.get("/api/system/scan-presets").json()]
    assert names == ["Pre-release full", "Weekly light"]
    assert tester.post("/api/system/scan-presets", json=WEEKLY).status_code == 403
    assert tester.put(f"/api/system/scan-presets/{preset['id']}", json=WEEKLY).status_code == 403
    assert tester.delete(f"/api/system/scan-presets/{preset['id']}").status_code == 403
    viewer = _client_for(make_user(Role.CLIENT_VIEWER))
    assert viewer.get("/api/system/scan-presets").status_code == 403

    assert client.delete(f"/api/system/scan-presets/{full['id']}").status_code == 204
    assert client.delete(f"/api/system/scan-presets/{full['id']}").status_code == 404
    actions = [
        a.action
        for a in db.scalars(
            select(AuditLog).where(AuditLog.entity_type == "scan_preset").order_by(AuditLog.id)
        )
    ]
    assert actions == [
        "scan_preset.create",
        "scan_preset.create",
        "scan_preset.update",
        "scan_preset.delete",
    ]


def test_invalid_presets_are_rejected(client, make_user, login, db) -> None:
    login(make_user(Role.ADMIN))
    for bad in (
        {"destructive": True},  # a preset can never opt in to destructive testing
        {"options": {"destructive": True}},
        {"checks": ["nuclei"]},
        {"rate_per_second": 0},
        {"intensity": "ludicrous"},
        {"name": ""},
        {"options": {"blob": "x" * 9000}},
    ):
        r = client.post("/api/system/scan-presets", json={**WEEKLY, **bad})
        assert r.status_code == 422, bad
    assert db.query(ScanPreset).count() == 0


def test_a_preset_fills_a_scan_request(client, make_user, login, make_target) -> None:
    """A preset is only a saved form: its values go into the ordinary plan
    request, which is planned and awaits approval like any scan."""
    target = make_target(ready=True)
    login(make_user(Role.ADMIN))
    preset = client.post("/api/system/scan-presets", json=WEEKLY).json()
    body = {
        k: preset[k] for k in ("profile", "intensity", "checks", "rate_per_second", "use_nuclei")
    }
    scan = client.post(f"/api/targets/{target.id}/scans", json=body)
    assert scan.status_code == 201, scan.text
    assert scan.json()["status"] == "awaiting_approval"
    assert scan.json()["test_classes"] == ["security_headers", "insecure_cookies"]
    assert scan.json()["plan"]["rate_per_second"] == 1.0


def test_presets_travel_with_the_configuration_export(client, make_user, login, db) -> None:
    login(make_user(Role.ADMIN))
    client.post("/api/system/scan-presets", json=WEEKLY)
    client.post("/api/system/scan-presets", json={"name": "Quick look", "profile": "quick"})
    doc = client.get("/api/system/scan-config/export").json()
    assert [p["name"] for p in doc["presets"]] == ["Quick look", "Weekly light"]
    assert doc["presets"][1]["options"] == WEEKLY["options"]
    assert "id" not in doc["presets"][0]  # portable between installs

    # A document exported before presets existed has no "presets" key:
    # importing it must work and must leave the presets alone.
    old = {k: v for k, v in doc.items() if k != "presets"}
    r = client.post("/api/system/scan-config/import", json=old)
    assert r.status_code == 200, r.text
    # The response is what it was before presets existed (callers compare it).
    assert set(r.json()) == {"settings_changed", "wordlist_entries", "header_rules"}
    assert len(client.get("/api/system/scan-presets").json()) == 2

    def last_import_audit() -> dict:
        db.expire_all()
        return (
            db.scalars(
                select(AuditLog)
                .where(AuditLog.action == "scan_config.import")
                .order_by(AuditLog.id.desc())
            )
            .first()
            .details
        )

    assert last_import_audit()["presets"] is None  # kept, and the audit entry says so

    # A document with presets replaces them.
    doc["presets"] = [{"name": "Only one", "intensity": "thorough"}]
    r = client.post("/api/system/scan-config/import", json=doc)
    assert r.status_code == 200, r.text
    assert last_import_audit()["presets"] == 1
    assert [p["name"] for p in client.get("/api/system/scan-presets").json()] == ["Only one"]
    # … and the round trip is exact.
    again = client.get("/api/system/scan-config/export").json()
    assert client.post("/api/system/scan-config/import", json=again).status_code == 200
    assert client.get("/api/system/scan-config/export").json() == again

    # An explicitly empty list removes them all.
    doc["presets"] = []
    assert client.post("/api/system/scan-config/import", json=doc).status_code == 200
    assert client.get("/api/system/scan-presets").json() == []
    assert last_import_audit()["presets"] == 0


def test_a_bad_preset_fails_the_whole_import(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    client.post("/api/system/scan-presets", json=WEEKLY)
    defaults = client.get("/api/system/scan-settings").json()["defaults"]
    for presets in (
        [{"name": "Fine"}, {"name": "Bad", "destructive": True}],
        [{"name": "Twice"}, {"name": "twice"}],
        [{"intensity": "passive"}],  # no name
        ["not an object"],
    ):
        doc = {
            "version": 1,
            "settings": {"rate_active": defaults["rate_active"] + 1},
            "wordlists": [{"category": "dir", "value": "/new/", "enabled": True}],
            "header_rules": [],
            "presets": presets,
        }
        r = client.post("/api/system/scan-config/import", json=doc)
        assert r.status_code == 422, presets
        assert "presets[" in r.json()["detail"] or "presets" in str(r.json()["detail"])
    # Nothing changed: not the presets, not the settings, not the probe lists.
    assert [p["name"] for p in client.get("/api/system/scan-presets").json()] == ["Weekly light"]
    assert client.get("/api/system/scan-settings").json()["settings"] == defaults
    assert client.get("/api/system/scan-config/export").json()["wordlists"] == []
