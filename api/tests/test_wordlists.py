"""Operator-editable probe wordlists: merge logic, admin CRUD, and the effect on
an actual scan's traffic."""

from app.rbac import Role
from app.scanning import wordlists
from app.scanning.wordlists import DEFAULT_DIRS

from .test_scans import _ready_scannable_target, _run_full_scan


def test_load_defaults_when_no_rows(db) -> None:
    wl = wordlists.load(db)
    assert wl.dirs == DEFAULT_DIRS
    assert wl == wordlists.DEFAULTS


def test_add_entry_extends_and_disabled_entry_trims(client, make_user, login, db) -> None:
    from app.models import ScanWordlistEntry, User

    actor = db.query(User).first() or make_user(Role.ADMIN)
    # A custom dir is appended; a disabled default is dropped.
    db.add(ScanWordlistEntry(category="dir", value="/custom-x/", created_by=actor.id))
    db.add(ScanWordlistEntry(category="dir", value="/images/", enabled=False, created_by=actor.id))
    db.commit()

    wl = wordlists.load(db)
    assert "/custom-x/" in wl.dirs
    assert "/images/" not in wl.dirs
    assert "/" in wl.dirs  # other defaults survive


def test_wordlist_crud_requires_admin(client, make_user, login) -> None:
    login(make_user(Role.LEAD))  # Lead has scans:run but not system:manage
    assert client.get("/api/system/scan-wordlists").status_code == 200  # read: scans:run
    r = client.post("/api/system/scan-wordlists", json={"category": "dir", "value": "/x/"})
    assert r.status_code == 403


def test_wordlist_admin_crud_roundtrip(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    before = client.get("/api/system/scan-wordlists").json()
    dirs = next(c for c in before["categories"] if c["category"] == "dir")
    base_effective = len(dirs["effective"])
    assert "/" in dirs["defaults"]

    created = client.post(
        "/api/system/scan-wordlists", json={"category": "dir", "value": "/secret-area/"}
    )
    assert created.status_code == 201
    entry_id = created.json()["id"]

    # Duplicate is refused.
    assert (
        client.post(
            "/api/system/scan-wordlists", json={"category": "dir", "value": "/secret-area/"}
        ).status_code
        == 409
    )
    # Unknown category is rejected.
    assert (
        client.post(
            "/api/system/scan-wordlists", json={"category": "bogus", "value": "/x/"}
        ).status_code
        == 422
    )

    after = client.get("/api/system/scan-wordlists").json()
    dirs = next(c for c in after["categories"] if c["category"] == "dir")
    assert "/secret-area/" in dirs["effective"]
    assert len(dirs["effective"]) == base_effective + 1

    # Disable it, and it leaves the effective list.
    client.patch(f"/api/system/scan-wordlists/{entry_id}", json={"enabled": False})
    dirs = next(
        c
        for c in client.get("/api/system/scan-wordlists").json()["categories"]
        if c["category"] == "dir"
    )
    assert "/secret-area/" not in dirs["effective"]

    client.delete(f"/api/system/scan-wordlists/{entry_id}")
    assert client.get("/api/audit/verify").json()["ok"] is True


def test_custom_dir_is_probed_during_a_scan(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    """A custom directory entry makes the scan send a request to it — evidence the
    probe list actually drives traffic."""
    from app.models import ScanWordlistEntry, User

    target = _ready_scannable_target(db, make_engagement, vuln_server)
    actor = db.query(User).first()
    db.add(ScanWordlistEntry(category="dir", value="/riftscope-custom/", created_by=actor.id))
    db.commit()

    login(make_user(Role.TESTER))
    scan = _run_full_scan(client, target.id, profile="full", intensity="thorough")
    reqs = client.get(f"/api/scans/{scan['id']}/requests").json()
    assert any(r["url"].endswith("/riftscope-custom/") for r in reqs)
    # The plan estimate reflects the extra entry (more than the built-in default set).
    assert scan["plan"]["estimated_requests"] > len(DEFAULT_DIRS)
