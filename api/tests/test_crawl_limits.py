"""How far a crawl reads, by intensity (app/scanning/settings.py): Scan
configuration keeps a page cap and a depth for Passive, Active and Thorough
each; an installation that set the one pair before keeps it for all three;
and a plan freezes the pair of its own intensity."""

from app.enums import ScanIntensity, ScanProfile
from app.models import ScanSettingsRow
from app.rbac import Role
from app.scanning import plan_basis
from app.scanning import settings as scan_settings
from app.scanning.crawl import others_cap
from app.scanning.planner import build_plan

PASSIVE, ACTIVE, THOROUGH = ScanIntensity.PASSIVE, ScanIntensity.ACTIVE, ScanIntensity.THOROUGH


def _limits(cfg: scan_settings.ScanSettings) -> dict[ScanIntensity, tuple[int, int]]:
    return {
        i: (cfg.crawl_pages_for(i), cfg.crawl_depth_for(i)) for i in (PASSIVE, ACTIVE, THOROUGH)
    }


def test_each_intensity_has_its_own_limits() -> None:
    assert _limits(scan_settings.DEFAULTS) == {
        PASSIVE: (30, 2),
        ACTIVE: (30, 2),
        THOROUGH: (100, 3),
    }
    # A Safe scan is an Active one by another name.
    assert scan_settings.DEFAULTS.crawl_pages_for(ScanIntensity.SAFE) == 30
    cfg = scan_settings.ScanSettings(
        crawl_max_pages_passive=10, crawl_max_depth_passive=1, crawl_max_pages_thorough=250
    )
    assert _limits(cfg) == {PASSIVE: (10, 1), ACTIVE: (30, 2), THOROUGH: (250, 3)}


def test_the_one_pair_an_installation_set_before_holds_for_every_intensity(db, make_user) -> None:
    make_user(Role.ADMIN)
    db.add(ScanSettingsRow(id=1, values={"crawl_max_pages": 50, "crawl_max_depth": 4}))
    db.commit()
    cfg = scan_settings.load(db)
    assert _limits(cfg) == {PASSIVE: (50, 4), ACTIVE: (50, 4), THOROUGH: (50, 4)}
    # Stored again, it is stored as it was: nothing an administrator did not
    # change is written, and what the fingerprint of a schedule reads of it
    # is what it read before.
    assert scan_settings.changed_values(cfg) == {"crawl_max_pages": 50, "crawl_max_depth": 4}
    # An intensity given a limit of its own beside the pair keeps it — also
    # where it is the built-in default, which the pair would otherwise stand for.
    own = scan_settings.ScanSettings(
        crawl_max_pages=50, crawl_max_pages_thorough=100, crawl_max_depth=4
    )
    stored = scan_settings.changed_values(own)
    assert stored == {"crawl_max_pages": 50, "crawl_max_pages_thorough": 100, "crawl_max_depth": 4}
    again = scan_settings.ScanSettings(**stored)
    assert _limits(again) == {PASSIVE: (50, 4), ACTIVE: (50, 4), THOROUGH: (100, 4)}
    # The defaults store nothing.
    assert scan_settings.changed_values(scan_settings.DEFAULTS) == {}


def test_scan_configuration_takes_each_intensitys_limits(client, make_user, login, db) -> None:
    login(make_user(Role.ADMIN))
    body = client.get("/api/system/scan-settings").json()
    defaults = body["defaults"]
    assert (defaults["crawl_max_pages_thorough"], defaults["crawl_max_depth_thorough"]) == (100, 3)
    assert (defaults["crawl_max_pages_passive"], defaults["crawl_max_depth_passive"]) == (30, 2)
    new = {**defaults, "crawl_max_pages_passive": 12, "crawl_max_depth_thorough": 5}
    r = client.put("/api/system/scan-settings", json=new)
    assert r.status_code == 200, r.text
    got = r.json()["settings"]
    assert (got["crawl_max_pages_passive"], got["crawl_max_depth_thorough"]) == (12, 5)
    assert (got["crawl_max_pages"], got["crawl_max_depth"]) == (30, 2)
    for bad in (
        {"crawl_max_pages_thorough": 0},
        {"crawl_max_pages_thorough": 501},
        {"crawl_max_depth_passive": -1},
        {"crawl_max_depth_thorough": 11},
    ):
        assert client.put("/api/system/scan-settings", json={**new, **bad}).status_code == 422, bad
    # A client that knows only the one pair means it for every intensity.
    own = {f"crawl_max_{w}_{i}" for w in ("pages", "depth") for i in ("passive", "thorough")}
    older = {k: v for k, v in defaults.items() if k not in own}
    r = client.put("/api/system/scan-settings", json={**older, "crawl_max_pages": 40})
    assert r.status_code == 200, r.text
    got = r.json()["settings"]
    assert (got["crawl_max_pages_passive"], got["crawl_max_pages"]) == (40, 40)
    assert got["crawl_max_pages_thorough"] == 40
    db.expire_all()
    assert db.get(ScanSettingsRow, 1).values == {"crawl_max_pages": 40}


def test_a_plan_freezes_the_limits_of_its_intensity(make_target) -> None:
    t = make_target(ready=True)
    cfg = scan_settings.ScanSettings(
        crawl_max_pages_passive=7,
        crawl_max_depth_passive=1,
        crawl_max_pages=20,
        crawl_max_depth=2,
        crawl_max_pages_thorough=60,
        crawl_max_depth_thorough=4,
    )
    plans = {
        i: build_plan(ScanProfile.FULL, i, t, settings=cfg, crawl=True)
        for i in (PASSIVE, ACTIVE, THOROUGH)
    }
    frozen = {i: (p.crawl_max_pages, p.crawl_max_depth) for i, p in plans.items()}
    assert frozen == {PASSIVE: (7, 1), ACTIVE: (20, 2), THOROUGH: (60, 4)}
    for i, plan in plans.items():
        d = plan.as_dict()
        assert (d["crawl_max_pages"], d["crawl_max_depth"]) == frozen[i]
        pages, depth = frozen[i]
        assert any(
            n.startswith(f"Crawl included: up to {pages} same-origin page(s), {depth} link(s) deep")
            and f"up to {others_cap(pages)} further address(es)" in n
            for n in plan.notes
        ), plan.notes
    # More pages is more in the estimate: the cap is what keeps it a bound.
    fewer = build_plan(
        ScanProfile.FULL,
        THOROUGH,
        t,
        settings=scan_settings.ScanSettings(crawl_max_pages_thorough=30),
        crawl=True,
    )
    assert plans[THOROUGH].estimated_requests > fewer.estimated_requests


def test_a_new_limit_at_its_default_changes_no_fingerprint(db, make_user, make_target) -> None:
    """A setting a later version adds, at its default, is not a change of an
    administrator's: a schedule approved before is not stopped by it."""
    make_user(Role.ADMIN)
    db.add(ScanSettingsRow(id=1, values={"crawl_max_pages": 50}))
    db.commit()
    t = make_target(ready=True)
    before = plan_basis.fingerprint(db, t, ["security_headers"])["engine_settings"]
    assert before == plan_basis._digest({"crawl_max_pages": 50})
