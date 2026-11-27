"""The coverage ledger (app/scanning/ledger.py): what became of every place a
run knew — and that a place nothing got through at is said, with why."""

from __future__ import annotations

import http.server
import threading
from types import SimpleNamespace

import pytest

from app.enums import ScanIntensity, ScanProfile, ScanStatus
from app.rbac import Role
from app.scanning import ledger, place_probes, places, runner
from app.scanning import settings as scan_settings
from app.scanning.planner import build_plan

from .test_places import _ReadsItsReferer
from .test_scan_checks import HOST, _client
from .test_scan_engine import _approved_scan
from .test_scans import _ready_scannable_target

BASE = f"https://{HOST}"


def _kept(*found: list[places.Place]) -> places.Places:
    kept = places.Places()
    for some in found:
        kept.extend(some)
    return kept


def test_what_knows_more_stands() -> None:
    cookie = places.of_cookies(f"{BASE}/", "theme=dark")[0]
    held = ledger.Ledger()
    held.expect("input_reflection", [cookie])
    assert held.said("input_reflection", cookie) == ledger.NOT_SENT
    held.say("input_reflection", cookie, ledger.CUT_SHORT)
    held.say("input_reflection", cookie, ledger.CLEAN)
    # Asked clean once: a later turn that was cut short takes nothing away.
    held.say("input_reflection", cookie, ledger.CUT_SHORT)
    assert held.said("input_reflection", cookie) == ledger.CLEAN
    held.say("input_reflection", cookie, ledger.FINDING)
    held.say("input_reflection", cookie, ledger.CLEAN)
    assert held.said("input_reflection", cookie) == ledger.FINDING
    # A word that is no verdict is not kept.
    held.say("injection_probes", cookie, "probably fine")
    assert held.said("injection_probes", cookie) == ""


def test_a_place_is_tested_where_one_family_got_through() -> None:
    kept = _kept(
        places.of_cookies(f"{BASE}/", "theme=dark"),
        places.of_path(f"{BASE}/orders/17"),
        places.of_address(f"{BASE}/list?sort=asc"),
        places.of_json("POST", f"{BASE}/api/x", {"a": "b"}),
        places.of_cookies(f"{BASE}/", "lang=en"),
    )
    cookie, segment, query, field = (
        kept.of_kind(places.COOKIE)[0],
        next(p for p in kept.of_kind(places.PATH) if p.sample == "17"),
        kept.of_kind(places.QUERY)[0],
        kept.of_kind(places.JSON)[0],
    )
    held = ledger.Ledger()
    held.say("input_reflection", cookie, ledger.CLEAN)
    held.say("injection_probes", cookie, ledger.NOT_SENT, place_probes.BEYOND_THE_BOUND)
    held.say("input_reflection", segment, ledger.CUT_SHORT)
    held.say("input_reflection", query, ledger.WITH_PAGE)
    held.say("active_sql_injection", field, ledger.NOT_SENT, place_probes.NEEDS_BOTH_KEYS)
    doc = held.document(kept)
    assert doc is not None
    assert doc["places"] == len(kept)
    assert doc["tested"] == 2  # the cookie and the query parameter
    assert doc["not_tested"] == len(kept) - 2
    rows = doc["families"]
    assert rows["input_reflection"]["places"] == 3
    assert rows["input_reflection"]["clean"] == 1 and rows["input_reflection"]["cut_short"] == 1
    assert rows["input_reflection"]["with_page"] == 1
    gaps = {(g["kind"], g["name"]): g for g in doc["gaps"]}
    assert gaps[("path", segment.shown_name)]["why"] == ledger.NO_REQUEST
    assert gaps[("json", "a")]["why"] == place_probes.NEEDS_BOTH_KEYS
    # The second cookie: nothing was said of it at all.
    assert ledger.NO_FAMILY_FITS in doc["why_not"]
    assert sum(doc["why_not"].values()) == doc["not_tested"]
    assert len(doc["by_place"]) == len(kept)
    # No value of a place is in what is stored.
    assert "dark" not in str(doc) and "asc" not in str(doc) and "'en'" not in str(doc)


def test_a_run_that_knew_no_place_has_no_ledger() -> None:
    assert ledger.Ledger().document(places.Places()) is None
    assert ledger.counts(None) == {"places": 0, "tested": 0, "not_tested": 0}


def test_the_gaps_are_bounded_and_the_counts_hold_all() -> None:
    kept = places.Places()
    for i in range(ledger.MAX_GAPS + 25):
        kept.extend(places.of_cookies(f"{BASE}/p{i}", f"c{i}=v"))
    doc = ledger.Ledger().document(kept)
    assert doc is not None
    assert len(doc["gaps"]) == ledger.MAX_GAPS and doc["gaps_left_out"] == 25
    assert doc["not_tested"] == ledger.MAX_GAPS + 25


def test_a_finding_is_read_back_onto_its_place() -> None:
    kept = _kept(places.of_address(f"{BASE}/list?sort=asc&page=2"))
    sort = next(p for p in kept if p.name == "sort")
    page = next(p for p in kept if p.name == "page")
    held = ledger.Ledger()
    held.say("input_reflection", sort, ledger.WITH_PAGE)
    held.say("input_reflection", page, ledger.WITH_PAGE)
    held.overlay(
        [
            SimpleNamespace(test_class="input_reflection", endpoint="/list", param="sort"),
            # Of another family, or about nothing by name: read onto no place.
            SimpleNamespace(test_class="open_redirect", endpoint="/list", param="page"),
            SimpleNamespace(test_class="input_reflection", endpoint="/list", param=""),
        ]
    )
    assert held.said("input_reflection", sort) == ledger.FINDING
    assert held.said("input_reflection", page) == ledger.WITH_PAGE


def test_the_rounds_of_a_pentest_are_read_together() -> None:
    kept = _kept(
        places.of_cookies(f"{BASE}/", "theme=dark"),
        places.of_cookies(f"{BASE}/", "lang=en"),
        places.of_cookies(f"{BASE}/", "cart=3"),
    )
    theme, lang, cart = list(kept)
    first, second = ledger.Ledger(), ledger.Ledger()
    first.say("input_reflection", theme, ledger.CLEAN)
    first.say("input_reflection", lang, ledger.NOT_SENT, place_probes.BEYOND_THE_BOUND)
    # A later, narrower round got to another place and not to the first.
    second.say("input_reflection", theme, ledger.NOT_SENT, place_probes.BEYOND_THE_BOUND)
    second.say("input_reflection", lang, ledger.FINDING)
    stored = kept.document()
    both = ledger.across([(stored, first.document(kept)), (stored, second.document(kept))])
    assert both["places"] == 3 and both["tested"] == 2 and both["not_tested"] == 1
    assert both["why_not"] == {ledger.NO_FAMILY_FITS: 1}
    # A scan made before the ledger, or one with none: read as nothing.
    assert ledger.across([(stored, None), (None, {"by_place": "c"})])["places"] == 0


def test_the_places_left_out_of_a_check_say_why() -> None:
    kept = _kept(
        places.of_cookies(f"{BASE}/", "theme=dark"),
        places.of_cookies(f"{BASE}/admin/x", "role=1"),
        places.of_cookies(f"{BASE}/", "lang=en"),
        places.of_json("POST", f"{BASE}/api/x", {"a": "b"}),
    )
    client = _client(lambda m, u, h: (200, {"Content-Type": "text/html"}, "ok"))
    client.excluded_paths = ("/admin",)
    chosen, left = place_probes.considered(kept, client, most=1, family="input_reflection")
    assert [p.name for p in chosen] == ["theme"]
    why = {p.name: reason for p, reason in left}
    assert why == {
        "role": place_probes.EXCLUDED,
        "lang": place_probes.BEYOND_THE_BOUND,
        "a": place_probes.NEEDS_BOTH_KEYS,
    }


def test_a_query_parameter_is_asked_with_its_page() -> None:
    """The checks that work page by page say nothing place by place: of the
    pages one was run on, the query parameters were asked with their page —
    and of a page it was not run on, they were not."""
    kept = _kept(
        places.of_address(f"{BASE}/list?sort=asc"),
        places.of_address(f"{BASE}/search?q=shoes"),
    )
    doc = runner._ledger_of(
        ledger.Ledger(),
        kept,
        [],
        {"input_reflection": [f"{BASE}/list?sort=asc"], "security_headers": [f"{BASE}/search"]},
        None,
    )
    assert doc is not None
    assert doc["tested"] == 1 and doc["not_tested"] == 1
    assert doc["families"]["input_reflection"]["with_page"] == 1
    assert "security_headers" not in doc["families"]  # it asks about no parameter
    assert [g["name"] for g in doc["gaps"]] == ["q"]


@pytest.fixture
def reading_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ReadsItsReferer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()


def test_a_scan_keeps_its_ledger(db, make_project, make_user, login, reading_server) -> None:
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
    out = reader.get(f"/api/scans/{scan.id}/ledger")
    assert out.status_code == 200, out.text
    doc = out.json()
    known = reader.get(f"/api/scans/{scan.id}/places").json()
    assert doc["places"] == len(known["places"]) > 0
    assert doc["tested"] + doc["not_tested"] == doc["places"] and doc["tested"] > 0
    reflection = doc["families"]["input_reflection"]
    # The Referer header is written into the page: a finding at that place.
    assert reflection["finding"] >= 1
    # Every place this small site has was got through at by some test.
    assert reflection["finding"] + reflection["clean"] + reflection["with_page"] >= 4
    assert reflection["label"] == "Input reflection"
    assert not [g for g in doc["gaps"] if g["name"] == "sort"]
    assert sum(doc["why_not"].values()) == doc["not_tested"]
    assert "by_place" not in doc  # the stored form of it, not a reader's
    assert "light" not in out.text and "asc" not in out.text  # no value is kept


def test_a_scan_made_before_the_ledger_reads_as_none(db, make_project, make_user, login) -> None:
    target = _ready_scannable_target(db, make_project, 1)
    plan = build_plan(ScanProfile.FULL, ScanIntensity.PASSIVE, target)
    scan = _approved_scan(db, target, plan)
    out = login(make_user(Role.TESTER)).get(f"/api/scans/{scan.id}/ledger")
    assert out.status_code == 200, out.text
    assert out.json()["places"] == 0 and out.json()["gaps"] == []


def test_the_reports_method_says_what_was_not_tested() -> None:
    """Written from the ledgers, not by hand — and nothing is said where no
    scan kept one."""
    from app.reporting.i18n import method_text

    said = method_text(
        {"coverage": {"places_known": 412, "places_tested": 388, "places_not_tested": 24}}, "en"
    )
    assert "412 places" in said and "388 of them" in said and "24 were not tested" in said
    whole = method_text(
        {"coverage": {"places_known": 9, "places_tested": 9, "places_not_tested": 0}}, "en"
    )
    assert "9 places" in whole and "were not tested" not in whole
    assert "places" not in method_text({"coverage": {"places_known": 0}}, "en")
    assert "412 tempat" in method_text(
        {"coverage": {"places_known": 412, "places_tested": 388, "places_not_tested": 24}}, "id"
    )


def test_a_reports_dataset_reads_a_targets_ledgers_together(db, make_project) -> None:
    from app.reporting.dataset import _places_tested

    target = _ready_scannable_target(db, make_project, 1)
    kept = _kept(
        places.of_cookies(f"{BASE}/", "theme=dark"), places.of_cookies(f"{BASE}/", "lang=en")
    )
    theme, lang = list(kept)
    stored = kept.document()
    for asked in (theme, lang):
        held = ledger.Ledger()
        held.say("input_reflection", asked, ledger.CLEAN)
        scan = _approved_scan(
            db, target, build_plan(ScanProfile.FULL, ScanIntensity.PASSIVE, target)
        )
        scan.places, scan.ledger = stored, held.document(kept)
    db.commit()
    assert _places_tested(db, [target.id]) == {
        "places_known": 2,
        "places_tested": 2,
        "places_not_tested": 0,
    }
    assert _places_tested(db, [])["places_known"] == 0
