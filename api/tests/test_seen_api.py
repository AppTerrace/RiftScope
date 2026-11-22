"""The application's own API as the scan's browser saw its scripts call it
(app/scanning/seen_api.py): what is kept of a call, and the way from a scan
to the Function Catalog — where each function waits for a person.

The crawl is given what a browser showed, so none of this needs one; that a
real browser's calls arrive here is in tests/test_render.py.
"""

from datetime import UTC, datetime

from sqlalchemy import select

from app.enums import ScanStatus
from app.models import CatalogFunction, Scan, User
from app.rbac import Role
from app.scanning import render, seen_api
from app.specs.parsers import parse_har
from tests.test_render import ORIGIN, _crawl

SHELL = {"/": "<html><div id=app></div></html>"}


def _an_application_drawn_in_the_browser() -> dict[str, render.Rendered]:
    return {
        "/": render.Rendered(
            url=ORIGIN + "/",
            requests=[
                ("GET", ORIGIN + "/", "document"),
                ("GET", ORIGIN + "/static/app.js", "script"),
                ("GET", ORIGIN + "/logo.png", "image"),
                ("GET", ORIGIN + "/api/orders/17?expand=lines&token=tok-PRIVATE-1", "fetch"),
                ("GET", ORIGIN + "/api/orders/18?expand=lines", "fetch"),
                ("GET", ORIGIN + "/api/me", "xhr"),
                ("GET", "https://cdn.example.net/api/track?u=7", "fetch"),
            ],
            # What its script tried to send, and the browser did not let through.
            writes=[("POST", ORIGIN + "/api/orders"), ("POST", "https://other.example/collect")],
        )
    }


def test_the_calls_of_a_pages_script_are_kept_by_their_shape() -> None:
    crawler, _rendered = _crawl(SHELL, _an_application_drawn_in_the_browser())
    assert list(crawler.seen_api.calls) == [
        ("GET", ORIGIN + "/api/orders/17?expand=&token="),
        ("GET", ORIGIN + "/api/orders/18?expand="),
        ("GET", ORIGIN + "/api/me"),
        ("POST", ORIGIN + "/api/orders"),
    ]
    doc = seen_api.document(crawler.seen_api, masked=lambda text: text)
    assert doc is not None and seen_api.count(doc) == 4
    # No value of a parameter is in what is stored — nor any header's.
    assert "tok-PRIVATE-1" not in str(doc) and "lines" not in str(doc)
    assert all(entry["request"]["headers"] == [] for entry in doc["log"]["entries"])

    # Read as a person's own recording is: two orders are one function, and
    # the write is a function whose body nobody has seen.
    functions = {(f.method, f.path): f for f in parse_har(doc, "app.example.test")}
    assert sorted(functions) == [
        ("GET", "/api/me"),
        ("GET", "/api/orders/{id}"),
        ("POST", "/api/orders"),
    ]
    order = functions[("GET", "/api/orders/{id}")]
    assert [(p["name"], p["in"]) for p in order.params] == [
        ("id", "path"),
        ("expand", "query"),
        ("token", "query"),
    ]
    # Who a function is for is not guessed from the scan having been signed
    # in: a browser sends its session to what is public too.
    assert {f.role_required for f in functions.values()} == {""}
    assert functions[("POST", "/api/orders")].params == []


def test_pages_drawn_by_the_server_have_no_calls_to_keep() -> None:
    """The sound twin: a browser that showed pages, their scripts and their
    pictures, and no script asking for data."""
    shown = {
        "/": render.Rendered(
            url=ORIGIN + "/",
            links=[ORIGIN + "/about"],
            requests=[
                ("GET", ORIGIN + "/", "document"),
                ("GET", ORIGIN + "/static/site.js", "script"),
                ("GET", ORIGIN + "/static/site.css", "stylesheet"),
                ("GET", "https://cdn.example.net/lib.js", "script"),
            ],
        )
    }
    crawler, _rendered = _crawl({**SHELL, "/about": "<html>About</html>"}, shown)
    assert crawler.seen_api.calls == {}
    assert seen_api.document(crawler.seen_api, masked=str) is None


def test_the_scans_own_secrets_are_masked_and_the_calls_bounded() -> None:
    seen = seen_api.Seen(lambda url: url.startswith(ORIGIN))
    seen.add("GET", ORIGIN + "/api/sessions/SESSION-OF-THE-SCAN/items", "fetch")
    for n in range(seen_api.MAX_CALLS + 5):
        seen.add("GET", f"{ORIGIN}/api/thing-{n}", "fetch")
    assert len(seen.calls) == seen_api.MAX_CALLS and seen.left_out == 6
    doc = seen_api.document(
        seen, masked=lambda text: text.replace("SESSION-OF-THE-SCAN", "[MASKED]")
    )
    assert doc is not None and doc["left_out"] == 6
    assert "SESSION-OF-THE-SCAN" not in str(doc)
    # Not a call: the polling of a real-time connection…
    before = len(seen.calls)
    seen.add("GET", ORIGIN + "/basket/socket.io/?EIO=4&transport=polling&t=PqRs", "xhr")
    seen.add("POST", ORIGIN + "/socket.io/?EIO=4&transport=polling&t=PqRt&sid=x")
    assert len(seen.calls) == before
    # …something that is not an address, or no request of a script.
    assert seen_api.shape("GET", "javascript:void(0)") is None
    assert seen_api.shape("GET", "http://[bad") is None


def _scan_that_saw(db, target, calls: list[tuple[str, str]] | None) -> Scan:
    seen = seen_api.Seen(lambda url: True)
    for method, url in calls or []:
        seen.add(method, url)
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=db.scalars(select(User)).first().id,
        status=ScanStatus.COMPLETED,
        finished_at=datetime.now(UTC),
        seen_api=seen_api.document(seen, masked=str),
    )
    db.add(scan)
    db.commit()
    return scan


def test_a_person_sends_the_calls_to_the_catalog_where_each_waits(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    base = target.base_url
    scan = _scan_that_saw(
        db,
        target,
        [
            ("GET", f"{base}/rest/basket/5"),
            ("GET", f"{base}/rest/products/search?q=apple"),
            ("POST", f"{base}/api/BasketItems"),
            ("GET", "https://elsewhere.example/api/x"),  # not this target's host
        ],
    )
    login(make_user(Role.LEAD))

    r = client.post(f"/api/scans/{scan.id}/seen-api/import")
    assert r.status_code == 201, r.text
    spec = r.json()
    assert spec["source_format"] == "har" and spec["filename"].startswith("seen-by-scan-")
    by = {(f["method"], f["path"]): f for f in spec["functions"]}
    assert sorted(by) == [
        ("GET", "/rest/basket/{id}"),
        ("GET", "/rest/products/search"),
        ("POST", "/api/BasketItems"),
    ]
    # Each waits for a person: nothing is approved by being seen.
    assert all(f["status"] == "pending" for f in spec["functions"])
    assert {f["source_section"] for f in spec["functions"]} == {"Seen by the scan's browser"}
    assert "apple" not in r.text

    # A later scan that saw one call more adds that call, and no function twice.
    later = _scan_that_saw(
        db, target, [("GET", f"{base}/rest/basket/9"), ("GET", f"{base}/api/Quantitys")]
    )
    r = client.post(f"/api/scans/{later.id}/seen-api/import")
    assert r.status_code == 201, r.text
    assert [(f["method"], f["path"]) for f in r.json()["functions"]] == [("GET", "/api/Quantitys")]
    # …and once the catalog holds them all, there is nothing to send.
    r = client.post(f"/api/scans/{later.id}/seen-api/import")
    assert r.status_code == 409 and "already holds" in r.json()["detail"]
    rows = db.scalars(select(CatalogFunction).where(CatalogFunction.target_id == target.id)).all()
    assert len(rows) == 4


def test_a_scan_that_saw_no_call_has_none_to_send_and_a_viewer_may_not_send(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    none = _scan_that_saw(db, target, None)
    some = _scan_that_saw(db, target, [("GET", f"{target.base_url}/api/me")])
    login(make_user(Role.LEAD))
    r = client.post(f"/api/scans/{none.id}/seen-api/import")
    assert r.status_code == 409 and "saw no call" in r.json()["detail"]

    login(make_user(Role.CLIENT_VIEWER))
    assert client.post(f"/api/scans/{some.id}/seen-api/import").status_code in (403, 404)
    assert db.scalars(select(CatalogFunction)).all() == []
