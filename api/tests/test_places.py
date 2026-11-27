"""One list of places (app/scanning/places.py), and the read-only probes at
the places they did not reach (app/scanning/place_probes.py).

For each thing reported, the neighbouring thing that must not be.
"""

from __future__ import annotations

import html
import http.server
import json
import re
import threading
from dataclasses import replace
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from app.enums import ScanIntensity, ScanProfile, ScanStatus, Severity, TestClass
from app.rbac import Role
from app.scanning import api_attacks, attacks, place_probes, places, runner, wordlists
from app.scanning import settings as scan_settings
from app.scanning.checks import CheckContext
from app.scanning.planner import build_plan, estimate_requests

from .test_scan_checks import HOST, _client
from .test_scan_engine import _approved_scan
from .test_scans import _ready_scannable_target

BASE = f"https://{HOST}"


def _html(body: str, status: int = 200, **headers):
    return status, {"Content-Type": "text/html; charset=utf-8", **headers}, body


def _recording():
    """A target that answers everything, and what it was asked."""
    asked: list[tuple[str, str, dict, bytes | None]] = []

    def sender(m, u, t, h=None, b=None):
        asked.append((m, u, dict(h or {}), b))
        return 200, {"Content-Type": "text/html"}, "<html>ok</html>"

    client = _client(lambda m, u, h: _html("ok"))
    client.sender = sender
    # Both keys: a form sent by POST is one a scan may send.
    client.ctx = replace(client.ctx, allow_destructive=True)
    return client, asked


# ── a place sends what the older points sent ─────────────────────────────────


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_form_field_as_a_place_sends_byte_for_byte_what_its_point_sent(method) -> None:
    point = attacks.Point(
        method,
        f"{BASE}/search",
        (("q", "shoes"), ("page", "2"), ("note", "café & co")),
        "q",
        cookie="theme=dark",
        page=f"{BASE}/catalogue?x=1",
        charset="iso-8859-1",
    )
    place = places.of_point(point)
    assert (place.kind, place.changes_state) == (
        (places.QUERY, False) if method == "GET" else (places.FORM, True)
    )
    client, asked = _recording()
    for value in ("shoes", "x' AND 1=1-- ", 'ü<>"', ""):
        point.send(client, value)
        place.send(client, value)
        assert asked[-2] == asked[-1], value
    assert place.value == point.value and place.where() == point.where()
    assert place.path == point.path and place.name == point.name


def test_a_place_answers_to_what_the_injection_routines_ask_of_a_point() -> None:
    """A header is tested by what tests a form field: the SQL routine is
    handed a place and finds the injection."""

    def target(m, u, h):
        came_from = h.get("Referer", "")
        if "'\"(" in came_from:
            return _html("You have an error in your SQL syntax near ''\"(' at line 1", 500)
        return _html("<html>welcome</html>")

    client = _client(target)
    place = next(p for p in places.of_headers(f"{BASE}/") if p.name == "Referer")
    finding = attacks._sql_point(client, place)  # type: ignore[arg-type]
    assert finding is not None and finding.cwe == "CWE-89"
    assert "request header" in finding.evidence


# ── where places come from ───────────────────────────────────────────────────


def test_the_parameters_of_an_address_and_the_names_it_is_known_to_take() -> None:
    found = places.of_address(f"{BASE}/list?sort=asc&page=2#top", names=("page", "filter"))
    assert [(p.name, p.sample) for p in found] == [("sort", "asc"), ("page", "2"), ("filter", "")]
    assert all(p.kind == places.QUERY and p.url == f"{BASE}/list" for p in found)
    sent = found[0].request("x y")
    assert sent.url == f"{BASE}/list?sort=x+y&page=2&filter=" and sent.body is None
    assert places.of_address("mailto:someone@example.test") == []


@pytest.mark.parametrize(
    ("path", "held"),
    [
        ("/orders/17", ["17"]),
        (
            "/orders/17/items/9c2d1f0a-1111-2222-3333-444455556666",
            ["9c2d1f0a-1111-2222-3333-444455556666", "17"],
        ),  # noqa: E501
        ("/download/report.pdf", ["report.pdf"]),
        ("/u/a8Kx02LmQ9zT/profile", ["a8Kx02LmQ9zT"]),
        ("/about/team", []),  # words name a kind of page, not a value
        ("/static/app.9f8e7d6c5b4a.js", []),  # what the page is made of
        ("/", []),
        ("/a/1/b/2/c/3", ["3", "2"]),  # a few an address: the last ones
    ],
)
def test_the_segments_of_a_path_that_hold_a_value(path, held) -> None:
    found = places.of_path(f"{BASE}{path}?x=1#frag")
    assert [p.sample for p in found] == held
    assert all(p.kind == places.PATH and p.method == "GET" for p in found)


def test_a_value_in_a_path_segment_cannot_become_more_segments() -> None:
    place = places.of_path(f"{BASE}/files/17/report.pdf?v=2")[0]
    assert place.sample == "report.pdf" and place.shown_name == "path segment 3"
    sent = place.request("../../etc/passwd")
    assert sent.url == f"{BASE}/files/17/..%2F..%2Fetc%2Fpasswd?v=2"
    assert place.where() == "GET /files/17/report.pdf (path segment)"


def test_a_header_stays_one_line_and_the_scan_goes_on_saying_who_it_is() -> None:
    referer, forwarded, agent = places.of_headers(f"{BASE}/a?b=1", user_agent="RiftScope/1.0")
    assert (referer.name, forwarded.name, agent.name) == places.PROBED_HEADERS
    assert referer.request("x\r\nX-Injected: 1").headers == {"Referer": "x X-Injected: 1"}
    assert agent.request("<probe>").headers == {"User-Agent": "RiftScope/1.0 <probe>"}
    # What an injection routine appends to the value it found stays as written.
    assert agent.request("RiftScope/1.0'").headers == {"User-Agent": "RiftScope/1.0'"}


def test_the_cookies_an_answer_set_other_than_the_session() -> None:
    set_cookie = "theme=dark; Path=/\nPHPSESSID=abc123; HttpOnly\nlang=en\nbasket=77; Secure"
    found = places.of_cookies(f"{BASE}/", set_cookie, session_names=["basket"])
    assert [p.name for p in found] == ["theme", "lang"]
    sent = found[0].request("a b;c'")
    # The others go back as they came; the value cannot end the cookie.
    assert sent.headers == {"Cookie": "theme=a%20b%3Bc'; PHPSESSID=abc123; lang=en; basket=77"}
    assert places.of_cookies(f"{BASE}/", "") == []


def test_the_fields_of_a_json_body() -> None:
    body = {
        "email": "a@example.test",
        "address": {"city": "Bandung", "zip": 40111},
        "items": [{"sku": "A1", "qty": 2}, {"sku": "B2", "qty": 1}],
        "subscribed": True,
        "note": None,
    }
    found = places.of_json("POST", f"{BASE}/api/orders", body)
    assert [p.name for p in found] == [
        "email",
        "address.city",
        "address.zip",
        "items.0.sku",
        "items.0.qty",
    ]  # noqa: E501
    assert all(p.kind == places.JSON and p.changes_state for p in found)
    sent = found[1].request("x'")
    assert sent.headers["Content-Type"] == "application/json"
    assert json.loads(sent.body) == {**body, "address": {"city": "x'", "zip": 40111}}
    listed = found[4].request("9")
    assert json.loads(listed.body)["items"] == [{"sku": "A1", "qty": "9"}, {"sku": "B2", "qty": 1}]
    # A person can say a function that is sent by POST only reads.
    assert not places.of_json("POST", f"{BASE}/api/search", {"q": "a"}, changes_state=False)[
        0
    ].changes_state  # noqa: E501
    assert places.of_json("POST", f"{BASE}/x", "just text") == []


def test_a_multipart_field() -> None:
    place = places.Place(
        "POST", f"{BASE}/profile", places.MULTIPART, "bio", "hi", (("name", "A"), ("bio", "hi"))
    )
    sent = place.request('x"\r\ny')
    assert sent.headers["Content-Type"].startswith("multipart/form-data; boundary=")
    assert (
        b'name="bio"\r\n\r\nx"\r\ny\r\n' in sent.body and b'name="name"\r\n\r\nA\r\n' in sent.body
    )


def test_the_parameters_of_a_function_that_is_read() -> None:
    reads = api_attacks.ApiFunction(
        "GET", "/api/users/{id}/orders/{orderId}", ("status",), function_id="f1"
    )
    found = places.of_function(reads, f"{BASE}/v2", api_attacks.sample)
    assert [(p.kind, p.name, p.sample) for p in found] == [
        (places.PATH, "#3", "1"),
        (places.PATH, "#5", "1"),
        (places.QUERY, "status", "1"),
    ]
    assert all(p.function_id == "f1" and p.source == places.FUNCTION for p in found)
    assert found[0].request("7").url == f"{BASE}/v2/api/users/7/orders/1"
    writes = api_attacks.ApiFunction("POST", "/api/users/{id}")
    assert places.of_function(writes, BASE, api_attacks.sample) == []


# ── the list of one run ──────────────────────────────────────────────────────


def test_a_place_is_kept_once_however_many_pages_show_it() -> None:
    kept = places.Places()
    assert kept.extend(places.of_address(f"{BASE}/orders/17?tab=", names=())) == 1
    assert (
        kept.extend(places.of_address(f"{BASE}/orders/18?tab=items")) == 0
    )  # the same kind of page
    assert kept.extend(places.of_path(f"{BASE}/orders/17")) == 1
    assert kept.extend(places.of_path(f"{BASE}/orders/18")) == 0
    assert len(kept) == 2 and kept.counts() == {"query": 1, "path": 1}
    # First seen with nothing in it, it takes the value a later sighting has.
    assert next(iter(kept)).sample == "items"


def test_the_list_says_when_it_was_cut_short() -> None:
    kept = places.Places(most=3)
    for n in range(5):
        kept.extend(places.of_address(f"{BASE}/p{n}?a=1"))
    assert len(kept) == 3 and kept.left_out == 2
    assert kept.document()["left_out"] == 2
    assert places.Places().document() is None


def test_what_is_stored_of_a_place_holds_no_value() -> None:
    kept = places.Places()
    kept.extend(places.of_address(f"{BASE}/account?token=hunter2-secret-value&id=4411"))
    kept.extend(places.of_cookies(f"{BASE}/", "theme=dark-secret-pref\nlang=en"))
    kept.extend(places.of_json("POST", f"{BASE}/api/pay", {"card": "4111111111111111"}))
    kept.extend(places.of_path(f"{BASE}/orders/98765"))
    doc = kept.document(masked=lambda text: text.replace("account", "[masked]"))
    stored = json.dumps(doc)
    for value in ("hunter2", "4411", "dark-secret", "4111111111111111", "98765"):
        assert value not in stored
    by_name = {p["name"]: p for p in doc["places"]}
    assert by_name["id"]["holds"] == "a whole number"
    assert by_name["token"]["path"] == "/[masked]"
    assert by_name["card"] == {
        "method": "POST",
        "path": "/api/pay",
        "kind": "json",
        "name": "card",
        "holds": "a whole number",
        "source": "browser",
        "changes_state": True,
    }
    assert by_name["path segment 2"]["path"] == "/orders/{n}"
    assert places.count(doc) == len(kept) and places.count(None) == 0


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("", "nothing"),
        ("42", "a whole number"),
        ("3.50", "a number"),
        ("9c2d1f0a-1111-2222-3333-444455556666", "a UUID"),
        ("TRUE", "true or false"),
        ("https://example.test/x", "an address"),
        ("a@example.test", "an e-mail address"),
        ("docs/report.pdf", "a path or a file name"),
        ("eyJhbGciOiJIUzI1NiJ9abcDEF123", "something made by a generator"),
        ("shoes", "a word"),
        ("red shoes", "text"),
    ],
)
def test_the_kind_of_thing_a_value_is(value, kind) -> None:
    assert places.value_shape(value) == kind


# ── the probes, beyond the query ─────────────────────────────────────────────


def _probe(tc, handler, place, **ctx):
    client = _client(handler)
    return list(place_probes.run(tc, client, place, CheckContext(**ctx))), client


def _only(found):
    assert len(found) == 1, [f.title for f in found]
    return found[0]


def test_a_path_segment_written_back_unencoded_is_reported() -> None:
    def not_found(m, u, h):
        # The page for what is not there says what was asked for, as it came.
        return _html(
            f"<html><p>No order {unquote(urlsplit(u).path.rsplit('/', 1)[1])}</p></html>", 404
        )

    place = places.of_path(f"{BASE}/orders/17")[0]
    f = _only(_probe(TestClass.INPUT_REFLECTION, not_found, place)[0])
    assert (f.cwe, f.endpoint, f.param) == ("CWE-79", "/orders/17", "path segment 2")
    assert f.title == "Unescaped reflection of segment 2 of the path"
    assert "The value of segment 2 of the path is written back" in f.description
    assert "rs-place-field" not in f.title + f.description + f.evidence


def test_a_path_segment_written_back_encoded_is_not() -> None:
    def careful(m, u, h):
        said = html.escape(unquote(urlsplit(u).path.rsplit("/", 1)[1]), quote=True)
        return _html(f"<html><p>No order {said}</p></html>", 404)

    place = places.of_path(f"{BASE}/orders/17")[0]
    assert _probe(TestClass.INPUT_REFLECTION, careful, place)[0] == []


def test_a_request_header_written_into_the_page_is_reported() -> None:
    def greets(m, u, h):
        return _html(f"<html><a href='{h.get('Referer', '/')}'>Back</a></html>")

    referer = places.of_headers(f"{BASE}/thanks")[0]
    f = _only(_probe(TestClass.INPUT_REFLECTION, greets, referer)[0])
    assert f.param == "Referer (request header)" and f.endpoint == "/thanks"
    assert f.title == "Unescaped reflection of the request header Referer"
    # A header the page does not read says nothing.
    forwarded = places.of_headers(f"{BASE}/thanks")[1]
    assert _probe(TestClass.INPUT_REFLECTION, greets, forwarded)[0] == []


def _cookie(headers: dict, name: str) -> str:
    for pair in headers.get("Cookie", "").split("; "):
        if pair.startswith(f"{name}="):
            return unquote(pair.split("=", 1)[1])
    return ""


def test_a_cookie_that_reaches_a_query_is_reported_as_a_database_error() -> None:
    def shop(m, u, h):
        if "'" in _cookie(h, "currency"):
            return _html(
                '<html>ERROR: unterminated quoted string at or near "\'" LINE 1: SELECT</html>', 500
            )  # noqa: E501
        return _html("<html>prices</html>", **{"Set-Cookie": "currency=EUR"})

    place = _only(places.of_cookies(f"{BASE}/shop", "currency=EUR"))
    f = _only(_probe(TestClass.INPUT_REFLECTION, shop, place)[0])
    assert (f.cwe, f.severity, f.param) == ("CWE-89", Severity.HIGH, "currency (cookie)")
    assert f.title == "The cookie currency causes a database error (possible SQL injection)"
    assert "GET /shop (cookie)" in f.evidence


def test_a_page_that_shows_a_database_error_to_everyone_is_not_the_cookies_doing() -> None:
    def broken(m, u, h):
        return _html(
            '<html>ERROR: unterminated quoted string at or near "\'" LINE 1: SELECT</html>', 500
        )  # noqa: E501

    place = _only(places.of_cookies(f"{BASE}/shop", "currency=EUR"))
    assert _probe(TestClass.INPUT_REFLECTION, broken, place)[0] == []


_EXPRESSION = re.compile(r"\{\{(\d+)\*(\d+)\}\}")


def test_a_cookie_run_as_a_template_expression_is_reported() -> None:
    def greets(m, u, h):
        name = _EXPRESSION.sub(lambda x: str(int(x.group(1)) * int(x.group(2))), _cookie(h, "nick"))
        return _html(f"<html>Hello {html.escape(name)}</html>")

    place = _only(places.of_cookies(f"{BASE}/", "nick=guest"))
    found, client = _probe(TestClass.INJECTION_PROBES, greets, place)
    f = _only(found)
    assert (f.cwe, f.param) == ("CWE-1336", "nick (cookie)")
    assert f.title == "The cookie nick is evaluated as a template expression"
    # A cookie that names no file is not asked for one.
    assert len(client.records) == 1


def test_a_file_named_in_the_path_that_climbs_out_is_reported() -> None:
    def serves(m, u, h):
        name = unquote(urlsplit(u).path.split("/download/", 1)[1])
        if name.endswith("etc/passwd"):
            return 200, {"Content-Type": "text/plain"}, "root:x:0:0:root:/root:/bin/bash\n"
        return 200, {"Content-Type": "application/pdf"}, "%PDF-1.7"

    place = _only(places.of_path(f"{BASE}/download/report.pdf"))
    f = _only(_probe(TestClass.INJECTION_PROBES, serves, place)[0])
    assert (f.cwe, f.param, f.endpoint) == ("CWE-22", "path segment 2", "/download/report.pdf")
    assert f.title == "Segment 2 of the path reads files outside the application (path traversal)"
    # An id in the path names no file: one request, the template value.
    order = places.of_path(f"{BASE}/orders/17")[0]
    _found, client = _probe(TestClass.INJECTION_PROBES, serves, order)
    assert len(client.records) == 1


def test_an_address_named_for_what_it_does_is_left_alone() -> None:
    place = places.of_path(f"{BASE}/basket/remove/17")[0]
    found, client = _probe(TestClass.INPUT_REFLECTION, lambda m, u, h: _html("ok"), place)
    assert found == [] and client.records == []


def test_which_places_a_run_asks_about() -> None:
    kept = places.Places()
    kept.extend(places.of_headers(f"{BASE}/"))
    kept.extend(places.of_cookies(f"{BASE}/", "theme=dark"))
    kept.extend(places.of_path(f"{BASE}/orders/17"))
    kept.extend(places.of_path(f"{BASE}/admin/users/4"))
    kept.extend(places.of_address(f"{BASE}/search?q=a"))  # the query has its own checks
    kept.extend(places.of_json("POST", f"{BASE}/api/x", {"a": "b"}))  # never by a scan that reads
    client = _client(lambda m, u, h: _html("ok"))
    client.excluded_paths = ("/admin",)
    chosen = place_probes.chosen(kept, client)
    assert [p.kind for p in chosen] == ["path", "cookie", "header", "header", "header"]
    assert all(p.method == "GET" and "/admin" not in p.url for p in chosen)
    assert len(place_probes.chosen(kept, client, most=2)) == 2


def test_the_estimate_counts_them() -> None:
    """(What each place costs is the tactics' to say: tests/test_tactics.py.)"""
    both = {TestClass.INPUT_REFLECTION, TestClass.INJECTION_PROBES}
    assert place_probes.request_bound({TestClass.SECURITY_HEADERS}, 5) == 0
    one = place_probes.request_bound({TestClass.INPUT_REFLECTION}, 1)
    assert 0 < one < place_probes.request_bound(both, 1)
    # Never more places than a run asks about, however many addresses it visits.
    assert place_probes.request_bound(both, 500) == place_probes.request_bound(both, 5000)
    wl = wordlists.DEFAULTS
    with_them = estimate_requests([TestClass.INPUT_REFLECTION], wl, urls=1)
    assert with_them - estimate_requests([], wl, urls=1) >= one


# ── a whole scan ─────────────────────────────────────────────────────────────


class _ReadsItsReferer(http.server.BaseHTTPRequestHandler):
    """A small site: a home page that links an order, sets a cookie that is
    not the session, and writes where the visitor came from into the page."""

    def log_message(self, *args):  # silence
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        query = parse_qs(urlsplit(self.path).query)
        self.send_response(200 if path in ("/", "/orders/17", "/list") else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Set-Cookie", "theme=light; Path=/")
        self.end_headers()
        back = self.headers.get("Referer", "/")
        sort = query.get("sort", ["asc"])[0]
        body = (
            "<html><head><title>Shop</title></head><body>"
            f'<a href="/orders/17">Order</a> <a href="/list?sort={sort}">List</a>'
            f"<p>You came from {back}</p></body></html>"
        )
        self.wfile.write(body.encode())


@pytest.fixture
def reading_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ReadsItsReferer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()


def test_a_scan_asks_about_its_places_and_keeps_their_shape(
    db, make_project, make_user, login, reading_server
) -> None:
    target = _ready_scannable_target(db, make_project, reading_server)
    plan = build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        target,
        settings=scan_settings.ScanSettings(rate_active=50, crawl_max_pages=10),
        crawl=True,
    )
    assert any("Beyond query parameters" in note for note in plan.notes)
    scan = _approved_scan(db, target, plan)
    runner.execute(db, scan, detach=False)
    assert scan.status == ScanStatus.COMPLETED, scan.error

    from app.models import Finding

    found = db.query(Finding).filter(Finding.target_id == target.id).all()
    by_param = {f.param: f for f in found if f.cwe == "CWE-79"}
    assert "Referer (request header)" in by_param, sorted(by_param)
    assert by_param["Referer (request header)"].test_class == "input_reflection"

    out = login(make_user(Role.TESTER)).get(f"/api/scans/{scan.id}/places")
    assert out.status_code == 200, out.text
    doc = out.json()
    kinds = {(p["kind"], p["name"]) for p in doc["places"]}
    assert ("header", "Referer") in kinds and ("cookie", "theme") in kinds
    assert ("path", "path segment 2") in kinds and ("query", "sort") in kinds
    assert doc["by_kind"]["header"] >= 3 and doc["left_out"] == 0
    assert "light" not in out.text and "asc" not in out.text  # no value is kept


# ── with both keys: the classes that attack a place of any kind ──────────────


def _two_keys(handler):
    client = _client(handler)
    client.ctx = replace(client.ctx, allow_destructive=True)
    return client


_SQL_ERROR = "You have an error in your SQL syntax; check the manual near ''\"(' at line 1"


def test_a_cookie_is_attacked_as_a_form_field_is() -> None:
    from app.enums import DestructiveClass

    def shop(m, u, h):
        if "'" in _cookie(h, "currency"):
            return _html(f"<html>{_SQL_ERROR}</html>", 500)
        return _html("<html>prices in EUR</html>")

    client = _two_keys(shop)
    place = _only(places.of_cookies(f"{BASE}/shop", "currency=EUR"))
    f = attacks.check_place(DestructiveClass.ACTIVE_SQL_INJECTION, client, place)
    assert f is not None and f.cwe == "CWE-89"
    assert f.title == "The cookie currency causes a database error (possible SQL injection)"
    assert (f.endpoint, f.param) == ("/shop", "currency (cookie)")
    assert "GET /shop (cookie)" in f.evidence and "rs-place-field" not in f.title + f.evidence
    # Once a run: the place is not attacked again by the same class.
    assert attacks.check_place(DestructiveClass.ACTIVE_SQL_INJECTION, client, place) is None


def test_a_field_of_a_body_a_script_sends_is_attacked() -> None:
    from app.enums import DestructiveClass

    def api(m, u, h):
        return _html("ok")

    sent: list[tuple[str, str, bytes | None]] = []
    client = _two_keys(api)
    whole = client.sender

    def recording(m, u, t, h=None, b=None):
        sent.append((m, u, b))
        body = (b or b"").decode()
        if m == "POST" and "'" in json.loads(body or "{}").get("user", {}).get("email", ""):
            return 500, {"Content-Type": "text/html"}, f"<html>{_SQL_ERROR}</html>"
        return whole(m, u, t, h, b)

    client.sender = recording
    found = places.of_body(
        "POST", f"{BASE}/api/subscribe", "application/json; charset=utf-8",
        json.dumps({"user": {"email": "a@example.test"}, "plan": 2}),
    )  # fmt: skip
    assert [(p.kind, p.name, p.changes_state) for p in found] == [
        ("json", "user.email", True),
        ("json", "plan", True),
    ]
    f = attacks.check_place(DestructiveClass.ACTIVE_SQL_INJECTION, client, found[0])
    assert f is not None and f.param == "user.email (JSON field)"
    assert f.title.startswith("The JSON field user.email causes a database error")
    # Every request kept the rest of the document as the script sent it.
    assert all(m == "POST" and json.loads(b)["plan"] == 2 for m, _u, b in sent)


def test_a_form_a_script_sends_is_read_as_places_too() -> None:
    found = places.of_body(
        "POST", f"{BASE}/api/note", "application/x-www-form-urlencoded", "title=Hi&body=x+y"
    )
    assert [(p.kind, p.name, p.sample) for p in found] == [
        ("form", "title", "Hi"),
        ("form", "body", "x y"),
    ]
    assert places.of_body("POST", f"{BASE}/x", "application/json", "{not json") == []
    assert places.of_body("POST", f"{BASE}/x", "text/plain", "a=b") == []


def test_a_place_without_both_keys_or_under_an_address_left_alone_is_not_attacked() -> None:
    from app.enums import DestructiveClass

    sql = DestructiveClass.ACTIVE_SQL_INJECTION
    asked: list[str] = []

    def site(m, u, h):
        asked.append(u)
        return _html("ok")

    body = places.of_body("POST", f"{BASE}/api/x", "application/json", '{"a":"b"}')[0]
    # Without both keys the client refuses the POST: nothing is found, nothing sent.
    assert attacks.check_place(sql, _client(site), body) is None and asked == []
    client = _two_keys(site)
    client.excluded_paths = ("/admin",)
    assert attacks.check_place(sql, client, places.of_path(f"{BASE}/admin/users/4")[0]) is None
    assert attacks.check_place(sql, client, places.of_path(f"{BASE}/item/delete/4")[0]) is None
    assert asked == []
    assert any(
        "named for what sending it does" in n for n in attacks.state_of(client).notes[sql.value]
    )  # noqa: E501
    # A class that does not attack places says nothing of one.
    assert attacks.check_place(DestructiveClass.BRUTE_FORCE, client, body) is None


def test_only_so_many_places_are_attacked_in_a_run() -> None:
    from app.enums import DestructiveClass

    client = _two_keys(lambda m, u, h: _html("ok"))
    attacked = 0
    for n in range(attacks.MAX_PLACE_POINTS_PER_RUN + 5):
        place = places.of_path(f"{BASE}/kind{n}/17")[0]
        before = len(client.records)
        attacks.check_place(DestructiveClass.COMMAND_INJECTION, client, place)
        attacked += len(client.records) > before
    assert attacked == attacks.MAX_PLACE_POINTS_PER_RUN


class _SendsVisitorsOn(http.server.BaseHTTPRequestHandler):
    """A site with three links that each send the visitor on: /go to
    wherever its parameter says, /partner to addresses that hold an allowed
    one, /safe only to pages of its own."""

    ALLOWED = "https://partner.example/shop"

    def log_message(self, *args):  # silence
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        to = parse_qs(parts.query).get("to", [""])[0]
        lets = {
            "/go": bool(to),
            "/partner": self.ALLOWED in to,
            "/safe": to in ("/home", "/help"),
        }
        where = to if lets.get(parts.path) else None
        if where is not None:
            self.send_response(302)
            self.send_header("Location", where)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        ok = parts.path in ("/", "/home", "/help")
        body = (
            '<html><a href="/go?to=/home">Home</a> '
            f'<a href="/partner?to={self.ALLOWED}">Partner</a> '
            '<a href="/safe?to=/help">Help</a></html>'
            if ok
            else "<html>no</html>"
        ).encode()
        self.send_response(200 if ok else 406 if parts.path in ("/partner", "/safe") else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_an_address_that_redirects_is_asked_whether_its_parameter_decides_where(
    db, make_project
) -> None:
    """A link that sends the visitor on answers 302: no page, so no per-page
    check ever ran on it, and its parameter was no place of the run. It is
    the first address to ask. One open to any address is found by the check;
    one behind an allow-list by the tactic made for it, which needs the
    address the link carried; one that goes only to its own pages by neither."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SendsVisitorsOn)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        target = _ready_scannable_target(db, make_project, server.server_address[1])
        plan = build_plan(
            ScanProfile.FULL,
            ScanIntensity.ACTIVE,
            target,
            settings=scan_settings.ScanSettings(rate_active=50, crawl_max_pages=10),
            crawl=True,
            only_checks=[TestClass.OPEN_REDIRECT],
        )
        scan = _approved_scan(db, target, plan)
        runner.execute(db, scan, detach=False)
        assert scan.status == ScanStatus.COMPLETED, scan.error
    finally:
        server.shutdown()
        server.server_close()

    from app.models import Finding

    found = db.query(Finding).filter(Finding.target_id == target.id, Finding.cwe == "CWE-601").all()
    assert sorted((f.endpoint, f.param, f.title) for f in found) == [
        ("/go", "to", "Open redirect via parameter 'to'"),
        ("/partner", "to", "Open redirect behind an allow-list via parameter 'to'"),
    ]
    assert scan.engines["crawl"]["others"] == 3
