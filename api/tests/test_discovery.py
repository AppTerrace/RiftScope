"""Discovery that finds an application drawn in the browser: the addresses
and views its scripts name (app/scanning/script_routes.py), a crawl that
reads them, and pages told apart by the parameter that routes them.

For each thing found, the neighbouring thing that must not be asked for.
"""

from __future__ import annotations

import pytest

from app.enums import TestClass
from app.scanning import checks, script_routes, wordlists
from app.scanning.checks import CheckContext
from app.scanning.crawl import MAX_ROUTED_PAGES_PER_PATH, MAX_SCRIPTS_MINED, Crawler, page_key
from app.scanning.planner import estimate_requests

from .test_crawl import BASE, HTML, _client, _requested, _site
from .test_render import _scan_client, browser  # noqa: F401

JS = {"Content-Type": "application/javascript"}

_BUNDLE = r"""
const routes=[{path:"search",component:a},{path:'administration',component:b},
  {path:"track-result/:id",component:c},{path:"**",component:z},{path:"delete-account"}];
RouterModule.forRoot(routes,{useHash:!0});
this.http.get(this.hostServer+"/rest/products/search?q="+e);
this.http.get(this.host+"/api/Products/"+id);  fetch(`/api/Feedbacks/`)
this.http.post(e+"/rest/user/login",t); this.http.get("/rest/saveLoginIp");
"/rest/basket/"+i+"/checkout"; "/api/Users/removeAll"; "/rest/user/logout";
"/api/users/:id/orders/{orderId}"; "/rest/user/change-password"
import x from "/node_modules/a/b.js"; var d="/assets/public/images/logo.png";
var re=/ab\/cd/; "/a"; '//cdn.x.test/y'; "text/html"; "/profile/picture"
"""


# ── what a script names ──────────────────────────────────────────────────────


def test_the_addresses_a_script_names_are_read_those_of_an_api_first() -> None:
    found = script_routes.read(_BUNDLE)
    assert found.endpoints == [
        "/rest/products/search?q=",  # with its query, as the script wrote it
        "/api/Products/",
        "/api/Feedbacks/",
        "/rest/user/login",
        "/rest/basket/",
        "/api/users/1/orders/1",  # a placeholder is asked for with a value of its kind
        "/profile/picture",
    ]


def test_an_address_named_for_what_asking_for_it_does_is_never_a_candidate() -> None:
    found = script_routes.read(_BUNDLE).endpoints
    for left in ("saveLoginIp", "checkout", "removeAll", "logout", "change-password"):
        assert not any(left in address for address in found), left
    # Nor a file of the program, a static file, a pattern, another host.
    assert not any("node_modules" in a or a.endswith(".png") or "cdn" in a for a in found)


def test_the_views_of_a_router_and_where_it_keeps_them() -> None:
    found = script_routes.read(_BUNDLE)
    assert found.routes == ["search", "administration", "track-result/1"]
    assert found.hash_routing is True
    plain = script_routes.read('const r=[{path:"about"},{path:"/team/:id"}];createBrowserRouter(r)')
    assert plain.routes == ["about", "team/1"] and plain.hash_routing is False


@pytest.mark.parametrize("text", ["", "var a = 1;", "x('/')", '"/a"'])
def test_a_script_that_names_nothing_gives_nothing(text) -> None:
    found = script_routes.read(text)
    assert found.endpoints == [] and found.routes == []


def test_only_so_many_candidates_are_kept() -> None:
    many = ";".join(f'"/api/thing{n}"' for n in range(200))
    assert len(script_routes.read(many).endpoints) == script_routes.MAX_ENDPOINTS


# ── a crawl that reads its pages' scripts ────────────────────────────────────

_SHELL = '<html><body><div id="app"></div><script src="/main.js"></script></body></html>'


def _crawl(pages, *, render=None, **kw):
    client = _client(_site(pages))
    ctx = CheckContext()

    def script_text(url: str) -> str | None:
        script = checks._script(client, url, ctx)
        return script.text if script is not None else None

    crawler = Crawler(
        BASE + "/",
        lambda url: checks._page(client, url, ctx),
        max_pages=kw.pop("max_pages", 30),
        max_depth=kw.pop("max_depth", 2),
        skip=client.would_skip,
        scripts=script_text,
        render=render,
    )
    crawler.run()
    return crawler, client, ctx


def test_a_crawl_asks_once_for_each_address_its_pages_scripts_name() -> None:
    pages = {
        "/": (200, HTML, _SHELL),
        "/main.js": (200, JS, _BUNDLE),
        "/rest/products/search": (200, {"Content-Type": "application/json"}, '{"data":[]}'),
        "/api/Products/": (200, {"Content-Type": "application/json"}, "[]"),
    }
    crawler, client, _ctx = _crawl(pages)
    asked = _requested(client)
    assert asked.count("/main.js") == 1
    for address in ("/rest/products/search?q=", "/api/Products/", "/api/Feedbacks/"):
        assert asked.count(address) == 1, address
    # Nothing named for an action, nothing by any method but GET.
    assert not any("checkout" in a or "saveLoginIp" in a or "logout" in a for a in asked)
    assert {r.method for r in client.records} == {"GET"}
    # What answered is a page like any other, with the parameter the script named.
    found = crawler.pages["/rest/products/search"]
    assert found.answered_ok and found.params == ["q"]
    assert crawler.mined_queued >= 5 and crawler.mined.hash_routing


_JSON = {"Content-Type": "application/json"}


def _api_heavy(extra: dict | None = None) -> dict:
    """An application drawn in the browser whose script names forty addresses
    of its API before it names the one page the server draws itself."""
    names = [f"/api/Thing{n}" for n in range(40)]
    bundle = (
        'const routes=[{path:"basket",c:B},{path:"login",c:L}];'
        "RouterModule.forRoot(routes,{useHash:!0});"
        + "".join(f'http.get("{n}");' for n in names)
        + 'go("/profile");go("/basket");'
    )
    pages: dict = {
        "/": (200, HTML, _SHELL),
        "/main.js": (200, JS, bundle),
        "/profile": (200, HTML, '<html><form method="post" action="/profile"></form></html>'),
        # Any path it does not know is answered with the shell.
        "/basket": (200, HTML, _SHELL),
        **{n: (200, _JSON, '{"status":"success","data":[]}') for n in names},
    }
    pages.update(extra or {})
    return pages


def test_an_apis_answers_do_not_use_up_the_page_cap() -> None:
    """Sixty addresses of an API named by a script were asked like links and
    counted as pages: with a cap of thirty the crawl ended before it asked
    for the profile page the same script names. What answers as an API does
    is counted beside the pages, and what looks like a page is asked first."""
    crawler, client, _ctx = _crawl(_api_heavy(), max_pages=5)
    asked = _requested(client)
    assert "/profile" in asked and crawler.pages["/profile"].answered_ok
    # Two pages (the first, the profile) of the five; the API's answers are
    # counted apart, twice as many as there may be pages.
    assert crawler.fetched == 2 and crawler.others == 10 and crawler.truncated
    assert sum(a.startswith("/api/Thing") for a in asked) == 10
    # The view the script also names as a path is the browser's to open: asked
    # like a link it would be the first page again.
    assert "/basket" not in asked
    # An answer of an API is kept with the calls the browser saw.
    assert ("GET", BASE + "/api/Thing0") in crawler.seen_api.calls


def test_the_first_page_served_again_under_another_path_is_no_page() -> None:
    pages = _api_heavy({"/": (200, HTML, _SHELL + '<a href="/about">About</a>'), "/about": None})
    pages["/about"] = pages["/"]
    crawler, _client_, _ctx = _crawl(pages, max_pages=5)
    about = crawler.pages["/about"]
    assert about.fetched and about.shell and not about.answered_ok
    assert "/about" not in [p.path for p in crawler.checkable()]


def test_a_site_with_one_answer_for_two_addresses_keeps_both_pages() -> None:
    """Without a router that keeps its views in the fragment, two addresses
    with the same answer are two pages: each may read its address its own way."""
    same = (200, HTML, '<html><a href="/list">List</a> <a href="/orders/17">Order</a></html>')
    crawler, _client_, _ctx = _crawl({"/": same, "/list": same, "/orders/17": same})
    assert {p.path for p in crawler.checkable()} == {"/list", "/orders/17"}
    assert crawler.others == 0


def test_a_list_of_an_api_is_followed_to_one_of_its_objects() -> None:
    """The checks that ask for one account's object as another need the
    function that serves one object. A script names the list; the first
    object the list shows is asked for at the list's address and its id."""
    bundle = 'http.get("/api/Orders");http.get("/api/Notes");http.get("/api/Config");'
    pages = {
        "/": (200, HTML, _SHELL),
        "/main.js": (200, JS, bundle),
        "/api/Orders": (200, _JSON, '{"status":"success","data":[{"id":17,"total":3},{"id":18}]}'),
        "/api/Orders/17": (200, _JSON, '{"status":"success","data":{"id":17,"total":3}}'),
        "/api/Notes": (200, _JSON, '[{"id":"a1b2","text":"x"}]'),
        "/api/Notes/a1b2": (200, _JSON, '{"id":"a1b2","text":"x"}'),
        # An object, not a list: its own id leads nowhere.
        "/api/Config": (200, _JSON, '{"id":5,"name":"shop","items":[1,2]}'),
    }
    crawler, client, _ctx = _crawl(pages)
    asked = _requested(client)
    assert "/api/Orders/17" in asked and "/api/Notes/a1b2" in asked
    assert "/api/Orders/18" not in asked and "/api/Config/5" not in asked
    assert ("GET", BASE + "/api/Orders/17") in crawler.seen_api.calls
    assert {r.method for r in client.records} == {"GET"}


def test_an_address_that_sends_the_visitor_elsewhere_is_kept_with_its_parameter() -> None:
    """A link that redirects is no page — and the first place to ask whether
    a parameter decides where a visitor is sent. It was asked for, answered
    302, and nothing was ever sent at it again."""
    pages = {
        "/": (200, HTML, '<html><a href="/redirect?to=https://partner.example/x">Out</a></html>'),
        "/redirect?to=https://partner.example/x": (
            302,
            {"Location": "https://partner.example/x"},
            "",
        ),
    }
    crawler, _client_, _ctx = _crawl(pages)
    assert [(p.path, p.params) for p in crawler.redirecting] == [("/redirect", ["to"])]
    assert crawler.others == 1 and crawler.fetched == 1
    assert not crawler.checkable()


def test_views_kept_in_the_fragment_are_handed_to_the_browser_once() -> None:
    handed: list[tuple[str, tuple[str, ...]]] = []

    def render(url, routes=()):
        handed.append((url, tuple(routes)))
        return None

    pages = {
        "/": (200, HTML, _SHELL + '<a href="/other">o</a>'),
        "/other": (200, HTML, _SHELL),
        "/main.js": (200, JS, _BUNDLE),
    }
    _crawl(pages, render=render)
    assert handed[0] == (f"{BASE}/", ("#/search", "#/administration", "#/track-result/1"))
    # The same shell on another page: its views were already opened.
    assert (f"{BASE}/other", ()) in handed


def test_views_kept_in_the_path_are_asked_for_like_links() -> None:
    pages = {
        "/": (200, HTML, _SHELL),
        "/main.js": (200, JS, 'const r=[{path:"about"},{path:"team/:id"}];createBrowserRouter(r)'),
        "/about": (200, HTML, "<html>about</html>"),
    }
    crawler, client, _ctx = _crawl(pages)
    assert "/about" in _requested(client) and "/team/1" in _requested(client)
    assert crawler.pages["/about"].answered_ok


def test_a_script_is_read_once_for_the_crawl_and_the_check_that_reads_scripts() -> None:
    pages = {"/": (200, HTML, _SHELL), "/main.js": (200, JS, _BUNDLE)}
    crawler, client, ctx = _crawl(pages)
    before = _requested(client).count("/main.js")
    list(checks.iter_check(TestClass.CLIENT_SCRIPTS, client, BASE + "/", ctx))
    assert before == 1 and _requested(client).count("/main.js") == 1


def test_only_so_many_scripts_are_read_and_none_of_another_site() -> None:
    tags = "".join(f'<script src="/s{n}.js"></script>' for n in range(MAX_SCRIPTS_MINED + 4))
    pages = {"/": (200, HTML, f'<html>{tags}<script src="https://cdn.other.test/x.js"></script>')}
    pages.update({f"/s{n}.js": (200, JS, f'"/api/from{n}"') for n in range(MAX_SCRIPTS_MINED + 4)})
    crawler, client, _ctx = _crawl(pages)
    read = [a for a in _requested(client) if a.endswith(".js")]
    assert len(read) == MAX_SCRIPTS_MINED and not any("cdn.other" in r.url for r in client.records)
    assert f"/api/from{MAX_SCRIPTS_MINED + 1}" not in _requested(client)


def test_a_crawl_at_depth_zero_reads_no_script() -> None:
    pages = {"/": (200, HTML, _SHELL), "/main.js": (200, JS, _BUNDLE)}
    _crawler, client, _ctx = _crawl(pages, max_depth=0)
    assert _requested(client) == ["/"]


def test_the_estimate_counts_the_scripts_a_crawl_reads() -> None:
    wl = wordlists.DEFAULTS
    with_scripts = [TestClass.SECURITY_HEADERS, TestClass.CLIENT_SCRIPTS]
    plain = estimate_requests([TestClass.SECURITY_HEADERS], wl, urls=1, crawl_pages=10)
    no_crawl = estimate_requests([TestClass.SECURITY_HEADERS], wl, urls=1)
    assert plain - no_crawl >= 10 + MAX_SCRIPTS_MINED
    # The check that reads scripts reads the same files: not counted twice.
    both = estimate_requests(with_scripts, wl, urls=1, crawl_pages=10)
    both_no_crawl = estimate_requests(with_scripts, wl, urls=1)
    assert (both - both_no_crawl) - (plain - no_crawl) == -MAX_SCRIPTS_MINED


# ── pages kept at one path ───────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("path", "query", "key"),
    [
        ("/index.php", [("page", "about")], "/index.php?page=about"),
        ("/", [("lang", "en"), ("route", "product/list")], "/?route=product/list"),
        ("/list", [("page", "2")], "/list"),  # the second page of a list
        ("/list", [("sort", "asc")], "/list"),
        ("/x", [("action", "")], "/x"),
    ],
)
def test_what_a_page_is_known_by(path, query, key) -> None:
    assert page_key(path, query) == key


def test_a_site_routed_by_a_parameter_is_more_than_one_page() -> None:
    def shell(body: str) -> tuple[int, dict, str]:
        return 200, HTML, f"<html>{body}</html>"

    pages = {
        "/index.php": shell('<a href="?page=about">a</a><a href="?page=contact&ref=1">c</a>'),
        "/index.php?page=about": shell(
            '<a href="?page=team">t</a><a href="?page=about&x=1">again</a>'
        ),  # noqa: E501
        "/index.php?page=contact&ref=1": shell("contact"),
        "/index.php?page=team": shell("team"),
    }
    client = _client(_site(pages))
    ctx = CheckContext()
    crawler = Crawler(
        f"{BASE}/index.php",
        lambda url: checks._page(client, url, ctx),
        max_pages=30,
        max_depth=3,
        skip=client.would_skip,
    )
    crawler.run()
    assert set(crawler.pages) == {
        "/index.php",
        "/index.php?page=about",
        "/index.php?page=contact",
        "/index.php?page=team",
    }
    # Each is a page the per-page checks visit, with its own parameters.
    assert [p.key for p in crawler.checkable()] == [
        "/index.php?page=about",
        "/index.php?page=contact",
        "/index.php?page=team",
    ]
    assert crawler.params_for("/index.php?page=contact") == ("page", "ref")
    assert crawler.params_for("/index.php?page=about") == ("page", "x")
    assert all(p.path == "/index.php" for p in crawler.pages.values())


def test_pages_of_one_path_are_told_apart_only_so_far() -> None:
    links = "".join(f'<a href="?view=v{n}">v</a>' for n in range(MAX_ROUTED_PAGES_PER_PATH + 10))
    pages = {"/": (200, HTML, f"<html>{links}</html>")}
    client = _client(_site(pages))
    ctx = CheckContext()
    crawler = Crawler(
        BASE + "/",
        lambda url: checks._page(client, url, ctx),
        max_pages=100,
        max_depth=2,
        skip=client.would_skip,
    )
    crawler.run()
    assert len(crawler.pages) == 1 + MAX_ROUTED_PAGES_PER_PATH


# ── calls the browser saw, asked about in the same run ───────────────────────


def test_the_calls_that_only_read_become_functions_of_the_run() -> None:
    from app.scanning import api_attacks, seen_api

    seen = seen_api.Seen(lambda url: url.startswith(BASE))
    for method, url in (
        ("GET", f"{BASE}/app/rest/basket/3"),
        ("GET", f"{BASE}/app/rest/basket/4?expand=items"),
        ("GET", f"{BASE}/app/api/BasketItems?limit=10&offset=0"),
        ("GET", f"{BASE}/app/api/orders/9c2d1f0a-1111-2222-3333-444455556666/lines/7"),
        ("POST", f"{BASE}/app/api/BasketItems"),  # a write is never asked again
        ("GET", f"{BASE}/elsewhere/api/x"),  # not under the target's own address
    ):
        seen.add(method, url)
    found = seen_api.read_functions(seen, f"{BASE}/app/")
    assert [(f["method"], f["path"]) for f in found] == [
        ("GET", "/rest/basket/{id}"),
        ("GET", "/api/BasketItems"),
        ("GET", "/api/orders/{id}/lines/{id2}"),
    ]
    assert [p["name"] for p in found[0]["params"]] == ["expand"]
    functions = api_attacks.functions_of(found)
    assert functions[0].placeholders == ("id",) and functions[1].query == ("limit", "offset")
    assert functions[0].url(f"{BASE}/app") == f"{BASE}/app/rest/basket/1?expand=1"
    assert seen_api.read_functions(seen_api.Seen(lambda u: True), BASE) == []


# ── crawled pages for the external engines ───────────────────────────────────


def test_an_engine_is_handed_the_crawled_pages_that_take_parameters() -> None:
    from app.scanning import runner
    from app.scanning.engines import Addresses

    pages = {
        "/": (
            200,
            HTML,
            '<html><a href="/search?q=a">s</a><a href="/about">a</a>'
            '<a href="/admin/list?x=1">x</a><form action="/filter"><input name="colour"></form>',
        ),
        "/search": (200, HTML, "<html>s</html>"),
        "/about": (200, HTML, "<html>a</html>"),
        "/filter": (200, HTML, "<html>f</html>"),
        "/admin/list": (200, HTML, "<html>l</html>"),
    }
    client = _client(_site(pages), excluded_paths=("/admin",))
    ctx = CheckContext()
    crawler = Crawler(
        BASE + "/",
        lambda url: checks._page(client, url, ctx),
        max_pages=30,
        max_depth=2,
        skip=client.would_skip,
    )
    crawler.run()
    handed = runner.with_crawled(Addresses([f"{BASE}/api/x"]), crawler, client.would_skip)
    # With their parameters, as they are asked; not a page that takes none,
    # nor one the scan leaves alone.
    assert handed == [f"{BASE}/api/x", f"{BASE}/search?q=a", f"{BASE}/filter?colour=1"]
    # Without a crawl, what it was given.
    assert runner.with_crawled(Addresses([f"{BASE}/a"]), None, client.would_skip) == [f"{BASE}/a"]


def test_only_so_many_crawled_pages_are_handed_over() -> None:
    from app.scanning import runner
    from app.scanning.engines import Addresses

    links = "".join(f'<a href="/p{n}?id=1">p</a>' for n in range(40))
    pages = {"/": (200, HTML, f"<html>{links}</html>")}
    pages.update({f"/p{n}": (200, HTML, "<html>p</html>") for n in range(40)})
    client = _client(_site(pages))
    ctx = CheckContext()
    crawler = Crawler(
        BASE + "/",
        lambda url: checks._page(client, url, ctx),
        max_pages=60,
        max_depth=2,
        skip=client.would_skip,
    )
    crawler.run()
    handed = runner.with_crawled(Addresses(), crawler, client.would_skip)
    assert len(handed) == runner.MAX_CRAWLED_ENGINE_URLS and handed.cut == 20


# ── what was cut short before ────────────────────────────────────────────────


def test_a_long_description_of_the_api_is_read_to_its_end_and_kept() -> None:
    import json

    from app.scanning.transport import MAX_BODY_BYTES

    spec = json.dumps(
        {
            "openapi": "3.0.0",
            "info": {"title": "Shop", "version": "1"},
            "paths": {f"/api/thing{n}": {"get": {"summary": "x" * 400}} for n in range(400)},
        }
    )
    assert len(spec) > MAX_BODY_BYTES * 2
    asked: list[str] = []

    def site(method, url, headers):
        asked.append(url)
        if url.endswith("/openapi.json"):
            return 200, {"Content-Type": "application/json"}, spec
        return 404, HTML, "<html>nope</html>"

    client = _client(site)
    # The stand-in sender hands over whole bodies: cut as the transport cuts.
    whole = client.sender

    def cutting(m, u, t, h=None, b=None):
        status, headers, text = whole(m, u, t, h, b)
        return status, headers, text

    client.sender = cutting
    ctx = CheckContext()
    original = checks._safe_get

    def capped(client_, url, headers=None, max_body=0):
        resp = original(client_, url, headers, max_body)
        if resp is not None and not max_body:
            resp.text = (resp.text or "")[:MAX_BODY_BYTES]
        return resp

    checks._safe_get = capped
    try:
        found = list(checks.iter_check(TestClass.API_EXPOSURE, client, BASE + "/", ctx))
    finally:
        checks._safe_get = original
    assert any(f.endpoint == "/openapi.json" for f in found)
    assert ctx.found_specs and ctx.found_specs[0]["path"] == "/openapi.json"
    assert json.loads(ctx.found_specs[0]["text"])["paths"]["/api/thing399"]
    # Asked for once more, and only that one.
    assert asked.count(f"{BASE}/openapi.json") == 2


def test_a_credential_past_the_first_megabyte_of_a_script_is_seen() -> None:
    filler = "var a=" + ("0," * 600_000) + "0;\n"
    assert len(filler) > 1024 * 1024
    key = "AKIA" + "IOSFODNN7" + "ABCDEFG"
    script = filler + f'const awsKey = "{key}";\n'
    pages = {
        "/": (200, HTML, '<html><script src="/main.js"></script></html>'),
        "/main.js": (200, JS, script),
    }
    client = _client(_site(pages))
    found = list(checks.iter_check(TestClass.CLIENT_SCRIPTS, client, BASE + "/", CheckContext()))
    held = [f for f in found if "AKIAIO…" in f.evidence]
    assert held and key not in held[0].evidence, [f.title for f in found]
    assert checks.MAX_SCRIPT_BYTES >= 4 * 1024 * 1024


# ── the scan's browser: views a script names, things folded shut ─────────────

_MENU_PAGE = """<!doctype html><html><head><title>App</title></head><body>
<button id="burger" aria-expanded="false" aria-label="Open menu">Menu</button>
<nav id="menu" hidden></nav>
<details><summary>More</summary><a href="/reports/yearly">Yearly</a></details>
<button id="danger" aria-haspopup="true">Delete account</button>
<form action="/subscribe" method="post"><button aria-expanded="false">Subscribe</button></form>
<div id="view"></div>
<script src="/app.js"></script></body></html>"""

_MENU_JS = """
document.getElementById('burger').addEventListener('click', () => {
  const menu = document.getElementById('menu');
  menu.hidden = false;
  menu.innerHTML = '<a href="/orders/history">Orders</a>';
  fetch('/api/menu');
});
document.getElementById('danger').addEventListener('click', () => {
  fetch('/api/pressed-danger');
});
fetch('/api/visits', {method: 'POST', headers: {'Content-Type': 'application/json'},
  body: JSON.stringify({page: 'home', visitor: {lang: 'en'}})}).catch(() => {});
window.addEventListener('hashchange', () => {
  if (location.hash === '#/search') fetch('/api/search?q=apple');
  if (location.hash === '#/administration') fetch('/api/admin/overview');
});
"""


@pytest.fixture
def menu_site():
    import http.server
    import threading
    from types import SimpleNamespace
    from urllib.parse import urlsplit

    state = SimpleNamespace(requests=[], port=0, url="")

    class Handler(http.server.BaseHTTPRequestHandler):
        def _answer(self) -> None:
            path = urlsplit(self.path).path
            state.requests.append((self.command, self.path))
            ctype, body = "application/json", "{}"
            if path == "/":
                ctype, body = "text/html", _MENU_PAGE
            elif path == "/app.js":
                ctype, body = "application/javascript", _MENU_JS
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _answer

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state.port = server.server_address[1]
    state.url = f"http://127.0.0.1:{state.port}"
    try:
        yield state
    finally:
        server.shutdown()


def test_the_browser_opens_what_is_folded_shut_and_the_views_a_script_names(
    menu_site,
    browser,  # noqa: F811
) -> None:
    client = _scan_client(menu_site)
    renderer = browser(client, menu_site.url + "/")
    shown = renderer.render(menu_site.url + "/", routes=("#/search", "#/administration", "bad"))
    assert shown is not None and shown.error == ""
    asked = [path for _method, path in menu_site.requests]
    # The menu was opened: what it holds is a link of the page now…
    assert "/api/menu" in asked and menu_site.url + "/orders/history" in shown.links
    assert menu_site.url + "/reports/yearly" in shown.links
    # …and the views nothing on the page links were opened too.
    assert "/api/search?q=apple" in asked and "/api/admin/overview" in asked
    # A button named for what pressing it does is not pressed, nor one in a form.
    assert "/api/pressed-danger" not in asked and "/subscribe" not in asked
    assert all(method == "GET" for method, _path in menu_site.requests)
    assert renderer.stats.opened >= 2 and renderer.stats.routes == 2
    # What the page's script tried to send was refused — and what it would
    # have held is handed over, for the run's places.
    assert shown.write_bodies == [
        (
            "POST",
            menu_site.url + "/api/visits",
            "application/json",
            '{"page":"home","visitor":{"lang":"en"}}',
        )
    ]
    from app.scanning import places

    found = places.of_body(*shown.write_bodies[0])
    assert [(p.name, p.sample, p.changes_state) for p in found] == [
        ("page", "home", True),
        ("visitor.lang", "en", True),
    ]


def test_a_crawl_keeps_what_a_script_tried_to_send_for_the_run_only() -> None:
    from types import SimpleNamespace

    def render(url, routes=()):
        return SimpleNamespace(
            links=[],
            forms=[],
            requests=[],
            controls=[],
            writes=[("POST", f"{BASE}/api/visits"), ("POST", "https://other.test/t")],
            write_bodies=[
                ("POST", f"{BASE}/api/visits", "application/json", '{"page":"home"}'),
                ("POST", "https://other.test/t", "application/json", '{"x":1}'),
            ],
        )

    crawler, _client_, _ctx = _crawl({"/": (200, HTML, "<html>x</html>")}, render=render)
    assert crawler.seen_bodies == [
        ("POST", f"{BASE}/api/visits", "application/json", '{"page":"home"}', f"{BASE}/")
    ]
    # Its shape is what a scan stores; the body is not in it.
    from app.scanning import seen_api

    assert "home" not in str(seen_api.document(crawler.seen_api, masked=lambda t: t))
