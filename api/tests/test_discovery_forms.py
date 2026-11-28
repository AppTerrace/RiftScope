"""Forms in discovery (app/scanning/discovery_forms.py): a form sent by GET is
submitted once by the crawl with a value of the kind each field asks for, and
what it answers is read like any page — and the forms that are left alone: a
login, a form that sends a message, one named for what it does, one sent by
POST."""

from urllib.parse import parse_qs, urlsplit

from app.enums import ScanIntensity, ScanProfile
from app.scanning import checks, discovery_forms, markup
from app.scanning import settings as scan_settings
from app.scanning.checks import CheckContext
from app.scanning.crawl import Crawler
from app.scanning.planner import build_plan

from datetime import timedelta

from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient

from .test_crawl import BASE, _client, _requested, _site, page
from .test_scan_checks import HOST, NOW


def _both_keys(handler) -> ScopedHttpClient:
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            allowed_ports=frozenset({443, 80}),
            window_start=NOW - timedelta(hours=1),
            window_end=NOW + timedelta(hours=1),
            allow_destructive=True,
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["93.184.216.34"],
        sender=lambda m, u, t, h=None, b=None: handler(m, u, h or {}),
        now=lambda: NOW,
    )


def _crawl(
    pages,
    *,
    submit_forms: int = 10,
    max_pages: int = 30,
    max_depth: int = 2,
    both_keys: bool = False,
):
    handler = pages if callable(pages) else _site(pages)
    client = _both_keys(handler) if both_keys else _client(handler)
    ctx = CheckContext()
    crawler = Crawler(
        BASE,
        lambda url: checks._page(client, url, ctx),
        max_pages=max_pages,
        max_depth=max_depth,
        skip=client.would_skip,
        submit_forms=submit_forms,
    )
    crawler.run()
    return crawler, client


def _queries(client, path: str) -> list[dict[str, list[str]]]:
    return [
        parse_qs(urlsplit(r.url).query, keep_blank_values=True)
        for r in client.records
        if urlsplit(r.url).path == path and urlsplit(r.url).query
    ]


SEARCH = (
    '<form action="/search" method="get"><input name="q">'
    '<input name="per" type="number" min="10" max="50">'
    '<select name="sort"><option value="">Choose</option><option value="name">Name</option>'
    '<option value="price" selected>Price</option></select>'
    '<input type="hidden" name="shelf" value="s-17"><button>Find</button></form>'
)

SHOP = {
    "": page('<a href="/about">About</a>' + SEARCH),
    "/about": page("<p>about</p>"),
    "/search": page("<p>Type something to search for.</p>"),
    "/items/behind-the-search": page("<p>found only by searching</p>"),
}


def _shop(method, url, headers):
    """The shop: what its search answers names a page nothing else links to."""
    parts = urlsplit(url)
    if parts.path == "/search" and parse_qs(parts.query).get("q"):
        return page('<a href="/items/behind-the-search">A result</a>')
    return _site(SHOP)(method, url, headers)


def test_a_search_form_is_submitted_once_and_what_it_answers_is_read() -> None:
    crawler, client = _crawl(_shop)
    sent = _queries(client, "/search")
    assert len(sent) == 1 and crawler.forms_submitted == 1
    fields = sent[0]
    # A value of the kind each field asks for; what the page wrote stays.
    assert fields["q"][0].startswith("RiftScope test ")
    assert 10 <= int(fields["per"][0]) <= 50
    assert fields["sort"] == ["price"] and fields["shelf"] == ["s-17"]
    # Read like any page: its link is queued, asked for, and a page of the crawl.
    assert "/items/behind-the-search" in _requested(client)
    assert "/items/behind-the-search" in [p.path for p in crawler.checkable()]
    # One request for the form's address, not one bare and one filled in.
    assert [u for u in _requested(client) if u.startswith("/search")] == [
        "/search?" + urlsplit(crawler.pages["/search"].url).query
    ]
    assert crawler.pages["/search"].submitted and crawler.pages["/search"].params[:2] == ["q", "per"]
    assert {r.method for r in client.records} == {"GET"}


def test_without_being_asked_to_a_crawl_types_nothing() -> None:
    crawler, client = _crawl(_shop, submit_forms=0)
    assert _queries(client, "/search") == [] and crawler.forms_submitted == 0
    assert "/items/behind-the-search" not in _requested(client)


TWINS = {
    "": page(
        # Named for what it does, by its address, by a field, by its button.
        '<form action="/items/delete"><input name="id"></form>'
        '<form action="/tidy"><input name="remove"><input name="q"></form>'
        '<form action="/batch"><input name="q"><button name="go" value="Delete">x</button></form>'
        # A newsletter: sent once, it would send a mail.
        '<form action="/newsletter"><input name="email" type="email"><input name="q"></form>'
        # A login.
        '<form action="/signin"><input name="user"><input name="pw" type="password"></form>'
        # Sent by POST: never in discovery.
        '<form action="/order" method="post"><input name="qty"></form>'
        # A sign-out by form.
        '<form action="/logout"><input name="next"></form>'
        # Nothing a visitor types into.
        '<form action="/token"><input type="hidden" name="t" value="1"></form>'
    ),
    "/batch": page("<p>batch</p>"),
    "/tidy": page("<p>tidy</p>"),
    "/signin": page("<p>sign in</p>"),
    "/token": page("<p>t</p>"),
}


def test_forms_that_do_something_are_not_submitted() -> None:
    crawler, client = _crawl(TWINS)
    assert crawler.forms_submitted == 0
    with_query = [u for u in _requested(client) if "?" in u]
    assert with_query == []
    assert {r.method for r in client.records} == {"GET"}
    said = crawler.skipped
    assert said[discovery_forms.LOGIN] == 1
    assert said[discovery_forms.ACTION] >= 3
    assert said[discovery_forms.NOTHING_TYPED] == 1
    assert said[discovery_forms.SIGNS_OUT] == 1
    assert said["form that sends a message"] == 1
    # The addresses named for what they do are not asked for at all.
    for left in ("/items/delete", "/newsletter", "/order", "/logout"):
        assert left not in _requested(client)


def test_a_form_named_for_an_action_is_left_alone_with_both_keys_too() -> None:
    crawler, client = _crawl(TWINS, both_keys=True)
    assert crawler.forms_submitted == 0
    assert [u for u in _requested(client) if "?" in u] == []
    assert {r.method for r in client.records} == {"GET"}


def test_the_forms_a_crawl_submits_are_bounded() -> None:
    forms = "".join(f'<form action="/f{n}"><input name="q"></form>' for n in range(14))
    site = {"": page(forms), **{f"/f{n}": page("<p>x</p>") for n in range(14)}}
    crawler, client = _crawl(site, submit_forms=10)
    assert crawler.forms_submitted == 10
    assert len([u for u in _requested(client) if "?q=" in u]) == 10
    assert crawler.skipped[discovery_forms.OVER] == 4
    # One submission a form, however many pages show it.
    again = {
        "": page('<a href="/a">a</a><form action="/s"><input name="q"></form>'),
        "/a": page('<form action="/s"><input name="q"></form>'),
        "/s": page("<p>s</p>"),
    }
    crawler, client = _crawl(again)
    assert crawler.forms_submitted == 1 and len(_queries(client, "/s")) == 1


def test_a_form_of_a_page_already_read_is_asked_beside_it_within_the_page_cap() -> None:
    site = {
        # The form is sent to the page it is on, which was read bare.
        "": page('<a href="/list">List</a>'),
        "/list": page('<form><input name="filter"></form><a href="/list/plain">p</a>'),
        "/list/plain": page("<p>plain</p>"),
    }

    def handler(method, url, headers):
        parts = urlsplit(url)
        if parts.path == "/list" and "filter=" in parts.query:
            return page('<a href="/list/filtered-only">f</a>')
        return _site(site)(method, url, headers)

    client = _client(handler)
    ctx = CheckContext()
    crawler = Crawler(
        BASE,
        lambda url: checks._page(client, url, ctx),
        max_pages=30,
        max_depth=3,
        skip=client.would_skip,
        submit_forms=10,
    )
    crawler.run()
    assert crawler.forms_submitted == 1 and len(_queries(client, "/list")) == 1
    assert "/list/filtered-only" in _requested(client)
    # The page of its path is the one the checks are run on, the form's field
    # among its parameters: the submission is not a second page to check.
    checked = [p.url.removeprefix(BASE) for p in crawler.checkable()]
    assert checked.count("/list") == 1 and not any(u.startswith("/list?") for u in checked)
    assert crawler.params_for("/list") == ("filter",)
    # It counted against the page cap like any page.
    assert crawler.fetched == len(_requested(client)) - crawler.seed_requests - crawler.others

    capped, client = _crawl({**site}, max_pages=2)
    assert capped.fetched <= 2


def test_the_browser_shows_forms_the_markup_does_not() -> None:
    controls = [
        {
            "tag": "input",
            "kind": "search",
            "name": "term",
            "form": {"method": "GET", "action": f"{BASE}/find", "has_action": True},
        },
        {
            "tag": "select",
            "kind": "select",
            "name": "in",
            "options": ["", "books"],
            "form": {"method": "GET", "action": f"{BASE}/find", "has_action": True},
        },
        # A form a script listens to is that script's, and one whose hidden
        # field's value was not read would not be the form.
        {
            "tag": "input",
            "kind": "text",
            "name": "q",
            "form": {"method": "GET", "action": f"{BASE}/spa", "handled": True},
        },
        {
            "tag": "input",
            "kind": "hidden",
            "name": "state",
            "form": {"method": "GET", "action": f"{BASE}/wizard", "has_action": True},
        },
        {
            "tag": "input",
            "kind": "text",
            "name": "step",
            "form": {"method": "GET", "action": f"{BASE}/wizard", "has_action": True},
        },
    ]
    found = discovery_forms.rendered_forms(controls)
    assert [action for action, _form in found] == [f"{BASE}/find"]
    url, why = discovery_forms.submission(found[0][1], f"{BASE}/find", BASE)
    assert why == "" and url is not None
    sent = parse_qs(urlsplit(url).query)
    assert sent["term"][0].startswith("RiftScope test ") and sent["in"] == ["books"]


def test_what_is_submitted_is_what_a_browser_would_send() -> None:
    doc = markup.parse(
        '<form action="/q?old=1"><input name="a" value="kept"><textarea name="t"></textarea>'
        '<input type="checkbox" name="box" value="1"><input type="checkbox" name="on" checked>'
        '<input name="gone" disabled value="x"></form>'
    )
    url, why = discovery_forms.submission(doc.forms[0], f"{BASE}/q?old=1", BASE)
    # A text of several lines: a form that sends a message, the crawl's to say.
    assert url is None and why == ""
    doc = markup.parse(
        '<form action="/q?old=1"><input name="a" value="kept">'
        '<input type="checkbox" name="box" value="1"><input type="checkbox" name="on" checked>'
        '<input name="gone" disabled value="x"><input name="d" type="date"></form>'
    )
    url, why = discovery_forms.submission(doc.forms[0], f"{BASE}/q?old=1", BASE)
    assert url is not None and why == ""
    sent = parse_qs(urlsplit(url).query, keep_blank_values=True)
    # The form's fields replace what its address carried; an unticked box and
    # a disabled field are not sent.
    assert sent == {"a": ["kept"], "on": ["on"], "d": ["2021-01-01"]}


def test_the_plan_freezes_how_many_forms_a_crawl_submits(make_target) -> None:
    t = make_target(ready=True)
    plain = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t, crawl=True).as_dict()
    assert plain["crawl_forms"] == discovery_forms.MAX_FORMS_SUBMITTED
    assert any("submitted once" in note for note in plain["notes"])
    # A Passive scan reads; it types nothing. A plan without a crawl has none.
    passive = build_plan(ScanProfile.FULL, ScanIntensity.PASSIVE, t, crawl=True).as_dict()
    assert "crawl_forms" not in passive
    assert "crawl_forms" not in build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t).as_dict()
    # The estimate is the same: a submission is one of the crawl's pages.
    assert plain["estimated_requests"] == build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        t,
        crawl=True,
        settings=scan_settings.DEFAULTS,
    ).estimated_requests
