"""Fields without a name (render_page.cjs ``HANDLES``, app/scanning/inputs.py,
app/scanning/script_forms.py): the scan's browser knows such a field by a
handle, the inventory lists it by that, the input tests are planned for it
and run — and what the page's script sends still never leaves the browser.
Beside them, what the browser does more of when it renders a page: it
scrolls a list that loads on, and reads a frame where it stands."""

import json
import os
from datetime import UTC, datetime, timedelta

import pytest

from app.ai.agents.input_tests import InputTestsAgent, _Gathered, plan_from_proposal
from app.scanning import checks, input_tests, script_forms
from app.scanning.checks import CheckContext
from app.scanning.crawl import Crawler
from app.scanning.inputs import HANDLE, SUBMIT_SCRIPT, InputEntry, Inventory, entry_from_dict
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient
from tests.nameless_shop import Shop, serving

JOIN_HANDLES = ["#mail", "@label:Display name", "@placeholder:Age", "@nth:4"]


def _client(*, allow_destructive: bool = True) -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=allow_destructive,
        ),
        rate_limiter=RateLimiter(1000.0),
        timeout=8.0,
    )


@pytest.fixture
def real_browser(monkeypatch):
    """A renderer on the scan's own Chromium; skipped where there is none."""
    from app.config import get_settings
    from app.scanning import render

    if not render.available():
        pytest.skip("Node is not installed: the browser is not tested here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)
    started: list = []

    def start(shop: Shop, client: ScopedHttpClient | None = None):
        renderer = render.Renderer(
            client or _client(), shop.url + "/", user_agent="RiftScope-test/1.0"
        )
        try:
            renderer.start()
        except render.RenderUnavailable as e:
            pytest.skip(f"no browser here: {e}")
        started.append(renderer)
        return renderer

    yield start
    for renderer in started:
        renderer.close()


def _inventory(browser, shop: Shop, *paths: str) -> list[InputEntry]:
    """The inventory a rendering crawl makes of the pages at ``paths``."""
    crawler = Crawler(shop.url + "/", lambda url: None, max_pages=5, max_depth=1)
    for path in paths:
        shown = browser.render(shop.url + path)
        assert shown is not None and shown.error == ""
        by_page: dict[str, list] = {}
        for control in shown.controls:
            by_page.setdefault(crawler._shown_at(shop.url + path, control), []).append(control)
        for where, group in by_page.items():
            crawler.inputs.add_rendered(where, group)
    return crawler.inputs.entries


def _plan(entries: list[InputEntry], tests: dict[str, list[str]] | None = None) -> dict:
    agent = InputTestsAgent()
    gathered = _Gathered(
        subject_id=None,
        project_id=None,
        entries={f"i{n}": e for n, e in enumerate(entries, 1)},
        scripted=True,
        asking=False,
    )
    payload = agent.finalize(agent.validate(agent.heuristic(gathered)), gathered)
    if tests is not None:
        for item in payload["inputs"]:
            item["tests"] = [t for t in item["tests"] if t in tests.get(item["name"], [])]
    return plan_from_proposal(payload, entries, scripted=True, asking=False)


def _run(shop: Shop, plan: dict, browser, *, allow_destructive: bool = True):
    results: list[dict] = []
    gaps: list[str] = []
    found = list(
        input_tests.check_input_validation(
            _client(allow_destructive=allow_destructive),
            shop.url + "/",
            plan,
            (),
            results,
            {},
            gaps,
            [],
            browser,
        )
    )
    return found, results, gaps


# ── the handle ───────────────────────────────────────────────────────────────


def test_a_handle_is_what_the_browser_writes_and_nothing_else() -> None:
    for good in ("#mail", "#a-b:c.d", "@label:Display name", "@placeholder:Age", "@nth:4"):
        assert HANDLE.fullmatch(good)
    for bad in ("", "mail", "#", "#9x", "@nth:0", "@nth:1000", "@label:", "@other:x", "#a b"):
        assert not HANDLE.fullmatch(bad)


def test_the_inventory_lists_a_field_without_a_name_by_its_handle() -> None:
    form = {"method": "GET", "action": "http://shop.test/join", "has_action": False}
    handled = {**form, "handled": True}
    inventory = Inventory("http://shop.test/")
    inventory.add_rendered(
        "http://shop.test/join",
        [
            {"tag": "input", "kind": "email", "id": "mail", "handle": "#mail", "form": handled},
            {"tag": "input", "kind": "text", "handle": "@label:Display name", "form": handled},
            {"tag": "select", "kind": "select", "handle": "@nth:4", "form": handled},
            # What is no handle is not taken for one.
            {"tag": "input", "kind": "text", "handle": "javascript:alert(1)", "form": handled},
            # A form a browser sends by itself sends nothing for such a control.
            {
                "tag": "input",
                "kind": "text",
                "handle": "#q",
                "id": "q",
                "form": {"method": "GET", "action": "http://shop.test/find", "has_action": True},
            },
        ],
    )
    by_name = {e.name: e for e in inventory.entries}
    assert {"#mail", "@label:Display name", "@nth:4"} <= set(by_name)
    for name in ("#mail", "@label:Display name", "@nth:4"):
        entry = by_name[name]
        assert entry.handle == name and entry.submit == SUBMIT_SCRIPT
        assert input_tests.sent_by_script(entry)
        # …and is read back as it was stored.
        again = entry_from_dict(entry.as_dict())
        assert again is not None and again.handle == name and again.name == name
    nameless = [e for e in inventory.entries if not e.name]
    assert len(nameless) == 2 and all(e.handle == "" for e in nameless)
    assert not any(input_tests.sent_by_script(e) for e in nameless)
    # Each is an input of its own: three controls without a name were one.
    assert len({e.key for e in inventory.entries}) == len(inventory.entries)


def _shown(page: str, *, group: bool = False) -> list[dict]:
    """The controls the scan's browser shows of the form on /join — or of the
    box on /box (``group``) — as render_page.cjs hands them back."""
    if group:
        form = {"method": "GET", "action": page, "has_action": False, "handled": True}
        return [
            {"tag": "input", "kind": "text", "id": "title", "handle": "#title",
             "maxlength": 30, "form": {**form, "group": True}},
            {"tag": "input", "kind": "number", "label": "Count", "handle": "@label:Count",
             "min": "1", "max": "9", "form": {**form, "group": True}},
        ]  # fmt: skip
    form = {"method": "GET", "action": page, "has_action": False, "handled": True}
    return [
        {"tag": "input", "kind": "email", "id": "mail", "handle": "#mail", "required": True,
         "form": form},
        {"tag": "input", "kind": "text", "label": "Display name", "handle": "@label:Display name",
         "maxlength": 20, "form": form},
        {"tag": "input", "kind": "number", "placeholder": "Age", "handle": "@placeholder:Age",
         "min": "18", "max": "120", "required": True, "form": form},
        {"tag": "select", "kind": "select", "handle": "@nth:4", "options": ["basic", "plus"],
         "form": form},
    ]  # fmt: skip


def test_what_the_html_lists_without_names_gives_way_to_the_browsers_names() -> None:
    from app.scanning import markup
    from tests.nameless_shop import BOX, PAGES

    page = "http://shop.test/join"
    html_first = Inventory("http://shop.test/")
    html_first.add_document(page, markup.parse(PAGES["/join"]))
    # Read from the HTML alone, they have no name: nothing could be tested.
    assert [e.name for e in html_first.entries] == ["", "", "", ""]
    html_first.add_rendered(page, _shown(page))
    browser_first = Inventory("http://shop.test/")
    browser_first.add_rendered(page, _shown(page))
    browser_first.add_document(page, markup.parse(PAGES["/join"]))
    for inventory in (html_first, browser_first):
        # One entry a control, called what the browser calls it, in the page's
        # order — the HTML's entries without a name gave way to them.
        assert [e.name for e in inventory.entries] == JOIN_HANDLES
        assert [e.handle for e in inventory.entries] == JOIN_HANDLES
        assert all("browser" in e.source and e.pages == 1 for e in inventory.entries)
        assert all(input_tests.sent_by_script(e) for e in inventory.entries)
    assert {e.source for e in html_first.entries} == {"html+browser"}
    age = next(e for e in html_first.entries if e.name == "@placeholder:Age")
    assert (age.min, age.max, age.required) == ("18", "120", True)
    # A box of controls in no form: the page's HTML lists loose controls,
    # the browser one form; the browser's names stand for them.
    box = Inventory("http://shop.test/")
    box.add_document("http://shop.test/box", markup.parse(BOX))
    box.add_rendered("http://shop.test/box", _shown("http://shop.test/box", group=True))
    assert [e.name for e in box.entries] == ["#title", "@label:Count"]
    # A form the browser names nothing of keeps what its HTML said.
    plain = Inventory("http://shop.test/")
    plain.add_document(page, markup.parse(PAGES["/join"]))
    plain.add_rendered("http://shop.test/elsewhere", _shown("http://shop.test/elsewhere"))
    assert [e.name for e in plain.entries][:4] == ["", "", "", ""]


def test_the_forms_of_two_views_are_two() -> None:
    form = {"method": "GET", "action": "http://shop.test/app", "has_action": False, "handled": True}
    inventory = Inventory("http://shop.test/")
    control = {"tag": "input", "kind": "text", "name": "who", "form": form}
    inventory.add_rendered("http://shop.test/app#/register", [dict(control)])
    inventory.add_rendered("http://shop.test/app#/invite", [dict(control)])
    actions = sorted(e.form_action for e in inventory.entries)
    assert actions == ["http://shop.test/app#/invite", "http://shop.test/app#/register"]
    assert [e.page for e in inventory.entries] == [
        "http://shop.test/app#/register",
        "http://shop.test/app#/invite",
    ]


def test_a_text_field_called_an_email_is_filled_with_one() -> None:
    def made(**over) -> str:
        entry = InputEntry(key="k", page="p", name="#f", tag="input", kind="text", **over)
        return input_tests.valid_value(entry)

    assert "@" in made(label="Email address field")
    assert "@" in made(id="emailControl")
    assert "@" in made(autocomplete="email")
    assert "@" in made(placeholder="Your e-mail")
    assert "@" not in made(label="Female or male")
    assert "@" not in made(label="Display name")


# ── an upload's shape ────────────────────────────────────────────────────────

ORIGIN = "http://shop.test"


def _multipart(boundary: str = "----WebKitFormBoundaryabc") -> dict:
    body = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="note"\r\n\r\nhello there\r\n'
        f'--{boundary}\r\nContent-Disposition: form-data; name="document"; '
        'filename="riftscope-upload-probe.txt"\r\nContent-Type: text/plain\r\n\r\n'
        f"RiftScope upload probe\n\r\n--{boundary}--\r\n"
    )
    return {
        "method": "POST",
        "url": f"{ORIGIN}/api/upload",
        "headers": {
            "content-type": f"multipart/form-data; boundary={boundary}",
            "cookie": "sid=abc",
            "x-csrf-token": "t0k",
        },
        "body": body,
    }


def test_a_captured_upload_is_read_as_its_shape() -> None:
    upload, why = script_forms.read_upload(_multipart(), ORIGIN)
    assert upload is not None and why == ""
    assert (upload.method, upload.url) == ("POST", f"{ORIGIN}/api/upload")
    assert upload.fields == [("note", "hello there")]
    assert (upload.file_field, upload.filename, upload.content_type) == (
        "document",
        "riftscope-upload-probe.txt",
        "text/plain",
    )
    # The session is the scan's to send; what the page's script added goes along.
    assert upload.headers == {"x-csrf-token": "t0k"}
    body, ctype = script_forms.upload_body(
        upload, 'shell".php', "image/png", b"\x89PNG<?php", boundary="b0undary"
    )
    assert ctype == "multipart/form-data; boundary=b0undary"
    assert b'name="note"\r\n\r\nhello there\r\n' in body
    assert b'name="document"; filename="shell\\".php"\r\nContent-Type: image/png' in body
    assert body.endswith(b"\x89PNG<?php\r\n--b0undary--\r\n")
    # …and read again, it is the same shape with the other file's name.
    again, _ = script_forms.read_upload(
        {**_multipart(), "headers": {"content-type": ctype}, "body": body.decode("latin1")}, ORIGIN
    )
    assert again is not None and again.fields == upload.fields
    assert again.file_field == "document" and again.content_type == "image/png"


def test_what_is_no_upload_says_why() -> None:
    def why(**over) -> str:
        upload, said = script_forms.read_upload({**_multipart(), **over}, ORIGIN)
        assert upload is None
        return said

    assert "sent nothing" in script_forms.read_upload(None, ORIGIN)[1]
    assert "another site" in why(url="https://elsewhere.example/api/upload")
    assert "named for what it does" in why(url=f"{ORIGIN}/api/upload/purge")
    assert "by DELETE" in why(method="DELETE")
    assert "application/json" in why(headers={"content-type": "application/json"})
    no_file = _multipart()
    no_file["body"] = (
        no_file["body"].split("--", 2)[0] + "--" + "--".join(no_file["body"].split("--")[1:6])
    )
    plain = '------x\r\nContent-Disposition: form-data; name="note"\r\n\r\nhello\r\n------x--\r\n'
    assert "no file" in why(
        headers={"content-type": "multipart/form-data; boundary=----x"}, body=plain
    )
    said = script_forms.capture_upload(None, f"{ORIGIN}/upload", ["#doc"], {}, "#doc", ORIGIN)
    assert said[0] is None and "no browser" in said[1]


# ── the real browser, where one is installed ─────────────────────────────────


def test_the_browser_gives_each_control_without_a_name_a_handle(real_browser) -> None:
    with serving() as shop:
        browser = real_browser(shop)
        shown = browser.render(shop.url + "/join")
        assert shown is not None and shown.error == ""
        assert [c["handle"] for c in shown.controls] == JOIN_HANDLES
        assert all(c["name"] == "" and c["form"]["handled"] is True for c in shown.controls)
        # A box of controls beside a button, in no form: read as one.
        box = browser.render(shop.url + "/box")
        assert box is not None
        assert [c["handle"] for c in box.controls] == ["#title", "@label:Count"]
        assert all(c["form"]["group"] is True for c in box.controls)
        entries = _inventory(browser, shop, "/join", "/box")
        assert [e.name for e in entries] == [*JOIN_HANDLES, "#title", "@label:Count"]
        assert all(input_tests.sent_by_script(e) for e in entries)
        # What the page asks of each is read as for any control.
        age = next(e for e in entries if e.name == "@placeholder:Age")
        assert (age.kind, age.min, age.max, age.required) == ("number", "18", "120", True)
        tests = input_tests.testable(entries, scripted=True)
        assert "above_max" in tests[age.key]
        assert shop.calls == []


def test_the_browser_types_by_handle_and_hands_back_what_the_script_sends(real_browser) -> None:
    with serving() as shop:
        browser = real_browser(shop)
        typed = dict(zip(JOIN_HANDLES, ["a.b@example.test", "Riley", "33", "plus"], strict=True))
        got = browser.capture(shop.url + "/join", JOIN_HANDLES, typed, submit=True)
        assert got is not None and got["found"] == 4 and got["typed"] == typed
        # The form written out names each control by its handle.
        for handle in JOIN_HANDLES:
            assert f'name="{handle}"' in got["html"]
        request = got["request"]
        assert (request["method"], request["url"]) == ("POST", f"{shop.url}/api/join")
        assert json.loads(request["body"]) == {
            "email": "a.b@example.test",
            "profile": {"name": "Riley"},
            "age": 33,
            "plan": "plus",
        }
        # Where each field went is found by its value.
        captured, why = script_forms.read(request, shop.url)
        assert captured is not None and script_forms.place(captured, got["typed"]) == []
        assert captured.places == {
            "#mail": ("email",),
            "@label:Display name": ("profile", "name"),
            "@placeholder:Age": ("age",),
            "@nth:4": ("plan",),
        }
        assert shop.calls == []  # stopped in the browser

        # A box that is no form is sent with its button — never the one
        # named for removing something.
        box = browser.capture(
            shop.url + "/box",
            ["#title", "@label:Count"],
            {"#title": "A title", "@label:Count": "4"},
            submit=True,
        )
        assert box is not None and box["html"].startswith("<form>")
        assert (box["request"]["method"], box["request"]["url"]) == ("POST", f"{shop.url}/api/box")
        assert json.loads(box["request"]["body"]) == {"title": "A title", "count": 4}
        assert shop.calls == []


def test_the_page_says_what_it_refuses_of_a_field_without_a_name(real_browser) -> None:
    with serving() as shop:
        browser = real_browser(shop)
        valid = dict(zip(JOIN_HANDLES, ["a.b@example.test", "Riley", "33", "plus"], strict=True))
        said = browser.probe(
            shop.url + "/join",
            JOIN_HANDLES,
            valid,
            [("@placeholder:Age", "7"), ("@placeholder:Age", "40"), ("#mail", "not an address")],
        )
        assert said is not None
        assert set(said) == {("@placeholder:Age", "7"), ("#mail", "not an address")}
        assert shop.calls == []


def test_the_input_tests_run_for_fields_without_names(real_browser) -> None:
    with serving() as shop:
        browser = real_browser(shop)
        entries = _inventory(browser, shop, "/join")
        tests = {
            "@placeholder:Age": ["below_min", "above_max"],
            "@label:Display name": ["too_long"],
            "#mail": ["wrong_type"],
        }
        plan = _plan(entries, tests)
        assert [f["sent_by"] for f in plan["forms"]] == ["script"]
        assert plan["forms"][0]["fields"] == sorted(JOIN_HANDLES)
        found, results, gaps = _run(shop, plan, browser)
        assert gaps == []
        by = {(r["name"], r["test"]): r["outcome"] for r in results}
        assert by[("@placeholder:Age", "below_min")] == input_tests.ACCEPTED
        assert by[("@placeholder:Age", "above_max")] == input_tests.ACCEPTED
        assert by[("@label:Display name", "too_long")] == input_tests.ACCEPTED
        assert by[("#mail", "wrong_type")] == input_tests.REFUSED
        assert {f.param for f in found} == {"@placeholder:Age", "@label:Display name"}
        assert {f.endpoint for f in found} == {"/api/join"}
        # Every request the server got came from the engine, and none of them
        # carries a handle: a handle names a control, not a part of a request.
        sent = [doc for method, path, doc in shop.calls if (method, path) == ("POST", "/api/join")]
        assert len(sent) == len(shop.calls) == 5
        assert all(set(doc) == {"email", "profile", "age", "plan"} for doc in sent)
        assert {17, 121} <= {doc["age"] for doc in sent}
        assert not any("@" in key or "#" in key for doc in sent for key in doc)


def test_a_rendering_crawl_lists_them_by_handle_and_their_tests_run(real_browser) -> None:
    """The whole way: the crawl reads the page's HTML, then the browser draws
    it; the inventory has each field once, by its handle; a test planned
    from it is sent."""
    with serving() as shop:
        client = _client()
        browser = real_browser(shop, client)
        ctx = CheckContext()
        crawler = Crawler(
            shop.url + "/join",
            lambda url: checks._page(client, url, ctx),
            max_pages=1,
            max_depth=1,
            render=browser.render,
        )
        crawler.run()
        entries = crawler.inputs.entries
        assert [e.name for e in entries] == JOIN_HANDLES
        assert all(input_tests.sent_by_script(e) for e in entries)
        found, results, gaps = _run(
            shop, _plan(entries, {"@placeholder:Age": ["above_max"]}), browser
        )
        assert gaps == [] and [f.param for f in found] == ["@placeholder:Age"]
        assert [(r["name"], r["outcome"]) for r in results] == [
            ("@placeholder:Age", input_tests.ACCEPTED)
        ]


def test_the_sound_twin_has_no_finding_and_nothing_is_sent_without_both_keys(real_browser) -> None:
    with serving() as shop:
        browser = real_browser(shop)
        entries = _inventory(browser, shop, "/sound")
        tests = {
            "@placeholder:Age": ["below_min", "above_max"],
            "@label:Display name": ["too_long"],
        }
        plan = _plan(entries, tests)
        found, results, gaps = _run(shop, plan, browser)
        assert found == [] and gaps == []
        assert {r["outcome"] for r in results} == {input_tests.REFUSED}
        sent = len(shop.calls)
        assert sent == 4 and {(m, p) for m, p, _ in shop.calls} == {("POST", "/api/sound")}
        # Without both keys: nothing is sent, whatever the browser saw.
        found, results, gaps = _run(shop, plan, browser, allow_destructive=False)
        assert found == [] and len(shop.calls) == sent
        assert {r["outcome"] for r in results} == {input_tests.NOT_SENT}


def test_a_form_of_a_view_is_found_where_the_view_is(real_browser) -> None:
    with serving() as shop:
        browser = real_browser(shop)
        entries = _inventory(browser, shop, "/app")
        who = next(e for e in entries if e.name == "#who")
        assert who.page == f"{shop.url}/app#/register"
        assert who.form_action == f"{shop.url}/app#/register" and who.maxlength == 12
        got = browser.capture(who.page, ["#who"], {"#who": "riley"}, submit=True)
        assert got is not None and got["request"]["url"] == f"{shop.url}/api/register"
        assert json.loads(got["request"]["body"]) == {"who": "riley"}
        assert shop.calls == []


def test_an_uploads_request_is_captured_with_a_file_the_engine_made(real_browser) -> None:
    with serving() as shop:
        browser = real_browser(shop)
        entries = _inventory(browser, shop, "/upload")
        assert [(e.name, e.kind) for e in entries] == [("@label:Note", "text"), ("#doc", "file")]
        # A form that sends a file is the upload class's, not the input tests'.
        left = input_tests.forms_left_alone(entries, scripted=True)
        assert list(left.values()) == ["a file upload: the file-upload class's to test"]
        upload, why = script_forms.capture_upload(
            browser,
            shop.url + "/upload",
            ["@label:Note", "#doc"],
            {"@label:Note": "a note"},
            "#doc",
            shop.url,
        )
        assert upload is not None, why
        assert (upload.method, upload.url) == ("POST", f"{shop.url}/api/upload")
        assert upload.fields == [("note", "a note")]
        assert (upload.file_field, upload.filename) == ("document", "riftscope-upload-probe.txt")
        assert shop.calls == []  # the browser sent nothing: the class sends, or nobody


# ── scrolling and frames ─────────────────────────────────────────────────────


def test_a_list_that_loads_on_is_scrolled_to_its_end(real_browser) -> None:
    with serving() as shop:
        client = _client(allow_destructive=False)
        browser = real_browser(shop, client)
        shown = browser.render(shop.url + "/scroll")
        assert shown is not None and shown.error == ""
        items = sorted(link for link in shown.links if "/item/" in link)
        assert items == [f"{shop.url}/item/{n}" for n in range(1, 10)]
        asked = [url for method, url, _kind in shown.requests if "/api/items" in url]
        assert [u.rsplit("=", 1)[1] for u in asked] == ["1", "2", "3", "4"]
        assert 1 <= browser.stats.scrolled <= 6
        # Everything it asked for was a GET, asked of the scan's client.
        assert {r.method for r in client.records} == {"GET"}
        assert len(client.records) == len(shown.requests)


def test_a_frame_of_the_targets_own_is_read_where_it_stands(real_browser) -> None:
    with serving() as shop:
        client = _client(allow_destructive=False)
        browser = real_browser(shop, client)
        shown = browser.render(shop.url + "/framed")
        assert shown is not None and shown.error == ""
        assert f"{shop.url}/only-in-the-frame" in shown.links
        term = next(c for c in shown.controls if c["name"] == "term")
        assert term["frame"] == f"{shop.url}/inner"
        assert browser.stats.frames == 1  # the frame of another site is not read
        # The inventory has the frame's form on the frame's own page.
        ctx = CheckContext()
        crawler = Crawler(
            shop.url + "/framed",
            lambda url: checks._page(client, url, ctx),
            max_pages=1,
            max_depth=1,
            render=browser.render,
        )
        crawler.run()
        entry = next(e for e in crawler.inputs.entries if e.name == "term")
        assert entry.page == f"{shop.url}/inner"
        assert entry.form_action == f"{shop.url}/inner/find"
        assert {r.method for r in client.records} == {"GET"}
        assert not any("elsewhere.invalid" in r.url for r in client.records)
