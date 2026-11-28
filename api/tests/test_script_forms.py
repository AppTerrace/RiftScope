"""Forms a page's script sends (app/scanning/script_forms.py): the request a
browser handed back, read; where each field went, found by what was typed
into it; and the body written again with one field changed."""

import json

import pytest

from app.scanning import script_forms
from app.scanning.script_forms import Captured
from tests.spa_shop import script_of

ORIGIN = "http://shop.test"
TYPED = {
    "email": "rs7k2@example.test",
    "age": "25",
    "nickname": "rsq81",
    "plan": "basic",
    "news": "yes",
}


def _captured(path: str = "/signup", typed: dict | None = None) -> Captured:
    captured, why = script_forms.read(script_of(path, typed or TYPED, ORIGIN), ORIGIN)
    assert captured is not None, why
    return captured


def test_a_captured_request_is_read_as_what_will_be_sent_again() -> None:
    captured = _captured()
    assert (captured.method, captured.url, captured.encoding) == (
        "POST",
        f"{ORIGIN}/api/signup",
        "json",
    )
    assert captured.content_type == "application/json"
    # What the page's script added is sent again; the content type is the
    # body's own, said once.
    assert captured.headers == {"x-requested-with": "fetch"}

    order = _captured("/order", {"qty": "3", "note": "rsn4"})
    assert (order.method, order.encoding) == ("PATCH", "form")
    assert order.template == [("qty", "3"), ("note", "rsn4")]


def test_what_cannot_be_sent_again_says_why() -> None:
    def why(**over) -> str:
        request = {**script_of("/signup", TYPED, ORIGIN), **over}
        captured, said = script_forms.read(request, ORIGIN)
        assert captured is None
        return said

    assert "sent nothing" in script_forms.read(None, ORIGIN)[1]
    assert "another site" in why(url="https://elsewhere.example/api/signup")
    # Held to what a form's address is held to: one named for what it does
    # is left alone, wherever the page's script sends it.
    said = why(url=f"{ORIGIN}/api/cart/add")
    assert said == 'its script sends it to an address named for what it does ("add")'
    assert "named for what it does" in why(url=f"{ORIGIN}/api/items?delete=1")
    assert "by DELETE" in why(method="DELETE")
    assert "without a body" in why(body="")
    assert "not the JSON it says" in why(body="{not json")
    assert "more than a form's fields" in why(body=json.dumps({"x": "y" * 70_000}))
    assert "multipart/form-data" in why(headers={"content-type": "multipart/form-data; boundary=x"})
    # The session is the scan's to send, never a copy of the page's.
    captured, _ = script_forms.read(
        {
            **script_of("/signup", TYPED, ORIGIN),
            "headers": {
                "content-type": "application/json",
                "cookie": "sid=abc",
                "x-csrf-token": "t0k",
                "user-agent": "page",
            },
        },
        ORIGIN,
    )
    assert captured is not None and captured.headers == {"x-csrf-token": "t0k"}


def test_each_field_is_found_where_its_value_went() -> None:
    captured = _captured()
    assert script_forms.place(captured, TYPED) == []
    assert captured.places == {
        "email": ("user", "email"),
        "age": ("age",),  # a number in the body, found by what was typed
        "nickname": ("user", "nickname"),
        "plan": ("plan",),
        "news": ("news",),  # a yes or no in the body
    }
    # A field the script left out, or changed on the way, has no place.
    lost = script_forms.place(_captured(), {**TYPED, "coupon": "rsc9", "email": "other@x.test"})
    assert lost == ["email", "coupon"]
    # Two fields with the same value are told apart by name, or not at all.
    twins, _ = script_forms.read(
        {
            "method": "POST",
            "url": f"{ORIGIN}/api/x",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"first": "same", "second": "same", "other": "same"}),
        },
        ORIGIN,
    )
    assert twins is not None
    assert script_forms.place(twins, {"first": "same", "unnamed": "same"}) == ["unnamed"]
    assert twins.places == {"first": ("first",)}


def test_the_body_is_written_again_with_one_field_changed() -> None:
    captured = _captured()
    script_forms.place(captured, TYPED)
    fields = [(name, value) for name, value in TYPED.items()]

    def sent(**changed) -> dict:
        return json.loads(script_forms.body(captured, [(n, changed.get(n, v)) for n, v in fields]))

    assert sent() == json.loads(script_of("/signup", TYPED, ORIGIN)["body"])
    # A number stays a number while the value is one…
    assert sent(age="-1")["age"] == -1 and sent(age="17.5")["age"] == 17.5
    # …and goes as written when it is not, or is past what a number holds.
    assert sent(age="abc")["age"] == "abc"
    assert sent(age="9" * 20)["age"] == "9" * 20
    assert sent(age="")["age"] == ""
    assert sent(nickname="x" * 30)["user"] == {"email": TYPED["email"], "nickname": "x" * 30}
    assert sent(news="no")["news"] is False
    # A field the engine does not send — a box not ticked — is not in the body.
    without = json.loads(script_forms.body(captured, [f for f in fields if f[0] != "news"]))
    assert "news" not in without and without["plan"] == "basic"
    # A field sent twice goes as a list; one the body has no place for is not added.
    doubled = json.loads(script_forms.body(captured, [*fields, ("plan", "plus"), ("extra", "x")]))
    assert doubled["plan"] == ["basic", "plus"] and "extra" not in doubled
    # The template itself is never written to.
    assert captured.template == json.loads(script_of("/signup", TYPED, ORIGIN)["body"])

    order = _captured("/order", {"qty": "3", "note": "rsn4"})
    script_forms.place(order, {"qty": "3", "note": "rsn4"})
    assert script_forms.body(order, [("qty", "0"), ("note", "a b&c")]) == b"qty=0&note=a+b%26c"
    assert script_forms.body(order, [("qty", "1"), ("qty", "2")]) == b"qty=1&qty=2"


# ── the input tests, sending such a form ─────────────────────────────────────

from datetime import UTC, datetime, timedelta  # noqa: E402

from app.ai.agents.input_tests import InputTestsAgent, _Gathered, plan_from_proposal  # noqa: E402
from app.scanning import input_tests  # noqa: E402
from app.scanning.inputs import SUBMIT_HTTP, SUBMIT_SCRIPT, InputEntry  # noqa: E402
from app.scanning.policy import EgressContext  # noqa: E402
from app.scanning.ratelimit import RateLimiter  # noqa: E402
from app.scanning.transport import ScopedHttpClient  # noqa: E402
from tests.spa_shop import FakeBrowser, Spa, serving  # noqa: E402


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


def _entry(spa: Spa, page: str, name: str, kind: str = "text", **rules) -> InputEntry:
    """A field as a rendering crawl records it for a form without an address."""
    return InputEntry(
        key=f"{page}:{name}",
        page=f"{spa.url}{page}",
        name=name,
        tag="select" if kind == "select" else "input",
        kind=kind,
        form_method="GET",
        form_action=f"{spa.url}{page}",
        submit=SUBMIT_SCRIPT,
        source="browser",
        visible=True,
        **rules,
    )


def _inventory(spa: Spa) -> list[InputEntry]:
    return [
        _entry(spa, "/signup", "email", "email", required=True),
        _entry(spa, "/signup", "age", "number", required=True, min="18", max="120"),
        _entry(spa, "/signup", "nickname", maxlength=20),
        _entry(spa, "/signup", "plan", "select", options=["basic", "plus"]),
        _entry(spa, "/order", "qty", "number", required=True, min="1", max="10"),
        _entry(spa, "/order", "note", maxlength=50),
    ]


def _ruled_by_script(spa: Spa) -> list[InputEntry]:
    """The fields of the two forms whose rules only their script knows: an
    ordinary form sent by POST, and one its script sends."""
    display = _entry(spa, "/profile", "display")
    bio = _entry(spa, "/profile", "bio", "textarea")
    for field in (display, bio):
        field.submit, field.form_method, field.source = SUBMIT_HTTP, "POST", "html+browser"
    bio.tag = "textarea"
    return [
        display,
        bio,
        _entry(spa, "/booking", "guest"),
        _entry(spa, "/booking", "seats"),
        _entry(spa, "/find", "q", maxlength=40),
    ]


def _as_html_alone_has_it(spa: Spa, page: str) -> list[InputEntry]:
    """The fields of ``page`` as a crawl that does not render records them:
    a form that names no address is, to its HTML, sent to its own page."""
    known = [*_inventory(spa), *_ruled_by_script(spa)]
    out = [e for e in known if e.page.endswith(page)]
    for e in out:
        e.submit, e.source = SUBMIT_HTTP, "html"
    return out


def _plan(
    spa: Spa,
    *pages: str,
    tests: dict[str, list[str]] | None = None,
    asking: bool = False,
) -> dict:
    """The plan the built-in proposer makes for the inventory's forms."""
    known = [*_inventory(spa), *_ruled_by_script(spa)]
    entries = [e for e in known if any(e.page.endswith(p) for p in pages or ("/signup", "/order"))]
    agent = InputTestsAgent()
    gathered = _Gathered(
        subject_id=None,
        project_id=None,
        entries={f"i{n}": e for n, e in enumerate(entries, 1)},
        scripted=True,
        asking=asking,
    )
    payload = agent.finalize(agent.validate(agent.heuristic(gathered)), gathered)
    if tests is not None:
        for item in payload["inputs"]:
            item["tests"] = [t for t in item["tests"] if t in tests.get(item["name"], [])]
    return plan_from_proposal(payload, entries, scripted=True, asking=asking)


def _run(spa: Spa, plan: dict, browser=None, *, allow_destructive: bool = True, asked=None):
    results: list[dict] = []
    gaps: list[str] = []
    found = list(
        input_tests.check_input_validation(
            _client(allow_destructive=allow_destructive),
            spa.url + "/",
            plan,
            (),
            results,
            asked if asked is not None else {},
            gaps,
            [],
            browser,
        )
    )
    return found, results, gaps


def test_fields_a_script_sends_are_testable_only_where_that_is_asked_for() -> None:
    with serving() as spa:
        entries = _inventory(spa)
        assert input_tests.testable(entries) == {}
        assert all(input_tests.sent_by_script(e) for e in entries)
        can = input_tests.testable(entries, scripted=True)
        assert "below_min" in can["/signup:age"] and "too_long" in can["/signup:nickname"]
        # In no form, or without a name: nothing can be submitted for it.
        loose = _entry(spa, "/signup", "search")
        loose.form_method = loose.form_action = ""
        assert not input_tests.sent_by_script(loose)
        assert input_tests.applicable(loose, scripted=True) == []

        plan = _plan(spa)
        signup = next(f for f in plan["forms"] if f["page"].endswith("/signup"))
        # Never a GET, whatever the markup says: both keys, like any POST form.
        assert signup["method"] == "POST" and signup["sent_by"] == "script"
        assert signup["fields"] == ["age", "email", "nickname", "plan"]
        assert "form_tests" not in signup
        assert all(input_tests.is_post(f) for f in plan["forms"])
        held = input_tests.for_destructive(plan, False)
        assert held["forms"] == [] and len(held["held"]) == 2
        # …and one load a form to ask its page what its script says of the
        # values the markup has no rule against.
        assert input_tests.browser_loads(plan) == sum(
            input_tests.SCRIPT_LOADS_PER_FORM + len(f["cases"]) + 1 for f in plan["forms"]
        )
        assert input_tests.browser_loads(held) == 0


def test_the_engine_sends_what_the_script_sends_with_one_field_changed() -> None:
    with serving() as spa:
        browser = FakeBrowser(spa.url)
        tests = {
            "age": ["below_min", "above_max"],
            "nickname": ["too_long"],
            "email": ["wrong_type", "required_empty"],
            "plan": ["not_an_option"],
        }
        found, results, gaps = _run(spa, _plan(spa, "/signup", tests=tests), browser)
        assert gaps == []
        by = {(r["name"], r["test"]): r for r in results}
        # What the page refuses and its server takes.
        assert by[("age", "below_min")]["outcome"] == input_tests.ACCEPTED
        assert by[("age", "above_max")]["outcome"] == input_tests.ACCEPTED
        assert by[("nickname", "too_long")]["outcome"] == input_tests.ACCEPTED
        # …and what the server checks as well.
        assert by[("email", "wrong_type")]["outcome"] == input_tests.REFUSED
        assert by[("email", "required_empty")]["outcome"] == input_tests.REFUSED
        assert by[("plan", "not_an_option")]["outcome"] == input_tests.REFUSED
        assert {f.param for f in found} == {"age", "nickname"}
        # Filed where the request goes, not where the form is shown.
        assert {f.endpoint for f in found} == {"/api/signup"}
        assert all(f.cwe == "CWE-602" for f in found)

        # The form was submitted in the browser once, to learn its request;
        # every request the server got came from the engine.
        assert [load for load in browser.loads if load[2]] == [
            ("/signup", browser.loads[1][1], True)
        ]
        assert len(spa.calls) == 1 + len(tests["age"]) + 1 + len(tests["email"]) + 1
        assert spa.unmarked == 0  # the header the page's script adds went along
        valid = spa.calls[0][2]
        assert isinstance(valid["age"], int) and 18 <= valid["age"] <= 120
        # One field changed at a time, in the place and the kind the script gives it.
        ages = [doc["age"] for _m, _p, doc in spa.calls]
        assert 17 in ages and 121 in ages
        long_one = next(doc for _m, _p, doc in spa.calls if len(doc["user"]["nickname"]) > 20)
        assert long_one["age"] == valid["age"] and long_one["plan"] == "basic"


def test_a_form_whose_server_checks_what_its_page_checks_has_no_finding() -> None:
    with serving() as spa:
        browser = FakeBrowser(spa.url)
        plan = _plan(spa, "/order", tests={"qty": ["below_min", "above_max"], "note": ["too_long"]})
        found, results, gaps = _run(spa, plan, browser)
        assert found == [] and gaps == []
        assert {r["outcome"] for r in results} == {input_tests.REFUSED}
        # A form body, by PATCH, as its script sends it.
        assert {(m, p) for m, p, _doc in spa.calls} == {("PATCH", "/api/order")}
        assert spa.calls[0][2].keys() == {"qty", "note"}


def test_nothing_is_sent_without_the_authorization_or_without_a_browser() -> None:
    with serving() as spa:
        plan = _plan(spa, "/signup", tests={"age": ["below_min"]})
        found, results, _gaps = _run(spa, plan, None)
        assert found == [] and spa.calls == []
        assert all(r["outcome"] == input_tests.NOT_SENT for r in results)
        assert "no browser to see what that script sends" in results[0]["why"]

        # A plan that reached a run without the destructive key: the browser
        # says what the script would send, and the scan's client refuses it.
        browser = FakeBrowser(spa.url)
        found, results, _gaps = _run(spa, plan, browser, allow_destructive=False)
        assert found == [] and spa.calls == []
        assert all(r["outcome"] == input_tests.NOT_SENT for r in results)


def test_what_cannot_be_captured_or_placed_is_said() -> None:
    with serving() as spa:
        browser = FakeBrowser(spa.url)
        words = _entry(spa, "/feedback", "words", maxlength=30)
        gathered = _Gathered(subject_id=None, project_id=None, entries={"i1": words}, scripted=True)
        agent = InputTestsAgent()
        payload = agent.finalize(agent.validate(agent.heuristic(gathered)), gathered)
        plan = plan_from_proposal(payload, [words], scripted=True)
        found, results, _gaps = _run(spa, plan, browser)
        assert found == [] and spa.calls == []
        assert all("its script sent nothing" in r["why"] for r in results)

        # A field the script changes on the way has no place in its request.
        real = browser.capture

        def upper(url, fields, values=None, *, submit=False):
            got = real(url, fields, values, submit=submit)
            if got and got.get("request"):
                body = json.loads(got["request"]["body"])
                body["user"]["nickname"] = body["user"]["nickname"].upper() + "!"
                got["request"]["body"] = json.dumps(body)
            return got

        browser.capture = upper
        plan = _plan(spa, "/signup", tests={"nickname": ["too_long"], "age": ["below_min"]})
        found, results, _gaps = _run(spa, plan, browser)
        by = {r["name"]: r for r in results}
        assert by["nickname"]["outcome"] == input_tests.NOT_SENT
        assert "nowhere in what the form's script sends" in by["nickname"]["why"]
        assert by["age"]["outcome"] == input_tests.ACCEPTED


# ── rules only a page's script knows ─────────────────────────────────────────

ASKED = ["script_required", "script_too_short", "script_too_long"]


def test_rules_only_a_script_knows_are_tests_where_there_is_a_browser_to_ask() -> None:
    with serving() as spa:
        display = _ruled_by_script(spa)[0]
        # Its markup states no rule: without a browser there is nothing to
        # say a value breaks one.
        assert not set(ASKED) & set(input_tests.applicable(display))
        assert set(ASKED) <= set(input_tests.applicable(display, asking=True))
        # A rule the markup states is the markup's test, not the script's.
        stated = _entry(spa, "/signup", "nickname", maxlength=20, required=True)
        stated.submit, stated.form_method = SUBMIT_HTTP, "POST"
        can = input_tests.applicable(stated, asking=True)
        assert "too_long" in can and "required_empty" in can
        assert "script_too_long" not in can and "script_required" not in can

        plain = _plan(spa, "/profile")
        assert "asks_page" not in plain and not input_tests.asks_browser(plain)
        assert input_tests.browser_loads(plain) == 0
        plan = _plan(spa, "/profile", asking=True)
        assert plan["asks_page"] is True and input_tests.asks_browser(plan)
        assert {c["test"] for c in plan["forms"][0]["cases"]} >= set(ASKED)
        # One load to ask the page; more only past what one load is asked.
        assert input_tests.browser_loads(plan) == 1
        # Asking costs the target nothing it is not also sent: the bound on
        # requests counts each such test as any other.
        assert input_tests.request_bound(plan) > input_tests.request_bound(plain)


def test_a_value_is_sent_only_where_the_pages_script_refuses_it() -> None:
    with serving() as spa:
        browser = FakeBrowser(spa.url)
        plan = _plan(spa, "/profile", tests={"display": ASKED, "bio": ASKED}, asking=True)
        found, results, gaps = _run(spa, plan, browser)
        assert gaps == []
        by = {(r["name"], r["test"]): r for r in results}

        # The page was asked once, about every value before any was sent.
        [(path, cases)] = browser.asked
        assert path == "/profile" and ("display", "") in cases and ("bio", "a") in cases
        # The name: its script wants 3 to 30 characters, its server takes anything.
        for test in ASKED:
            assert by[("display", test)]["outcome"] == input_tests.ACCEPTED
            assert by[("display", test)]["page_says"] == "Name must be 3 to 30 characters"
        # The bio: empty and short are fine by the page — never sent…
        for test in ("script_required", "script_too_short"):
            assert by[("bio", test)]["outcome"] == input_tests.NOT_SENT
            assert "was not seen to refuse this value" in by[("bio", test)]["why"]
        # …and the long one the server refuses as its page does.
        assert by[("bio", "script_too_long")]["outcome"] == input_tests.REFUSED

        [finding] = found
        assert finding.param == "display" and finding.cwe == "CWE-602"
        assert finding.endpoint == "/profile"
        assert "the page itself refuses an empty value" in finding.description
        assert '"Name must be 3 to 30 characters"' in finding.description
        assert "the page itself refuses it" in finding.evidence

        # What the server got: the valid one, the three for the name, one bio.
        sent = [doc for _m, _p, doc in spa.calls]
        assert len(sent) == 5
        assert {"", "a"} <= {d["display"] for d in sent}
        assert sum(1 for d in sent if d["display"] == "a" * 300) == 1
        assert not any(d["bio"] in ("", "a") for d in sent)


def test_a_value_the_markup_has_no_rule_against_is_a_rule_broken_where_the_script_has_one() -> None:
    with serving() as spa:
        browser = FakeBrowser(spa.url)
        tests = {
            "seats": ["zero_amount", "huge_number", "script_required"],
            "guest": ["script_required", "script_too_long"],
        }
        plan = _plan(spa, "/booking", tests=tests, asking=True)
        found, results, gaps = _run(spa, plan, browser)
        assert gaps == []
        by = {(r["name"], r["test"]): r for r in results}
        # Zero seats: the markup says nothing against it — a lead, were it
        # not that the page's script refuses it, and the server does not.
        assert by[("seats", "zero_amount")]["outcome"] == input_tests.ACCEPTED
        assert by[("seats", "zero_amount")]["page_says"] == "Between 1 and 8 seats"
        assert by[("seats", "script_required")]["outcome"] == input_tests.ACCEPTED
        # The name: the server asks for one as the page does; a long one is
        # fine by both, and is not sent.
        assert by[("guest", "script_required")]["outcome"] == input_tests.REFUSED
        assert by[("guest", "script_too_long")]["outcome"] == input_tests.NOT_SENT

        [finding] = found
        assert (finding.endpoint, finding.param, finding.cwe) == (
            "/api/booking",
            "seats",
            "CWE-602",
        )
        assert "Between 1 and 8 seats" in finding.description
        # The form's script sent nothing for what its page shows (no name):
        # it was captured with every field filled in.
        assert [submit for path, _v, submit in browser.loads if path == "/booking"].count(True) == 2
        seats = [doc["seats"] for _m, _p, doc in spa.calls]
        assert 0 in seats and "" in seats


def test_without_a_browser_such_a_rule_is_not_guessed_at() -> None:
    with serving() as spa:
        plan = _plan(spa, "/profile", tests={"display": ASKED}, asking=True)
        found, results, _gaps = _run(spa, plan, None)
        assert found == []
        assert {r["outcome"] for r in results} == {input_tests.NOT_SENT}
        assert all("no browser to ask the page" in r["why"] for r in results)
        # Only the valid submission went: nothing the page might take as well.
        assert len(spa.calls) == 1


def test_a_finding_that_rests_on_the_page_is_looked_for_again_only_by_asking_the_page() -> None:
    with serving() as spa:
        plan = _plan(spa, "/booking", tests={"seats": ["zero_amount"]}, asking=True)
        asked: dict[str, list[str]] = {}
        [finding], _results, _gaps = _run(spa, plan, FakeBrowser(spa.url), asked=asked)
        assert finding.cwe == "CWE-602"
        behind = input_tests.tests_behind(finding.evidence, finding.cwe, with_page=True)
        assert behind == {"zero_amount", "zero_amount@page"}
        assert behind <= set(asked["/api/booking seats"])
        assert input_tests.tests_behind(finding.evidence, finding.cwe) == {"zero_amount"}

        # A run whose browser could not ask the page sends zero all the same
        # — the markup has no rule against it — and has a lead, not this
        # finding: it did not look for this one again, and does not close it.
        mute = FakeBrowser(spa.url)
        mute.probe = lambda *_asked: None  # type: ignore[method-assign]
        later: dict[str, list[str]] = {}
        [lead], _results, _gaps = _run(spa, plan, mute, asked=later)
        assert lead.cwe == "CWE-1284"
        assert later["/api/booking seats"] == ["zero_amount"]
        assert not behind <= set(later["/api/booking seats"])


# ── a form that names no address ─────────────────────────────────────────────


def test_a_page_that_answers_its_own_form_with_itself_has_accepted_nothing() -> None:
    """Read from its HTML alone, a form its page's script handles looks like
    one sent by GET to its own page — and the server, which never reads it,
    answers a broken value as it answers a valid one: with the page."""
    with serving() as spa:
        entries = _as_html_alone_has_it(spa, "/order")
        agent = InputTestsAgent()
        gathered = _Gathered(
            subject_id=None, project_id=None, entries={f"i{n}": e for n, e in enumerate(entries)}
        )
        payload = agent.finalize(agent.validate(agent.heuristic(gathered)), gathered)
        plan = plan_from_proposal(payload, entries)
        assert [f["method"] for f in plan["forms"]] == ["GET"]
        found, results, _gaps = _run(spa, plan, None, allow_destructive=False)
        assert found == []
        ruled = [r for r in results if r["test"] in ("below_min", "above_max", "too_long")]
        assert ruled and {r["outcome"] for r in ruled} == {input_tests.INCONCLUSIVE}
        assert all("nothing shows the server reads this form" in r["why"] for r in ruled)
        assert spa.calls == []  # nothing but GETs of the page

        # A form the server does read answers with something of its own, and
        # is judged as ever: here it refuses what its page refuses.
        entries = _as_html_alone_has_it(spa, "/find")
        gathered = _Gathered(subject_id=None, project_id=None, entries={"i1": entries[0]})
        payload = agent.finalize(agent.validate(agent.heuristic(gathered)), gathered)
        found, results, _gaps = _run(spa, plan_from_proposal(payload, entries), None)
        by = {r["test"]: r for r in results}
        assert by["too_long"]["outcome"] == input_tests.REFUSED and found == []


def test_a_form_taken_for_a_scripts_that_the_browser_sends_is_tested_by_get() -> None:
    with serving() as spa:
        browser = FakeBrowser(spa.url)
        plan = _plan(spa, "/find", tests={"q": ["too_long"]})
        [form] = plan["forms"]
        assert form["sent_by"] == "script" and form["method"] == "POST"
        found, results, gaps = _run(spa, plan, browser)
        assert found == [] and gaps == []
        [result] = results
        # Submitted in the browser, it set off for its own page by GET: sent
        # that way by the engine, and refused by the server as by its page.
        assert (result["method"], result["outcome"]) == ("GET", input_tests.REFUSED)
        assert spa.calls == [] and len(spa.searches) == 2
        assert len(spa.searches[1]) == 41


def test_a_browser_tells_a_form_a_script_handles_from_one_it_sends() -> None:
    from app.scanning import inputs, markup

    origin = "https://shop.example.test"
    page = f"{origin}/signup"
    html_form = '<form><input name="email" type="email" required></form>'

    def shown(handled: bool) -> list[dict]:
        return [
            {
                "tag": "input",
                "type": "email",
                "name": "email",
                "required": True,
                "visible": True,
                "form": {"method": "GET", "action": page, "has_action": False, "handled": handled},
            }
        ]

    # In the HTML, naming no address; in the browser, a script listens for
    # it being submitted: that script's to send, whichever reading came first.
    for html_first in (True, False):
        found = inputs.Inventory(origin + "/")
        readings = [
            lambda found=found: found.add_document(page, markup.parse(html_form)),
            lambda found=found: found.add_rendered(page, shown(True)),
        ]
        for reading in readings if html_first else reversed(readings):
            reading()
        [entry] = found.as_list()
        assert entry["submit"] == inputs.SUBMIT_SCRIPT and entry["source"].count("+") == 1
    # Nothing listens: the browser sends it, to its own page.
    found = inputs.Inventory(origin + "/")
    found.add_document(page, markup.parse(html_form))
    found.add_rendered(page, shown(False))
    assert found.as_list()[0]["submit"] == inputs.SUBMIT_HTTP


# ── a scan, from its crawl to its findings ───────────────────────────────────


def test_a_scan_asks_the_page_and_sends_what_it_refuses(
    client, make_user, login, make_project, db, monkeypatch, asks_pages
) -> None:
    """Crawl, proposal, plan, approval, run: the tests of rules only a page's
    script knows are proposed where the scanner has a browser, the plan says
    what that browser does, and the run starts one for them."""
    from app.rbac import Role
    from app.scanning import render
    from tests.test_ai_input_tests import _crawled, _finished, _planned, _target

    started: list[FakeBrowser] = []

    class Browser(FakeBrowser):
        def __init__(self, _client, base_url: str, **_settings) -> None:
            super().__init__(base_url.rstrip("/"))

        def start(self) -> None:
            started.append(self)

        def close(self) -> None:
            self.alive = False

    monkeypatch.setattr(render, "Renderer", Browser)
    with serving() as spa:
        target = _target(db, make_project, spa.port)
        c = login(make_user(Role.LEAD))
        found = _crawled(c, target.id)
        listed = c.get(f"/api/scans/{found['id']}/inputs").json()
        display = next(i for i in listed["inputs"] if i["name"] == "display")
        assert set(ASKED) <= set(listed["tests"][display["key"]])

        p = c.post("/api/ai/proposals", json={"agent": "input_tests", "subject_id": found["id"]})
        assert p.status_code == 201, p.text
        planned = _planned(c, p.json()["id"])
        plan = planned["plan"]
        assert plan["input_tests"]["asks_page"] is True
        notes = " ".join(plan["notes"])
        assert "rules only a page's script knows" in notes
        assert "with every request blocked" in notes

        spa.calls.clear()
        assert c.post(f"/api/scans/{planned['id']}/approve", json={}).status_code == 200
        done = _finished(c, planned["id"])
        assert done["status"] == "completed" and done["partial_reason"] == "", done
        assert done["requests_made"] <= plan["estimated_requests"]
        assert len(started) == 1 and started[0].asked and not started[0].alive
        ran = done["engines"]["input_validation"]
        cases = {(x["action"], x["name"], x["test"]): x for x in ran["cases"]}
        taken = cases[("/profile", "display", "script_too_short")]
        assert taken["outcome"] == "accepted"
        assert taken["page_says"] == "Name must be 3 to 30 characters"
        assert cases[("/profile", "bio", "script_too_short")]["outcome"] == "not_sent"
        assert cases[("/profile", "bio", "script_too_long")]["outcome"] == "refused"

        findings = c.get(f"/api/targets/{target.id}/findings").json()
        filed = {(f["endpoint"], f["param"], f["cwe"]) for f in findings}
        assert ("/profile", "display", "CWE-602") in filed
        assert not any(param == "bio" for _e, param, _c in filed)


# ── the real browser, where one is installed ─────────────────────────────────


@pytest.fixture
def real_browser(monkeypatch):
    """A renderer on the scan's own Chromium; skipped where there is none.
    As root, without its sandbox (Chromium refuses to run sandboxed as root)."""
    import os

    from app.config import get_settings
    from app.scanning import render

    if not render.available():
        pytest.skip("Node is not installed: the browser is not tested here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)
    started: list = []

    def start(spa: Spa, client: ScopedHttpClient | None = None):
        renderer = render.Renderer(
            client or _client(), spa.url + "/", user_agent="RiftScope-test/1.0"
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


def test_the_browser_hands_back_what_a_script_sends_and_sends_none_of_it(real_browser) -> None:
    with serving() as spa:
        browser = real_browser(spa)
        typed = {"email": "a.b@example.test", "age": "33", "nickname": "nick7", "plan": "plus"}
        got = browser.capture(spa.url + "/signup", list(typed), typed, submit=True)
        assert got is not None and got["typed"] == {**typed, "news": "yes"}
        request = got["request"]
        assert (request["method"], request["url"]) == ("POST", f"{spa.url}/api/signup")
        assert json.loads(request["body"]) == {
            "user": {"email": "a.b@example.test", "nickname": "nick7"},
            "age": 33,
            "plan": "plus",
            "news": True,
        }
        assert request["headers"]["x-requested-with"] == "fetch"
        assert spa.calls == []  # stopped in the browser
        # A form the browser itself sends, by GET: said, and not sent either.
        found = browser.capture(spa.url + "/find", ["q"], {"q": "kettle"}, submit=True)
        assert found is not None and found["request"] is None
        assert found["navigated"] == f"{spa.url}/find?q=kettle" and spa.searches == []


def test_the_browser_says_what_a_page_refuses_without_sending_anything(real_browser) -> None:
    with serving() as spa:
        client = _client()
        browser = real_browser(spa, client)
        said = browser.probe(
            spa.url + "/booking",
            ["guest", "seats"],
            {"guest": "Riley", "seats": "2"},
            [("guest", ""), ("seats", "0"), ("seats", "3"), ("guest", "a" * 300)],
        )
        assert said == {
            ("guest", ""): "Please give a name",
            ("seats", "0"): "Between 1 and 8 seats",
        }
        # An ordinary form whose script checks before it lets the browser send it.
        said = browser.probe(
            spa.url + "/profile",
            ["display", "bio"],
            {"display": "Riley Stone", "bio": "hello"},
            [("display", "a"), ("bio", "b" * 300), ("bio", "")],
        )
        assert said == {
            ("display", "a"): "Name must be 3 to 30 characters",
            ("bio", "b" * 300): "Bio must be 100 characters or fewer",
        }
        assert spa.calls == [] and {r.method for r in client.records} == {"GET"}


def test_a_rendered_page_says_which_of_its_forms_a_script_listens_to(real_browser) -> None:
    with serving() as spa:
        browser = real_browser(spa)
        heard = {}
        for path in ("/signup", "/find", "/profile"):
            shown = browser.render(spa.url + path)
            assert shown is not None and shown.error == ""
            heard[path] = {c["name"]: c["form"] for c in shown.controls if c.get("form")}
        assert heard["/signup"]["email"]["handled"] is True
        assert heard["/signup"]["email"]["has_action"] is False
        assert heard["/find"]["q"]["handled"] is False  # the browser's own to send
        assert heard["/profile"]["display"]["has_action"] is True
