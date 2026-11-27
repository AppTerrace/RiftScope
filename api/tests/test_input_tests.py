"""Input tests (app/scanning/input_tests.py) against a small shop whose pages
ask for more than its server checks (tests/input_shop.py): what the engine
sends and how, how it judges the answers, what it files, what it leaves
alone — and what a hostile page cannot make it do."""

import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from app import findings_scope
from app.enums import (
    Confidence,
    ScanIntensity,
    ScanProfile,
    Severity,
    TargetAuthKind,
    TestClass,
)
from app.scanning import input_tests, inputs, markup, pattern_safety
from app.scanning.auth import AuthSession, AuthSpec
from app.scanning.planner import build_plan
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import RequestBudgetExhausted, ScopedHttpClient, ScopedResponse
from app.scanning.wordlists import DEFAULT_ERROR_SIGNATURES
from tests.input_shop import SETTINGS, serving


@pytest.fixture
def shop() -> Iterator[SimpleNamespace]:
    with serving() as state:
        yield state


def _client(*, allow_destructive: bool = True, max_requests: int = 0) -> ScopedHttpClient:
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
        max_requests=max_requests,
    )


def _inventory(shop, *paths: str) -> list[inputs.InputEntry]:
    client = _client()
    inv = inputs.Inventory(shop.url + "/")
    for path in paths:
        resp = client.get(shop.url + path)
        inv.add_document(shop.url + path, markup.parse(resp.text))
    return inv.entries


def _plan(entries: list[inputs.InputEntry], only: set[str] | None = None) -> dict:
    """Every applicable test of every input, as a designer would propose them."""
    forms: dict[tuple[str, str], dict] = {}
    for e in entries:
        for test in input_tests.applicable(e):
            if only is not None and test not in only:
                continue
            form = forms.setdefault(
                (e.form_method, e.form_action),
                {
                    "page": e.page,
                    "method": e.form_method,
                    "action": e.form_action,
                    "samples": {},
                    "purposes": {},
                    "conceal": [],
                    "cases": [],
                },
            )
            form["cases"].append({"key": e.key, "name": e.name, "test": test})
    return {"forms": list(forms.values()), "left_out": []}


def _run(client: ScopedHttpClient, base: str, plan: dict):
    results: list[dict] = []
    asked: dict[str, list[str]] = {}
    gaps: list[str] = []
    found = list(
        input_tests.check_input_validation(
            client, base, plan, DEFAULT_ERROR_SIGNATURES, results, asked, gaps
        )
    )
    return found, results, asked, gaps


def _control(html: str) -> markup.Control:
    return markup.parse(f"<form action='/x' method='post'>{html}</form>").forms[0].controls[0]


def _entry(html: str) -> inputs.InputEntry:
    inv = inputs.Inventory("https://shop.example.test/")
    form = f"<form action='/x' method='post'>{html}</form>"
    inv.add_document("https://shop.example.test/page", markup.parse(form))
    return inv.entries[0]


# ── The catalog ──────────────────────────────────────────────────────────────


def test_each_input_is_given_the_tests_its_rules_call_for(shop) -> None:
    by_name = {e.name: e for e in _inventory(shop, "/signup")}
    assert input_tests.applicable(by_name["email"]) == [
        "required_empty",
        "too_long",
        "wrong_type",
    ]
    # …and, where the page states no rule against it, what a number should
    # not be: an age with decimals.
    assert input_tests.applicable(by_name["age"]) == [
        "wrong_type",
        "below_min",
        "above_max",
        "decimal_places",
    ]
    assert input_tests.applicable(by_name["plan"]) == ["not_an_option"]
    assert input_tests.applicable(by_name["zip"]) == [
        "pattern_mismatch",
        "special_characters",
        "oversized",
    ]
    assert input_tests.applicable(by_name["password"]) == ["too_short"]
    # A hidden field that carries the form's own token is left as it is. Nor
    # is a field tested that the page keeps from its visitor without making
    # it a hidden input — the field that is there for robots to fill in.
    assert input_tests.applicable(by_name["csrf"]) == []
    assert by_name["website"].visible is False
    assert input_tests.applicable(by_name["website"]) == []


def test_why_an_input_has_no_test_is_said(shop) -> None:
    entries = _inventory(shop, "/signup", "/quote")
    left = input_tests.forms_left_alone(entries)
    assert left == {}  # a sign-up has two passwords: not a login
    why = {e.name: input_tests.why_untested(e, left) for e in entries}
    assert why["csrf"] == "a hidden field: a token of the form's own, left as the page has it"
    assert why["website"] == "kept from visitors"
    assert why["password2"] == "no rule to test: the page states none for it"
    assert why["email"] == "" and why["qty"] == ""  # they have tests
    # A form that sends a file is the file-upload class's, every field of it.
    upload = _entry('<input name="title" required><input type="file" name="doc">')
    assert input_tests.forms_left_alone([upload]) == {}  # one entry of two: see below
    inv = inputs.Inventory("https://shop.example.test/")
    inv.add_document(
        "https://shop.example.test/u",
        markup.parse(
            "<form action='/u' method='post'><input name='title' required>"
            "<input type='file' name='doc'></form>"
        ),
    )
    assert input_tests.testable(inv.entries) == {}
    assert "a file upload" in input_tests.why_untested(
        inv.entries[0], input_tests.forms_left_alone(inv.entries)
    )


def test_an_input_a_browser_would_not_send_is_not_tested() -> None:
    assert input_tests.applicable(_entry('<input name="a" required>')) == [
        "required_empty",
        "special_characters",
        "oversized",
        "unicode_text",
        "nul_byte",
        "duplicate_parameter",
        "array_parameter",
    ]
    # A browser sends nothing for a field the page disables: none of a
    # visitor's tests — and, where the page wrote something into it, the one
    # test that sends it all the same.
    assert input_tests.applicable(_entry('<input name="a" required disabled>')) == []
    assert input_tests.applicable(_entry('<input name="a" value="5" disabled>')) == [
        "disabled_sent"
    ]
    assert input_tests.applicable(_entry('<input name="a" required hidden>')) == []
    # Hidden on a phone is not hidden.
    assert input_tests.applicable(_entry('<input name="a" required class="hidden md:block">'))
    # A list whose choices name no value is sent their text, which is read.
    listed = _entry('<select name="size"><option>Choose</option><option>Large</option></select>')
    assert listed.options == ["Choose", "Large"]
    assert input_tests.applicable(listed) == ["not_an_option"]


def test_the_values_are_made_from_the_pages_own_rules(shop) -> None:
    by_name = {e.name: e for e in _inventory(shop, "/signup")}
    email, age, zip_code, plan = by_name["email"], by_name["age"], by_name["zip"], by_name["plan"]
    too_long = input_tests.case_value("too_long", email)
    assert len(too_long) == 41 and too_long.endswith("@riftscope.invalid")
    assert input_tests.case_value("below_min", age) == "17"
    assert input_tests.case_value("above_max", age) == "121"
    # A value proposed with the plan is used only if it breaks the rule.
    assert input_tests.case_value("pattern_mismatch", zip_code, "12345") != "12345"
    assert input_tests.case_value("pattern_mismatch", zip_code, "1234") == "1234"
    assert input_tests.case_value("not_an_option", plan, "free") == "riftscope-not-an-option"
    assert input_tests.case_value("not_an_option", plan, "enterprise") == "enterprise"
    # The valid choice is the first real one, not the empty "Choose a plan".
    assert input_tests.valid_value(plan) == "free"
    assert input_tests.valid_value(age, "200") == "18"
    assert input_tests.keeps_rules(email, input_tests.valid_value(email))


def test_the_marked_value_fits_the_room_the_page_leaves() -> None:
    from app.scanning import reflection

    marker, value = input_tests.marked(None)
    assert value == reflection.probe(marker) and len(value) == 31
    # A search box of twenty characters: a shorter marker, both halves.
    marker, value = input_tests.marked(20)
    assert value == reflection.probe(marker) and len(value) == 17
    # Less room still: the closing half is left off; what ends a context is not.
    marker, value = input_tests.marked(12)
    assert value == marker + reflection.SPECIALS and len(value) == 11
    (hit,) = reflection.find(f"<p>Hello {value}</p>", marker)
    assert hit.context == "html" and hit.breaks_out
    # With no room for the characters and a marker, the test is not offered:
    # cut to fit it would say nothing, and too long it is refused for its length.
    assert "special_characters" not in input_tests.applicable(
        _entry('<input name="a" maxlength="10">')
    )
    assert "special_characters" in input_tests.applicable(_entry('<input name="a" maxlength="11">'))


def test_a_valid_value_is_made_from_the_pattern_itself() -> None:
    for html, expected in (
        ('<input name="c" pattern="[A-Z]{3}[0-9]{2}">', "AAA11"),
        ('<input name="p" pattern="[0-9]+" minlength="6" maxlength="8">', "123456"),
        ('<input name="hp" pattern="(\\+62|0)[0-9]{9,12}">', "0812345678"),
    ):
        control = _control(html)
        value = input_tests.valid_value(control)
        assert value == expected and input_tests.satisfies(control, value)
    # A password's conditions are met by one of the values a person would type.
    strong = _control('<input name="pw" pattern="(?=.*[a-z])(?=.*[A-Z])(?=.*\\d).{8,}">')
    assert input_tests.satisfies(strong, input_tests.valid_value(strong))


def test_what_a_plan_may_propose_is_plain_and_does_what_it_is_for() -> None:
    plan = _entry('<select name="plan"><option value="a">A</option></select>')
    for unsafe in (
        "x' OR '1'='1",
        "<script>alert(1)</script>",
        "a; DROP TABLE users",
        "x\r\nSet-Cookie: a=b",
        "${7*7}",
        "`id`",
        "a" * 65,
    ):
        assert not input_tests.proposable(unsafe)
        assert input_tests.case_value("not_an_option", plan, unsafe) == "riftscope-not-an-option"
    assert input_tests.case_value("not_an_option", plan, "admin") == "admin"
    # A sample is for a field with a pattern, and must fit it: free text gets
    # the engine's own value whatever a plan says.
    free, coded = _control('<input name="note">'), _control('<input name="c" pattern="[A-Z]{3}">')
    assert not input_tests.takes_sample(free, "anything")
    assert input_tests.valid_value(free, "Buy at example.org").startswith("RiftScope test ")
    assert input_tests.takes_sample(coded, "XYZ") and not input_tests.takes_sample(coded, "xyz")
    assert input_tests.valid_value(coded, "XYZ") == "XYZ"


# ── What a hostile page cannot make the engine do ────────────────────────────


def test_a_page_cannot_make_a_value_of_any_size() -> None:
    # A minimum length of a gigabyte: not obliged.
    huge = _control('<input name="a" minlength="999999999">')
    assert len(input_tests.valid_value(huge)) < 100
    assert not input_tests.satisfies(huge, input_tests.valid_value(huge))
    # A number that is a billion digits written out.
    number = _control('<input name="n" type="number" min="1e999999999" max="9e999999999">')
    assert input_tests.valid_value(number) == "1"
    # …and whose bound, unreadable as one, is not tested as one.
    unreadable = _entry('<input name="n" type="number" min="1e999999999">')
    assert input_tests.applicable(unreadable) == ["wrong_type", "huge_number", "decimal_places"]
    assert input_tests.case_value("below_min", unreadable) is None
    # The last day of the calendar has no day after it.
    last = _entry('<input name="d" type="date" max="9999-12-31">')
    assert input_tests.case_value("above_max", last) is None
    # Lengths past what a test sends are not tested at all…
    assert "too_long" not in input_tests.applicable(_entry('<input name="t" maxlength="30000000">'))
    # …also when the page states them only once the plan is made.
    live = _entry('<input name="t" maxlength="30000000" minlength="20000000">')
    assert input_tests.case_value("too_long", live) is None
    assert input_tests.case_value("too_short", live) is None


def test_a_pattern_that_backtracks_is_not_matched_at_all() -> None:
    evil = _control('<input name="p" pattern="(a+)+b">')
    began = time.monotonic()
    assert not input_tests.keeps_rules(evil, "a" * 60)
    assert not input_tests.takes_sample(evil, "a" * 60)
    assert input_tests.valid_value(evil).startswith("RiftScope test ")
    entry = _entry('<input name="p" pattern="(a+)+b" required>')
    # Its pattern is unreadable here: the rule is not tested, the others are.
    assert input_tests.applicable(entry) == ["required_empty", "special_characters", "oversized"]
    assert input_tests.case_value("pattern_mismatch", entry) is None
    assert time.monotonic() - began < 2


# ── Running a plan ───────────────────────────────────────────────────────────


def test_the_server_is_held_to_what_its_pages_ask(shop) -> None:
    client = _client()
    plan = _plan(_inventory(shop, "/signup"))
    found, results, asked, gaps = _run(client, shop.url + "/", plan)
    by_param = {(f.param, f.cwe): f for f in found}
    outcomes = {(r["name"], r["test"]): r["outcome"] for r in results}

    # Sent as a browser sends it: nothing was refused as forged, no token was
    # stale, and the field that is there for robots was never filled in.
    assert shop.forged == 0 and shop.trapped == 0 and gaps == []
    assert not any(r.get("status") == 403 for r in results)

    # Age and plan are business rules the server does not keep. The valid
    # submission led on to /welcome and so did these: that much is seen.
    age = by_param[("age", "CWE-602")]
    assert (age.severity, age.confidence, age.endpoint) == (
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "/signup",
    )
    assert "- below_min · a value below the page's minimum: sent 17 [302] → accepted" in (
        age.evidence
    )
    assert by_param[("plan", "CWE-602")].severity == Severity.MEDIUM
    # A pattern, and a password's length, are formats: Low. The short
    # password was sent in both password fields, or "they do not match"
    # would have hidden that its length is not checked.
    assert by_param[("zip", "CWE-602")].severity == Severity.LOW
    assert by_param[("password", "CWE-602")].severity == Severity.LOW
    # The e-mail address is checked on the server: nothing to file.
    assert not any(f.param == "email" for f in found)
    assert outcomes[("email", "wrong_type")] == input_tests.REFUSED
    assert outcomes[("email", "required_empty")] == input_tests.REFUSED
    # A quote in the bio reaches a database query: filed as the reflection
    # check files the same thing for a parameter of an address.
    bio = by_param[("bio", "CWE-89")]
    assert bio.title == "Parameter 'bio' causes a database error (possible SQL injection)"
    assert (bio.severity, bio.owasp_category) == (Severity.HIGH, "A03:2021")
    assert "syntax error from MySQL" in bio.evidence
    # The nickname comes back on the page the submission leads to, as sent.
    nickname = by_param[("nickname", "CWE-79")]
    assert nickname.title == "Unescaped reflection of parameter 'nickname'"
    assert "on the page the submission leads to" in nickname.description
    assert "in the text of the page" in nickname.evidence
    # What was judged, test by test: what "no longer observed" will rest on.
    assert asked["/signup age"] == ["wrong_type", "below_min", "above_max", "decimal_places"]
    assert 0 < client.request_count <= input_tests.request_bound(plan)


def test_a_message_on_the_next_page_is_read_in_its_own_language(shop) -> None:
    client = _client()
    found, results, _asked, _gaps = _run(
        client, shop.url + "/", _plan(_inventory(shop, "/profile"))
    )
    outcomes = {(r["name"], r["test"]): (r["outcome"], r["why"]) for r in results}
    # Both answers are a redirect back to the form: what tells them apart is
    # on the page that follows, and says "Nama wajib diisi."
    outcome, why = outcomes[("display_name", "required_empty")]
    assert outcome == input_tests.REFUSED and "wajib" in why
    assert outcomes[("display_name", "too_long")][0] == input_tests.ACCEPTED
    (finding,) = [f for f in found if f.cwe == "CWE-602"]
    assert (finding.param, finding.severity) == ("display_name", Severity.LOW)
    assert "- too_long" in finding.evidence and "→ accepted" in finding.evidence


def test_a_json_answer_is_read_for_what_it_says(shop) -> None:
    client = _client()
    found, results, _asked, _gaps = _run(client, shop.url + "/", _plan(_inventory(shop, "/quote")))
    outcomes = {(r["name"], r["test"]): r["outcome"] for r in results}
    assert outcomes[("qty", "above_max")] == input_tests.REFUSED  # "success": false
    assert outcomes[("qty", "wrong_type")] == input_tests.REFUSED
    assert outcomes[("qty", "required_empty")] == input_tests.REFUSED
    assert outcomes[("qty", "below_min")] == input_tests.ACCEPTED
    by_param = {f.param: f for f in found if f.cwe == "CWE-602"}
    assert by_param["qty"].severity == Severity.MEDIUM
    assert "below_min" in by_param["qty"].evidence and "above_max" in by_param["qty"].evidence
    # The coupon's valid value was made from its pattern; the one that breaks
    # it was taken all the same.
    assert by_param["coupon"].severity == Severity.LOW
    sent = [form for path, form in shop.posts if path == "/api/quote"]
    assert sent[0]["coupon"] == "AAA11"
    # What is not the visitor's to fill in went as the page has it — a hidden
    # field a script would fill, a read-only one — and the form went with the
    # button a browser sends it with.
    assert all((f["tz"], f["send"]) == ("", "quote") for f in sent)
    assert (sent[0]["ref"], sent[1]["ref"]) == ("", "")
    # A read-only field is still one a request can change: the tests of it
    # that put a value there (and only they) sent something in it.
    assert len([f for f in sent if f.get("ref")]) == 4


def test_a_form_that_refuses_valid_values_is_not_tested_further(shop) -> None:
    client = _client()
    found, results, asked, _gaps = _run(
        client, shop.url + "/", _plan(_inventory(shop, "/newsletter", "/broken"))
    )
    assert found == [] and asked == {}
    news = [r for r in results if r["action"] == "/newsletter"]
    assert news and all(r["outcome"] == input_tests.INCONCLUSIVE for r in news)
    assert "the valid submission was refused as well" in news[0]["why"]
    assert "CAPTCHA" in news[0]["why"]
    # Its tests were not sent: each would have done what the form does, to
    # learn nothing.
    assert len([1 for path, _form in shop.posts if path == "/newsletter"]) == 1
    # A form that fails whatever it is sent: its failure is not the value's.
    broken = {r["test"]: r for r in results if r["action"] == "/broken"}
    assert broken["too_long"]["outcome"] == input_tests.INCONCLUSIVE
    assert broken["special_characters"]["outcome"] == input_tests.INCONCLUSIVE
    assert "fails with valid values too" in broken["special_characters"]["why"]


def test_a_search_box_that_checks_and_encodes_gives_nothing_to_file(shop) -> None:
    client = _client(allow_destructive=False)
    found, results, _asked, _gaps = _run(client, shop.url + "/", _plan(_inventory(shop, "/search")))
    assert found == []
    outcomes = {r["test"]: r["outcome"] for r in results}
    assert outcomes["too_long"] == input_tests.REFUSED
    # Quotes and brackets break no rule of the page: taken in its stride —
    # no failure, nothing written back as sent — is "handled", not "accepted".
    assert outcomes["special_characters"] == input_tests.HANDLED


def test_a_post_form_is_not_sent_without_the_destructive_authorization(shop) -> None:
    client = _client(allow_destructive=False)
    plan = _plan(_inventory(shop, "/signup", "/search"))
    found, results, _asked, _gaps = _run(client, shop.url + "/", plan)
    assert shop.posts == []
    assert not any(f.endpoint == "/signup" for f in found)
    signup = [r for r in results if r["action"] == "/signup"]
    assert signup and all(r["outcome"] == input_tests.NOT_SENT for r in signup)
    # The GET form is a read, as any probe's: it is still tested.
    assert any(r["action"] == "/search" and r["outcome"] == input_tests.REFUSED for r in results)


def test_forms_named_for_what_they_do_and_logins_are_left_alone(shop) -> None:
    client = _client()
    plan = {
        "forms": [
            {
                "page": shop.url + "/account",
                "method": "POST",
                "action": shop.url + path,
                "cases": [{"key": "k", "name": name, "test": "special_characters"}],
            }
            for path, name in (("/account/delete", "reason"), ("/login", "user"))
        ]
    }
    found, results, _asked, _gaps = _run(client, shop.url + "/", plan)
    assert found == [] and shop.posts == []
    why = " ".join(r["why"] for r in results)
    assert '("delete")' in why and "login" in why
    # Neither is offered a test in the first place, and the inventory says why.
    entries = _inventory(shop, "/account")
    assert input_tests.testable(entries) == {}
    left = input_tests.forms_left_alone(entries)
    why = {e.name: input_tests.why_untested(e, left) for e in entries}
    assert why["reason"] == 'form named "delete": left alone, each test would do it again'
    assert why["user"] == why["pass"] == "a login: brute force's to test"


def test_a_form_gone_from_its_page_and_a_test_not_in_the_catalog(shop) -> None:
    client = _client()
    (q,) = _inventory(shop, "/search")
    plan = {
        "forms": [
            {
                "page": shop.url + "/search",
                "method": "POST",
                "action": shop.url + "/no-such-form",
                "cases": [{"key": "k", "name": "q", "test": "too_long"}],
            },
            {
                "page": q.page,
                "method": "GET",
                "action": q.form_action,
                "cases": [{"key": q.key, "name": "q", "test": "drop_table", "value": "x"}],
            },
        ]
    }
    found, results, asked, _gaps = _run(client, shop.url + "/", plan)
    assert found == [] and asked == {}
    assert [r["outcome"] for r in results] == [input_tests.NOT_SENT] * 2
    assert "not on its page" in results[0]["why"]
    # Its value was never sent: the form went once, valid, and that was all.
    assert not any(urlsplit(path).query == "q=x" for path in shop.gets)


def test_a_plan_that_names_another_site_sends_nothing(shop) -> None:
    client = _client()
    plan = {
        "forms": [
            {
                "page": page,
                "method": "POST",
                "action": action,
                "cases": [{"key": "k", "name": "qty", "test": "below_min"}],
            }
            for page, action in (
                (shop.url + "/quote", "http://other.example.test/api/quote"),
                ("http://other.example.test/quote", shop.url + "/api/quote"),
            )
        ]
    }
    found, results, _asked, _gaps = _run(client, shop.url + "/", plan)
    assert found == [] and client.request_count == 0
    assert all("not on this target" in r["why"] for r in results)


def test_a_field_a_browser_showed_to_be_hidden_is_left_as_the_page_has_it(shop) -> None:
    client = _client()
    plan = _plan(_inventory(shop, "/quote"), only={"below_min"})
    # Told by the inventory (a browser's computed style) rather than the markup.
    plan["forms"][0]["conceal"] = ["coupon"]
    _run(client, shop.url + "/", plan)
    assert all(form["coupon"] == "" for path, form in shop.posts if path == "/api/quote")


def test_what_was_judged_is_kept_when_the_run_is_cut_short(shop) -> None:
    plan = _plan(_inventory(shop, "/signup"))
    client = _client(max_requests=24)
    results: list[dict] = []
    asked: dict[str, list[str]] = {}
    found = []
    run = input_tests.check_input_validation(
        client, shop.url + "/", plan, DEFAULT_ERROR_SIGNATURES, results, asked, []
    )
    with pytest.raises(RequestBudgetExhausted):
        for finding in run:
            found.append(finding)
    # The fields whose tests were done before the budget ran out are filed.
    assert {"age", "plan"} <= {f.param for f in found}
    assert "/signup age" in asked and len(results) < input_tests.counts(plan)[1]


def test_one_form_the_engine_trips_over_does_not_cost_the_rest(shop, monkeypatch) -> None:
    client = _client()
    plan = _plan(_inventory(shop, "/quote", "/search"))
    real = input_tests._live_form

    def tripping(c, page, method, action, script=None):
        if action.endswith("/api/quote"):
            raise TypeError("a bug")
        return real(c, page, method, action, script)

    monkeypatch.setattr(input_tests, "_live_form", tripping)
    _found, results, _asked, gaps = _run(client, shop.url + "/", plan)
    assert gaps == ["a form could not be tested (TypeError)"]
    quote = [r for r in results if r["action"] == "/api/quote"]
    assert quote and all(r["outcome"] == input_tests.NOT_SENT for r in quote)
    assert any(r["action"] == "/search" and r["outcome"] == input_tests.REFUSED for r in results)


# ── A form as its page has it ────────────────────────────────────────────────

_PAGE = "https://shop.example.test/page"


class _Pages:
    """A client that answers every request with one page: what the engine
    reads a form from. What it is asked for is kept."""

    def __init__(self, html: str, ctype: str = "text/html; charset=utf-8") -> None:
        self.html, self.ctype, self.asked = html, ctype, []

    def request(self, method, url, headers=None, **_kwargs) -> ScopedResponse:
        self.asked.append((method, url))
        return ScopedResponse(url, 200, {"content-type": self.ctype}, self.html, 1, [])


def _live(html: str, ctype: str = "text/html; charset=utf-8") -> input_tests._LiveForm:
    page = f"<html><body>{html}</body></html>"
    live = input_tests._live_form(
        _Pages(page, ctype), _PAGE, "POST", "https://shop.example.test/save"
    )
    assert live is not None
    return live


def test_a_form_is_sent_with_what_its_page_ticks_and_chooses() -> None:
    live = _live(
        """<form method="post" action="/save">
        <input type="hidden" name="t" value="tok">
        <input name="name">
        <input type="checkbox" name="newsletter" value="1">
        <input type="checkbox" name="remember" value="1" checked>
        <input type="checkbox" name="terms" required>
        <label><input type="checkbox" name="ok" value="yes"> I agree to the terms</label>
        <input type="radio" name="ship" value="post"><input type="radio" name="ship" value="air">
        <input type="radio" name="gift" value="no">
        <input type="radio" name="gift" value="yes" checked>
        <select name="country"><option value="">Choose…</option>
          <option value="ID" selected>Indonesia</option><option value="SG">Singapore</option>
        </select>
        <select name="size"><option value="">Choose…</option><option value="m">M</option></select>
        <select name="extras" multiple><option value="a">A</option><option value="b">B</option>
        </select>
        <input name="off" value="never sent" disabled>
        <button name="go" value="1">Send</button></form>"""
    )
    assert not input_tests._holds_values(live)  # nothing typed in it: it makes something new
    fields, unsure, spared = input_tests._filled(live, {})
    assert ("t", "tok") in fields and fields[-1] == ("go", "1")
    assert dict(fields)["name"].startswith("RiftScope test ")
    # A box the page leaves unticked stays so, and a ticked one ticked…
    assert ("newsletter", "1") not in fields and ("remember", "1") in fields
    # …but for the one the page requires, and the consent to its terms.
    assert ("terms", "on") in fields and ("ok", "yes") in fields
    # The button of a group the page chose; the first, where it chose none.
    assert [v for n, v in fields if n == "gift"] == ["yes"]
    assert [v for n, v in fields if n == "ship"] == ["post"]
    # The option the page marks; the first real one, where nothing is chosen.
    assert ("country", "ID") in fields and ("size", "m") in fields and ("extras", "a") in fields
    assert "off" not in dict(fields)  # a browser sends nothing for a disabled control
    assert unsure == [] and spared == []


def test_a_form_that_shows_what_is_kept_gets_nothing_of_the_engines_own() -> None:
    live = _live(
        """<form method="post" action="/save">
        <input name="title" value="Kept">
        <input name="subtitle">
        <input name="slug" required>
        <label><input type="checkbox" name="ok" value="yes"> I agree to the terms</label>
        <input type="radio" name="ship" value="post"><input type="radio" name="ship" value="air">
        <select name="size"><option value="">Choose…</option><option value="m">M</option></select>
        <select name="extras" multiple><option value="a">A</option></select>
        <input name="new_password" type="password"></form>"""
    )
    assert input_tests._holds_values(live)
    fields, unsure, spared = input_tests._filled(live, {}, no_password=True, spare=True)
    sent = dict(fields)
    # What the page has stays; what it leaves empty stays empty…
    assert sent["title"] == "Kept" and sent["subtitle"] == "" and sent["size"] == ""
    assert sent["new_password"] == ""
    assert "ok" not in sent and "ship" not in sent and "extras" not in sent
    # …but for what the page requires.
    assert sent["slug"].startswith("RiftScope test ")
    assert spared == ["subtitle", "size", "extras"] and unsure == []
    # A form a framework sends as a PUT or a PATCH replaces something too.
    replaces = (
        '<form method="post" action="/save"><input type="hidden" name="_method" value="PATCH">'
    )
    assert input_tests._holds_values(_live(replaces + '<input name="a"></form>'))
    assert not input_tests._holds_values(
        _live('<form method="post" action="/save"><input name="a"></form>')
    )


def test_a_form_whose_page_was_not_read_whole_is_not_sent_back() -> None:
    assert _live('<form method="post" action="/save"><input name="a"></form>').unsure == ""
    # Cut off inside the form: a field of it may never have been seen.
    cut = input_tests._live_form(
        _Pages("<html><body><form method='post' action='/save'><input name='a' value='1'>"),
        _PAGE,
        "POST",
        "https://shop.example.test/save",
    )
    assert cut is not None and "not read to its end" in cut.unsure
    # A form that was read whole is not held to what its page cut off later.
    many = "".join(f"<input name='f{n}'>" for n in range(markup.MAX_CONTROLS))
    early = _live(
        f'<form method="post" action="/save"><input name="a"></form><form action="/b">{many}</form>'
    )
    assert early.unsure == "" and early.names == {"a"}
    # Text that was not read as it was written would be written back wrong.
    garbled = _live('<form method="post" action="/save"><input name="a" value="caf\ufffd"></form>')
    assert "could not be read" in garbled.unsure
    # Such a form is left alone: its page is read, and nothing is sent.
    pages = _Pages("<html><body><form method='post' action='/save'><input name='a' maxlength='5'>")
    plan = {
        "forms": [
            {
                "page": _PAGE,
                "method": "POST",
                "action": "https://shop.example.test/save",
                "cases": [{"key": "k", "name": "a", "test": "too_long"}],
            }
        ]
    }
    results: list[dict] = []
    assert list(input_tests.check_input_validation(pages, _PAGE, plan, (), results)) == []
    assert pages.asked == [("GET", _PAGE)]
    assert results[0]["outcome"] == "not_sent" and "cannot be sent back" in results[0]["why"]


def test_a_form_is_sent_in_the_encoding_of_its_page() -> None:
    form = '<form method="post" action="/save"><input name="city" value="São Paulo"></form>'
    latin = _live(form, "text/html; charset=windows-1252")
    fields, _unsure, _spared = input_tests._filled(latin, {}, spare=True)
    assert latin.charset == "cp1252" and input_tests._encoded(latin, fields) == "city=S%E3o+Paulo"
    # A character the page's encoding lacks goes as a browser writes it.
    assert input_tests._encoded(latin, [("city", "東京")]) == "city=%26%2326481%3B%26%2320140%3B"
    assert input_tests._encoded(_live(form), fields) == "city=S%C3%A3o+Paulo"


def test_another_forms_unreadable_address_does_not_hide_the_form() -> None:
    live = _live(
        "<form action='http://[::1'><input name='x'></form>"
        "<form method='post' action='/save'><input name='a'></form>"
    )
    assert live.names == {"a"}


def test_a_pattern_breaker_keeps_the_lengths_the_page_asks_for() -> None:
    entry = _entry('<input name="code" pattern="[A-Za-z0-9]+" minlength="8" maxlength="12">')
    pattern = pattern_safety.compiled(entry.pattern)
    assert pattern is not None
    # Long enough for the page, so that the pattern is the one rule broken.
    value = input_tests.case_value("pattern_mismatch", entry)
    assert value is not None and 8 <= len(value) <= 12
    assert not pattern_safety.matches(pattern, value)
    # A plan's own value goes first when it is long enough, and as it was
    # approved; one that is too short gives way to one that is not.
    assert input_tests.case_value("pattern_mismatch", entry, "not a code 1") == "not a code 1"
    made = input_tests.case_value("pattern_mismatch", entry, "a b")
    assert made is not None and made != "a b" and len(made) >= 8


# ── What a form keeps is left as it was ──────────────────────────────────────


def _all(client: ScopedHttpClient, base: str, plan: dict) -> SimpleNamespace:
    out = SimpleNamespace(results=[], asked={}, gaps=[], put_back=[])
    out.found = list(
        input_tests.check_input_validation(
            client,
            base,
            plan,
            DEFAULT_ERROR_SIGNATURES,
            out.results,
            out.asked,
            out.gaps,
            out.put_back,
        )
    )
    out.outcome = {(r["name"], r["test"]): r for r in out.results}
    return out


def test_a_form_that_shows_what_is_kept_is_left_as_it_was(shop) -> None:
    plan = _plan(_inventory(shop, "/settings"))
    client = _client()
    ran = _all(client, shop.url + "/", plan)
    # The valid submission is the form as its page shows it, and changes
    # nothing: not the two spaces in the name, not the lines of the text, not
    # the box left unticked, not the choice that is not the list's first.
    assert shop.saved[0] == SETTINGS
    # Each test breaks one field, and what an earlier one left is not sent on…
    assert len(shop.saved) > 10
    for kept in shop.saved:
        assert len([k for k in SETTINGS if kept[k] != SETTINGS[k]]) <= 1
    # …and when they are done, what the page first had is put back.
    assert shop.settings == SETTINGS
    assert ran.put_back == ["/settings"] and ran.gaps == []
    # Maintenance was never switched on, and no password was ever sent.
    assert not any(kept["maintenance"] for kept in shop.saved)
    assert all(f["new_password"] == "" for path, f in shop.posts if path == "/settings")
    assert ran.outcome[("site_name", "required_empty")]["outcome"] == "refused"
    assert ran.outcome[("per_page", "below_min")]["outcome"] == "accepted"
    assert ran.outcome[("currency", "not_an_option")]["outcome"] == "accepted"
    assert ran.outcome[("notes", "oversized")]["outcome"] == "handled"
    unsent = ran.outcome[("new_password", "too_short")]
    assert unsent["outcome"] == "not_sent" and "shows what is kept" in unsent["why"]
    # Nor a value in the field named for a secret its page does not show
    # again: typed over, the key in use would be gone for good.
    assert ran.outcome[("api_key", "too_long")]["outcome"] == "not_sent"
    assert all(f["api_key"] == "" for path, f in shop.posts if path == "/settings")
    assert {("per_page", "CWE-602"), ("currency", "CWE-602")} <= {
        (f.param, f.cwe) for f in ran.found
    }
    assert client.request_count <= input_tests.request_bound(plan)


def test_a_signed_in_scan_sends_no_password_and_keeps_the_name_it_signs_in_with(shop) -> None:
    shop.session = "s3ss-of-the-scan"

    def signed_in() -> ScopedHttpClient:
        client = _client()
        client.auth = AuthSession(
            AuthSpec(
                kind=TargetAuthKind.COOKIE,
                static_cookie="session=s3ss-of-the-scan",
                login_fields={"email": "Owner@shop.test", "password": "the-scans-own"},
                username_field="email",
                secrets=("s3ss-of-the-scan",),
            ),
            shop.url,
        )
        return client

    inv = inputs.Inventory(shop.url + "/")
    page = signed_in().get(shop.url + "/settings")
    inv.add_document(shop.url + "/settings", markup.parse(page.text))
    by_name = {e.name: e for e in inv.entries}
    # A password is not proposed for a target the scan signs in to…
    tests = input_tests.testable(inv.entries, signed_in=True)
    assert by_name["new_password"].key not in tests and by_name["per_page"].key in tests
    assert by_name["api_key"].key not in tests
    assert input_tests.why_untested(by_name["new_password"], {}, signed_in=True).startswith(
        "a password or a secret: the scan signs in"
    )
    # …and not sent by a plan that asks for it all the same.
    ran = _all(signed_in(), shop.url + "/", _plan(inv.entries))
    unsent = ran.outcome[("new_password", "too_short")]
    assert unsent["outcome"] == "not_sent" and "the scan signs in" in unsent["why"]
    # Nor is the field that holds the name the scan signs in with.
    own = ran.outcome[("contact", "wrong_type")]
    assert own["outcome"] == "not_sent" and "signs in with" in own["why"]
    # The form was taken — which takes the session's cookie and the page's
    # own, side by side — tested, and left as it was.
    assert ran.outcome[("per_page", "below_min")]["outcome"] == "accepted"
    assert shop.saved and shop.saved[0] == SETTINGS and shop.settings == SETTINGS
    assert ran.put_back == ["/settings"] and ran.gaps == []
    assert all(f["new_password"] == "" for path, f in shop.posts if path == "/settings")


def test_a_form_that_only_sets_a_password_is_left_alone(shop) -> None:
    entries = _inventory(shop, "/password")
    assert input_tests.testable(entries) == {}
    assert set(input_tests.forms_left_alone(entries).values()) == {input_tests.SETS_A_PASSWORD}
    # A plan that names it all the same gets its page read, and nothing sent.
    found, results, _asked, _gaps = _run(_client(), shop.url + "/", _plan(entries))
    assert found == [] and results and {r["outcome"] for r in results} == {"not_sent"}
    assert "sets a password" in results[0]["why"]
    assert shop.passwords_set == 0 and not any(path == "/password" for path, _f in shop.posts)


def test_a_form_that_refuses_what_its_own_page_shows_is_filled_in_after_all(shop) -> None:
    plan = _plan(_inventory(shop, "/order"))
    client = _client()
    ran = _all(client, shop.url + "/", plan)
    # First as its page shows it — a quantity, and no name: refused, nothing ordered.
    assert shop.posts[0] == ("/order", {"qty": "1", "name": "", "remark": ""})
    # Then with every field filled in, which is what the tests are held up against.
    assert shop.posts[1][1]["name"].startswith("RiftScope test ")
    assert shop.orders[0] == shop.posts[1][1]
    assert ran.outcome[("qty", "below_min")]["outcome"] == "accepted"
    assert ran.outcome[("remark", "too_long")]["outcome"] == "accepted"
    # It makes an order each time: there is nothing kept there to put back.
    assert ran.put_back == [] and ran.gaps == []
    assert client.request_count <= input_tests.request_bound(plan)


def test_a_form_that_makes_something_new_each_time_has_nothing_to_put_back(shop) -> None:
    plan = _plan(_inventory(shop, "/booking"))
    client = _client()
    ran = _all(client, shop.url + "/", plan)
    # Its page fills in a value, so it is sent as its page shows it (and with
    # the guest its page requires) — but what it is sent, it does not keep:
    # its page shows the same afterwards, and nothing is sent to "put back".
    assert ran.outcome[("nights", "above_max")]["outcome"] == "accepted"
    assert ran.put_back == [] and ran.gaps == []
    sent = [f for path, f in shop.posts if path == "/booking"]
    took = [r for r in ran.results if r["outcome"] in ("accepted", "handled")]
    assert len(shop.bookings) == 1 + len(took) and len(sent) == 1 + len(ran.results)
    assert client.request_count <= input_tests.request_bound(plan)


def test_a_form_seen_to_keep_what_it_is_sent_is_left_as_it_first_was(shop) -> None:
    plan = _plan(_inventory(shop, "/bio"))
    ran = _all(_client(), shop.url + "/", plan)
    # Its page showed nothing at first, so every field was filled in — and
    # then showed what it had been sent. Emptied again when the tests were done.
    assert ran.outcome[("headline", "too_long")]["outcome"] == "accepted"
    assert shop.bio == {"headline": "", "about": ""}
    assert ran.put_back == ["/bio"] and ran.gaps == []


def test_values_that_could_not_be_put_back_are_said_to_be_there_still(shop, monkeypatch) -> None:
    monkeypatch.setattr(input_tests, "_put_back", lambda *_a, **_k: "it was answered 500")
    plan = _plan(_inventory(shop, "/settings"), only={"below_min"})
    ran = _all(_client(), shop.url + "/", plan)
    assert ran.put_back == [] and len(ran.gaps) == 1
    assert "/settings did not take back" in ran.gaps[0] and "answered 500" in ran.gaps[0]


def test_what_the_tests_changed_is_put_back_even_when_the_engine_trips(shop, monkeypatch) -> None:
    real = input_tests._judged
    seen: list[str] = []

    def tripping(case, *args, **kwargs):
        seen.append(case["test"])
        if len(seen) == 2:
            raise TypeError("a bug")
        return real(case, *args, **kwargs)

    monkeypatch.setattr(input_tests, "_judged", tripping)
    plan = _plan(_inventory(shop, "/settings"), only={"below_min", "above_max"})
    ran = _all(_client(), shop.url + "/", plan)
    # The first test's value was taken, the second tripped the engine: the
    # form is reported as not tested through — and is as it was all the same.
    assert ran.gaps == ["a form could not be tested (TypeError)"]
    assert ran.put_back == ["/settings"] and shop.settings == SETTINGS
    assert ("per_page", "CWE-602") in {(f.param, f.cwe) for f in ran.found}


def test_a_run_cut_short_says_what_it_did_not_put_back(shop) -> None:
    plan = _plan(_inventory(shop, "/settings"), only={"below_min", "above_max"})
    # Enough for the page, the valid submission and the first test, each with
    # the page it leads to — and the page read once more for the second.
    client = _client(max_requests=7)
    gaps: list[str] = []
    run = input_tests.check_input_validation(
        client, shop.url + "/", plan, DEFAULT_ERROR_SIGNATURES, [], {}, gaps, []
    )
    with pytest.raises(RequestBudgetExhausted):
        list(run)
    assert shop.settings["per_page"] == "0"  # what the first test sent, still there
    assert len(gaps) == 1 and "/settings were cut short" in gaps[0]


# ── Judging an answer ────────────────────────────────────────────────────────

_LIVE = input_tests._LiveForm(
    page="http://shop.test/form",
    method="POST",
    action="http://shop.test/form",
    items=[],
    controls={},
    body="<form action='/form' method='post'><input name='a'></form>",
)
_FORM = "<form action='/form' method='post'><input name='a'></form>"


def _reading(body: str, status: int = 200, led_to: str = "", ctype: str = "text/html"):
    resp = ScopedResponse("http://shop.test/form", status, {"content-type": ctype}, body, 1, [])
    return input_tests._read(input_tests._Answer(resp, resp, led_to), _LIVE, [])


def test_a_valid_submission_that_was_refused_proves_nothing() -> None:
    refused = input_tests.baseline_refused
    assert "words of refusal (required)" in refused(
        _reading(f"<p>Email is required</p>{_FORM}"), _LIVE
    )
    assert "marked invalid" in refused(_reading(f"<p aria-invalid='true'>✗</p>{_FORM}"), _LIVE)
    assert refused(_reading("<h1>Boom</h1>", status=500), _LIVE) == "it was answered 500"
    assert '"success": false' in refused(
        _reading('{"success": false}', ctype="application/json"), _LIVE
    )
    # The form shown again with a word of thanks is not a refusal; nor is
    # another page that happens to use one of the words.
    assert refused(_reading(f"<p>Thank you, saved.</p>{_FORM}"), _LIVE) == ""
    assert refused(_reading("<h1>Welcome</h1><p>Members only.</p>"), _LIVE) == ""


def test_every_sign_of_refusal_is_looked_for_before_accepted_is_said() -> None:
    judge = input_tests.judge
    thanks = _reading("<h1>Thanks</h1>")
    assert judge(thanks, _reading("<h1>Thanks</h1>"))[0] == input_tests.ACCEPTED
    assert judge(thanks, _reading("<p>Bad request</p>", status=422))[0] == input_tests.REFUSED
    # In any language: the form is shown again, where the valid answer moved on.
    outcome, why = judge(thanks, _reading(f"<p>入力内容をご確認ください</p>{_FORM}"))
    assert outcome == input_tests.REFUSED and "shown again" in why
    # In Indonesian, on the same page as the valid answer.
    saved = _reading(f"<p>Tersimpan</p>{_FORM}")
    assert judge(saved, _reading(f"<p>Umur harus minimal 18 tahun</p>{_FORM}")) == (
        input_tests.REFUSED,
        "the answer has words of refusal the valid one did not: harus, minimal",
    )
    # By the page's own marking, whatever it says.
    marked = _reading(f"<p>Tersimpan</p><input class='form-control is-invalid'>{_FORM}")
    assert judge(saved, marked)[0] == input_tests.REFUSED
    # A word both answers have is not what sets one apart…
    both = "<p>Passwords must be long.</p>"
    assert judge(_reading(both + "<p>Hello a</p>"), _reading(both + "<p>Hello b</p>"))[0] == (
        input_tests.ACCEPTED
    )
    # …but the same word a second time is.
    twice = _reading(both + "<p>Age must be a number.</p>")
    assert judge(_reading(both), twice)[0] == input_tests.REFUSED
    # JSON says so itself.
    ok = _reading('{"ok": true, "id": 5}', ctype="application/json")
    no = _reading('{"ok": true, "errors": ["qty"]}', ctype="application/json")
    assert judge(ok, no)[0] == input_tests.REFUSED
    assert judge(ok, _reading('{"ok": true, "id": 6}', ctype="application/json"))[0] == (
        input_tests.ACCEPTED
    )


def test_where_a_submission_leads_is_compared_as_a_kind_of_place() -> None:
    judge = input_tests.judge
    made = _reading("<h1>Order</h1>", led_to="/orders/{n}")
    assert judge(made, _reading("<h1>Order</h1>", led_to="/orders/{n}"))[0] == input_tests.ACCEPTED
    outcome, why = judge(made, _reading(_FORM, led_to="/form"))
    assert outcome == input_tests.REFUSED and "led to /form" in why
    # Seen to be processed: it led somewhere, or a POST was answered with
    # something other than the form again.
    assert input_tests.moved_on(made, _LIVE)
    assert input_tests.moved_on(_reading("<h1>Thanks</h1>"), _LIVE)
    assert not input_tests.moved_on(_reading(f"<p>Saved</p>{_FORM}"), _LIVE)


# ── What a later scan may say of a finding ───────────────────────────────────


def test_a_finding_is_asked_about_again_only_by_the_tests_it_rests_on() -> None:
    evidence = (
        "POST /signup — field 'age'\n"
        "- wrong_type · a value that is not of the field's type: sent abc [200] → refused: x\n"
        "- below_min · a value below the page's minimum: sent 17 [302] → accepted: y\n"
        "- above_max · a value above the page's maximum: sent 121 [302] → accepted: y"
    )
    assert input_tests.tests_behind(evidence, "CWE-602") == {"below_min", "above_max"}
    assert input_tests.tests_behind(evidence, "CWE-79") == set()
    finding = SimpleNamespace(
        test_class="input_validation",
        cwe="CWE-602",
        endpoint="/signup",
        param="age",
        evidence=evidence,
        severity=Severity.MEDIUM,
        engine_severity=Severity.MEDIUM,
        seen_authenticated=None,
    )

    def scan(judged: dict[str, list[str]], complete: bool = True):
        return SimpleNamespace(
            test_classes=["input_validation"],
            engines={
                "input_validation": {"available": True, "complete": complete, "asked": judged}
            },
            severity_floor=Severity.INFO,
            plan={},
            target=SimpleNamespace(base_url="http://shop.test/"),
        )

    again = findings_scope.could_reobserve
    assert again(scan({"/signup age": ["below_min", "above_max", "wrong_type"]}), finding)
    # A run with only one of the two tests, or with other tests of the same
    # field, did not ask about it: its silence is not "fixed".
    assert not again(scan({"/signup age": ["below_min"]}), finding)
    assert not again(scan({"/signup age": ["wrong_type"]}), finding)
    assert not again(scan({"/signup zip": ["below_min", "above_max"]}), finding)
    assert not again(scan({"/signup age": ["below_min", "above_max"]}, complete=False), finding)


# ── The plan ─────────────────────────────────────────────────────────────────


def test_without_post_forms_a_plan_keeps_them_aside_and_says_why(shop, make_target) -> None:
    target = make_target()
    plan = _plan(_inventory(shop, "/signup", "/search"))
    p = build_plan(
        ScanProfile.FULL, ScanIntensity.ACTIVE, target, only_checks=[], input_test_plan=plan
    )
    assert p.test_classes == [TestClass.INPUT_VALIDATION]
    kept = p.as_dict()["input_tests"]
    assert [f["action"] for f in kept["forms"]] == [shop.url + "/search"]
    assert [f["action"] for f in kept["held"]] == [shop.url + "/signup"]
    assert kept["left_out"] and all("POST" in x["reason"] for x in kept["left_out"])
    assert p.estimated_requests >= input_tests.request_bound(kept)
    assert any(n.startswith("Input tests:") and "left out" in n for n in p.notes)

    # Planned again with the authorization, what was kept aside is run — and
    # is no longer listed as left out, however often the plan is made again.
    again = build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        target,
        only_checks=[],
        input_test_plan=kept,
        destructive=True,
        attack_classes=False,
    ).as_dict()
    assert {f["action"] for f in again["input_tests"]["forms"]} == {
        shop.url + "/search",
        shop.url + "/signup",
    }
    assert again["input_tests"]["held"] == [] and again["input_tests"]["left_out"] == []
    assert again["destructive_classes"] == []
    assert any("sent by POST" in n for n in again["notes"])
    twice = input_tests.for_destructive(input_tests.for_destructive(kept, False), False)
    assert len(twice["left_out"]) == len(kept["left_out"]) and len(twice["held"]) == 1


# ── A field that asks for an address ─────────────────────────────────────────


def _address_forms():
    """Two forms that each ask for an address: /avatar goes and gets what it
    is given, /homepage keeps it as text. What was asked for is noted."""
    import http.server
    import threading
    from contextlib import contextmanager
    from urllib.parse import parse_qs

    state = SimpleNamespace(fetched=[], posted=[], port=0)

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):  # silence
            pass

        def _page(self, body: str, status: int = 200) -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/account":
                self._page(
                    "<html><form method='post' action='/avatar'>"
                    "<input type='text' name='imageUrl' placeholder='e.g. https://img.example/a.png'>"
                    "<button>Link image</button></form>"
                    "<form method='post' action='/homepage'>"
                    "<input type='text' name='website_link'><button>Save</button></form></html>"
                )
            else:
                self._page("<html>no</html>", 404)

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            sent = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
            state.posted.append((self.path, sent))
            if self.path == "/avatar":
                state.fetched.append(sent.get("imageUrl", ""))  # goes and gets it
            self._page("<html>saved</html>")

    @contextmanager
    def serving_them():
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        state.port = server.server_address[1]
        state.url = f"http://127.0.0.1:{state.port}"
        try:
            yield state
        finally:
            server.shutdown()
            server.server_close()

    return serving_them()


def test_a_field_that_asks_for_an_address_is_handed_the_runs_own() -> None:
    """A form's field for a link was filled with a made-up text: whether the
    server goes and gets what a visitor types there was never asked. Where a
    callback listener hears, the field is given one of its addresses in the
    form's valid submission — one request, and the listener says the rest."""
    from app.oast import tokens
    from app.oast.session import OobSession
    from app.oast.store import Hit
    from app.scanning import checks

    with _address_forms() as site:

        def read(waiting: list[str]) -> dict[str, list[Hit]]:
            heard: dict[str, list[Hit]] = {}
            for url in site.fetched:
                token = tokens.token_in(urlsplit(url).path)
                if token in waiting:
                    hit = Hit(token, datetime.now(UTC), "127.0.0.1", "GET", urlsplit(url).path, "")
                    heard.setdefault(token, []).append(hit)
            return heard

        oob = OobSession("http://callback.test", read, lambda: True, grace=0.0)
        entries = _inventory(site, "/account")
        plan = _plan(entries, only={"special_characters"})
        client = _client()
        ctx = checks.CheckContext(input_tests=plan, oob=oob)
        found = list(checks.check_input_validation(client, site.url + "/", ctx))

        fetched = [f for f in found if f.cwe == "CWE-918"]
        assert [(f.endpoint, f.param) for f in fetched] == [("/avatar", "imageUrl")]
        f = fetched[0]
        assert (
            f.title
            == "Server fetches the address in parameter 'imageUrl' (server-side request forgery)"
        )
        # It came from the address the form's own answers came from.
        assert f.confidence == Confidence.HIGH and f.test_class == "input_validation"
        assert "the form's field imageUrl=http://callback.test/" in f.evidence
        # Each form's valid submission carried an address of the listener's,
        # and no other request did: the tests that follow send their own value.
        first = {path: sent for path, sent in reversed(site.posted)}
        assert first["/avatar"]["imageUrl"].startswith("http://callback.test/")
        assert first["/homepage"]["website_link"].startswith("http://callback.test/")
        handed = [s for _p, s in site.posted if any("callback.test" in v for v in s.values())]
        assert len(handed) == 2
        # The twin kept the address as text: the listener heard nothing of it.
        assert not any("website_link" in f.param for f in fetched)


def test_without_a_listener_a_field_for_an_address_is_filled_as_before() -> None:
    from app.scanning import checks

    with _address_forms() as site:
        plan = _plan(_inventory(site, "/account"), only={"special_characters"})
        ctx = checks.CheckContext(input_tests=plan)
        found = list(checks.check_input_validation(_client(), site.url + "/", ctx))
        assert not [f for f in found if f.cwe == "CWE-918"]
        assert not any("callback" in v for _p, s in site.posted for v in s.values())


@pytest.mark.parametrize(
    ("html", "asks"),
    [
        ("<input type='url' name='x'>", True),
        ("<input name='imageUrl'>", True),
        ("<input name='website_link'>", True),
        ("<input name='webhook'>", True),
        ("<input name='pic' placeholder='https://example.org/me.png'>", True),
        ("<input name='curl_options'>", False),
        ("<input name='hurley'>", False),
        ("<input name='comment'>", False),
        ("<input type='email' name='mail'>", False),
    ],
)
def test_which_fields_ask_for_an_address(html: str, asks: bool) -> None:
    assert input_tests.asks_for_an_address(_control(html)) is asks
