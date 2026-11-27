"""Input tests where the page states no rule to break
(app/scanning/input_tests.py): a field tested by what it holds, a field the
page keeps from its visitor sent with another value, a value a form keeps
found again on another page, and a form sent as another site would send it.
Against the same shop (tests/input_shop.py), each weak page beside one that
is sound."""

from types import SimpleNamespace
from urllib.parse import parse_qsl

from app import findings_scope
from app.ai.agents.input_tests import InputTestsAgent, _bounded, plan_from_proposal
from app.enums import Confidence, Severity, TargetAuthKind
from app.scanning import input_tests, inputs, markup
from app.scanning.auth import AuthSession, AuthSpec
from app.scanning.transport import ScopedHttpClient
from tests.input_shop import CART, MOTTO
from tests.test_input_tests import _all, _client, _entry, _inventory, _plan, shop  # noqa: F401

# ── What a field holds ───────────────────────────────────────────────────────


def test_what_a_field_holds_is_read_off_its_type_and_its_words() -> None:
    def holds(html: str) -> str:
        return input_tests.holds(_entry(html))

    assert holds('<input name="amount">') == input_tests.QUANTITY
    assert holds('<input name="orderTotal">') == input_tests.QUANTITY
    assert holds('<label>Jumlah bayar <input name="f1"></label>') == input_tests.QUANTITY
    assert holds('<input name="n" type="number">') == input_tests.QUANTITY
    assert holds('<input name="x" inputmode="decimal">') == input_tests.QUANTITY
    assert holds('<label>Tanggal lahir <input name="f2"></label>') == input_tests.A_DATE
    assert holds('<input name="delivery_date">') == input_tests.A_DATE
    # A field whose type already says what it takes is the "wrong type" test's.
    assert holds('<input name="date" type="date">') == ""
    assert holds('<input name="amount" type="email">') == ""
    # Words about something else, and a text of several lines.
    assert holds('<input name="discount_code">') == ""
    assert holds('<textarea name="amount"></textarea>') == ""
    assert holds('<select name="amount"><option>1</option></select>') == ""


def test_a_field_with_no_rule_is_tested_by_what_it_holds() -> None:
    amount = _entry('<input name="amount">')
    assert input_tests.applicable(amount) == [
        "negative_number",
        "special_characters",
        "oversized",
        "zero_amount",
        "huge_number",
        "decimal_places",
        "exponent_number",
        "unicode_text",
        "nul_byte",
        "duplicate_parameter",
        "array_parameter",
    ]
    assert input_tests.case_value("zero_amount", amount) == "0"
    assert input_tests.case_value("huge_number", amount) == "9" * 20
    assert input_tests.case_value("decimal_places", amount) == "1.005"
    assert input_tests.case_value("exponent_number", amount) == "1e3"
    # A value the field would take, but for its decimals.
    aged = _entry('<input name="age" type="number" min="18" max="120">')
    assert input_tests.case_value("decimal_places", aged) == "18.005"
    # Where the page states the bound, the test of that bound is the one sent.
    bounded = input_tests.applicable(_entry('<input name="qty" type="number" min="1" max="9">'))
    assert "zero_amount" not in bounded and "huge_number" not in bounded
    assert "below_min" in bounded and "above_max" in bounded
    # A number field's own syntax has the exponent.
    assert "exponent_number" not in input_tests.applicable(_entry('<input name="n" type="number">'))
    # A value that does not fit the page's length says nothing else.
    short = input_tests.applicable(_entry('<input name="amount" maxlength="4">'))
    assert "zero_amount" in short and "huge_number" not in short and "decimal_places" not in short
    day = _entry('<input name="delivery_date">')
    assert "impossible_date" in input_tests.applicable(day)
    assert input_tests.case_value("impossible_date", day) == "2023-02-31"
    # A pattern refuses what is not a value of its own: nothing learnt there.
    coded = input_tests.applicable(_entry('<input name="code" pattern="[A-Z]{3}">'))
    assert not {"unicode_text", "nul_byte", "duplicate_parameter", "array_parameter"} & set(coded)


def test_an_amount_the_server_takes_whatever_it_is(shop) -> None:  # noqa: F811
    entries = [e for e in _inventory(shop, "/cart") if e.name in ("amount", "delivery_date")]
    by_purpose = {
        "zero_amount",
        "huge_number",
        "decimal_places",
        "exponent_number",
        "impossible_date",
        "special_characters",
    }
    ran = _all(_client(), shop.url + "/", _plan(entries, by_purpose))
    for test in ("zero_amount", "huge_number", "decimal_places", "exponent_number"):
        assert ran.outcome[("amount", test)]["outcome"] == input_tests.ACCEPTED, test
    # The date is checked by the server, though the page says nothing: sound.
    refused = ran.outcome[("delivery_date", "impossible_date")]
    assert refused["outcome"] == input_tests.REFUSED and "valid delivery date" not in refused["why"]
    by = {(f.param, f.cwe): f for f in ran.found}
    assert ("delivery_date", "CWE-1284") not in by
    finding = by[("amount", "CWE-1284")]
    assert finding.title == "Field 'amount' takes values outside what it holds"
    # No rule of the page was broken: a lead for a person, rated as one.
    assert (finding.severity, finding.confidence) == (Severity.LOW, Confidence.LOW)
    assert "zero, where the field holds an amount (0)" in finding.description
    assert "The page states no rule against these values" in finding.description
    assert input_tests.tests_behind(finding.evidence, "CWE-1284") == {
        "zero_amount",
        "huge_number",
        "decimal_places",
        "exponent_number",
    }
    # Its evidence is its own tests': the others' answers are not in it.
    assert "special_characters" not in finding.evidence
    # The cart shows what is kept, and is as it was.
    assert shop.cart == CART and ran.put_back == ["/cart"] and ran.gaps == []


def test_how_a_field_is_written_is_tested_too(shop) -> None:  # noqa: F811
    entries = [e for e in _inventory(shop, "/order") if e.name == "name"]
    only = {"unicode_text", "nul_byte", "duplicate_parameter", "array_parameter"}
    ran = _all(_client(), shop.url + "/", _plan(entries, only))
    # (Before them, the form as its page has it — which this shop refuses for
    # the name it leaves empty — and once more with every field filled in.)
    sent = [parse_qsl(body, keep_blank_values=True) for path, body in shop.bodies][1:]
    assert len(sent) == 5
    names = [[v for n, v in pairs if n == "name"] for pairs in sent]
    listed = [[v for n, v in pairs if n == "name[]"] for pairs in sent]
    valid, unicode, nul, twice, as_list = range(5)
    assert names[unicode] == ["Zoë 测试 😀 ñ"]
    assert names[nul] == ["rs\x00end"]
    # Sent twice: as the form has it, then again.
    assert len(names[twice]) == 2 and names[twice][1] == "rs-second"
    # Sent as a list, and not under its own name.
    assert names[as_list] == [] and len(listed[as_list]) == 1
    assert names[valid] and not listed[valid]
    # The shop took them in its stride: nothing to file, and it says so.
    assert {r["outcome"] for r in ran.results} <= {input_tests.HANDLED, input_tests.REFUSED}
    assert ran.found == []
    # A NUL byte is spelled out wherever it is shown: no database keeps one.
    assert ran.outcome[("name", "nul_byte")]["value"] == "rs\\0end"


# ── Fields the page keeps from its visitor ───────────────────────────────────


def test_what_a_kept_field_is_changed_to() -> None:
    assert input_tests.changed("100") == "99"
    assert input_tests.changed("19.99") == "18.99"
    assert input_tests.changed("1") == "2" and input_tests.changed("0") == "1"
    assert input_tests.changed("true") == "false" and input_tests.changed("No") == "yes"
    assert input_tests.changed("basic") == "basic-rs"
    # Nothing to change, or nothing learnt from changing it.
    assert input_tests.changed("") is None and input_tests.changed("   ") is None
    assert input_tests.changed("9f8a7b6c5d4e3f2a1b0c") is None
    assert input_tests.changed("x" * 65) is None
    assert inputs.value_shape("9f8a7b6c5d4e3f2a1b0c") == inputs.GENERATED
    assert inputs.value_shape("silver") == inputs.WORD
    assert inputs.value_shape("100") == inputs.NUMBER


def test_which_kept_fields_are_tested_and_why_the_others_are_not(shop) -> None:  # noqa: F811
    entries = _inventory(shop, "/cart")
    by_name = {e.name: e for e in entries}
    assert input_tests.applicable(by_name["unit_price"]) == ["hidden_changed"]
    assert input_tests.applicable(by_name["bundle"]) == ["hidden_changed"]
    assert input_tests.applicable(by_name["region"]) == ["disabled_sent"]
    # A read-only field has a visitor's tests as it always had, and its own.
    assert input_tests.applicable(by_name["tier"])[-1] == "readonly_changed"
    assert "too_long" in input_tests.applicable(by_name["tier"])
    # The inventory knows what kind of thing a kept field holds — never what.
    assert by_name["unit_price"].value_shape == inputs.NUMBER
    assert by_name["order_ref"].value_shape == inputs.GENERATED
    assert by_name["amount"].value_shape == ""  # the visitor's own: not recorded
    assert "100" not in str(by_name["unit_price"].as_dict().values())
    left = input_tests.forms_left_alone(entries)
    why = {e.name: input_tests.why_untested(e, left) for e in entries}
    assert input_tests.applicable(by_name["order_ref"]) == []
    assert why["order_ref"] == (
        "a hidden field: its value was made by a generator, left as the page has it"
    )
    # The form's token is called "t": what it holds says what it is.
    assert why["t"] == why["order_ref"]
    # A field that says whose something is asks another question.
    whose = _entry('<input type="hidden" name="user_id" value="7">')
    assert input_tests.applicable(whose) == []
    assert "a question for a second account" in input_tests.why_untested(whose, {})
    # A form sent by GET changes nothing: its hidden fields are left.
    inv = inputs.Inventory("https://shop.example.test/")
    form = "<form action='/s'><input type='hidden' name='sort' value='asc'></form>"
    inv.add_document("https://shop.example.test/s", markup.parse(form))
    assert input_tests.applicable(inv.entries[0]) == []
    assert "changed only in a form sent by POST" in input_tests.why_untested(inv.entries[0], {})


def test_a_kept_field_changed_is_taken_and_put_back(shop) -> None:  # noqa: F811
    plan = _plan(_inventory(shop, "/cart"), set(input_tests.KEPT_TESTS))
    client = _client()
    ran = _all(client, shop.url + "/", plan)
    # The price: sent one lower, taken, and on the form's page afterwards.
    price = ran.outcome[("unit_price", "hidden_changed")]
    assert price["outcome"] == input_tests.ACCEPTED and price["value"] == "99"
    assert "the form's page now has the value in that field: it was kept" in price["why"]
    assert any(saved["unit_price"] == "99" for saved in shop.cart_saves)
    # The bundle: the server knows it, and ignores what the form says.
    ignored = ran.outcome[("bundle", "hidden_changed")]
    assert ignored["outcome"] == input_tests.ACCEPTED and ignored["value"] == "basic-rs"
    assert "the value was not seen again" in ignored["why"]
    # A read-only field and a disabled one, kept as sent.
    assert "it was kept" in ran.outcome[("tier", "readonly_changed")]["why"]
    region = ran.outcome[("region", "disabled_sent")]
    assert region["outcome"] == input_tests.ACCEPTED and "it was kept" in region["why"]
    assert any(saved["region"] == "ID-rs" for saved in shop.cart_saves)

    by = {f.param: f for f in ran.found if f.cwe == "CWE-472"}
    assert set(by) == {"unit_price", "bundle", "tier", "region"}
    kept = by["unit_price"]
    assert kept.title == "Server takes a changed value for field 'unit_price', which its page fixes"
    assert (kept.severity, kept.confidence) == (Severity.MEDIUM, Confidence.MEDIUM)
    assert "is hidden from the visitor" in kept.description
    # Taken and not seen again: a lead, and rated as one.
    assert (by["bundle"].severity, by["bundle"].confidence) == (Severity.LOW, Confidence.LOW)
    assert "is disabled, so that a browser sends nothing for it" in by["region"].description
    assert input_tests.tests_behind(kept.evidence, "CWE-472") == {"hidden_changed"}

    # What a test changed was not sent on by the tests after it — the price
    # was 100 again in every update but its own — and the cart is as it was,
    # hidden price and disabled region included.
    assert [s["unit_price"] for s in shop.cart_saves].count("99") == 1
    assert shop.cart == CART and ran.put_back == ["/cart"] and ran.gaps == []
    assert client.request_count <= input_tests.request_bound(plan)


def test_a_kept_field_is_not_changed_without_the_authorization(shop) -> None:  # noqa: F811
    plan = _plan(_inventory(shop, "/cart"), set(input_tests.KEPT_TESTS))
    # Its form is sent by POST: a plan without both keys keeps it aside…
    held = input_tests.for_destructive(plan, destructive=False)
    assert held["forms"] == [] and len(held["held"]) == 1
    # …and a client without the authorization sends none of it all the same.
    ran = _all(_client(allow_destructive=False), shop.url + "/", plan)
    assert shop.posts == [] and ran.found == []
    assert {r["outcome"] for r in ran.results} == {input_tests.NOT_SENT}


# ── A value a form keeps, found again elsewhere ──────────────────────────────


def test_a_kept_value_is_found_again_on_another_page(shop) -> None:  # noqa: F811
    plan = _plan(_inventory(shop, "/comment/new"), {"special_characters"})
    plan["sweep"] = [shop.url + "/comment/new", shop.url + "/comments", shop.url + "/thanks"]
    client = _client()
    ran = _all(client, shop.url + "/", plan)
    # The answer to the comment showed nothing: the page of comments does.
    (finding,) = ran.found
    assert finding.title == "Stored value of 'comment' is written back unescaped"
    assert (finding.endpoint, finding.param, finding.cwe) == ("/comment", "comment", "CWE-79")
    assert (finding.severity, finding.confidence) == (Severity.MEDIUM, Confidence.HIGH)
    assert "written back on /comments" in finding.description
    assert "a harmless marker, not a script" in finding.description
    assert input_tests.tests_behind(finding.evidence, "CWE-79") == {"special_characters"}
    # The test's own line says what was seen, where it said "no effect".
    comment = ran.outcome[("comment", "special_characters")]
    assert comment["outcome"] == input_tests.REFLECTED and "/comments" in comment["why"]
    # Who signed it is written back encoded: sound, and nothing is said of it.
    assert ran.outcome[("signed", "special_characters")]["outcome"] == input_tests.HANDLED
    # Each page was read once, and only until every value was found or all read.
    assert shop.gets.count("/comments") == 1
    assert client.request_count <= input_tests.request_bound(plan)
    # What was planted is a marker and the characters that end a context.
    assert all("<script" not in c["comment"].lower() for c in shop.comments)


def test_no_page_is_read_again_where_nothing_was_planted(shop) -> None:  # noqa: F811
    # A form sent by GET keeps nothing; a plan with no marked value plants none.
    plan = _plan(_inventory(shop, "/search"), {"special_characters"})
    plan["sweep"] = [shop.url + "/comments"]
    assert input_tests.sweep_pages(plan) == []
    plan = _plan(_inventory(shop, "/comment/new"), {"unicode_text"})
    plan["sweep"] = [shop.url + "/comments"]
    assert input_tests.sweep_pages(plan) == []
    _all(_client(), shop.url + "/", plan)
    assert "/comments" not in shop.gets
    # Another site's page is not this scan's to read.
    plan = _plan(_inventory(shop, "/comment/new"), {"special_characters"})
    plan["sweep"] = ["http://elsewhere.example/comments", shop.url + "/thanks"]
    ran = _all(_client(), shop.url + "/", plan)
    assert ran.found == [] and shop.gets.count("/thanks") >= 1


def test_a_value_a_form_keeps_is_looked_for_on_its_own_page(shop) -> None:  # noqa: F811
    """A form that keeps one value has a marked one only until the next
    test: its page is read while it is there."""
    plan = _plan(_inventory(shop, "/motto"), {"special_characters", "oversized", "unicode_text"})
    client = _client()
    ran = _all(client, shop.url + "/", plan)
    (finding,) = [f for f in ran.found if f.cwe == "CWE-79"]
    assert finding.title == "Stored value of 'motto' is written back unescaped"
    assert "the form's own page" in finding.description
    # …and the test's own line says so, where it had said "no effect".
    assert ran.outcome[("motto", "special_characters")]["outcome"] == input_tests.REFLECTED
    # The tests after it wrote over it — and the motto is as it was.
    assert len(shop.mottos) >= 4 and shop.motto == MOTTO
    assert ran.put_back == ["/motto"] and ran.gaps == []
    assert client.request_count <= input_tests.request_bound(plan)


# ── A form sent as another site would send it ────────────────────────────────


def _signed_in(shop) -> ScopedHttpClient:  # noqa: F811
    shop.session = "s3ss-of-the-scan"
    client = _client()
    client.auth = AuthSession(
        AuthSpec(
            kind=TargetAuthKind.COOKIE,
            static_cookie="session=s3ss-of-the-scan",
            secrets=("s3ss-of-the-scan",),
        ),
        shop.url,
    )
    return client


def _forgery_plan(
    shop,  # noqa: F811
    client: ScopedHttpClient,
    *paths: str,
    only: str = "required_empty",
) -> dict:
    inv = inputs.Inventory(shop.url + "/")
    for path in paths:
        inv.add_document(shop.url + path, markup.parse(client.get(shop.url + path).text))
    plan = _plan(inv.entries, {only})
    for form in plan["forms"]:
        form["form_tests"] = [input_tests.FORGERY]
    return plan


def test_a_form_taken_from_another_site_is_reported(shop) -> None:  # noqa: F811
    client = _signed_in(shop)
    plan = _forgery_plan(shop, client, "/transfer", "/transfer-checked", "/settings")
    ran = _all(client, shop.url + "/", plan)
    rows = {(r["action"], r["test"]): r for r in ran.results if r["name"] == input_tests.FORM_FIELD}

    # No token in the form: one request, as another site would make it — taken.
    assert ("/transfer", "csrf_no_token") not in rows
    taken = rows[("/transfer", "csrf_cross_site")]
    assert taken["outcome"] == input_tests.ACCEPTED
    assert taken["value"] == f"from {input_tests.FOREIGN_SITE}"
    assert ("/transfer", input_tests.FOREIGN_SITE) in shop.transfers
    # The same form where the server asks where a request comes from: refused.
    assert rows[("/transfer-checked", "csrf_cross_site")]["outcome"] == input_tests.REFUSED
    assert all(origin == shop.url for path, origin in shop.transfers if path.endswith("checked"))
    # A form with a token: refused without it; taken from another site with
    # it (which no other site has); refused as another site can really send it.
    assert rows[("/settings", "csrf_no_token")]["outcome"] == input_tests.REFUSED
    assert rows[("/settings", "csrf_cross_site")]["outcome"] == input_tests.ACCEPTED
    assert rows[("/settings", "csrf_forged")]["outcome"] == input_tests.REFUSED
    assert rows[("/settings", "csrf_forged")]["value"] == (
        f"without t and from {input_tests.FOREIGN_SITE}"
    )

    (finding,) = [f for f in ran.found if f.cwe == "CWE-352"]
    assert finding.title == "Form is taken when another site sends it"
    # Filed where the page check files a form without a token: one finding.
    assert (finding.endpoint, finding.param) == ("/transfer", "anti-csrf-token")
    assert (finding.severity, finding.confidence) == (Severity.MEDIUM, Confidence.HIGH)
    assert "the form carries no anti-forgery token at all" in finding.description
    assert "not seen to be marked SameSite" in finding.description
    assert input_tests.tests_behind(finding.evidence, "CWE-352") == {"csrf_cross_site"}
    # What a later run is read against: the variants that were judged.
    assert ran.asked["/transfer anti-csrf-token"] == ["csrf_cross_site"]
    assert ran.asked["/settings anti-csrf-token"] == [
        "csrf_no_token",
        "csrf_cross_site",
        "csrf_forged",
    ]
    again = type("F", (), {})()
    again.test_class, again.endpoint, again.param = "input_validation", "/transfer", finding.param
    again.cwe, again.evidence, again.severity = "CWE-352", finding.evidence, Severity.MEDIUM
    again.engine_severity = again.seen_authenticated = None
    scan = type("S", (), {})()
    scan.test_classes, scan.plan, scan.severity_floor = ["input_validation"], {}, Severity.INFO
    scan.engines = {"input_validation": {"complete": True, "asked": ran.asked}}
    scan.target = None
    assert findings_scope.could_reobserve(scan, again)
    assert client.request_count <= input_tests.request_bound(plan)


def test_a_form_that_answers_a_forged_request_and_keeps_nothing_is_not_taken(
    shop,  # noqa: F811
) -> None:
    """A page that answers every post with itself: a forged one too, with no
    word of refusal — and keeps nothing of it. Answered alike is not taken:
    what tells is whether what was sent is shown back, as the valid
    submission's was."""
    client = _signed_in(shop)
    plan = _forgery_plan(shop, client, "/guestbook", "/guestbook-checked")
    ran = _all(client, shop.url + "/", plan)
    rows = {(r["action"], r["test"]): r for r in ran.results if r["name"] == input_tests.FORM_FIELD}
    kept = rows[("/guestbook", "csrf_cross_site")]
    assert kept["outcome"] == input_tests.ACCEPTED and "is shown back, as kept" in kept["why"]
    checked = rows[("/guestbook-checked", "csrf_cross_site")]
    assert checked["outcome"] == input_tests.REFUSED
    assert "is not shown back where the valid submission's was" in checked["why"]
    # One finding, for the one that keeps it — and seen, not inferred.
    (finding,) = [f for f in ran.found if f.cwe == "CWE-352"]
    assert finding.endpoint == "/guestbook" and finding.confidence == Confidence.HIGH
    # The checked guestbook holds the valid submission and nothing else.
    assert len(shop.guestbook["/guestbook-checked"]) == 1
    assert len(shop.guestbook["/guestbook"]) == 2
    # What the forged request sent was a value of its own.
    (first, forged) = shop.guestbook["/guestbook"]
    assert first != forged


def test_a_session_cookie_marked_samesite_makes_it_a_lesser_finding(shop) -> None:  # noqa: F811
    client = _signed_in(shop)
    client.auth.same_site["session"] = "lax"
    ran = _all(client, shop.url + "/", _forgery_plan(shop, client, "/transfer"))
    (finding,) = [f for f in ran.found if f.cwe == "CWE-352"]
    assert finding.severity == Severity.LOW
    assert "The session cookie is marked SameSite" in finding.description


def test_a_form_is_not_sent_as_another_site_would_without_a_session(shop) -> None:  # noqa: F811
    plan = _forgery_plan(shop, _client(), "/booking", only="too_long")
    ran = _all(_client(), shop.url + "/", plan)
    (row,) = [r for r in ran.results if r["name"] == input_tests.FORM_FIELD]
    assert row["outcome"] == input_tests.NOT_SENT and "no session cookie" in row["why"]
    assert not [f for f in ran.found if f.cwe == "CWE-352"]
    # The valid submission and the one test: nothing was sent from elsewhere.
    assert len(shop.posts) == 2


def test_the_session_remembers_how_its_cookies_were_marked() -> None:
    session = AuthSession(AuthSpec(kind=TargetAuthKind.FORM, login_url="https://t.example/login"))
    session._store_cookies(
        {"set-cookie": "sid=abc123def; Path=/; HttpOnly; SameSite=Lax, theme=dark; Path=/"}
    )
    assert session.same_site == {"sid": "lax", "theme": ""}


# ── The plan and its bounds ──────────────────────────────────────────────────


def test_a_plan_says_which_forms_are_sent_from_elsewhere_and_which_pages_read(
    shop,  # noqa: F811
) -> None:
    entries = _inventory(shop, "/comment/new", "/search")
    proposed = {
        "inputs": [
            {"key": e.key, "name": e.name, "tests": input_tests.applicable(e)} for e in entries
        ]
    }
    crawled = [shop.url + "/", shop.url + "/comments"]
    plan = plan_from_proposal(proposed, entries, signed_in=True, pages=crawled)
    by_action = {f["action"].rsplit("/", 1)[-1]: f for f in plan["forms"]}
    # A form that changes something, in a scan that signs in — not a search.
    assert by_action["comment"]["form_tests"] == ["csrf"]
    assert "form_tests" not in by_action["search"]
    # The crawl's pages first, then the pages inputs were found on.
    assert plan["sweep"] == [*crawled, shop.url + "/comment/new", shop.url + "/search"]
    assert "form_tests" not in plan_from_proposal(proposed, entries)["forms"][0]

    bound = input_tests.request_bound(plan)
    cases = sum(len(f["cases"]) for f in plan["forms"])
    assert bound == (
        2 * input_tests.REQUESTS_PER_FORM
        + cases * input_tests.REQUESTS_PER_CASE
        + len(input_tests.FORM_TESTS) * input_tests.REQUESTS_PER_CASE
        + 4  # the pages read again
    )
    # A test of a kept field reads the form's page once more.
    kept = {"forms": [{"method": "POST", "cases": [{"test": "hidden_changed"}]}]}
    assert input_tests.request_bound(kept) == (
        input_tests.REQUESTS_PER_FORM + input_tests.REQUESTS_PER_KEPT_CASE
    )


def test_a_field_has_at_most_eight_tests_the_ones_that_matter_first() -> None:
    amount = _entry('<input name="amount" required>')
    every = input_tests.applicable(amount)
    assert len(every) > input_tests.MAX_TESTS_PER_FIELD
    kept = _bounded(every)
    assert len(kept) == input_tests.MAX_TESTS_PER_FIELD
    # What an amount should not be, before how the field is written.
    assert kept[:5] == [
        "negative_number",
        "zero_amount",
        "decimal_places",
        "huge_number",
        "exponent_number",
    ]
    assert "duplicate_parameter" not in kept
    # The designer's own instructions name every test of the catalog.
    for kind in input_tests.TESTS:
        assert kind in InputTestsAgent.task_instructions, kind


def test_each_of_these_findings_is_rated_as_its_vector_scores(shop) -> None:  # noqa: F811
    from cvss import CVSS3

    def band(score: float) -> str:
        for name, top in (("info", 0.0), ("low", 3.9), ("medium", 6.9), ("high", 8.9)):
            if score <= top:
                return name
        return "critical"

    client = _signed_in(shop)
    found = _all(client, shop.url + "/", _plan(_inventory(shop, "/cart", "/motto"))).found
    found += _all(client, shop.url + "/", _forgery_plan(shop, client, "/transfer")).found
    client.auth.same_site["session"] = "strict"
    found += _all(client, shop.url + "/", _forgery_plan(shop, client, "/transfer")).found
    comments = _plan(_inventory(shop, "/comment/new"), {"special_characters"})
    comments["sweep"] = [shop.url + "/comments"]
    found += _all(client, shop.url + "/", comments).found
    assert {f.cwe for f in found} >= {"CWE-1284", "CWE-472", "CWE-352", "CWE-79"}
    wrong = [
        f"{f.title}: {f.severity.value} with {f.cvss_vector}"
        for f in found
        if band(float(CVSS3(f.cvss_vector).scores()[0])) != f.severity.value
    ]
    assert wrong == []


def test_a_disabled_field_shown_again_as_it_was_is_not_a_lead() -> None:
    """A profile page shows an account's role in a disabled field. Sent with
    another value the form is answered as always — and its page shows the
    role as it was: the application kept its own. That was filed as a lead
    ("taken, and not seen again") for a person to confirm; the page had
    already said."""
    import http.server
    import threading
    from urllib.parse import parse_qs

    sent: list[dict] = []
    nick = [""]

    class Profile(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):  # silence
            pass

        def _page(self) -> None:
            body = (
                "<html><form method='post' action='/me'>"
                "<input name='role' value='customer' disabled>"
                f"<input name='nick' value='{nick[0]}'><button>Save</button></form></html>"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _page

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
            sent.append(form)
            nick[0] = form.get("nick", nick[0])  # the role is the application's own
            self.send_response(302)
            self.send_header("Location", "/me")
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Profile)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        site = SimpleNamespace(url=base)
        plan = _plan(_inventory(site, "/me"), {"disabled_sent"})
        ran = _all(_client(), base + "/", plan)
    finally:
        server.shutdown()
        server.server_close()
    assert any(form.get("role") == "customer-rs" for form in sent)
    role = ran.outcome[("role", "disabled_sent")]
    assert role["outcome"] == input_tests.HANDLED
    assert "the form's page shows the field as it was: the value was not taken" in role["why"]
    assert not [f for f in ran.found if f.cwe == "CWE-472"]
