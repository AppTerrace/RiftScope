"""Input tests (app/scanning/input_tests.py) against a small shop whose pages
ask for more than its server checks: what the engine sends, how it judges the
answers, what it files, and what it leaves alone."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from app.enums import ScanIntensity, ScanProfile, Severity, TestClass
from app.scanning import input_tests, inputs, markup
from app.scanning.planner import build_plan
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient
from app.scanning.wordlists import DEFAULT_ERROR_SIGNATURES
from tests.input_shop import serving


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
                    "cases": [],
                },
            )
            form["cases"].append({"key": e.key, "name": e.name, "test": test})
    return {"forms": list(forms.values()), "left_out": []}


def _run(client: ScopedHttpClient, base: str, plan: dict):
    results: list[dict] = []
    asked: list[str] = []
    found = list(
        input_tests.check_input_validation(
            client, base, plan, DEFAULT_ERROR_SIGNATURES, results, asked
        )
    )
    return found, results, asked


# ── The catalog ──────────────────────────────────────────────────────────────


def test_each_input_is_given_the_tests_its_rules_call_for(shop) -> None:
    by_name = {e.name: e for e in _inventory(shop, "/signup")}
    assert input_tests.applicable(by_name["email"]) == [
        "required_empty",
        "too_long",
        "wrong_type",
    ]
    assert input_tests.applicable(by_name["age"]) == ["wrong_type", "below_min", "above_max"]
    assert input_tests.applicable(by_name["plan"]) == ["not_an_option"]
    assert input_tests.applicable(by_name["zip"]) == [
        "pattern_mismatch",
        "special_characters",
        "oversized",
    ]
    # A hidden field is the page's own, not the visitor's: never tested.
    assert input_tests.applicable(by_name["csrf"]) == []


def test_the_values_are_made_from_the_pages_own_rules(shop) -> None:
    by_name = {e.name: e for e in _inventory(shop, "/signup")}
    email, age, zip_code, plan = by_name["email"], by_name["age"], by_name["zip"], by_name["plan"]
    too_long = input_tests.case_value("too_long", email)
    assert len(too_long) == 41 and too_long.endswith("@example.com")
    assert input_tests.case_value("below_min", age) == "17"
    assert input_tests.case_value("above_max", age) == "121"
    # A value proposed with the plan is used only if it breaks the rule.
    assert input_tests.case_value("pattern_mismatch", zip_code, "12345") != "12345"
    assert input_tests.case_value("pattern_mismatch", zip_code, "1234") == "1234"
    assert input_tests.case_value("not_an_option", plan, "free") == "riftscope-not-an-option"
    assert input_tests.case_value("not_an_option", plan, "enterprise") == "enterprise"
    # A proposed value with characters outside plain printable text is not sent.
    assert input_tests.case_value("not_an_option", plan, "x\r\nSet-Cookie: a=b") == (
        "riftscope-not-an-option"
    )
    # Valid values keep every rule; a proposed one only when it does.
    assert input_tests.valid_value(zip_code, "123") == "12345"
    assert input_tests.valid_value(zip_code, "54321") == "54321"
    assert input_tests.valid_value(age, "200") == "18"
    assert input_tests.keeps_rules(email, input_tests.valid_value(email))
    # A list that opens on an empty "Choose…" is given its first real choice.
    choose = markup.parse(
        '<form><select name="s"><option value="">Choose</option><option value="b">B</option>'
        "</select></form>"
    ).forms[0]
    assert input_tests.valid_value(choose.controls[0]) == "b"


# ── Running a plan ───────────────────────────────────────────────────────────


def test_the_server_is_held_to_what_its_pages_ask(shop) -> None:
    client = _client()
    plan = _plan(_inventory(shop, "/signup", "/search"))
    found, results, asked = _run(client, shop.url + "/", plan)
    by_param = {(f.param, f.cwe): f for f in found}

    # Age and plan are business rules the server does not keep.
    age = by_param[("age", "CWE-602")]
    assert age.severity == Severity.MEDIUM and age.endpoint == "/signup"
    assert "below the page's minimum" in age.evidence and "→ accepted" in age.evidence
    assert by_param[("plan", "CWE-602")].severity == Severity.MEDIUM
    # A pattern is a format: Low.
    assert by_param[("zip", "CWE-602")].severity == Severity.LOW
    # The e-mail address is checked on the server: nothing to file.
    assert not any(f.param == "email" for f in found)
    # A quote in the bio reaches a database query.
    assert by_param[("bio", "CWE-89")].severity == Severity.MEDIUM
    # The nickname comes back as it was sent.
    assert ("nickname", "CWE-79") in by_param
    # The search box refuses what is too long, and encodes what it shows.
    assert not any(f.param == "q" for f in found)
    outcomes = {(r["name"], r["test"]): r["outcome"] for r in results}
    assert outcomes[("q", "too_long")] == input_tests.REFUSED
    assert outcomes[("email", "wrong_type")] == input_tests.REFUSED
    assert outcomes[("age", "below_min")] == input_tests.ACCEPTED
    assert "/signup age" in asked and "/search q" in asked
    # Each test carried a fresh token: none was refused as a stale session.
    assert not any(r.get("status") == 403 for r in results)


def test_what_it_sends_stays_inside_the_bound(shop) -> None:
    client = _client()
    plan = _plan(_inventory(shop, "/signup", "/search"))
    _run(client, shop.url + "/", plan)
    assert 0 < client.request_count <= input_tests.request_bound(plan)


def test_a_post_form_is_not_sent_without_the_destructive_authorization(shop) -> None:
    client = _client(allow_destructive=False)
    plan = _plan(_inventory(shop, "/signup", "/search"))
    found, results, _asked = _run(client, shop.url + "/", plan)
    assert shop.posts == []
    assert not any(f.endpoint == "/signup" for f in found)
    signup = [r for r in results if r["action"] == "/signup"]
    assert signup and all(r["outcome"] == input_tests.NOT_SENT for r in signup)
    # The GET form is a read, as any probe's: it is still tested.
    assert any(r["action"] == "/search" and r["outcome"] == input_tests.REFUSED for r in results)


def test_forms_named_for_what_they_do_and_logins_are_left_alone(shop) -> None:
    client = _client()
    entries = _inventory(shop, "/account")
    plan = {
        "forms": [
            {
                "page": shop.url + "/account",
                "method": "POST",
                "action": e.form_action,
                "cases": [{"key": e.key, "name": e.name, "test": "special_characters"}],
            }
            for e in entries
            if e.name in ("reason", "user")
        ]
    }
    found, results, _asked = _run(client, shop.url + "/", plan)
    assert found == [] and shop.posts == []
    why = " ".join(r["why"] for r in results)
    assert '("delete")' in why and "login" in why


def test_a_form_gone_from_its_page_is_said_so(shop) -> None:
    client = _client()
    plan = {
        "forms": [
            {
                "page": shop.url + "/search",
                "method": "POST",
                "action": shop.url + "/no-such-form",
                "cases": [{"key": "k", "name": "q", "test": "too_long"}],
            }
        ]
    }
    found, results, asked = _run(client, shop.url + "/", plan)
    assert found == [] and asked == []
    assert results[0]["outcome"] == input_tests.NOT_SENT
    assert "not on its page" in results[0]["why"]


def test_a_test_the_catalog_does_not_have_is_not_sent(shop) -> None:
    client = _client()
    (q,) = _inventory(shop, "/search")
    plan = {
        "forms": [
            {
                "page": q.page,
                "method": "GET",
                "action": q.form_action,
                "cases": [{"key": q.key, "name": "q", "test": "drop_table", "value": "x"}],
            }
        ]
    }
    _found, results, _asked = _run(client, shop.url + "/", plan)
    assert results[0]["outcome"] == input_tests.NOT_SENT
    # Its value was never sent: the form went once, valid, and that was all.
    assert not any(urlsplit(path).query == "q=x" for path in shop.gets)


def test_without_post_forms_a_plan_drops_them_and_says_why(shop, make_target) -> None:
    target = make_target()
    plan = _plan(_inventory(shop, "/signup", "/search"))
    p = build_plan(
        ScanProfile.FULL, ScanIntensity.ACTIVE, target, only_checks=[], input_test_plan=plan
    )
    assert p.test_classes == [TestClass.INPUT_VALIDATION]
    kept = p.as_dict()["input_tests"]
    assert [f["action"] for f in kept["forms"]] == [shop.url + "/search"]
    assert kept["left_out"] and all("POST" in x["reason"] for x in kept["left_out"])
    assert p.estimated_requests >= input_tests.request_bound(kept)
    assert any(n.startswith("Input tests:") and "left out" in n for n in p.notes)
