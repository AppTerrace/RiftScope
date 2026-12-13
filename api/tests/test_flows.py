"""A recorded flow, walked, reviewed and tested (app/scanning/flows.py,
flow_steps.py, app/flows.py) against a shop with a checkout in several steps
(tests/flow_shop.py): each of the four tests against the shop that has the
weakness and the one that does not, what is refused without both keys, the
bounds, that a plan lists what a run sends, and that a run which does not go
through is brought to its end.
"""

from __future__ import annotations

import json
import re
import urllib.request
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

import pytest

from app.enums import Confidence, DestructiveClass, Severity, TargetAuthKind
from app.scanning import attacks, flow_steps, flows, render, transport
from app.scanning.auth import AuthSession, build_auth_spec
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import NonDestructiveViolation, ScopedHttpClient
from tests.flow_shop import CARD, COUPON, PASSWORD, THANKS, USER, Shop, recording, serving
from tests.stored_diagnostics import stored_diagnostics

FLOW = DestructiveClass.BUSINESS_FLOW
WEAK = {"skips_payment": True, "coupon_reusable": True, "trusts_price": True}


def _spec(shop: Shop):
    return build_auth_spec(
        kind=TargetAuthKind.FORM,
        config={
            "login_url": f"{shop.url}/login",
            "login_method": "POST",
            "login_format": "form",
            "username_field": "username",
            "password_field": "password",
            "username": USER,
            "prefetch_login": True,
            "extra_fields": {},
            "logged_in_url": f"{shop.url}/shop",
            "logged_in_contains": f"Signed in as {USER}",
        },
        secret={"password": PASSWORD},
    )


def _client(shop: Shop, *, destructive: bool = True, rate: float = 1000.0) -> ScopedHttpClient:
    now = datetime.now(UTC)
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=destructive,
        ),
        rate_limiter=RateLimiter(rate),
        timeout=8.0,
        auth=AuthSession(_spec(shop), shop.url),
    )
    client.prepare()
    return client


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _walked_by_hand(shop: Shop, client: ScopedHttpClient) -> list[dict[str, Any]]:
    """The checkout as a browser walks it, without one: each page asked for,
    each form sent with what the page held and what a person typed — and
    every request kept with its answer, as the browser hands them over."""
    opener = urllib.request.build_opener(_NoRedirect)
    cookie = "; ".join(f"{k}={v}" for k, v in client.auth.cookies().items())
    seen: list[dict[str, Any]] = []

    def ask(method: str, path: str, form: dict[str, str] | None = None) -> tuple[str, str]:
        body = urlencode(form).encode() if form is not None else None
        request = urllib.request.Request(  # noqa: S310 — the fixture's own loopback address
            urljoin(shop.url, path), data=body, method=method, headers={"Cookie": cookie}
        )
        if body is not None:
            request.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            answer = opener.open(request, timeout=8)  # noqa: S310
        except urllib.error.HTTPError as e:
            answer = e
        text = answer.read().decode()
        location = answer.headers.get("Location", "")
        seen.append(
            {
                "method": method,
                "url": urljoin(shop.url, path),
                "type": "document",
                "content_type": "application/x-www-form-urlencoded" if body else "",
                "headers": {},
                "body": body.decode() if body else "",
                "body_cut": False,
                "status": answer.status,
                "answer_type": answer.headers.get("Content-Type", ""),
                "location": location,
                "answer": text,
            }
        )
        return text, location

    def hidden(page: str, form_id: str) -> dict[str, str]:
        form = re.search(rf'<form id="{form_id}".*?</form>', page, re.S)
        assert form is not None, (form_id, page)
        return dict(
            re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', form.group(0))
        )

    page, _ = ask("GET", "/shop")
    _, there = ask("POST", "/cart/add", {**hidden(page, "add"), "qty": "2"})
    page, _ = ask("GET", there)
    _, there = ask("POST", "/coupon", {**hidden(page, "coupon"), "code": COUPON})
    page, _ = ask("GET", there)
    _, there = ask(
        "POST", "/checkout/address", {**hidden(page, "address"), "street": "1 Loopback Lane"}
    )
    page, _ = ask("GET", there)
    _, there = ask("POST", "/checkout/pay", {**hidden(page, "pay"), "card": CARD})
    page, _ = ask("GET", there)
    _, there = ask("POST", "/checkout/confirm", hidden(page, "confirm"))
    ask("GET", there)
    return seen


def _at(chain: list[dict[str, Any]], path: str) -> int:
    return next(i for i, link in enumerate(chain) if link["writes"] and link["path"] == path)


def _learned(shop: Shop, client: ScopedHttpClient) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """(chain, marks): the checkout walked, and reviewed as its owner would."""
    chain = flows.chain_of(_walked_by_hand(shop, client), shop.url)
    marks = flows.clean_marks(
        chain,
        {
            "must": [_at(chain, "/checkout/pay")],
            "once": [_at(chain, "/coupon")],
            "values": [{"link": _at(chain, "/cart/add"), "field": "price"}],
            "success": "Thank you",
        },
    )
    return chain, marks


def _tested(shop: Shop, **marked: Any):
    client = _client(shop)
    chain, marks = _learned(shop, client)
    marks = flows.clean_marks(chain, {**marks, **marked})
    tests, left = flows.tests_of(chain, marks)
    before = len(shop.received)
    found = list(flows.run(client, shop.url, chain, marks, tests))
    return found, tests, shop.received[before:], client, left


def _said(client: ScopedHttpClient) -> str:
    return " ".join(attacks.notes_for(client, FLOW))


# ── The recording ────────────────────────────────────────────────────────────


def test_a_recording_is_reduced_to_plain_steps_and_keeps_what_was_typed() -> None:
    with serving() as shop:
        steps = flow_steps.from_recording(recording(shop), frozenset({"127.0.0.1"}))
    assert [s["type"] for s in steps].count("click") == 5
    assert steps[0] == {"type": "navigate", "url": f"{shop.url}/shop"}
    # What was typed is the test's data — a coupon's code is not a one-time code.
    assert {"type": "change", "selector": "#code", "value": COUPON} in steps
    assert {"type": "change", "selector": "#card", "value": CARD} in steps
    said = flow_steps.summary(steps)
    assert said["steps"] == len(steps) and said["starts_at"] == f"{shop.url}/shop"
    assert COUPON not in json.dumps(said) and CARD not in json.dumps(said)


def test_a_recording_that_is_not_a_flow_of_the_target_is_refused() -> None:
    hosts = frozenset({"127.0.0.1"})

    def recorded(*steps: dict[str, Any]) -> str:
        return json.dumps({"steps": list(steps)})

    go = {"type": "navigate", "url": "http://127.0.0.1:9/shop"}
    click = {"type": "click", "selectors": [["#buy"]]}
    for text, why in (
        (recorded({"type": "navigate", "url": "http://elsewhere.test/"}, click), "not the target"),
        (recorded(go, {"type": "customStep", "name": "x"}), "only plain steps"),
        (recorded(go, {"type": "waitForExpression", "expression": "1"}), "only plain steps"),
        (recorded(click, click, click, click), "does not begin by going to a page"),
        (recorded(go), "does nothing"),
        ("not json", "not JSON"),
        (recorded(go, *([click] * (flow_steps.MAX_STEPS + 1))), "more than"),
    ):
        with pytest.raises(flow_steps.RecordingRefused, match=why):
            flow_steps.from_recording(text, hosts)
    # A password typed while recording is not kept: the login's is used.
    steps = flow_steps.from_recording(
        recorded(
            go,
            {"type": "change", "selectors": [["#confirm-password"]], "value": "hunter2hunter2"},
            click,
        ),
        hosts,
    )
    assert steps[1]["value"] == "{{password}}"


# ── The chain ────────────────────────────────────────────────────────────────


def test_the_chain_keeps_what_changes_something_and_where_each_value_comes_from() -> None:
    with serving() as shop:
        client = _client(shop)
        chain = flows.chain_of(_walked_by_hand(shop, client), shop.url)
    assert [flows.place(link) for link in chain if link["writes"]] == [
        "POST /cart/add",
        "POST /coupon",
        "POST /checkout/address",
        "POST /checkout/pay",
        "POST /checkout/confirm",
    ]
    # The page of the order is not kept: no request takes a value from it.
    assert [link["path"] for link in chain if not link["writes"]] == [
        "/shop",
        "/cart",
        "/cart",
        "/checkout/pay",
        "/checkout/confirm",
    ]
    add = chain[_at(chain, "/cart/add")]
    by_name = {f["name"]: f for f in add["fields"]}
    # The form's token is where it came from, not what it was; what a person
    # chose and typed is kept as it was.
    assert by_name["csrf"]["value"] == "" and by_name["csrf"]["from"]["where"] == "input"
    assert (by_name["qty"]["value"], by_name["price"]["value"]) == ("2", "40")
    assert "from" not in by_name["product"] and by_name["product"]["value"] == "lamp"
    pay = {f["name"]: f for f in chain[_at(chain, "/checkout/pay")]["fields"]}
    assert pay["order_ref"]["from"]["name"] == "order_ref" and pay["card"]["value"] == CARD
    # No token and no reference of the walk is in what is stored.
    stored = json.dumps(chain)
    for session in shop.sessions.values():
        assert session.get("token", "x" * 9) not in stored
    assert not re.search(r'"value": "(?=[0-9a-f]*[a-f])[0-9a-f]{12,}"', stored)
    # Read again as a stored document, it is the same chain; a forged one is none.
    assert flows.read_chain(json.loads(stored)) == chain
    forged = json.loads(stored)
    forged[1]["fields"][0]["from"]["link"] = 7  # a value from a request yet to come
    assert flows.read_chain(forged) == []
    assert flows.read_chain([{"method": "TRACE"}]) == [] and flows.read_chain(None) == []


def test_a_chain_from_an_api_takes_its_values_from_json() -> None:
    base = "http://127.0.0.1:9"

    def seen(method: str, path: str, body: Any = None, answer: Any = None, **more: Any):
        return {
            "method": method,
            "url": base + path,
            "type": "fetch",
            "content_type": "application/json" if body is not None else "",
            "headers": more.pop("headers", {}),
            "body": json.dumps(body) if body is not None else "",
            "status": 200,
            "answer_type": "application/json",
            "location": "",
            "answer": json.dumps(answer) if answer is not None else "",
            **more,
        }

    chain = flows.chain_of(
        [
            seen("GET", "/api/session", answer={"csrf": "c5f1a9b2e4d6c8a0b1c3"}),
            seen("GET", "/api/products", answer=[{"id": 7, "name": "Lamp"}]),
            seen(
                "POST",
                "/api/transfers",
                {"to": {"account": "ID-22"}, "amount": 150, "urgent": False},
                {"transfer": {"id": 9041, "state": "draft"}},
                headers={"x-csrf-token": "c5f1a9b2e4d6c8a0b1c3"},
            ),
            seen("POST", "/api/transfers/9041/approve", {"note": "ok"}, {"state": "sent"}),
            {**seen("POST", "/x", {"a": 1}), "url": "http://elsewhere.test/api/x"},
        ],
        base,
    )
    assert [flows.place(link) for link in chain] == [
        "GET /api/session",
        "POST /api/transfers",
        "POST /api/transfers/{1}/approve",
    ]
    transfer, approve = chain[1], chain[2]
    assert transfer["content"] == "json"
    assert {f["name"]: (f["value"], f["kind"]) for f in transfer["fields"]} == {
        "to.account": ("ID-22", "text"),
        "amount": ("150", "number"),
        "urgent": ("false", "bool"),
    }
    assert transfer["token"] == {
        "header": "x-csrf-token",
        "from": {"link": 0, "where": "json", "name": "csrf"},
    }
    assert approve["segments"] == [
        {"at": 3, "from": {"link": 1, "where": "json", "name": "transfer.id"}}
    ]
    # Sent again, the body is the document it was, and the address this run's own.
    run = flows._Run(None, base, chain)  # type: ignore[arg-type]
    run.answers[0] = (200, {}, '{"csrf": "this-runs-own-token-1"}')
    run.answers[1] = (200, {}, '{"transfer": {"id": 9077}}')
    _method, url, headers, body = run.built(1)
    assert json.loads(body or b"") == {"to": {"account": "ID-22"}, "amount": 150, "urgent": False}
    assert headers["x-csrf-token"] == "this-runs-own-token-1"
    assert run.built(2)[1] == f"{base}/api/transfers/9077/approve"


def test_what_a_walk_produced_that_is_not_a_flow_says_why() -> None:
    base = "http://127.0.0.1:9"

    def post(path: str, **more: Any) -> dict[str, Any]:
        return {"method": "POST", "url": base + path, "status": 200, "body": "a=1", **more}

    form = {"content_type": "application/x-www-form-urlencoded"}
    for seen, why in (
        ([{"method": "GET", "url": base + "/", "status": 200}], "sent nothing that changes"),
        ([post(f"/step/{n}", **form) for n in range(flows.MAX_STEPS + 1)], "is at most"),
        ([post("/upload", content_type="multipart/form-data; boundary=x")], "neither a form"),
        ([post("/big", body_cut=True, **form)], "carries more than"),
    ):
        with pytest.raises(flows.NotAFlow, match=why):
            flows.chain_of(seen, base)


# ── The review ───────────────────────────────────────────────────────────────


def test_a_review_is_held_to_the_chain() -> None:
    with serving() as shop:
        client = _client(shop)
        chain, marks = _learned(shop, client)
    add, coupon, pay = (_at(chain, p) for p in ("/cart/add", "/coupon", "/checkout/pay"))
    confirm = _at(chain, "/checkout/confirm")
    assert marks == {
        "must": [pay],
        "once": [coupon],
        "values": [{"link": add, "field": "price"}],
        "success": "Thank you",
    }
    for raw, why in (
        ({"must": [0], "success": "Thank you"}, "only a request that changes something"),
        ({"must": [confirm], "success": "Thank you"}, "last request cannot be"),
        ({"once": ["x"], "success": "Thank you"}, "by their number"),
        ({"values": [{"link": add, "field": "nope"}], "success": "ok!"}, "carries no field"),
        ({"values": [{"link": add, "field": "product"}], "success": "ok!"}, "not a number"),
        ({"values": [{"link": add, "field": "csrf"}], "success": "ok!"}, "not a number"),
        ({"must": [pay]}, "what the flow's success looks like"),
    ):
        with pytest.raises(ValueError, match=why):
            flows.clean_marks(chain, raw)
    # Nothing marked, nothing to test — and nothing guessed.
    assert flows.tests_of(chain, flows.clean_marks(chain, {})) == (
        [],
        ["the reviewer marked nothing of this chain: there is nothing to test"],
    )
    assert flows.fingerprint(chain, marks) != flows.fingerprint(chain, {**marks, "once": []})


# ── The tests ────────────────────────────────────────────────────────────────


def test_a_shop_with_every_weakness_is_found_out_four_times() -> None:
    with serving(Shop(**WEAK)) as shop:
        found, tests, received, client, left = _tested(shop)
        by_cwe = {f.cwe: f for f in found}
        assert sorted(by_cwe) == ["CWE-362", "CWE-472", "CWE-837", "CWE-841"]
        skipped = by_cwe["CWE-841"]
        assert skipped.title == "Flow completes with a step left out"
        assert (skipped.endpoint, skipped.param) == ("/checkout/pay", "POST step")
        assert (skipped.severity, skipped.confidence) == (Severity.MEDIUM, Confidence.MEDIUM)
        assert "Left out: POST /checkout/pay" in skipped.evidence
        twice = by_cwe["CWE-837"]
        assert twice.endpoint == "/coupon" and "applied again" in twice.description
        changed = by_cwe["CWE-472"]
        assert (changed.endpoint, changed.param) == ("/cart/add", "price")
        assert "lowered, zero, negative" in changed.description
        assert "showed other figures" in changed.description
        both = by_cwe["CWE-362"]
        assert both.confidence == Confidence.LOW and "same instant" in both.title
        for finding in found:
            assert finding.test_class == "business_flow" and finding.proof
            assert "stays" in finding.description  # what a run made is not taken back
        assert left == []
        # An order was placed without being paid, and that is what was found.
        assert [o["paid"] for o in shop.orders].count(False) == 1
        # Each test ran the flow to its end: one order each, and the learning's.
        assert len(shop.orders) == 1 + len(tests)
        # The run sent what the plan lists, in its order, and nothing else:
        # every request that changes something, one for one…
        planned = [send for test in tests for send in test["sends"]]
        sent = [f"{method} {path}" for method, path in received]
        assert [s for s in sent if not s.startswith("GET")] == [
            p for p in planned if not p.startswith("GET")
        ]
        # …and no page but the plan's — beside the looks the scan's client
        # takes itself, as in every scan, at where a redirect leads.
        plain = {re.sub(r"/orders/\w+", "/orders/x", p) for p in planned}
        assert {re.sub(r"/orders/\w+", "/orders/x", s) for s in sent} == plain
        assert len(planned) <= len(sent) <= len(planned) + transport.MAX_LOGIN_PAGE_LOOKUPS
        assert "COULD" not in _said(client) and "HALF DONE" not in _said(client)


def test_a_sound_shop_is_found_nothing_in_and_left_with_nothing_half_done() -> None:
    with serving() as shop:
        found, tests, received, client, _left = _tested(shop)
        assert found == []
        said = _said(client)
        assert "the flow was repeated as recorded and ended in its success" in said
        # Without the payment the order was refused; the flow was then finished.
        assert "'Without POST /checkout/pay' did not go through" in said
        assert "brought to its end as recorded" in said and "HALF DONE" not in said
        assert all(order["paid"] for order in shop.orders)
        assert len(shop.orders) == 1 + len(tests)
        # Each order is two lamps at the shop's price, less the one coupon:
        # nothing an earlier run began was carried into a later one.
        assert {(o["items"], o["total"]) for o in shop.orders} == {(2, 70)}
        # Never more than the plan allows for.
        writes = [r for r in received if r[0] != "GET"]
        assert len(writes) <= flows.writes_bound(tests) <= flows.MAX_REQUESTS
        assert len(received) <= flows.request_bound(tests) + transport.MAX_LOGIN_PAGE_LOOKUPS


def test_a_coupon_that_is_checked_and_then_marked_is_taken_twice_at_once() -> None:
    with serving(Shop(coupon_races=True)) as shop:
        found, _tests, _received, _client_, _left = _tested(shop)
        assert [f.cwe for f in found] == [
            "CWE-362"
        ]  # and not "twice": one after another is refused
        assert found[0].endpoint == "/coupon"
        assert [o["discount"] for o in shop.orders].count(20) == 1


@pytest.mark.parametrize(
    ("weakness", "cwe"),
    [("skips_payment", "CWE-841"), ("coupon_reusable", "CWE-837"), ("trusts_price", "CWE-472")],
)
def test_each_weakness_alone_is_the_only_one_found(weakness: str, cwe: str) -> None:
    with serving(Shop(**{weakness: True})) as shop:
        found, _tests, _received, _client_, _left = _tested(shop)
        expected = {cwe, "CWE-362"} if weakness == "coupon_reusable" else {cwe}
        assert {f.cwe for f in found} == expected


def test_a_flow_the_engine_cannot_repeat_says_so_and_tests_nothing() -> None:
    with serving(Shop(**WEAK)) as shop:
        client = _client(shop)
        chain, marks = _learned(shop, client)
        marks = flows.clean_marks(chain, {**marks, "success": "Shipped by owl"})
        tests, _left = flows.tests_of(chain, marks)
        before = len(shop.orders)
        assert list(flows.run(client, shop.url, chain, marks, tests)) == []
        assert "did not end in what was called its success" in _said(client)
        assert len(shop.orders) == before + 1  # the flow as recorded, and no test


def test_without_both_keys_nothing_of_a_flow_is_sent() -> None:
    with serving(Shop(**WEAK)) as shop:
        chain, marks = _learned(shop, _client(shop))
        tests, _left = flows.tests_of(chain, marks)
        client = _client(shop, destructive=False)
        before = shop.writes()
        assert list(flows.run(client, shop.url, chain, marks, tests)) == []
        assert shop.writes() == before
        assert "could not be sent" in _said(client)
        with pytest.raises(NonDestructiveViolation):
            client.request_pair("POST", f"{shop.url}/coupon", body=b"code=x")
        with pytest.raises(NonDestructiveViolation):
            client.admit_flow("POST", f"{shop.url}/cart/add")
        # A page of the flow may still be read.
        assert client.admit_flow("GET", f"{shop.url}/shop")[0] == f"{shop.url}/shop"


def test_a_pair_is_two_requests_that_pay_the_rate_before_they_leave() -> None:
    with serving() as shop:
        client = _client(shop, rate=4.0)
        before, began = client.request_count, datetime.now(UTC)
        one, two = client.request_pair("POST", f"{shop.url}/nowhere", body=b"a=1")
        waited = (datetime.now(UTC) - began).total_seconds()
        assert one is not None and two is not None and (one.status, two.status) == (403, 403)
        assert client.request_count == before + 2
        assert waited >= 0.2  # two intervals of a quarter second, less the first's head start
        assert [r.method for r in client.records[-2:]] == ["POST", "POST"]
        # A request that changes nothing is not sent as a pair.
        with pytest.raises(NonDestructiveViolation):
            client.request_pair("GET", f"{shop.url}/shop")


def test_the_tests_of_a_plan_are_bounded() -> None:
    with serving() as shop:
        chain, marks = _learned(shop, _client(shop))
    tests, left = flows.tests_of(chain, marks)
    assert [t["kind"] for t in tests] == [
        "control",
        "left_out",
        "twice",
        "value",
        "value",
        "value",
        "pair",
    ]
    assert flows.writes_bound(tests) <= flows.MAX_REQUESTS and left == []
    assert flows.runs_to_end(tests) == 7
    # A flow of eight steps with everything marked does not fit sixty: the
    # plan says what it leaves out.
    long_chain = [
        {
            "method": "POST",
            "path": f"/step/{n}",
            "writes": True,
            "content": "form",
            "segments": [],
            "query": [],
            "fields": [{"name": "amount", "value": "5", "kind": "text"}],
            "token": None,
            "status": 200,
            "led_to": "",
            "answer": "html",
        }
        for n in range(flows.MAX_STEPS)
    ]
    marks = flows.clean_marks(
        long_chain,
        {
            "must": [0, 1, 2],
            "once": [3, 4, 5, 6],
            "values": [{"link": n, "field": "amount"} for n in range(3)],
            "success": "done",
        },
    )
    tests, left = flows.tests_of(long_chain, marks)
    assert flows.writes_bound(tests) <= flows.MAX_REQUESTS
    said = " ".join(left)
    assert "past 60 requests a scan" in said
    assert "1 more marked to be left out: one scan tests 2" in said
    assert "2 more marked to be sent twice" in said and "1 more marked to be sent changed" in said
    # A step a later one takes a value from cannot be the one left out.
    with serving() as shop:
        chain, marks = _learned(shop, _client(shop))
    address = _at(chain, "/checkout/address")
    assert not flows._needs(chain, _at(chain, "/checkout/pay")) & {address}
    # (The order's reference comes from the pay page, not from the address's
    # answer: leaving the address out is something a plan can list.)
    tests, left = flows.tests_of(chain, flows.clean_marks(chain, {**marks, "must": [address]}))
    assert "left_out" in [t["kind"] for t in tests] and left == []
    # A plan is a document: a test that names what the chain does not have is not run.
    assert flows.read_tests([{"kind": "control", "order": [0, 99]}, {"kind": "x"}], chain) == []


# ── In a real browser ────────────────────────────────────────────────────────


@pytest.fixture
def chromium(monkeypatch) -> None:
    import os

    from app.config import get_settings

    if not render.available():
        pytest.skip("Node is not installed: the flow is not walked here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)


def test_the_scans_browser_walks_a_recorded_flow_and_hands_back_its_requests(chromium) -> None:
    with serving() as shop:
        client = _client(shop)
        steps = flow_steps.from_recording(recording(shop), frozenset({"127.0.0.1"}))
        browser = render.Renderer(client, shop.url + "/", user_agent="RiftScope-test/1.0")
        try:
            browser.start()
        except render.RenderUnavailable as e:
            pytest.skip(f"no browser here: {e}")
        try:
            got = browser.walk(steps, client.auth.spec)
        finally:
            browser.close()
        assert got is not None and got["error"] == "", got
        walked = list(shop.received)
        assert THANKS in got["shows"] and urlsplit(got["ended_at"]).path.startswith("/orders/")
        chain = flows.chain_of(got["seen"], shop.url)
        by_hand = flows.chain_of(_walked_by_hand(shop, _client(shop)), shop.url)
        assert [flows.place(link) for link in chain] == [flows.place(link) for link in by_hand]
        assert len(shop.orders) == 2  # the browser's walk placed one, as walking does
        # Every request the browser sent was the scan's: asked first, logged.
        logged = [(r.method, urlsplit(r.url).path) for r in client.records if r.allowed]
        assert sorted(walked) == sorted(logged)
        assert ("POST", "/checkout/confirm") in logged
    # Without the destructive authorization the same walk sends no POST.
    with serving() as shop:
        client = _client(shop, destructive=False)
        browser = render.Renderer(client, shop.url + "/", user_agent="RiftScope-test/1.0")
        browser.start()
        try:
            got = browser.walk(steps_for(shop), client.auth.spec)
        finally:
            browser.close()
        assert shop.writes() == [] and shop.orders == []
        assert got is None or got["error"] or not [e for e in got["seen"] if e["method"] == "POST"]


def steps_for(shop: Shop) -> list[dict[str, str]]:
    return flow_steps.from_recording(recording(shop), frozenset({"127.0.0.1"}))


# ── From a recording to findings, through the API ────────────────────────────


def test_a_flow_is_recorded_learned_reviewed_approved_and_tested(
    client, make_user, login, make_project, db, monkeypatch, chromium
) -> None:
    from app.models import Finding, TargetFlow
    from app.rbac import Role
    from tests.test_destructive import _destructive_target, _wait

    with serving(Shop(**WEAK)) as shop:
        target = _destructive_target(db, make_project, shop.port, granted=True)
        target.base_url, target.hostname = shop.url, "127.0.0.1"
        db.commit()
        login(make_user(Role.LEAD))
        r = client.put(
            f"/api/targets/{target.id}/auth",
            json={
                "kind": "form",
                "login_url": f"{shop.url}/login",
                "username": USER,
                "secret": PASSWORD,
                "logged_in_url": f"{shop.url}/shop",
                "logged_in_contains": f"Signed in as {USER}",
            },
        )
        assert r.status_code == 200, r.text

        # Recorded: kept, and nothing sent.
        r = client.post(
            f"/api/targets/{target.id}/flows",
            json={"name": "Checkout", "recording": recording(shop)},
        )
        assert r.status_code == 201, r.text
        flow = r.json()
        assert (flow["status"], flow["chain"], flow["tests"]) == ("recorded", [], [])
        assert flow["recording"]["steps"] == 10 and COUPON not in json.dumps(flow)
        assert shop.received == []
        again = client.post(
            f"/api/targets/{target.id}/flows",
            json={"name": "Checkout", "recording": recording(shop)},
        )
        assert again.status_code == 409
        refused = client.post(
            f"/api/targets/{target.id}/flows",
            json={"name": "Elsewhere", "recording": recording(shop).replace("127.0.0.1", "x.test")},
        )
        assert refused.status_code == 422 and "not the target" in refused.text

        # It cannot be tested before it is learned and approved, nor walked
        # without the destructive key.
        ask = {"flow_id": flow["id"], "rate_per_second": 50}
        r = client.post(
            f"/api/targets/{target.id}/scans",
            json={**ask, "flow_mode": "test", "destructive": True},
        )
        assert r.status_code == 409 and "not approved" in r.text
        r = client.post(f"/api/targets/{target.id}/scans", json={**ask, "flow_mode": "learn"})
        assert r.status_code == 422 and "destructive" in r.text

        # Learned: a scan that walks it, and says before it does that an order is placed.
        r = client.post(
            f"/api/targets/{target.id}/scans",
            json={**ask, "flow_mode": "learn", "destructive": True},
        )
        assert r.status_code == 201, r.text
        learn = r.json()
        assert learn["plan"]["destructive_classes"] == ["business_flow"]
        assert learn["plan"]["test_classes"] == []
        notes = "\n".join(learn["plan"]["notes"])
        assert "'Checkout' is walked once by the scan's browser" in notes
        assert "IS MADE, ONCE, AND STAYS" in notes and "nothing is tested" in notes
        assert client.post(f"/api/scans/{learn['id']}/approve", json={}).status_code == 200
        done = _wait(client, learn["id"], 180)
        if done["status"] != "completed" and "did not start" in json.dumps(done):
            pytest.skip("no browser here")
        assert done["status"] == "completed", done
        assert (
            "5 request(s) that change something were kept"
            in (stored_diagnostics(db, done).engines["business_flow"]["said"])
        )
        assert len(shop.orders) == 1
        flow = client.get(f"/api/flows/{flow['id']}").json()
        assert flow["status"] == "learned" and THANKS[:9] in flow["shows"]
        requests = [link["request"] for link in flow["chain"]]
        assert "POST /checkout/pay" in requests and "POST /checkout/confirm" in requests
        # A person is shown what each request carries by name; what an
        # earlier answer gives is said to come from there, and is not shown.
        add = next(link for link in flow["chain"] if link["request"] == "POST /cart/add")
        fields = {f["name"]: f for f in add["fields"]}
        assert fields["csrf"] == {
            "name": "csrf",
            "kind": "text",
            "value": "",
            "comes_from": "request 1",
            "secret": False,
            "number": False,
        }
        assert fields["price"]["value"] == "40" and fields["price"]["number"] is True

        def index(request: str) -> int:
            return next(link["index"] for link in flow["chain"] if link["request"] == request)

        # Reviewed: what is said must fit the chain; and approved by a person.
        review = {
            "must": [index("POST /checkout/pay")],
            "once": [index("POST /coupon")],
            "values": [{"link": index("POST /cart/add"), "field": "price"}],
            "success": "Thank you",
        }
        bad = client.put(f"/api/flows/{flow['id']}/review", json={**review, "success": ""})
        assert bad.status_code == 422 and "success looks like" in bad.text
        r = client.post(f"/api/flows/{flow['id']}/approve", json={})
        assert r.status_code == 409  # nothing was marked yet
        r = client.put(f"/api/flows/{flow['id']}/review", json=review)
        assert r.status_code == 200, r.text
        assert [t["kind"] for t in r.json()["tests"]] == [
            "control",
            "left_out",
            "twice",
            "value",
            "value",
            "value",
            "pair",
        ]
        r = client.post(f"/api/flows/{flow['id']}/approve", json={})
        assert r.status_code == 200 and r.json()["status"] == "approved"

        # Tested: the plan lists every request of every test.
        r = client.post(
            f"/api/targets/{target.id}/scans",
            json={**ask, "flow_mode": "test", "destructive": True},
        )
        assert r.status_code == 201, r.text
        test = r.json()
        notes = "\n".join(test["plan"]["notes"])
        assert "'Checkout' is run 7 time(s) to its end" in notes
        assert "IS MADE EACH TIME AND STAYS" in notes
        assert "Flow test — Without POST /checkout/pay: GET /shop → POST /cart/add" in notes
        assert "sent at the same instant" in notes and "waits two intervals" in notes
        assert "only if that did not go through" in notes
        assert test["plan"]["estimated_requests"] >= sum(
            len(t["sends"]) for t in test["plan"]["flow"]["tests"]
        )

        # A flow reviewed again after a plan was made is not what that plan
        # was for: the scan does not send anything.
        stale = client.post(
            f"/api/targets/{target.id}/scans",
            json={**ask, "flow_mode": "test", "destructive": True},
        ).json()
        assert client.put(f"/api/flows/{flow['id']}/review", json=review).status_code == 200
        assert client.post(f"/api/flows/{flow['id']}/approve", json={}).status_code == 200
        orders = len(shop.orders)

        assert client.post(f"/api/scans/{test['id']}/approve", json={}).status_code == 200
        done = _wait(client, test["id"], 240)
        assert done["status"] == "completed", done
        db.expire_all()
        found = {f.cwe: f for f in db.query(Finding).filter(Finding.target_id == target.id)}
        assert sorted(found) == ["CWE-362", "CWE-472", "CWE-837", "CWE-841"]
        assert {f.test_class for f in found.values()} == {"business_flow"}
        assert len(shop.orders) == orders + 7
        proof = client.get(f"/api/findings/{found['CWE-841'].id}/proof").json()["exchanges"]
        assert proof and proof[0]["role"] == "proof"
        # Neither the session nor a form's token is in what was written down.
        written = json.dumps(done) + " ".join(
            f"{f.evidence} {f.description}" for f in found.values()
        )
        for session in shop.sessions.values():
            assert session.get("token", "x" * 9) not in written

        review_changed = {**review, "once": []}
        assert client.put(f"/api/flows/{flow['id']}/review", json=review_changed).status_code == 200
        assert client.post(f"/api/scans/{stale['id']}/approve", json={}).status_code == 200
        gone = _wait(client, stale["id"], 60)
        assert gone["status"] == "failed" and "plan the scan again" in json.dumps(gone)
        assert len(shop.orders) == orders + 7  # nothing more was sent

        # Removed with its target's say-so, and on record.
        assert client.delete(f"/api/flows/{flow['id']}").status_code == 204
        assert db.query(TargetFlow).count() == 0
