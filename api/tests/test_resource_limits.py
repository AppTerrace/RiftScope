"""Resource limits, measured and never loaded
(app/scanning/resource_limits.py): a list's page size, and a GraphQL
endpoint's limits on depth and on aliases — each against an application that
sets no limit and a twin that does."""

from __future__ import annotations

import json
import re
from urllib.parse import parse_qs, urlsplit

from app.enums import Confidence, Severity, TestClass
from app.scanning import graphql_check, place_probes, places, resource_limits, tactics
from app.scanning.checks import CheckContext, run_check
from tests.body_target import Target, serving
from tests.test_attacks import _client

from .test_scan_checks import HOST
from .test_scan_checks import _client as _scripted

FAMILY = TestClass.INJECTION_PROBES.value


def _limit(target: Target, path: str, name: str = "limit", value: str = "10") -> places.Place:
    return next(
        p
        for p in places.of_address(f"{target.url}{path}?{name}={value}&sort=name")
        if p.name == name
    )


def _asked(target: Target, path: str, **more) -> tuple[list, list[str]]:
    # A scan without both keys: these are GETs, and nothing else is sent.
    run = tactics.Run(_client(allow_destructive=False), CheckContext())
    place = _limit(target, path, **more)
    page_size = tactics.REGISTRY["limit.page_size"]
    assert page_size.allowed(run, place) == ""
    found = page_size.run(run, place).findings
    sent = [url for method, url in target.requests if method == "GET" and "/api/" in url]
    return found, sent


# ── a list's page size ───────────────────────────────────────────────────────


def test_the_tactic_is_for_a_parameter_that_sets_a_pages_size() -> None:
    page_size = tactics.REGISTRY["limit.page_size"]
    assert page_size.tier == tactics.READ_ONLY and page_size.requests_per_place == 3
    for name in ("limit", "per_page", "perPage", "size", "page_size", "pageSize", "count", "top"):
        assert page_size.fits(places.of_address(f"https://{HOST}/items?{name}=10")[0]), name
    for name in ("q", "page", "offset", "sort", "limits"):
        assert not page_size.fits(places.of_address(f"https://{HOST}/items?{name}=10")[0]), name
    # Never a body's field, whatever it is called: sending one changes something.
    body = places.of_json("POST", f"https://{HOST}/items", {"limit": 10})[0]
    assert not page_size.fits(body)


def test_a_list_that_serves_what_it_is_asked_for_has_no_ceiling() -> None:
    with serving() as target:
        found, sent = _asked(target, "/api/items")
        assert [(f.severity, f.confidence, f.param) for f in found] == [
            (Severity.MEDIUM, Confidence.HIGH, "limit")
        ]
        f = found[0]
        assert f.endpoint == "/api/items" and "10 item(s) a page" in f.description
        assert "limit=100 -> HTTP 200, 100 item(s)" in f.evidence
        # As it is, ten times that, and once with 100,000 — and no more.
        asked = [parse_qs(urlsplit(url).query)["limit"][0] for url in sent]
        assert asked == ["10", "100", "100000"]
        assert all("sort=name" in url for url in sent)  # the others as they were
        assert len(f.proof) == 2 and f.remediation


def test_a_list_with_a_ceiling_of_its_own_is_no_finding() -> None:
    with serving() as target:
        found, sent = _asked(target, "/api/capped")
        assert found == [] and len(sent) == 3  # asked, and held to 50 each time


def test_all_there_is_and_ten_times_the_page_is_a_lead() -> None:
    with serving() as target:
        found, _sent = _asked(target, "/api/few")
        assert [(f.confidence, f.severity) for f in found] == [(Confidence.MEDIUM, Severity.MEDIUM)]
        assert "this is a lead" in found[0].description and "300 items" in found[0].description
        # A handful more than a page is nothing: thirty items where ten are usual.
        assert _asked(target, "/api/handful")[0] == []


def test_what_is_not_a_list_is_not_counted() -> None:
    with serving() as target:
        found, sent = _asked(target, "/api/page", name="size", value="200")
        assert found == [] and len(sent) == 1  # read once: no list in it


def test_the_parameter_is_among_the_places_a_check_is_tried_at_whatever_the_bound() -> None:
    client = _client(allow_destructive=False)
    found = places.Places()
    for i in range(30):
        found.extend(places.of_address(f"http://127.0.0.1:1/p{i}?q=a"))
    found.extend(places.of_address("http://127.0.0.1:1/api/items?limit=10"))
    chosen = place_probes.chosen(found, client, family=FAMILY)
    assert chosen[0].name == "limit"  # the one place the tactic was written for


# ── GraphQL: depth and aliases ───────────────────────────────────────────────


def _ref(name: str, kind: str = "SCALAR", *, many: bool = False, bound: str = "") -> dict:
    """A type reference; ``bound``: the optional whole-number argument a
    list field takes for how many items it returns."""
    ref: dict = {"kind": kind, "name": name, "ofType": None}
    out = {"kind": "LIST", "name": None, "ofType": ref} if many else ref
    if bound:
        number = {"kind": "SCALAR", "name": "Int", "ofType": None}
        out = {**out, "_args": [{"name": "orderBy", "type": _ref("String")},
                                {"name": bound, "type": number}]}  # fmt: skip
    return out


def _object(type_name: str, /, **fields: dict) -> dict:
    listed = []
    for name, ref in fields.items():
        typed = {k: v for k, v in ref.items() if k != "_args"}
        listed.append({"name": name, "type": typed, "args": ref.get("_args", [])})
    return {"name": type_name, "kind": "OBJECT", "fields": listed}


FRIENDS = {
    "queryType": {"name": "Query"},
    "mutationType": None,
    "types": [
        _object("Query", me=_ref("User", "OBJECT"), version=_ref("String")),
        _object(
            "User", name=_ref("String"), friends=_ref("User", "OBJECT", many=True, bound="first")
        ),
    ],
}
POSTS = {
    "queryType": {"name": "Query"},
    "mutationType": None,
    "types": [
        _object("Query", deleteAll=_ref("Post", "OBJECT"), post=_ref("Post", "OBJECT")),
        _object("Post", title=_ref("String"), author=_ref("Author", "OBJECT")),
        _object(
            "Author", name=_ref("String"), posts=_ref("Post", "OBJECT", many=True, bound="limit")
        ),
    ],
}
FLAT = {
    "queryType": {"name": "Query"},
    "mutationType": None,
    "types": [_object("Query", version=_ref("String"), me=_ref("User", "OBJECT")),
              _object("User", name=_ref("String"))],
}  # fmt: skip
# The only way to nest runs through a list that takes no argument for how
# many items it returns: twelve levels of it could be its items to the 12th.
WIDE = {
    "queryType": {"name": "Query"},
    "mutationType": None,
    "types": [
        _object("Query", me=_ref("User", "OBJECT")),
        _object("User", name=_ref("String"), friends=_ref("User", "OBJECT", many=True)),
    ],
}
# …and beside such a list, a field that leads back by one object.
MIXED = {
    "queryType": {"name": "Query"},
    "mutationType": None,
    "types": [
        _object("Query", me=_ref("User", "OBJECT")),
        _object("User", friends=_ref("User", "OBJECT", many=True), manager=_ref("User", "OBJECT")),
    ],
}


class Endpoint:
    """A GraphQL endpoint at /graphql that answers a GET, with the limits it
    is given (0 = none) and data that nests as far as ``data_depth``."""

    def __init__(self, schema: dict, *, max_depth: int = 0, max_aliases: int = 0, data_depth=99):
        self.schema, self.max_depth, self.max_aliases = schema, max_depth, max_aliases
        self.data_depth = data_depth
        self.asked: list[str] = []

    def __call__(self, method: str, url: str, headers: dict):
        parts = urlsplit(url)
        if parts.path != "/graphql":
            return 404, {"Content-Type": "text/html"}, "<h1>Not found</h1>"
        if method != "GET":
            return 405, {}, ""
        query = parse_qs(parts.query).get("query", [""])[0]
        self.asked.append(query)
        return 200, {"Content-Type": "application/json"}, json.dumps(self.answer(query))

    def answer(self, query: str) -> dict:
        if query == "{__typename}":
            return {"data": {"__typename": "Query"}}
        if query.startswith("{__schema"):
            return {"data": {"__schema": self.schema}}
        aliases = re.findall(r"(\w+): __typename", query)
        if aliases:
            if self.max_aliases and len(aliases) > self.max_aliases:
                return {"errors": [{"message": "Too many aliases in one query"}], "data": None}
            return {"data": {alias: "Query" for alias in aliases}}
        bare = re.sub(r"\([^)]*\)", "", query)  # the fields, without their arguments
        names = re.findall(r"[A-Za-z_]\w*", bare)
        depth = bare.count("{") - 2  # below the root field
        if self.max_depth and depth > self.max_depth:
            return {"errors": [{"message": f"Query depth limit of {self.max_depth} exceeded"}]}
        node: object = {"__typename": "User"}
        for level, name in reversed(list(enumerate(names[1:-1]))):
            node = {name: [node]} if level < self.data_depth else {name: []}
        return {"data": {names[0]: node}}


def _graphql(endpoint: Endpoint) -> list:
    found = run_check(TestClass.GRAPHQL, _scripted(endpoint), f"https://{HOST}/")
    return [f for f in found if f.cwe == "CWE-770"]


def test_the_queries_that_measure() -> None:
    assert resource_limits.nesting(FRIENDS) == ("me", ("friends",), ("", "first"), "")
    # Two fields that return each other's type — and never along a field
    # named for what asking for it does.
    posts = resource_limits.nesting(POSTS, graphql_check._ACTS)
    assert posts == ("post", ("author", "posts"), ("", "", "limit"), "")
    assert resource_limits.nesting(FLAT) is None
    assert posts is not None
    deep = resource_limits.depth_query(posts)
    assert deep.count("{") == 2 + resource_limits.DEPTH and deep.count("{") == deep.count("}")
    assert deep.startswith("{ post { author { posts(limit: 1) { author {")
    # Each level costs the server one object: every list is asked for one item.
    assert deep.count("posts(limit: 1)") == resource_limits.DEPTH // 2 and "__typename" in deep
    assert resource_limits.shallow_query(posts) == "{ post { __typename } }"
    # A list that cannot be asked for fewer items is named, and not nested
    # along where another way leads back by one object.
    assert resource_limits.nesting(WIDE) == ("me", ("friends",), ("", ""), "friends")
    assert resource_limits.nesting(MIXED) == ("me", ("manager",), ("", ""), "")
    wide = resource_limits.alias_query()
    assert wide.count("__typename") == resource_limits.ALIASES == 100
    assert graphql_check.only_queries(json.dumps({"query": deep}))
    assert graphql_check.only_queries(json.dumps({"query": wide}))


def test_an_endpoint_without_limits_answers_both_in_full() -> None:
    endpoint = Endpoint(FRIENDS)
    found = {f.param: f for f in _graphql(endpoint)}
    assert set(found) == {"depth", "aliases"}
    assert found["depth"].severity == Severity.MEDIUM
    assert found["depth"].confidence == Confidence.HIGH
    assert "goes 12 level(s) deep" in found["depth"].evidence
    assert found["aliases"].severity == Severity.LOW and found["aliases"].remediation
    # A shallow query, the deep one, the aliases: each once.
    measured = [
        q for q in endpoint.asked if "friends" in q or "a0:" in q or q == "{ me { __typename } }"
    ]
    assert len(measured) == resource_limits.GRAPHQL_REQUESTS == 3
    # The deep one asked the list for one item at each of its twelve levels.
    [deep] = [q for q in endpoint.asked if "friends" in q]
    assert deep.count("friends(first: 1)") == resource_limits.DEPTH


def test_an_endpoint_that_limits_depth_and_aliases_is_no_finding() -> None:
    assert _graphql(Endpoint(FRIENDS, max_depth=8, max_aliases=20)) == []
    # One limit set, the other not: only the other is reported.
    assert [f.param for f in _graphql(Endpoint(FRIENDS, max_depth=8))] == ["aliases"]


def test_a_deep_query_accepted_over_data_that_ends_early_is_a_lead() -> None:
    found = [f for f in _graphql(Endpoint(POSTS, data_depth=3)) if f.param == "depth"]
    assert [f.confidence for f in found] == [Confidence.MEDIUM]
    assert "a lead" in found[0].description


def test_a_schema_with_no_way_to_nest_is_asked_about_aliases_alone() -> None:
    endpoint = Endpoint(FLAT, max_aliases=20)
    assert _graphql(endpoint) == []
    assert not any("me {" in q for q in endpoint.asked)  # no deep query was made up


def test_a_deep_query_along_a_list_that_cannot_be_asked_for_fewer_items_is_not_sent() -> None:
    endpoint = Endpoint(WIDE)
    ctx = CheckContext()
    found = run_check(TestClass.GRAPHQL, _scripted(endpoint), f"https://{HOST}/", ctx)
    # The aliases are asked; nothing is nested along the list.
    assert [f.param for f in found if f.cwe == "CWE-770"] == ["aliases"]
    assert not any("friends" in q for q in endpoint.asked)
    # The run says what was not measured, and why.
    [said] = [x for x in ctx.limits if "was not measured" in x]
    assert "(friends)" in said and f"power of {resource_limits.DEPTH}" in said
    # Where another way leads back by one object, that way is measured.
    mixed = Endpoint(MIXED)
    assert [f.param for f in _graphql(mixed)] == ["depth", "aliases"]
    assert not any("friends" in q for q in mixed.asked)


def test_a_retest_asks_about_the_one_limit_its_finding_names() -> None:
    endpoint = Endpoint(FRIENDS)
    ctx = CheckContext(page_params=False, found_params=("aliases",))
    found = run_check(TestClass.GRAPHQL, _scripted(endpoint), f"https://{HOST}/", ctx)
    assert [f.param for f in found] == ["aliases"]
    assert not any("friends" in q for q in endpoint.asked)


def test_the_estimate_counts_the_three_queries() -> None:
    assert graphql_check.request_bound(4) == 2 * 4 + 1 + 2 + 15 * 4 + 1 + 1 + 6 + 3
