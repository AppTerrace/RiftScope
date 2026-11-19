"""The GraphQL check (app/scanning/graphql_check.py), against a scripted
endpoint: what it asks, how, and what it leaves alone."""

import json
import re
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

from app.enums import ScanIntensity, ScanProfile, Severity, TestClass
from app.scanning import graphql_check as gql
from app.scanning import wordlists
from app.scanning.checks import GRAPHQL_PATHS, CheckContext, run_check
from app.scanning.planner import build_plan, estimate_requests
from app.scanning.policy import EgressContext
from app.scanning.transport import RateLimiter, ScopedHttpClient

from .test_scan_checks import HOST, NOW

BASE = f"https://{HOST}/"


def _ref(name: str, kind: str = "SCALAR", *, required: bool = False, many: bool = False) -> dict:
    ref: dict = {"kind": kind, "name": name, "ofType": None}
    if many:
        ref = {"kind": "LIST", "name": None, "ofType": ref}
    if required:
        ref = {"kind": "NON_NULL", "name": None, "ofType": ref}
    return ref


def _field(field_name: str, returns: dict, /, **args: dict) -> dict:
    return {
        "name": field_name,
        "type": returns,
        "args": [{"name": arg, "type": ref} for arg, ref in args.items()],
    }


SCHEMA = {
    "queryType": {"name": "Query"},
    "mutationType": {"name": "Mutation"},
    "types": [
        {
            "name": "Query",
            "kind": "OBJECT",
            "fields": [
                _field("user", _ref("User", "OBJECT"), name=_ref("String", required=True)),
                _field(
                    "search",
                    _ref("Item", "OBJECT", many=True),
                    term=_ref("String"),
                    limit=_ref("Int"),
                ),
                _field("item", _ref("Item", "OBJECT"), id=_ref("ID", required=True)),
                _field(
                    "status",
                    _ref("String"),
                    kind=_ref("Kind", "ENUM", required=True),
                    q=_ref("String"),
                ),
                # Not asked: a required argument that cannot be written here,
                # a field named for what it does, a field that takes nothing.
                _field(
                    "byFilter",
                    _ref("Item", "OBJECT"),
                    filter=_ref("FilterInput", "INPUT_OBJECT", required=True),
                    note=_ref("String"),
                ),
                _field("deleteDraft", _ref("Boolean"), id=_ref("ID", required=True)),
                _field("version", _ref("String")),
            ],
        },
        {
            "name": "Mutation",
            "kind": "OBJECT",
            "fields": [_field("createUser", _ref("User", "OBJECT"))],
        },
        {"name": "Kind", "kind": "ENUM", "enumValues": [{"name": "OPEN"}, {"name": "CLOSED"}]},
        {"name": "User", "kind": "OBJECT", "fields": []},
    ],
}
SQL_ERROR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL"


class Endpoint:
    """A GraphQL endpoint at /api/graphql. ``by`` is what it takes: "GET"
    (and POST), or "POST" alone."""

    def __init__(self, by: str = "GET", *, introspection: bool = True, batching: bool = True):
        self.by = by
        self.introspection = introspection
        self.batching = batching
        self.asked: list[tuple[str, str]] = []  # (method, query)

    def _answer(self, query: str) -> dict:
        if "__schema" in query:
            if not self.introspection:
                return {"errors": [{"message": "introspection is disabled"}]}
            return {"data": {"__schema": SCHEMA}}
        if query.replace(" ", "") == "{__typename}":
            return {"data": {"__typename": "Query"}}
        found = re.match(r"\{ (\w+)\((.*)\)", query)
        name, args = (found.group(1), found.group(2)) if found else ("", "")
        if name == "user" and "'" in args:
            return {"data": None, "errors": [{"message": SQL_ERROR + " near ''rs'\"''"}]}
        if name == "search" and "'" in args:
            trace = ["at Resolver.search (/app/src/resolvers/search.js:42:17)"]
            return {
                "data": None,
                "errors": [{"message": "boom", "extensions": {"stacktrace": trace}}],
            }
        return {"data": {name: None}}

    def __call__(self, method, url, timeout, headers=None, body=None):
        json_type = {"Content-Type": "application/json"}
        if urlsplit(url).path != "/api/graphql":
            return 404, {"Content-Type": "text/html"}, "<html>not found</html>"
        if method == "GET":
            query = parse_qs(urlsplit(url).query).get("query", [""])[0]
            self.asked.append(("GET", query))
            if self.by == "POST":
                return 405, {"Allow": "POST", **json_type}, '{"errors":[{"message":"POST only"}]}'
            return 200, json_type, json.dumps(self._answer(query))
        sent = json.loads(body or b"{}")
        if isinstance(sent, list):
            self.asked.append(("POST", "[batch]"))
            if not self.batching:
                return 400, json_type, '{"errors":[{"message":"batching is not supported"}]}'
            return 200, json_type, json.dumps([self._answer(q["query"]) for q in sent])
        self.asked.append(("POST", sent.get("query", "")))
        return 200, json_type, json.dumps(self._answer(sent.get("query", "")))


def _run(endpoint: Endpoint, *, destructive: bool = False, **ctx):
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            window_start=NOW - timedelta(hours=1),
            window_end=NOW + timedelta(hours=1),
            allow_destructive=destructive,
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["93.184.216.34"],
        sender=endpoint,
        now=lambda: NOW,
    )
    context = CheckContext(**ctx)
    return run_check(TestClass.GRAPHQL, client, BASE, context), client, context


def _fields_asked(endpoint: Endpoint) -> set[str]:
    return {m.group(1) for _how, q in endpoint.asked if (m := re.match(r"\{ (\w+)\(", q))}


def test_fields_are_asked_with_a_quote_and_the_answers_read() -> None:
    endpoint = Endpoint()
    found, client, ctx = _run(endpoint)
    by_param = {f.param: f for f in found}
    assert set(by_param) == {"user.name", "errors"}
    sql = by_param["user.name"]
    assert (sql.cwe, sql.severity, sql.endpoint) == ("CWE-89", Severity.HIGH, "/api/graphql")
    assert "MySQL" in sql.description and SQL_ERROR in sql.evidence
    assert sql.test_class == "graphql"
    trace = by_param["errors"]
    assert trace.cwe == "CWE-209" and "search.js:42" in trace.evidence

    # Every field that can be asked was; nothing else was.
    assert _fields_asked(endpoint) == {"user", "search", "item", "status"}
    sent = " ".join(q for _how, q in endpoint.asked)
    assert "createUser" not in sent and "deleteDraft" not in sent and "byFilter" not in sent
    # A required argument is filled in as its type is written: an enum's first value.
    assert any("status(kind: OPEN, q: " in q for _how, q in endpoint.asked)
    # By GET, all of it; and by GET the schema is the API-exposure check's to report.
    assert {how for how, _q in endpoint.asked} == {"GET"}
    assert "introspection" not in by_param and ctx.gaps == []
    assert client.request_count <= gql.request_bound(len(GRAPHQL_PATHS))


def test_an_endpoint_that_takes_only_post_is_left_alone_without_the_authorization() -> None:
    endpoint = Endpoint(by="POST")
    found, _client, ctx = _run(endpoint)
    assert found == []
    assert not any(how == "POST" for how, _q in endpoint.asked)
    assert any("answers POST only" in g and "/api/graphql" in g for g in ctx.gaps)


def test_with_the_authorization_it_is_asked_by_post_and_about_batching() -> None:
    endpoint = Endpoint(by="POST")
    found, client, _ctx = _run(endpoint, destructive=True)
    by_param = {f.param: f for f in found}
    assert set(by_param) == {"introspection", "user.name", "errors", "batching"}
    assert by_param["introspection"].cwe == "CWE-200"
    batching = by_param["batching"]
    assert batching.severity == Severity.LOW and "1 mutation(s)" in batching.description
    # Queries only, even so.
    assert "createUser" not in " ".join(q for _how, q in endpoint.asked)
    assert client.request_count <= gql.request_bound(len(GRAPHQL_PATHS))

    quiet = Endpoint(by="POST", batching=False)
    assert "batching" not in {f.param for f in _run(quiet, destructive=True)[0]}


def test_an_endpoint_that_keeps_its_schema_is_not_guessed_at() -> None:
    endpoint = Endpoint(introspection=False)
    found, _client, ctx = _run(endpoint)
    assert found == [] and _fields_asked(endpoint) == set()
    assert any("introspection is off" in g for g in ctx.gaps)


def test_a_site_without_graphql_costs_the_usual_paths_and_no_more() -> None:
    def nothing(method, url, timeout, headers=None, body=None):
        return 404, {"Content-Type": "text/html"}, "<html>not found</html>"

    found, client, ctx = _run(nothing)
    assert found == [] and ctx.gaps == [] and client.request_count == len(GRAPHQL_PATHS)


def test_a_retest_asks_about_the_finding_s_own_argument() -> None:
    endpoint = Endpoint()
    found, _client, _ctx = _run(endpoint, found_params=("user.name",), page_params=False)
    assert [f.param for f in found] == ["user.name"]
    assert _fields_asked(endpoint) == {"user"}


def test_what_can_be_written_decides_what_is_asked() -> None:
    fields, mutations = gql.fields_of(SCHEMA)
    assert [f.name for f in fields] == ["user", "search", "item", "status"]
    assert mutations == 1
    status = fields[-1]
    assert status.query(q="x'") == '{ status(kind: OPEN, q: "x\'") }'
    assert fields[0].query() == '{ user(name: "rs") { __typename } }'
    assert gql.fields_of({"types": "not a list"}) == ([], 0) and gql.fields_of(None) == ([], 0)


def test_the_plan_says_what_the_check_does(make_target) -> None:
    t = make_target(ready=True)
    plan = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t)
    assert TestClass.GRAPHQL in plan.test_classes
    assert any(n.startswith("GraphQL:") and "never a mutation" in n for n in plan.notes)
    assert any("by GET only" in n for n in plan.notes)
    passive = build_plan(ScanProfile.FULL, ScanIntensity.PASSIVE, t)
    assert TestClass.GRAPHQL not in passive.test_classes
    assert estimate_requests([TestClass.GRAPHQL], wordlists.DEFAULTS, urls=5) == (
        gql.request_bound(len(GRAPHQL_PATHS))
    )
