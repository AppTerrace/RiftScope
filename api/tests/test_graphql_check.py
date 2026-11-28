"""The GraphQL check (app/scanning/graphql_check.py), against a scripted
endpoint: what it asks, how, and what it leaves alone."""

import json
import re
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import pytest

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


# What a server hands a browser that asks its console's address for a page.
GRAPHIQL_PAGE = """<!-- The request to this GraphQL server provided the header "Accept:
text/html" and as a result has been presented GraphiQL. --><!DOCTYPE html><html><head>
<title>GraphiQL</title><script src="//cdn.jsdelivr.net/npm/graphiql@0.11/graphiql.min.js">
</script></head><body><div id="graphiql">Loading...</div></body></html>"""


class Endpoint:
    """A GraphQL endpoint at /api/graphql. ``by`` is what it takes: "GET"
    (and POST), or "POST" alone."""

    def __init__(
        self,
        by: str = "GET",
        *,
        introspection: bool = True,
        batching: bool = True,
        modern: bool = False,
        fields_by: str = "",
        console: str = "",
    ):
        # ``console``: the address a console for trying queries is served at
        # ("" = nowhere), to whoever asks for a page.
        self.console = console
        # ``fields_by="POST"``: the endpoint answers a GET, and its fields run
        # for a POST only — a resolver that reads the request's JSON body.
        self.fields_by = fields_by
        # ``modern``: the wording of graphql-js 17 and graphql-core 3.3
        # (single quotes, an argument written as 'Query.user(name:)').
        self.modern = modern
        self.by = by
        self.introspection = introspection
        self.batching = batching
        self.asked: list[tuple[str, str]] = []  # (method, query)
        self.page_headers: list[dict] = []  # of each request for a page

    # What the endpoint has when it keeps its schema: as graphql-js would
    # validate a query against it. (argument -> type), and whether the field
    # returns an object.
    HIDDEN = {
        "user": ({"name": "String!"}, True),
        "search": ({"term": "String", "limit": "Int"}, True),
        "lookup": ({"code": "ID!"}, True),
        "version": ({}, False),
        "deleteDraft": ({"id": "ID!"}, False),
    }

    def _validate(self, query: str) -> list[dict] | None:
        """The validation errors of ``query``, the way graphql-js words them;
        None for a query this does not take apart (it is run)."""
        errors: list[dict] = []
        bare = re.fullmatch(r"\{ ((?:\w+ ?)+) \}", query)
        if bare:
            for name in bare.group(1).split():
                if name not in self.HIDDEN:
                    hint = ' Did you mean "lookup" or "search"?' if name == "item" else ""
                    errors.append(
                        {"message": f'Cannot query field "{name}" on type "Query".{hint}'}
                    )
                    continue
                args, is_object = self.HIDDEN[name]
                for arg, kind in args.items():
                    if kind.endswith("!") and self.modern:
                        errors.append(
                            {
                                "message": f'Argument "Query.{name}({arg}:)" of type "{kind}" '
                                "is required, but it was not provided."
                            }
                        )
                    elif kind.endswith("!"):
                        errors.append(
                            {
                                "message": f'Field "{name}" argument "{arg}" of type "{kind}" '
                                "is required, but it was not provided."
                            }
                        )
                if is_object:
                    errors.append(
                        {
                            "message": f'Field "{name}" of type "Thing" must have a selection '
                            f'of subfields. Did you mean "{name} {{ ... }}"?'
                        }
                    )
            return errors
        if "\n" not in query:
            return None
        lines = query.split("\n")
        name = re.match(r"\{ (\w+)\(", lines[0]).group(1)
        args, _is_object = self.HIDDEN[name]
        for number, line in enumerate(lines[1:-1], start=2):
            arg, value = line.rstrip(",").split(": ", 1)
            where = [{"line": number, "column": 1}]
            if arg not in args:
                errors.append(
                    {
                        "message": f'Unknown argument "{arg}" on field "Query.{name}".',
                        "locations": where,
                    }
                )
            elif args[arg].strip("!") == "Int" and value.startswith('"'):
                errors.append(
                    {
                        "message": f"Int cannot represent non-integer value: {value}",
                        "locations": where,
                    }
                )
        return errors

    def _answer(self, query: str) -> dict:
        if "__schema" in query:
            if not self.introspection:
                return {"errors": [{"message": "introspection is disabled"}]}
            return {"data": {"__schema": SCHEMA}}
        if query.replace(" ", "") == "{__typename}":
            return {"data": {"__typename": "Query"}}
        if not self.introspection:
            errors = self._validate(query)
            if errors and self.modern:
                for error in errors:
                    if "cannot represent" not in error["message"]:
                        error["message"] = error["message"].replace('"', "'")
            if errors:
                return {"errors": errors}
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
        wants_a_page = "text/html" in (headers or {}).get("Accept", "")
        if method == "GET" and wants_a_page:
            self.asked.append(("PAGE", urlsplit(url).path))
            self.page_headers.append(dict(headers or {}))
            if self.console and urlsplit(url).path == self.console:
                return 200, {"Content-Type": "text/html; charset=utf-8"}, GRAPHIQL_PAGE
            if urlsplit(url).path == "/api/graphql":
                return 400, json_type, '{"errors":[{"message":"Must provide query string."}]}'
        if urlsplit(url).path != "/api/graphql":
            return 404, {"Content-Type": "text/html"}, "<html>not found</html>"
        if method == "GET":
            query = parse_qs(urlsplit(url).query).get("query", [""])[0]
            self.asked.append(("GET", query))
            if self.by == "POST":
                return 405, {"Allow": "POST", **json_type}, '{"errors":[{"message":"POST only"}]}'
            field = re.match(r"\{ (\w+)[ (]", query)
            special = "__schema" in query or query.replace(" ", "") == "{__typename}"
            if self.fields_by == "POST" and field and not special:
                refused = {
                    "errors": [{"message": "400 Bad Request"}],
                    "data": {field.group(1): None},
                }
                return 200, json_type, json.dumps(refused)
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
    # (…and its addresses for a console, asked for as pages: GETs as well.)
    assert {how for how, _q in endpoint.asked} == {"GET", "PAGE"}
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


def test_fields_that_run_for_a_post_only_are_said_to_be_untested_or_asked_by_post() -> None:
    """An endpoint that answers a GET and runs its fields for a POST alone."""
    endpoint = Endpoint(fields_by="POST")
    found, _client, ctx = _run(endpoint)
    # Without the authorization nothing is found there — and the run says so:
    # an error to every ordinary query is not a clean result.
    assert found == []
    # (…and its addresses for a console, asked for as pages: GETs as well.)
    assert {how for how, _q in endpoint.asked} == {"GET", "PAGE"}
    (gap,) = ctx.gaps
    assert "answer an error to an ordinary query sent by GET (4 of 4 asked)" in gap
    assert "/api/graphql" in gap and "were not tested" in gap

    # With it, the fields are asked as the application's pages ask them.
    endpoint = Endpoint(fields_by="POST")
    found, client, ctx = _run(endpoint, destructive=True)
    assert {f.param for f in found} == {"introspection", "user.name", "errors", "batching"}
    assert ctx.gaps == []
    assert {"user", "search", "item", "status"} == {
        m.group(1)
        for how, q in endpoint.asked
        if how == "POST" and (m := re.match(r"\{ (\w+)\(", q))
    }
    assert client.request_count <= gql.request_bound(len(GRAPHQL_PATHS))

    # The sound twin: fields that answer a GET are tested by GET, with no gap.
    found, _client, ctx = _run(Endpoint())
    assert {f.param for f in found} == {"user.name", "errors"} and ctx.gaps == []


def test_a_console_served_to_anyone_is_found_and_one_that_is_not_served_is_not() -> None:
    endpoint = Endpoint(console="/graphiql")
    found, client, ctx = _run(endpoint)
    console = next(f for f in found if f.param == "graphql-console")
    assert console.title == "GraphQL console is served to anyone: /graphiql (GraphiQL)"
    assert (console.cwe, console.severity, console.endpoint) == (
        "CWE-489",
        Severity.LOW,
        "/graphiql",
    )
    assert "Accept: text/html and no session" in console.evidence
    # The endpoint itself and the usual addresses, each asked for once as a page.
    pages = [where for how, where in endpoint.asked if how == "PAGE"]
    assert pages == ["/api/graphql", *gql.CONSOLE_PATHS]
    assert client.request_count <= gql.request_bound(len(GRAPHQL_PATHS))
    # What the run found is left for its record: where, and how it asked.
    assert (ctx.graphql["path"], ctx.graphql["asked_by"]) == ("/api/graphql", "GET")

    # The same console at the endpoint's own address, as many servers have it.
    at_endpoint = Endpoint(console="/api/graphql")
    found, _client, _ctx = _run(at_endpoint)
    assert [f.endpoint for f in found if f.param == "graphql-console"] == ["/api/graphql"]

    # The sound twin: an endpoint with no console answers each address with
    # what it has there, and nothing is filed.
    quiet = Endpoint()
    found, _client, _ctx = _run(quiet)
    assert not [f for f in found if f.param == "graphql-console"]
    # A page that only mentions the word is not the console.
    assert not any(p.search("<p>We use GraphiQL in development.</p>") for _n, p in gql._CONSOLES)
    # A site with no GraphQL is asked for no console.
    assert not [where for how, where in _no_graphql() if how == "PAGE"]


def test_a_console_is_asked_for_without_the_scans_session() -> None:
    from app.enums import TargetAuthKind
    from app.scanning.auth import AuthSession, AuthSpec

    endpoint = Endpoint(console="/graphiql")
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            window_start=NOW - timedelta(hours=1),
            window_end=NOW + timedelta(hours=1),
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["93.184.216.34"],
        sender=endpoint,
        now=lambda: NOW,
    )
    client.auth = AuthSession(
        AuthSpec(
            kind=TargetAuthKind.HEADER,
            static_headers={"Authorization": "Bearer session-of-the-scan"},
            secrets=("session-of-the-scan",),
        ),
        BASE,
    )
    found = run_check(TestClass.GRAPHQL, client, BASE, CheckContext())
    assert [f.param for f in found if f.param == "graphql-console"] == ["graphql-console"]
    assert endpoint.page_headers and not any(
        "authorization" in {k.lower() for k in h} for h in endpoint.page_headers
    )


def test_the_run_records_how_the_fields_were_asked() -> None:
    _found, _client, ctx = _run(Endpoint(), destructive=True)
    assert (ctx.graphql["path"], ctx.graphql["asked_by"]) == ("/api/graphql", "POST")
    # Found, and not asked: an endpoint that takes only POST, without the keys.
    _found, _client, ctx = _run(Endpoint(by="POST"))
    assert (ctx.graphql["path"], ctx.graphql["asked_by"]) == ("/api/graphql", "")
    _found, _client, ctx = _run(Endpoint(by="POST"), destructive=True)
    assert (ctx.graphql["path"], ctx.graphql["asked_by"]) == ("/api/graphql", "POST")
    # …and which mutations of the schema a later plan could list: none of
    # this one's (it has a deletion, which is never sent).
    assert ctx.graphql["mutations"] == [] and ctx.graphql["mutations_left"]["by_name"] == 1


def _no_graphql() -> list[tuple[str, str]]:
    asked: list[tuple[str, str]] = []

    def sender(method, url, timeout, headers=None, body=None):
        asked.append(("PAGE" if "text/html" in (headers or {}).get("Accept", "") else method, url))
        return 404, {"Content-Type": "text/html"}, "<html>not found</html>"

    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            window_start=NOW - timedelta(hours=1),
            window_end=NOW + timedelta(hours=1),
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["93.184.216.34"],
        sender=sender,
        now=lambda: NOW,
    )
    run_check(TestClass.GRAPHQL, client, BASE, CheckContext())
    return asked


@pytest.mark.parametrize("modern", [False, True])
def test_an_endpoint_that_keeps_its_schema_is_read_from_its_errors(modern: bool) -> None:
    endpoint = Endpoint(introspection=False, modern=modern)
    found, client, ctx = _run(endpoint)
    by_param = {f.param: f for f in found}
    # The fields its errors gave away were asked like any other…
    assert set(by_param) == {"field-names", "user.name", "errors"}
    assert by_param["user.name"].cwe == "CWE-89"
    # …and that the errors give them away is a finding of its own.
    names = by_param["field-names"]
    assert names.cwe == "CWE-200" and names.severity == Severity.LOW
    # "lookup" is on no list of likely names: the endpoint suggested it.
    assert "these exist: lookup, search, user" in names.evidence
    assert _fields_asked(endpoint) >= {"user", "search", "lookup"}
    probed = {
        m.group(1) for _h, q in endpoint.asked if "rs'" in q and (m := re.match(r"\{ (\w+)\(", q))
    }
    assert probed == {"user", "search", "lookup"}
    # An argument the endpoint refused, or of another type, is not probed.
    assert not any("rs'" in q and ("limit:" in q or "email:" in q) for _h, q in endpoint.asked)
    assert "deleteDraft" not in " ".join(q for _h, q in endpoint.asked if "(" in q)
    assert ctx.gaps == []
    assert client.request_count <= gql.request_bound(len(GRAPHQL_PATHS))


def test_errors_that_name_no_field_are_not_read_into() -> None:
    class Silent(Endpoint):
        def _validate(self, query: str):
            # Another server's wording, or none: nothing says which name exists.
            return [{"message": "Validation failed."}]

    endpoint = Silent(introspection=False)
    found, _client, ctx = _run(endpoint)
    assert found == [] and _fields_asked(endpoint) == set()
    assert any("its errors do not say which fields exist" in g for g in ctx.gaps)

    class Lenient(Endpoint):
        def _validate(self, query: str):
            return None  # answers anything, with nothing

    found, _client, ctx = _run(Lenient(introspection=False))
    assert found == []
    assert any("none of the common field names" in g for g in ctx.gaps)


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
    assert fields[1].query() == "{ search { __typename } }"  # no argument, no brackets
    assert gql.fields_of({"types": "not a list"}) == ([], 0) and gql.fields_of(None) == ([], 0)


def test_the_plan_says_what_the_check_does(make_target) -> None:
    t = make_target(ready=True)
    plan = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t)
    assert TestClass.GRAPHQL in plan.test_classes
    assert any(n.startswith("GraphQL:") and "never a mutation" in n for n in plan.notes)
    assert any("by GET only" in n for n in plan.notes)
    assert any(
        "query-console addresses" in n and "without the scan's session" in n for n in plan.notes
    )
    passive = build_plan(ScanProfile.FULL, ScanIntensity.PASSIVE, t)
    assert TestClass.GRAPHQL not in passive.test_classes
    assert estimate_requests([TestClass.GRAPHQL], wordlists.DEFAULTS, urls=5) == (
        gql.request_bound(len(GRAPHQL_PATHS))
    )


# ── A schema kept with the target as a file ──────────────────────────────────

SDL = """
type Query {
  user(name: String!): User
  search(term: String, limit: Int): [Item]
  item(id: ID!): Item
  status(kind: Kind!, q: String): String
  byFilter(filter: FilterInput!, note: String): Item
  deleteDraft(id: ID!): Boolean
  version: String
}
type Mutation {
  createUser: User
  createNote(title: String!): Note
  createComment(text: String!): Note
}
enum Kind { OPEN CLOSED }
input FilterInput { a: String }
type User { id: ID }
type Item { id: ID }
type Note { id: ID title: String }
"""


class _KeepsItsSchema(Endpoint):
    """Introspection off, and errors that give nothing away: without a
    schema from somewhere else there is nothing to ask it."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, introspection=False, **kwargs)

    def _validate(self, query: str):
        return None


def _kept_schema() -> dict:
    from app.specs import graphql_sdl

    return graphql_sdl.parse(SDL)


def test_a_schema_file_stands_in_where_the_endpoint_gives_none() -> None:
    from app.scanning import graphql_mutations

    # Without one: nothing to work from, and the run says so.
    bare = _KeepsItsSchema()
    found, _client, ctx = _run(bare)
    assert found == [] and _fields_asked(bare) == set()
    assert any("no field was asked" in g for g in ctx.gaps)

    endpoint = _KeepsItsSchema()
    found, client, ctx = _run(endpoint, graphql_schema=_kept_schema())
    by_param = {f.param: f for f in found}
    # The fields of the file were asked like an endpoint's own…
    assert set(by_param) == {"user.name", "errors"}
    assert by_param["user.name"].cwe == "CWE-89" and by_param["user.name"].test_class == "graphql"
    assert _fields_asked(endpoint) == {"user", "search", "item", "status"}
    # …by the same rules: no mutation, no field named for what it does, none
    # that needs an argument this cannot write.
    sent = " ".join(q for _how, q in endpoint.asked)
    assert "createUser" not in sent and "createNote" not in sent
    assert "deleteDraft" not in sent and "byFilter" not in sent
    # No more is sent than a run without a file may send.
    assert client.request_count <= gql.request_bound(len(GRAPHQL_PATHS))
    # It says where the schema came from, and that it may be out of date.
    assert ctx.graphql["schema_from"] == "file" and ctx.gaps == []
    assert any("schema file kept with the target" in note for note in ctx.limits)
    # Introspection is off here: nothing says it is on.
    assert "introspection" not in by_param
    # The mutations a later plan could list were noted — names, nothing sent.
    noted = {(c["test"], c["mutation"]) for c in ctx.graphql[graphql_mutations.KEPT_UNDER]}
    assert ("stored_markup", "createNote") in noted and not any(
        m == "createUser" for _t, m in noted
    )


def test_a_sound_endpoint_asked_from_a_schema_file_gets_no_finding() -> None:
    class Sound(_KeepsItsSchema):
        def _answer(self, query: str) -> dict:
            if "__schema" in query:
                return {"errors": [{"message": "introspection is disabled"}]}
            if query.replace(" ", "") == "{__typename}":
                return {"data": {"__typename": "Query"}}
            found = re.match(r"\{ (\w+)\(", query)
            if not found:
                # A list of names, or a field asked without an argument: an
                # error that says nothing of which names exist.
                return {"errors": [{"message": "Validation failed."}]}
            return {"data": {found.group(1): None}}

    endpoint = Sound()
    found, _client, ctx = _run(endpoint, graphql_schema=_kept_schema())
    assert found == [] and ctx.gaps == []
    assert _fields_asked(endpoint) == {"user", "search", "item", "status"}


def test_an_endpoint_that_gives_its_schema_is_asked_from_its_own_not_the_file_s() -> None:
    from app.specs import graphql_sdl

    other = graphql_sdl.parse("type Query { hidden(q: String): String }")
    endpoint = Endpoint()
    _found, _client, ctx = _run(endpoint, graphql_schema=other)
    assert _fields_asked(endpoint) == {"user", "search", "item", "status"}
    assert "hidden" not in " ".join(q for _how, q in endpoint.asked)
    assert "schema_from" not in ctx.graphql and ctx.limits == []


def test_errors_that_give_names_away_are_still_reported_beside_a_schema_file() -> None:
    endpoint = Endpoint(introspection=False)
    found, client, _ctx = _run(endpoint, graphql_schema=_kept_schema())
    by_param = {f.param: f for f in found}
    assert {"field-names", "user.name"} <= set(by_param)
    # One request for the names, and none per field to learn its arguments:
    # the file says what they are.
    assert not any("\n" in q for _how, q in endpoint.asked)
    assert client.request_count <= gql.request_bound(len(GRAPHQL_PATHS))


def test_a_listed_mutation_is_sent_as_the_schema_file_has_it_and_only_that_one() -> None:
    from app.scanning import graphql_mutations

    listed = {
        "mutations": [
            {"test": "stored_markup", "mutation": "createNote", "arguments": ["title"]},
            # Listed, and not what the rules would choose: never sent.
            {"test": "stored_markup", "mutation": "createUser", "arguments": ["name"]},
            {"test": "stored_markup", "mutation": "dropEverything", "arguments": ["x"]},
        ],
        "pages": [],
    }

    def mutations_sent(endpoint: Endpoint) -> list[str]:
        return [q for how, q in endpoint.asked if how == "POST" and q.startswith("mutation")]

    # Both keys, and a schema file: the listed mutation is sent, by name, once.
    endpoint = _KeepsItsSchema(by="POST")
    _found, _client, ctx = _run(
        endpoint, destructive=True, graphql_schema=_kept_schema(), graphql_listed=listed
    )
    sent = mutations_sent(endpoint)
    assert len(sent) == 1 and sent[0].startswith("mutation { createNote(title: ")
    # What the plan did not list is not sent, though the file has it.
    assert not any("createComment" in q or "createUser" in q for q in sent)
    assert ctx.graphql[graphql_mutations.SENT_UNDER] == ["stored_markup createNote.title"]
    assert any("dropEverything" in note or "createUser" in note for note in ctx.limits)

    # Without the destructive authorization nothing of it leaves, file or not.
    quiet = _KeepsItsSchema(by="POST")
    _run(quiet, graphql_schema=_kept_schema(), graphql_listed=listed)
    assert mutations_sent(quiet) == []

    # Without a schema from anywhere a mutation is never written from a guess.
    blind = _KeepsItsSchema(by="POST")
    _found, _client, ctx = _run(blind, destructive=True, graphql_listed=listed)
    assert mutations_sent(blind) == []

    # A plan that lists nothing sends nothing, whatever the file holds.
    unlisted = _KeepsItsSchema(by="POST")
    _run(unlisted, destructive=True, graphql_schema=_kept_schema())
    assert mutations_sent(unlisted) == []
