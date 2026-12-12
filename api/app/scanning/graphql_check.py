"""GraphQL: the fields behind an endpoint, asked one by one.

The API-exposure check says whether a GraphQL endpoint gives away its schema.
This one goes on from there: with the schema in hand it asks each field of
the *query* type that takes a string — a search, a lookup by name or id — the
way the reflection check asks a page's parameter: once as intended, once with
a quote in the value. A database's syntax error in the answer that the first
answer did not have means the value is put into the text of a query (possible
SQL injection); a stack trace means the errors give the implementation away.

What it sends, and how:

  - **queries only.** A field of the mutation type is never sent by this
    check itself, and a query field named for what it does (``deleteDraft``)
    is left alone too. (The mutations a plan lists by name are sent by
    app/scanning/graphql_mutations.py, which this check hands the schema: it
    notes which mutations its three tests would send wherever a schema is
    read, and sends them only for a plan that lists them.)
  - **by GET** where the endpoint answers a GET — which the GraphQL-over-HTTP
    convention allows for queries and for nothing else. An endpoint that takes
    only POST is asked by POST when the scan carries the destructive
    authorization (the one thing that lets a scan send a POST at all), and is
    otherwise reported as not looked at;
  - **bounded**: the usual endpoint paths, one schema request, and
    :data:`MAX_FIELDS` fields with :data:`MAX_ARGS` arguments each.

With a POST it also asks once whether the endpoint takes a list of queries in
one request (batching), which lets one request make many attempts.

An endpoint that keeps its schema to itself (introspection off) usually still
says, in its validation errors, which of the fields it was asked for exist,
which arguments they require and of what type — and suggests the names it
thinks were meant. So the check asks for a list of common field names in one
query that cannot run, reads the errors, and does the same once per field
for common argument names (:func:`discover`). The fields found that way are
asked like any other, and that the errors give them away is reported.

Where an endpoint was found, the usual addresses of a console for trying
queries by hand — GraphiQL, GraphQL Playground, Apollo's sandbox, Altair,
Voyager — are asked once each, as a browser asks for a page and without the
scan's session (:func:`consoles`). A console that is served to anyone is a
development tool left on: it documents the API and sends whatever is typed
into it.

That an endpoint's errors suggest the names of its fields is reported only
where it keeps its schema to itself. Where introspection answers, the whole
schema is handed over in one request and the suggestions add nothing to it:
the finding that says so is the one about introspection.

What a run found — the endpoint, and whether its fields were asked by GET or
by POST — is left on the check's context (``ctx.graphql``), for the run's own
record: a pentest offers a round that asks by POST only where an endpoint was
found and no round has yet asked it that way (app/scanning/families.py).

Nothing is read out of a database: a quote is sent, and an error is read.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlsplit

from app.enums import Confidence, Severity
from app.scanning import exchanges, graphql_mutations, impact, reflection, resource_limits
from app.scanning.normalize import RawFinding

if TYPE_CHECKING:
    from app.scanning.checks import CheckContext
    from app.scanning.transport import ScopedHttpClient, ScopedResponse

# Query fields probed in one run, and the string arguments probed of each.
MAX_FIELDS = 15
MAX_ARGS = 2
# How much of a schema is read.
MAX_SCHEMA_BYTES = 2 * 1024 * 1024

_TYPE_REF = "kind name ofType{kind name ofType{kind name ofType{kind name ofType{kind name}}}}"
_SCHEMA_QUERY = (
    "{__schema{queryType{name} mutationType{name} types{name kind enumValues{name} "
    "inputFields{name type{" + _TYPE_REF + "}} "
    "fields{name args{name type{" + _TYPE_REF + "}} type{" + _TYPE_REF + "}}}}}"
)
_PROBE = "rs'\""
_JSON = {"Content-Type": "application/json", "Accept": "application/json"}
# A query field named for what asking for it does is not asked.
_ACTS = re.compile(
    r"^(?:delete|remove|destroy|create|update|set|add|send|reset|cancel|revoke|approve|"
    r"reject|publish|purge|import|execute|run|trigger)(?=[A-Z_]|$)"
)
# Where a console for trying queries is served, beside the endpoint itself
# (which many servers answer with one when a browser asks for a page).
CONSOLE_PATHS: tuple[str, ...] = (
    "/graphiql",
    "/playground",
    "/graphql/playground",
    "/graphql/console",
    "/altair",
    "/voyager",
)
# What each console's own page holds: its title, its script, the call that starts it.
_CONSOLES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern, re.IGNORECASE))
    for name, pattern in (
        (
            "GraphiQL",
            r"<title>\s*GraphiQL\b|graphiql(?:\.min)?\.(?:js|css)|GraphiQL\.createFetcher"
            r"|createElement\(\s*GraphiQL\b",
        ),
        (
            "GraphQL Playground",
            r"<title>\s*GraphQL Playground\b|GraphQLPlayground\.init|graphql-playground-react",
        ),
        ("Apollo Sandbox", r"embeddable-sandbox|new\s+window\.EmbeddedSandbox|EmbeddedSandbox\("),
        (
            "Altair",
            r"<title>\s*Altair\b|altair-graphql|<app-root[^>]*>\s*</app-root>\s*<!--\s*altair",
        ),
        ("GraphQL Voyager", r"GraphQLVoyager\.init|graphql-voyager"),
    )
)
MAX_CONSOLE_BYTES = 256 * 1024
_STACK = re.compile(r'"(?:stacktrace|stackTrace|stack_trace)"\s*:|\bat [\w$.]+\([\w$]+\.\w+:\d+\)')


def request_bound(paths: int) -> int:
    """The most one run sends: each path by GET and by POST; the schema, or
    without one the two lists of names and each field's arguments; each field
    as intended and with each probed argument; the batch; the endpoint and
    the usual addresses of a console, each asked for once as a page; and the
    three queries that measure its limits (a shallow one, a deep one, one
    with many aliases)."""
    return (
        2 * paths
        + 1
        + 2
        + MAX_FIELDS * (2 + MAX_ARGS)
        + 1
        + 1
        + len(CONSOLE_PATHS)
        + resource_limits.GRAPHQL_REQUESTS
    )


def _limits(
    endpoint: _Endpoint, schema: dict, only: set[str], ctx: CheckContext
) -> Iterator[RawFinding]:
    """One query nested deep along fields that lead back to their own type,
    and one that asks one cheap field under many aliases: each a finding
    where it is answered in full, as a shallow query is."""
    path = endpoint.path
    if not only or "depth" in only:
        way = resource_limits.nesting(schema, _ACTS)
        if way is not None and way.wide:
            # Nested along a list that cannot be asked for fewer items, the
            # query would ask for its items to the power of the depth: not
            # sent. A person may try it, with care.
            ctx.limits.append(
                f"how deep a query may nest was not measured at {path}: every way to nest "
                f"one runs through a list that cannot be asked for fewer items ({way.wide}), "
                f"and {resource_limits.DEPTH} levels of it could make the server build that "
                f"list's items to the power of {resource_limits.DEPTH}"
            )
        elif way is not None:
            root, cycle = way.root, way.cycle
            _resp, shallow = endpoint.ask(resource_limits.shallow_query(way))
            if resource_limits.answered(shallow, root):
                resp, deep = endpoint.ask(resource_limits.depth_query(way))
                if resp is not None and resource_limits.answered(deep, root):
                    finding = resource_limits.depth_finding(
                        path,
                        endpoint.how,
                        root,
                        cycle,
                        resource_limits.depth_reached(deep, root, cycle),
                        resp.status,
                    )
                    finding.proof = exchanges.proof(resp, "the deep query, answered")
                    yield finding
    if not only or "aliases" in only:
        resp, data = endpoint.ask(resource_limits.alias_query())
        if resp is not None and resource_limits.aliases_answered(data):
            finding = resource_limits.alias_finding(path, endpoint.how, resp.status)
            finding.proof = exchanges.proof(resp, "every alias, answered")
            yield finding


class _Endpoint:
    """A GraphQL endpoint and how it is asked."""

    def __init__(self, client: ScopedHttpClient, url: str, by_post: bool) -> None:
        self.client = client
        self.url = url
        self.path = urlsplit(url).path
        self.by_post = by_post

    def send(self, payload: Any, max_body: int = 0) -> ScopedResponse | None:
        from app.scanning import checks
        from app.scanning.transport import EgressDenied, RequestFailed

        if not self.by_post:
            query = urlencode({"query": payload["query"]})
            return checks._safe_get(
                self.client,
                f"{self.url}?{query}",
                {"Apollo-Require-Preflight": "true"},
                max_body=max_body,
            )
        try:
            body = json.dumps(payload).encode("utf-8")
            if max_body:
                return self.client.request("POST", self.url, _JSON, body=body, max_body=max_body)
            return self.client.request("POST", self.url, _JSON, body=body)
        except (RequestFailed, EgressDenied):
            return None

    def ask(self, query: str, max_body: int = 0) -> tuple[ScopedResponse | None, Any]:
        resp = self.send({"query": query}, max_body)
        return resp, _json(resp)

    @property
    def how(self) -> str:
        return "POST" if self.by_post else "GET"


def _json(resp: ScopedResponse | None) -> Any:
    if resp is None:
        return None
    try:
        return json.loads(resp.text or "")
    except ValueError:
        return None


def _answers_graphql(data: Any) -> bool:
    return (
        isinstance(data, dict)
        and isinstance(data.get("data"), dict)
        and isinstance(data["data"].get("__typename"), str)
    )


def _only_an_error(data: Any) -> bool:
    """Whether an answer to a query holds errors and nothing of the field."""
    if not isinstance(data, dict) or not data.get("errors"):
        return False
    inner = data.get("data")
    return inner is None or (isinstance(inner, dict) and all(v is None for v in inner.values()))


def _find(client: ScopedHttpClient, base_url: str, ctx: CheckContext) -> _Endpoint | None:
    """The first of the usual paths that answers a GraphQL question."""
    from app.scanning import checks

    origin = checks._origin(base_url)
    may_post = impact.may_write(client)
    post_only: list[str] = []
    for path in checks.GRAPHQL_PATHS:
        endpoint = _Endpoint(client, origin + path, by_post=False)
        resp, data = endpoint.ask("{__typename}")
        if _answers_graphql(data):
            if may_post:
                # An application's own pages ask by POST, and an endpoint that
                # answers a GET need not run its fields for one: where the run
                # may send a POST, the fields are asked as the pages ask them.
                posted = _Endpoint(client, origin + path, by_post=True)
                _resp, again = posted.ask("{__typename}")
                if _answers_graphql(again):
                    ctx.graphql.update(path=path, asked_by="POST")
                    return posted
            ctx.graphql.update(path=path, asked_by="GET")
            return endpoint
        if resp is not None and checks._refuses_get_graphql(resp, path):
            post_only.append(path)
    for path in post_only:
        if not may_post:
            ctx.gaps.append(
                f"the GraphQL endpoint at {path} answers POST only: its fields were not "
                "asked, since a POST is not sent without the destructive authorization"
            )
            # Found, and not asked: what a later round can do something about.
            if not ctx.graphql:
                ctx.graphql.update(path=path, asked_by="")
            continue
        endpoint = _Endpoint(client, origin + path, by_post=True)
        _resp, data = endpoint.ask("{__typename}")
        if _answers_graphql(data):
            ctx.graphql.update(path=path, asked_by="POST")
            return endpoint
    return None


def consoles(client: ScopedHttpClient, base_url: str, endpoint_path: str) -> Iterator[RawFinding]:
    """A console for trying queries by hand, served to anyone: the endpoint
    itself and the usual addresses, each asked for once as a browser asks for
    a page, without the scan's session. One finding an address."""
    from app.scanning import checks
    from app.scanning.transport import EgressDenied, RequestFailed

    origin = checks._origin(base_url)
    for path in dict.fromkeys((endpoint_path, *CONSOLE_PATHS)):
        if not path:
            continue
        try:
            resp = client.request(
                "GET",
                origin + path,
                {"Accept": "text/html"},
                max_body=MAX_CONSOLE_BYTES,
                anonymous=True,
            )
        except (RequestFailed, EgressDenied):
            continue
        if resp.status != 200 or "html" not in resp.headers.get("content-type", "").lower():
            continue
        text = resp.text or ""
        named = next((name for name, pattern in _CONSOLES if pattern.search(text)), "")
        if not named:
            continue
        yield RawFinding(
            title=f"GraphQL console is served to anyone: {path} ({named})",
            description=(
                f"{path} answers a browser that is not signed in with {named}, a console "
                "for writing queries by hand. It documents the API to whoever opens it, "
                "completes field names as they are typed and sends what is written — "
                "mutations included — from the visitor's browser. It is a development "
                "tool: an API in production is served without it, or serves it only to "
                "who is signed in to maintain it. Nothing was sent through it."
            ),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            cwe="CWE-489",
            owasp_category="A05:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            endpoint=path,
            param="graphql-console",
            evidence=(
                f"GET {path} with Accept: text/html and no session -> HTTP 200, a page of {named}"
            ),
            proof=exchanges.proof(resp, "asked as a browser asks for a page, with no session"),
            check="graphql.console_served",
        )


# ── A document somebody else wrote ───────────────────────────────────────────

MAX_DOCUMENT_CHARS = 20_000
_STRINGS = re.compile(r'"""[\s\S]*?"""|"(?:\\.|[^"\\\n])*"')
_COMMENTS = re.compile(r"#[^\n]*")
_OPERATION = re.compile(r"[A-Za-z_]\w*")


def only_queries(body: str) -> bool:
    """Whether ``body`` — the JSON a page's script would post to a GraphQL
    endpoint — holds one document whose operations are all queries. A
    mutation, a subscription, a batch, a document that is too long or cannot
    be read: False. Read without a parser, and so strictly: outside every
    brace a document may hold the words ``query`` and ``fragment`` (with
    their names, variables and directives) and nothing that is not accounted
    for."""
    try:
        payload = json.loads(body)
    except (TypeError, ValueError):
        return False
    if not isinstance(payload, dict):
        return False
    document = payload.get("query")
    if not isinstance(document, str) or not 0 < len(document) <= MAX_DOCUMENT_CHARS:
        return False
    text = _COMMENTS.sub(" ", _STRINGS.sub('""', document))
    depth = round_ = 0
    outside: list[str] = []
    selections = 0
    for ch in text:
        if ch == "{":
            selections += depth == 0 and round_ == 0
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return False
            if depth == 0 and round_ == 0:
                outside.append(" ; ")  # a definition's selection is over
        elif ch == "(":
            round_ += 1
        elif ch == ")":
            round_ -= 1
            if round_ < 0:
                return False
        elif depth == 0 and round_ == 0:
            outside.append(ch)
    if depth or round_ or not selections:
        return False
    # Outside every bracket: each definition begins with its kind. One that
    # begins with a selection is a query written short.
    for definition in "".join(outside).split(" ; "):
        words = _OPERATION.findall(definition)
        if not words:
            continue
        if words[0] not in ("query", "fragment"):
            return False  # a mutation, a subscription, or nothing this knows
        # Either word may be an operation's name and stand nowhere else.
        if any(w in ("mutation", "subscription") for w in (words[0], *words[2:])):
            return False
    return True


# ── The schema ───────────────────────────────────────────────────────────────


def _named(ref: Any) -> tuple[str, str, bool]:
    """(kind, name, required) of a type reference, list and non-null wrappers
    taken off. ``required`` is whether the outermost wrapper is NON_NULL."""
    required = isinstance(ref, dict) and ref.get("kind") == "NON_NULL"
    for _ in range(6):
        if not isinstance(ref, dict):
            return "", "", required
        if ref.get("kind") in ("NON_NULL", "LIST") and ref.get("ofType") is not None:
            ref = ref["ofType"]
            continue
        return str(ref.get("kind") or ""), str(ref.get("name") or ""), required
    return "", "", required


def _is_list(ref: Any) -> bool:
    for _ in range(6):
        if not isinstance(ref, dict):
            return False
        if ref.get("kind") == "LIST":
            return True
        ref = ref.get("ofType")
    return False


def _sample(kind: str, name: str, enums: dict[str, list[str]]) -> str | None:
    """A value of this type as it is written in a query, or None when this
    cannot write one (an input object, a custom scalar)."""
    if kind == "ENUM":
        values = enums.get(name) or []
        return values[0] if values and re.fullmatch(r"[_A-Za-z]\w*", values[0]) else None
    if kind != "SCALAR":
        return None
    return {"String": '"rs"', "ID": '"1"', "Int": "1", "Float": "1.5", "Boolean": "true"}.get(name)


class _Field:
    """One field of the query type that can be asked with a string of ours."""

    def __init__(self, name: str, required: dict[str, str], strings: list[str], object_: bool):
        self.name = name
        self.required = required  # argument -> its sample value, as written
        self.strings = strings  # the String/ID arguments to probe
        self.returns_object = object_

    def query(self, **values: str) -> str:
        args = {**self.required, **{k: json.dumps(v) for k, v in values.items()}}
        written = ", ".join(f"{name}: {value}" for name, value in args.items())
        selection = " { __typename }" if self.returns_object else ""
        # (A field asked without any argument is written without brackets.)
        return f"{{ {self.name}{f'({written})' if written else ''}{selection} }}"


def fields_of(schema: Any) -> tuple[list[_Field], int]:
    """(the query fields that can be probed, how many mutations there are)."""
    if not isinstance(schema, dict):
        return [], 0
    listed = schema.get("types")
    types: dict[str, dict] = {
        str(t.get("name")): t
        for t in (listed if isinstance(listed, list) else [])
        if isinstance(t, dict)
    }
    enums: dict[str, list[str]] = {
        name: [str(v.get("name")) for v in t.get("enumValues") or [] if isinstance(v, dict)]
        for name, t in types.items()
        if t.get("kind") == "ENUM"
    }
    query_type = types.get(str((schema.get("queryType") or {}).get("name") or "")) or {}
    mutation_type = types.get(str((schema.get("mutationType") or {}).get("name") or "")) or {}
    out: list[_Field] = []
    for field in query_type.get("fields") or []:
        if not isinstance(field, dict):
            continue
        name = str(field.get("name") or "")
        if not re.fullmatch(r"[_A-Za-z]\w{0,100}", name) or name.startswith("__"):
            continue
        if _ACTS.match(name):
            continue
        required: dict[str, str] = {}
        strings: list[str] = []
        askable = True
        for arg in field.get("args") or []:
            if not isinstance(arg, dict):
                continue
            arg_name = str(arg.get("name") or "")
            if not re.fullmatch(r"[_A-Za-z]\w{0,100}", arg_name):
                askable = False
                break
            kind, type_name, needed = _named(arg.get("type"))
            in_list = _is_list(arg.get("type"))
            sample = None if in_list else _sample(kind, type_name, enums)
            is_string = kind == "SCALAR" and type_name in ("String", "ID") and not in_list
            if is_string and len(strings) < MAX_ARGS:
                strings.append(arg_name)
            if needed:
                if sample is None:
                    askable = False  # a required argument this cannot write
                    break
                required[arg_name] = sample
        if not askable or not strings:
            continue
        kind, _type_name, _needed = _named(field.get("type"))
        out.append(_Field(name, required, strings, kind in ("OBJECT", "INTERFACE", "UNION")))
    return out, len(mutation_type.get("fields") or [])


# ── Without a schema ─────────────────────────────────────────────────────────

# What a query type is likely to call its fields, and their arguments.
COMMON_FIELDS = (
    "user", "users", "me", "viewer", "node", "search", "account", "accounts", "profile",
    "product", "products", "order", "orders", "item", "items", "post", "posts", "comment",
    "comments", "customer", "customers", "invoice", "invoices", "file", "files", "document",
    "documents", "message", "messages", "project", "projects", "organization", "team",
    "teams", "role", "roles", "settings", "config", "article", "articles", "category",
    "categories", "event", "events", "payment", "payments", "transaction", "transactions",
    "report", "reports", "session", "notification", "notifications", "ticket", "tickets",
)  # fmt: skip
COMMON_ARGS = (
    "id", "name", "q", "query", "search", "term", "filter", "slug", "email", "username",
    "key", "code", "title", "type", "status",
)  # fmt: skip
MAX_SUGGESTED = 30

# The validation messages of graphql-js and of what follows its wording
# (graphql-core, Apollo, Yoga, Graphene, Strawberry, Ariadne) — in both of its
# spellings: names in double quotes (graphql-js up to 16), and in single
# quotes with an argument written as 'Query.user(name:)' (17, graphql-core
# 3.3). Checked against graphql-core 3.3.2.
_Q = r"""["']"""
_UNKNOWN_FIELD = re.compile(rf"Cannot query field {_Q}(\w+){_Q} on type {_Q}\w+{_Q}")
_SUGGESTED = re.compile(r"Did you mean ([^?]{1,400})\?")
_QUOTED = re.compile(rf"{_Q}(\w+){_Q}")
_TYPE = r"([\w!\[\]]+)"
_REQUIRED_ARG = (
    re.compile(rf"Field {_Q}(\w+){_Q} argument {_Q}(\w+){_Q} of type {_Q}{_TYPE}{_Q} is required"),
    re.compile(rf"Argument {_Q}\w+\.(\w+)\((\w+):\){_Q} of type {_Q}{_TYPE}{_Q} is required"),
)
_NEEDS_SELECTION = re.compile(
    rf"Field {_Q}(\w+){_Q} of type {_Q}[\w!\[\]]+{_Q} must have a selection"
)
_UNKNOWN_ARG = re.compile(rf"Unknown argument {_Q}(\w+){_Q} on field")


def _messages(data: Any) -> list[tuple[str, int]]:
    """(message, the line of the query it points at — 0 when it names none)
    of each error in an answer."""
    out: list[tuple[str, int]] = []
    errors = data.get("errors") if isinstance(data, dict) else None
    for error in errors if isinstance(errors, list) else []:
        if not isinstance(error, dict) or not isinstance(error.get("message"), str):
            continue
        line = 0
        locations = error.get("locations")
        if isinstance(locations, list) and locations and isinstance(locations[0], dict):
            found = locations[0].get("line")
            line = found if isinstance(found, int) else 0
        out.append((error["message"][:600], line))
    return out[:400]


def _written_type(written: str) -> tuple[str, bool]:
    """(a sample value for a type as an error writes it — "ID!", "String" —
    or "" when this cannot write one; whether it is a string)."""
    if "[" in written:
        return "", False
    name = written.strip("!")
    sample = {"String": '"rs"', "ID": '"1"', "Int": "1", "Float": "1.5", "Boolean": "true"}
    return sample.get(name, ""), name in ("String", "ID")


def _names_found(endpoint: _Endpoint, names: list[str]) -> tuple[dict[str, dict], list[str], bool]:
    """Ask for ``names`` in one query that cannot run, and read the errors:
    (the fields that exist — their required arguments as written, and whether
    they return an object —, the names the errors suggest, whether the errors
    are of the kind this reads at all)."""
    _resp, data = endpoint.ask("{ " + " ".join(names) + " }")
    messages = [m for m, _line in _messages(data)]
    unknown = {m.group(1) for text in messages for m in _UNKNOWN_FIELD.finditer(text)}
    suggested: list[str] = []
    for text in messages:
        for said in _SUGGESTED.findall(text):
            suggested += [n for n in _QUOTED.findall(said) if n not in suggested]
    answer = data.get("data") if isinstance(data, dict) else None
    # A name an error speaks of as a field — it lacks an argument, it needs a
    # selection — is one.
    spoken_of = {
        m.group(1)
        for text in messages
        for pattern in (*_REQUIRED_ARG, _NEEDS_SELECTION)
        for m in pattern.finditer(text)
    }
    if unknown:
        exist = [n for n in names if n not in unknown]
    elif isinstance(answer, dict):
        # It ran: the fields are the ones it answered for.
        exist = [n for n in names if n in answer]
    elif spoken_of:
        exist = [n for n in names if n in spoken_of]
    else:
        # Nothing here says which name is not a field: silence about the
        # others would then say nothing either.
        return {}, suggested, False
    found: dict[str, dict] = {n: {"required": {}, "object": False} for n in exist}
    for text in messages:
        for pattern in _REQUIRED_ARG:
            for m in pattern.finditer(text):
                if m.group(1) in found:
                    found[m.group(1)]["required"][m.group(2)] = m.group(3)
        for m in _NEEDS_SELECTION.finditer(text):
            if m.group(1) in found:
                found[m.group(1)]["object"] = True
    return found, suggested, True


def _arguments(endpoint: _Endpoint, name: str, known: dict) -> _Field | None:
    """The string arguments of one field found without a schema: each likely
    name on a line of its own, and every line an error points at struck out."""
    required: dict[str, str] = {}
    strings: list[str] = []
    for arg, written in known["required"].items():
        sample, is_string = _written_type(written)
        if not sample or not re.fullmatch(r"[_A-Za-z]\w{0,100}", arg):
            return None  # a required argument this cannot write
        required[arg] = sample
        if is_string:
            strings.append(arg)
    guesses = [a for a in COMMON_ARGS if a not in required]
    lines = [f"{{ {name}("]
    lines += [f"{arg}: {sample}," for arg, sample in required.items()]
    first_guess = len(lines) + 1  # the line (from 1) of the first guessed argument
    lines += [f'{arg}: "rs",' for arg in guesses]
    lines.append(")" + (" { __typename }" if known["object"] else "") + " }")
    _resp, data = endpoint.ask("\n".join(lines))
    messages = _messages(data)
    if not messages:
        # Fifteen made-up arguments and no complaint: this endpoint does not
        # say which of them are real.
        guesses = []
    struck: set[str] = set()
    for text, line in messages:
        struck |= set(_UNKNOWN_ARG.findall(text))
        if first_guess <= line < first_guess + len(guesses):
            struck.add(guesses[line - first_guess])
        elif line and line < first_guess and not _UNKNOWN_ARG.search(text):
            return None  # the field itself, or a required argument, is refused
    strings += [a for a in guesses if a not in struck]
    if not strings:
        return None
    return _Field(name, required, strings[:MAX_ARGS], bool(known["object"]))


def discover(endpoint: _Endpoint) -> tuple[list[_Field], list[str], bool]:
    """The query fields of an endpoint that gives no schema, from what its
    errors say: (the fields that can be probed, every field name that was
    found to exist, whether the errors could be read at all)."""
    found, suggested, readable = _names_found(endpoint, list(COMMON_FIELDS))
    if not readable:
        return [], [], False
    more = [
        n for n in suggested if n not in COMMON_FIELDS and re.fullmatch(r"[_A-Za-z]\w{0,100}", n)
    ][:MAX_SUGGESTED]
    if more:
        again, _suggested, _readable = _names_found(endpoint, more)
        found.update(again)
    names = [n for n in found if not n.startswith("__") and not _ACTS.match(n)]
    fields: list[_Field] = []
    for name in names[:MAX_FIELDS]:
        field = _arguments(endpoint, name, found[name])
        if field is not None:
            fields.append(field)
    return fields, names, True


# ── The check ────────────────────────────────────────────────────────────────


def _names_given_away(endpoint: _Endpoint, path: str, names: list[str]) -> RawFinding:
    return RawFinding(
        title="GraphQL errors give field names away although introspection is off",
        description=(
            f"The endpoint at {path} refuses introspection, but its validation errors "
            "say which of the fields a query asks for exist, which arguments they "
            "require and of what type, and suggest the names it thinks were meant. "
            "Asked for a list of likely names, it gave away the ones below — the "
            "schema can be recovered this way a field at a time. Switching "
            "introspection off does not hide an API whose errors describe it."
        ),
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        cwe="CWE-200",
        owasp_category="A05:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        endpoint=path,
        param="field-names",
        evidence=(
            f"{endpoint.how} {path} with a query for {len(COMMON_FIELDS)} common field "
            f"names; the errors show these exist: {', '.join(sorted(names)[:30])}"
        ),
        check="graphql.field_names_in_errors",
    )


def check_graphql(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    from app.scanning import checks

    endpoint = _find(client, base_url, ctx)
    # A retest asks about one finding: its field and argument, or what is said
    # of the endpoint as a whole.
    only = {p for p in ctx.found_params if p} if not ctx.page_params else set()
    found_at = endpoint.path if endpoint is not None else str(ctx.graphql.get("path") or "")
    if found_at and (not only or "graphql-console" in only):
        yield from consoles(client, base_url, found_at)
    if endpoint is None:
        return
    path = endpoint.path
    resp, data = endpoint.ask(_SCHEMA_QUERY, MAX_SCHEMA_BYTES)
    schema = data["data"].get("__schema") if isinstance((data or {}).get("data"), dict) else None
    fields: list[_Field]
    mutations = 0
    # The schema a person kept with the target as a file, for an endpoint
    # that gives none. It stands in for the endpoint's own and for nothing
    # else: the same number of fields is asked of it, the same rules choose
    # which mutation may ever be sent, and a plan still lists each by name.
    kept = ctx.graphql_schema if isinstance(ctx.graphql_schema, dict) else None
    in_hand = schema if isinstance(schema, dict) else kept
    if not isinstance(schema, dict) and kept is not None:
        # One request, as without a file: whether the errors give names away
        # is the endpoint's weakness whatever else is known of it.
        given, _suggested, _readable = _names_found(endpoint, list(COMMON_FIELDS))
        names = [n for n in given if not n.startswith("__") and not _ACTS.match(n)]
        fields, mutations = fields_of(kept)
        ctx.graphql["schema_from"] = "file"
        if not only:
            graphql_mutations.note(kept, ctx)
        ctx.limits.append(
            f"the GraphQL endpoint at {path} does not give its schema (introspection is "
            "off): its fields were asked as the schema file kept with the target has them, "
            "which may not be the schema the endpoint serves today"
        )
        if names and (not only or "field-names" in only):
            yield _names_given_away(endpoint, path, names)
    elif not isinstance(schema, dict):
        fields, names, readable = discover(endpoint)
        if not names:
            ctx.gaps.append(
                f"the GraphQL endpoint at {path} does not give its schema (introspection is "
                "off), and "
                + (
                    "none of the common field names is one of its fields"
                    if readable
                    else "its errors do not say which fields exist"
                )
                + ": no field was asked"
            )
            return
        if not only or "field-names" in only:
            yield _names_given_away(endpoint, path, names)
    else:
        fields, mutations = fields_of(schema)
        if not only:
            # Which mutations a later plan could list: names, kept with the run.
            graphql_mutations.note(schema, ctx)
        if resp is not None and checks._filled(resp, MAX_SCHEMA_BYTES):
            ctx.gaps.append(
                f"the schema at {path} is longer than {MAX_SCHEMA_BYTES // 1024} kB: fields "
                "past that were not read"
            )
    if endpoint.by_post and isinstance(schema, dict):
        # By GET this is the API-exposure check's to say; an endpoint that
        # takes POST only is one that check could not ask.
        yield RawFinding(
            title="GraphQL introspection is enabled",
            description=(
                f"The GraphQL endpoint at {path} answers introspection queries, so anyone who "
                "can reach it can download the whole schema: every type, field, query and "
                "mutation, including ones no client uses. Useful in development; in "
                "production it hands over the map of the API."
            ),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            cwe="CWE-200",
            owasp_category="A05:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            endpoint=path,
            param="introspection",
            evidence=f"POST {path} with an introspection query -> HTTP "
            f"{resp.status if resp is not None else '?'}; the answer holds the schema.",
            check="graphql.introspection_enabled",
        )
    traced = False
    asked = refused = 0
    for field in fields[:MAX_FIELDS]:
        wanted = [a for a in field.strings if not only or f"{field.name}.{a}" in only]
        if not wanted:
            continue
        plain_resp, plain = endpoint.ask(field.query())
        if plain_resp is None:
            continue
        asked += 1
        refused += _only_an_error(plain)
        plain_text = plain_resp.text or ""
        for arg in wanted:
            probed, _data = endpoint.ask(field.query(**{arg: _PROBE}))
            if probed is None:
                continue
            text = probed.text or ""
            db_error = reflection.database_error(text)
            if db_error is not None and reflection.database_error(plain_text) is None:
                dbms, line = db_error
                yield RawFinding(
                    title=(
                        f"GraphQL argument '{arg}' of '{field.name}' causes a database error "
                        "(possible SQL injection)"
                    ),
                    description=(
                        f"A quote character in the argument '{arg}' of the query field "
                        f"'{field.name}' made the endpoint answer with a syntax error from "
                        f"{dbms}, which it does not show for an ordinary value. The value is "
                        "then being placed into the text of a query rather than passed as a "
                        "parameter — the condition SQL injection needs. Nothing was sent "
                        "beyond the quote: a human must confirm what can be done with it."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    cwe="CWE-89",
                    owasp_category="A03:2021",
                    # AC:H: seen, not exploited.
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    endpoint=path,
                    param=f"{field.name}.{arg}",
                    evidence=(
                        f"{endpoint.how} {path}, query {field.query(**{arg: _PROBE})!r} -> HTTP "
                        f"{probed.status}; the answer carries a syntax error from {dbms} that "
                        f"the same query with an ordinary value does not:\n{line}"
                    ),
                    check="graphql.sql_error",
                )
                continue
            if (
                not traced
                and (not only or "errors" in only)
                and _STACK.search(text)
                and not _STACK.search(plain_text)
            ):
                traced = True
                found = _STACK.search(text)
                start = max(0, (found.start() if found else 0) - 60)
                yield RawFinding(
                    title="GraphQL errors expose a stack trace",
                    description=(
                        f"A quote in an argument made the endpoint at {path} answer with an "
                        "error that carries a stack trace. The trace gives away the "
                        "implementation — its files, its libraries and their versions — and "
                        "shows that the value reached code that did not expect it."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    cwe="CWE-209",
                    owasp_category="A05:2021",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    endpoint=path,
                    param="errors",
                    evidence=(
                        f"{endpoint.how} {path}, query {field.query(**{arg: _PROBE})!r} -> HTTP "
                        f"{probed.status}:\n{text[start : start + 300]}"
                    ),
                    check="graphql.stack_trace",
                )
    if not endpoint.by_post and asked > 1 and refused == asked:
        # Every field answered an ordinary value with an error: what a quote
        # did to it says nothing. An endpoint whose fields run for a POST only
        # looks like this, and so the check is not clean for it.
        ctx.gaps.append(
            f"the fields of the GraphQL endpoint at {path} answer an error to an ordinary "
            f"query sent by GET ({asked} of {asked} asked): they were not tested. The "
            "application's own pages may ask by POST, which is not sent without the "
            "destructive authorization"
        )
    if endpoint.by_post and (not only or "batching" in only):
        batch = endpoint.send([{"query": "{__typename}"}, {"query": "{__typename}"}])
        answers = _json(batch)
        if (
            isinstance(answers, list)
            and len(answers) == 2
            and all(_answers_graphql(a) for a in answers)
        ):
            yield RawFinding(
                title="GraphQL endpoint accepts batched queries",
                description=(
                    f"The endpoint at {path} takes a list of queries in one request and "
                    "answers each. One request can then carry hundreds of attempts — at a "
                    "password, a one-time code, a coupon — past a limit that counts "
                    "requests. Whether that matters depends on what its fields do"
                    + (f" ({mutations} mutation(s) are in the schema)." if mutations else ".")
                ),
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                cwe="CWE-799",
                owasp_category="A04:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
                endpoint=path,
                param="batching",
                evidence=(
                    f"POST {path} with a list of two queries -> HTTP "
                    f"{batch.status if batch is not None else '?'}; two answers came back."
                ),
                check="graphql.batched_queries",
            )
    if isinstance(schema, dict):
        # Whether the endpoint sets a limit on how deep a query nests and on
        # how many aliases it holds: one query each, measured against a
        # shallow one (app/scanning/resource_limits.py). Queries only.
        yield from _limits(endpoint, schema, only, ctx)
    listed = ctx.graphql_listed.get("mutations") if not only else None
    if listed:
        if not isinstance(in_hand, dict):
            ctx.gaps.append(
                f"the mutations this plan lists were not sent: the endpoint at {path} no "
                "longer gives its schema, and a mutation is sent only as the schema has it"
            )
            return
        # The endpoint's own schema, else the file's: either way only what
        # the plan lists and the rules still choose from the schema is sent.
        pages = [str(p) for p in ctx.graphql_listed.get("pages") or [] if isinstance(p, str)]
        yield from graphql_mutations.check(endpoint, in_hand, listed, pages, ctx)
