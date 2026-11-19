"""GraphQL: the fields behind an endpoint, asked one by one.

The API-exposure check says whether a GraphQL endpoint gives away its schema.
This one goes on from there: with the schema in hand it asks each field of
the *query* type that takes a string — a search, a lookup by name or id — the
way the reflection check asks a page's parameter: once as intended, once with
a quote in the value. A database's syntax error in the answer that the first
answer did not have means the value is put into the text of a query (possible
SQL injection); a stack trace means the errors give the implementation away.

What it sends, and how:

  - **queries only.** A field of the mutation type is never sent, and a query
    field named for what it does (``deleteDraft``) is left alone too;
  - **by GET** where the endpoint answers a GET — which the GraphQL-over-HTTP
    convention allows for queries and for nothing else. An endpoint that takes
    only POST is asked by POST when the scan carries the destructive
    authorization (the one thing that lets a scan send a POST at all), and is
    otherwise reported as not looked at;
  - **bounded**: the usual endpoint paths, one schema request, and
    :data:`MAX_FIELDS` fields with :data:`MAX_ARGS` arguments each.

With a POST it also asks once whether the endpoint takes a list of queries in
one request (batching), which lets one request make many attempts.

Nothing is read out of a database: a quote is sent, and an error is read.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlsplit

from app.enums import Confidence, Severity
from app.scanning import reflection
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
    "fields{name args{name type{" + _TYPE_REF + "}} type{" + _TYPE_REF + "}}}}}"
)
_PROBE = "rs'\""
_JSON = {"Content-Type": "application/json", "Accept": "application/json"}
# A query field named for what asking for it does is not asked.
_ACTS = re.compile(
    r"^(?:delete|remove|destroy|create|update|set|add|send|reset|cancel|revoke|approve|"
    r"reject|publish|purge|import|execute|run|trigger)(?=[A-Z_]|$)"
)
_STACK = re.compile(r'"(?:stacktrace|stackTrace|stack_trace)"\s*:|\bat [\w$.]+\([\w$]+\.\w+:\d+\)')


def request_bound(paths: int) -> int:
    """The most one run sends: each path by GET and by POST, the schema, each
    field as intended and with each probed argument, and the batch."""
    return 2 * paths + 1 + MAX_FIELDS * (1 + MAX_ARGS) + 1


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


def _find(client: ScopedHttpClient, base_url: str, ctx: CheckContext) -> _Endpoint | None:
    """The first of the usual paths that answers a GraphQL question."""
    from app.scanning import checks

    origin = checks._origin(base_url)
    may_post = bool(getattr(getattr(client, "ctx", None), "allow_destructive", False))
    post_only: list[str] = []
    for path in checks.GRAPHQL_PATHS:
        endpoint = _Endpoint(client, origin + path, by_post=False)
        resp, data = endpoint.ask("{__typename}")
        if _answers_graphql(data):
            return endpoint
        if resp is not None and checks._refuses_get_graphql(resp, path):
            post_only.append(path)
    for path in post_only:
        if not may_post:
            ctx.gaps.append(
                f"the GraphQL endpoint at {path} answers POST only: its fields were not "
                "asked, since a POST is not sent without the destructive authorization"
            )
            continue
        endpoint = _Endpoint(client, origin + path, by_post=True)
        _resp, data = endpoint.ask("{__typename}")
        if _answers_graphql(data):
            return endpoint
    return None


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
        return f"{{ {self.name}({written}){selection} }}"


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


# ── The check ────────────────────────────────────────────────────────────────


def check_graphql(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    from app.scanning import checks

    endpoint = _find(client, base_url, ctx)
    if endpoint is None:
        return
    path = endpoint.path
    # A retest asks about one finding: its field and argument, or what is said
    # of the endpoint as a whole.
    only = {p for p in ctx.found_params if p} if not ctx.page_params else set()
    resp, data = endpoint.ask(_SCHEMA_QUERY, MAX_SCHEMA_BYTES)
    schema = data["data"].get("__schema") if isinstance((data or {}).get("data"), dict) else None
    if not isinstance(schema, dict):
        ctx.gaps.append(
            f"the GraphQL endpoint at {path} does not give its schema (introspection is "
            "off): its fields are not known here, so none was asked"
        )
        return
    if resp is not None and checks._filled(resp, MAX_SCHEMA_BYTES):
        ctx.gaps.append(
            f"the schema at {path} is longer than {MAX_SCHEMA_BYTES // 1024} kB: fields past "
            "that were not read"
        )
    if endpoint.by_post:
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
        )
    fields, mutations = fields_of(schema)
    traced = False
    for field in fields[:MAX_FIELDS]:
        wanted = [a for a in field.strings if not only or f"{field.name}.{a}" in only]
        if not wanted:
            continue
        plain_resp, _plain = endpoint.ask(field.query())
        if plain_resp is None:
            continue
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
            )
