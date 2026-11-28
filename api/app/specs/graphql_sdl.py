"""A GraphQL schema as a file (SDL), read into the shape a run uses.

The GraphQL check (app/scanning/graphql_check.py) asks an endpoint for its
schema and works from the answer. An endpoint that keeps its schema to itself
(introspection off) gives it nothing to work from but the names its errors
let slip. Where the schema exists as a file — the ``schema.graphql`` of the
application's repository, or an introspection answer somebody saved — it can
be kept with the target, and the check then uses it in the endpoint's place.

This module reads such a file into the same document an introspection answer
holds (``queryType``, ``mutationType``, ``types`` with their fields, their
arguments and the references to their types), so that everything that reads a
schema reads this one unchanged — and is bounded by it exactly as by the
endpoint's: the same number of fields asked, the same rules for which
mutation may ever be sent, and a plan that lists each mutation by name.

It also lists the schema's queries, mutations and subscriptions for the
catalog (:func:`functions`), as functions that are not sent as functions: a
Focus scan is scoped to HTTP functions, and what is asked of a GraphQL
endpoint is the GraphQL check's to decide.

The file is untrusted. It is tokenised and parsed here, by a parser that
builds nothing but that document: nothing in it is executed, resolved or
fetched, and it is bounded in size, in the number of its types and fields and
in the depth of a type reference.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any

from app.enums import SpecFormat
from app.specs.budget import SpecParseError, tick
from app.specs.parsers import (
    GRAPHQL,
    IN_ARGUMENT,
    MAX_PARSED_FUNCTIONS,
    ParsedFunction,
    infer_sensitivity,
)

if TYPE_CHECKING:
    import uuid

    from sqlalchemy.orm import Session

# As much of a schema file as of an endpoint's schema is read
# (graphql_check.MAX_SCHEMA_BYTES); an introspection answer says the same in
# more words.
MAX_SDL_CHARS = 2 * 1024 * 1024
MAX_INTROSPECTION_BYTES = 8 * 1024 * 1024
MAX_TYPES = 5_000
MAX_FIELDS_PER_TYPE = 2_000
MAX_ARGS = 100
MAX_WRAPPERS = 6
MAX_DESCRIPTION = 500

HOW_USED = (
    "A GraphQL schema lists queries and mutations, not functions a Focus scan asks: they are "
    "shown here for reading. Once the schema is approved, the GraphQL check uses it where "
    "the endpoint keeps its schema to itself."
)

_TOKEN_RE = re.compile(
    r"""
      (?P<skip>[\s,﻿]+|\#[^\n]*)
    | (?P<string>"(?:[^"\\\n]|\\.)*")
    | (?P<spread>\.\.\.)
    | (?P<name>[_A-Za-z][_0-9A-Za-z]*)
    | (?P<number>-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)
    | (?P<punct>[!$&()\[\]{}:=@|])
    """,
    re.X,
)
_SCALARS = frozenset({"String", "ID", "Int", "Float", "Boolean"})
_KINDS = {
    "type": "OBJECT",
    "interface": "INTERFACE",
    "input": "INPUT_OBJECT",
    "enum": "ENUM",
    "scalar": "SCALAR",
    "union": "UNION",
}
_ROOTS = (("query", "Query"), ("mutation", "Mutation"), ("subscription", "Subscription"))
_ARG_TYPES = {"String": "string", "ID": "string", "Int": "integer", "Float": "number"}


def _tokens(text: str) -> list[tuple[str, str]]:
    """(kind, text) of each token: "name", "string", "number", "punct"."""
    out: list[tuple[str, str]] = []
    at, end = 0, len(text)
    while at < end:
        if len(out) % 5000 == 0:
            tick()
        if text.startswith('"""', at):
            close = text.find('"""', at + 3)
            while close != -1 and text[close - 1] == "\\":
                close = text.find('"""', close + 3)
            if close == -1:
                raise SpecParseError("This GraphQL schema has a description that never ends")
            out.append(("string", text[at + 3 : close]))
            at = close + 3
            continue
        match = _TOKEN_RE.match(text, at)
        if match is None:
            line = text.count("\n", 0, at) + 1
            raise SpecParseError(f"This is not a GraphQL schema: line {line} cannot be read")
        at = match.end()
        kind = match.lastgroup or ""
        if kind == "skip":
            continue
        held = match.group()
        out.append((kind, held[1:-1] if kind == "string" else held))
    return out


class _Reader:
    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.tokens = tokens
        self.at = 0
        self.types: dict[str, dict] = {}
        self.roots: dict[str, str] = {}

    # ── tokens ───────────────────────────────────────────────────────────────

    def peek(self) -> tuple[str, str]:
        return self.tokens[self.at] if self.at < len(self.tokens) else ("end", "")

    def next(self) -> tuple[str, str]:
        token = self.peek()
        self.at += 1
        return token

    def has(self, value: str) -> bool:
        kind, held = self.peek()
        return kind in ("punct", "name", "spread") and held == value

    def take(self, value: str) -> None:
        if not self.has(value):
            kind, held = self.peek()
            found = "the end of the file" if kind == "end" else repr(held[:40])
            raise SpecParseError(
                f"This GraphQL schema could not be read: {value!r} expected, {found} found"
            )
        self.at += 1

    def name(self) -> str:
        kind, held = self.next()
        if kind != "name" or len(held) > 200:
            raise SpecParseError(
                f"This GraphQL schema could not be read: a name expected, {held[:40]!r} found"
            )
        return held

    # ── pieces ───────────────────────────────────────────────────────────────

    def description(self) -> str:
        if self.peek()[0] != "string":
            return ""
        return " ".join(self.next()[1].split())[:MAX_DESCRIPTION]

    def value(self, depth: int = 0) -> None:
        """Skip one constant value (a default, a directive's argument)."""
        if depth > 20:
            raise SpecParseError("This GraphQL schema nests a value too deep")
        kind, held = self.next()
        closing = {"[": "]", "{": "}"}.get(held) if kind == "punct" else None
        if closing is None:
            if kind in ("end", "punct") and held != "$":
                raise SpecParseError("This GraphQL schema could not be read: a value expected")
            if held == "$":
                self.name()
            return
        while not self.has(closing):
            if self.peek()[0] == "end":
                raise SpecParseError("This GraphQL schema ends inside a value")
            if closing == "}":
                self.name()
                self.take(":")
            self.value(depth + 1)
        self.take(closing)

    def directives(self) -> None:
        while self.has("@"):
            self.take("@")
            self.name()
            if self.has("("):
                self.take("(")
                while not self.has(")"):
                    self.name()
                    self.take(":")
                    self.value()
                self.take(")")

    def type_ref(self, depth: int = 0) -> dict:
        if depth > MAX_WRAPPERS:
            raise SpecParseError("This GraphQL schema wraps a type in more lists than are read")
        if self.has("["):
            self.take("[")
            inner = self.type_ref(depth + 1)
            self.take("]")
            ref: dict = {"kind": "LIST", "name": None, "ofType": inner}
        else:
            ref = {"kind": None, "name": self.name(), "ofType": None}
        if self.has("!"):
            self.take("!")
            ref = {"kind": "NON_NULL", "name": None, "ofType": ref}
        return ref

    def input_values(self, close: str) -> list[dict]:
        """Arguments, or the fields of an input object: name, type, default."""
        out: list[dict] = []
        while not self.has(close):
            description = self.description()
            name = self.name()
            self.take(":")
            ref = self.type_ref()
            if self.has("="):
                self.take("=")
                self.value()
            self.directives()
            if len(out) < MAX_FIELDS_PER_TYPE:
                out.append({"name": name, "description": description, "type": ref})
        self.take(close)
        return out

    def fields(self) -> list[dict]:
        out: list[dict] = []
        self.take("{")
        while not self.has("}"):
            if len(out) % 500 == 0:
                tick()
            description = self.description()
            name = self.name()
            args: list[dict] = []
            if self.has("("):
                self.take("(")
                args = self.input_values(")")[:MAX_ARGS]
            self.take(":")
            ref = self.type_ref()
            self.directives()
            if len(out) < MAX_FIELDS_PER_TYPE:
                out.append({"name": name, "description": description, "args": args, "type": ref})
        self.take("}")
        return out

    # ── definitions ──────────────────────────────────────────────────────────

    def type_of(self, name: str, kind: str, description: str = "") -> dict:
        known = self.types.get(name)
        if known is None:
            if len(self.types) >= MAX_TYPES:
                raise SpecParseError(
                    f"This GraphQL schema defines more than {MAX_TYPES:,} types; it was not read"
                )
            known = self.types[name] = {
                "name": name,
                "kind": kind,
                "description": description,
                "fields": None,
                "inputFields": None,
                "enumValues": None,
            }
        return known

    def definition(self) -> None:
        description = self.description()
        keyword = self.name()
        extends = keyword == "extend"
        if extends:
            keyword = self.name()
        if keyword == "schema":
            self.directives()
            self.take("{")
            while not self.has("}"):
                operation = self.name()
                self.take(":")
                self.roots[operation] = self.name()
            self.take("}")
            return
        if keyword == "directive":
            self.take("@")
            self.name()
            if self.has("("):
                self.take("(")
                self.input_values(")")
            if self.has("repeatable"):
                self.take("repeatable")
            self.take("on")
            if self.has("|"):
                self.take("|")
            self.name()
            while self.has("|"):
                self.take("|")
                self.name()
            return
        kind = _KINDS.get(keyword)
        if kind is None:
            if keyword in ("query", "mutation", "subscription", "fragment"):
                raise SpecParseError(
                    "This is a GraphQL query, not a schema: send the schema (type definitions)"
                )
            raise SpecParseError(
                f"This GraphQL schema could not be read: {keyword[:40]!r} begins no definition"
            )
        entry = self.type_of(self.name(), kind, description)
        if keyword in ("type", "interface") and self.has("implements"):
            self.take("implements")
            if self.has("&"):
                self.take("&")
            self.name()
            while True:
                if self.has("&"):
                    self.take("&")
                    self.name()
                    continue
                # The older spelling, without "&": a name that is followed by
                # another name begins the next definition instead.
                following = self.tokens[self.at + 1][0] if self.at + 1 < len(self.tokens) else ""
                if self.peek()[0] == "name" and following != "name":
                    self.name()
                    continue
                break
        self.directives()
        if keyword in ("type", "interface"):
            if self.has("{"):
                entry["fields"] = (entry["fields"] or []) + self.fields()
                entry["fields"] = entry["fields"][:MAX_FIELDS_PER_TYPE]
        elif keyword == "input":
            if self.has("{"):
                self.take("{")
                entry["inputFields"] = (entry["inputFields"] or []) + self.input_values("}")
        elif keyword == "enum":
            if self.has("{"):
                self.take("{")
                values = entry["enumValues"] or []
                while not self.has("}"):
                    self.description()
                    value = self.name()
                    self.directives()
                    if len(values) < MAX_FIELDS_PER_TYPE:
                        values.append({"name": value})
                self.take("}")
                entry["enumValues"] = values
        elif keyword == "union" and self.has("="):
            self.take("=")
            if self.has("|"):
                self.take("|")
            self.name()
            while self.has("|"):
                self.take("|")
                self.name()

    def read(self) -> dict:
        count = 0
        while self.peek()[0] != "end":
            count += 1
            if count % 200 == 0:
                tick()
            self.definition()
        return self.schema()

    def schema(self) -> dict:
        def settle(ref: Any) -> None:
            """Give each named reference the kind of the type it names."""
            for _ in range(MAX_WRAPPERS + 2):
                if not isinstance(ref, dict):
                    return
                if ref.get("kind") is None:
                    named = self.types.get(str(ref.get("name")))
                    ref["kind"] = named["kind"] if named is not None else "SCALAR"
                    return
                ref = ref.get("ofType")

        for entry in self.types.values():
            for held in (entry["fields"] or []) + (entry["inputFields"] or []):
                settle(held["type"])
                for arg in held.get("args") or []:
                    settle(arg["type"])
        out: dict = {"types": list(self.types.values())}
        for operation, usual in _ROOTS:
            name = self.roots.get(operation) or (usual if not self.roots else "")
            known = self.types.get(name)
            out[f"{operation}Type"] = (
                {"name": name} if known is not None and known["kind"] == "OBJECT" else None
            )
        return out


def parse(text: str) -> dict:
    """The schema an SDL file defines, as an introspection answer has it."""
    if len(text) > MAX_SDL_CHARS:
        raise SpecParseError(
            f"This GraphQL schema is longer than {MAX_SDL_CHARS // (1024 * 1024)} MB, which "
            "is as much of a schema as is read"
        )
    schema = _Reader(_tokens(text)).read()
    if schema.get("queryType") is None and schema.get("mutationType") is None:
        raise SpecParseError(
            "This GraphQL schema has no Query and no Mutation type: nothing an endpoint "
            "could be asked"
        )
    return schema


def bounded(schema: dict) -> dict:
    """An introspection answer's schema, cut to what is read of one."""
    types = [t for t in schema.get("types") or [] if isinstance(t, dict)][:MAX_TYPES]
    return {
        "queryType": schema.get("queryType"),
        "mutationType": schema.get("mutationType"),
        "subscriptionType": schema.get("subscriptionType"),
        "types": types,
    }


def load(data: bytes) -> dict:
    """The schema a stored file holds: SDL, or an introspection answer."""
    text = data.decode("utf-8-sig")
    if text.lstrip()[:1] == "{":
        if len(data) > MAX_INTROSPECTION_BYTES:
            raise SpecParseError("This introspection answer is larger than is read")
        doc = json.loads(text)
        if not isinstance(doc, dict):
            raise SpecParseError("This JSON document holds no GraphQL schema")
        inner = doc.get("data") if isinstance(doc.get("data"), dict) else doc
        schema = inner.get("__schema") if isinstance(inner, dict) else None
        if not isinstance(schema, dict):
            raise SpecParseError("This JSON document holds no GraphQL schema")
        return bounded(schema)
    return parse(text)


def _unwrapped(ref: Any) -> tuple[str, str, bool, bool]:
    """(kind, name, required, a list) of a type reference."""
    required = isinstance(ref, dict) and ref.get("kind") == "NON_NULL"
    listed = False
    for _ in range(MAX_WRAPPERS + 2):
        if not isinstance(ref, dict):
            break
        if ref.get("kind") in ("NON_NULL", "LIST") and ref.get("ofType") is not None:
            listed = listed or ref.get("kind") == "LIST"
            ref = ref["ofType"]
            continue
        return str(ref.get("kind") or ""), str(ref.get("name") or ""), required, listed
    return "", "", required, listed


def functions(schema: dict) -> list[ParsedFunction]:
    """The queries, mutations and subscriptions of ``schema`` as the catalog
    lists them: named, with their arguments, and marked as GraphQL's — the
    engine sends none of them as a function of a Focus scan."""
    types = {str(t.get("name")): t for t in schema.get("types") or [] if isinstance(t, dict)}
    out: list[ParsedFunction] = []
    for operation, method in (
        ("query", "QUERY"),
        ("mutation", "MUTATION"),
        ("subscription", "SUBSCRIBE"),
    ):
        root_name = str((schema.get(f"{operation}Type") or {}).get("name") or "")
        for field in (types.get(root_name) or {}).get("fields") or []:
            if not isinstance(field, dict) or len(out) >= MAX_PARSED_FUNCTIONS:
                continue
            name = str(field.get("name") or "")
            if not re.fullmatch(r"[_A-Za-z]\w{0,200}", name) or name.startswith("__"):
                continue
            params: list[dict] = []
            for arg in (field.get("args") or [])[:MAX_ARGS]:
                if not isinstance(arg, dict) or not arg.get("name"):
                    continue
                kind, type_name, required, listed = _unwrapped(arg.get("type"))
                params.append(
                    {
                        "name": str(arg["name"]),
                        "in": IN_ARGUMENT,
                        "required": required,
                        "type": "array"
                        if listed
                        else "object"
                        if kind == "INPUT_OBJECT"
                        else "boolean"
                        if type_name == "Boolean"
                        else _ARG_TYPES.get(type_name, "string"),
                    }
                )
            said = str(field.get("description") or "")
            out.append(
                ParsedFunction(
                    name=name,
                    method=method,
                    path=name,
                    params=params,
                    data_sensitivity=infer_sensitivity(
                        f"{name} {said} {' '.join(p['name'] for p in params)}"
                    ),
                    business_rules=said,
                    source_section=root_name,
                    transport=GRAPHQL,
                    request={"kind": "graphql"},
                )
            )
    return out


def stored_for(db: Session, target_id: uuid.UUID) -> dict | None:
    """The schema kept with a target for the GraphQL check to use where the
    endpoint gives none: the newest schema file a person approved. None where
    there is none, or where what is stored can no longer be read."""
    from sqlalchemy import select

    from app.models import SpecDocument

    spec = db.scalar(
        select(SpecDocument)
        .where(
            SpecDocument.target_id == target_id,
            SpecDocument.source_format == SpecFormat.GRAPHQL,
            SpecDocument.approved_at.is_not(None),
        )
        .order_by(SpecDocument.approved_at.desc())
        .limit(1)
    )
    if spec is None:
        return None
    try:
        return load(spec.data)
    except Exception:  # noqa: BLE001 — stored once as readable; a run goes on without it
        return None
