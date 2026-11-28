"""A gRPC service's definitions (a ``.proto`` file), read into the catalog.

Each ``rpc`` of each ``service`` becomes one function: named for the method,
at the path gRPC gives it (``/package.Service/Method``), with the fields of
the message it takes.

They are listed and not tested. gRPC is spoken over HTTP/2 with a binary
framing, and the engine sends HTTP/1.1 requests: a function read from here is
marked as gRPC's (``transport``), can never be approved for a Focus scan
(app/routers/specs.py), and so is never sent. What the catalog gains is that
the methods are on record — that they exist, and that testing them is a
person's.

The file is untrusted: it is tokenised and read here, nothing in it is
compiled or imported (an ``import`` line is skipped, so a message defined in
another file is known by name only), and what is read is bounded.
"""

from __future__ import annotations

import re

from app.specs.budget import SpecParseError, tick
from app.specs.parsers import (
    GRPC,
    IN_MESSAGE,
    MAX_BODY_FIELDS,
    MAX_PARSED_FUNCTIONS,
    ParsedFunction,
    infer_sensitivity,
)

NOT_SENT = (
    "gRPC methods are listed and are not tested: the engine sends HTTP/1.1 requests, and "
    "gRPC is not that. They are a person's to test."
)
MAX_PROTO_CHARS = 4 * 1024 * 1024
MAX_MESSAGES = 20_000
MAX_NESTING = 30

_TOKEN_RE = re.compile(
    r"""
      (?P<skip>\s+|//[^\n]*)
    | (?P<string>"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')
    | (?P<name>\.?[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)
    | (?P<number>[-+]?[0-9][0-9A-Za-z_.+-]*)
    | (?P<punct>[{}()\[\];=<>,:/-])
    """,
    re.X,
)
_TYPES = {
    "string": "string", "bytes": "string", "bool": "boolean", "double": "number",
    "float": "number", "int32": "integer", "int64": "integer", "uint32": "integer",
    "uint64": "integer", "sint32": "integer", "sint64": "integer", "fixed32": "integer",
    "fixed64": "integer", "sfixed32": "integer", "sfixed64": "integer",
}  # fmt: skip
_LABELS = frozenset({"repeated", "optional", "required"})


def _tokens(text: str) -> list[str]:
    out: list[str] = []
    at, end = 0, len(text)
    while at < end:
        if len(out) % 5000 == 0:
            tick()
        if text.startswith("/*", at):
            close = text.find("*/", at + 2)
            if close == -1:
                break  # a comment nobody closed: the rest is comment
            at = close + 2
            continue
        match = _TOKEN_RE.match(text, at)
        if match is None:
            line = text.count("\n", 0, at) + 1
            raise SpecParseError(f"This is not a .proto file: line {line} cannot be read")
        at = match.end()
        if match.lastgroup != "skip":
            out.append(match.group())
    return out


class _Reader:
    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.at = 0
        self.package = ""
        # A message's full name -> its fields; an enum's full name.
        self.messages: dict[str, list[dict]] = {}
        self.enums: set[str] = set()
        # (service, method, input, output, streaming)
        self.methods: list[tuple[str, str, str, str, str]] = []
        self.more = False

    def peek(self) -> str:
        return self.tokens[self.at] if self.at < len(self.tokens) else ""

    def next(self) -> str:
        word = self.peek()
        self.at += 1
        return word

    def take(self, value: str) -> None:
        found = self.next()
        if found != value:
            raise SpecParseError(
                f"This .proto file could not be read: {value!r} expected, {found[:40]!r} found"
                if found
                else f"This .proto file ends where {value!r} was expected"
            )

    def statement(self) -> None:
        """Skip to the end of a statement: its semicolon, braces balanced."""
        depth = 0
        while self.at < len(self.tokens):
            word = self.next()
            if word == "{":
                depth += 1
            elif word == "}":
                depth -= 1
                if depth <= 0:
                    return
            elif word == ";" and depth == 0:
                return

    def block(self) -> None:
        """Skip a block in braces."""
        self.take("{")
        depth = 1
        while depth and self.at < len(self.tokens):
            word = self.next()
            depth += (word == "{") - (word == "}")

    def options(self) -> None:
        if self.peek() == "[":
            depth = 0
            while self.at < len(self.tokens):
                word = self.next()
                depth += (word == "[") - (word == "]")
                if depth == 0:
                    return

    def message(self, scope: str, depth: int) -> None:
        name = self.next()
        full = f"{scope}.{name}" if scope else name
        if depth > MAX_NESTING:
            raise SpecParseError("This .proto file nests messages deeper than is read")
        if len(self.messages) >= MAX_MESSAGES:
            raise SpecParseError(
                f"This .proto file defines more than {MAX_MESSAGES:,} messages; it was not read"
            )
        fields: list[dict] = []
        self.messages[full] = fields
        self.take("{")
        self.body(full, fields, depth)

    def body(self, full: str, fields: list[dict], depth: int) -> None:
        if depth > MAX_NESTING:
            raise SpecParseError("This .proto file nests messages deeper than is read")
        while self.at < len(self.tokens):
            word = self.peek()
            if word == "}":
                self.at += 1
                return
            if word == ";":
                self.at += 1
            elif word == "message":
                self.at += 1
                self.message(full, depth + 1)
            elif word == "enum":
                self.at += 1
                self.enums.add(f"{full}.{self.next()}")
                self.block()
            elif word == "oneof":
                self.at += 2  # the word and the name of the choice
                self.take("{")
                # Its members are fields of the message.
                self.body(full, fields, depth + 1)
            elif word in ("option", "reserved", "extensions", "extend", "group"):
                self.statement()
            else:
                self.field(fields)

    def field(self, fields: list[dict]) -> None:
        label = ""
        if self.peek() in _LABELS:
            label = self.next()
        kind = self.next()
        mapped = kind == "map"
        if mapped:  # map<K, V>
            while self.at < len(self.tokens) and self.next() != ">":
                pass
        name = self.next()
        if self.peek() != "=":
            self.statement()
            return
        self.take("=")
        self.next()  # the field's number
        self.options()
        if self.peek() == ";":
            self.at += 1
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,99}", name):
            return
        if len(fields) < MAX_BODY_FIELDS:
            fields.append(
                {
                    "name": name,
                    "in": IN_MESSAGE,
                    "required": label == "required",
                    "type": "object"
                    if mapped
                    else "array"
                    if label == "repeated"
                    else _TYPES.get(kind, "\0" + kind),  # a named type: settled at the end
                }
            )

    def service(self) -> None:
        name = self.next()
        self.take("{")
        while self.at < len(self.tokens):
            word = self.next()
            if word == "}":
                return
            if word == "rpc":
                method = self.next()
                self.take("(")
                streams_in = self.peek() == "stream"
                self.at += streams_in
                takes = self.next()
                self.take(")")
                self.take("returns")
                self.take("(")
                streams_out = self.peek() == "stream"
                self.at += streams_out
                gives = self.next()
                self.take(")")
                if self.peek() == "{":
                    self.block()
                elif self.peek() == ";":
                    self.at += 1
                streaming = (
                    "bidirectional streaming"
                    if streams_in and streams_out
                    else "client streaming"
                    if streams_in
                    else "server streaming"
                    if streams_out
                    else ""
                )
                if len(self.methods) >= MAX_PARSED_FUNCTIONS:
                    self.more = True
                else:
                    self.methods.append((name, method, takes, gives, streaming))
            elif word == "option":
                self.at -= 1
                self.statement()

    def read(self) -> None:
        count = 0
        while self.at < len(self.tokens):
            count += 1
            if count % 200 == 0:
                tick()
            word = self.next()
            if word == "package":
                self.package = self.next().lstrip(".")
                self.statement()
            elif word == "message":
                self.message(self.package, 0)
            elif word == "enum":
                self.enums.add(".".join(filter(None, (self.package, self.next()))))
                self.block()
            elif word == "service":
                self.service()
            elif word == ";":
                continue
            else:  # syntax, import, option, extend, edition
                self.at -= 1
                self.statement()

    def named(self, written: str) -> str:
        """The full name of a message as a method writes it."""
        if written.startswith("."):
            return written[1:]
        scoped = f"{self.package}.{written}" if self.package else written
        return scoped if scoped in self.messages or written not in self.messages else written


def parse(text: str) -> tuple[list[ParsedFunction], bool]:
    """(the methods of the services a ``.proto`` file defines, as functions
    of the catalog marked as gRPC's; whether there were more than are read)."""
    if len(text) > MAX_PROTO_CHARS:
        raise SpecParseError(
            f"This .proto file is longer than {MAX_PROTO_CHARS // (1024 * 1024)} MB; it was "
            "not read"
        )
    reader = _Reader(_tokens(text))
    reader.read()
    if not reader.methods:
        raise SpecParseError(
            "This .proto file defines no service with a method: nothing to list. (Messages "
            "alone describe data, not what can be called.)"
        )
    name_ok = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,200}$")
    out: list[ParsedFunction] = []
    for service, method, takes, gives, streaming in reader.methods:
        if not (name_ok.match(service) and name_ok.match(method)):
            continue
        full_service = f"{reader.package}.{service}" if reader.package else service
        taken = reader.named(takes)
        fields = []
        for held in reader.messages.get(taken, []):
            kind = held["type"]
            if kind.startswith("\0"):
                # A message is an object; an enum is written as one of its names.
                inner = reader.named(kind[1:])
                kind = "object" if inner in reader.messages else "string"
            fields.append({**held, "type": kind})
        out.append(
            ParsedFunction(
                name=f"{service}.{method}",
                method="GRPC",
                path=f"/{full_service}/{method}",
                params=fields,
                data_sensitivity=infer_sensitivity(
                    f"{service} {method} {' '.join(f['name'] for f in fields)}"
                ),
                business_rules=f"A {streaming} method." if streaming else "",
                source_section=full_service,
                transport=GRPC,
                request={"kind": "grpc", "input": taken, "output": reader.named(gives)},
            )
        )
    return out, reader.more
