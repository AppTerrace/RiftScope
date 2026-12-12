"""Three tests sent through the mutations of a GraphQL API.

A GraphQL API does its writing through mutations, and an argument of a
mutation is to such an API what a form's field is to a page: where a value is
kept and shown to somebody else, where an address is fetched, where a value
is handed to a command. Nothing else of the engine reaches those places — no
form sends a mutation — so three of its tests are sent here as mutations,
each the harmless thing it is elsewhere:

  - **stored markup** — a marked value with the characters that end a context
    (``reflection.probe``: a marker, two quotes and an element named ``x``;
    no script) in the text arguments of a mutation that makes something. The
    round's pages are then read again for the marker standing unencoded, and
    drawn in the scan's browser where there is one, for the ``x`` standing as
    an element;
  - **fetch** — an address of RiftScope's callback listener in an argument
    that names an address (or in a host, a port and a path, between them).
    Whether a request for it arrives is the listener's to say;
  - **command** — a command that prints the product of two numbers, written
    after an argument that names a host, a path or a command. The product in
    the answer, twice with different numbers, is the finding. The command is
    an ``echo``: nothing is read, written or started, and no pause is asked
    for.

It is asked in two rounds, so that the plan a person approves names every
mutation that is sent (as app/scanning/api_properties.py does for a
property).

**Noting** (:func:`note`; part of the GraphQL check wherever it reads a
schema — nothing is sent for it and no key is needed). The mutations of the
schema are read and, by their names and the names and types of their
arguments, those each test would send are kept with the scan: names only.

**Sending** (:func:`check`; both keys, by POST). Only what the plan lists,
and of that only what the rules here still choose from the schema as it is
read at that moment: a plan cannot name its way past them.

What is never sent, whoever lists it:

  - a mutation whose name does not begin with a word for making something
    (create, add, post, …) or — for the fetch and the command — for asking
    something (import, fetch, check, …). One that changes or removes what is
    already there (update, edit, set, delete) could not be put back;
  - a mutation named for a deletion, a payment, a message to a person, an
    account, a password, a sign-in or a file, wherever in its name;
  - a mutation with an argument that names a file. Writing a file through
    one cannot be undone from here: that test is a person's;
  - a mutation with a required argument this cannot write (a list, a custom
    scalar, an input object within an input object).

**What it leaves.** A mutation is sent to see what it does with a value, and
doing what it does is part of that: what it makes — a post, a comment, an
imported document — is made, each time it is sent, and stays. Nothing here
can take it back (the mutation that would is one of those never sent), which
is why a run sends at most :data:`MAX_PER_TEST` mutations a test, why the
plan says how often each is sent, and why what is made carries the marker
``rs`` and nothing a visitor's browser would run.

A finding names the mutation and the argument. It holds no value of one but
the marker that was sent.
"""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from app.enums import Confidence, Severity
from app.scanning import exchanges, reflection
from app.scanning.normalize import RawFinding

if TYPE_CHECKING:
    from app.scanning.checks import CheckContext
    from app.scanning.graphql_check import _Endpoint
    from app.scanning.transport import ScopedResponse

STORED, FETCH, COMMAND = "stored_markup", "fetch", "command"
TESTS: tuple[str, ...] = (STORED, FETCH, COMMAND)
TITLES = {
    STORED: "stored markup",
    FETCH: "fetch of an address",
    COMMAND: "command in an argument",
}

# Mutations one run sends for one test, and the arguments of one mutation a
# test writes into.
MAX_PER_TEST = 3
MAX_ARGS = 2
# Pages read again for a stored value, and those of them drawn in the scan's
# browser.
MAX_SWEEP_PAGES = 12
MAX_DRAWN_PAGES = 4
# Where a run keeps what it noted, and what it sent (``Scan.engines["graphql"]``).
KEPT_UNDER = "mutations"
LEFT_UNDER = "mutations_left"
SENT_UNDER = "mutations_sent"
# What a finding's parameter begins with: "mutation:<name>.<argument>".
PARAM_PREFIX = "mutation:"
# Whose the callback listener's addresses the fetch test hands over are, in
# the run's out-of-band session (app/oast/session.py).
OOB_OWNER = "graphql_mutations"

_NAME = re.compile(r"[_A-Za-z]\w{0,100}")
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")

# The first word of a mutation that makes something new…
_MAKES = frozenset({"create", "add", "new", "post", "submit", "save", "write", "insert", "make"})
# …and of one that asks for something to be looked at or brought in.
_ASKS = frozenset(
    {
        "import", "fetch", "load", "check", "test", "ping", "lookup", "resolve", "preview",
        "validate", "scan", "crawl", "scrape", "download", "convert", "render",
    }
)  # fmt: skip
# Anywhere in a mutation's name: it is not sent.
_NEVER = frozenset(
    {
        "delete", "remove", "destroy", "drop", "purge", "clear", "wipe", "reset", "cancel",
        "revoke", "ban", "block", "disable", "deactivate", "archive", "pay", "payment",
        "charge", "refund", "transfer", "withdraw", "purchase", "order", "checkout",
        "invoice", "billing", "card", "send", "mail", "email", "notify", "notification",
        "invite", "sms", "message", "password", "passwd", "login", "logout", "signin",
        "signup", "register", "token", "session", "secret", "key", "approve", "reject",
        "publish", "deploy", "shutdown", "restart", "upload", "file", "user", "account",
        "admin", "role", "permission", "member", "subscription",
    }
)  # fmt: skip
# An argument that names a file: its mutation is a person's to test.
_FILE_ARGS = frozenset(
    {"file", "filename", "filepath", "upload", "attachment", "dir", "directory", "folder"}
)
# An argument that names an address…
_ADDRESS_ARGS = frozenset(
    {
        "url", "uri", "link", "href", "src", "source", "callback", "webhook", "feed", "rss",
        "site", "website", "endpoint", "proxy", "image", "img", "avatar", "remote",
    }
)  # fmt: skip
# …or the host of one, with the parts that go with it.
_HOST_ARGS = frozenset({"host", "hostname", "domain", "server"})
_PORT_ARGS = frozenset({"port"})
_SCHEME_ARGS = frozenset({"scheme", "protocol"})
_PATH_ARGS = frozenset({"path", "pathname"})
# An argument a tool on the server is likely to be run with, the likeliest first.
_TOOL_ARGS: tuple[frozenset[str], ...] = (
    frozenset({"cmd", "command", "exec", "shell", "arg", "args", "argument", "arguments"}),
    frozenset({"host", "hostname", "ip", "ipaddress", "addr", "address", "domain", "server"}),
    frozenset({"path", "pathname", "url", "uri", "target", "interface", "device"}),
    frozenset({"scheme", "protocol", "option", "options", "flag", "flags"}),
)
# A text argument that is not free text: a marked value says nothing there.
_NOT_TEXT = frozenset(
    {
        "id", "uuid", "slug", "key", "code", "type", "status", "kind", "mode", "format",
        "lang", "locale", "language", "sort", "order", "color", "colour", "date", "time",
        "ip", "email", "phone", "cursor", "token", "password", "secret",
    }
)  # fmt: skip
# Scalar fields of a mutation's answer that are asked for, a level.
_MAX_SELECTED = 8


def _words(name: str) -> list[str]:
    """``importPaste`` and ``import_paste`` as their words, lower case."""
    return [w.lower() for w in _WORD.findall(name)]


def _plain(name: str) -> str:
    """An argument's name as the lists above write one: ``avatar_url`` and
    ``avatarUrl`` are both about an ``avatar``'s ``url``."""
    return name.replace("_", "").lower()


def _is_address(name: str) -> bool:
    plain = _plain(name)
    return plain in _ADDRESS_ARGS or plain.endswith(("url", "uri"))


# ── The mutations of a schema ────────────────────────────────────────────────


@dataclass(frozen=True)
class _Arg:
    """One value a mutation takes that this can write: an argument, or a
    field of an argument that is an input object."""

    path: tuple[str, ...]
    kind: str  # "String", "ID", "Int", "Float", "Boolean" or "ENUM"
    sample: str  # as it is written in a query
    required: bool

    @property
    def name(self) -> str:
        return self.path[-1]

    @property
    def written(self) -> str:
        return ".".join(self.path)


@dataclass(frozen=True)
class Mutation:
    """A mutation this can write a call of."""

    name: str
    args: tuple[_Arg, ...]
    # Arguments that are input objects and have to be there.
    objects: frozenset[str]
    selection: str

    def arg(self, written: str) -> _Arg | None:
        return next((a for a in self.args if a.written == written), None)

    def call(self, values: dict[str, Any] | None = None) -> str:
        """The mutation with what it requires and with ``values`` — by an
        argument's written path, a string or a whole number — in their
        arguments."""
        given = values or {}
        opened = set(self.objects) | {p.split(".", 1)[0] for p in given if "." in p}
        top: dict[str, Any] = {name: {} for name in self.objects}
        for a in self.args:
            tested = a.written in given
            if not (a.required or tested):
                continue
            literal = json.dumps(given[a.written]) if tested else a.sample
            if len(a.path) == 1:
                top[a.path[0]] = literal
            elif a.path[0] in opened:
                top.setdefault(a.path[0], {})[a.path[1]] = literal
        parts = []
        for name, value in top.items():
            if isinstance(value, dict):
                inner = ", ".join(f"{k}: {v}" for k, v in value.items())
                parts.append(f"{name}: {{{inner}}}")
            else:
                parts.append(f"{name}: {value}")
        written = f"({', '.join(parts)})" if parts else ""
        return f"mutation {{ {self.name}{written}{self.selection} }}"


def _scalar_fields(type_: dict | None) -> list[str]:
    from app.scanning.graphql_check import _named

    out: list[str] = []
    for f in (type_ or {}).get("fields") or []:
        if not isinstance(f, dict) or f.get("args"):
            continue
        name = str(f.get("name") or "")
        kind, _type_name, _required = _named(f.get("type"))
        if kind in ("SCALAR", "ENUM") and _NAME.fullmatch(name):
            out.append(name)
    return out[:_MAX_SELECTED]


def _selection(ref: Any, types: dict[str, dict]) -> str:
    """What is asked of a mutation's answer: its scalar fields, and those of
    the first object it holds — where a command's output would stand."""
    from app.scanning.graphql_check import _named

    kind, name, _required = _named(ref)
    if kind in ("SCALAR", "ENUM"):
        return ""
    if kind != "OBJECT":
        return " { __typename }"
    answer = types.get(name) or {}
    parts = _scalar_fields(answer)
    for f in answer.get("fields") or []:
        if not isinstance(f, dict) or f.get("args"):
            continue
        inner_kind, inner_name, _r = _named(f.get("type"))
        inner = _scalar_fields(types.get(inner_name)) if inner_kind == "OBJECT" else []
        field_name = str(f.get("name") or "")
        if inner and _NAME.fullmatch(field_name):
            parts.append(f"{field_name} {{ {' '.join(inner)} }}")
            break
    return f" {{ {' '.join(parts)} }}" if parts else " { __typename }"


def _value(ref: Any, enums: dict[str, list[str]]) -> tuple[str, str] | None:
    """(kind, sample) of a type this can write a value of, else None."""
    from app.scanning.graphql_check import _is_list, _named, _sample

    if _is_list(ref):
        return None
    kind, name, _required = _named(ref)
    sample = _sample(kind, name, enums)
    if sample is None:
        return None
    return ("ENUM" if kind == "ENUM" else name), sample


def _input_fields(arg: str, inner: dict, enums: dict[str, list[str]]) -> list[_Arg] | None:
    """The fields of an input object this can write, or None where it
    requires one this cannot (a list, a custom scalar, another object)."""
    from app.scanning.graphql_check import _named

    out: list[_Arg] = []
    for f in inner.get("inputFields") or []:
        if not isinstance(f, dict):
            continue
        name = str(f.get("name") or "")
        _kind, _type_name, required = _named(f.get("type"))
        value = _value(f.get("type"), enums) if _NAME.fullmatch(name) else None
        if value is not None:
            out.append(_Arg((arg, name), value[0], value[1], required))
        elif required:
            return None
    return out


def mutations_of(schema: Any) -> tuple[list[Mutation], dict[str, int]]:
    """(the mutations of ``schema`` a call can be written of; how many there
    are in all and how many were left for a required argument that cannot be
    written)."""
    from app.scanning.graphql_check import _is_list, _named

    left = {"total": 0, "unwritable": 0}
    if not isinstance(schema, dict):
        return [], left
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
    mutation_type = types.get(str((schema.get("mutationType") or {}).get("name") or "")) or {}
    out: list[Mutation] = []
    for field in mutation_type.get("fields") or []:
        if not isinstance(field, dict):
            continue
        name = str(field.get("name") or "")
        if not _NAME.fullmatch(name) or name.startswith("__"):
            continue
        left["total"] += 1
        args: list[_Arg] = []
        objects: set[str] = set()
        writable = True
        for arg in field.get("args") or []:
            if not isinstance(arg, dict):
                continue
            arg_name = str(arg.get("name") or "")
            kind, type_name, required = _named(arg.get("type"))
            if not _NAME.fullmatch(arg_name):
                writable = False
                break
            value = _value(arg.get("type"), enums)
            if value is not None:
                args.append(_Arg((arg_name,), value[0], value[1], required))
                continue
            inner = types.get(type_name) if kind == "INPUT_OBJECT" else None
            fields = (
                None
                if inner is None or _is_list(arg.get("type"))
                else _input_fields(arg_name, inner, enums)
            )
            if fields is None:
                if required:
                    writable = False  # a required argument this cannot write
                    break
                continue
            args.extend(fields)
            if required:
                objects.add(arg_name)
        if not writable:
            left["unwritable"] += 1
            continue
        out.append(
            Mutation(name, tuple(args), frozenset(objects), _selection(field.get("type"), types))
        )
    return out, left


# ── Which of them each test would send ───────────────────────────────────────


def _refused_by_name(m: Mutation) -> str:
    """Why this mutation is never sent, by its name or an argument's ("" =
    it may be)."""
    words = _words(m.name)
    if not words or words[0] not in _MAKES | _ASKS:
        return "its name does not begin with a word for making or asking for something"
    named = next((w for w in words if w in _NEVER), "")
    if named:
        return f"it is named for what is not sent ('{named}')"
    if any(_plain(a.name) in _FILE_ARGS for a in m.args):
        return "it takes the name of a file: writing one cannot be undone from here"
    return ""


def _stored_args(m: Mutation) -> list[str]:
    if _words(m.name)[0] not in _MAKES:
        return []
    return [
        a.written
        for a in m.args
        if a.kind == "String"
        and not _is_address(a.name)
        and not set(_words(a.name)) & (_NOT_TEXT | _HOST_ARGS | _PORT_ARGS | _SCHEME_ARGS)
        and _plain(a.name) not in _PATH_ARGS
    ][:MAX_ARGS]


def _parts(m: Mutation) -> dict[str, str]:
    """A host and the path that goes with it — and a port and a scheme where
    the mutation takes them: an address handed over in parts, all of them
    arguments of one level. Empty where no host has a path beside it."""
    levels: dict[tuple[str, ...], dict[str, str]] = {}
    for a in m.args:
        found = levels.setdefault(a.path[:-1], {})
        plain = _plain(a.name)
        for part, names, kind in (
            ("host", _HOST_ARGS, "String"),
            ("path", _PATH_ARGS, "String"),
            ("port", _PORT_ARGS, "Int"),
            ("scheme", _SCHEME_ARGS, "String"),
        ):
            if plain in names and a.kind == kind:
                found.setdefault(part, a.written)
    return next((f for f in levels.values() if "host" in f and "path" in f), {})


def _fetch_args(m: Mutation) -> list[str]:
    whole = [a.written for a in m.args if a.kind == "String" and _is_address(a.name)]
    if whole:
        return whole[:MAX_ARGS]
    parts = _parts(m)
    return [parts["host"]] if parts else []


def _command_args(m: Mutation) -> list[str]:
    out: list[str] = []
    for names in _TOOL_ARGS:
        out += [
            a.written
            for a in m.args
            if a.kind == "String" and _plain(a.name) in names and a.written not in out
        ]
    return out[:MAX_ARGS]


_ARGS_OF = {STORED: _stored_args, FETCH: _fetch_args, COMMAND: _command_args}


def candidates(mutations: Sequence[Mutation]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Every (test, mutation, arguments) the rules choose, in the schema's
    order and not yet cut to a run's allowance; and how many mutations were
    left alone for their name, and how many no test has a use for."""
    out: list[dict[str, Any]] = []
    left = {"by_name": 0, "no_test": 0}
    for m in mutations:
        if _refused_by_name(m):
            left["by_name"] += 1
            continue
        mine = [
            {"test": test, "mutation": m.name, "arguments": args}
            for test in TESTS
            if (args := _ARGS_OF[test](m))
        ]
        if not mine:
            left["no_test"] += 1
        out += mine
    return out, left


def _allowance(found: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """``found`` cut to :data:`MAX_PER_TEST` mutations a test, and how many
    that left out."""
    kept: list[dict[str, Any]] = []
    count: dict[str, int] = {}
    for c in found:
        count[c["test"]] = count.get(c["test"], 0) + 1
        if count[c["test"]] <= MAX_PER_TEST:
            kept.append(c)
    return kept, len(found) - len(kept)


def note(schema: Any, ctx: CheckContext) -> int:
    """Keep with the run which mutations of ``schema`` each test would send
    (names only), and how many were left alone and why. Sends nothing.
    Returns how many mutations the schema has."""
    mutations, unwritable = mutations_of(schema)
    found, left = candidates(mutations)
    kept, over = _allowance(found)
    ctx.graphql[KEPT_UNDER] = kept
    ctx.graphql[LEFT_UNDER] = {**unwritable, **left, "over_allowance": over}
    return unwritable["total"]


# ── What a plan lists ────────────────────────────────────────────────────────


def planned(noted: Any) -> list[dict[str, Any]]:
    """What a plan lists of what a run noted: well-formed entries only, each
    (test, mutation) once, :data:`MAX_PER_TEST` a test."""
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for entry in noted if isinstance(noted, list) else []:
        if not isinstance(entry, dict):
            continue
        test, mutation = entry.get("test"), entry.get("mutation")
        arguments = entry.get("arguments")
        if test not in TESTS or not isinstance(mutation, str) or not _NAME.fullmatch(mutation):
            continue
        if not isinstance(arguments, list) or not arguments:
            continue
        names = [
            a
            for a in arguments
            if isinstance(a, str) and all(_NAME.fullmatch(p) for p in a.split("."))
        ][:MAX_ARGS]
        if not names or (test, mutation) in seen:
            continue
        seen.add((test, mutation))
        out.append({"test": test, "mutation": mutation, "arguments": names})
    return _allowance(out)[0]


def lists(document: Any, test: str) -> bool:
    """Whether a plan's document of mutations (``{"mutations", "pages"}``)
    lists one for ``test``."""
    listed = document.get("mutations") if isinstance(document, dict) else None
    return any(e["test"] == test for e in planned(listed))


def attacks_prints() -> tuple[str, ...]:
    """The ways a command that prints is written after a value: the command
    injection class's own (app/scanning/attacks.py)."""
    from app.scanning import attacks

    return attacks._PRINTS


def _command_sends() -> int:
    """How often the command test sends one mutation at most: once as it is,
    and for each argument every way of writing the command and once more."""
    return 1 + MAX_ARGS * (len(attacks_prints()) + 1)


def request_bound(listed: Sequence[dict[str, Any]], pages: int, browser: bool = True) -> int:
    """The most a run sends for ``listed``: each mutation as often as its
    test sends it, and the pages read again for a stored value — once by the
    scan's client, and the first of them drawn in its browser, whose requests
    are the page's own."""
    from app.scanning import render

    total = 0
    for entry in listed:
        if entry["test"] == STORED:
            total += 1
        elif entry["test"] == FETCH:
            total += len(entry["arguments"])
        else:
            total += _command_sends()
    if any(e["test"] == STORED for e in listed):
        swept = min(pages, MAX_SWEEP_PAGES)
        total += swept
        if browser:
            total += min(swept, MAX_DRAWN_PAGES) * render.MAX_REQUESTS_PER_PAGE
    return total


def with_listener(
    listed: Sequence[dict[str, Any]], listener: bool
) -> tuple[list[dict[str, Any]], int]:
    """``listed`` as a plan carries it where there is — or is not — a
    callback address to hand over: without one the fetch test has nothing to
    send, and its mutations are not listed. Returns how many that held back."""
    if listener:
        return list(listed), 0
    kept = [e for e in listed if e["test"] != FETCH]
    return kept, len(listed) - len(kept)


def plan_notes(
    listed: Sequence[dict[str, Any]], pages: int, *, browser: bool, held_back: int = 0
) -> list[str]:
    """What a reviewer is told of a plan that sends mutations: each one by
    name, what is written into which argument, how often it is sent, and what
    that leaves. ``held_back``: mutations of the fetch test that are not
    listed for want of a callback address."""
    unsent = (
        [
            f"GraphQL mutations, fetch of an address: {held_back} mutation(s) would be sent "
            "an address of RiftScope's callback listener, and none is configured "
            "(RS_OAST_PUBLIC_URL): they are not listed and not sent"
        ]
        if held_back
        else []
    )
    if not listed:
        return unsent

    def named(test: str) -> str:
        return "; ".join(
            f"{e['mutation']} ({', '.join(e['arguments'])})" for e in listed if e["test"] == test
        )

    notes = [
        "GraphQL MUTATIONS ARE SENT, each by name as listed here and no other. Each does "
        "what it does every time: WHAT IT MAKES — a post, a comment, an imported document — "
        "IS MADE AND STAYS; nothing here can take it back. Never sent, whoever lists it: a "
        "mutation that changes or removes what is already there, one named for a payment, "
        "a message, an account, a password or a file, and one that takes a file name. A "
        "mutation no longer in the schema as noted is not sent"
    ]
    if named(STORED):
        notes.append(
            f"GraphQL mutations, stored markup — {named(STORED)}: each is sent ONCE, with a "
            "marked value in the arguments named (a marker, two quotes and an element named "
            "'x' — no script). Up to "
            f"{min(pages, MAX_SWEEP_PAGES)} page(s) an earlier round saw are then read again "
            "for the marker"
            + (
                f", and the first {min(pages, MAX_SWEEP_PAGES, MAX_DRAWN_PAGES)} drawn in the "
                "scan's browser — where, for this only, a page's own script may POST the "
                "GraphQL endpoint a query (never a mutation), as such pages load what they show"
                if browser
                else ". No browser is installed here: a page that loads what it shows by "
                "script is not seen showing it, and the run says so"
            )
        )
    if named(FETCH):
        notes.append(
            f"GraphQL mutations, fetch of an address — {named(FETCH)}: each is sent once per "
            "argument named, with a RiftScope callback address in it (for a host argument, "
            "the listener's host, with its port and path in the arguments beside it). A "
            "request reaching the listener is the finding"
        )
    if named(COMMAND):
        notes.append(
            f"GraphQL mutations, command in an argument — {named(COMMAND)}: each is sent once "
            f"as it is, then up to {_command_sends() // MAX_ARGS} times per argument named "
            "with an echo command appended that prints the product of two numbers — at most "
            f"{_command_sends()} times a mutation. Nothing is read, written or started, and "
            "no pause is asked for"
        )
    return notes + unsent


# ── Sending ──────────────────────────────────────────────────────────────────


def _text(resp: ScopedResponse | None) -> str:
    return (resp.text or "") if resp is not None else ""


def _refused(resp: ScopedResponse | None) -> bool:
    """Whether a mutation was answered with a refusal to run it at all: no
    answer, or errors and nothing of the mutation."""
    from app.scanning.graphql_check import _json, _only_an_error

    return resp is None or _only_an_error(_json(resp)) or _json(resp) is None


def _param(mutation: str, argument: str) -> str:
    return f"{PARAM_PREFIX}{mutation}.{argument}"


def sent_key(test: str, mutation: str, argument: str) -> str:
    """How a run's record names one argument of one mutation one test wrote
    into: what "asked about again" is read from (app/findings_scope.py)."""
    return f"{test} {mutation}.{argument}"


TEST_OF_CWE = {"CWE-79": STORED, "CWE-918": FETCH, "CWE-78": COMMAND}


@dataclass
class _Planted:
    marker: str
    mutation: str
    argument: str
    proof: list
    found: bool = False


def _stored_finding(
    path: str, p: _Planted, where: str, how: str, evidence: str, sure: bool, proofs: list
) -> RawFinding:
    p.found = True
    return RawFinding(
        title=(
            f"Value stored by the mutation '{p.mutation}' ('{p.argument}') is written into "
            "a page as markup"
        ),
        description=(
            f"The mutation '{p.mutation}' of the GraphQL endpoint at {path} was sent a marked "
            f"value in its argument '{p.argument}'. The application kept it, and {where} "
            f"{how}. A value crafted for that place is parsed as markup or script in the "
            "browser of whoever opens the page: stored cross-site scripting. What was sent "
            "is a harmless marker with an element named 'x', not a script — a human must "
            "confirm what a script there can do, and who is shown the page. What the "
            "mutation made is still there."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH if sure else Confidence.MEDIUM,
        cwe="CWE-79",
        owasp_category="A03:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        endpoint=path,
        param=_param(p.mutation, p.argument),
        evidence=evidence,
        remediation=(
            "Write a stored value into a page as text (textContent, a template's escaping), "
            "never as markup (innerHTML, append of a string), encode it for the place it is "
            "written into when the page is built, and set a Content-Security-Policy that "
            "allows no inline script."
        ),
        proof=[*p.proof, *proofs],
        check="graphql.stored_markup",
    )


def _stored(
    endpoint: _Endpoint,
    chosen: list[tuple[Mutation, list[str]]],
    pages: Sequence[str],
    ctx: CheckContext,
    sent: list[str],
) -> Iterator[RawFinding]:
    from app.scanning import checks

    client = endpoint.client
    planted: list[_Planted] = []
    for m, arguments in chosen:
        values: dict[str, Any] = {}
        mine: list[_Planted] = []
        for argument in arguments:
            marker = f"rsgql{secrets.token_hex(4)}"
            values[argument] = reflection.probe(marker)
            mine.append(_Planted(marker, m.name, argument, []))
        resp = endpoint.send({"query": m.call(values)})
        sent += [sent_key(STORED, m.name, a) for a in arguments]
        if _refused(resp):
            ctx.limits.append(
                f"the mutation '{m.name}' did not take the marked value (it answered an "
                "error, or nothing): whether it keeps one was not seen"
            )
            continue
        for p in mine:
            p.proof = exchanges.proof(resp, f"the mutation, sent with a marked value ({p.marker})")
        planted += mine
    if not planted:
        return
    origin = checks._origin(endpoint.url)
    swept: list[str] = []
    calls: list[str] = []  # the pages whose own text names the endpoint
    for page in dict.fromkeys(pages):
        if len(swept) >= MAX_SWEEP_PAGES:
            break
        if checks._origin(page) != origin:
            continue
        swept.append(page)
        resp = checks._safe_get(client, page)
        if resp is None or resp.status != 200 or not resp.text:
            continue
        if "html" not in resp.headers.get("content-type", "").lower():
            continue
        if endpoint.path in resp.text:
            calls.append(page)
        where = urlsplit(page).path or "/"
        for p in planted:
            if p.found or p.marker not in resp.text.lower():
                continue
            hit = reflection.worst(reflection.find(resp.text, p.marker))
            if hit is None:
                continue
            unsure = hit.context in ("comment", "text-element") or (
                hit.context == "tag" and bool(hit.attr) and not hit.raw
            )
            yield _stored_finding(
                endpoint.path,
                p,
                f"the page {where}",
                f"holds it {hit.describe().split(';')[0]}, with the characters that end "
                "that context left as they were sent",
                f"POST {endpoint.path}, mutation '{p.mutation}' with {p.argument} = "
                f"{reflection.probe(p.marker)!r}; then GET {where} -> HTTP {resp.status}, "
                f"and the page holds the value {hit.describe()}",
                not unsure,
                exchanges.proof(resp, "the page, read again: it holds the value as sent"),
            )
    browser = ctx.browser[0] if ctx.browser else None
    waiting = [p for p in planted if not p.found]
    if browser is None or not waiting:
        if waiting and browser is None and swept:
            ctx.limits.append(
                "the pages were read for the stored value and not drawn: the scan has no "
                "browser here, and a page that gets what it shows by a script of its own "
                "was not seen showing it"
            )
        return
    # Drawn first: the pages that name the endpoint, which are the ones a
    # script of their own most likely fills from it.
    for page in [*calls, *(p for p in swept if p not in calls)][:MAX_DRAWN_PAGES]:
        waiting = [p for p in planted if not p.found]
        if not waiting:
            break
        shown = browser.shown(page, [p.marker for p in waiting], endpoint.path)
        if shown is None:
            ctx.limits.append(
                "the scan's browser stopped while the pages were drawn for the stored value: "
                "the pages after that were not seen as a visitor sees them"
            )
            break
        where = urlsplit(page).path or "/"
        for p in waiting:
            parent = shown.get(p.marker)
            if parent is None:
                continue
            yield _stored_finding(
                endpoint.path,
                p,
                f"the page {where}, drawn in a browser,",
                "shows it with the element that was sent standing as an element"
                + (f" (inside <{parent}>)" if parent else "")
                + ": the page's script wrote the value into the document as markup",
                f"POST {endpoint.path}, mutation '{p.mutation}' with {p.argument} = "
                f"{reflection.probe(p.marker)!r}; then {where} drawn in the scan's browser: "
                f"the document holds an <x> element directly after the text {p.marker!r}"
                + (f", inside <{parent}>" if parent else ""),
                True,
                [],
            )


def _listener(ctx: CheckContext, mutations: int) -> Any:
    """The run's out-of-band session where an address can be handed over,
    else None — and why not, said once."""
    oob = ctx.oob
    if oob is None:
        ctx.gaps.append(
            f"the fetch test of {mutations} mutation(s) was not sent: no callback address "
            "is configured (RS_OAST_PUBLIC_URL), so there was nothing to hand over"
        )
        return None
    if not oob.listening():
        ctx.gaps.append(
            f"the fetch test of {mutations} mutation(s) was not sent: the callback listener "
            "is not running (python -m app.oast), and nobody would have heard a fetch"
        )
        return None
    return oob


def _in_parts(m: Mutation, address: str) -> dict[str, Any] | None:
    """``address`` as the host, the path and — where the mutation takes them
    — the port and the scheme of ``m``'s arguments. None where it cannot be
    written that way: the listener's port is not the scheme's own and the
    mutation takes none."""
    parts = _parts(m)
    if not parts:
        return None
    split = urlsplit(address)
    default = 443 if split.scheme == "https" else 80
    port = split.port or default
    values: dict[str, Any] = {parts["host"]: split.hostname or "", parts["path"]: split.path}
    if "port" in parts:
        values[parts["port"]] = port
    elif port != default:
        return None
    if "scheme" in parts:
        values[parts["scheme"]] = split.scheme
    elif split.scheme != "http":
        return None
    return values


def _fetch(
    endpoint: _Endpoint,
    chosen: list[tuple[Mutation, list[str]]],
    ctx: CheckContext,
    sent: list[str],
) -> Iterator[RawFinding]:
    oob = _listener(ctx, len(chosen))
    if oob is None:
        return
    proofs: dict[str, list] = {}
    for m, arguments in chosen:
        for argument in arguments:
            a = m.arg(argument)
            if a is None:
                continue
            whole = _is_address(a.name)
            planted = oob.plant(
                endpoint.path,
                _param(m.name, argument),
                f"the mutation '{m.name}' with "
                + (f"{argument} = {{url}}" if whole else "the parts of {url} in its arguments"),
                owner=OOB_OWNER,
            )
            values = {argument: planted.url} if whole else _in_parts(m, planted.url)
            if values is None:
                oob.planted.pop(planted.token, None)
                ctx.limits.append(
                    f"the mutation '{m.name}' takes a host and no port or scheme, and the "
                    "callback listener's are not the usual ones: its address could not be "
                    "handed over"
                )
                continue
            resp = endpoint.send({"query": m.call(values)})
            sent.append(sent_key(FETCH, m.name, argument))
            if resp is not None:
                ctx.target_ips.update(resp.resolved_ips or ())
                proofs[planted.token] = exchanges.proof(
                    resp, "the mutation, sent with the callback listener's address"
                )
    if oob.unanswered_of(OOB_OWNER):
        oob.wait()
    # Its own addresses only: what another check handed over is that check's
    # to ask after, and to file in its own words.
    for planted, hits in oob.heard(OOB_OWNER, settled=True, target_ips=ctx.target_ips):
        yield fetch_finding(planted, hits, ctx.target_ips, proofs.get(planted.token, []))


def fetch_finding(
    planted: Any, hits: list, target_ips: set[str], proof: list | None = None, *, late: str = ""
) -> RawFinding:
    """The finding of one mutation whose callback address was called back:
    fetched (a request arrived), or only looked up by name — which is weaker
    and is filed as a lead (app/scanning/active_probes.py says why). ``late``:
    a sentence for the evidence, where the callback came after the run."""
    from app.scanning import active_probes

    mutation, _, argument = planted.param[len(PARAM_PREFIX) :].partition(".")
    path = planted.endpoint
    if active_probes.only_looked_up(hits):
        first = hits[0]
        waited = max(0.0, (first.received_at - planted.at).total_seconds())
        return RawFinding(
            title=(
                f"Mutation '{mutation}' has the name it is handed looked up "
                "(possible request forgery)"
            ),
            description=(
                f"The mutation '{mutation}' of the GraphQL endpoint at {path} was sent an "
                f"address of RiftScope's callback listener in '{argument}', written with a "
                "name of its own. No request for the address arrived, but the name was "
                "looked up: something that was given the value resolves names it finds "
                "there. A server that does may fetch addresses only it can reach while "
                "being kept from reaching the listener; it can also be something beside "
                "the application that reads what it was sent. The lookup came from a "
                "resolver, so who asked cannot be told from here. A human must confirm "
                "whether the mutation fetches what it is handed. What the mutation made is "
                "still there."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.LOW,
            cwe="CWE-918",
            owasp_category="A10:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:L/A:N",
            endpoint=path,
            param=planted.param,
            evidence=(
                f"Sent {planted.sent}. {active_probes._after(waited)} later the callback "
                f"listener's DNS responder was asked for {first.path} by "
                f"{first.remote_addr or 'an unknown address'} (a resolver's address, as a "
                "rule). No request for the address arrived." + late
            ),
            proof=proof or [],
            check="graphql.name_looked_up",
        )
    lookups = sum(1 for h in hits if h.kind == "dns")
    hits = [h for h in hits if h.kind != "dns"]
    first = hits[0]
    from_target = first.remote_addr in target_ips
    waited = max(0.0, (first.received_at - planted.at).total_seconds())
    return RawFinding(
        title=(
            f"Mutation '{mutation}' fetches the address it is handed (server-side request forgery)"
        ),
        description=(
            f"The mutation '{mutation}' of the GraphQL endpoint at {path} was "
            f"sent an address of RiftScope's callback listener in '{argument}', and a "
            "request for it arrived there: the server fetches the address it is handed. "
            "Pointed at an address only the server can reach — an internal service, a "
            "cloud metadata endpoint — the same fetch is made from inside. "
            + (
                "The request came from the target's own address. "
                if from_target
                else "The request came from an address that is not the one the target "
                "answers at: an outbound gateway, as a rule — or something else that "
                "reads the target's traffic and opens what it finds there. "
            )
            + "A human must confirm what the fetch can reach and whether its answer is "
            "shown. What the mutation made is still there."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH if from_target else Confidence.MEDIUM,
        cwe="CWE-918",
        owasp_category="A10:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
        endpoint=path,
        param=planted.param,
        evidence=(
            f"Sent {planted.sent}. {active_probes._after(waited)} later the callback "
            f"listener received {first.method} {first.path} from "
            f"{first.remote_addr or 'an unknown address'}"
            + (f" (User-Agent: {first.user_agent})" if first.user_agent else "")
            + (f"; {len(hits)} request(s) in all." if len(hits) > 1 else ".")
            + (f" Its name was looked up by DNS as well ({lookups} lookup(s))." if lookups else "")
            + late
        ),
        proof=proof or [],
        check="graphql.address_fetched",
    )


def _printed(
    endpoint: _Endpoint, m: Mutation, argument: str, base: str, tail: str, usual: str
) -> tuple[str, list] | None:
    """Evidence that the command in ``tail`` ran and what it printed came
    back in the mutation's answer, and the exchange that shows it."""
    from app.scanning import attacks

    a, b = attacks._number(), attacks._number()
    product = str(a * b)
    if product in usual:
        return None
    value = base + tail.format(a=a, b=b)
    resp = endpoint.send({"query": m.call({argument: value})})
    text = _text(resp)
    if resp is None or product not in text:
        return None
    at = text.find(product)
    return (
        f"POST {endpoint.path}, mutation '{m.name}' with {argument} = {value!r} -> HTTP "
        f"{resp.status}, and the answer holds {product} ({a} × {b}): "
        f"{text[max(0, at - 60) : at + len(product) + 60]!r}",
        exchanges.proof(resp, f"the answer holds {product}, the product of {a} and {b}"),
    )


def _command(
    endpoint: _Endpoint,
    chosen: list[tuple[Mutation, list[str]]],
    ctx: CheckContext,
    sent: list[str],
) -> Iterator[RawFinding]:
    for m, arguments in chosen:
        usual = endpoint.send({"query": m.call()})
        if usual is None:
            ctx.limits.append(
                f"the mutation '{m.name}' gave no answer as it is: no command was written "
                "after its arguments"
            )
            continue
        for argument in arguments:
            a = m.arg(argument)
            if a is None:
                continue
            sent.append(sent_key(COMMAND, m.name, argument))
            finding = _command_in(endpoint, m, argument, json.loads(a.sample), _text(usual))
            if finding is not None:
                yield finding
                break  # shown for this mutation: it is not sent for another argument


def _command_in(
    endpoint: _Endpoint, m: Mutation, argument: str, base: str, usual: str
) -> RawFinding | None:
    """Each way of writing the command after one argument's value, until one
    prints: that one once more, and the finding where it prints again."""
    from app.scanning import attacks

    for tail in attacks._PRINTS:
        first = _printed(endpoint, m, argument, base, tail, usual)
        if first is None:
            continue
        again = _printed(endpoint, m, argument, base, tail, usual)
        if again is None:
            return None  # it came back once and not again: not a command's doing
        return RawFinding(
            title=f"Command injection in the argument '{argument}' of the mutation '{m.name}'",
            description=(
                f"The value of '{argument}' is placed into a command the server runs when "
                f"the mutation '{m.name}' of the GraphQL endpoint at {endpoint.path} is "
                "sent. A command written after the value ran, and what it printed came back "
                "in the answer: the product of two numbers that were sent apart, twice with "
                "different numbers. Whoever can do that runs commands as the application "
                "does. The command was an echo; nothing else was run. What the mutation "
                "made each time it was sent is still there."
            ),
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            cwe="CWE-78",
            owasp_category="A03:2021",
            cvss_vector=attacks._CRITICAL,
            endpoint=endpoint.path,
            param=_param(m.name, argument),
            evidence=first[0] + "\n" + again[0],
            proof=[*first[1], *again[1]],
            check="graphql.command_injection",
        )
    return None


def check(
    endpoint: _Endpoint,
    schema: Any,
    listed: Any,
    pages: Sequence[str],
    ctx: CheckContext,
) -> Iterator[RawFinding]:
    """Send what the plan lists — of it, what the rules here still choose
    from ``schema`` as it was just read. Refused by the transport without the
    destructive authorization; what was written into is kept with the run."""
    wanted = planned(listed)
    if not wanted:
        return
    sent: list[str] = []
    ctx.graphql[SENT_UNDER] = sent
    if not endpoint.by_post:
        ctx.gaps.append(
            f"the mutations this plan lists were not sent: the GraphQL endpoint at "
            f"{endpoint.path} was not asked by POST, and a mutation is sent no other way"
        )
        return
    mutations, _left = mutations_of(schema)
    by_name = {m.name: m for m in mutations}
    still, _counts = candidates(mutations)
    choose = {(c["test"], c["mutation"]): c["arguments"] for c in still}
    chosen: dict[str, list[tuple[Mutation, list[str]]]] = {t: [] for t in TESTS}
    gone: list[str] = []
    for entry in wanted:
        now = choose.get((entry["test"], entry["mutation"]))
        arguments = [a for a in entry["arguments"] if now is not None and a in now]
        if not arguments:
            gone.append(entry["mutation"])
            continue
        chosen[entry["test"]].append((by_name[entry["mutation"]], arguments))
    if gone:
        ctx.limits.append(
            "not sent, since the schema no longer holds them as they were noted: the "
            f"mutation(s) {', '.join(dict.fromkeys(gone))}"
        )
    if chosen[STORED]:
        yield from _stored(endpoint, chosen[STORED], pages, ctx, sent)
    if chosen[COMMAND]:
        yield from _command(endpoint, chosen[COMMAND], ctx, sent)
    if chosen[FETCH]:
        # Last: what it hands over is given its time to be fetched.
        yield from _fetch(endpoint, chosen[FETCH], ctx, sent)
