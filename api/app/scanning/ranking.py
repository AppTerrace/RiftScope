"""Which place first: what a name and a value suggest.

A run has more places than a test is sent to (app/scanning/place_probes.py
keeps forty), and they were taken in the order they were found, by kind. A
tester does not work down a list. A parameter called ``returnUrl`` is where
they try a redirect; ``file`` or ``template`` is where they try to climb out
of a directory; an ``id`` is where they try a quote. And a place where their
first value changed nothing at all is where they go last.

This module is that order, for the engine's own director
(app/ai/director.py): the built-in order every run has, with no model.

``Hints``
    For each family of tests, the names that suggest it. Two of the lists
    are the editable probe lists a scan already has
    (app/scanning/wordlists.py: the redirect and the reflection parameters);
    the others are built in here.

``ordered``
    The places of one family in the order they are tried: first those whose
    name or kind of value suggests the family, then the others, and last the
    places a marker changed nothing at (:func:`is_inert`: the page as it
    always is, and the marker nowhere in it). Within each, the
    order they came in is kept — so a caller's own order (by kind, by what a
    fact points at) still holds among equals.

Nothing here sends a request, and nothing here decides *whether* a place is
tested: an order only says which places a bound cuts off, and which are
tried while the budget is whole. A place is never dropped for its name. A
place that looks inert is tried last and not left out — a blind injection
changes nothing a page shows either.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from app.enums import DestructiveClass, TestClass
from app.scanning import answers

if TYPE_CHECKING:
    from app.scanning.wordlists import Wordlists

# Kinds of place (app/scanning/places.py), named here to keep this module free
# of that one's imports.
_HEADER, _PATH = "header", "path"

# ── what a name can suggest ──────────────────────────────────────────────────
REDIRECT = "redirect"  # it decides where a visitor is sent
FETCH = "fetch"  # the server fetches what it names
FILE = "file"  # it names a file or a template the server opens
TEMPLATE = "template"  # its text is drawn into a page or a message
LOOKUP = "lookup"  # it is looked up in a store: an identifier, a search
COMMAND = "command"  # it is handed to a tool on the server
REFLECTION = "reflection"  # it is shown again
GROUPS = (REDIRECT, FETCH, FILE, TEMPLATE, LOOKUP, COMMAND, REFLECTION)

BUILT_IN: dict[str, frozenset[str]] = {
    # REDIRECT and REFLECTION: the run's probe lists (:meth:`Hints.of`).
    REDIRECT: frozenset(),
    REFLECTION: frozenset(),
    FETCH: frozenset(
        {
            "url",
            "uri",
            "link",
            "src",
            "source",
            "image",
            "img",
            "avatar",
            "picture",
            "photo",
            "icon",
            "logo",
            "fetch",
            "webhook",
            "hook",
            "callback",
            "proxy",
            "feed",
            "rss",
            "remote",
            "import",
            "endpoint",
            "host",
            "site",
            "website",
            "domain",
        }
    ),  # fmt: skip
    FILE: frozenset(
        {
            "file",
            "filename",
            "filepath",
            "path",
            "pathname",
            "folder",
            "dir",
            "directory",
            "doc",
            "document",
            "attachment",
            "download",
            "include",
            "load",
            "read",
            "view",
            "page",
            "template",
            "tpl",
            "theme",
            "layout",
            "lang",
            "locale",
            "language",
        }
    ),  # fmt: skip
    TEMPLATE: frozenset(
        {
            "template",
            "tpl",
            "name",
            "title",
            "subject",
            "message",
            "msg",
            "text",
            "body",
            "content",
            "greeting",
            "preview",
            "description",
            "comment",
            "note",
        }
    ),  # fmt: skip
    LOOKUP: frozenset(
        {
            "id",
            "uid",
            "pid",
            "oid",
            "gid",
            "key",
            "ref",
            "no",
            "num",
            "number",
            "code",
            "q",
            "query",
            "search",
            "s",
            "term",
            "keyword",
            "filter",
            "where",
            "sort",
            "order",
            "orderby",
            "by",
            "column",
            "field",
            "category",
            "cat",
            "tag",
            "type",
            "user",
            "username",
            "email",
            "login",
            "account",
            "item",
            "product",
            "sku",
        }
    ),  # fmt: skip
    COMMAND: frozenset(
        {
            "cmd",
            "command",
            "exec",
            "execute",
            "run",
            "ping",
            "host",
            "hostname",
            "ip",
            "addr",
            "address",
            "domain",
            "target",
            "server",
            "port",
            "tool",
            "arg",
            "args",
            "option",
            "options",
            "file",
            "filename",
            "convert",
            "format",
        }
    ),  # fmt: skip
}

# The groups whose names suggest a family, by the family's value
# (a ``TestClass`` or a ``DestructiveClass``).
OF_FAMILY: dict[str, tuple[str, ...]] = {
    TestClass.OPEN_REDIRECT.value: (REDIRECT,),
    TestClass.OUT_OF_BAND.value: (FETCH, REDIRECT),
    TestClass.INPUT_REFLECTION.value: (REFLECTION, LOOKUP),
    TestClass.INJECTION_PROBES.value: (FILE, TEMPLATE),
    DestructiveClass.ACTIVE_SQL_INJECTION.value: (LOOKUP,),
    DestructiveClass.COMMAND_INJECTION.value: (COMMAND,),
}

# The kind of value seen at a place (``places.value_shape``) that suggests a
# group, whatever the place is called: a path's segment has no name.
_BY_VALUE: dict[str, tuple[str, ...]] = {
    "an address": (REDIRECT, FETCH),
    "a path or a file name": (FILE,),
    "a whole number": (LOOKUP,),
    "a UUID": (LOOKUP,),
}

_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
# A name is a few words. One of megabytes is not read past this.
MAX_NAME = 200


_TEMPLATED = re.compile(r"\{[^}/]*\}|:[A-Za-z_][A-Za-z0-9_]*|<[^>/]*>|(?<=/)\d+(?=/|$)")


def path_key(path: str) -> str:
    """A path as two spellings of it are compared: without its host and its
    query, a placeholder or a number in it as one mark, no case."""
    if "://" in path:
        path = "/" + path.split("://", 1)[1].partition("/")[2]
    path = _TEMPLATED.sub("{}", path.split("?")[0].split("#")[0]).rstrip("/")
    return (path or "/").casefold()


def words(name: str) -> tuple[str, ...]:
    """A name as its words, lower case: ``returnUrl``, ``return_url`` and
    ``return-url`` are all *return*, *url*. A field of a body is named by its
    path in the document (``user.address.city``): the words of its last
    part."""
    last = name[:MAX_NAME].rsplit(".", 1)[-1]
    return tuple(w.lower() for w in _WORD.findall(last))


@dataclass(frozen=True)
class Hints:
    """The names that suggest each group, for one run."""

    names: Mapping[str, frozenset[str]] = field(default_factory=lambda: dict(BUILT_IN))
    # What the target's design names (app/design/rules.py): the paths of the
    # functions a rule is about, and the fields a rule is about. A place
    # there is tried before any other — a rule a person approved says more
    # about where to look than a name does.
    design_paths: frozenset[str] = frozenset()
    design_fields: frozenset[str] = frozenset()

    @classmethod
    def of(cls, wordlists: Wordlists | None, rules: Iterable[Any] = ()) -> Hints:
        """With the run's own redirect and reflection parameters: what an
        administrator added to those lists, or a definition package
        delivered, counts here too. ``rules``: the rules of the target's
        design this run was handed."""
        names = dict(BUILT_IN)
        if wordlists is not None:
            names[REDIRECT] = frozenset(n.lower() for n in wordlists.redirect_params)
            names[REFLECTION] = frozenset(n.lower() for n in wordlists.reflection_params)
        paths: set[str] = set()
        fields: set[str] = set()
        for rule in rules:
            if not isinstance(rule, Mapping):
                continue
            for fn in rule.get("functions") or []:
                if isinstance(fn, Mapping) and fn.get("path"):
                    paths.add(path_key(str(fn["path"])))
            if rule.get("field"):
                fields.add("".join(words(str(rule["field"]))))
        return cls(names, frozenset(paths), frozenset(f for f in fields if f))

    def named_by_design(self, place: Any) -> bool:
        """Whether a rule of the target's design is about this place: its
        path is a function's a rule names, or it is a field a rule names."""
        if not self.design_paths and not self.design_fields:
            return False
        if isinstance(place, Mapping):
            path, name = str(place.get("path", "")), str(place.get("name", ""))
        else:
            path = str(getattr(place, "path", "") or getattr(place, "url", ""))
            name = str(getattr(place, "name", ""))
        if name and "".join(words(name)) in self.design_fields:
            return True
        return bool(path) and path_key(path) in self.design_paths

    def suggests(self, family: str, name: str, holds: str = "", kind: str = "") -> bool:
        """Whether a place called ``name``, where ``holds`` was seen, is one
        a tester would try this family at first.

        A name speaks only where the application chose it. The request
        headers a scan asks about are a short list of the engine's own
        choosing, the same for every target: their names say nothing of this
        one. A segment of a path has no name: what was seen there speaks."""
        groups = OF_FAMILY.get(family, ())
        if not groups or kind == _HEADER:
            return False
        if any(g in groups for g in _BY_VALUE.get(holds, ())):
            return True
        parts = () if kind == _PATH else words(name)
        if not parts:
            return False
        whole = "".join(parts)
        for group in groups:
            known = self.names.get(group, frozenset())
            if whole in known or any(p in known for p in parts):
                return True
            # ``userId``, ``order_id``, ``productid``: an identifier.
            if group == LOOKUP and (parts[-1] == "id" or whole.endswith("id")):
                return True
        return False


DEFAULT = Hints()


def _said_of(place: Any) -> tuple[str, str, str]:
    """A place, or its stored shape: what it is called, what it held, and
    what kind of place it is."""
    if isinstance(place, Mapping):
        return str(place.get("name", "")), str(place.get("holds", "")), str(place.get("kind", ""))
    from app.scanning.places import value_shape

    return (
        str(getattr(place, "name", "")),
        value_shape(str(getattr(place, "sample", ""))),
        str(getattr(place, "kind", "")),
    )


def ordered[T](
    family: str,
    found: Iterable[T],
    hints: Hints = DEFAULT,
    *,
    inert: Callable[[T], bool] | None = None,
) -> list[T]:
    """``found`` in the order the family is tried at them. Stable: among
    places the hints say the same of, the order they came in is kept."""

    def rank(place: T) -> int:
        if inert is not None and inert(place):
            return 2
        if hints.named_by_design(place):
            return -1
        name, holds, kind = _said_of(place)
        return 0 if hints.suggests(family, name, holds, kind) else 1

    return sorted(found, key=rank)


def is_inert(plain: Any, marked: Any, sent: str, sample: str = "") -> bool:
    """Whether a marker changed nothing: the place's request with the marker
    (``marked``) was answered as the page is with nothing under test
    (``plain``), and the marker is nowhere in the answer.

    Said only of what is sure: the same status, the same page piece for
    piece, and no trace of what was sent. A place that writes the marker
    back does something with it, and is not inert. A page that varies by
    itself — a token, a clock — is never called inert, and a place nothing
    is known of is not either."""
    if plain is None or marked is None:
        return False
    if getattr(plain, "status", None) != getattr(marked, "status", None):
        return False
    usual, got = plain.text or "", marked.text or ""
    if answers.written_back(got, sent, sample) != got:
        return False  # written back, in one spelling or another
    if not usual.strip() and not got.strip():
        return True
    return answers.pieces(got) == answers.pieces(usual)
