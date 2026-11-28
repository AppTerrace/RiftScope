"""The product catalogue: how a product, and its version, is recognised in what
a site sends (review item D8).

A product is recognised by its marks, one of:

    header + match     a response header and a pattern for its value; its one
                       group, when it has one, is the version
    cookie             a cookie's name
    path               a path a page links to or loads
    body + version     a text in the page, and a pattern for the version in
                       the 64 characters right after it
    script + folders   a script's file name; the folders a CDN files it under
    banner             a script's banner comment; its one group is the version

The built-in table is ``products.yaml`` beside this module: the file the Update
Server ships as ``web-rules/products.yaml``. An installed web-rules package
that carries a catalogue (kind ``ProductCatalog``) replaces it; without one,
the built-in table is what the engine reads.

Who reads it:

- the client-scripts check: its library table (script and banner marks);
- the banner check: the headers it reads, and the products a header or a body
  mark gives a version of, matched against the CVE feed by the product's
  ``cve_names`` — never one less precise than the feed's ranges, and never a
  CVE the generic reading of a banner already reported;
- the run's notes: each product recognised on the target's base page is a
  technology fact.

A pattern is matched only against bounded text — a header's first 512
characters, the 64 characters after a body mark, a script as the client
scripts check reads it — and is held at install to what the Update Server's
lint asks first: it compiles, it is short, it has at most one group, and no
unbounded repeat stands inside another.
"""

from __future__ import annotations

import os
import re
import re._constants as _c
import re._parser as _parser
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cached_property

import yaml

from app.scanning import jslibs

MARK_KINDS = ("header", "cookie", "path", "body", "script", "banner")
CATEGORIES = ("server", "language", "framework", "library", "cms", "platform")
MAX_PATTERN = 300
MAX_HEADER = 512
BODY_WINDOW = 64
MAX_PRODUCTS = 1000
MAX_MARKS = 20

_ID = re.compile(r"^prod\.[a-z0-9][a-z0-9._-]{0,63}$")
_HEADER = re.compile(r"^[a-z0-9][a-z0-9-]{0,99}$")
_COOKIE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$")
_PATH = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{1,199}$")
_SCRIPT = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_CVE_NAME = re.compile(r"^[a-z0-9][a-z0-9 ._:+/-]{0,99}$")
# A repeat that may run more often than this counts as unbounded.
_UNBOUNDED_ABOVE = 50
_REPEATS = tuple(
    op
    for op in (
        _c.MAX_REPEAT,
        _c.MIN_REPEAT,
        getattr(_c, "POSSESSIVE_REPEAT", None),
    )
    if op is not None
)
_ATOMIC = getattr(_c, "ATOMIC_GROUP", None)
_NEVER = re.compile(r"(?!)")


@dataclass(frozen=True)
class Mark:
    kind: str
    # The header, cookie, path, text or file name; "" for a banner.
    name: str = ""
    # A header's value, the text after a body mark, or a banner.
    pattern: re.Pattern[str] | None = None
    folders: tuple[str, ...] = ()


@dataclass(frozen=True)
class Product:
    id: str
    name: str
    category: str
    cve_names: tuple[str, ...]
    marks: tuple[Mark, ...]

    @property
    def key(self) -> str:
        """The product's name without "prod.": what a finding files it under,
        and what the script check calls a library ("jquery")."""
        return self.id.removeprefix("prod.")


@dataclass(frozen=True)
class Seen:
    """A product recognised, with the version the mark gave ("" for none)."""

    product: Product
    version: str
    mark: Mark
    # What the mark read: a header line, or the text a body mark found.
    shown: str = ""

    @property
    def label(self) -> str:
        return f"{self.product.name} {self.version}".strip()


# ── Reading a catalogue ──────────────────────────────────────────────────────


def _nested_unbounded(items, inside: bool = False) -> bool:
    """An unbounded repeat inside a repeat that can run more than once."""
    for op, av in items:
        if op in _REPEATS:
            _lo, hi, sub = av
            unbounded = hi == _c.MAXREPEAT or hi > _UNBOUNDED_ABOVE
            if inside and unbounded:
                return True
            if _nested_unbounded(sub, inside or hi > 1):
                return True
        elif op == _c.SUBPATTERN:
            if _nested_unbounded(av[-1], inside):
                return True
        elif op == _c.BRANCH:
            if any(_nested_unbounded(branch, inside) for branch in av[1]):
                return True
        elif op in (_c.ASSERT, _c.ASSERT_NOT):
            if _nested_unbounded(av[1], inside):
                return True
        elif _ATOMIC is not None and op == _ATOMIC and _nested_unbounded(av, inside):
            return True
    return False


def compile_pattern(pattern: object, where: str, *, groups: tuple[int, ...]) -> re.Pattern[str]:
    """A catalogue's pattern, held to what the Update Server's lint asks first.
    Raises ValueError saying what is wrong."""
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_PATTERN:
        raise ValueError(f"{where} must be a pattern of 1 to {MAX_PATTERN} characters")
    try:
        compiled = re.compile(pattern)
        parsed = _parser.parse(pattern)
    except (re.error, RecursionError) as e:
        raise ValueError(f"{where} does not compile: {e}") from e
    if compiled.groups not in groups:
        raise ValueError(f"{where} must have {' or '.join(map(str, groups))} capturing group(s)")
    try:
        nested = _nested_unbounded(parsed)
    except RecursionError:
        nested = True
    if nested:
        raise ValueError(f"{where} nests an unbounded repeat inside a repeat")
    return compiled


def _names(value: object, where: str, pattern: re.Pattern[str], limit: int) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError(f"{where} must be a list of at most {limit}")
    for item in value:
        if not isinstance(item, str) or not pattern.match(item):
            raise ValueError(f"{where} holds {str(item)[:40]!r}, not one in the form it takes")
    return tuple(value)


def _mark(item: object, where: str) -> Mark:
    if not isinstance(item, dict):
        raise ValueError(f"{where} must be a mapping")
    kinds = [k for k in MARK_KINDS if item.get(k) is not None]
    if len(kinds) != 1:
        raise ValueError(f"{where} is one of: {', '.join(MARK_KINDS)}")
    kind = kinds[0]
    value = item[kind]
    for extra, belongs in (("match", "header"), ("version", "body"), ("folders", "script")):
        if item.get(extra) not in (None, []) and kind != belongs:
            raise ValueError(f"{where}.{extra} goes with a {belongs} mark")
    if kind == "header":
        if not isinstance(value, str) or not _HEADER.match(value):
            raise ValueError(f"{where}.header must be a header name, lower case")
        match = item.get("match")
        pattern = (
            compile_pattern(match, f"{where}.match", groups=(0, 1)) if match is not None else None
        )
        return Mark(kind, value, pattern)
    if kind == "cookie":
        if not isinstance(value, str) or not _COOKIE.match(value):
            raise ValueError(f"{where}.cookie must be a cookie's name")
        return Mark(kind, value)
    if kind == "path":
        if not isinstance(value, str) or not _PATH.match(value):
            raise ValueError(f"{where}.path must be a path starting with /")
        return Mark(kind, value)
    if kind == "body":
        if (
            not isinstance(value, str)
            or not 4 <= len(value) <= 200
            or value != value.strip()
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
        ):
            raise ValueError(f"{where}.body must be text of 4 to 200 characters on one line")
        version = item.get("version")
        pattern = (
            compile_pattern(version, f"{where}.version", groups=(1,))
            if version is not None
            else None
        )
        return Mark(kind, value, pattern)
    if kind == "script":
        if not isinstance(value, str) or not _SCRIPT.match(value):
            raise ValueError(f"{where}.script must be a file name, lower case")
        folders = _names(item.get("folders"), f"{where}.folders", _SCRIPT, 10)
        return Mark(kind, value, None, folders)
    return Mark(kind, "", compile_pattern(value, f"{where}.banner", groups=(1,)))


def parse(spec: object, where: str = "") -> tuple[Product, ...]:
    """The products of a catalogue's ``spec``. Raises ValueError naming the
    entry and the field that is wrong. A field this engine does not know is
    ignored, so newer content can carry it."""
    items = spec.get("products") if isinstance(spec, dict) else None
    if not isinstance(items, list) or not items or len(items) > MAX_PRODUCTS:
        raise ValueError(f"{where}spec.products must list 1 to {MAX_PRODUCTS} products")
    out: list[Product] = []
    seen: set[str] = set()
    for i, item in enumerate(items):
        at = f"{where}products[{i}]"
        if not isinstance(item, dict):
            raise ValueError(f"{at} must be a mapping")
        pid = item.get("id")
        if not isinstance(pid, str) or not _ID.match(pid):
            raise ValueError(f"{at}.id must look like prod.nginx")
        if pid in seen:
            raise ValueError(f"{at}: {pid} is defined twice")
        seen.add(pid)
        name = item.get("name")
        if not isinstance(name, str) or not name.strip() or len(name) > 100:
            raise ValueError(f"{at}.name must be text of at most 100 characters")
        category = item.get("category")
        if category not in CATEGORIES:
            raise ValueError(f"{at}.category must be one of {', '.join(CATEGORIES)}")
        marks = item.get("marks")
        if not isinstance(marks, list) or not 0 < len(marks) <= MAX_MARKS:
            raise ValueError(f"{at}.marks must list 1 to {MAX_MARKS} marks")
        out.append(
            Product(
                id=pid,
                name=name.strip(),
                category=str(category),
                cve_names=_names(item.get("cve_names"), f"{at}.cve_names", _CVE_NAME, 10),
                marks=tuple(_mark(m, f"{at}.marks[{j}]") for j, m in enumerate(marks)),
            )
        )
    return tuple(out)


# ── The catalogue in use ─────────────────────────────────────────────────────


def _library(product: Product) -> jslibs._Known | None:
    """A product as the script check's library table holds one, when it has
    a script or a banner mark."""
    scripts = [m for m in product.marks if m.kind == "script"]
    banners = tuple(m.pattern for m in product.marks if m.kind == "banner" and m.pattern)
    if not scripts and not banners:
        return None
    return jslibs._Known(
        product.key,
        product.name,
        tuple(m.name for m in scripts),
        tuple(dict.fromkeys(f for m in scripts for f in m.folders)),
        banners or _NEVER,
        aliases=product.cve_names,
    )


@dataclass(frozen=True)
class Catalogue:
    products: tuple[Product, ...]
    # Where it comes from: "built-in", or the web-rules release it came with.
    source: str = "built-in"

    @cached_property
    def libraries(self) -> tuple[jslibs._Known, ...]:
        """The script check's library table, in the catalogue's order."""
        return tuple(lib for p in self.products if (lib := _library(p)) is not None)

    @cached_property
    def headers(self) -> tuple[str, ...]:
        """The response headers the banner check reads: those a mark names."""
        return tuple(
            dict.fromkeys(m.name for p in self.products for m in p.marks if m.kind == "header")
        )


def _builtin() -> Catalogue:
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "products.yaml")
    with open(path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    return Catalogue(parse(doc["spec"]), "built-in")


BUILTIN = _builtin()


def load(db) -> Catalogue:
    """The catalogue in use: the installed web-rules package's, if it carries
    one, else the built-in table."""
    from app.offline import packages

    layer = packages.layer(db, packages.WEB_RULES)
    products = layer.definitions.products if layer is not None else None
    if not products:
        return BUILTIN
    return Catalogue(products, f"{layer.source.package} {layer.source.version}")  # type: ignore[union-attr]


# ── Recognising ──────────────────────────────────────────────────────────────


def _cookie_names(headers: Mapping[str, str]) -> set[str]:
    from app.scanning.auth import split_set_cookie

    raw = headers.get("set-cookie", "")
    return {c.split("=", 1)[0].strip() for c in split_set_cookie(raw) if "=" in c}


def recognise(catalogue: Catalogue, headers: Mapping[str, str], body: str = "") -> list[Seen]:
    """The products the catalogue recognises in an answer: by its headers, its
    cookies, the paths its page names and the texts in it. One per product,
    the first mark that gives a version before any that does not."""
    lowered = {k.lower(): v for k, v in headers.items()}
    cookies = _cookie_names(lowered)
    found: dict[str, Seen] = {}
    for product in catalogue.products:
        for mark in product.marks:
            seen = _seen(product, mark, lowered, cookies, body)
            if seen is None:
                continue
            known = found.get(product.id)
            if known is None or (seen.version and not known.version):
                found[product.id] = seen
            if seen.version:
                break
    return list(found.values())


def _seen(
    product: Product, mark: Mark, headers: Mapping[str, str], cookies: set[str], body: str
) -> Seen | None:
    if mark.kind == "header":
        value = headers.get(mark.name)
        if value is None:
            return None
        value = value[:MAX_HEADER]
        if mark.pattern is None:
            return Seen(product, "", mark, f"{mark.name}: {value}")
        m = mark.pattern.search(value)
        if m is None:
            return None
        version = (m.group(1) or "") if mark.pattern.groups else ""
        return Seen(product, version, mark, f"{mark.name}: {value}")
    if mark.kind == "cookie":
        return Seen(product, "", mark, f"cookie {mark.name}") if mark.name in cookies else None
    if mark.kind == "path":
        return Seen(product, "", mark, mark.name) if mark.name in body else None
    if mark.kind == "body":
        at = body.find(mark.name)
        if at < 0:
            return None
        after = body[at + len(mark.name) : at + len(mark.name) + BODY_WINDOW]
        version = ""
        if mark.pattern is not None:
            m = mark.pattern.match(after)
            version = (m.group(1) or "") if m is not None else ""
        return Seen(product, version, mark, (mark.name + after).split(">", 1)[0][:200])
    return None  # scripts and banners: the client-scripts check reads them
