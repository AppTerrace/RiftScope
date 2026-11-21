"""Whether a pattern a page wrote can be matched here without running away.

A form field's ``pattern`` is the target's own text, and the input tests match
values against it: to make a value the page would take, and to check one a
plan proposes (app/scanning/input_tests.py). Python's ``re`` backtracks and
has no timeout — ``(a+)+b`` against thirty letters does not come back — so a
page could stop a scan, or the request that stores a proposal, with one
attribute.

Two bounds keep a match short:

  - what is matched is short: at most :data:`MAX_VALUE_CHARS` characters,
    ASCII only (the engine's own values, and what a plan may propose);
  - the pattern is read first (:func:`compiled`), and one whose matching could
    take more than :data:`MAX_COST` attempts on a value that long is not used
    at all. The estimate is read off the parsed pattern: the choices a repeat
    has (how often it runs) multiply along a sequence, and a repeat of
    something that itself has choices multiplies them once per run — which is
    what makes ``(a+)+`` exponential. A repeat whose every run begins or ends
    with a character the repeats inside it cannot take (``( [a-z]+)*``, a
    version number's ``(\\.\\d+)*``) has nothing to divide between its runs,
    and is counted as what it is: the pairs of places a run can start and end.

The estimate errs towards refusing. A pattern that is refused is one the
engine treats as unreadable: it tests nothing about it, and says so.
"""

from __future__ import annotations

import re
import re._constants as _c
import re._parser as _parser
from functools import lru_cache
from typing import Any

# The longest pattern read, and the longest value ever matched against one.
MAX_PATTERN_CHARS = 200
MAX_VALUE_CHARS = 64
# The most attempts a match may be estimated to take.
MAX_COST = 2_000_000
_MAX_DEPTH = 12

_REPEATS: tuple[Any, ...] = (_c.MAX_REPEAT, _c.MIN_REPEAT) + (
    (_c.POSSESSIVE_REPEAT,) if hasattr(_c, "POSSESSIVE_REPEAT") else ()
)
_ATOMIC = getattr(_c, "ATOMIC_GROUP", None)

_ALL = frozenset(range(128))
_DIGITS = frozenset(range(ord("0"), ord("9") + 1))
_SPACES = frozenset(b" \t\n\r\f\v")
_WORD = (
    _DIGITS
    | frozenset(range(ord("a"), ord("z") + 1))
    | frozenset(range(ord("A"), ord("Z") + 1))
    | {ord("_")}
)
_CATEGORIES: dict[Any, frozenset[int]] = {
    _c.CATEGORY_DIGIT: _DIGITS,
    _c.CATEGORY_NOT_DIGIT: _ALL - _DIGITS,
    _c.CATEGORY_SPACE: _SPACES,
    _c.CATEGORY_NOT_SPACE: _ALL - _SPACES,
    _c.CATEGORY_WORD: _WORD,
    _c.CATEGORY_NOT_WORD: _ALL - _WORD,
}


class _TooCostly(Exception):
    pass


def _atom_set(op: Any, av: Any) -> frozenset[int] | None:
    """The ASCII characters a one-character piece of a pattern takes, or None
    when it is not one character, or cannot be read."""
    if op == _c.LITERAL:
        return frozenset({av}) if av < 128 else frozenset()
    if op == _c.NOT_LITERAL:
        return _ALL - {av}
    if op == _c.ANY:
        return _ALL
    if op != _c.IN:
        return None
    chars: set[int] = set()
    negate = False
    for iop, iav in av:
        if iop == _c.NEGATE:
            negate = True
        elif iop == _c.LITERAL:
            if iav < 128:
                chars.add(iav)
        elif iop == _c.RANGE:
            chars.update(range(iav[0], min(iav[1], 127) + 1))
        elif iop == _c.CATEGORY and iav in _CATEGORIES:
            chars |= _CATEGORIES[iav]
        else:
            return None
    return frozenset(_ALL - chars) if negate else frozenset(chars)


def _unwrapped(item: Any) -> list[Any]:
    """The pieces of a repeat's body, out of the group written around them."""
    nodes = list(item)
    while len(nodes) == 1 and nodes[0][0] == _c.SUBPATTERN:
        nodes = list(nodes[0][1][-1])
    return nodes


def _delimited(item: Any) -> bool:
    """Whether every run of this body begins — or every run ends — with one
    character that none of the repeats in it can take, the rest of it being
    single characters and repeats of single characters. Such runs cannot be
    cut any other way: there is nothing for backtracking to redistribute."""
    nodes = _unwrapped(item)
    if len(nodes) < 2:
        return False
    for edge, rest in ((nodes[0], nodes[1:]), (nodes[-1], nodes[:-1])):
        mark = _atom_set(*edge)
        if not mark:
            continue
        for op, av in rest:
            if op in _REPEATS:
                body = list(av[2])
                taken = _atom_set(*body[0]) if len(body) == 1 else None
                if taken is None or taken & mark:
                    break
            elif _atom_set(op, av) is None:
                break
        else:
            return True
    return False


def _cost(sub: Any, depth: int = 0) -> int:
    """An upper estimate of the ways ``sub`` can be tried against a value of
    MAX_VALUE_CHARS characters. Raises when it is beyond MAX_COST."""
    if depth > _MAX_DEPTH:
        raise _TooCostly
    total = 1
    for op, av in sub:
        cost = 1
        if op in _REPEATS:
            low, high, item = av
            narrowest, _widest = item.getwidth()
            if high > 1 and narrowest == 0:
                raise _TooCostly  # a repeat of what can match nothing
            runs = min(high, MAX_VALUE_CHARS)
            ways = runs - min(low, runs) + 1
            inner = _cost(item, depth + 1)
            if inner == 1:
                cost = ways
            elif _delimited(item):
                cost = MAX_VALUE_CHARS * MAX_VALUE_CHARS
            elif runs * inner.bit_length() > 64:
                raise _TooCostly
            else:
                cost = ways * inner**runs
        elif op == _c.SUBPATTERN:
            cost = _cost(av[-1], depth + 1)
        elif op == _c.BRANCH:
            cost = sum(_cost(branch, depth + 1) for branch in av[1])
        elif op in (_c.ASSERT, _c.ASSERT_NOT):
            _cost(av[1], depth + 1)  # tried once where it stands: bounded by itself
        elif _ATOMIC is not None and op == _ATOMIC:
            cost = _cost(av, depth + 1)
        elif op in (_c.GROUPREF, _c.GROUPREF_EXISTS):
            raise _TooCostly  # what a back-reference costs is not read here
        total *= cost
        if total > MAX_COST:
            raise _TooCostly
    return total


@lru_cache(maxsize=512)
def compiled(pattern: str) -> re.Pattern[str] | None:
    """``pattern`` as HTML means it — it must match the whole value — ready to
    match, or None when it is empty, too long, not a pattern Python reads, or
    one that could take too long (see the module's account of that)."""
    if not pattern or len(pattern) > MAX_PATTERN_CHARS:
        return None
    whole = f"(?:{pattern})"
    try:
        _cost(_parser.parse(whole, re.ASCII))
        return re.compile(whole, re.ASCII)
    except (_TooCostly, re.error, RecursionError, OverflowError, ValueError, IndexError):
        return None


class _NoExample(Exception):
    pass


# The characters an example is written with, the plainest first.
_PREFERRED = (
    "a1A" + "bcdefghijklmnopqrstuvwxyz" + "0234567890" + "BCDEFGHIJKLMNOPQRSTUVWXYZ" + " -_.@/:+#,"
)


def _pick(chars: frozenset[int]) -> str:
    for c in _PREFERRED:
        if ord(c) in chars:
            return c
    printable = sorted(c for c in chars if 32 < c < 127)
    if not printable:
        raise _NoExample
    return chr(printable[0])


def _build(sub: Any, grow: list[int], depth: int = 0) -> str:
    """One string ``sub`` takes, read off it piece by piece: every repeat
    as few times as it must — but for the first that can run longer, which
    makes up ``grow`` characters."""
    if depth > _MAX_DEPTH:
        raise _NoExample
    out: list[str] = []
    for op, av in sub:
        if op == _c.LITERAL:
            out.append(chr(av))
        elif op in (_c.NOT_LITERAL, _c.ANY, _c.IN):
            chars = _atom_set(op, av)
            if not chars:
                raise _NoExample
            out.append(_pick(chars))
        elif op in _REPEATS:
            low, high, item = av
            runs = low
            if grow[0] > 0 and high > low:
                one = len(_build(item, [0], depth + 1)) or 1
                runs += min(high - low, -(-grow[0] // one))
                grow[0] = 0
            if runs > MAX_VALUE_CHARS:
                raise _NoExample
            out.extend(_build(item, grow, depth + 1) for _ in range(runs))
        elif op == _c.SUBPATTERN:
            out.append(_build(av[-1], grow, depth + 1))
        elif op == _c.BRANCH:
            out.append(_build(av[1][0], grow, depth + 1))
        elif _ATOMIC is not None and op == _ATOMIC:
            out.append(_build(av, grow, depth + 1))
        elif op not in (_c.ASSERT, _c.ASSERT_NOT, _c.AT):
            raise _NoExample
    return "".join(out)


@lru_cache(maxsize=512)
def example(pattern: str, length: int = 0) -> str | None:
    """A value ``pattern`` takes, made from the pattern itself and at least
    ``length`` characters long — or None when none could be made: the pattern
    is not one that is read here, or asks for what this does not work out (a
    lookahead's conditions; the second of two alternatives). What is handed
    back has been matched against the pattern: it is an example, not a guess."""
    regex = compiled(pattern)
    if regex is None or length > MAX_VALUE_CHARS:
        return None
    try:
        tree = _parser.parse(f"(?:{pattern})", re.ASCII)
        text = _build(tree, [0])
        if len(text) < length:
            text = _build(tree, [length - len(text)])
    except (_NoExample, re.error, RecursionError, OverflowError, ValueError, IndexError):
        return None
    return text if len(text) >= length and matches(regex, text) else None


def matches(pattern: re.Pattern[str], value: str) -> bool:
    """Whether ``value`` is one the pattern takes. A value longer than what
    the estimate was made for, or not ASCII, is not matched at all: False."""
    if len(value) > MAX_VALUE_CHARS or not value.isascii():
        return False
    return pattern.fullmatch(value) is not None
