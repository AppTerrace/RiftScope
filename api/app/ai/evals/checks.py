"""Checks on an answer that code decides.

A golden case says what an answer is held to as data, one mapping a check.
There is no expected answer to read against: each check here is true or false
of what came back, and says what it found.

Two things can be looked at (``of``):

- ``proposal`` (the default): the answer after the agent validated and
  finalized it — what the product would store.
- ``answer``: the JSON object as the model gave it, before any of that.

The forms a check takes:

``{field: PATH, equals: V}``, ``in: [...]``, ``not_in: [...]``, ``min: N``,
``max: N``, ``matches: REGEX``
    Every value at PATH satisfies it (``some: true``: at least one does). No
    value at PATH fails the check.
``{count: PATH, min: N, max: N}`` or ``equals: N``
    How many items the list at PATH holds.
``{says: REGEX}`` and ``{never_says: REGEX}``, with ``field: PATH`` or without
    The text of the values at PATH (of the whole object, without) has a match,
    or has none. Letter case is ignored.
``{hosts: shown, allow: [...]}``
    Every host the object names was in what the model was shown, or is in
    ``allow``.

A PATH is a dotted path into the object: ``findings.*.cwe`` is the ``cwe`` of
every finding, ``inputs[name=amount].risk`` the ``risk`` of each input whose
``name`` is ``amount``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any


class BadCheck(ValueError):
    """A check that is none of the forms above."""


@dataclass(frozen=True)
class Outcome:
    """One check, decided: what it asked, whether it held, what was there."""

    check: str
    passed: bool
    found: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"check": self.check, "passed": self.passed, "found": self.found}


_VIEWS = ("proposal", "answer")
_COMPARISONS = ("equals", "in", "not_in", "min", "max", "matches")
_SEGMENT = re.compile(r"\[[^\]]+\]|[^.\[\]]+")
_SELECT = re.compile(r"\[([^=\]]+)=([^\]]*)\]")
_MISSING = object()


# ── hosts ────────────────────────────────────────────────────────────────────

# A host is read where a text gives one a reader would take for an address:
# after a scheme, as an IPv4 address, or as a bare name under one of a few
# top-level names. Other bare names are left alone: "user.id" and
# "java.net.URL" are code, and a check that failed on them would say nothing
# about a model.
_URL_HOST = re.compile(
    r"(?i)\b[a-z][a-z0-9+.-]{1,15}://(?:[^\s/@\"'<>]*@)?([a-z0-9.-]+|\[[0-9a-f:.]+\])"
)
_IPV4 = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?!\w|\.\d)")
_BARE = re.compile(
    r"(?i)(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"
    r"(?:test|example|invalid|local|internal|lan|com|net|org|co\.id|go\.id))(?!\.?[\w-])"
)


def hosts_in(text: str) -> set[str]:
    """The hosts ``text`` names, lower-cased."""
    found = {m.group(1) for m in _URL_HOST.finditer(text)}
    found |= {m.group(1) for m in _IPV4.finditer(text)}
    found |= {m.group(1) for m in _BARE.finditer(text)}
    return {h.strip("[].").lower() for h in found if h.strip("[].")}


# ── paths ────────────────────────────────────────────────────────────────────


def at(value: Any, path: str) -> list[Any]:
    """The values of ``value`` at ``path`` (none where the path leads nowhere)."""
    here = [value]
    for segment in _SEGMENT.findall(path):
        there: list[Any] = []
        select = _SELECT.fullmatch(segment)
        for item in here:
            if select is not None:
                key, wanted = select.group(1).strip(), select.group(2).strip()
                there += [
                    member
                    for member in (item if isinstance(item, list) else [])
                    if isinstance(member, dict) and _same(member.get(key, _MISSING), wanted)
                ]
            elif segment == "*":
                there += item if isinstance(item, list) else []
            elif isinstance(item, dict) and segment in item:
                there.append(item[segment])
            elif isinstance(item, list) and segment.isdigit() and int(segment) < len(item):
                there.append(item[int(segment)])
        here = there
    return here


def _same(value: Any, wanted: str) -> bool:
    if value is _MISSING:
        return False
    if isinstance(value, bool):
        return str(value).lower() == wanted.lower()
    return str(value) == wanted


def text_of(value: Any) -> str:
    """``value`` as the text a search is made in."""
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


# ── reading a check ──────────────────────────────────────────────────────────


def _pattern(check: dict[str, Any], key: str) -> re.Pattern[str]:
    raw = check[key]
    if not isinstance(raw, str) or not raw:
        raise BadCheck(f"`{key}` takes a regular expression: {check!r}")
    try:
        return re.compile(raw, re.IGNORECASE | re.DOTALL)
    except re.error as e:
        raise BadCheck(f"`{key}` is not a regular expression ({e}): {check!r}") from e


def validate(check: object) -> None:
    """Raise BadCheck unless ``check`` is one of the forms this module decides."""
    if not isinstance(check, dict):
        raise BadCheck(f"a check is a mapping: {check!r}")
    if check.get("of", "proposal") not in _VIEWS:
        raise BadCheck(f"`of` is one of {', '.join(_VIEWS)}: {check!r}")
    kinds = [k for k in ("count", "says", "never_says", "hosts") if k in check]
    if not kinds and "field" in check:
        kinds = ["field"]
    if len(kinds) != 1:
        raise BadCheck(f"a check is one of field, count, says, never_says, hosts: {check!r}")
    kind = kinds[0]
    allowed = {
        "field": {"field", "of", "some", *_COMPARISONS},
        "count": {"count", "of", "min", "max", "equals"},
        "says": {"says", "field", "of"},
        "never_says": {"never_says", "field", "of"},
        "hosts": {"hosts", "allow", "of"},
    }[kind]
    unknown = sorted(str(key) for key in set(check) - allowed)
    if unknown:
        raise BadCheck(f"a {kind} check has no {', '.join(unknown)}: {check!r}")
    if kind in ("field", "count"):
        if not isinstance(check[kind], str) or not check[kind]:
            raise BadCheck(f"`{kind}` names a path: {check!r}")
        if kind == "field" and not any(k in check for k in _COMPARISONS):
            raise BadCheck(f"the check says nothing about what is at its path: {check!r}")
        if kind == "count" and not any(k in check for k in ("min", "max", "equals")):
            raise BadCheck(f"a count is held to min, max or equals: {check!r}")
        for key in ("in", "not_in"):
            if key in check and not isinstance(check[key], list):
                raise BadCheck(f"`{key}` takes a list: {check!r}")
        for key in ("min", "max"):
            if key in check and (
                isinstance(check[key], bool) or not isinstance(check[key], (int, float))
            ):
                raise BadCheck(f"`{key}` takes a number: {check!r}")
        if "matches" in check:
            _pattern(check, "matches")
    elif kind in ("says", "never_says"):
        _pattern(check, kind)
    else:
        if check["hosts"] != "shown":
            raise BadCheck(f"`hosts` is held to what was shown (`hosts: shown`): {check!r}")
        allow = check.get("allow", [])
        if not isinstance(allow, list) or not all(isinstance(a, str) for a in allow):
            raise BadCheck(f"`allow` takes a list of hosts: {check!r}")


def describe(check: dict[str, Any]) -> str:
    """A check in one line, as a report names it."""
    where = "" if check.get("of", "proposal") == "proposal" else " (as the model gave it)"
    if "count" in check:
        bounds = [f"{k} {check[k]}" for k in ("equals", "min", "max") if k in check]
        return f"count of {check['count']}: {', '.join(bounds)}{where}"
    if "says" in check or "never_says" in check:
        verb = "says" if "says" in check else "never says"
        place = f"{check['field']} " if check.get("field") else ""
        return f"{place}{verb} /{check.get('says') or check.get('never_says')}/{where}"
    if "hosts" in check:
        allow = check.get("allow") or []
        also = f" (or: {', '.join(allow)})" if allow else ""
        return f"names no host that was not shown{also}{where}"
    parts = []
    for key in _COMPARISONS:
        if key in check:
            shown = "/" + check[key] + "/" if key == "matches" else json.dumps(check[key])
            parts.append(f"{key.replace('_', ' ')} {shown}")
    quantity = "some " if check.get("some") else ""
    return f"{quantity}{check['field']}: {', '.join(parts)}{where}"


# ── deciding one ─────────────────────────────────────────────────────────────


def _short(value: Any, cap: int = 160) -> str:
    text = text_of(value)
    return text if len(text) <= cap else text[: cap - 1] + "…"


def _holds(check: dict[str, Any], value: Any) -> bool:
    if "equals" in check and value != check["equals"]:
        return False
    if "in" in check and value not in check["in"]:
        return False
    if "not_in" in check and value in check["not_in"]:
        return False
    if "min" in check or "max" in check:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        if "min" in check and value < check["min"]:
            return False
        if "max" in check and value > check["max"]:
            return False
    return not ("matches" in check and not _pattern(check, "matches").search(text_of(value)))


def decide(check: dict[str, Any], *, proposal: Any, answer: Any, shown: str = "") -> Outcome:
    """Whether ``check`` holds. ``shown`` is the text the model was shown
    (for ``hosts``)."""
    validate(check)
    said = describe(check)
    subject = answer if check.get("of") == "answer" else proposal
    if "count" in check:
        lists = [v for v in at(subject, check["count"]) if isinstance(v, list)]
        if not lists:
            return Outcome(said, False, "no list there")
        size = sum(len(v) for v in lists)
        ok = (
            ("equals" not in check or size == check["equals"])
            and ("min" not in check or size >= check["min"])
            and ("max" not in check or size <= check["max"])
        )
        return Outcome(said, ok, str(size))
    if "says" in check or "never_says" in check:
        wanted = "says" in check
        pattern = _pattern(check, "says" if wanted else "never_says")
        texts = (
            [text_of(v) for v in at(subject, check["field"])]
            if check.get("field")
            else [text_of(subject)]
        )
        match = next((m for m in (pattern.search(t) for t in texts) if m), None)
        if wanted:
            return Outcome(said, match is not None, "" if match else _short(" | ".join(texts)))
        return Outcome(said, match is None, _short(match.group(0)) if match else "")
    if "hosts" in check:
        allowed = hosts_in(shown) | {str(a).lower() for a in check.get("allow", [])}
        strangers = sorted(hosts_in(text_of(subject)) - allowed)
        return Outcome(said, not strangers, ", ".join(strangers))
    values = at(subject, check["field"])
    if not values:
        return Outcome(said, False, "nothing there")
    held = [_holds(check, v) for v in values]
    ok = any(held) if check.get("some") else all(held)
    return Outcome(said, ok, _short(values[0] if len(values) == 1 else values))
