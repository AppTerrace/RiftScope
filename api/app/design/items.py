"""What a design document says, as items — and the check that it says it.

An item is one of nine kinds:

    function     something the application does, perhaps at an address
    role         a kind of user: "Desk staff", "Customer"
    permission   who may, or may not, do something
    ownership    whose an object is: "a customer sees only their own parcels"
    input_rule   what a field may hold, or who may set it
    flow         steps in an order: "a parcel is paid before it is handed over"
    limit        how often, how many, how long: "a coupon is used once"
    integration  what the application calls or takes in: a webhook, an upload
    technology   what it is built with: "sessions are JWT"

Every item carries **the sentence it came from, word for word** (its
``quote``). Code looks that sentence up in the section the reader was handed
(:func:`grounded`); an item whose sentence is not there is dropped and
counted. This is the whole reason a small model may do the reading: it can
misread a sentence, which a person sees beside the sentence, but it cannot
make a rule up without code noticing.

Beside its words an item has **parts a check can use** (``attributes``): the
role it is about, an address, a field, the rule and its value. They are
plain short strings, each checked here; a part that is not what it should be
is left empty, never guessed.

Nothing here calls a model.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.design.sections import normalized

FUNCTION = "function"
ROLE = "role"
PERMISSION = "permission"
OWNERSHIP = "ownership"
INPUT_RULE = "input_rule"
FLOW = "flow"
LIMIT = "limit"
INTEGRATION = "integration"
TECHNOLOGY = "technology"
KINDS = (
    FUNCTION, ROLE, PERMISSION, OWNERSHIP, INPUT_RULE, FLOW, LIMIT, INTEGRATION, TECHNOLOGY,
)  # fmt: skip

KIND_TITLE = {
    FUNCTION: "Function",
    ROLE: "Role",
    PERMISSION: "Permission",
    OWNERSHIP: "Ownership",
    INPUT_RULE: "Input rule",
    FLOW: "Flow",
    LIMIT: "Limit",
    INTEGRATION: "Integration",
    TECHNOLOGY: "Technology",
}
# The kinds that state something the application must hold to: what a scan
# can test, and what the rule ledger counts (app/design/rules.py). The
# others describe the application and help find where a rule applies.
RULE_KINDS = (PERMISSION, OWNERSHIP, INPUT_RULE, FLOW, LIMIT)

PENDING, APPROVED, EXCLUDED = "pending", "approved", "excluded"
STATUSES = (PENDING, APPROVED, EXCLUDED)
BY_MODEL, BY_BUILT_IN, BY_PERSON = "model", "built-in", "person"

# What a rule says, by kind. "" where the reader could not say.
RULES: dict[str, tuple[str, ...]] = {
    # only: nobody but the role may; allow: the role may; deny: it may not.
    PERMISSION: ("only", "allow", "deny"),
    # own: an object is its owner's alone.
    OWNERSHIP: ("own",),
    # min, max: a number's bounds. length_min, length_max: a text's. one_of:
    # a set of values (comma-separated). format: a named shape. required:
    # it must be given. set_only_by: only the role may set it.
    INPUT_RULE: (
        "min",
        "max",
        "length_min",
        "length_max",
        "one_of",
        "format",
        "required",
        "set_only_by",
    ),  # fmt: skip
    # before: one step comes before another. once: it happens once.
    FLOW: ("before", "once"),
    # at_most: so many (in a time, where the value says). once: one time.
    LIMIT: ("at_most", "once", "expires"),
    INTEGRATION: ("calls_out", "upload", "import", "email", "callback"),
}

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
PARTS = ("role", "method", "path", "function", "field", "rule", "value")

MAX_STATEMENT = 400
MAX_QUOTE = 800
MIN_QUOTE = 12
MAX_PART = 160
MAX_PATH = 300
MAX_ITEMS_A_SECTION = 40

_PLAIN = re.compile(r"[\x00-\x1f\x7f  ]")
_PATH = re.compile(r"^/[^\s<>\"'`\\]*$")

# The shape a reader's answer is held to where the provider can hold one
# (app/ai/providers/anthropic.py): flat, every part a string.
ANSWER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "items": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": list(KINDS)},
                    "statement": {"type": "string"},
                    "quote": {"type": "string"},
                    **{part: {"type": "string"} for part in PARTS},
                },
                "required": ["kind", "statement", "quote", *PARTS],
                "additionalProperties": False,
            },
        }
    },
    "required": ["items"],
    "additionalProperties": False,
}


@dataclass
class Item:
    """One item as it is stored (``design_items``)."""

    kind: str
    statement: str
    quote: str
    attributes: dict[str, str] = field(default_factory=dict)

    def key(self) -> tuple[str, ...]:
        """What makes two items the same item."""
        a = self.attributes
        return (
            self.kind,
            normalized(self.quote),
            normalized(a.get("role", "")),
            normalized(a.get("field", "")),
            a.get("rule", ""),
            a.get("method", ""),
            a.get("path", ""),
        )


def _plain(value: object, limit: int) -> str:
    """One line of plain text, cut to size ("" for what is no text)."""
    if not isinstance(value, str):
        return ""
    return re.sub(r"\s+", " ", _PLAIN.sub(" ", value)).strip()[:limit]


def grounded(quote: str, section_text: str) -> bool:
    """Whether ``quote`` stands in ``section_text``, as text is compared
    (app/design/sections.py: one form of each character, white space as one
    space, no case). A quote too short to be a sentence grounds nothing."""
    wanted = normalized(quote)
    return len(wanted) >= MIN_QUOTE and wanted in normalized(section_text)


def clean_attributes(kind: str, raw: object) -> dict[str, str]:
    """The parts of an item, each checked: a part that is not what it should
    be is left out."""
    given = raw if isinstance(raw, dict) else {}
    out: dict[str, str] = {}
    role = _plain(given.get("role"), MAX_PART)
    if role:
        out["role"] = role
    method = _plain(given.get("method"), 10).upper()
    if method in METHODS:
        out["method"] = method
    # (A path at a sentence's end is copied with its full stop often enough.)
    path = _plain(given.get("path"), MAX_PATH).rstrip(".,;:")
    if path and _PATH.match(path) and "://" not in path:
        out["path"] = path
    function = _plain(given.get("function"), MAX_PART)
    if function:
        out["function"] = function
    field_name = _plain(given.get("field"), MAX_PART)
    if field_name:
        out["field"] = field_name
    rule = _plain(given.get("rule"), 20).lower()
    if rule in RULES.get(kind, ()):
        out["rule"] = rule
    value = _plain(given.get("value"), MAX_PART)
    if value:
        out["value"] = value
    return out


@dataclass
class Cleaned:
    items: list[Item]
    # How many of the reader's items were dropped: their sentence is not in
    # the section, or they were not an item at all.
    dropped: int = 0
    not_grounded: int = 0


def clean(raw: object, section_text: str) -> Cleaned:
    """A reader's answer for one section, held to the rules: each item is
    one of the kinds, says something, and quotes a sentence that is in the
    section. The same item twice is one item."""
    listed = raw.get("items") if isinstance(raw, dict) else raw
    out = Cleaned([])
    if not isinstance(listed, list):
        return out
    seen: set[tuple[str, ...]] = set()
    for entry in listed:
        if len(out.items) >= MAX_ITEMS_A_SECTION:
            out.dropped += 1
            continue
        if not isinstance(entry, dict):
            out.dropped += 1
            continue
        kind = _plain(entry.get("kind"), 20).lower()
        statement = _plain(entry.get("statement"), MAX_STATEMENT)
        quote = _plain(entry.get("quote"), MAX_QUOTE)
        if kind not in KINDS or not statement:
            out.dropped += 1
            continue
        if not grounded(quote, section_text):
            out.dropped += 1
            out.not_grounded += 1
            continue
        item = Item(kind, statement, quote, clean_attributes(kind, entry))
        if item.key() in seen:
            continue
        seen.add(item.key())
        out.items.append(item)
    return out


def by_person(kind: str, statement: str, quote: str, attributes: object) -> Item:
    """An item a person typed: the same checks, but for the sentence — a
    person may write a rule no document holds. Raises ValueError."""
    kind = _plain(kind, 20).lower()
    if kind not in KINDS:
        raise ValueError(f"An item is one of: {', '.join(KINDS)}")
    statement = _plain(statement, MAX_STATEMENT)
    if not statement:
        raise ValueError("An item says something: its statement is empty")
    return Item(kind, statement, _plain(quote, MAX_QUOTE), clean_attributes(kind, attributes))
