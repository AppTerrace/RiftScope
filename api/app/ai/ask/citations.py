"""The check of what an answer names. Code, no model.

An answer of Ask may name a record only in one form — ``[finding:<id>]``,
``[scan:<id>]``, ``[target:<id>]``, ``[pentest:<id>]``, ``[project:<id>]`` —
and only a record a tool returned in the conversation. This module holds the
answer to that, the way an oracle of the composer holds a model's request to
what the answer showed (app/scanning/oracles.py): the model writes, code
checks.

- A sentence that names a record no tool returned is **removed**, and the
  answer ends by saying how many claims were left out and why.
- A malformed reference is removed with its claim, even when it contains a
  familiar id. A bare id must unambiguously match a returned record.
- A numeric summary can describe a larger set than the linked records.
  Flag totals for human review separately from validating identifiers.
- ``[propose:<agent>:<id>]`` is how an answer suggests a proposal. The
  markers are taken out of the text; one is kept as a suggestion only where
  its id is a returned record of the kind that agent works on.

What it cannot check is what a sentence *says* of a record it did read. That
is why every kept reference is a link: the person opens the record.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# The kinds of record an answer may name, and the page each has.
KINDS = ("finding", "scan", "target", "pentest", "project")

# The agents a suggestion may name, with the kind of record each works on
# (the ones the agent tool ``request_proposal`` offers an outside agent).
SUGGESTABLE = {
    "triage": "finding",
    "remediation": "finding",
    "compliance": "finding",
    "round_designer": "pentest",
}
# The most suggestions one answer carries.
MAX_SUGGESTIONS = 4

_UUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
REFERENCE = re.compile(rf"\[({'|'.join(KINDS)}):\s*({_UUID})\s*\]")
_PROPOSE = re.compile(rf"\[propose:\s*([a-z_]+)\s*:\s*({_UUID})\s*\]")
# Allow bracketed prose and timestamps. After recognised references are
# removed, a marker for a known kind, an unknown [kind:value] marker or a
# UUID under any other label is malformed.
_LITERAL = re.compile(r"\[(?:REDACTED:[a-z_]{1,40}|(?:UTC|GMT)[+-]?\d{0,2}:\d{2})\]")
_BAD_MARKER = re.compile(
    rf"\[\s*(?:{'|'.join(KINDS)}|propose)\s*[:=#]"
    rf"|\[\s*[a-z_][\w-]*\s*:\S|\[[^\[\]]*{_UUID}|{_UUID}\s*\]",
    re.IGNORECASE,
)
_BARE = re.compile(rf"(?:(\b(?:{'|'.join(KINDS)}))\b(?:\s*[:#])?\s*)?({_UUID})", re.IGNORECASE)

# A tool may return totals with a limited page of records. A count cannot
# be proven or disproven by comparing it with the number of visible ids.
_COUNT = re.compile(
    r"\b(?:[0-9][0-9,]*|no|zero|one|two|three|four|five|six|seven|eight|nine|ten)"
    r"(?:\s+(?:open|closed|active|new|resolved|critical|high|medium|low|confirmed)){0,3}"
    rf"\s+(?:{'|'.join(KINDS)})s?\b",
    re.IGNORECASE,
)


def mentions_total(text: str) -> bool:
    """Advisory for explicit English counts. Never remove a claim on this basis."""
    return any(
        not sentence.rstrip().endswith("?") and _COUNT.search(_BARE.sub(" ", sentence)) is not None
        for line in text.splitlines()
        for sentence in _SENTENCE_END.split(line)
    )


# A sentence ends at ., ! or ? followed by space; a line is a unit of its own.
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")
_LIST_MARK = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s*")

Record = tuple[str, str]  # (kind, id in lower case)


@dataclass
class Checked:
    """An answer as it may be shown."""

    text: str
    # The records it names, in the order it names them, once each.
    cited: list[Record] = field(default_factory=list)
    # How many claims could not be checked against the available records.
    left_out: int = 0
    # (agent, kind, id) of each suggestion that stands.
    suggestions: list[tuple[str, str, str]] = field(default_factory=list)


def note(left_out: int) -> str:
    """What an answer says where claims were removed."""
    if left_out <= 0:
        return ""
    what = "One claim was" if left_out == 1 else f"{left_out} claims were"
    return f"{what} left out of this answer because the references could not be checked."


def _allowed(
    sentence: str, returned: set[Record], by_id: dict[str, str]
) -> tuple[bool, list[Record]]:
    """Only keep citations from a sentence that passes as a whole."""
    rest = REFERENCE.sub(" ", sentence)
    if _BAD_MARKER.search(_LITERAL.sub("", rest)):
        return False, []
    # Resolve explicit references by their given kind. Bare ids are also
    # included among the saved citations so the reader has a link to check.
    explicit = {ref.start(2): ref[1] for ref in REFERENCE.finditer(sentence)}
    named: list[Record] = []
    for match in _BARE.finditer(sentence):
        given = match[2].lower()
        kind = explicit.get(match.start(2)) or (match[1] or "").lower() or by_id.get(given)
        if not kind or (kind, given) not in returned:
            return False, []
        named.append((kind, given))
    return True, named


def _saved_list(sentence: str, returned: set[Record]) -> list[Record]:
    """Salvage independently checkable items of a clipped list. Keep no
    assertion if any reference it depends on is missing."""
    if REFERENCE.sub("", sentence).strip(" \t,;.!?"):
        return []
    return [
        (kind, given.lower())
        for kind, given in REFERENCE.findall(sentence)
        if (kind, given.lower()) in returned
    ]


def check(
    text: str,
    returned: set[Record],
    *,
    previous_left_out: int = 0,
    partial_records: bool = False,
) -> Checked:
    """Check new or saved answer text without counting earlier removals twice."""
    if previous_left_out:
        # Older messages already include a notice with the old explanation.
        what = "One claim was" if previous_left_out == 1 else f"{previous_left_out} claims were"
        old = (
            f"{what} left out of this answer: it named a record that was not read "
            "for it, so it could not be checked."
        )
        text = text.removesuffix(note(previous_left_out)).removesuffix(old).rstrip()

    returned = {
        (kind, given.lower())
        for kind, given in returned
        if kind in KINDS and re.fullmatch(_UUID, given)
    }
    by_id: dict[str, str] = {}
    for record_kind, given in returned:
        by_id[given] = "" if given in by_id else record_kind
    suggestions: list[tuple[str, str, str]] = []
    for agent, given in _PROPOSE.findall(text):
        kind = SUGGESTABLE.get(agent)
        entry = (agent, kind or "", given.lower())
        if kind and (kind, given.lower()) in returned and entry not in suggestions:
            suggestions.append(entry)
    text = _PROPOSE.sub("", text)
    # The inline link parser accepts whitespace around the id, including
    # line breaks. Join a wrapped marker before checking each line.
    text = REFERENCE.sub(lambda m: f"[{m[1]}:{m[2]}]" if len(m[0].splitlines()) > 1 else m[0], text)

    cited: dict[Record, None] = {}
    left_out = previous_left_out
    lines: list[str] = []
    for line in text.splitlines():
        if not line.strip():
            lines.append("")
            continue
        mark = _LIST_MARK.match(line)
        head, body = (mark.group(0), line[mark.end() :]) if mark else ("", line)
        kept: list[str] = []
        for sentence in _SENTENCE_END.split(body):
            if not sentence.strip():
                continue
            fine, named = _allowed(sentence, returned, by_id)
            if not fine:
                left_out += 1
                named = _saved_list(sentence, returned) if partial_records else []
                if not named:
                    continue
                sentence = ", ".join(f"[{kind}:{given}]" for kind, given in named)
            kept.append(sentence.strip())
            for record in named:
                cited[record] = None
        if kept:
            lines.append(head + " ".join(kept))
    # No run of empty lines where a paragraph went, none at either end.
    out: list[str] = []
    for line in lines:
        if line or (out and out[-1]):
            out.append(line.rstrip())
    shown = "\n".join(out).strip()
    said = note(left_out)
    if said:
        shown = f"{shown}\n\n{said}" if shown else said
    return Checked(shown, list(cited), left_out, suggestions[:MAX_SUGGESTIONS])
