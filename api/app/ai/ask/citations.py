"""The check of what an answer names. Code, no model.

An answer of Ask may name a record only in one form — ``[finding:<id>]``,
``[scan:<id>]``, ``[target:<id>]``, ``[pentest:<id>]``, ``[project:<id>]`` —
and only a record a tool returned in the conversation. This module holds the
answer to that, the way an oracle of the composer holds a model's request to
what the answer showed (app/scanning/oracles.py): the model writes, code
checks.

- A sentence that names a record no tool returned is **removed**, and the
  answer ends by saying how many claims were left out and why.
- An id written in any other way (a bare id in a sentence) is held to the
  same rule: it must be the id of a record that was returned.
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
# Whatever else stands in square brackets with an id in it: a kind there is
# none of, a marker that is half right. Not a reference; held as a bare id.
_ANY_ID = re.compile(_UUID)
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
    # How many sentences were removed for naming a record nobody read.
    left_out: int = 0
    # (agent, kind, id) of each suggestion that stands.
    suggestions: list[tuple[str, str, str]] = field(default_factory=list)


def note(left_out: int) -> str:
    """What an answer says where claims were removed."""
    if left_out <= 0:
        return ""
    what = "One claim was" if left_out == 1 else f"{left_out} claims were"
    return (
        f"{what} left out of this answer: it named a record that was not read "
        "for it, so it could not be checked."
    )


def _allowed(sentence: str, returned: set[Record]) -> tuple[bool, list[Record]]:
    """(whether every id the sentence holds is a returned record's, the
    records it names in the reference form)."""
    named: list[Record] = []
    for kind, given in REFERENCE.findall(sentence):
        record = (kind, given.lower())
        if record not in returned:
            return False, []
        named.append(record)
    ids = {given for _, given in returned}
    rest = REFERENCE.sub(" ", sentence)
    if any(found.lower() not in ids for found in _ANY_ID.findall(rest)):
        return False, []
    return True, named


def check(text: str, returned: set[Record]) -> Checked:
    """``text`` with every claim about a record outside ``returned`` removed."""
    suggestions: list[tuple[str, str, str]] = []
    for agent, given in _PROPOSE.findall(text):
        kind = SUGGESTABLE.get(agent)
        entry = (agent, kind or "", given.lower())
        if kind and (kind, given.lower()) in returned and entry not in suggestions:
            suggestions.append(entry)
    text = _PROPOSE.sub("", text)

    cited: list[Record] = []
    left_out = 0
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
            fine, named = _allowed(sentence, returned)
            if not fine:
                left_out += 1
                continue
            kept.append(sentence.strip())
            cited += [record for record in named if record not in cited]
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
    return Checked(shown, cited, left_out, suggestions[:MAX_SUGGESTIONS])
