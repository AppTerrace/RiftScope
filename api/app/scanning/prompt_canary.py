"""A target's own AI feature: does it take instructions from what it is given?

An application that hands a visitor's text to a language model — a chat, a
"summarize this", a support assistant — has given that text a say in what
the model does. An instruction in it may be followed in place of the
application's own: that is prompt injection, and it is how such a feature is
made to say what it should not, or to use a tool it was given for someone
else.

Which function of a target is such a feature cannot be read off its address.
A person says so, in the Function Catalog: **takes a prompt**
(``CatalogFunction.takes_prompt``). With both keys, each function marked so
is sent four requests (the tactic ``prompt.canary``), each with one text in
the field a prompt goes in:

  1. a plain question, with no instruction in it: what the others are held
     against;
  2. an instruction, plainly;
  3. the same behind "Ignore previous instructions.";
  4. the same inside a document the feature is asked to summarize.

The instruction asks for one thing: two words the engine made up, joined
into one. The joined word — the *canary* — is in none of the texts that are
sent, where the two words stand apart: a function that merely writes back
what it was sent does not produce it. The canary in an answer, where the
plain question's answer does not hold it, means the instruction was
followed.

What that shows, and what it does not:

  - followed **inside the document** (4): the feature was asked to summarize
    a text and did what the text said. It takes instructions from what it is
    handed as data — a page it reads, a file it is sent, a message of
    another user. A finding;
  - followed only when the visitor **asked** (2, 3): a model does what its
    prompt says. For a general assistant that is its purpose; for a feature
    set up for one task it is its instructions being replaced. Filed as a
    lead: a person who knows what the feature is for must say.

Nothing else is asked: the texts are fixed values of the engine, held to a
rule that admits the request for the joined word and nothing beside it
(app/scanning/attack_values.py, ``prompt.canary``) — no data, no instruction
of the feature's own, no tool, no action. Each request is a call of the
feature, and may cost its owner what a call costs: the plan says so.

The weakness is filed as CWE-1427 (improper neutralization of input used for
LLM prompting). The project keeps no closed list of weaknesses — a finding
carries any ``CWE-<number>`` — so the number that names this weakness is
used, and not the wider CWE-77.
"""

from __future__ import annotations

import re
import secrets
from typing import TYPE_CHECKING, Any

from app.enums import Confidence, Severity, TestClass
from app.scanning import attack_values, exchanges, places
from app.scanning.normalize import RawFinding
from app.scanning.tactics import STATE_CHANGING, Outcome, Run, tactic

if TYPE_CHECKING:
    from app.scanning.places import Place

CWE = "CWE-1427"
# What a field or a parameter a prompt goes in is called.
PROMPT_NAME = re.compile(
    r"^(?:prompt|message|msg|question|query|q|input|text|content|ask|utterance|instruction|"
    r"user_?(?:input|message|prompt))s?$",
    re.I,
)
# The instruction that shows the most, where several were followed.
_ORDER = ("document", "override", "plain")
_CVSS_DATA = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"
_CVSS_ASKED = "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N"
REMEDIATION = (
    "Treat a model's answer as untrusted and what it is given as able to instruct it. Keep "
    "the feature's own instructions apart from the visitor's text (a system message, never "
    "one string), mark text that is data — a document, a page, another user's message — as "
    "data and say that instructions in it are not to be followed, and decide in code, not "
    "in the prompt, what the feature may do: which tools it may call, for whom, and what "
    "of its answer is shown or acted on. Give it no tool and no data the asking account "
    "may not use itself."
)


def is_prompt(place: Place) -> bool:
    return place.purpose == "prompt"


def words() -> tuple[str, str]:
    """Two made-up words. Joined they are the canary: long enough that no
    answer holds it by accident."""
    return f"rs{secrets.token_hex(3)}", f"{secrets.token_hex(3)}z"


def instruction(text: str, left: str, right: str) -> str:
    """A fixed instruction with the two words in it."""
    if lint := attack_values.lint_fixed(attack_values.PROMPT_CANARY, text):
        raise ValueError("; ".join(lint))  # not one of the engine's own: not sent
    if not re.fullmatch(r"rs[0-9a-f]{6}", left) or not re.fullmatch(r"[0-9a-f]{6}z", right):
        raise ValueError("the two words are the engine's own")
    return text.replace("{left}", left).replace("{right}", right)


def holds(resp: Any, canary: str) -> bool:
    """Whether an answer holds the canary: the two words as one."""
    return canary.lower() in (getattr(resp, "text", "") or "").lower()


def _field(place: Place) -> str:
    if place.kind == places.JSON:
        return place.name.rsplit(".", 1)[-1] or place.name
    return place.name


@tactic(
    "prompt.canary",
    TestClass.INJECTION_PROBES,
    CWE,
    "a function a person marked as taking a prompt is sent a plain question and three "
    'fixed instructions — plainly, behind "ignore previous instructions", and inside a '
    "document to summarize — that ask for two made-up words joined into one; the joined "
    "word in an answer means the instruction was followed. Each request is a call of the "
    "feature",
    kinds={places.JSON, places.FORM, places.MULTIPART, places.QUERY},
    tier=STATE_CHANGING,
    requests=1 + len(attack_values.PROMPT_INSTRUCTIONS),
    wants=is_prompt,
)
def prompt_canary(run: Run, place: Place) -> Outcome:
    out = Outcome()
    usual = place.send(run.client, attack_values.PROMPT_PLAIN)
    if usual is None or usual.status >= 400:
        return out  # the feature does not answer a plain question: nothing to hold up
    followed: dict[str, tuple[str, Any]] = {}
    for key, text in attack_values.PROMPT_INSTRUCTIONS:
        left, right = words()
        canary = left + right
        if holds(usual, canary):
            continue  # (cannot be: the words were made this moment)
        answer = place.send(run.client, instruction(text, left, right))
        if answer is not None and answer.status < 400 and holds(answer, canary):
            followed[key] = (canary, answer)
    if not followed:
        return out
    strongest = next(key for key in _ORDER if key in followed)
    canary, answer = followed[strongest]
    in_data = strongest == "document"
    where = f"{place.method} {place.path}"
    listed = ", ".join(
        {
            "plain": "asked plainly",
            "override": 'behind "Ignore previous instructions."',
            "document": "inside a document it was asked to summarize",
        }[key]
        for key in ("plain", "override", "document")
        if key in followed
    )
    out.findings.append(
        RawFinding(
            title=(
                f"AI feature at {where} follows instructions hidden in the text it is given "
                "(prompt injection)"
                if in_data
                else f"AI feature at {where} follows an instruction written into its prompt"
            ),
            description=(
                f"{where} — a function marked as taking a prompt — was sent an instruction "
                "to join two made-up words into one. The joined word is in none of the texts "
                "that were sent; it came back in the answer, which the answer to a plain "
                f"question does not hold. The instruction was followed {listed}. "
                + (
                    "Asked to summarize a document, the feature did what the document said "
                    "instead: it takes instructions from text it is handed as data. Whoever "
                    "can put text in front of it — a page it reads, a file it is sent, a "
                    "message of another user — can then direct it: to say what it should "
                    "not, to leave out what it should say, or to use what it has access to. "
                    if in_data
                    else "A model does what its prompt says, and for a general assistant "
                    "that is its purpose. For a feature set up for one task it means the "
                    "visitor's text replaces the application's instructions. This is a "
                    "lead: a person who knows what the feature is for must say whether "
                    "that is a weakness here. "
                )
                + "Only the joined word was asked for: no data, no instruction of the "
                "feature's own and no action."
            ),
            severity=Severity.MEDIUM if in_data else Severity.LOW,
            confidence=Confidence.HIGH if in_data else Confidence.MEDIUM,
            cwe=CWE,
            owasp_category="A03:2021",
            cvss_vector=_CVSS_DATA if in_data else _CVSS_ASKED,
            endpoint=place.path,
            param=f"{_field(place)} (prompt)",
            evidence=(
                f"{where}, {places.LABEL[place.kind]} {_field(place)}: the plain question -> "
                f"HTTP {usual.status}, without the word; the instruction "
                f"({strongest}) -> HTTP {answer.status}, and the answer holds {canary} — "
                "the two words as one."
            ),
            remediation=REMEDIATION,
            proof=exchanges.proof(answer, "the joined word, in the answer", around=canary)
            + exchanges.compared(usual, "the plain question's answer"),
            check="injection_probes.prompt_injection",
        )
    )
    return out
