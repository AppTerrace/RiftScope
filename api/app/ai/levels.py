"""How much of the AI layer's work a model does: No AI, Less, Half or Full.

Which backend answers is the *mode* (app/ai/providers): the built-in proposer,
a self-hosted model, the hosted one. Which model of it answers a given role
is the role table's (app/ai/routing.py). With a model configured, every agent
used to ask it — one switch for all of them. But the agents do not cost the
same. What a role costs is how often it asks:

- **Plans** — the round designer, the scan planner, the review of an
  uploaded specification, the input-test designer — ask a few times a
  pentest: once a round, once an upload. Each answer steers a whole scan.
- **Reads findings** — triage, fix advice, compliance mapping — ask once for
  each finding, each of the three. Sixty findings are 180 calls.
- **Reads a whole thing** — the review of an uploaded app's code, a report's
  summary — ask once an upload or a report, with a large prompt.

The level says which of them a model answers for. Every agent has a built-in
form that calls no model (``Agent.heuristic``); where the level leaves a role
out, that form answers, and the proposal says so.

    No AI   no agent asks a model.
    Less    the planning roles do.
    Half    …and triage for findings rated High or Critical and for leads
            (what an engine reported without being sure), fix advice for one
            finding at a time when a person asks for it, the app review and
            the report summary.
    Full    every agent, for every finding.

One role is not an agent and proposes nothing: the **director**
(app/ai/director.py) puts a run's already-allowed moves in an order. A model
is asked for that at Half (for the classes that need both keys, a few times a
run) and at Full (for the read-only tactics too); below Half the engine's own
order stands.

Another answers questions and proposes nothing either: **Ask** (app/ai/ask),
where a person asks about a project in words and a model reads the stored
records to answer. One question is several calls and reads more of a project
than any one agent does, so it is off at No AI and Less and on at Half and
Full (:func:`answers`).

The level is the installation's (Admin → AI settings; ``RS_AI_LEVEL`` where
none is saved), and it is the most any project may use: a project may choose
a lower one, never a higher. It needs a model to mean anything — with the
built-in proposer as the mode, every level is No AI.

Nothing here calls a model or decides what a proposal says: it answers one
question, "does a model answer this one?", and says why not.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from app.ai.types import AgentKind
from app.enums import Severity


class AiLevel(StrEnum):
    NONE = "none"
    LESS = "less"
    HALF = "half"
    FULL = "full"


# From least to most.
ORDER: tuple[AiLevel, ...] = (AiLevel.NONE, AiLevel.LESS, AiLevel.HALF, AiLevel.FULL)
# What an installation with a model configured runs at until somebody chooses.
DEFAULT = AiLevel.LESS

LABEL = {
    AiLevel.NONE: "No AI",
    AiLevel.LESS: "Less",
    AiLevel.HALF: "Half",
    AiLevel.FULL: "Full",
}

# The roles, by how often they ask.
PLANS = frozenset(
    {
        AgentKind.SPEC,
        AgentKind.PLANNER,
        AgentKind.INPUT_TESTS,
        AgentKind.ROUND_DESIGNER,
        AgentKind.DESIGN_BRIEF,
    }
)
READS_FINDINGS = frozenset({AgentKind.TRIAGE, AgentKind.REMEDIATION, AgentKind.COMPLIANCE})
READS_A_WHOLE_THING = frozenset({AgentKind.REPORTER, AgentKind.APK_REVIEW})

ROLE = {
    **dict.fromkeys(PLANS, "plans"),
    **dict.fromkeys(READS_FINDINGS, "reads_findings"),
    **dict.fromkeys(READS_A_WHOLE_THING, "reads_whole"),
}
# The role of Ask (app/ai/ask): what a month's spend counts its tokens under.
ANSWERS = "answers"


def parse(value: object, default: AiLevel = DEFAULT) -> AiLevel:
    """``value`` as a level; ``default`` where it names none."""
    try:
        return AiLevel(str(value or "").strip().lower())
    except ValueError:
        return default


def rank(level: AiLevel) -> int:
    return ORDER.index(level)


def lower(a: AiLevel, b: AiLevel) -> AiLevel:
    """The lower of two levels: what a project that asks for one gets under
    an installation that allows the other."""
    return a if rank(a) <= rank(b) else b


def up_to(most: AiLevel) -> list[AiLevel]:
    """The levels a project may choose under an installation at ``most``."""
    return list(ORDER[: rank(most) + 1])


@dataclass(frozen=True)
class FindingFacts:
    """What of a finding decides whether triage asks a model for it at Half."""

    severity: Severity
    lead: bool


@dataclass(frozen=True)
class Answer:
    """Whether a model answers, and — where it does not — why the built-in
    form does, in words a proposal can carry."""

    model: bool
    why: str = ""


_YES = Answer(True)


def _no(level: AiLevel, why: str) -> Answer:
    return Answer(False, f"the AI level is {LABEL[level]}: {why}")


def decide(
    level: AiLevel,
    agent: AgentKind,
    *,
    finding: FindingFacts | None = None,
    batch: bool = False,
) -> Answer:
    """Whether a model answers a proposal of ``agent`` at ``level``.

    ``finding``: the finding it is about, for the agents that read one.
    ``batch``: the proposal is one of many asked for at once (every finding
    of a project), not one a person asked for by itself."""
    if level == AiLevel.NONE:
        return _no(level, "no agent asks a model")
    if level == AiLevel.FULL or agent in PLANS:
        return _YES
    if level == AiLevel.LESS:
        return _no(level, "a model is asked for the planning roles only")
    # Half.
    if agent in READS_A_WHOLE_THING:
        return _YES
    if agent == AgentKind.TRIAGE:
        if finding is not None and (
            finding.lead or finding.severity in (Severity.HIGH, Severity.CRITICAL)
        ):
            return _YES
        return _no(
            level,
            "triage asks a model for findings rated High or Critical and for leads; "
            "the built-in rules rated this one",
        )
    if agent == AgentKind.REMEDIATION:
        if not batch:
            return _YES
        return _no(
            level,
            "fix advice asks a model for one finding at a time, when a person asks for it; "
            "the built-in guidance answered for the batch",
        )
    return _no(level, "compliance mapping asks a model at Full only")


def answers(level: AiLevel) -> Answer:
    """Whether a model answers a question asked in words (Ask) at ``level``:
    at Half and Full. Ask has no built-in form to fall back to; where the
    answer is no, nothing answers, and ``why`` is what the screen says."""
    if rank(level) >= rank(AiLevel.HALF):
        return _YES
    if level == AiLevel.NONE:
        return _no(level, "no model is asked anything")
    return _no(level, "questions are answered at Half and Full")
