"""How much of the AI layer's work a model does: No AI, Less, Half, Full.

The rule itself (app/ai/levels.py). What the service, the settings and the
routes do with it is in tests/test_ai_level_service.py.
"""

from __future__ import annotations

import pytest

from app.ai import levels
from app.ai.levels import AiLevel, FindingFacts, decide
from app.ai.types import AgentKind
from app.enums import Severity

PLANS = (
    AgentKind.SPEC,
    AgentKind.PLANNER,
    AgentKind.INPUT_TESTS,
    AgentKind.ROUND_DESIGNER,
    AgentKind.DESIGN_BRIEF,
)
HIGH = FindingFacts(Severity.HIGH, lead=False)
LOW = FindingFacts(Severity.LOW, lead=False)
LOW_LEAD = FindingFacts(Severity.LOW, lead=True)


def test_every_agent_has_a_role() -> None:
    """A new agent has to be given one: a level that forgot it would let it
    ask a model at any level, or at none."""
    assert set(levels.ROLE) == set(AgentKind)
    assert set(AgentKind) == levels.PLANS | levels.READS_FINDINGS | levels.READS_A_WHOLE_THING


@pytest.mark.parametrize("agent", list(AgentKind))
def test_no_ai_asks_no_model_and_full_asks_one_for_everything(agent) -> None:
    none = decide(AiLevel.NONE, agent, finding=HIGH)
    assert not none.model and none.why == "the AI level is No AI: no agent asks a model"
    assert decide(AiLevel.FULL, agent, finding=LOW, batch=True) == levels.Answer(True)


@pytest.mark.parametrize("agent", PLANS)
def test_the_planning_roles_ask_a_model_from_less_up(agent) -> None:
    for level in (AiLevel.LESS, AiLevel.HALF, AiLevel.FULL):
        assert decide(level, agent).model


def test_less_asks_a_model_for_nothing_else() -> None:
    for agent in set(AgentKind) - set(PLANS):
        answer = decide(AiLevel.LESS, agent, finding=HIGH)
        assert not answer.model
        assert answer.why == ("the AI level is Less: a model is asked for the planning roles only")


def test_half_triages_what_matters_most_with_a_model() -> None:
    assert decide(AiLevel.HALF, AgentKind.TRIAGE, finding=HIGH).model
    assert decide(
        AiLevel.HALF, AgentKind.TRIAGE, finding=FindingFacts(Severity.CRITICAL, False)
    ).model
    # A lead is what an engine was not sure of: worth a second reading whatever its rating.
    assert decide(AiLevel.HALF, AgentKind.TRIAGE, finding=LOW_LEAD).model
    for facts in (LOW, FindingFacts(Severity.MEDIUM, False), None):
        answer = decide(AiLevel.HALF, AgentKind.TRIAGE, finding=facts)
        assert not answer.model and "High or Critical and for leads" in answer.why


def test_half_writes_fix_advice_when_a_person_asks_and_not_for_a_batch() -> None:
    assert decide(AiLevel.HALF, AgentKind.REMEDIATION, finding=LOW).model
    batch = decide(AiLevel.HALF, AgentKind.REMEDIATION, finding=HIGH, batch=True)
    assert not batch.model and "one finding at a time" in batch.why


def test_half_leaves_compliance_to_the_built_in_form_and_reads_whole_things() -> None:
    answer = decide(AiLevel.HALF, AgentKind.COMPLIANCE, finding=HIGH)
    assert not answer.model and answer.why.endswith("asks a model at Full only")
    assert decide(AiLevel.HALF, AgentKind.APK_REVIEW).model
    assert decide(AiLevel.HALF, AgentKind.REPORTER).model


def test_a_higher_level_never_asks_a_model_for_less() -> None:
    cases = [
        (agent, facts, batch)
        for agent in AgentKind
        for facts in (None, HIGH, LOW, LOW_LEAD)
        for batch in (False, True)
    ]
    for agent, facts, batch in cases:
        asked = [decide(level, agent, finding=facts, batch=batch).model for level in levels.ORDER]
        assert asked == sorted(asked), (agent, facts, batch, asked)


def test_levels_have_an_order_and_a_project_gets_the_lower_one() -> None:
    assert levels.ORDER == (AiLevel.NONE, AiLevel.LESS, AiLevel.HALF, AiLevel.FULL)
    assert levels.lower(AiLevel.FULL, AiLevel.LESS) is AiLevel.LESS
    assert levels.lower(AiLevel.LESS, AiLevel.FULL) is AiLevel.LESS
    assert levels.lower(AiLevel.HALF, AiLevel.HALF) is AiLevel.HALF
    assert levels.up_to(AiLevel.HALF) == [AiLevel.NONE, AiLevel.LESS, AiLevel.HALF]
    assert levels.up_to(AiLevel.NONE) == [AiLevel.NONE]


def test_a_level_is_read_leniently_and_falls_back_to_less() -> None:
    assert levels.parse("FULL") is AiLevel.FULL and levels.parse(" half ") is AiLevel.HALF
    assert levels.parse("") is AiLevel.LESS and levels.parse(None) is AiLevel.LESS
    assert levels.parse("everything") is AiLevel.LESS
    assert levels.parse("nonsense", AiLevel.NONE) is AiLevel.NONE
    assert levels.DEFAULT is AiLevel.LESS
