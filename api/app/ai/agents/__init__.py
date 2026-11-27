"""Agent registry — the propose-only agents, keyed by kind."""

from __future__ import annotations

from app.ai.agents.apk_review import ApkReviewAgent
from app.ai.agents.base import Agent, AgentError, AgentInput
from app.ai.agents.brief import DesignBriefAgent
from app.ai.agents.compliance import ComplianceAgent
from app.ai.agents.input_tests import InputTestsAgent
from app.ai.agents.planner import PlannerAgent
from app.ai.agents.remediation import RemediationAgent
from app.ai.agents.reporter import ReporterAgent
from app.ai.agents.rounds import RoundDesignerAgent
from app.ai.agents.spec import SpecAgent
from app.ai.agents.triage import TriageAgent
from app.ai.types import AgentKind

REGISTRY: dict[AgentKind, Agent] = {
    AgentKind.SPEC: SpecAgent(),
    AgentKind.PLANNER: PlannerAgent(),
    AgentKind.TRIAGE: TriageAgent(),
    AgentKind.REPORTER: ReporterAgent(),
    AgentKind.REMEDIATION: RemediationAgent(),
    AgentKind.APK_REVIEW: ApkReviewAgent(),
    AgentKind.COMPLIANCE: ComplianceAgent(),
    AgentKind.INPUT_TESTS: InputTestsAgent(),
    AgentKind.ROUND_DESIGNER: RoundDesignerAgent(),
    AgentKind.DESIGN_BRIEF: DesignBriefAgent(),
}


def get_agent(kind: AgentKind) -> Agent:
    return REGISTRY[kind]


__all__ = ["REGISTRY", "Agent", "AgentError", "AgentInput", "get_agent"]
