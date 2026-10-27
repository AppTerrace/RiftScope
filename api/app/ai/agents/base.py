"""Agent base contract.

An agent owns one proposal kind end to end: it GATHERS its subject (loading from the
DB and redacting evidence), builds a data-fenced prompt, and either asks a model or
computes a deterministic proposal; it validates the result against a Pydantic schema;
and, when a human approves, it APPLIES the change through the same gated mutations the
rest of RiftScope uses. The agent never commits or audits — the service does, once.
"""

from __future__ import annotations

import json
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.ai.prompts import Prompt, PromptBuilder
from app.ai.types import AgentKind
from app.rbac import Permission


@dataclass
class AgentInput:
    """Everything an agent needs to propose — already loaded and redacted."""

    subject_id: uuid.UUID
    engagement_id: uuid.UUID | None
    data_blocks: list[tuple[str, str]] = field(default_factory=list)  # (label, redacted text)
    context: dict = field(default_factory=dict)  # trusted structured facts
    redaction: dict[str, int] = field(default_factory=dict)  # by-kind counts


class AgentError(Exception):
    """A proposal could not be gathered or applied (bad subject, bad state)."""


class Agent(ABC):
    kind: AgentKind
    title: str
    description: str
    subject_type: str
    apply_permission: Permission
    task_instructions: str
    schema_hint: str
    output_model: type[BaseModel]
    max_output_tokens: int = 1500

    # ── proposing ────────────────────────────────────────────────────────────
    @abstractmethod
    def gather(self, db: Session, subject_id: uuid.UUID) -> AgentInput:
        """Load the subject and return redacted inputs. Raises AgentError if missing."""

    @abstractmethod
    def heuristic(self, inp: AgentInput) -> dict:
        """Deterministic proposal payload, used when no model is configured."""

    @abstractmethod
    def summarize(self, payload: dict, inp: AgentInput) -> tuple[str, str]:
        """A short (title, summary) for the proposal card."""

    # ── applying ─────────────────────────────────────────────────────────────
    @abstractmethod
    def apply(self, db: Session, proposal, actor) -> str:
        """Apply an approved proposal. Return a reference string, or "" if advisory.

        Must mutate within the caller's transaction and may record domain audit
        entries; it must NOT commit. Raises AgentError on a bad state.
        """

    # ── shared ───────────────────────────────────────────────────────────────
    def validate(self, raw: dict) -> dict:
        return self.output_model.model_validate(raw).model_dump(mode="json")

    def finalize(self, payload: dict, inp: AgentInput) -> dict:
        """Post-process a validated payload (e.g. recompute derived fields).

        Applied to both the model and heuristic paths so stored proposals are
        consistent regardless of how they were produced. Default: identity.
        """
        return payload

    def build_prompt(self, inp: AgentInput) -> Prompt:
        pb = PromptBuilder(self.task_instructions)
        for label, content in inp.data_blocks:
            pb.add_data(label, content)
        pb.add_context("facts", json.dumps(inp.context, default=str, ensure_ascii=False))
        return pb.build(self.schema_hint)
