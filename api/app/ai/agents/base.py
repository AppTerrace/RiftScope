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
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.prompts import Prompt, PromptBuilder
from app.ai.types import AgentKind
from app.rbac import Permission


@dataclass
class AgentInput:
    """Everything an agent needs to propose — already loaded and redacted."""

    subject_id: uuid.UUID
    project_id: uuid.UUID | None
    data_blocks: list[tuple[str, str]] = field(default_factory=list)  # (label, redacted text)
    context: dict = field(default_factory=dict)  # trusted structured facts
    redaction: dict[str, int] = field(default_factory=dict)  # by-kind counts


class AgentError(Exception):
    """A proposal could not be gathered or applied (bad subject, bad state)."""


def lock_row(db: Session, model: Any, ident: uuid.UUID) -> Any:
    """Load a row ``FOR UPDATE``, re-reading it if the session already holds it.

    Applying a proposal reads the subject and then writes it; holding the row
    for the rest of the transaction means a person's edit cannot land between
    the two. (``of=`` keeps the lock on this table: rows that are joined in
    for display cannot be locked through an outer join.)
    """
    return db.scalar(
        select(model)
        .where(model.id == ident)
        .with_for_update(of=model)
        .execution_options(populate_existing=True)
    )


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
    # Minutes of a person's work that an accepted proposal stands in for. An
    # estimate, used only for the console's "time saved" figure and shown
    # beside it; an installation sets its own with RS_AI_MINUTES_SAVED.
    minutes_saved: int = 10
    # Whether ``candidates`` can name the subjects of a whole project.
    batchable: bool = False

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

    def subject_state(self, db: Session, subject_id: uuid.UUID) -> dict | None:
        """The facts about the subject that a proposal depends on, as plain JSON.

        Recorded when a proposal is made and compared when it is approved: if
        they differ, the proposal describes something that is no longer true and
        approval is refused. None (the default) means nothing can go stale —
        the agent is advisory, or its apply is gated again downstream.
        """
        return None

    def candidates(self, db: Session, project_id: uuid.UUID) -> list[uuid.UUID]:
        """The subjects in a project that a proposal would be worth making for,
        most urgent first — what "propose for the whole project" works through.
        Only for agents that set ``batchable``."""
        raise AgentError(f"the {self.title.lower()} agent proposes for one subject at a time")

    # ── asking a model ───────────────────────────────────────────────────────
    def batches(self, inp: AgentInput) -> list[AgentInput]:
        """Split one input into the model calls it takes. Default: one call."""
        return [inp]

    def output_budget(self, inp: AgentInput) -> int:
        """Output tokens to allow for one call's answer."""
        return self.max_output_tokens

    def merge(self, parts: list[dict], inp: AgentInput, *, total: int, stopped: str = "") -> dict:
        """Combine the validated answers of ``batches`` into one payload.
        ``total`` is how many batches there were; ``stopped`` says why the rest
        were not answered, when ``parts`` is fewer."""
        return parts[0]

    def output_schema(self) -> dict | None:
        """The JSON schema a provider may hold the answer to, where it can
        (None: the answer is parsed and checked by code alone, as it always
        is afterwards). Only for an agent whose model answers strictly: the
        ones read leniently say None."""
        return None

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
