"""Spec agent — triages the pending function catalog parsed from a spec.

For each pending catalog function it proposes approve vs exclude and a data
sensitivity, with a reason. Approval applies those dispositions. This keeps a human
in control of what enters the attack surface (Focus scanning).
"""

from __future__ import annotations

import json
import uuid
from collections import Counter
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.agents.base import Agent, AgentError, AgentInput
from app.ai.redaction import redact
from app.ai.types import AgentKind
from app.config import get_settings
from app.enums import CatalogFunctionStatus, DataSensitivity
from app.models import CatalogFunction, SpecDocument
from app.rbac import Permission

# A model answers for this many functions per call. One call for a whole catalog
# ran out of output tokens at around thirty functions; batches keep every call
# small enough to finish, whatever the size of the spec.
BATCH_SIZE = 40
TOKENS_PER_FUNCTION = 90

# Path hints for a quick deterministic sensitivity/triage pass.
_EXCLUDE_HINTS = ("/health", "/healthz", "/ping", "/status", "/favicon", "/static/", "/assets/")
_SENSITIVE_HINTS = (
    "login",
    "auth",
    "token",
    "password",
    "admin",
    "account",
    "user",
    "payment",
    "card",
    "ssn",
    "secret",
)


class Disposition(BaseModel):
    function_id: str
    disposition: Literal["approve", "exclude"]
    data_sensitivity: DataSensitivity = DataSensitivity.INTERNAL
    reason: str = Field(default="", max_length=500)


class SpecOut(BaseModel):
    dispositions: list[Disposition] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class SpecAgent(Agent):
    kind = AgentKind.SPEC
    title = "Spec"
    description = "Triage the parsed function catalog: approve, exclude, set sensitivity."
    subject_type = "spec_document"
    apply_permission = Permission.SCANS_RUN
    output_model = SpecOut
    max_output_tokens = 2500
    minutes_saved = 30
    task_instructions = (
        "You are triaging the function catalog parsed from an API specification for an "
        "authorized penetration test. For EACH pending function, decide whether it "
        "belongs in the tested attack surface (approve) or should be excluded (health "
        "checks, static assets, docs), and assign a data sensitivity. Return one "
        "disposition per function, keyed by its function_id exactly as given."
    )
    schema_hint = (
        '{"dispositions": [{"function_id": "<uuid>", "disposition": "approve|exclude", '
        '"data_sensitivity": "public|internal|confidential|restricted", "reason": "…"}], '
        '"notes": ["…"]}'
    )

    def gather(self, db: Session, subject_id: uuid.UUID) -> AgentInput:
        spec = db.get(SpecDocument, subject_id)
        if spec is None:
            raise AgentError("spec document not found")
        pending = list(
            db.scalars(
                select(CatalogFunction)
                .where(
                    CatalogFunction.spec_document_id == spec.id,
                    CatalogFunction.status == CatalogFunctionStatus.PENDING,
                )
                .order_by(CatalogFunction.path, CatalogFunction.method)
            )
        )
        if not pending:
            raise AgentError("this spec has no pending functions to triage")
        settings = get_settings()

        counts: Counter[str] = Counter()
        listing = []
        for fn in pending:
            params_r = redact(json.dumps(fn.params, default=str), redact_pii=settings.ai_redact_pii)
            counts.update(params_r.hits)
            path_r = redact(fn.path, redact_pii=settings.ai_redact_pii)
            counts.update(path_r.hits)
            listing.append(
                {
                    "function_id": str(fn.id),
                    "name": fn.name,
                    "method": fn.method,
                    "path": path_r.text,
                    "params": params_r.text,
                }
            )

        data_block = json.dumps(listing, ensure_ascii=False, indent=2)
        context = {
            "spec_filename": spec.filename,
            "source_format": spec.source_format.value,
            "pending_count": len(pending),
            "function_ids": [row["function_id"] for row in listing],
        }
        return AgentInput(
            subject_id=spec.id,
            project_id=spec.project_id,
            data_blocks=[("pending_functions", data_block)],
            context=context,
            redaction=dict(counts),
        )

    def heuristic(self, inp: AgentInput) -> dict:
        dispositions = []
        # Reconstruct minimal info from the fenced block for the deterministic pass.
        rows = json.loads(inp.data_blocks[0][1]) if inp.data_blocks else []
        for row in rows:
            path = (row.get("path") or "").lower()
            name = (row.get("name") or "").lower()
            exclude = any(h in path for h in _EXCLUDE_HINTS)
            sensitive = any(h in path or h in name for h in _SENSITIVE_HINTS)
            dispositions.append(
                {
                    "function_id": row["function_id"],
                    "disposition": "exclude" if exclude else "approve",
                    "data_sensitivity": (
                        DataSensitivity.CONFIDENTIAL.value
                        if sensitive
                        else DataSensitivity.INTERNAL.value
                    ),
                    "reason": (
                        "Infrastructure/static endpoint — out of scope."
                        if exclude
                        else (
                            "Handles sensitive data; include with elevated sensitivity."
                            if sensitive
                            else "Application endpoint within the tested surface."
                        )
                    ),
                }
            )
        return {
            "dispositions": dispositions,
            "notes": [f"Triaged {len(dispositions)} pending function(s)."],
        }

    # ── asking a model: a few dozen functions per call ───────────────────────
    def batches(self, inp: AgentInput) -> list[AgentInput]:
        rows = json.loads(inp.data_blocks[0][1]) if inp.data_blocks else []
        if len(rows) <= BATCH_SIZE:
            return [inp]
        chunks = [rows[i : i + BATCH_SIZE] for i in range(0, len(rows), BATCH_SIZE)]
        return [
            AgentInput(
                subject_id=inp.subject_id,
                project_id=inp.project_id,
                data_blocks=[
                    ("pending_functions", json.dumps(chunk, ensure_ascii=False, indent=2))
                ],
                context={
                    **inp.context,
                    "pending_count": len(chunk),
                    "function_ids": [row["function_id"] for row in chunk],
                    "batch": f"{n} of {len(chunks)}",
                },
                redaction=inp.redaction,
            )
            for n, chunk in enumerate(chunks, start=1)
        ]

    def output_budget(self, inp: AgentInput) -> int:
        # One disposition is a UUID, two enums and a short reason.
        count = len(inp.context.get("function_ids", []))
        return max(self.max_output_tokens, 400 + TOKENS_PER_FUNCTION * count)

    def merge(self, parts: list[dict], inp: AgentInput, *, total: int, stopped: str = "") -> dict:
        dispositions = [d for part in parts for d in part.get("dispositions", [])]
        notes = list(dict.fromkeys(n for part in parts for n in part.get("notes", [])))
        if len(parts) < total:
            asked = len(inp.context.get("function_ids", []))
            notes.insert(
                0,
                f"Only {len(parts)} of {total} batches were answered ({stopped or 'stopped'}): "
                f"{len(dispositions)} of {asked} pending functions are covered. The rest stay "
                "pending — request another proposal after deciding these.",
            )
        return {"dispositions": dispositions, "notes": notes}

    def finalize(self, payload: dict, inp: AgentInput) -> dict:
        # A disposition counts only for a function that was asked about, once.
        asked = set(inp.context.get("function_ids", []))
        kept: dict[str, dict] = {}
        for item in payload.get("dispositions", []):
            fid = item.get("function_id")
            if fid in asked and fid not in kept:
                kept[fid] = item
        payload["dispositions"] = list(kept.values())
        payload["notes"] = [str(n)[:500] for n in payload.get("notes", [])][:20]
        return payload

    def summarize(self, payload: dict, inp: AgentInput) -> tuple[str, str]:
        d = payload.get("dispositions", [])
        approve = sum(1 for x in d if x["disposition"] == "approve")
        exclude = len(d) - approve
        pending = inp.context.get("pending_count", len(d))
        return (
            f"Catalog triage — {approve} approve, {exclude} exclude",
            f"{inp.context.get('spec_filename', '')}: {len(d)} of {pending} pending "
            "functions reviewed.",
        )

    def subject_state(self, db: Session, subject_id: uuid.UUID) -> dict | None:
        spec = db.get(SpecDocument, subject_id)
        if spec is None:
            return None
        # A person approving the catalog decides every function in it; after
        # that the proposal has nothing left to say. Individual decisions made
        # in the meantime do not void it — apply() leaves those functions alone.
        return {"catalog_approved": spec.approved_at is not None}

    def apply(self, db: Session, proposal, actor) -> str:
        spec_id = proposal.subject_id
        functions = {
            str(fn.id): fn
            for fn in db.scalars(
                select(CatalogFunction)
                .where(CatalogFunction.spec_document_id == spec_id)
                .with_for_update(of=CatalogFunction)
            )
        }

        applied = skipped = 0
        now = datetime.now(UTC)
        for item in proposal.proposed.get("dispositions", []):
            cf = functions.get(item.get("function_id"))
            if cf is None:
                continue  # never touch a function outside this spec
            if cf.status != CatalogFunctionStatus.PENDING:
                # A person has decided this one since the proposal was made
                # (approved it, or excluded it from scope). Their decision stands.
                skipped += 1
                continue
            if (cf.transport or "http") != "http":
                # Listed, and not the engine's to send (a gRPC method, a field
                # of a GraphQL schema): never approved, whoever proposes it.
                skipped += 1
                continue
            cf.status = (
                CatalogFunctionStatus.APPROVED
                if item["disposition"] == "approve"
                else CatalogFunctionStatus.EXCLUDED
            )
            cf.data_sensitivity = DataSensitivity(item.get("data_sensitivity", "internal"))
            cf.decided_by = actor.id
            cf.decided_at = now
            applied += 1
        if applied == 0 and skipped:
            raise AgentError("every function in this proposal has already been decided; reject it")
        db.flush()
        ref = f"catalog_functions:{applied}"
        return f"{ref} (skipped {skipped} already decided)" if skipped else ref
