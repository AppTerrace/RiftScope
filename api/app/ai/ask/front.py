"""Ask as a front of the tool layer: which tools, about what, and what of
their answers reaches the model.

The tool layer (app/agent_tools) decides who may call a tool and makes every
answer small, masked and fenced. Its first front, the agent endpoint, hands
a person's whole view to that person's own agent. This front is narrower,
and the narrowing is code, not a sentence in a prompt:

- **Read tools only.** The list is written out here (:data:`OFFERED`); a
  tool that is not on it is not offered, and every call is made read-only
  (``agent_tools.call`` refuses a propose tool to a read-only caller). A
  test holds that every read tool is either offered or left out by name.
- **One project.** A question is asked on a project, or on a target of one.
  Every id a call names — a project, a target, a scan, a finding, a pentest
  — is looked up before the tool runs, and a call that names a record of
  another project is answered with a refusal, whatever the model was told
  by a page it read. A tool that would list across projects is given this
  project's id. The call still runs as the person who asked, so somebody
  pinned to an organization reads what they may see and no more.
- **The design document stays in.** Where the answering model is outside
  the installation and the project does not allow it
  (app/ai/ask/rules.py), what the tools return of a target's design is held
  back: the sentences of its items wherever they are quoted, a finding that
  quotes a rule, the functions the catalog has from the design, a design
  brief's summary.

It also keeps what the conversation is allowed to cite: the records the
tools returned, checked once more to be this project's (:meth:`Front.known`).
"""

from __future__ import annotations

import json
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import agent_tools
from app.agent_tools import Kind, Tool, ToolError
from app.agent_tools.base import MAX_PAGE
from app.ai.ask.citations import Record
from app.ai.boundary import Boundary
from app.ai.boundary import of as boundary_of
from app.ai.providers.base import ToolCall, ToolResult, ToolSpec
from app.ai.redaction import redact
from app.config import get_settings
from app.design.catalog import FROM_DESIGN
from app.models import (
    CatalogFunction,
    DesignItem,
    Finding,
    Pentest,
    Project,
    Scan,
    SpecDocument,
    Target,
    User,
)

# The name this front writes into the audit line of each call.
FRONT = "ask"

# The tools a question may read with, in the order the model is told of them.
OFFERED: tuple[str, ...] = (
    "get_project",
    "list_targets",
    "get_target",
    "list_findings",
    "get_finding",
    "list_scans",
    "get_scan",
    "get_coverage",
    "compare_scans",
    "get_facts",
    "get_catalog",
    "list_requests",
    "list_proposals",
)
# Read tools that are not offered, each for a reason.
NOT_OFFERED: dict[str, str] = {
    "list_projects": "a question is about one project; the others are not its to list",
}
# Tools that take a project's id and are given this project's where a call
# names no record: without it they would list across every project.
_PINNED = frozenset(
    {"get_project", "list_targets", "list_findings", "list_scans", "list_proposals"}
)
# Each argument that names a record, and the table that says whose it is.
_OWNER: dict[str, Any] = {
    "project_id": Project,
    "target_id": Target,
    "scan_id": Scan,
    "against_scan_id": Scan,
    "finding_id": Finding,
    "pentest_id": Pentest,
}

# The most rows one page holds here, and the most one answer may be: an
# answer is read again with every later turn of the exchange.
PAGE = 25
MAX_RESULT_CHARS = 40_000

# What a result's keys say a value is. ``id`` is the tool's own kind.
_ID_KIND = {
    "get_project": "project",
    "list_targets": "target",
    "get_target": "target",
    "list_findings": "finding",
    "get_finding": "finding",
    "compare_scans": "finding",
    "list_scans": "scan",
    "get_scan": "scan",
}
_KEY_KIND = {
    "project_id": "project",
    "target_id": "target",
    "scan_id": "scan",
    "against_scan_id": "scan",
    "previous_scan_id": "scan",
    "found_by_scan_id": "scan",
    "last_scan_id": "scan",
    "pentest_id": "pentest",
}
_KIND_MODEL: dict[str, Any] = {
    "project": Project,
    "target": Target,
    "scan": Scan,
    "finding": Finding,
    "pentest": Pentest,
}

OUT_OF_SCOPE = (
    "That is not a record of this project. This conversation reads one project, the one "
    "the question was asked on, and nothing else."
)
WITHHELD = "[withheld: the design document]"
WITHHELD_NOTE = (
    "Part of this is what the application's design document says. This project does not "
    "let that be read by a model outside the installation, so it was left out here. If "
    "the question needs it, say that it was withheld; do not guess it."
)
# A sentence of the design shorter than this is not looked for: it would
# also be a sentence of anything.
_MIN_NEEDLE = 16
_QUOTE_CUT = 300  # how much of a rule's sentence a finding's evidence quotes


class Refused(Exception):
    """A call this front does not make, said in words the model can read."""


def _as_id(value: Any) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        return None


def scoped(db: Session, project_id: uuid.UUID, name: str, arguments: dict[str, Any]) -> dict:
    """``arguments`` as the tool may be called with them for a question about
    ``project_id``. Raises :class:`Refused` where a call names a record that
    is not this project's, or an id this front cannot place."""
    out = dict(arguments)
    named = 0
    for key, value in arguments.items():
        if not key.endswith("_id") or value is None:
            continue
        model = _OWNER.get(key)
        given = _as_id(value)
        if model is None or given is None:
            raise Refused(f"{key}: give an id a tool returned in this conversation")
        owner = (
            given
            if model is Project
            else db.scalar(select(model.project_id).where(model.id == given))
        )
        if owner != project_id:
            # A record that is not there reads the same as another project's.
            raise Refused(OUT_OF_SCOPE)
        named += 1
    if named == 0:
        if name not in _PINNED:
            raise Refused("Name a record of this project: an id a tool returned")
        out["project_id"] = str(project_id)
    limit = out.get("limit")
    if isinstance(limit, int) and not isinstance(limit, bool) and limit > PAGE:
        out["limit"] = PAGE
    return out


def _walk_ids(value: Any, tool: str, found: set[Record]) -> None:
    if isinstance(value, list):
        for item in value:
            _walk_ids(item, tool, found)
        return
    if not isinstance(value, dict):
        return
    for key, inner in value.items():
        kind = _ID_KIND.get(tool) if key == "id" else _KEY_KIND.get(key)
        given = _as_id(inner) if kind and isinstance(inner, str) else None
        if kind and given is not None:
            found.add((kind, str(given)))
        elif key == "about" and isinstance(inner, dict):
            # What a proposal is about.
            subject = _as_id(inner.get("id"))
            if inner.get("type") in _KIND_MODEL and subject is not None:
                found.add((str(inner["type"]), str(subject)))
        else:
            _walk_ids(inner, tool, found)


def _scrub(value: Any, needles: list[str], count: Counter[str]) -> Any:
    """``value`` with every sentence of the design masked out of its texts."""
    if isinstance(value, str):
        out = value
        for needle in needles:
            if needle in out:
                count["design"] += out.count(needle)
                out = out.replace(needle, WITHHELD)
        return out
    if isinstance(value, dict):
        return {k: _scrub(v, needles, count) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v, needles, count) for v in value]
    return value


@dataclass
class Front:
    """The tool layer as one question sees it."""

    db: Session
    user: User
    project_id: uuid.UUID
    # Hold back what the design document says (app/ai/ask/rules.py).
    design_withheld: bool = False
    ip: str = ""
    # What the calls of this question came to.
    masked: Counter[str] = field(default_factory=Counter)
    withheld: int = 0
    calls: int = 0
    called: list[str] = field(default_factory=list)
    refused: int = 0
    # The target of each pentest :meth:`known` named, by the pentest's id.
    on_target: dict[str, str] = field(default_factory=dict)
    _found: set[Record] = field(default_factory=set)
    _needles: list[str] | None = None
    _tools: list[Tool] | None = None
    _bound: Boundary | None = None

    def boundary(self) -> Boundary:
        """What a call to the model about this project may carry
        (app/ai/boundary.py): read once a question."""
        if self._bound is None:
            self._bound = boundary_of(self.db, self.project_id)
        return self._bound

    # ── which tools ──────────────────────────────────────────────────────

    def tools(self) -> list[Tool]:
        """The tools this person's question may call: the offered ones their
        role and the licence allow (a client viewer has none)."""
        if self._tools is None:
            may = {t.name for t in agent_tools.visible_to(self.db, self.user, read_only=True)}
            self._tools = [
                agent_tools.BY_NAME[name]
                for name in OFFERED
                if name in may and agent_tools.BY_NAME[name].kind is Kind.READ
            ]
        return self._tools

    def specs(self) -> list[ToolSpec]:
        return [ToolSpec(t.name, t.description, t.input_schema) for t in self.tools()]

    # ── one call ─────────────────────────────────────────────────────────

    def answer(self, call: ToolCall) -> ToolResult:
        """Run one call of the model and return what it is answered with. A
        call that is refused, here or by the tool layer, is answered with the
        reason and changes nothing."""
        try:
            result, masked = self.read(call)
            content = json.dumps(result, default=str, separators=(",", ":"))
            if len(content) > MAX_RESULT_CHARS:
                raise Refused(
                    "The answer is larger than one reading may be. Ask for fewer rows "
                    f"(limit, at most {PAGE}) or a narrower filter."
                )
        except Refused as e:
            self.refused += 1
            return ToolResult(call.id, call.name, str(e), error=True)
        except ToolError as e:
            self.refused += 1
            return ToolResult(call.id, call.name, f"{e.code}: {e.message}", error=True)
        # Only now is it something the model read: what it may name, and what
        # was masked before it did.
        self.masked.update(masked)
        _walk_ids(result, call.name, self._found)
        return ToolResult(call.id, call.name, content)

    def read(self, call: ToolCall) -> tuple[dict[str, Any], Counter[str]]:
        """(what the tool answered, as this front lets it through; how many
        values the tool layer masked in it, by kind)."""
        if call.invalid:
            raise Refused(f"{call.name}: {call.invalid}")
        if call.name not in {t.name for t in self.tools()}:
            raise Refused("No such tool here. Use one of the tools you were given.")
        arguments = scoped(self.db, self.project_id, call.name, call.arguments)
        self.calls += 1
        self.called.append(call.name)
        result, run = agent_tools.call_as(
            self.db,
            self.user,
            call.name,
            arguments,
            front=FRONT,
            read_only=True,
            ip=self.ip,
        )
        if run.project_id is not None and run.project_id != self.project_id:
            # The check above already said no; this is the same rule read
            # from what the tool itself says it answered about.
            raise Refused(OUT_OF_SCOPE)
        if self.design_withheld:
            result = self._without_design(call.name, arguments, result)
        return result, Counter(run.masked)

    # ── what may be cited ────────────────────────────────────────────────

    def known(self, more: set[Record] | None = None) -> dict[Record, str]:
        """The records the tools returned (and ``more``: those of the
        conversation's earlier answers) that are this project's, each with
        the name its link is shown under. A record that is not there, or not
        this project's, is not in it."""
        wanted = self._found | (more or set())
        out: dict[Record, str] = {}
        for kind, model in _KIND_MODEL.items():
            ids = [i for i in (_as_id(given) for k, given in wanted if k == kind) if i]
            if not ids:
                continue
            owner = model.id if model is Project else model.project_id
            for row in self.db.scalars(
                select(model).where(model.id.in_(ids), owner == self.project_id)
            ):
                out[(kind, str(row.id))] = _label(kind, row)
                if kind == "pentest":
                    # A pentest has no page of its own: it is on its target's.
                    self.on_target[str(row.id)] = str(row.target_id)
        return out

    def add(self, kind: str, given: uuid.UUID) -> None:
        """A record the conversation starts with: the project, the target."""
        self._found.add((kind, str(given)))

    # ── the design document ──────────────────────────────────────────────

    def _design_needles(self) -> list[str]:
        if self._needles is None:
            said: set[str] = set()
            rows = self.db.execute(
                select(DesignItem.statement, DesignItem.quote).where(
                    DesignItem.project_id == self.project_id
                )
            )
            pii = get_settings().ai_redact_pii
            for statement, quote in rows:
                for text in (statement, quote, (quote or "")[:_QUOTE_CUT]):
                    text = (text or "").strip()
                    if len(text) < _MIN_NEEDLE:
                        continue
                    said.add(text)
                    # …and as the tool layer's masking left it.
                    masked = redact(text, redact_pii=pii).text
                    if len(masked) >= _MIN_NEEDLE:
                        said.add(masked)
            # The longest first: a sentence before a part of it.
            self._needles = sorted(said, key=len, reverse=True)
        return self._needles

    def _quotes_design(self, finding_id: uuid.UUID) -> bool:
        """Whether a finding's own text, as stored, holds a sentence of the
        design: read before masking and cutting, so neither hides it."""
        row = self.db.get(Finding, finding_id)
        if row is None:
            return False
        texts = (row.description, row.evidence, row.steps_to_reproduce, row.impact)
        whole = "\n".join(t for t in texts if t)
        return any(needle in whole for needle in self._design_needles())

    def _without_design(self, name: str, arguments: dict, result: dict) -> dict[str, Any]:
        before = self.withheld
        count: Counter[str] = Counter()
        result = _scrub(result, self._design_needles(), count)
        self.withheld += count["design"]

        if name == "get_finding":
            given = _as_id(arguments.get("finding_id"))
            if given is not None and self._quotes_design(given):
                for key in (
                    "untrusted_description",
                    "untrusted_evidence",
                    "untrusted_steps_to_reproduce",
                    "untrusted_impact",
                ):
                    if result.get(key):
                        result[key] = ""
                        self.withheld += 1
                result["evidence_next_cursor"] = None
        elif name == "get_catalog":
            target_id = _as_id(arguments.get("target_id"))
            only_design = set(
                self.db.scalars(
                    select(CatalogFunction.id)
                    .join(SpecDocument, SpecDocument.id == CatalogFunction.spec_document_id)
                    .where(
                        CatalogFunction.target_id == target_id,
                        SpecDocument.filename == FROM_DESIGN,
                    )
                )
            )
            touched: set[str] = set()
            for links in self.db.scalars(
                select(DesignItem.links).where(DesignItem.target_id == target_id)
            ):
                ids = links.get("function_ids") if isinstance(links, dict) else None
                touched.update(str(i) for i in ids or [])
            kept = []
            for item in result.get("items") or []:
                if _as_id(item.get("id")) in only_design:
                    # A function the catalog has from the design alone.
                    self.withheld += 1
                    continue
                if str(item.get("id")) in touched:
                    # The design may have filled these in; which of them it
                    # did is not recorded, so none is passed on.
                    item = {
                        **item,
                        "role_required": None,
                        "data_sensitivity": None,
                        "untrusted_parameters": "",
                    }
                    self.withheld += 1
                kept.append(item)
            result["items"] = kept
        elif name == "list_proposals":
            for item in result.get("items") or []:
                if item.get("agent") == "design_brief" and item.get("untrusted_summary"):
                    item["untrusted_summary"] = ""
                    self.withheld += 1

        if self.withheld > before:
            result["design_withheld"] = WITHHELD_NOTE
        return result


def _label(kind: str, row: Any) -> str:
    """The name a record's link is shown under, to the person who asked.
    (Never sent to the model: a finding's title is the target's text.)"""
    if kind == "finding":
        return str(row.title_override or row.title)[:200]
    if kind == "target":
        return str(row.label or row.hostname)[:200]
    if kind == "project":
        return str(row.name)[:200]
    if kind == "scan":
        day = row.created_at.date().isoformat() if row.created_at else ""
        what = f"Round {row.round}" if row.pentest_id and row.round else "Scan"
        return f"{what} · {day}".strip(" ·")
    if kind == "pentest":
        target = getattr(row, "target", None)
        name = (target.label or target.hostname) if target is not None else ""
        return f"Pentest of {name}"[:200] if name else "Pentest"
    return kind


# Every page a tool may be asked for fits the layer's own limit.
assert PAGE <= MAX_PAGE  # noqa: S101
