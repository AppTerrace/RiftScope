"""The director: which of the run's allowed moves comes first.

A scan's order was fixed: the places of a run in the order they were found,
a bounded number of them. A tester looks at what the target has shown so far
and begins where it is most likely to give: the cookie that reaches a query
before the tenth header.

That choice — and nothing else — is the director's. When a run reaches a
point where it has more places than a class is sent to, it asks for an
order:

  - the **built-in** director is the engine's own order (the places a fact
    of this run points at first, then by kind). It is what every run has;
  - a **model** may be asked instead, where the installation's AI level
    says so (Half: for the classes that need both keys; Full: for the
    read-only tactics too), a model is configured and licensed, and the
    month's token cap is not used up.

**What a model is shown**: the candidate moves *by reference* — a number
each, with the method, the kind of page, the kind of place, its name and
what kind of value was seen there — the run's facts, and what is left of
the budget. No value of a parameter, no body, no header, no answer of the
target. What the target wrote (a parameter's name, a path) is fenced as
data.

**What a model can do**: answer with some of those numbers, in an order,
and one line of why. The engine keeps the numbers that are in the list,
once each; whatever else the answer holds — an address, a value, a move
that was not offered — is dropped. The moves the model did not name follow
in the engine's own order, so a model can put a move first and cannot take
one away, add one, or change what a move sends. Every move goes through the
scan's client like any other request.

**One call a decision, and no conversation kept.** What the director knows
is what it is handed each time. So a decision can be stored and read again
— the prompt, the answer, the model, the tokens (``ai_decisions``) — a
model that only writes JSON can take part, and text the target wrote cannot
pile up over turns.

**When the model does not answer** — a timeout, a refusal, an answer that
is not the shape asked for, a cap that is used up — the engine's own order
stands, the decision says so, and the run goes on.
"""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
from dataclasses import dataclass, field
from typing import Any

from app.ai import boundary, levels, prompt_versions, prompts, routing
from app.ai.providers import (
    MODEL_MODES,
    AiConfigError,
    ProviderError,
    current_mode,
    masks_pii,
    model_provider,
)
from app.ai.providers.base import AiMode

log = logging.getLogger("riftscope.ai.director")

# Moves one decision is shown, and how many a model may put in order.
MAX_CANDIDATES = 60
MAX_CHOSEN = 16
# Decisions a model is asked for in one run, by level.
MAX_DECISIONS = {levels.AiLevel.HALF: 4, levels.AiLevel.FULL: 12}
MAX_WHY = 300
MAX_PROMPT = 24000

READ_ONLY = "read_only"
BOTH_KEYS = "both_keys"

PREAMBLE = """\
You are a component of RiftScope, a tool for AUTHORIZED penetration testing. A person \
has approved a scan's plan and its limits. The scan's engine holds a list of MOVES it \
is already allowed to make: each is one test at one place of the target. Your one task \
is to say which of those moves the engine should make FIRST.

You cannot add a move, change what a move sends, name an address or a value, read an \
answer, or decide what is a finding. You answer with numbers from the list you are \
given, and nothing else is used. Moves you do not name are still made, after yours, in \
the engine's own order.

{data_rule}

Respond with ONLY one JSON object of the shape asked for. No prose, no markdown.""".replace(
    "{data_rule}", prompts.DATA_RULE
)

TASK = """\
Put first the moves most likely to show a real weakness, given what the run has \
learned (the facts). A place a fact points at comes before one nothing is known of. \
A field of a body or a cookie the application set usually comes before a request \
header. Choose at most {most} moves. For a move, give its number "i" from the list."""

SCHEMA = '{"moves": [<i>, <i>, …], "why": "<one line, at most 300 characters>"}'
# The same shape as a provider may hold the answer to it.
ANSWER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "moves": {"type": "array", "items": {"type": "integer"}},
        "why": {"type": "string"},
    },
    "required": ["moves", "why"],
    "additionalProperties": False,
}


@dataclass
class Decision:
    """One decision of a run's director, as it is stored."""

    family: str
    tier: str
    by: str  # "built-in" or "model"
    order: list[int]  # the candidates' numbers, in the order they are made
    chosen: list[int] = field(default_factory=list)  # those a model named and the engine kept
    candidates: int = 0
    why: str = ""
    fell_back: str = ""  # why the engine's own order stands, where a model was to be asked
    mode: str = ""
    model: str = ""
    seat: str = ""  # which seat's model was asked (app/ai/routing.py)
    usage: dict[str, int] = field(default_factory=dict)
    prompt: str = ""
    prompt_sha256: str = ""
    answer: str = ""
    prompt_version: str = ""  # app/ai/prompt_versions.py

    def document(self) -> dict[str, Any]:
        return {
            "family": self.family,
            "tier": self.tier,
            "by": self.by,
            "order": self.order[:MAX_CANDIDATES],
            "chosen": self.chosen,
            "candidates": self.candidates,
            "why": self.why,
            "fell_back": self.fell_back,
            "mode": self.mode,
            "model": self.model,
            "seat": self.seat,
            "usage": self.usage,
            "prompt": self.prompt,
            "prompt_sha256": self.prompt_sha256,
            "answer": self.answer,
            "prompt_version": self.prompt_version,
        }


class Director:
    """The director of one run. Made once, before the run sends anything,
    from what the installation and the project allow; asked at each point
    where a run has more places than it tests."""

    def __init__(
        self,
        settings: Any = None,
        *,
        level: levels.AiLevel = levels.AiLevel.NONE,
        licensed: bool = False,
        cap_reached: bool = False,
        masked: Any = None,
        names: tuple[str, ...] = (),
    ) -> None:
        self._settings = settings
        self.level = level
        self._masked = masked or (lambda text: text)
        # The names the project's own records hold (app/ai/boundary.py).
        self._names = names
        self.decisions: list[Decision] = []
        self._asked = 0
        self._why_not = ""
        mode = AiMode.DISABLED
        if settings is not None:
            try:
                mode = current_mode(settings)
            except AiConfigError as e:
                self._why_not = f"the AI layer is misconfigured ({str(e)[:120]})"
        self._mode = mode
        if not self._why_not:
            if mode not in MODEL_MODES:
                # With the built-in proposer every level is No AI: there is
                # no model to fall back from, and nothing to put on record.
                self.level = levels.AiLevel.NONE
            elif not licensed:
                self._why_not = "the license does not include model-backed work"
            elif cap_reached:
                self._why_not = "the month's token cap is used up"

    def masks_with(self, masked: Any) -> None:
        """The run's own masking, once its client exists: what a secret of
        the scan looks like is the client's to know."""
        if masked is not None:
            self._masked = masked

    def _model_for(self, tier: str) -> str:
        """Why a model is not asked for a decision of this tier ("" = it is)."""
        if self.level in (levels.AiLevel.NONE, levels.AiLevel.LESS):
            return ""  # nothing to fall back from: the level leaves the director built-in
        if self.level == levels.AiLevel.HALF and tier != BOTH_KEYS:
            return ""
        if self._why_not:
            return self._why_not
        if self._asked >= MAX_DECISIONS.get(self.level, 0):
            return f"a run asks a model for {MAX_DECISIONS[self.level]} decisions at most"
        return "ask"

    def order(
        self,
        family: str,
        tier: str,
        shapes: list[dict[str, Any]],
        facts: list[dict[str, str]],
        budget_left: int | None = None,
    ) -> list[int]:
        """The order the candidates are made in: their numbers, every one of
        them, once. ``shapes``: each candidate as it may be shown (a place's
        shape: no value). The decision is kept (:attr:`decisions`)."""
        built_in = list(range(len(shapes)))
        decision = Decision(family, tier, "built-in", built_in, candidates=len(shapes))
        wanted = self._model_for(tier) if len(shapes) > 1 else ""
        if wanted == "ask":
            self._asked += 1
            self._ask(decision, shapes, facts, budget_left)
        elif wanted:
            decision.fell_back = wanted
        self.decisions.append(decision)
        return decision.order

    def _ask(
        self,
        decision: Decision,
        shapes: list[dict[str, Any]],
        facts: list[dict[str, str]],
        budget_left: int | None,
    ) -> None:
        nonce = secrets.token_hex(6)
        shown = shapes[:MAX_CANDIDATES]
        moves = [
            {
                "i": i,
                "method": s.get("method", ""),
                "kind": s.get("kind", ""),
                "holds": s.get("holds", ""),
                "source": s.get("source", ""),
            }
            for i, s in enumerate(shown)
        ]
        # What the target wrote, by the move's number: fenced.
        named = "\n".join(
            f"{i}: path={self._masked(str(s.get('path', '')))[:200]} "
            f"name={self._masked(str(s.get('name', '')))[:120]}"
            for i, s in enumerate(shown)
        )
        learned = "\n".join(
            f"- {f.get('kind', '')}: {self._masked(str(f.get('value', '')))[:200]}"
            f" @ {self._masked(str(f.get('place', '')))[:200]}"
            for f in facts[:60]
        )
        user = "\n\n".join(
            [
                TASK.format(most=MAX_CHOSEN),
                f"The class these moves belong to: {decision.family} ({decision.tier}).",
                "Requests left in the run's budget: "
                + (str(budget_left) if budget_left is not None else "not limited"),
                "The moves:\n" + json.dumps(moves, separators=(",", ":")),
                prompts.fence(nonce, "places", named or "(none)"),
                prompts.fence(nonce, "facts", learned or "(none)"),
                f"Return JSON of exactly this shape:\n{SCHEMA}",
            ]
        )[:MAX_PROMPT]
        # The rules first and the same in every call (a provider may keep
        # them); the delimiter of this call after them.
        system, fixed = prompts.split_system(PREAMBLE, nonce)
        decision.mode = self._mode.value
        at = routing.route(self._settings, routing.DIRECTOR)
        decision.model, decision.seat = at.model, at.seat.value
        # On record is what the model is sent: the prompt after the step
        # every call goes through (app/ai/boundary.py), and its digest.
        bound = boundary.with_mask(self._masked, boundary.Boundary(names=self._names))
        sent = boundary.Pass(bound, pii=masks_pii(at.settings)).call(system, user, fixed)
        decision.prompt = sent[1]
        decision.prompt_version = prompt_versions.stamp(routing.DIRECTOR)
        decision.prompt_sha256 = hashlib.sha256((sent[0] + "\n" + sent[1]).encode()).hexdigest()
        try:
            asked = routing.ask(
                self._settings,
                routing.DIRECTOR,
                lambda to: model_provider(to),  # this module's, as a test may replace it
                system,
                user,
                boundary=bound,
                max_tokens=600,
                schema=ANSWER_SCHEMA,
                fixed=fixed,
            )
        except ProviderError as e:
            decision.fell_back = f"the model did not answer ({type(e).__name__})"
            return
        except Exception as e:  # a director that breaks must not break a scan
            log.exception("the director's model call failed")
            decision.fell_back = f"the model could not be asked ({type(e).__name__})"
            return
        gen = asked.gen
        decision.model = gen.model or asked.route.model
        decision.seat = asked.route.seat.value
        decision.usage = asked.usage()
        data = gen.data if isinstance(gen.data, dict) else {}
        decision.answer = json.dumps(data, separators=(",", ":"))[:2000]
        named_moves = data.get("moves")
        if not isinstance(named_moves, list):
            decision.fell_back = "the model's answer was not the shape asked for"
            return
        kept: list[int] = []
        for raw in named_moves:
            # A number of the list, once: anything else an answer holds is
            # dropped — a move that was not offered, an address, a value.
            if isinstance(raw, bool) or not isinstance(raw, int):
                continue
            if 0 <= raw < len(shown) and raw not in kept:
                kept.append(raw)
            if len(kept) >= MAX_CHOSEN:
                break
        if not kept:
            decision.fell_back = "the model named no move of the list"
            return
        why = data.get("why")
        decision.why = self._masked(str(why))[:MAX_WHY] if isinstance(why, str) else ""
        decision.by = "model"
        decision.chosen = kept
        decision.order = [*kept, *(i for i in range(len(shapes)) if i not in kept)]


def for_run(db: Any, project_id: Any, masked: Any = None) -> Director:
    """The director of a run of this project, as things stand now: the
    installation's level (or the project's own, lower one), the model that
    is configured, the license, the month's cap."""
    from app import entitlements
    from app.ai import service

    try:
        settings = service.settings_for(db)
        level = service.level_for(db, settings, project_id)
        licensed = entitlements.current(db).has(entitlements.Feature.AI_MODELS)
        cap = service.month_spend(db, settings, project_id)["reached"]
    except Exception:  # the AI layer's trouble is never a scan's
        log.exception("the director could not be set up: the engine's own order stands")
        return Director()
    if not getattr(settings, "ai_enabled", True):
        return Director()
    try:
        names = boundary.names_of(db, project_id)
    except Exception:
        log.exception("the project's names could not be read for the director")
        names = ()
    return Director(
        settings, level=level, licensed=licensed, cap_reached=cap, masked=masked, names=names
    )
