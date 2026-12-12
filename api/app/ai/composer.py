"""The composer: a model that writes requests, and what it is asked.

The director (app/ai/director.py) may put a run's moves in an order. This is
one step further, and only where a person approved it for a round: the model
is shown a case — an address of the target and the places at it — and writes
a request. What it writes is text. The engine reads it, screens it, sends it
and says what the answer showed (app/scanning/composed.py,
app/scanning/oracles.py). This module only asks.

**One call a step, and no conversation kept.** Each call is handed a case
file the engine wrote: the places, the facts, the steps of this case so far
— what was asked, and how each ended in the engine's words — and a masked
excerpt of the last answer. So a step can be stored and read again (the
prompt, the answer, the model, the tokens: ``ai_steps``), a model that only
writes JSON can take part, and text of the target cannot pile up over turns.

**What a model is shown.** The places by number and shape (no value of the
target's), the facts, the accounts by number, the oracles and what each
needs, what is left of the run's bounds — and, of the answers to its own
requests, an excerpt: masked by the run and by the AI layer's redaction,
cut, and inside a fence marked as data. That last part is target content at
the model's provider, which is why this is a person's choice per engagement.

**What a model can do.** Name a place and a value and one oracle; look at a
path; leave a note for a person; end the case. Nothing else in its answer is
used. It cannot name a host, see a credential, write a finding or say what
an answer showed.

**What ends a case.** A finding; a note; the model saying it is done; six
steps; three steps in a row that ended the same way — a tester who has been
refused three times changes approach, and the engine moves to the next case.

**What ends the composer.** A model that does not answer (a timeout, a
refusal, an answer that is no object), the run's bound on model-written
requests or on tokens, or every case closed. The run goes on either way:
the engine's own tests do not wait for a model.

No knowledge is loaded into the prompt: no library of techniques, no list of
payloads. A model that can do this work knows them; one that cannot is not
helped by reading them, and each page of them is paid for at every step.
"""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.ai import boundary, levels, pricing, prompt_versions, prompts, routing
from app.ai.providers import (
    MODEL_MODES,
    AiConfigError,
    ProviderError,
    current_mode,
    masks_pii,
    model_provider,
)
from app.ai.providers.base import AiMode
from app.scanning import composed, oracles

log = logging.getLogger("riftscope.ai.composer")

MAX_PROMPT = 40000
MAX_OUTPUT_TOKENS = 900
# What one run may spend on it, in tokens in and out (a plan may state less).
MAX_RUN_TOKENS = 600_000
# Steps the seat above takes of a case the first try gave up on.
SECOND_TRY_STEPS = 3

PREAMBLE = """\
You are a component of RiftScope, a tool for AUTHORIZED penetration testing. The owner \
of the target has agreed to this test in writing, and a person has approved this round \
and its limits. You work on one CASE at a time: an address of the target and the places \
at it where a value can be put. Your task is to write ONE next step that could show a \
real weakness there.

You do not send anything and you do not decide what an answer showed. The engine reads \
your step, checks it against its rules, sends it, and an ORACLE — code — reads the \
answer. You name the oracle; the engine fills its tokens ({marker}, {a}, {b}, \
{elsewhere}, {callback}, {seconds}, {ran}) and you never see them before the answer.

A step is ONE JSON object, one of:
  {"place": <number>, "value": "...", "oracle": "...", "why": "..."}
  {"request": {"method": "GET|POST|PUT|PATCH", "path": "/...", "kind": \
"query|form|json|path|header|cookie", "name": "...", "fields": {...}}, "value": "...", \
"oracle": "...", "why": "..."}
  {"look": "/path?query", "why": "..."}       a GET, to learn what is there
  {"note": "...", "why": "..."}               something a person should test by hand
  {"done": true, "why": "..."}                nothing more to try in this case
Optional members of a step with an oracle: "claim" (one of the oracle's), "control" \
(for differs_from_control), "as" (an account's number, -1 for nobody), "other" (for \
served_to_another), "read" (for change_taken: a path to read the object back from).

Rules the engine holds you to — a step that breaks one is refused and costs you a step:
- A path is under the target. You never write a host. An address inside a value is \
{callback} or {elsewhere}.
- GET, POST, PUT, PATCH only. Fields beside the place hold plain values.
- A value for a database pause, a shell pause or a shell echo is the plain form the \
engine's own tests use: one core, joined by quotes and brackets, nothing else.
- A script runs {ran} and reaches for nothing. Nothing that stays on the target runs.
- Do not repeat a step that was refused or showed nothing: change the place, the value \
or the oracle, or end the case.
- A status code proves nothing by itself, and nothing you say is a finding.

{data_rule}

Respond with ONLY one JSON object. No prose, no markdown.""".replace(
    "{data_rule}", prompts.DATA_RULE.replace("the task below", "the case below")
)


@dataclass
class Record:
    """One step of the composer, as it is stored (``ai_steps``)."""

    case: int
    step: int
    about: str
    end: str = ""
    oracle: str = ""
    refused: str = ""
    said: str = ""
    requests: int = 0
    finding: str = ""
    note: str = ""
    asked: dict[str, Any] = field(default_factory=dict)
    fell_back: str = ""  # why no model answered this step, where none did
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
            "case": self.case,
            "step": self.step,
            "about": self.about,
            "end": self.end,
            "oracle": self.oracle,
            "refused": self.refused,
            "said": self.said,
            "requests": self.requests,
            "finding": self.finding,
            "note": self.note,
            "asked": self.asked,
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


class Composer:
    """The composer of one run. Made once, before the run sends anything,
    from what the installation, the project and the plan allow."""

    def __init__(
        self,
        settings: Any = None,
        *,
        level: levels.AiLevel = levels.AiLevel.NONE,
        licensed: bool = False,
        cap_reached: bool = False,
        project_allows: bool = False,
        masked: Any = None,
        max_tokens: int = MAX_RUN_TOKENS,
        names: tuple[str, ...] = (),
    ) -> None:
        self._settings = settings
        self._masked = masked or (lambda text: text)
        # The names the project's own records hold (app/ai/boundary.py).
        self._names = names
        self.records: list[Record] = []
        self.tokens = 0
        self.max_tokens = max_tokens
        self.stopped = ""  # why it asks no more in this run ("" = it does)
        # Steps a second try has left of its case (0: this is no second try).
        self._extra_left = 0
        why = ""
        mode = AiMode.DISABLED
        if settings is not None:
            try:
                mode = current_mode(settings)
            except AiConfigError as e:
                why = f"the AI layer is misconfigured ({str(e)[:120]})"
        self._mode = mode
        if not why:
            if settings is None or mode not in MODEL_MODES:
                why = "no model is configured"
            elif not project_allows:
                why = "the project does not let a model write requests"
            elif level != levels.AiLevel.FULL:
                why = "the AI level is below Full"
            elif not licensed:
                why = "the license does not include model-backed work"
            elif cap_reached:
                why = "the month's token cap is used up"
        self.why_not = why

    def masks_with(self, masked: Any) -> None:
        if masked is not None:
            self._masked = masked

    # ── a run's cases ────────────────────────────────────────────────────────

    def work(
        self,
        session: composed.Session,
        cases: list[composed.Case],
        *,
        on_step: Callable[[composed.Case, composed.Step], None] | None = None,
    ) -> None:
        """Work through ``cases``. Whatever happens to the model, this
        returns; a halt and a spent request budget are the run's, and pass."""
        if self.why_not:
            self.stopped = self.why_not
            return
        for case in cases:
            if self.stopped:
                return
            self._case(session, case, on_step)

    def _case(
        self,
        session: composed.Session,
        case: composed.Case,
        on_step: Callable[[composed.Case, composed.Step], None] | None,
    ) -> None:
        taken: list[composed.Step] = []
        role, limit, since, number = routing.COMPOSER, composed.MAX_STEPS, 0, 0
        while number < limit:
            number += 1
            if session.left <= 0:
                self.stopped = "the run has sent as many model-written requests as its plan allows"
                return
            if self.tokens >= self.max_tokens:
                self.stopped = "the run has spent the tokens its plan allows a model"
                return
            record = Record(case.number, number, case.about, mode=self._mode.value)
            self.records.append(record)
            self._extra_left = limit - len(taken) if role == routing.COMPOSER_AGAIN else 0
            answer = self._ask(record, session, case, taken, role)
            if answer is None:
                self.stopped = record.fell_back
                return
            step = session.take(case, number, answer)
            taken.append(step)
            record.end, record.oracle = step.end, step.oracle
            record.refused, record.said = step.refused[:400], step.said[:400]
            record.requests, record.note, record.asked = step.requests, step.note, step.asked
            record.finding = step.finding.title[:300] if step.finding is not None else ""
            if on_step is not None:
                on_step(case, step)
            if step.end in (composed.DONE, composed.NOTE, composed.FINDING):
                return
            last = [s.end for s in taken[since:][-composed.SAME_ENDS :]]
            if len(last) == composed.SAME_ENDS and len(set(last)) == 1:
                # Three in a row that ended alike: the next case — or, where
                # an installation switched it on, the same case once more by
                # the seat above, which is handed what was tried.
                if role == routing.COMPOSER and self._tries_again():
                    role, since = routing.COMPOSER_AGAIN, len(taken)
                    limit = number + SECOND_TRY_STEPS
                    continue
                return

    def _tries_again(self) -> bool:
        """Whether a case the first try gave up on is tried once more: the
        installation says so, and the seat above holds another model."""
        if not getattr(self._settings, "ai_second_try", False):
            return False
        first = routing.route(self._settings, routing.COMPOSER)
        second = routing.route(self._settings, routing.COMPOSER_AGAIN)
        return (second.model, second.address) != (first.model, first.address)

    # ── one call ─────────────────────────────────────────────────────────────

    def prompt(
        self, session: composed.Session, case: composed.Case, taken: list[composed.Step]
    ) -> tuple[str, str]:
        """(system, user) for the next step of ``case``."""
        nonce = secrets.token_hex(6)
        mask = self._masked
        listed = [
            {
                "i": i,
                "method": p.method,
                "kind": p.kind,
                "holds": p.shape()["holds"],
                "changes_state": p.changes_state,
            }
            for i, p in enumerate(case.places)
        ]
        named = "\n".join(
            f"{i}: path={mask(p.shape()['path'])[:200]} name={mask(p.shape()['name'])[:120]}"
            for i, p in enumerate(case.places)
        )
        accounts = "\n".join(
            f"{i}: {mask(str(getattr(a, 'label', '')))[:60]}"
            + (" (the scan's own)" if getattr(a, "own", False) else "")
            for i, a in enumerate(session.accounts)
        )
        before = "\n".join(
            f"step {s.number}: {json.dumps(_brief(s.asked), separators=(',', ':'))[:500]} -> "
            f"{s.end}" + (f" ({s.refused or s.said})"[:300] if (s.refused or s.said) else "")
            for s in taken
        )
        last = taken[-1].excerpt if taken else ""
        keys = (
            "Both keys are held: you may write values, and requests by POST, PUT and PATCH."
            if session.limits.both_keys
            else "Both keys are NOT held: you may look, and ask a place as another account with "
            "its own value (served_to_another). A value of yours, or a request that is not a "
            "GET, will be refused."
        )
        user = "\n\n".join(
            part
            for part in (
                # What the case is about names a place of the target as the
                # crawl read it: somebody else's text, and fenced as such.
                "The case:\n" + prompts.fence(nonce, "case", mask(case.about)[:300]),
                keys,
                f"Model-written requests left in this run: {session.left}. Steps left in this "
                f"case: {max(composed.MAX_STEPS - len(taken), self._extra_left)}.",
                "The oracles:\n" + json.dumps(oracles.menu(), separators=(",", ":")),
                "The places of this case:\n" + json.dumps(listed, separators=(",", ":")),
                prompts.fence(nonce, "places", named or "(none)"),
                prompts.fence(
                    nonce,
                    "facts",
                    "\n".join(f"- {mask(f)[:200]}" for f in case.facts) or "(none)",
                ),
                prompts.fence(nonce, "accounts", accounts or "(none beside the own)"),
                ("The steps of this case so far, each with how the engine says it ended:\n")
                + prompts.fence(nonce, "steps", before)
                if taken
                else "",
                (
                    "The answer to the last step, masked and cut:\n"
                    + prompts.fence(nonce, "answer", last)
                )
                if last
                else "",
                "Write the next step: one JSON object.",
            )
            if part
        )[:MAX_PROMPT]
        # The rules first and the same in every call (a provider may keep
        # them); the delimiter of this call after them.
        return prompts.split_system(PREAMBLE, nonce)[0], user

    def _ask(
        self,
        record: Record,
        session: composed.Session,
        case: composed.Case,
        taken: list[composed.Step],
        role: str = routing.COMPOSER,
    ) -> dict[str, Any] | None:
        system, user = self.prompt(session, case, taken)
        at = routing.route(self._settings, role)
        record.model, record.seat = at.model, at.seat.value
        # On record is what the model is sent: the prompt after the step
        # every call goes through (app/ai/boundary.py), and its digest.
        bound = boundary.with_mask(self._masked, boundary.Boundary(names=self._names))
        sent = boundary.Pass(bound, pii=masks_pii(at.settings)).call(
            system, user, prompts.fixed_of(PREAMBLE)
        )
        record.prompt = sent[1]
        record.prompt_version = prompt_versions.stamp(role)
        record.prompt_sha256 = hashlib.sha256((sent[0] + "\n" + sent[1]).encode()).hexdigest()
        try:
            asked = routing.ask(
                self._settings,
                role,
                lambda to: model_provider(to),  # this module's, as a test may replace it
                system,
                user,
                boundary=bound,
                max_tokens=MAX_OUTPUT_TOKENS,
                fixed=prompts.fixed_of(PREAMBLE),
            )
            gen = asked.gen
        except ProviderError as e:
            record.fell_back = f"the model did not answer ({type(e).__name__})"
            return None
        except Exception as e:  # a composer that breaks must not break a scan
            log.exception("the composer's model call failed")
            record.fell_back = f"the model could not be asked ({type(e).__name__})"
            return None
        record.model = gen.model or asked.route.model
        record.seat = asked.route.seat.value
        record.usage = asked.usage()
        self.tokens += pricing.tokens(record.usage)
        if not isinstance(gen.data, dict):
            record.fell_back = "the model's answer was not a JSON object"
            return None
        record.answer = self._masked(json.dumps(gen.data, separators=(",", ":")))[:4000]
        return gen.data

    # ── what a run says of it ────────────────────────────────────────────────

    def summary(self, session: composed.Session | None) -> dict[str, Any]:
        """States and counts, for the run's coverage."""
        ends: dict[str, int] = {}
        # Per claim, the requests an oracle judged: what the coverage matrix
        # counts as asked (app/methodology.py). A request that was refused,
        # or got no answer, asked nothing.
        judged: dict[str, int] = {}
        for record in self.records:
            if record.end:
                ends[record.end] = ends.get(record.end, 0) + 1
            oracle = oracles.BY_KEY.get(record.oracle)
            if oracle is not None and record.end in composed.JUDGED:
                claim = oracle.claim(str(record.asked.get("claim") or "")).key
                judged[claim] = judged.get(claim, 0) + 1
        return {
            "judged": judged,
            "cases": len({r.case for r in self.records}),
            "steps": sum(1 for r in self.records if r.end),
            "by_end": ends,
            "requests": session.requests if session is not None else 0,
            "refused": session.refused if session is not None else 0,
            "notes": len(session.notes) if session is not None else 0,
            "tokens": self.tokens,
            "stopped": self.stopped,
        }


def _brief(asked: dict[str, Any]) -> dict[str, Any]:
    """A step as the model is reminded of it: what it wrote, without the
    line of why."""
    return {k: v for k, v in asked.items() if k != "why"}


def for_run(
    db: Any, project: Any, masked: Any = None, max_tokens: int = MAX_RUN_TOKENS
) -> Composer:
    """The composer of a run of this project, as things stand now: the
    project's own switch, the installation's level (or the project's lower
    one), the model that is configured, the license, the month's cap."""
    from app import entitlements
    from app.ai import service

    try:
        settings = service.settings_for(db)
        level = service.level_for(db, settings, project.id)
        licensed = entitlements.current(db).has(entitlements.Feature.AI_MODELS)
        cap = service.month_spend(db, settings, project.id)["reached"]
    except Exception:  # the AI layer's trouble is never a scan's
        log.exception("the composer could not be set up: no model writes requests in this run")
        return Composer()
    if not getattr(settings, "ai_enabled", True):
        return Composer()
    return Composer(
        settings,
        level=level,
        licensed=licensed,
        cap_reached=cap,
        project_allows=bool(getattr(project, "allow_model_requests", False)),
        masked=masked,
        max_tokens=max_tokens,
        names=_names(db, project),
    )


def _names(db: Any, project: Any) -> tuple[str, ...]:
    try:
        return boundary.names_of(db, project.id)
    except Exception:  # the AI layer's trouble is never a scan's
        log.exception("the project's names could not be read for the composer")
        return ()


def may_write(db: Any, project: Any) -> str:
    """Why no model may write requests for this project now ("" = one
    may): what a plan is refused for, and what a person is told."""
    return for_run(db, project).why_not
