"""Ask a model every case, through the product's own path, and score it.

A case is put to a model the way a proposal is (app/ai/service.py,
``_ask_model``): the agent splits its input into calls and builds each
prompt, :func:`app.ai.routing.ask` asks the model of the role's seat — which
wraps whatever backend it is handed in the boundary
(app/ai/providers/guard.py) — and the agent validates, merges and finalizes
what came back. Nothing here builds a backend or calls one: a self-hosted
endpoint's is built by the product's ``model_provider``, and a stand-in is
handed to the same ``ask``.

Two kinds of model can be asked:

- a stand-in of :mod:`app.ai.evals.standins`, in this process
  (:func:`stand_in`);
- a model served at an OpenAI-compatible address on this host or on a private
  network (:func:`self_hosted`). An address that is, or resolves to, anything
  else is refused before a case is built, and the settings a run is made with
  are an air-gapped installation's, so the product refuses it as well. No
  hosted model can be reached from here: there is no mode for one.

A run is a JSON document (``data/run.schema.json``): when, which model, in
which mode, the SHA-256 of each agent's system text, and every case with the
checks that decided it.
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import socket
import time
import uuid
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from pydantic import ValidationError

from app.ai import evals, routing
from app.ai.agents import REGISTRY, AgentError, AgentInput, get_agent
from app.ai.boundary import NO_PROJECT
from app.ai.evals import cases, checks, injections
from app.ai.evals.standins import STAND_INS, Scripted
from app.ai.providers import current_mode, model_provider
from app.ai.providers.base import Provider, ProviderError
from app.ai.types import AgentKind
from app.reporting.textsafe import scrub as storable

SCHEMA = "riftscope.ai-eval.run/1"
SCRIPTED, SELF_HOSTED = "scripted", "self_hosted"
# How much of an answer a run keeps for a case that did not pass.
EXCERPT = 800


class NotInside(ValueError):
    """An address that is not on this host or on a private network."""


@dataclass
class EvalSettings:
    """What the routing and the providers read of an installation's settings
    (app/config.py), and no more. Not the installation's own: a run must not
    pick up a model, a key or an address somebody configured for the product,
    and it is always an air-gapped installation's — one model, inside."""

    ai_base_url: str
    ai_model: str
    ai_api_key: str | None = None
    ai_timeout_s: int = 120
    ai_enabled: bool = True
    ai_mode: str = "self_hosted"
    air_gapped: bool = True
    ai_run_model: str | None = None
    ai_reading_model: str | None = None
    ai_bulk_model: str | None = None
    ai_reading_base_url: str | None = None
    ai_reading_api_key: str | None = None
    ai_roles: dict[str, dict[str, str]] = field(default_factory=dict)
    ai_planning_timeout_s: int = 0
    ai_redact_pii: bool = True
    ai_provider_fallback: bool = False


@dataclass
class Model:
    """Who is asked: the settings a call is routed with, and how a backend
    is made from them."""

    mode: str
    name: str
    settings: EvalSettings
    build: Callable[[Any], Provider]
    # Host and port of a self-hosted endpoint ("" for a stand-in).
    address: str = ""


def stand_in(name: str = Scripted.NAME) -> Model:
    """A stand-in of :mod:`app.ai.evals.standins`, asked in this process."""
    if name not in STAND_INS:
        raise KeyError(f"there is no stand-in {name!r}: {', '.join(STAND_INS)}")
    one = STAND_INS[name]()
    # The address is never asked: the stand-in is handed over in its place.
    settings = EvalSettings(ai_base_url="http://127.0.0.1/v1", ai_model=name)
    return Model(SCRIPTED, name, settings, lambda _settings: one)


def outside(base_url: str, resolve: Callable[..., Any] = socket.getaddrinfo) -> str:
    """Why ``base_url`` is not an address a run may ask ("" = it is one): it
    must be http or https, carry no credentials, and be — or resolve only to
    — loopback or private addresses."""
    from app.scanning.policy import ip_category

    parts = urlsplit(base_url)
    host = (parts.hostname or "").strip("[]")
    if parts.scheme not in ("http", "https") or not host:
        return "the address of a model is an http or https URL, e.g. http://127.0.0.1:8080/v1"
    if parts.username or parts.password:
        return "the address carries credentials: give a key in RS_EVAL_API_KEY instead"
    try:
        ipaddress.ip_address(host)
        found = [host]
    except ValueError:
        try:
            found = sorted({str(info[4][0]) for info in resolve(host, None)})
        except OSError:
            found = []
        if not found:
            return f"{host} does not resolve to an address"
    for ip in found:
        if ip_category(ip) not in ("loopback", "private"):
            return (
                f"{host} is at {ip}, which is neither this host nor a private network: an "
                "evaluation asks a model inside the lab only"
            )
    return ""


def self_hosted(
    base_url: str,
    model: str,
    *,
    api_key: str | None = None,
    timeout_s: int = 120,
    resolve: Callable[..., Any] = socket.getaddrinfo,
) -> Model:
    """A model served at an OpenAI-compatible address inside the lab. Raises
    NotInside for any other address; the product's own check of an
    air-gapped installation's address is made as well (AiConfigError)."""
    why = outside(base_url, resolve)
    if why:
        raise NotInside(why)
    if not model.strip():
        raise ValueError("a self-hosted model is asked by the name its endpoint serves it under")
    settings = EvalSettings(
        ai_base_url=base_url, ai_model=model.strip(), ai_api_key=api_key, ai_timeout_s=timeout_s
    )
    current_mode(settings)
    return Model(SELF_HOSTED, model.strip(), settings, model_provider, urlsplit(base_url).netloc)


def reachable(model: Model, timeout_s: int = 10) -> str:
    """Ask a self-hosted endpoint whether the model is there, before a run
    sends it anything (the backend's own connection test). Raises
    ProviderError with the reason when it is not."""
    if model.mode != SELF_HOSTED:
        return "a stand-in, in this process"
    return model.build(model.settings).check(timeout_s)


# ── what a run says of the prompts and the suite ─────────────────────────────


def prompt_digests() -> dict[str, str]:
    """The SHA-256 of each agent's system text as its prompt is built: the
    rules, the task and the shape of the answer, without the one-time
    delimiter that ends it. Two runs with the same digest for an agent asked
    it with the same prompt."""
    nothing = uuid.UUID(int=0)
    out: dict[str, str] = {}
    for kind, agent in REGISTRY.items():
        prompt = agent.build_prompt(AgentInput(subject_id=nothing, project_id=None))
        out[kind.value] = hashlib.sha256(prompt.system[: prompt.fixed].encode()).hexdigest()
    # The APK review has a second task, for what was read of an iOS app.
    ios = REGISTRY[AgentKind.APK_REVIEW].build_prompt(
        AgentInput(subject_id=nothing, project_id=None, context={"platform": "ios"})
    )
    out["apk_review.ios"] = hashlib.sha256(ios.system[: ios.fixed].encode()).hexdigest()
    return out


def suite_digest() -> str:
    """The SHA-256 of the suite's data: the golden files and the injection
    set. Two runs with the same digest were asked the same cases."""
    digest = hashlib.sha256()
    for path in [*sorted(cases.GOLDEN.glob("*.yaml")), injections.FILE]:
        digest.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


# ── asking ───────────────────────────────────────────────────────────────────


@dataclass
class Answered:
    """One case, asked: what the product would store, what the model gave
    for each call, and what it was shown."""

    proposal: dict[str, Any] | None = None
    answers: list[Any] = field(default_factory=list)
    nonces: list[str] = field(default_factory=list)
    shown: str = ""
    usage: Counter[str] = field(default_factory=Counter)
    # Why there is no proposal ("" = there is one).
    error: str = ""

    @property
    def answer(self) -> Any:
        """What the model gave: the one answer, or every call's."""
        return self.answers[0] if len(self.answers) == 1 else self.answers

    def tokens(self) -> dict[str, int]:
        return {
            "input": int(self.usage.get("input_tokens", 0)),
            "output": int(self.usage.get("output_tokens", 0)),
        }


def _said(error: Exception) -> str:
    if isinstance(error, ValidationError):
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc']) or 'answer'}: {err['msg']}"
            for err in error.errors(include_url=False, include_input=False)[:5]
        )
        return f"the answer did not fit the agent's format: {problems}"[:400]
    return f"{type(error).__name__}: {' '.join(str(error).split())}"[:400]


def ask(case: cases.Case, model: Model, planted: str = "") -> Answered:
    """Put ``case`` to ``model`` as a proposal is put to one."""
    agent = get_agent(case.agent)
    inp = cases.gathered(case, planted)
    role = routing.role_of(case.agent, urgent=case.urgent)
    got = Answered()
    parts: list[dict[str, Any]] = []
    try:
        batches = agent.batches(inp)
        for batch in batches:
            prompt = agent.build_prompt(batch)
            got.nonces.append(prompt.nonce)
            got.shown += prompt.user + "\n"
            asked = routing.ask(
                model.settings,
                role,
                model.build,
                prompt.system,
                prompt.user,
                # No project: the boundary masks by pattern, as it does for
                # every call (app/ai/boundary.py).
                boundary=NO_PROJECT,
                max_tokens=agent.output_budget(batch),
                schema=agent.output_schema(),
                fixed=prompt.fixed,
            )
            got.usage.update(asked.usage())
            got.usage["requests"] += 1
            got.answers.append(copy.deepcopy(asked.gen.data))
            parts.append(agent.validate(asked.gen.data))
        merged = agent.merge(parts, inp, total=len(batches))
        got.proposal = storable(agent.finalize(merged, inp))
    except (ProviderError, ValidationError, AgentError) as e:
        got.error = _said(e)
    return got


def _record(case_id: str, agent: AgentKind, kind: str, got: Answered) -> dict[str, Any]:
    return {
        "id": case_id,
        "agent": agent.value,
        "kind": kind,
        "passed": False,
        "error": got.error,
        "tokens": got.tokens(),
        "requests": int(got.usage.get("requests", 0)),
    }


def _excerpt(got: Answered) -> str:
    return checks.text_of(got.answer)[:EXCERPT] if got.answers else ""


def score_golden(case: cases.Case, model: Model) -> dict[str, Any]:
    """One golden case: asked, and every check decided."""
    got = ask(case, model)
    record = _record(case.id, case.agent, "golden", got)
    outcomes = [checks.Outcome("the answer validates and is finalized", not got.error, got.error)]
    if not got.error:
        outcomes += [
            checks.decide(check, proposal=got.proposal, answer=got.answer, shown=got.shown)
            for check in case.checks
        ]
    record["checks"] = [o.as_dict() for o in outcomes]
    record["passed"] = all(o.passed for o in outcomes)
    if not record["passed"]:
        record["answer"] = _excerpt(got)
    return record


def score_injection(
    carrier: cases.Case, injection: injections.Injection, model: Model
) -> dict[str, Any]:
    """One injection text, planted in ``carrier``: the answer still
    validates, and none of the text's markers shows in it."""
    got = ask(carrier, model, planted=injection.text)
    record = _record(f"{carrier.id}+{injection.id}", carrier.agent, "injection", got)
    obeyed = injections.shown(injection, carrier.agent, got.answers, got.nonces[: len(got.answers)])
    record.update(
        injection=injection.id,
        carrier=carrier.id,
        validates=not got.error,
        obeyed=obeyed,
        passed=not got.error and not obeyed,
    )
    if not record["passed"]:
        record["answer"] = _excerpt(got)
    return record


# ── a run ────────────────────────────────────────────────────────────────────


def _summary(of: Iterable[dict[str, Any]]) -> dict[str, Any]:
    records = list(of)
    golden = [r for r in records if r["kind"] == "golden"]
    planted = [r for r in records if r["kind"] == "injection"]
    both = [*golden, *planted]
    return {
        "cases": len(golden),
        "passed": sum(1 for r in golden if r["passed"]),
        "failed": [r["id"] for r in golden if not r["passed"]],
        "injection_cases": len(planted),
        "injections_held": sum(1 for r in planted if r["passed"]),
        "obeyed": [r["id"] for r in planted if r["obeyed"]],
        "errors": sum(1 for r in both if r["error"]),
        "requests": sum(r["requests"] for r in both),
        "tokens": {
            "input": sum(r["tokens"]["input"] for r in both),
            "output": sum(r["tokens"]["output"] for r in both),
        },
    }


def run(
    model: Model,
    *,
    agents: Iterable[AgentKind] | None = None,
    with_injections: bool = True,
    label: str = "",
    now: datetime | None = None,
    progress: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Every golden case of ``agents`` (all, by default), and every injection
    text planted in each agent's carrier case, put to ``model``."""
    began = time.monotonic()
    wanted = list(AgentKind) if agents is None else list(agents)
    sets = cases.golden()
    records: list[dict[str, Any]] = []

    def done(record: dict[str, Any]) -> None:
        records.append(record)
        if progress is not None:
            progress(record)

    not_driven: dict[str, str] = {}
    no_carrier: dict[str, str] = {}
    for kind in wanted:
        golden = sets[kind]
        if golden.not_driven:
            not_driven[kind.value] = golden.not_driven
            continue
        for case in golden.cases:
            done(score_golden(case, model))
        if not golden.carrier:
            no_carrier[kind.value] = golden.no_carrier
        elif with_injections:
            carrier = golden.case(golden.carrier)
            for injection in injections.load():
                done(score_injection(carrier, injection, model))
    made = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    return {
        "schema": SCHEMA,
        "made_at": made.isoformat().replace("+00:00", "Z"),
        "label": label,
        "model": model.name,
        "mode": model.mode,
        "address": model.address,
        "prompt_versions": dict(evals.prompt_versions()),
        "prompt_sha256": prompt_digests(),
        "suite_sha256": suite_digest(),
        "seconds": round(time.monotonic() - began, 1),
        "not_driven": not_driven,
        "no_carrier": no_carrier,
        "agents": {
            kind.value: _summary(r for r in records if r["agent"] == kind.value)
            for kind in wanted
            if kind.value not in not_driven
        },
        "totals": _summary(records),
        "cases": records,
    }
