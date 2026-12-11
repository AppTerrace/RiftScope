"""The exchange: a model reads with tools until it answers, inside caps.

One question is a short exchange with the installation's model. The model is
handed the question and the read tools; it may ask for some, is answered,
and asks again or answers. Nothing else happens in it: every tool call goes
through :class:`app.ai.ask.front.Front`, which reads one project as the
person who asked.

It ends for one of five reasons, each a named number here:

- the model answered;
- :data:`MAX_ROUNDS` turns of the model were used;
- :data:`MAX_TOOL_CALLS` calls were made (a further call is answered with a
  refusal, and the model gets one turn to answer from what it read);
- :data:`MAX_TOKENS` were spent, in and out, over the turns;
- :data:`MAX_WALL_S` seconds passed (or the installation's own bound on a
  whole exchange, where that is shorter).

A cap that ends it before the model answered leaves no answer: the person is
told which cap it was, and is shown the records that were read. Tokens are
counted whatever the end, and count toward the month's cap.
"""

from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from app.ai import pricing, routing
from app.ai.ask import prompt
from app.ai.ask.front import Front
from app.ai.providers import ModelRefused, ProviderError, guarded, model_provider
from app.ai.providers.base import Said, ToolResult

# Turns of the model in one question: each is one call to it.
MAX_ROUNDS = 8
# Tool calls in one question, over all its turns.
MAX_TOOL_CALLS = 24
# Tokens in and out over all its turns. Each turn reads the exchange so far
# again, so this is what bounds how much of a project one question reads.
MAX_TOKENS = 200_000
# Seconds from the question to the answer.
MAX_WALL_S = 120
# The most one turn may write.
TURN_TOKENS = 3_000
# Not worth starting a turn with less time than this left.
_MIN_TURN_S = 5

ROUNDS, CALLS, TOKENS, TIME = "rounds", "calls", "tokens", "time"
STOPPED = {
    ROUNDS: f"the question needed more than the {MAX_ROUNDS} turns one question may take",
    CALLS: f"the question needed more than the {MAX_TOOL_CALLS} readings one question may make",
    TOKENS: "the question read more than one question may",
    TIME: "the answer took longer than one question may",
}


@dataclass
class Outcome:
    """What one exchange came to."""

    # What the model answered in words ("" where it did not get to).
    text: str = ""
    # Which cap ended it ("" where the model answered).
    stopped: str = ""
    # Why the model did not answer, where it failed or declined.
    error: str = ""
    refused: bool = False
    model: str = ""
    rounds: int = 0
    usage: dict[str, int] = field(default_factory=dict)


def _bound(settings: Any) -> int:
    own = int(getattr(settings, "ai_total_timeout_s", 0) or 0)
    return min(MAX_WALL_S, own) if own > 0 else MAX_WALL_S


def run(front: Front, route: routing.Route, messages: list[Said]) -> Outcome:
    """Ask the model of ``route`` with ``messages`` (the conversation so far,
    the question last) and let it read through ``front`` until it answers or
    a cap ends it. Never raises for a model that fails: the outcome says so,
    with what was spent until then."""
    out = Outcome(model=route.model)
    usage: Counter[str] = Counter()
    exchange = list(messages)
    specs = front.specs()
    each = int(getattr(route.settings, "ai_timeout_s", 60) or 60)
    try:
        # Looked up when it is called: the provider a test put in this
        # module's place is the one that is asked.
        # Behind the boundary whoever it is (app/ai/providers/guard.py):
        # the question, and every record read for it, is cleaned on its way.
        provider = guarded(model_provider(route.settings), route.settings)
        bound = front.boundary()
        deadline = time.monotonic() + _bound(route.settings)
        effort = route.effort if provider.takes_effort else ""
        while True:
            left = deadline - time.monotonic()
            if left < _MIN_TURN_S:
                out.stopped = TIME
                break
            if pricing.tokens(dict(usage)) >= MAX_TOKENS:
                out.stopped = TOKENS
                break
            if out.rounds >= MAX_ROUNDS:
                out.stopped = ROUNDS
                break
            turn = provider.converse(
                prompt.SYSTEM,
                exchange,
                specs,
                boundary=bound,
                max_tokens=TURN_TOKENS,
                timeout_s=max(1, min(each, int(left))),
                effort=effort,
                fixed=len(prompt.SYSTEM),
            )
            out.rounds += 1
            usage.update({k: v for k, v in turn.usage.items() if isinstance(v, int)})
            out.model = turn.model or out.model
            if not turn.calls:
                # Words with no call are the answer. (Words beside a call
                # are the model thinking aloud, and are not shown.)
                out.text = turn.text.strip()
                break
            exchange.append(turn.said())
            results: list[ToolResult] = []
            for call in turn.calls:
                if front.calls >= MAX_TOOL_CALLS:
                    out.stopped = CALLS
                    results.append(ToolResult(call.id, call.name, prompt.NO_MORE_CALLS, error=True))
                    continue
                results.append(front.answer(call))
            if out.rounds == MAX_ROUNDS - 1 and results:
                last = results[-1]
                results[-1] = ToolResult(
                    last.call_id,
                    last.name,
                    f"{last.content}\n\n{prompt.LAST_READING}",
                    last.error,
                )
            exchange.append(Said("tool", results=results))
    except ProviderError as e:
        out.error = str(e)[:300]
        out.refused = isinstance(e, ModelRefused)
        out.text = ""
    if usage:
        usage["requests"] = out.rounds
    out.usage = dict(usage)
    return out
