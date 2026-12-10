"""A model for the tests of Ask: it says what a script tells it to, and
keeps what it was handed. No model is asked anywhere in them."""

from __future__ import annotations

import json
import types
from collections.abc import Callable
from typing import Any

from app.ai import service
from app.ai.ask import loop
from app.ai.providers.base import AiMode, Said, ToolCall, ToolSpec, Turn

# What a step of a script may be: words (the answer), calls, or a function of
# the exchange so far that returns either; or an exception to raise.
Wants = list[tuple[str, dict[str, Any]]]


def wants(name: str, **arguments: Any) -> Wants:
    """One tool call."""
    return [(name, arguments)]


def results(messages: list[Said]) -> list[Any]:
    """What the last calls were answered with: parsed where it is a tool's
    answer, the sentence itself where the call was refused."""
    out = []
    for result in messages[-1].results:
        try:
            out.append(json.loads(result.content))
        except ValueError:
            out.append(result.content)
    return out


class Scripted:
    """Stands in for a model backend in an exchange with tools."""

    takes_effort = False

    def __init__(self, *steps: Any, usage: dict[str, int] | None = None) -> None:
        self.steps = list(steps)
        self.usage = usage or {"input_tokens": 100, "output_tokens": 20}
        # What each turn was handed.
        self.systems: list[str] = []
        self.exchanges: list[list[Said]] = []
        self.tools: list[list[ToolSpec]] = []

    @property
    def turns(self) -> int:
        return len(self.exchanges)

    def converse(
        self,
        system: str,
        messages: list[Said],
        tools: list[ToolSpec],
        *,
        max_tokens: int,
        timeout_s: int,
        effort: str = "",
        fixed: int = 0,
    ) -> Turn:
        self.systems.append(system)
        self.exchanges.append(list(messages))
        self.tools.append(list(tools))
        step = self.steps[min(self.turns, len(self.steps)) - 1]
        if callable(step):
            step = step(messages)
        if isinstance(step, Exception):
            raise step
        text, calls = (step, []) if isinstance(step, str) else ("", step)
        return Turn(
            text,
            [
                ToolCall(f"call_{self.turns}_{i}", name, args)
                for i, (name, args) in enumerate(calls)
            ],
            "fake-model",
            AiMode.SELF_HOSTED,
            dict(self.usage),
        )

    def read(self) -> str:
        """Everything the tools answered, over the whole exchange."""
        last = self.exchanges[-1] if self.exchanges else []
        return "\n".join(r.content for said in last for r in said.results)


def settings(**more: Any) -> types.SimpleNamespace:
    """An installation with a self-hosted model inside the network, at Full."""
    base: dict[str, Any] = {
        "ai_enabled": True,
        "ai_mode": "self_hosted",
        "air_gapped": False,
        "ai_base_url": "http://10.0.0.5:8000/v1",
        "ai_api_key": None,
        "ai_model": "fake-model",
        "ai_timeout_s": 60,
        "ai_total_timeout_s": 240,
        "ai_level": "full",
        "ai_monthly_token_cap": 0,
        "ai_redact_pii": True,
    }
    return types.SimpleNamespace(**{**base, **more})


def install(monkeypatch: Any, *steps: Any, usage: dict[str, int] | None = None, **more: Any):
    """Configure a model and put ``Scripted(*steps)`` in its place."""
    provider = Scripted(*steps, usage=usage)
    cfg = settings(**more)
    monkeypatch.setattr(service, "get_settings", lambda: cfg)
    monkeypatch.setattr(loop, "model_provider", lambda _settings: provider)
    return provider


def ask(client: Any, project_id: Any, question: str = "What is open?", **more: Any) -> Any:
    body = {"project_id": str(project_id), "question": question}
    body.update({k: str(v) for k, v in more.items() if v is not None})
    return client.post("/api/ai/ask", json=body)


def answer(r: Any) -> dict[str, Any]:
    """The answer's message of a question that was taken."""
    assert r.status_code == 200, r.text
    last = r.json()["messages"][-1]
    assert last["role"] == "assistant"
    return last


Step = Callable[[list[Said]], Any]
