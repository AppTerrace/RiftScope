"""The one step every call to a model goes through.

``model_provider`` (app/ai/providers/__init__.py) hands out no backend that
is not wrapped in :class:`Guarded`, and the two places that ask a model
(app/ai/routing.py, app/ai/ask/loop.py) wrap whatever they are handed again,
so a stand-in a test puts in a module's place is held to the same step. A
call is not made without a :class:`~app.ai.boundary.Boundary`: leaving it out
is a ``TypeError``, not a call that goes out as it is.

What the step does to the text is app/ai/boundary.py's. Here: the system
text and the user text of a call are cleaned before the backend sees them,
the part of the system text that never changes is cleaned by itself (so it
is the same text in the next call, and a backend may keep it), and the names
the boundary stood in for are put back in the answer.
"""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

from app.ai.boundary import Boundary, Pass
from app.ai.providers.base import (
    Generation,
    Provider,
    ProviderInfo,
    Said,
    ToolCall,
    ToolResult,
    ToolSpec,
    Turn,
)


class Guarded(Provider):
    """A backend behind the boundary. ``pii``: whether personal data is
    masked for this backend (always, for one outside the installation)."""

    def __init__(self, inner: Provider, *, pii: bool = True) -> None:
        self.inner = inner
        self.pii = pii
        # How many things the last call masked, by kind (credential, email,
        # phone, name, …): for whoever records the call.
        self.last_hits: dict[str, int] = {}
        self.last_sent: tuple[str, str] = ("", "")

    # What the backend says of itself is what a caller reads.
    @property
    def info(self) -> ProviderInfo:  # type: ignore[override]
        return self.inner.info

    @property
    def takes_effort(self) -> bool:  # type: ignore[override]
        return bool(getattr(self.inner, "takes_effort", False))

    @property
    def takes(self) -> tuple[str, ...]:  # type: ignore[override]
        return tuple(getattr(self.inner, "takes", ()))

    def check(self, timeout_s: int) -> str:
        # Sends nothing about a target: nothing to clean.
        return self.inner.check(timeout_s)

    def generate(  # type: ignore[override]
        self, system: str, user: str, *, boundary: Boundary, **more: Any
    ) -> Generation:
        if not isinstance(boundary, Boundary):
            raise TypeError("a model is asked with a Boundary (app/ai/boundary.py)")
        run = Pass(boundary, pii=self.pii)
        system, user, fixed = run.call(system, user, int(more.get("fixed") or 0))
        if fixed:
            more["fixed"] = fixed
        self.last_hits = dict(run.hits)
        # What the backend is sent, as it is sent: a caller that keeps a
        # record of the call (app/ai/service.py) keeps this, never what it
        # handed in.
        self.last_sent = (system, user)
        gen = self.inner.generate(system, user, **more)
        gen.data = run.restore(gen.data)
        gen.raw_text = run.restore(gen.raw_text)
        return gen

    def converse(  # type: ignore[override]
        self,
        system: str,
        messages: list[Said],
        tools: list[ToolSpec],
        *,
        boundary: Boundary,
        **more: Any,
    ) -> Turn:
        if not isinstance(boundary, Boundary):
            raise TypeError("a model is asked with a Boundary (app/ai/boundary.py)")
        run = Pass(boundary, pii=self.pii)
        system, _, fixed = run.call(system, "", int(more.get("fixed") or 0))
        if fixed:
            more["fixed"] = fixed
        sent = [
            replace(
                said,
                text=run.clean(said.text),
                calls=[
                    ToolCall(c.id, c.name, _cleaned(run, c.arguments), c.invalid)
                    for c in said.calls
                ],
                results=[
                    ToolResult(r.call_id, r.name, _content(run, r.content), r.error)
                    for r in said.results
                ],
                # What the backend gave for its own turn goes back as it was.
            )
            for said in messages
        ]
        self.last_hits = dict(run.hits)
        turn = self.inner.converse(system, sent, tools, **more)
        turn.text = run.restore(turn.text)
        turn.calls = [
            ToolCall(c.id, c.name, run.restore(c.arguments), c.invalid) for c in turn.calls
        ]
        return turn


def _content(run: Pass, content: str) -> str:
    """A tool's answer as a model may be sent it. An answer that is a JSON
    document is cleaned value by value and written out again as one: a rule
    that reads text line by line is never run across its structure."""
    if content[:1] in ("{", "["):
        try:
            parsed = json.loads(content)
        except ValueError:
            return run.clean(content)
        return json.dumps(_cleaned(run, parsed), ensure_ascii=False, separators=(",", ":"))
    return run.clean(content)


def _cleaned(run: Pass, value: Any) -> Any:
    if isinstance(value, str):
        return run.clean(value)
    if isinstance(value, list):
        return [_cleaned(run, v) for v in value]
    if isinstance(value, dict):
        return {k: _cleaned(run, v) for k, v in value.items()}
    return value
