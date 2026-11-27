"""Provider contract and shared types for the AI layer.

A provider turns an assembled Prompt into a parsed JSON object. The agent layer owns
input assembly, redaction and output validation; a provider only knows how to talk to
one kind of model backend and return JSON. The built-in deterministic proposer is NOT
a provider — when no model is configured, agents compute their proposal directly (see
each agent's ``heuristic`` method), so the whole layer works offline with zero deps.
"""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import StrEnum


class AiMode(StrEnum):
    DISABLED = "disabled"
    HEURISTIC = "heuristic"  # built-in deterministic proposer, no external model
    SELF_HOSTED = "self_hosted"  # OpenAI-compatible endpoint on the internal network
    ANTHROPIC = "anthropic"  # hosted Claude (connected installs only)


# Modes that actually call out to a model backend.
MODEL_MODES = frozenset({AiMode.SELF_HOSTED, AiMode.ANTHROPIC})


class AiError(Exception):
    """Base for AI-layer failures."""


class AiDisabled(AiError):
    """AI is turned off (mode disabled, or the master switch is off)."""


class AiConfigError(AiError):
    """The AI configuration is invalid for this deployment (e.g. hosted model air-gapped)."""


class ProviderError(AiError):
    """The model backend failed or was unreachable."""


class InvalidModelOutput(ProviderError):
    """The model returned something that isn't the JSON object we need."""


class ModelTruncated(InvalidModelOutput):
    """The reply stopped at the output-token limit, so its JSON is incomplete."""


class ModelRefused(ProviderError):
    """The model (or a safety filter in front of it) declined the request."""


class ModelTimeout(ProviderError):
    """The model did not answer within the time allowed for the call."""


@dataclass
class ProviderInfo:
    mode: AiMode
    model: str
    offline: bool  # True when no traffic leaves the host (self-hosted on an internal net)


@dataclass
class Generation:
    data: dict
    raw_text: str
    model: str
    mode: AiMode
    usage: dict[str, int] = field(default_factory=dict)


class Provider(ABC):
    info: ProviderInfo
    # Whether ``generate`` is handed an ``effort``: only a backend that says
    # so is, and one written before there was such a hint keeps working.
    takes_effort: bool = False
    # What else ``generate`` may be handed, by name (app/ai/routing.py hands
    # over only what is listed): "schema", the JSON schema the answer is held
    # to; "fixed", how many characters at the start of the system text are
    # the same for every call of this kind, and so may be cached.
    takes: tuple[str, ...] = ()

    @abstractmethod
    def generate(
        self, system: str, user: str, *, max_tokens: int, timeout_s: int, effort: str = ""
    ) -> Generation:
        """Send one request and return the parsed JSON object (and raw text + usage).

        ``timeout_s`` bounds the whole call — every attempt and the waits between
        them — not one attempt: a provider that retries divides it up. Raises
        ProviderError (ModelTimeout, ModelTruncated, ModelRefused,
        InvalidModelOutput…) rather than returning something unusable.

        ``effort``: how hard the model should think about it, where the
        backend takes such a hint ("low" for a rating or a mapping that is
        asked for every finding; "" leaves it to the model). A backend that
        takes none ignores it.
        """

    def check(self, timeout_s: int) -> str:
        """Ask the backend whether this model is there, without a proposal and
        without sending anything about a target. Returns a sentence for the
        settings screen; raises ProviderError with the reason when it is not."""
        raise ProviderError("this model backend has no connection test")


def truncated(max_tokens: int) -> ModelTruncated:
    return ModelTruncated(
        f"the model's reply was cut off at its output limit ({max_tokens} tokens) before the "
        "JSON was complete; nothing was proposed"
    )


def as_int(value: object) -> int:
    """A token count from a provider's usage block, or 0 when it is not one."""
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


_FENCE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL)


def parse_json_object(text: object) -> dict:
    """Best-effort extraction of a single JSON object from a model response.

    Tolerant of markdown fences and leading/trailing prose; strict about the result
    being an object. Raises InvalidModelOutput otherwise.
    """
    if not isinstance(text, str):
        raise InvalidModelOutput("the model returned no text content")
    if not text.strip():
        raise InvalidModelOutput("the model returned an empty reply")
    candidate = text.strip()
    m = _FENCE.search(candidate)
    if m:
        candidate = m.group(1).strip()
    if not candidate.startswith("{"):
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start == -1 or end == -1 or end < start:
            raise InvalidModelOutput("no JSON object found in model output")
        candidate = candidate[start : end + 1]
    try:
        value = json.loads(candidate)
    except (json.JSONDecodeError, RecursionError) as e:
        raise InvalidModelOutput(f"model output is not valid JSON: {e}") from e
    if not isinstance(value, dict):
        raise InvalidModelOutput("model output JSON is not an object")
    return value
