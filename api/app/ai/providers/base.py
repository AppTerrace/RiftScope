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

    @abstractmethod
    def generate(self, system: str, user: str, *, max_tokens: int, timeout_s: int) -> Generation:
        """Send one request and return the parsed JSON object (and raw text + usage)."""


_FENCE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL)


def parse_json_object(text: str) -> dict:
    """Best-effort extraction of a single JSON object from a model response.

    Tolerant of markdown fences and leading/trailing prose; strict about the result
    being an object. Raises InvalidModelOutput otherwise.
    """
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
    except json.JSONDecodeError as e:
        raise InvalidModelOutput(f"model output is not valid JSON: {e}") from e
    if not isinstance(value, dict):
        raise InvalidModelOutput("model output JSON is not an object")
    return value
