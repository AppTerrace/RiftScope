"""Hosted Claude provider (connected installs only).

Uses the official ``anthropic`` SDK. The images install it, but nothing imports it
until this provider is asked: an installation on the built-in proposer or a
self-hosted model never loads it, and an environment without it gets a clear error.
The mode selector refuses this provider when the deployment is air-gapped (it would
require outbound internet), and when no key is set.

Defaults to ``claude-opus-5-5`` with adaptive thinking. The response is parsed as a
JSON object; the boundary preamble instructs the model to return only that.

Why a reply ends is checked before its content is read: a reply cut off at the token
limit or declined by a safety classifier arrives as an ordinary HTTP 200, and parsing
its text would only report "not valid JSON".
"""

from __future__ import annotations

from app.ai.providers.base import (
    AiMode,
    Generation,
    ModelRefused,
    ModelTimeout,
    Provider,
    ProviderError,
    ProviderInfo,
    as_int,
    parse_json_object,
    truncated,
)

DEFAULT_MODEL = "claude-opus-5-5"

# One retry on a transient failure (429, 5xx, a dropped connection). The time
# allowed for the call is split across the attempts, so a call takes about
# ``timeout_s`` at worst instead of (retries + 1) × timeout.
MAX_RETRIES = 1
# With adaptive thinking the model's reasoning is spent from the same max_tokens
# as its answer, so the answer's budget alone gets replies cut off mid-JSON.
THINKING_HEADROOM = 6000
# Above this the SDK wants a streaming request; no agent's answer is that long.
MAX_NON_STREAMING_TOKENS = 16000


class AnthropicProvider(Provider):
    def __init__(self, api_key: str | None, model: str | None = None) -> None:
        self._api_key = api_key
        self.info = ProviderInfo(mode=AiMode.ANTHROPIC, model=model or DEFAULT_MODEL, offline=False)

    def generate(self, system: str, user: str, *, max_tokens: int, timeout_s: int) -> Generation:
        try:
            import anthropic
        except ImportError as e:  # optional dependency
            raise ProviderError(
                "the 'anthropic' package is required for the hosted provider "
                "(pip install anthropic), or switch RS_AI_MODE to self_hosted/heuristic"
            ) from e

        budget = min(max_tokens + THINKING_HEADROOM, max(MAX_NON_STREAMING_TOKENS, max_tokens))
        try:
            client = anthropic.Anthropic(
                api_key=self._api_key,
                timeout=max(1.0, timeout_s / (MAX_RETRIES + 1)),
                max_retries=MAX_RETRIES,
            )
            msg = client.messages.create(
                model=self.info.model,
                max_tokens=budget,
                system=system,
                thinking={"type": "adaptive"},
                messages=[{"role": "user", "content": user}],
            )
        except anthropic.APITimeoutError as e:
            raise ModelTimeout(f"the hosted model did not answer within {timeout_s}s") from e
        except anthropic.AnthropicError as e:
            raise ProviderError(f"hosted model call failed: {e}") from e

        stop = getattr(msg, "stop_reason", None)
        if stop == "refusal":
            details = getattr(msg, "stop_details", None)
            category = getattr(details, "category", None)
            explanation = getattr(details, "explanation", None)
            reason = "the hosted model declined this request"
            if category:
                reason += f" (category: {category})"
            if isinstance(explanation, str) and explanation.strip():
                reason += f": {explanation.strip()[:300]}"
            raise ModelRefused(reason)
        if stop == "max_tokens":
            raise truncated(budget)
        if stop == "model_context_window_exceeded":
            raise ProviderError("the request did not fit in the hosted model's context window")
        if stop not in (None, "end_turn", "stop_sequence"):
            raise ProviderError(f"the hosted model stopped without an answer (stop_reason: {stop})")

        text = "".join(
            block.text
            for block in (getattr(msg, "content", None) or [])
            if getattr(block, "type", None) == "text" and isinstance(block.text, str)
        )
        usage_raw = getattr(msg, "usage", None)
        usage = {
            "input_tokens": as_int(getattr(usage_raw, "input_tokens", 0)),
            "output_tokens": as_int(getattr(usage_raw, "output_tokens", 0)),
        }
        return Generation(
            data=parse_json_object(text),
            raw_text=text,
            model=self.info.model,
            mode=AiMode.ANTHROPIC,
            usage=usage,
        )
