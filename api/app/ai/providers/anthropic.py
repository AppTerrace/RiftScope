"""Hosted Claude provider (connected installs only).

Uses the official ``anthropic`` SDK, which is an OPTIONAL dependency — an air-gapped
image never needs it, so it is imported lazily and a clear error is raised if the
provider is selected without it installed. The mode selector refuses this provider
when the deployment is air-gapped (it would require outbound internet).

Defaults to ``claude-opus-5-5`` with adaptive thinking. The response is parsed as a
JSON object; the boundary preamble instructs the model to return only that.
"""

from __future__ import annotations

from app.ai.providers.base import (
    AiMode,
    Generation,
    Provider,
    ProviderError,
    ProviderInfo,
    parse_json_object,
)

DEFAULT_MODEL = "claude-opus-5-5"


class AnthropicProvider(Provider):
    def __init__(self, api_key: str | None, model: str | None = None) -> None:
        self._api_key = api_key
        self.info = ProviderInfo(
            mode=AiMode.ANTHROPIC, model=model or DEFAULT_MODEL, offline=False
        )

    def generate(self, system: str, user: str, *, max_tokens: int, timeout_s: int) -> Generation:
        try:
            import anthropic
        except ImportError as e:  # optional dependency
            raise ProviderError(
                "the 'anthropic' package is required for the hosted provider "
                "(pip install anthropic), or switch RS_AI_MODE to self_hosted/heuristic"
            ) from e

        try:
            client = anthropic.Anthropic(api_key=self._api_key, timeout=timeout_s)
            msg = client.messages.create(
                model=self.info.model,
                max_tokens=max_tokens,
                system=system,
                thinking={"type": "adaptive"},
                messages=[{"role": "user", "content": user}],
            )
        except anthropic.AnthropicError as e:
            raise ProviderError(f"hosted model call failed: {e}") from e

        text = "".join(
            block.text for block in msg.content if getattr(block, "type", None) == "text"
        )
        usage = {
            "input_tokens": getattr(msg.usage, "input_tokens", 0),
            "output_tokens": getattr(msg.usage, "output_tokens", 0),
        }
        return Generation(
            data=parse_json_object(text),
            raw_text=text,
            model=self.info.model,
            mode=AiMode.ANTHROPIC,
            usage=usage,
        )
