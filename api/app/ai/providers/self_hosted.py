"""Self-hosted model provider — OpenAI-compatible chat completions over HTTP.

This is the air-gapped path. vLLM, Ollama, llama.cpp's server, TGI and most local
inference servers expose POST {base_url}/chat/completions with the OpenAI schema, so
one client reaches all of them. The endpoint lives on the internal network; no traffic
leaves the host. We force deterministic decoding (temperature 0) and request a JSON
object so parsing is reliable.
"""

from __future__ import annotations

import httpx

from app.ai.providers.base import (
    AiMode,
    Generation,
    Provider,
    ProviderError,
    ProviderInfo,
    parse_json_object,
)


class SelfHostedProvider(Provider):
    def __init__(self, base_url: str, model: str, api_key: str | None = None) -> None:
        if not base_url:
            raise ProviderError("self-hosted AI requires RS_AI_BASE_URL")
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self.info = ProviderInfo(mode=AiMode.SELF_HOSTED, model=model, offline=True)

    def generate(self, system: str, user: str, *, max_tokens: int, timeout_s: int) -> Generation:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        payload = {
            "model": self.info.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0,
            "max_tokens": max_tokens,
            "response_format": {"type": "json_object"},
        }
        try:
            resp = httpx.post(
                f"{self._base_url}/chat/completions",
                json=payload,
                headers=headers,
                timeout=timeout_s,
            )
            resp.raise_for_status()
            body = resp.json()
        except httpx.HTTPError as e:
            raise ProviderError(f"self-hosted model unreachable: {e}") from e
        except ValueError as e:  # non-JSON HTTP body
            raise ProviderError(f"self-hosted model returned non-JSON HTTP body: {e}") from e

        try:
            text = body["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as e:
            raise ProviderError(f"unexpected response shape from self-hosted model: {e}") from e

        usage_raw = body.get("usage") or {}
        usage = {
            "input_tokens": int(usage_raw.get("prompt_tokens", 0)),
            "output_tokens": int(usage_raw.get("completion_tokens", 0)),
        }
        return Generation(
            data=parse_json_object(text),
            raw_text=text,
            model=self.info.model,
            mode=AiMode.SELF_HOSTED,
            usage=usage,
        )
