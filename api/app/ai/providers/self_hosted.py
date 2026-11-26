"""Self-hosted model provider — OpenAI-compatible chat completions over HTTP.

This is the air-gapped path. vLLM, Ollama, llama.cpp's server, TGI and most local
inference servers expose POST {base_url}/chat/completions with the OpenAI schema, so
one client reaches all of them. The endpoint lives on the internal network; no traffic
leaves the host. We force deterministic decoding (temperature 0) and request a JSON
object so parsing is reliable.

Local servers differ in what they send back, so nothing about the response is
assumed: ``content`` may be a string, a list of parts, or null (a refusal, a tool
call, a reply that was all reasoning); the reply may have stopped at the token limit.
Each case is reported as what it is rather than failing later as a type error.
"""

from __future__ import annotations

import json
import time

import httpx

from app.ai.providers.base import (
    AiMode,
    Generation,
    InvalidModelOutput,
    ModelRefused,
    ModelTimeout,
    Provider,
    ProviderError,
    ProviderInfo,
    as_int,
    parse_json_object,
    truncated,
)

# A proposal is a few KB of JSON; a body far beyond that is not one.
MAX_RESPONSE_BYTES = 4 * 1024 * 1024


def _now() -> float:
    return time.monotonic()


def _text_of(content: object) -> str:
    """The text of an OpenAI-style message ``content``: a string, or a list of
    ``{"type": "text", "text": …}`` parts. Anything else has no text."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            part["text"]
            for part in content
            if isinstance(part, dict)
            and part.get("type", "text") in ("text", "output_text")
            and isinstance(part.get("text"), str)
        )
    return ""


class SelfHostedProvider(Provider):
    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not base_url:
            raise ProviderError("self-hosted AI requires RS_AI_BASE_URL")
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._transport = transport  # tests substitute a fake server here
        self.info = ProviderInfo(mode=AiMode.SELF_HOSTED, model=model, offline=True)

    def check(self, timeout_s: int) -> str:
        """Ask the endpoint for its model list (``GET {base}/models``, which an
        OpenAI-compatible server has) and look for this model's name in it."""
        headers = {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}
        try:
            with httpx.Client(
                timeout=timeout_s, transport=self._transport, trust_env=False
            ) as client:
                r = client.get(f"{self._base_url}/models", headers=headers)
        except httpx.TimeoutException as e:
            raise ModelTimeout(f"the self-hosted model did not answer within {timeout_s}s") from e
        except httpx.HTTPError as e:
            raise ProviderError("the self-hosted model could not be reached at its address") from e
        if r.status_code in (401, 403):
            raise ProviderError("the self-hosted model refused the key (RS_AI_API_KEY)")
        if r.status_code == 404:
            return "the endpoint answered; it has no model list to look the name up in"
        if r.status_code >= 400:
            raise ProviderError(f"the self-hosted model answered with HTTP {r.status_code}")
        try:
            listed = r.json().get("data")
        except (ValueError, AttributeError):
            listed = None
        names = (
            {m.get("id") for m in listed if isinstance(m, dict)}
            if isinstance(listed, list)
            else set()
        )
        if names and self.info.model not in names:
            raise ProviderError(f"the endpoint serves no model named {self.info.model}")
        return f"the endpoint answered and serves {self.info.model}"

    def _post(self, payload: dict, headers: dict[str, str], timeout_s: int) -> object:
        """POST and read the JSON body, within ``timeout_s`` overall. httpx's own
        timeout only limits the wait for each chunk, so a server that trickles
        its answer is also held to a wall-clock deadline and a size cap."""
        deadline = _now() + timeout_s
        chunks: list[bytes] = []
        size = 0
        try:
            with (
                # Never through a proxy the environment names: what is sent
                # to a model "on your network" must not leave by another door.
                httpx.Client(
                    timeout=timeout_s, transport=self._transport, trust_env=False
                ) as client,
                client.stream(
                    "POST", f"{self._base_url}/chat/completions", json=payload, headers=headers
                ) as resp,
            ):
                if resp.status_code >= 400:
                    raise ProviderError(
                        f"self-hosted model answered HTTP {resp.status_code} {resp.reason_phrase}"
                    )
                for chunk in resp.iter_bytes():
                    size += len(chunk)
                    if size > MAX_RESPONSE_BYTES:
                        raise ProviderError("self-hosted model returned an oversized response")
                    if _now() > deadline:
                        raise ModelTimeout(
                            f"the self-hosted model did not finish answering within {timeout_s}s"
                        )
                    chunks.append(chunk)
        except httpx.TimeoutException as e:
            raise ModelTimeout(f"the self-hosted model did not answer within {timeout_s}s") from e
        except httpx.HTTPError as e:
            raise ProviderError(f"self-hosted model unreachable: {e}") from e
        try:
            return json.loads(b"".join(chunks))
        except (ValueError, RecursionError) as e:  # non-JSON HTTP body
            raise ProviderError(f"self-hosted model returned non-JSON HTTP body: {e}") from e

    def generate(
        self, system: str, user: str, *, max_tokens: int, timeout_s: int, effort: str = ""
    ) -> Generation:
        # (``effort`` is the hosted API's; an OpenAI-compatible endpoint is
        # not sent a field it may refuse.)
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
        body = self._post(payload, headers, timeout_s)

        try:
            choice = body["choices"][0]  # type: ignore[index]
            message = choice["message"]
            if not isinstance(choice, dict) or not isinstance(message, dict):
                raise TypeError("choice and message must be objects")
        except (KeyError, IndexError, TypeError) as e:
            raise ProviderError(f"unexpected response shape from self-hosted model: {e}") from e

        finish = choice.get("finish_reason")
        text = _text_of(message.get("content"))
        refusal = message.get("refusal")
        if finish == "content_filter" or (refusal and not text.strip()):
            detail = f": {refusal.strip()[:300]}" if isinstance(refusal, str) else ""
            raise ModelRefused(f"the self-hosted model declined this request{detail}")
        if finish == "length":
            raise truncated(max_tokens)
        if not text.strip():
            raise InvalidModelOutput(
                f"the self-hosted model returned no text content (finish_reason: {finish})"
            )

        usage_raw = body.get("usage") if isinstance(body, dict) else None
        usage_raw = usage_raw if isinstance(usage_raw, dict) else {}
        usage = {
            "input_tokens": as_int(usage_raw.get("prompt_tokens")),
            "output_tokens": as_int(usage_raw.get("completion_tokens")),
        }
        return Generation(
            data=parse_json_object(text),
            raw_text=text,
            model=self.info.model,
            mode=AiMode.SELF_HOSTED,
            usage=usage,
        )
