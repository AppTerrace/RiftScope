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

An exchange with tools (``converse``, for Ask) is the same Messages API with
``tools``: the model's turn ends in ``tool_use`` where it asks for some, and the
caller's answers go back as ``tool_result`` blocks in one user message. The
model's own turn is handed back exactly as it came (``Turn.carry``): its
thinking blocks belong to the exchange and must return unchanged.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from app.ai.providers.base import (
    AiMode,
    Generation,
    InvalidModelOutput,
    ModelRefused,
    ModelTimeout,
    Provider,
    ProviderError,
    ProviderInfo,
    Said,
    ToolCall,
    ToolSpec,
    Turn,
    as_int,
    cut_off,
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


# The efforts the Messages API takes (``output_config.effort``).
EFFORTS = frozenset({"low", "medium", "high", "xhigh", "max"})

# Where a model declines a request, the provider may answer it with the model
# it recommends instead, inside the same call (the ``fallbacks`` parameter).
# It is a beta of the Messages API, asked for by this header.
FALLBACK_BETA = "server-side-fallback-2026-07-01"
# The smallest models have no such fallback: the parameter is not sent.
_NO_PROVIDER_FALLBACK = ("claude-haiku",)

# What this key was told it may not send, kept for the life of the process so
# a refused parameter costs one failed request and not one a call: the models
# the fallback was refused for, and the schemas (by model and hash) the
# provider would not hold an answer to.
_FALLBACK_REFUSED: set[str] = set()
_SCHEMA_REFUSED: set[tuple[str, str]] = set()


def _schema_key(model: str, schema: dict) -> tuple[str, str]:
    text = json.dumps(schema, sort_keys=True, separators=(",", ":"))
    return model, hashlib.sha256(text.encode()).hexdigest()


def system_blocks(system: str, fixed: int) -> Any:
    """The system text as the request carries it. ``fixed`` characters at its
    start are the same for every call of this kind: they go first, in a block
    of their own that the provider may keep, and what changes with the call
    (the one-time delimiter) follows it. 0: one text, nothing kept."""
    if fixed <= 0 or not system:
        return system
    head, tail = system[:fixed], system[fixed:]
    blocks: list[dict[str, Any]] = [
        {"type": "text", "text": head, "cache_control": {"type": "ephemeral"}}
    ]
    if tail.strip():
        blocks.append({"type": "text", "text": tail})
    return blocks


class AnthropicProvider(Provider):
    # The name the model catalog and RS_AI_HOSTED_BACKEND know this backend
    # by, and the environment variable its own SDK reads a key from.
    backend = "anthropic"
    key_variable = "ANTHROPIC_API_KEY"
    takes_effort = True
    takes = ("schema", "fixed")

    def __init__(
        self, api_key: str | None, model: str | None = None, *, fallback: bool = False
    ) -> None:
        self._api_key = api_key
        self._fallback = fallback
        self.info = ProviderInfo(mode=AiMode.HOSTED, model=model or DEFAULT_MODEL, offline=False)

    def check(self, timeout_s: int) -> str:
        """Look the model up with this key (the Models API): it answers whether
        the key is valid and may use a model of this name, and generates
        nothing. The provider's own error text is not passed on."""
        try:
            import anthropic
        except ImportError as e:  # optional dependency
            raise ProviderError("the 'anthropic' package is not installed on this server") from e
        try:
            client = anthropic.Anthropic(
                api_key=self._api_key, timeout=float(timeout_s), max_retries=0
            )
            found = client.models.retrieve(self.info.model)
        except anthropic.AuthenticationError as e:
            raise ProviderError(
                "the key was refused: it is not a valid Claude API key, or it was revoked"
            ) from e
        except anthropic.PermissionDeniedError as e:
            raise ProviderError("this key may not use that model") from e
        except anthropic.NotFoundError as e:
            raise ProviderError(f"this key has no model named {self.info.model}") from e
        except anthropic.APITimeoutError as e:
            raise ModelTimeout(f"the hosted model did not answer within {timeout_s}s") from e
        except anthropic.APIConnectionError as e:
            raise ProviderError("the hosted model could not be reached from this server") from e
        except anthropic.APIStatusError as e:
            raise ProviderError(
                f"the hosted model answered with an error (HTTP {e.status_code})"
            ) from e
        except (anthropic.AnthropicError, TypeError) as e:  # TypeError: no key at all
            raise ProviderError("the hosted model could not be asked with this key") from e
        name = getattr(found, "display_name", None) or self.info.model
        return f"the key is valid and {name} is there"

    def generate(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int,
        timeout_s: int,
        effort: str = "",
        schema: dict | None = None,
        fixed: int = 0,
    ) -> Generation:
        """``schema``: the JSON schema the provider holds the answer to
        (``output_config.format``); code still parses and checks it.
        ``fixed``: how many characters at the start of ``system`` are the
        same for every call of this kind, and so may be cached."""
        try:
            import anthropic
        except ImportError as e:  # optional dependency
            raise ProviderError(
                "the 'anthropic' package is required for the hosted provider "
                "(pip install anthropic), or switch RS_AI_MODE to self_hosted/heuristic"
            ) from e

        budget = min(max_tokens + THINKING_HEADROOM, max(MAX_NON_STREAMING_TOKENS, max_tokens))
        model = self.info.model
        # How deep to think, and so how much to spend, where the caller
        # says: unset, the model's own default stands.
        shape: dict[str, Any] = {"effort": effort} if effort in EFFORTS else {}
        held = bool(schema) and _schema_key(model, schema or {}) not in _SCHEMA_REFUSED
        if held:
            shape["format"] = {"type": "json_schema", "schema": schema}
        rescue = (
            self._fallback
            and model not in _FALLBACK_REFUSED
            and not model.startswith(_NO_PROVIDER_FALLBACK)
        )
        request: dict[str, Any] = {
            "model": model,
            "max_tokens": budget,
            "system": system_blocks(system, fixed),
            "thinking": {"type": "adaptive"},
            "messages": [{"role": "user", "content": user}],
        }
        try:
            client = anthropic.Anthropic(
                api_key=self._api_key,
                timeout=max(1.0, timeout_s / (MAX_RETRIES + 1)),
                max_retries=MAX_RETRIES,
            )
            msg = self._send(anthropic, client, request, shape, rescue=rescue, schema=schema)
        except anthropic.APITimeoutError as e:
            raise ModelTimeout(f"the hosted model did not answer within {timeout_s}s") from e
        except anthropic.AnthropicError as e:
            raise ProviderError(f"hosted model call failed: {e}") from e

        stop = getattr(msg, "stop_reason", None)
        if stop == "refusal":
            raise _refusal(msg)
        if stop == "max_tokens":
            raise truncated(budget)
        if stop == "model_context_window_exceeded":
            raise ProviderError("the request did not fit in the hosted model's context window")
        if stop not in (None, "end_turn", "stop_sequence"):
            raise ProviderError(f"the hosted model stopped without an answer (stop_reason: {stop})")

        text = _text(msg)
        served, usage = _served(msg, model)
        return Generation(
            data=parse_json_object(text),
            raw_text=text,
            model=served,
            mode=AiMode.HOSTED,
            usage=usage,
        )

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
        try:
            import anthropic
        except ImportError as e:  # optional dependency
            raise ProviderError(
                "the 'anthropic' package is required for the hosted provider "
                "(pip install anthropic), or switch RS_AI_MODE to self_hosted"
            ) from e

        budget = min(max_tokens + THINKING_HEADROOM, max(MAX_NON_STREAMING_TOKENS, max_tokens))
        model = self.info.model
        shape: dict[str, Any] = {"effort": effort} if effort in EFFORTS else {}
        rescue = (
            self._fallback
            and model not in _FALLBACK_REFUSED
            and not model.startswith(_NO_PROVIDER_FALLBACK)
        )
        request: dict[str, Any] = {
            "model": model,
            "max_tokens": budget,
            "system": system_blocks(system, fixed),
            "thinking": {"type": "adaptive"},
            "messages": _messages(messages),
        }
        if tools:
            # (The model chooses whether to call one: a forced choice is
            # refused by the current models.)
            request["tools"] = [
                {"name": tool.name, "description": tool.description, "input_schema": tool.schema}
                for tool in tools
            ]
        try:
            client = anthropic.Anthropic(
                api_key=self._api_key,
                timeout=max(1.0, timeout_s / (MAX_RETRIES + 1)),
                max_retries=MAX_RETRIES,
            )
            msg = self._send(anthropic, client, request, shape, rescue=rescue, schema=None)
        except anthropic.APITimeoutError as e:
            raise ModelTimeout(f"the hosted model did not answer within {timeout_s}s") from e
        except anthropic.AnthropicError as e:
            raise ProviderError(f"hosted model call failed: {e}") from e

        stop = getattr(msg, "stop_reason", None)
        if stop == "refusal":
            raise _refusal(msg)
        if stop == "max_tokens":
            raise cut_off(budget)
        if stop == "model_context_window_exceeded":
            raise ProviderError("the request did not fit in the hosted model's context window")
        if stop not in (None, "end_turn", "stop_sequence", "tool_use"):
            raise ProviderError(f"the hosted model stopped without an answer (stop_reason: {stop})")

        content = list(getattr(msg, "content", None) or [])
        calls = [
            ToolCall(
                id=str(getattr(block, "id", ""))[:120],
                name=str(getattr(block, "name", ""))[:120],
                arguments=given if isinstance(given, dict) else {},
                invalid="" if isinstance(given, dict) else "the arguments are not a JSON object",
            )
            for block in content
            if getattr(block, "type", None) == "tool_use"
            for given in [getattr(block, "input", None)]
        ]
        text = _text(msg)
        if not calls and not text.strip():
            raise InvalidModelOutput("the hosted model returned neither text nor a tool call")
        served, usage = _served(msg, model)
        return Turn(
            text=text,
            calls=calls,
            model=served,
            mode=AiMode.HOSTED,
            usage=usage,
            # Every block of the turn, thinking included, as it came.
            carry=content,
        )

    def _send(
        self,
        anthropic: Any,
        client: Any,
        request: dict[str, Any],
        shape: dict[str, Any],
        *,
        rescue: bool,
        schema: dict | None,
    ) -> Any:
        """Send the request with what it may carry beside the prompt: the
        provider's fallback and the answer's schema. Where the provider
        refuses the request as malformed, it is sent once more with neither
        — a key without the beta, a schema with a keyword the provider does
        not hold answers to — and what was refused is not sent again."""
        model = request["model"]

        def send(with_rescue: bool, with_shape: dict[str, Any]) -> Any:
            extra: dict[str, Any] = {"output_config": with_shape} if with_shape else {}
            if with_rescue:
                return client.beta.messages.create(
                    **request, **extra, betas=[FALLBACK_BETA], fallbacks="default"
                )
            return client.messages.create(**request, **extra)

        if not rescue and "format" not in shape:
            return send(False, shape)
        bad_request = getattr(anthropic, "BadRequestError", None)
        try:
            return send(rescue, shape)
        except Exception as e:
            if bad_request is None or not isinstance(e, bad_request):
                raise
        plain = {k: v for k, v in shape.items() if k != "format"}
        msg = send(False, plain)
        # It went through without them: remember which was asked for.
        if rescue:
            _FALLBACK_REFUSED.add(model)
        if "format" in shape and schema:
            _SCHEMA_REFUSED.add(_schema_key(model, schema))
        return msg


def _refusal(msg: Any) -> ModelRefused:
    details = getattr(msg, "stop_details", None)
    category = getattr(details, "category", None)
    explanation = getattr(details, "explanation", None)
    reason = "the hosted model declined this request"
    if category:
        reason += f" (category: {category})"
    if isinstance(explanation, str) and explanation.strip():
        reason += f": {explanation.strip()[:300]}"
    return ModelRefused(reason)


def _text(msg: Any) -> str:
    return "".join(
        block.text
        for block in (getattr(msg, "content", None) or [])
        if getattr(block, "type", None) == "text" and isinstance(block.text, str)
    )


def _served(msg: Any, model: str) -> tuple[str, dict[str, int]]:
    """(the model that answered, the call's token counts)."""
    usage_raw = getattr(msg, "usage", None)
    usage = {
        "input_tokens": as_int(getattr(usage_raw, "input_tokens", 0)),
        "output_tokens": as_int(getattr(usage_raw, "output_tokens", 0)),
    }
    # What was read from the provider's cache and written to it, where
    # there was any: priced apart (app/ai/pricing.py).
    for name in ("cache_read_input_tokens", "cache_creation_input_tokens"):
        count = as_int(getattr(usage_raw, name, 0))
        if count:
            usage[name] = count
    # The model that answered: another than the one asked where the
    # provider's fallback took a declined request over.
    served = model
    if any(getattr(b, "type", None) == "fallback" for b in getattr(msg, "content", None) or []):
        named = getattr(msg, "model", None)
        served = named if isinstance(named, str) and named else model
        usage["fallbacks"] = 1
    return served, usage


def _messages(messages: list[Said]) -> list[dict[str, Any]]:
    """An exchange as the Messages API holds it. The model's own turn goes
    back as it came where the provider gave it (``carry``); the answers to
    its calls are one user message, every answer in it."""
    out: list[dict[str, Any]] = []
    for said in messages:
        if said.role == "tool":
            out.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": result.call_id,
                            "content": result.content,
                            **({"is_error": True} if result.error else {}),
                        }
                        for result in said.results
                    ],
                }
            )
        elif said.role == "assistant":
            if said.carry is not None:
                out.append({"role": "assistant", "content": said.carry})
                continue
            blocks: list[dict[str, Any]] = (
                [{"type": "text", "text": said.text}] if said.text else []
            )
            blocks += [
                {"type": "tool_use", "id": call.id, "name": call.name, "input": call.arguments}
                for call in said.calls
            ]
            out.append({"role": "assistant", "content": blocks or said.text})
        else:
            out.append({"role": "user", "content": said.text})
    return out
