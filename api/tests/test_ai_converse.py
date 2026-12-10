"""One turn of an exchange with tools, for both model backends.

What is held here: each provider sends the tools and the exchange so far in
its API's own shape, reads back words and tool calls, hands the model's turn
back as it came, and reports a refusal, a cut-off reply and an empty turn as
what they are. No model is asked: the hosted one is a stand-in for the SDK,
the self-hosted one a transport that answers from a script.
"""

from __future__ import annotations

import json
import sys
import types
from typing import Any

import httpx
import pytest

from app.ai.providers.anthropic import AnthropicProvider
from app.ai.providers.base import (
    InvalidModelOutput,
    ModelRefused,
    ModelTruncated,
    ProviderError,
    Said,
    ToolResult,
    ToolSpec,
)
from app.ai.providers.self_hosted import SelfHostedProvider
from tests.test_ai_hosted_provider import _Fake

TOOLS = [
    ToolSpec(
        "list_findings",
        "Findings of the project.",
        {"type": "object", "properties": {"limit": {"type": "integer"}}},
    )
]


def _ask(provider, messages: list[Said], **more: Any):
    return provider.converse("The rules.", messages, TOOLS, max_tokens=800, timeout_s=30, **more)


# ── The hosted model ────────────────────────────────────────────────────────


def _block(kind: str, **fields: Any) -> types.SimpleNamespace:
    return types.SimpleNamespace(type=kind, **fields)


def _reply(*content: Any, stop: str = "end_turn", details: Any = None) -> types.SimpleNamespace:
    return types.SimpleNamespace(
        content=list(content),
        stop_reason=stop,
        stop_details=details,
        model=None,
        usage=types.SimpleNamespace(input_tokens=200, output_tokens=30),
    )


def _hosted(monkeypatch, *replies: Any) -> tuple[AnthropicProvider, _Fake]:
    fake = _Fake(*replies)
    monkeypatch.setitem(sys.modules, "anthropic", fake)
    return AnthropicProvider("test-key", "a-hosted-model", fallback=False), fake


def test_the_hosted_model_is_handed_the_tools_and_asks_for_one(monkeypatch) -> None:
    thinking = _block("thinking", thinking="", signature="sig")
    wants = _block("tool_use", id="toolu_1", name="list_findings", input={"limit": 5})
    provider, fake = _hosted(monkeypatch, _reply(thinking, wants, stop="tool_use"))

    turn = _ask(provider, [Said("user", "What is open?")])

    door, sent = fake.requests[0]
    assert door == "plain"
    assert sent["tools"] == [
        {
            "name": "list_findings",
            "description": "Findings of the project.",
            "input_schema": TOOLS[0].schema,
        }
    ]
    assert "tool_choice" not in sent  # the model chooses
    assert sent["messages"] == [{"role": "user", "content": "What is open?"}]
    assert [(c.id, c.name, c.arguments) for c in turn.calls] == [
        ("toolu_1", "list_findings", {"limit": 5})
    ]
    assert turn.usage == {"input_tokens": 200, "output_tokens": 30}
    # The whole turn, the thinking block included, is what goes back.
    assert turn.carry == [thinking, wants]


def test_the_hosted_models_turn_goes_back_as_it_came_with_every_answer(monkeypatch) -> None:
    thinking = _block("thinking", thinking="", signature="sig")
    one = _block("tool_use", id="toolu_1", name="list_findings", input={})
    two = _block("tool_use", id="toolu_2", name="list_findings", input={"limit": 1})
    provider, fake = _hosted(
        monkeypatch,
        _reply(thinking, one, two, stop="tool_use"),
        _reply(_block("text", text="Two findings are open.")),
    )
    history = [Said("user", "What is open?")]
    first = _ask(provider, history)
    history += [
        first.said(),
        Said(
            "tool",
            results=[
                ToolResult("toolu_1", "list_findings", '{"items": []}'),
                ToolResult("toolu_2", "list_findings", "No such page", error=True),
            ],
        ),
    ]
    second = _ask(provider, history)

    sent = fake.requests[1][1]["messages"]
    assert sent[1] == {"role": "assistant", "content": [thinking, one, two]}
    # Both answers in one user message, the failed one marked.
    assert sent[2] == {
        "role": "user",
        "content": [
            {"type": "tool_result", "tool_use_id": "toolu_1", "content": '{"items": []}'},
            {
                "type": "tool_result",
                "tool_use_id": "toolu_2",
                "content": "No such page",
                "is_error": True,
            },
        ],
    }
    assert second.calls == [] and second.text == "Two findings are open."


def test_an_earlier_answer_kept_as_words_is_sent_as_words(monkeypatch) -> None:
    provider, fake = _hosted(monkeypatch, _reply(_block("text", text="Nothing new.")))
    _ask(
        provider,
        [Said("user", "First?"), Said("assistant", "An earlier answer."), Said("user", "Then?")],
    )
    assert fake.requests[0][1]["messages"][1] == {
        "role": "assistant",
        "content": [{"type": "text", "text": "An earlier answer."}],
    }


def test_the_hosted_model_declining_cut_off_or_silent_is_said_as_such(monkeypatch) -> None:
    details = types.SimpleNamespace(category="cyber", explanation="")
    provider, _ = _hosted(monkeypatch, _reply(stop="refusal", details=details))
    with pytest.raises(ModelRefused, match="cyber"):
        _ask(provider, [Said("user", "?")])

    provider, _ = _hosted(monkeypatch, _reply(_block("text", text="Half an"), stop="max_tokens"))
    with pytest.raises(ModelTruncated, match="cut off"):
        _ask(provider, [Said("user", "?")])

    provider, _ = _hosted(monkeypatch, _reply(_block("thinking", thinking="", signature="s")))
    with pytest.raises(InvalidModelOutput, match="neither text nor a tool call"):
        _ask(provider, [Said("user", "?")])

    provider, _ = _hosted(monkeypatch, _reply(stop="pause_turn"))
    with pytest.raises(ProviderError, match="pause_turn"):
        _ask(provider, [Said("user", "?")])


def test_a_hosted_call_whose_input_is_no_object_is_marked_not_dropped(monkeypatch) -> None:
    odd = _block("tool_use", id="toolu_1", name="list_findings", input="limit=5")
    provider, _ = _hosted(monkeypatch, _reply(odd, stop="tool_use"))
    (call,) = _ask(provider, [Said("user", "?")]).calls
    assert call.arguments == {} and call.invalid


# ── A self-hosted model ─────────────────────────────────────────────────────


class _Endpoint:
    """An OpenAI-compatible endpoint that answers from a script and keeps
    what it was sent."""

    def __init__(self, *messages: dict[str, Any], finish: str = "stop") -> None:
        self.replies = list(messages)
        self.finish = finish
        self.sent: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(json.loads(request.content))
        message = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        finish = "tool_calls" if message.get("tool_calls") else self.finish
        return httpx.Response(
            200,
            json={
                "choices": [{"index": 0, "finish_reason": finish, "message": message}],
                "usage": {"prompt_tokens": 90, "completion_tokens": 12},
            },
        )


def _own(endpoint: _Endpoint) -> SelfHostedProvider:
    return SelfHostedProvider(
        "http://llm.internal:8000/v1", "local", transport=httpx.MockTransport(endpoint)
    )


def _wants(call_id: str, arguments: Any) -> dict[str, Any]:
    return {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {
                "id": call_id,
                "type": "function",
                "function": {"name": "list_findings", "arguments": arguments},
            }
        ],
    }


def test_a_self_hosted_model_is_handed_the_tools_and_asks_for_one() -> None:
    endpoint = _Endpoint(_wants("call_a", '{"limit": 5}'))
    turn = _ask(_own(endpoint), [Said("user", "What is open?")])

    sent = endpoint.sent[0]
    assert sent["tools"] == [
        {
            "type": "function",
            "function": {
                "name": "list_findings",
                "description": "Findings of the project.",
                "parameters": TOOLS[0].schema,
            },
        }
    ]
    # An answer in words is asked for here, not a JSON object.
    assert "response_format" not in sent
    assert sent["messages"] == [
        {"role": "system", "content": "The rules."},
        {"role": "user", "content": "What is open?"},
    ]
    assert [(c.id, c.name, c.arguments, c.invalid) for c in turn.calls] == [
        ("call_a", "list_findings", {"limit": 5}, "")
    ]
    assert turn.usage == {"input_tokens": 90, "output_tokens": 12}


def test_a_self_hosted_exchange_carries_calls_and_one_message_an_answer() -> None:
    endpoint = _Endpoint(
        _wants("call_a", "{}"), {"role": "assistant", "content": "Two findings are open."}
    )
    provider = _own(endpoint)
    history = [Said("user", "What is open?")]
    first = _ask(provider, history)
    history += [
        first.said(),
        Said("tool", results=[ToolResult("call_a", "list_findings", '{"items": []}')]),
    ]
    second = _ask(provider, history)

    sent = endpoint.sent[1]["messages"]
    assert sent[2] == {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {
                "id": "call_a",
                "type": "function",
                "function": {"name": "list_findings", "arguments": "{}"},
            }
        ],
    }
    assert sent[3] == {"role": "tool", "tool_call_id": "call_a", "content": '{"items": []}'}
    assert second.calls == [] and second.text == "Two findings are open."


def test_arguments_a_self_hosted_model_garbled_are_marked_not_dropped() -> None:
    (call,) = _ask(_own(_Endpoint(_wants("call_a", "{limit: 5"))), [Said("user", "?")]).calls
    assert call.arguments == {} and "not valid JSON" in call.invalid
    (call,) = _ask(_own(_Endpoint(_wants("call_a", "[1, 2]"))), [Said("user", "?")]).calls
    assert call.arguments == {} and "not a JSON object" in call.invalid
    # Some servers send the arguments as an object already.
    (call,) = _ask(_own(_Endpoint(_wants("call_a", {"limit": 2}))), [Said("user", "?")]).calls
    assert call.arguments == {"limit": 2} and not call.invalid


def test_a_self_hosted_model_declining_cut_off_or_silent_is_said_as_such() -> None:
    declined = {"role": "assistant", "content": None, "refusal": "I will not."}
    with pytest.raises(ModelRefused, match="I will not"):
        _ask(_own(_Endpoint(declined)), [Said("user", "?")])
    half = {"role": "assistant", "content": "Half an"}
    with pytest.raises(ModelTruncated, match="cut off"):
        _ask(_own(_Endpoint(half, finish="length")), [Said("user", "?")])
    with pytest.raises(InvalidModelOutput, match="neither text nor a tool call"):
        _ask(_own(_Endpoint({"role": "assistant", "content": ""})), [Said("user", "?")])


def test_a_backend_that_was_never_taught_tools_says_so() -> None:
    from app.ai.providers.base import AiMode, Generation, Provider, ProviderInfo

    class Plain(Provider):
        info = ProviderInfo(AiMode.SELF_HOSTED, "plain", True)

        def generate(self, system, user, *, max_tokens, timeout_s, effort=""):
            return Generation({}, "{}", "plain", AiMode.SELF_HOSTED)

    with pytest.raises(ProviderError, match="cannot be handed tools"):
        _ask(Plain(), [Said("user", "?")])
