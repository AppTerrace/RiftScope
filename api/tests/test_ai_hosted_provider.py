"""What the hosted provider sends beside the prompt: a part of the system
text it may keep, the shape the answer is held to, and the provider's own
fallback for a request a model declines — and what it does when the provider
will not take one of them."""

from __future__ import annotations

import sys
import types

import pytest

from app.ai import prompts
from app.ai.boundary import NO_PROJECT
from app.ai.providers import Guarded, model_provider
from app.ai.providers import anthropic as hosted
from app.ai.providers.anthropic import AnthropicProvider, system_blocks
from app.ai.providers.base import ModelRefused

SCHEMA = {
    "type": "object",
    "properties": {"moves": {"type": "array", "items": {"type": "integer"}}},
    "required": ["moves"],
    "additionalProperties": False,
}


class _Fake(types.ModuleType):
    """Stands in for the ``anthropic`` package: records each request, by the
    door it came through, and answers from a script."""

    class AnthropicError(Exception):
        pass

    class APITimeoutError(AnthropicError):
        pass

    class BadRequestError(AnthropicError):
        pass

    def __init__(self, *replies) -> None:
        super().__init__("anthropic")
        self.replies = list(replies)
        self.requests: list[tuple[str, dict]] = []
        module = self

        def answer(door: str, kwargs: dict):
            module.requests.append((door, kwargs))
            reply = module.replies.pop(0) if len(module.replies) > 1 else module.replies[0]
            if isinstance(reply, Exception):
                raise reply
            return reply

        class _Messages:
            def create(self, **kwargs):
                return answer("plain", kwargs)

        class _BetaMessages:
            def create(self, **kwargs):
                return answer("beta", kwargs)

        class Anthropic:
            def __init__(self, **kwargs) -> None:
                self.messages = _Messages()
                self.beta = types.SimpleNamespace(messages=_BetaMessages())

        self.Anthropic = Anthropic


def _message(text='{"moves": [1]}', stop="end_turn", *, model=None, fallback=False, **usage):
    content = [types.SimpleNamespace(type="text", text=text)]
    if fallback:
        content.insert(0, types.SimpleNamespace(type="fallback"))
    counts = {"input_tokens": 120, "output_tokens": 45, **usage}
    return types.SimpleNamespace(
        content=content,
        stop_reason=stop,
        stop_details=None,
        model=model,
        usage=types.SimpleNamespace(**counts),
    )


@pytest.fixture(autouse=True)
def _forget(monkeypatch):
    monkeypatch.setattr(hosted, "_FALLBACK_REFUSED", set())
    monkeypatch.setattr(hosted, "_SCHEMA_REFUSED", set())


def _provider(monkeypatch, *replies, model="claude-opus-5-5", fallback=False):
    fake = _Fake(*replies)
    monkeypatch.setitem(sys.modules, "anthropic", fake)
    return AnthropicProvider("test-key", model, fallback=fallback), fake


def _ask(provider, **more):
    if isinstance(provider, Guarded):
        # What ``model_provider`` hands out is asked with a boundary.
        more["boundary"] = NO_PROJECT
    return provider.generate("rules. delimiter", "user", max_tokens=600, timeout_s=30, **more)


def test_the_part_that_never_changes_goes_first_and_may_be_kept() -> None:
    system, fixed = prompts.split_system("The rules.", "abc123")
    blocks = system_blocks(system, fixed)
    assert blocks[0] == {
        "type": "text",
        "text": "The rules.\n\n",
        "cache_control": {"type": "ephemeral"},
    }
    assert "abc123" in blocks[1]["text"] and "abc123" not in blocks[0]["text"]
    # The same rules in another call are the same first block.
    again, _ = prompts.split_system("The rules.", "ffffff")
    assert system_blocks(again, fixed)[0] == blocks[0]
    # Nothing said to be fixed: one text, nothing kept.
    assert system_blocks(system, 0) == system


def test_an_agents_prompt_keeps_its_rules_task_and_shape_apart_from_the_call() -> None:
    def build(evidence: str) -> prompts.Prompt:
        pb = prompts.PromptBuilder("Rate this finding.")
        pb.add_data("evidence", evidence)
        return pb.build('{"severity": "high"}')

    one, two = build("first"), build("second")
    assert one.fixed == two.fixed > 0
    assert one.system[: one.fixed] == two.system[: two.fixed]
    assert "Rate this finding." in one.system[: one.fixed]
    assert one.nonce not in one.system[: one.fixed] and one.nonce in one.system[one.fixed :]
    assert one.nonce != two.nonce
    # What the call is about is the user's part, and only there.
    assert "first" in one.user and "first" not in one.system


def test_a_request_carries_the_fixed_part_the_schema_and_the_effort(monkeypatch) -> None:
    provider, fake = _provider(monkeypatch, _message(cache_read_input_tokens=900))
    gen = _ask(provider, effort="low", schema=SCHEMA, fixed=7)
    [(door, sent)] = fake.requests
    assert door == "plain"
    assert sent["system"][0]["text"] == "rules. " and "cache_control" in sent["system"][0]
    assert sent["output_config"] == {
        "effort": "low",
        "format": {"type": "json_schema", "schema": SCHEMA},
    }
    assert gen.data == {"moves": [1]} and gen.model == "claude-opus-5-5"
    # What was read from the cache is counted apart.
    assert gen.usage == {"input_tokens": 120, "output_tokens": 45, "cache_read_input_tokens": 900}


def test_a_plain_request_is_as_it_was(monkeypatch) -> None:
    provider, fake = _provider(monkeypatch, _message())
    _ask(provider)
    [(door, sent)] = fake.requests
    assert door == "plain" and sent["system"] == "rules. delimiter"
    assert "output_config" not in sent and "fallbacks" not in sent


def test_the_providers_fallback_is_asked_for_and_the_model_that_answered_is_named(
    monkeypatch,
) -> None:
    reply = _message(model="claude-opus-4-8", fallback=True)
    provider, fake = _provider(monkeypatch, reply, fallback=True)
    gen = _ask(provider)
    [(door, sent)] = fake.requests
    assert door == "beta"
    assert sent["fallbacks"] == "default" and sent["betas"] == [hosted.FALLBACK_BETA]
    assert gen.model == "claude-opus-4-8" and gen.usage["fallbacks"] == 1

    # No fallback ran: the model asked is the model named, whatever the
    # provider calls it in its answer.
    provider, _ = _provider(monkeypatch, _message(model="claude-opus-5-5-x"), fallback=True)
    gen = _ask(provider)
    assert gen.model == "claude-opus-5-5" and "fallbacks" not in gen.usage


def test_the_smallest_model_has_no_fallback_to_ask_for(monkeypatch) -> None:
    provider, fake = _provider(monkeypatch, _message(), model="claude-haiku-5-5", fallback=True)
    _ask(provider)
    assert fake.requests[0][0] == "plain"


def test_a_chain_that_declines_whole_is_a_refusal(monkeypatch) -> None:
    provider, _ = _provider(monkeypatch, _message(None, "refusal"), fallback=True)
    with pytest.raises(ModelRefused):
        _ask(provider)


def test_what_the_provider_will_not_take_is_left_out_and_not_sent_again(monkeypatch) -> None:
    fake_error = _Fake.BadRequestError("fallbacks: unknown parameter")
    provider, fake = _provider(monkeypatch, fake_error, _message(), fallback=True)
    gen = _ask(provider, schema=SCHEMA, effort="low")
    assert gen.data == {"moves": [1]}
    (first_door, first), (second_door, second) = fake.requests
    assert first_door == "beta" and "format" in first["output_config"]
    assert second_door == "plain" and second["output_config"] == {"effort": "low"}

    # The next call asks for neither.
    _ask(provider, schema=SCHEMA)
    door, third = fake.requests[2]
    assert door == "plain" and "output_config" not in third
    # Another schema is still asked for.
    other = {**SCHEMA, "required": []}
    _ask(provider, schema=other)
    assert fake.requests[3][1]["output_config"]["format"]["schema"] == other


def test_any_other_error_is_the_calls_own(monkeypatch) -> None:
    provider, fake = _provider(monkeypatch, _Fake.APITimeoutError("slow"), fallback=True)
    with pytest.raises(Exception, match="did not answer within"):
        _ask(provider)
    assert len(fake.requests) == 1


def test_the_setting_decides_whether_the_fallback_is_asked_for(monkeypatch) -> None:
    cfg = types.SimpleNamespace(
        ai_enabled=True,
        ai_mode="anthropic",
        air_gapped=False,
        ai_api_key="k",
        ai_model="claude-opus-5-5",
        ai_base_url=None,
        ai_provider_fallback=True,
    )
    fake = _Fake(_message())
    monkeypatch.setitem(sys.modules, "anthropic", fake)
    _ask(model_provider(cfg))
    cfg.ai_provider_fallback = False
    _ask(model_provider(cfg))
    assert [door for door, _ in fake.requests] == ["beta", "plain"]
