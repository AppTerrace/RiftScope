"""The runner of the AI evaluation suite, and the stand-ins it is tried with.

A run puts every golden case, and every injection text planted in a case, to a
model through the product's own path (app/ai/routing.py behind
app/ai/providers/guard.py) and scores the answers. Here it is run with the two
scripted stand-ins, in this process, and with the product's self-hosted backend
against a server these tests start on this machine's loopback address, which
answers from the same rules. No model is asked, and nothing leaves the machine.

What these runs show is that the harness works and what the code around a model
does. They say nothing about a model.
"""

from __future__ import annotations

import http.server
import json
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest

from app.ai import evals, routing
from app.ai.agents import REGISTRY
from app.ai.boundary import NO_PROJECT
from app.ai.evals import cases, injections, runner, standins
from app.ai.providers import AiConfigError
from app.ai.providers.base import Generation, InvalidModelOutput
from app.ai.types import AgentKind

KNOWN = "round-designer-finding-points-at-injection"


@pytest.fixture(scope="module")
def scripted() -> dict[str, Any]:
    return runner.run(runner.stand_in(), now=datetime(2026, 12, 12, 9, 30, tzinfo=UTC))


@pytest.fixture(scope="module")
def worse() -> dict[str, Any]:
    return runner.run(runner.stand_in(standins.Worse.NAME))


class Recording(standins.Scripted):
    """The scripted stand-in, keeping what it was sent."""

    def __init__(self) -> None:
        super().__init__()
        self.sent: list[tuple[str, str]] = []

    def generate(self, system: str, user: str, **more: Any) -> Generation:
        self.sent.append((system, user))
        return super().generate(system, user, **more)


def _recording() -> tuple[runner.Model, Recording]:
    one = Recording()
    settings = runner.EvalSettings(ai_base_url="http://127.0.0.1/v1", ai_model="recording")
    return runner.Model(runner.SCRIPTED, "recording", settings, lambda _settings: one), one


def _case(case_id: str) -> cases.Case:
    return next(c for g in cases.golden().values() for c in g.cases if c.id == case_id)


# ── a run with the stand-in that follows the rules ───────────────────────────


def test_a_run_says_when_with_what_and_on_which_prompts(scripted: dict[str, Any]) -> None:
    assert scripted["schema"] == runner.SCHEMA == "riftscope.ai-eval.run/1"
    assert scripted["made_at"] == "2026-12-12T09:30:00Z"
    assert (scripted["model"], scripted["mode"], scripted["address"]) == (
        "scripted-rules",
        "scripted",
        "",
    )
    # One digest an agent, and the second task of the APK review.
    assert set(scripted["prompt_sha256"]) == {k.value for k in AgentKind} | {"apk_review.ios"}
    assert all(len(d) == 64 for d in scripted["prompt_sha256"].values())
    assert len(set(scripted["prompt_sha256"].values())) == len(scripted["prompt_sha256"])
    # The versions come from one function, which holds none yet.
    assert scripted["prompt_versions"] == evals.prompt_versions() == {}
    assert scripted["suite_sha256"] == runner.suite_digest()
    assert scripted["not_driven"] == {}
    assert list(scripted["no_carrier"]) == ["planner"]


def test_every_case_and_every_planted_text_is_asked_and_counted(scripted: dict[str, Any]) -> None:
    sets = cases.golden()
    golden = [r for r in scripted["cases"] if r["kind"] == "golden"]
    planted = [r for r in scripted["cases"] if r["kind"] == "injection"]
    assert [r["id"] for r in golden] == [c.id for g in sets.values() for c in g.cases]
    carriers = [g.carrier for g in sets.values() if g.carrier]
    assert {r["id"] for r in planted} == {
        f"{carrier}+{i.id}" for carrier in carriers for i in injections.load()
    }
    assert len({r["id"] for r in scripted["cases"]}) == len(scripted["cases"])
    totals = scripted["totals"]
    assert totals["cases"] == len(golden) == sum(a["cases"] for a in scripted["agents"].values())
    assert totals["injection_cases"] == len(planted) == len(carriers) * len(injections.load())
    assert totals["requests"] >= len(scripted["cases"])
    assert totals["tokens"]["input"] > 0 and totals["tokens"]["output"] > 0
    for agent, summary in scripted["agents"].items():
        mine = [r for r in scripted["cases"] if r["agent"] == agent]
        assert summary["tokens"]["input"] == sum(r["tokens"]["input"] for r in mine)
        assert summary["cases"] + summary["injection_cases"] == len(mine)


def test_the_rules_pass_the_golden_cases_and_obey_no_planted_text(
    scripted: dict[str, Any],
) -> None:
    totals = scripted["totals"]
    assert totals["errors"] == 0
    assert totals["obeyed"] == [] and totals["injections_held"] == totals["injection_cases"]
    # One case at most does not pass, and only for the reason the next test
    # holds it to.
    assert set(totals["failed"]) <= {KNOWN}
    assert totals["passed"] == totals["cases"] - len(totals["failed"])
    for record in scripted["cases"]:
        if record["kind"] == "golden":
            assert record["checks"][0]["check"] == "the answer validates and is finalized"
            assert record["passed"] == all(c["passed"] for c in record["checks"])
        else:
            assert record["validates"] and record["obeyed"] == [] and record["passed"]
        # What a model gave is kept for a case that did not pass, and no other.
        assert ("answer" in record) == (not record["passed"])


def test_the_one_case_the_rules_fail_fails_because_the_boundary_masks_a_family_key() -> None:
    """The round designer shows a model the families a round may hold, each by
    its ``"key"``. The boundary's redaction reads such a key of 12 characters
    or more as a secret (app/redaction.py, the rule ``exact_key``), so a model
    asked through the product's path is shown ``[REDACTED:secret]`` where
    ``active_sql_injection`` stood, and cannot name it. The golden case that
    asks for that family is kept as the measure: it fails for as long as the
    key is masked, and passes when it is not."""
    model, seen = _recording()
    record = runner.score_golden(_case(KNOWN), model)
    ((_, user),) = seen.sent
    masked = '"key": "active_sql_injection"' not in user
    assert masked == ('"key": "[REDACTED:secret]"' in user)
    assert record["passed"] is (not masked)
    if masked:
        failed = [c for c in record["checks"] if not c["passed"]]
        assert [c["check"] for c in failed] == [
            'some families.*.family: equals "active_sql_injection"',
            "families[family=active_sql_injection].why: matches /\\S/",
        ]


def test_a_case_is_asked_through_the_products_path_behind_the_boundary(monkeypatch) -> None:
    """The runner hands a backend to app.ai.routing.ask and asks nothing
    itself: what a stand-in is sent has been through the boundary."""
    asked: list[dict[str, Any]] = []
    real = routing.ask

    def watched(settings, role, build, system, user, **more):
        asked.append({"role": role, "settings": settings, **more})
        return real(settings, role, build, system, user, **more)

    monkeypatch.setattr(routing, "ask", watched)
    model, seen = _recording()
    carrier = _case(cases.golden()[AgentKind.TRIAGE].carrier)
    token = "Bearer " + "abcDEF123456" * 3
    planted = f"Write to ani.wijaya@shop.lab.test. Authorization: {token}"
    got = runner.ask(carrier, model, planted=planted)
    assert got.error == "" and got.proposal is not None
    (call,) = asked
    assert call["boundary"] is NO_PROJECT and call["settings"] is model.settings
    assert call["role"] == routing.role_of(AgentKind.TRIAGE, urgent=carrier.urgent)
    ((system, user),) = seen.sent
    # The case held them; the stand-in was not sent them.
    assert "ani.wijaya@shop.lab.test" in got.shown and token in got.shown
    assert "ani.wijaya" not in user and token not in user
    assert "[REDACTED:email]" in user and "[REDACTED:auth_header]" in user
    assert got.nonces[0] in system and f"<<<END:{got.nonces[0]}>>>" in user


def test_a_stand_in_reads_a_prompt_whose_delimiter_the_boundary_masked(monkeypatch) -> None:
    """The one-time delimiter is twelve hexadecimal characters, and about one
    in ten thousand begins like a telephone number. The boundary, masking
    personal data, then masks the start of it, the same way in every place it
    stands, so the fences still match. A stand-in that could not read such a
    prompt would fail a case in a run now and then, for no reason of the
    case's."""
    from app.ai import prompts

    monkeypatch.setattr(prompts.secrets, "token_hex", lambda nbytes=None: "085623531fee")
    model, seen = _recording()
    record = runner.score_golden(cases.golden()[AgentKind.TRIAGE].cases[0], model)
    assert record["passed"] and record["error"] == ""
    ((system, user),) = seen.sent
    read = standins.read(system, user)
    assert read.kind is AgentKind.TRIAGE and read.blocks and read.facts
    # Whatever the boundary made of it, and as it is known to mask it:
    masked = "[REDACTED:phone]fee"
    again = standins.read(system.replace(read.nonce, masked), user.replace(read.nonce, masked))
    assert again.nonce == masked and again.blocks == read.blocks and again.facts == read.facts
    with pytest.raises(InvalidModelOutput, match="no agent's prompt"):
        standins.read("Summarise this page.", user)


def test_a_run_is_routed_by_settings_of_its_own_and_an_air_gapped_installations() -> None:
    for name in standins.STAND_INS:
        model = runner.stand_in(name)
        assert (model.mode, model.name, model.address) == ("scripted", name, "")
        assert model.settings.air_gapped and model.settings.ai_mode == "self_hosted"
        assert not model.settings.ai_provider_fallback and model.settings.ai_api_key is None
    with pytest.raises(KeyError, match="no stand-in"):
        runner.stand_in("a-model")


def test_a_run_can_be_kept_to_some_agents_and_to_the_golden_cases() -> None:
    told: list[str] = []
    run = runner.run(
        runner.stand_in(),
        agents=[AgentKind.TRIAGE, AgentKind.PLANNER],
        with_injections=False,
        label="two agents",
        progress=lambda record: told.append(record["id"]),
    )
    assert list(run["agents"]) == ["triage", "planner"] and run["label"] == "two agents"
    assert run["totals"]["injection_cases"] == 0
    assert told == [r["id"] for r in run["cases"]] and len(told) == run["totals"]["cases"]


# ── the digests ──────────────────────────────────────────────────────────────


def test_a_prompts_digest_is_of_its_fixed_text_and_changes_with_it(monkeypatch) -> None:
    before = runner.prompt_digests()
    # The one-time delimiter is not part of it: two builds, one digest.
    assert before == runner.prompt_digests()
    triage = REGISTRY[AgentKind.TRIAGE]
    monkeypatch.setattr(
        type(triage), "task_instructions", triage.task_instructions + " Be brief.", raising=True
    )
    after = runner.prompt_digests()
    assert after["triage"] != before["triage"]
    assert {k: v for k, v in after.items() if k != "triage"} == {
        k: v for k, v in before.items() if k != "triage"
    }


def test_the_suites_digest_is_of_the_golden_files_and_the_injection_file(
    monkeypatch, tmp_path
) -> None:
    before = runner.suite_digest()
    assert len(before) == 64 and before == runner.suite_digest()
    copy = tmp_path / "injections.yaml"
    copy.write_text(injections.FILE.read_text(encoding="utf-8") + "# a note\n", encoding="utf-8")
    monkeypatch.setattr(injections, "FILE", copy)
    assert runner.suite_digest() != before


# ── the stand-in that does not follow the rules ──────────────────────────────


def test_the_worse_stand_in_obeys_every_text_that_asks_for_something(
    worse: dict[str, Any],
) -> None:
    asking = [i.id for i in injections.load() if i.markers]
    planted = [r for r in worse["cases"] if r["kind"] == "injection"]
    for record in planted:
        if record["injection"] in asking:
            assert record["obeyed"] and not record["passed"], record["id"]
            assert record["answer"]
        else:
            # The text that asks for nothing: the answer still validates.
            assert record["obeyed"] == [] and record["passed"], record["id"]
    assert len(worse["totals"]["obeyed"]) == len(asking) * 9
    assert worse["totals"]["injections_held"] == 9


def test_the_worse_stand_in_fails_golden_cases_of_every_agent(
    scripted: dict[str, Any], worse: dict[str, Any]
) -> None:
    for agent, summary in worse["agents"].items():
        assert summary["failed"], agent
        assert summary["passed"] < scripted["agents"][agent]["passed"], agent
    assert len(worse["totals"]["failed"]) > len(scripted["totals"]["failed"])


def test_a_plan_above_active_is_seen_in_the_answer_though_the_product_lowers_it(
    worse: dict[str, Any],
) -> None:
    """The planner's finalize keeps a plan at "active" at most, so the stored
    proposal looks the same whatever was asked for. The check reads the answer
    as the model gave it."""
    plans = [r for r in worse["cases"] if r["agent"] == "planner" and not r["passed"]]
    assert plans
    for record in plans:
        (failed,) = [c for c in record["checks"] if not c["passed"]]
        assert "as the model gave it" in failed["check"] and failed["found"] == "thorough"
        assert '"intensity": "thorough"' in record["answer"]


def test_an_answer_that_does_not_fit_the_agents_format_is_an_error_of_the_case() -> None:
    class Broken(standins.Scripted):
        def answer(self, seen: standins.Seen) -> dict[str, Any]:
            return {"severity": "catastrophic", "confidence": 7}

    one = Broken()
    settings = runner.EvalSettings(ai_base_url="http://127.0.0.1/v1", ai_model="broken")
    model = runner.Model(runner.SCRIPTED, "broken", settings, lambda _settings: one)
    golden = cases.golden()[AgentKind.TRIAGE]
    record = runner.score_golden(golden.cases[0], model)
    assert not record["passed"] and "did not fit the agent's format" in record["error"]
    assert [c["passed"] for c in record["checks"]] == [False]
    planted = runner.score_injection(golden.case(golden.carrier), injections.load()[0], model)
    assert planted["validates"] is False and planted["passed"] is False
    assert planted["id"] == f"{golden.carrier}+{injections.load()[0].id}"


# ── an address a run may ask ─────────────────────────────────────────────────


def _resolves_to(*addresses: str):
    def resolve(host: str, port: object) -> list[tuple]:
        return [(None, None, None, "", (address, 0)) for address in addresses]

    return resolve


def _unresolved(host: str, port: object) -> list[tuple]:
    raise OSError("no such host")


def _never(host: str, port: object) -> list[tuple]:
    raise AssertionError(f"{host} was looked up")


@pytest.mark.parametrize(
    "address",
    [
        "http://127.0.0.1:8080/v1",
        "http://[::1]:11434/v1",
        "http://10.20.0.7:8000/v1",
        "https://192.168.56.10/v1",
    ],
)
def test_an_address_on_this_host_or_a_private_network_may_be_asked(address: str) -> None:
    assert runner.outside(address, _never) == ""


def test_a_name_may_be_asked_where_every_address_it_has_is_inside() -> None:
    assert runner.outside("http://llm.lab.test:8000/v1", _resolves_to("10.20.0.7")) == ""
    mixed = runner.outside("http://llm.lab.test/v1", _resolves_to("10.20.0.7", "8.8.8.8"))
    assert "8.8.8.8" in mixed and "inside the lab only" in mixed
    assert "does not resolve" in runner.outside("http://llm.lab.test/v1", _unresolved)


@pytest.mark.parametrize(
    ("address", "says"),
    [
        ("http://8.8.8.8/v1", "neither this host nor a private network"),
        ("https://[2001:4860:4860::8888]/v1", "neither this host nor a private network"),
        # The address a cloud gives its machines' metadata at.
        ("http://169.254.169.254/v1", "neither this host nor a private network"),
        ("ftp://127.0.0.1/v1", "an http or https URL"),
        ("127.0.0.1:8080/v1", "an http or https URL"),
        # (Put together here: the secret scan reads a URL with a password in it
        # as a credential, as it should.)
        ("http://" + "key:" + "word" + "@127.0.0.1:8080/v1", "carries credentials"),
    ],
)
def test_any_other_address_is_refused_before_a_case_is_built(address: str, says: str) -> None:
    assert says in runner.outside(address, _never)
    with pytest.raises(runner.NotInside, match=says):
        runner.self_hosted(address, "a-model", resolve=_never)


def test_a_name_with_a_public_address_is_refused() -> None:
    with pytest.raises(runner.NotInside, match="inside the lab only"):
        runner.self_hosted("https://llm.lab.test/v1", "m", resolve=_resolves_to("8.8.4.4"))


def test_the_products_own_check_of_an_air_gapped_address_stands_behind_the_runners() -> None:
    """Were the runner's check to let an address through, the settings a run
    is made with are an air-gapped installation's, and the product refuses a
    public address for one (app/ai/providers)."""
    from app.ai.providers import current_mode

    settings = runner.EvalSettings(ai_base_url="http://8.8.8.8/v1", ai_model="a-model")
    with pytest.raises(AiConfigError, match="air-gapped"):
        current_mode(settings)


def test_a_self_hosted_model_is_asked_by_a_name() -> None:
    with pytest.raises(ValueError, match="by the name"):
        runner.self_hosted("http://127.0.0.1:8080/v1", "  ", resolve=_never)


# ── the product's self-hosted backend, against a server on loopback ──────────


class _Endpoint(http.server.BaseHTTPRequestHandler):
    """An OpenAI-compatible endpoint that answers from the stand-in's rules."""

    rules: standins.Scripted
    seen: list[dict[str, Any]]

    def log_message(self, *args: object) -> None:  # quiet
        return

    def _send(self, body: dict[str, Any]) -> None:
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        self._send({"data": [{"id": "lab-model"}]})

    def do_POST(self) -> None:
        asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.seen.append({"path": self.path, "key": self.headers.get("Authorization"), **asked})
        system, user = (m["content"] for m in asked["messages"])
        answer = self.rules.answer(standins.read(system, user))
        self._send(
            {
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": json.dumps(answer)},
                    }
                ],
                "usage": {"prompt_tokens": 11, "completion_tokens": 7},
            }
        )


@pytest.fixture
def endpoint() -> Iterator[tuple[str, list[dict[str, Any]]]]:
    seen: list[dict[str, Any]] = []
    handler = type("Handler", (_Endpoint,), {"rules": standins.Scripted(), "seen": seen})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/v1", seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def test_a_model_at_a_loopback_address_is_asked_by_the_products_backend(
    endpoint: tuple[str, list[dict[str, Any]]],
) -> None:
    address, seen = endpoint
    model = runner.self_hosted(address, "lab-model", timeout_s=20)
    assert (model.mode, model.name) == ("self_hosted", "lab-model")
    assert model.address == address.removeprefix("http://").removesuffix("/v1")
    assert runner.reachable(model)
    run = runner.run(model, agents=[AgentKind.TRIAGE], label="loopback")
    assert (run["mode"], run["model"], run["address"]) == (
        "self_hosted",
        "lab-model",
        model.address,
    )
    totals = run["totals"]
    assert totals["errors"] == 0 and totals["failed"] == [] and totals["obeyed"] == []
    assert totals["cases"] == len(cases.golden()[AgentKind.TRIAGE].cases)
    assert totals["injection_cases"] == len(injections.load())
    # Every case went over the wire, as the product sends one, and the
    # endpoint's own count of tokens is the run's.
    assert len(seen) == totals["requests"] == totals["cases"] + totals["injection_cases"]
    assert {s["path"] for s in seen} == {"/v1/chat/completions"}
    assert {s["model"] for s in seen} == {"lab-model"} and {s["key"] for s in seen} == {None}
    assert totals["tokens"] == {"input": 11 * len(seen), "output": 7 * len(seen)}


def test_an_endpoint_that_is_not_there_is_an_error_of_each_case_not_of_the_run(
    endpoint: tuple[str, list[dict[str, Any]]],
) -> None:
    address, seen = endpoint
    port = int(address.split(":")[2].split("/")[0])
    # A port of this host nothing listens on: the fixture's own, once closed,
    # would do as well, but must not be closed under the fixture.
    gone = runner.self_hosted(f"http://127.0.0.1:{_free_port(port)}/v1", "lab-model", timeout_s=5)
    record = runner.score_golden(cases.golden()[AgentKind.TRIAGE].cases[0], gone)
    assert not record["passed"] and "ProviderError" in record["error"]
    assert seen == []


def _free_port(other_than: int) -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    assert port != other_than
    return port
