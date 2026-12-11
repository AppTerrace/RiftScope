"""A model for each kind of work: the seats, the role table, what a call costs.

app/ai/routing.py says which model answers a role and where a declined
request goes next; app/ai/pricing.py turns stored usage into money. Neither
calls a model: these tests hand them stand-ins."""

from __future__ import annotations

import types

import pytest

from app.ai import pricing, routing, service
from app.ai.boundary import NO_PROJECT
from app.ai.providers.base import AiMode, Generation, ModelRefused, Provider, ProviderInfo
from app.ai.types import AgentKind
from app.enums import Confidence, Severity
from app.models import AiProposal, AiSettingsRow, AuditLog
from app.rbac import Role
from tests.test_ai import _finding
from tests.test_ai_safety import _RATING

MODELS_URL = "/api/ai/settings/models"


def _cfg(**more) -> types.SimpleNamespace:
    base = dict(
        ai_enabled=True,
        ai_mode="self_hosted",
        air_gapped=False,
        ai_base_url="http://10.0.0.5:8000/v1",
        ai_api_key=None,
        ai_model="big",
        ai_run_model=None,
        ai_reading_model=None,
        ai_bulk_model=None,
        ai_reading_base_url=None,
        ai_reading_api_key=None,
        ai_roles={},
        ai_prices={},
        ai_timeout_s=60,
        ai_planning_timeout_s=150,
        ai_total_timeout_s=240,
        ai_level="full",
        ai_monthly_token_cap=0,
        ai_monthly_cost_cap=0.0,
        ai_proposals_per_user_per_hour=0,
    )
    base.update(more)
    return types.SimpleNamespace(**base)


class Scripted(Provider):
    """A model by name: answers, or declines, as its script says."""

    takes_effort = True

    def __init__(self, model: str, log: list, declines: set[str]) -> None:
        self.info = ProviderInfo(mode=AiMode.SELF_HOSTED, model=model, offline=True)
        self._log, self._declines = log, declines

    def generate(self, system, user, *, max_tokens, timeout_s, effort=""):
        self._log.append((self.info.model, effort, timeout_s))
        if self.info.model in self._declines:
            raise ModelRefused("the model declined this request (category: cyber)")
        return Generation(
            data=dict(_RATING),
            raw_text="",
            model=self.info.model,
            mode=AiMode.SELF_HOSTED,
            usage={"input_tokens": 1000, "output_tokens": 100},
        )


def _build(log: list, declines: set[str] = frozenset()):
    return lambda at: Scripted(at.ai_model, log, set(declines))


# ── the seats and the table ──────────────────────────────────────────────────


def test_an_empty_seat_is_answered_by_the_planning_seats_model() -> None:
    one = _cfg()
    assert {routing.seat_model(one, s) for s in routing.Seat} == {"big"}
    three = _cfg(ai_run_model="mid", ai_reading_model="small")
    assert routing.seat_model(three, routing.Seat.PLANNING) == "big"
    assert routing.seat_model(three, routing.Seat.RUN) == "mid"
    assert routing.seat_model(three, routing.Seat.READING) == "small"
    # The reading seat's older name still counts.
    assert routing.seat_model(_cfg(ai_bulk_model="older"), routing.Seat.READING) == "older"


def test_every_role_has_a_seat_and_the_agents_are_all_there() -> None:
    keys = {r.key for r in routing.ROLES}
    assert {a.value for a in AgentKind} <= keys
    assert {routing.DIRECTOR, routing.COMPOSER, routing.DESIGN_READER, routing.DESIGN_BRIEF} <= keys
    cfg = _cfg(ai_run_model="mid", ai_reading_model="small")
    assert routing.route(cfg, AgentKind.ROUND_DESIGNER.value).model == "big"
    assert routing.route(cfg, routing.COMPOSER).model == "mid"
    assert routing.route(cfg, routing.DESIGN_READER).model == "small"
    assert routing.route(cfg, AgentKind.REMEDIATION.value).effort == "low"
    assert routing.route(cfg, AgentKind.ROUND_DESIGNER.value).effort == "high"
    # A name that is no role is the planning seat's.
    assert routing.route(cfg, "no-such-role").seat == routing.Seat.PLANNING


def test_triage_of_what_matters_most_is_a_role_of_its_own() -> None:
    assert routing.role_of(AgentKind.TRIAGE) == "triage"
    assert routing.role_of(AgentKind.TRIAGE, urgent=True) == routing.TRIAGE_URGENT
    assert routing.role_of(AgentKind.COMPLIANCE, urgent=True) == "compliance"


def test_an_administrator_may_move_a_role_and_nothing_else() -> None:
    cfg = _cfg(ai_run_model="mid", ai_roles={"composer": {"seat": "planning", "effort": "high"}})
    at = routing.route(cfg, routing.COMPOSER)
    assert (at.seat, at.model, at.effort) == (routing.Seat.PLANNING, "big", "high")
    # What the table already says is not kept as a change.
    assert routing.clean_roles({"composer": {"seat": "run", "effort": "medium"}}) == {}
    for bad in (
        {"nobody": {"seat": "run"}},
        {"composer": {"seat": "elsewhere"}},
        {"composer": {"effort": "furious"}},
        {"composer": "run"},
        ["composer"],
    ):
        with pytest.raises(routing.BadRoles):
            routing.clean_roles(bad)
    # A table that cannot be read moves nothing.
    assert routing.route(_cfg(ai_roles={"nobody": {}}), routing.COMPOSER).seat == routing.Seat.RUN


def test_the_planning_seat_is_given_longer_to_answer() -> None:
    cfg = _cfg(ai_run_model="mid")
    assert routing.route(cfg, AgentKind.PLANNER.value).settings.ai_timeout_s == 150
    assert routing.route(cfg, routing.DIRECTOR).settings.ai_timeout_s == 60
    # Never shorter than the others' bound.
    slow = _cfg(ai_timeout_s=300)
    assert routing.route(slow, AgentKind.PLANNER.value).settings.ai_timeout_s == 300


def test_the_reading_seat_may_have_an_address_of_its_own() -> None:
    cfg = _cfg(
        ai_mode="anthropic",
        ai_api_key="hosted-key",
        ai_model="claude-opus-5-5",
        ai_reading_model="local-reader",
        ai_reading_base_url="http://10.0.0.9:8000/v1",
    )
    reading = routing.route(cfg, routing.DESIGN_READER)
    assert reading.settings.ai_mode == "self_hosted"
    assert reading.settings.ai_base_url == "http://10.0.0.9:8000/v1"
    # The hosted model's key is not sent to it.
    assert reading.settings.ai_api_key is None
    planning = routing.route(cfg, AgentKind.PLANNER.value)
    assert (planning.settings.ai_mode, planning.settings.ai_api_key) == ("anthropic", "hosted-key")
    assert cfg.ai_mode == "anthropic"  # the settings themselves are as they were


# ── a model that declines ────────────────────────────────────────────────────


def test_a_declined_request_goes_to_the_next_seat_up_once() -> None:
    cfg = _cfg(ai_run_model="mid", ai_reading_model="small")
    assert [r.model for r in routing.chain(cfg, AgentKind.REMEDIATION.value)] == ["small", "mid"]
    assert [r.model for r in routing.chain(cfg, routing.COMPOSER)] == ["mid", "big"]
    assert [r.model for r in routing.chain(cfg, AgentKind.PLANNER.value)] == ["big"]
    # A seat that holds the same model is not asked the same thing again.
    assert [r.model for r in routing.chain(_cfg(), routing.COMPOSER)] == ["big"]
    same_run = _cfg(ai_run_model="small", ai_reading_model="small")
    assert [r.model for r in routing.chain(same_run, AgentKind.TRIAGE.value)] == ["small", "big"]

    log: list = []
    asked = routing.ask(
        cfg,
        AgentKind.REMEDIATION.value,
        _build(log, {"small"}),
        "s",
        "u",
        boundary=NO_PROJECT,
        max_tokens=100,
    )
    assert [m for m, _, _ in log] == ["small", "mid"]
    assert (asked.route.seat, asked.gen.model) == (routing.Seat.RUN, "mid")
    assert asked.refusals[0]["model"] == "small" and asked.refusals[0]["seat"] == "reading"
    assert asked.usage() == {"input_tokens": 1000, "output_tokens": 100, "refusals": 1}
    # The effort is the role's, on either seat.
    assert {e for _, e, _ in log} == {"low"}


def test_where_every_route_declines_the_refusal_is_raised_with_all_of_them() -> None:
    cfg = _cfg(ai_run_model="mid", ai_reading_model="small")
    log: list = []
    with pytest.raises(ModelRefused) as caught:
        routing.ask(
            cfg,
            AgentKind.TRIAGE.value,
            _build(log, {"small", "mid", "big"}),
            "s",
            "u",
            boundary=NO_PROJECT,
            max_tokens=9,
        )
    assert [m for m, _, _ in log] == ["small", "mid"]  # at most two
    assert [r["model"] for r in caught.value.refusals] == ["small", "mid"]


def test_a_call_is_bounded_by_the_time_its_caller_has_left() -> None:
    log: list = []
    one = (_cfg(), AgentKind.PLANNER.value, _build(log), "s", "u")
    routing.ask(*one, boundary=NO_PROJECT, max_tokens=9, timeout_s=20)
    routing.ask(*one, boundary=NO_PROJECT, max_tokens=9)
    assert [t for _, _, t in log] == [20, 150]


# ── money ────────────────────────────────────────────────────────────────────


def test_a_call_costs_what_its_models_price_says() -> None:
    usage = {"input_tokens": 1_000_000, "output_tokens": 100_000}
    assert pricing.cost(_cfg(), "claude-opus-5-5", usage) == pytest.approx(4.0 + 2.0)
    assert pricing.cost(_cfg(), "claude-haiku-5-5", usage) == pytest.approx(0.10 + 0.05)
    cached = {**usage, "cache_read_input_tokens": 1_000_000, "cache_creation_input_tokens": 0}
    assert pricing.cost(_cfg(), "claude-sonnet-5-5", cached) == pytest.approx(2.0 + 1.0 + 0.10)
    assert pricing.tokens(cached) == 2_100_000
    # A model nobody priced costs nothing here, and says it has no price.
    assert pricing.cost(_cfg(), "local-model", usage) == 0
    assert pricing.price_of(_cfg(), "local-model").known is False
    own = _cfg(ai_prices={"local-model": {"input": 1, "output": 2}})
    assert pricing.cost(own, "local-model", usage) == pytest.approx(1.0 + 0.2)
    assert pricing.price_of(own, "local-model").cache_read == pytest.approx(0.1)


def test_a_price_is_numbers_a_model_could_cost() -> None:
    assert pricing.clean({"m": {"input": 3, "output": 15}})["m"]["cache_write"] == 3.75
    for bad in (
        {"m": {"input": -1, "output": 1}},
        {"m": {"input": "four", "output": 1}},
        {"m": {"input": True, "output": 1}},
        {"m": {"output": 1}},
        {"m": 4},
        {"": {"input": 1, "output": 1}},
        [1],
    ):
        with pytest.raises(pricing.BadPrice):
            pricing.clean(bad)


# ── a proposal is routed, and its seat is on record ──────────────────────────


@pytest.fixture
def seats(monkeypatch):
    def _use(declines=(), **more):
        log: list = []
        cfg = _cfg(ai_run_model="mid", ai_reading_model="small", **more)
        monkeypatch.setattr(service, "get_settings", lambda: cfg)
        monkeypatch.setattr(service, "model_provider", _build(log, set(declines)))
        return log

    return _use


def _propose(c, agent: str, subject_id):
    return c.post("/api/ai/proposals", json={"agent": agent, "subject_id": str(subject_id)})


def test_a_proposal_is_answered_by_its_roles_seat(seats, make_user, login, make_target, db) -> None:
    log = seats()
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    low = _finding(db, target, severity=Severity.LOW, confidence=Confidence.HIGH)
    high = _finding(db, target, severity=Severity.CRITICAL, confidence=Confidence.HIGH)
    lead = _finding(db, target, severity=Severity.LOW, confidence=Confidence.MEDIUM)

    rest = _propose(c, "triage", low.id).json()
    assert (rest["seat"], rest["model"]) == ("reading", "small")
    assert _propose(c, "triage", high.id).json()["seat"] == "run"
    assert _propose(c, "triage", lead.id).json()["model"] == "mid"
    assert [m for m, _, _ in log] == ["small", "mid", "mid"]
    assert db.get(AiProposal, rest["id"]).seat == "reading"


def test_a_reader_that_declines_is_answered_for_by_the_run_seat(
    seats, make_user, login, make_target, db
) -> None:
    seats(declines={"small"})
    c = login(make_user(Role.LEAD))
    low = _finding(db, make_target(ready=True), severity=Severity.LOW, confidence=Confidence.HIGH)
    out = _propose(c, "triage", low.id).json()
    assert (out["seat"], out["model"], out["usage"]["refusals"]) == ("run", "mid", 1)


def test_a_refusal_by_every_seat_is_on_record_with_each_model(
    seats, make_user, login, make_target, db
) -> None:
    seats(declines={"small", "mid", "big"})
    c = login(make_user(Role.LEAD))
    low = _finding(db, make_target(ready=True), severity=Severity.LOW, confidence=Confidence.HIGH)
    assert _propose(c, "triage", low.id).status_code == 502
    failed = db.query(AuditLog).filter(AuditLog.action == "ai.propose_failed").one()
    assert failed.details["role"] == "triage" and failed.details["seat"] == "reading"
    assert [r["model"] for r in failed.details["refusals"]] == ["small", "mid"]


def test_the_month_is_counted_in_money_and_the_cap_in_money_holds(
    seats, make_user, login, make_target, db
) -> None:
    # 1,000 in and 100 out at 4 and 20 dollars a million: 0.006 a call.
    prices = {"mid": {"input": 4, "output": 20}, "small": {"input": 0.1, "output": 0.5}}
    log = seats(ai_prices=prices, ai_monthly_cost_cap=0.01)
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    for _ in range(2):
        assert _propose(c, "triage", _finding(db, target).id).json()["seat"] == "run"
    month = service.month_spend(db, service.settings_for(db))
    assert month["cost"] == pytest.approx(0.012) and month["reached"] is True
    assert month["cost_by_seat"] == {"run": pytest.approx(0.012)}
    assert month["tokens"] == 2200 and month["unpriced"] == []

    third = _propose(c, "triage", _finding(db, target).id).json()
    assert third["mode"] == "heuristic" and "cap of US$0.01" in third["note"]
    assert len(log) == 2


def test_a_model_without_a_price_is_named(seats, make_user, login, make_target, db) -> None:
    seats()
    c = login(make_user(Role.LEAD))
    _propose(c, "triage", _finding(db, make_target(ready=True)).id)
    month = service.month_spend(db, service.settings_for(db))
    assert (month["cost"], month["unpriced"]) == (0, ["mid"])


# ── the settings screen ──────────────────────────────────────────────────────


def test_the_seats_the_roles_and_the_prices_are_saved(make_user, login, db) -> None:
    admin = login(make_user(Role.ADMIN))
    before = admin.get("/api/ai/settings").json()
    assert [s["seat"] for s in before["seats"]] == ["planning", "run", "reading"]
    assert {p["key"] for p in before["presets"]} == {"one", "balanced", "lowest"}
    assert all(s["own"] == "" for s in before["seats"][1:])

    body = {
        "run_model": "claude-sonnet-5-5",
        "reading_model": "claude-haiku-5-5",
        "roles": {"composer": {"seat": "planning"}, "director": {"effort": "low"}},
        "prices": {"claude-haiku-5-5": {"input": 0.2, "output": 1}},
        "monthly_cost_cap": 25,
    }
    out = admin.put(MODELS_URL, json=body)
    assert out.status_code == 200, out.text
    s = out.json()
    run, reading = s["seats"][1], s["seats"][2]
    assert (run["own"], reading["own"]) == ("claude-sonnet-5-5", "claude-haiku-5-5")
    assert s["bulk_model"] == "claude-haiku-5-5"  # the same seat under its older name
    composer = next(r for r in s["roles"] if r["role"] == "composer")
    assert (composer["seat"], composer["moved"], composer["default_seat"]) == (
        "planning",
        True,
        "run",
    )
    assert next(r for r in s["roles"] if r["role"] == "director")["moved"] is False
    haiku = next(p for p in s["prices"] if p["model"] == "claude-haiku-5-5")
    assert (haiku["input"], haiku["source"], haiku["in_use"]) == (0.2, "saved", True)
    assert s["monthly_cost_cap"] == 25 and s["month"]["cost_cap"] == 25

    row = db.get(AiSettingsRow, 1)
    assert row.roles == {"composer": {"seat": "planning"}}
    eff = service.settings_for(db)
    assert (eff.ai_run_model, eff.ai_reading_model) == ("claude-sonnet-5-5", "claude-haiku-5-5")
    entry = db.query(AuditLog).filter(AuditLog.action == "ai_settings.models").one()
    assert entry.details["run_model"] == {"from": None, "to": "claude-sonnet-5-5"}

    # Left out: as it is. "": the planning seat's model again. {}: the table's.
    s = admin.put(MODELS_URL, json={"run_model": "", "roles": {}}).json()
    assert s["seats"][1]["own"] == "" and s["seats"][2]["own"] == "claude-haiku-5-5"
    assert not any(r["moved"] for r in s["roles"])
    assert s["monthly_cost_cap"] == 25


def test_a_change_that_names_no_role_or_no_price_is_refused(make_user, login, db) -> None:
    admin = login(make_user(Role.ADMIN))
    assert admin.put(MODELS_URL, json={"roles": {"nobody": {"seat": "run"}}}).status_code == 422
    assert admin.put(MODELS_URL, json={"roles": {"composer": {"seat": "x"}}}).status_code == 422
    assert admin.put(MODELS_URL, json={"run_model": "a b"}).status_code == 422
    assert (
        admin.put(MODELS_URL, json={"prices": {"m": {"input": -1, "output": 1}}}).status_code == 422
    )
    assert admin.put(MODELS_URL, json={"monthly_cost_cap": -1}).status_code == 422
    assert db.get(AiSettingsRow, 1) is None
    assert login(make_user(Role.LEAD)).put(MODELS_URL, json={"run_model": "m"}).status_code == 403
