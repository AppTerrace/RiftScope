"""The AI level at work: which proposals a model answers, what a month may
spend, how many one account may ask for — and the review's fixes to the layer
(who may decide a proposal, a failed call on record, an air-gapped
installation's model kept inside the network).

The rule itself (which role asks at which level) is tests/test_ai_levels.py.
"""

import types

import pytest
from sqlalchemy import select

from app.ai import service
from app.ai import settings as ai_settings
from app.ai.providers import AiConfigError, ProviderError, current_mode, public_address_of
from app.config import Settings, get_settings
from app.enums import Confidence, Severity
from app.models import AiProposal, AiSettingsRow, AuditLog, Organization
from app.rbac import Role
from tests.test_ai import _finding
from tests.test_ai_safety import _RATING, FakeProvider


@pytest.fixture
def model(monkeypatch):
    """A model is configured, and answers from a script."""

    def _use(*answers, **more) -> FakeProvider:
        provider = FakeProvider(*(answers or (_RATING,)))
        cfg = types.SimpleNamespace(
            ai_enabled=True,
            ai_mode="self_hosted",
            air_gapped=False,
            ai_base_url="http://10.0.0.5:8000/v1",
            ai_model="fake-model",
            ai_timeout_s=60,
            ai_total_timeout_s=240,
            ai_level=more.get("level", "full"),
            ai_bulk_model=more.get("bulk_model"),
            ai_monthly_token_cap=more.get("cap", 0),
            ai_proposals_per_user_per_hour=more.get("per_hour", 0),
        )
        monkeypatch.setattr(service, "get_settings", lambda: cfg)
        monkeypatch.setattr(service, "model_provider", lambda _settings: provider)
        return provider

    return _use


def _propose(c, agent: str, subject_id):
    return c.post("/api/ai/proposals", json={"agent": agent, "subject_id": str(subject_id)})


# ── the level decides who answers ────────────────────────────────────────────


def test_no_default_runs_at_full() -> None:
    # (The test suite itself runs at Full: RS_AI_LEVEL in conftest.)
    assert Settings.model_fields["ai_level"].default == "less"


def test_at_less_a_finding_is_rated_by_the_built_in_rules_and_says_so(
    model, make_user, login, make_target, db
) -> None:
    provider = model(level="less")
    c = login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True))

    r = _propose(c, "triage", finding.id)
    assert r.status_code == 201, r.text
    p = r.json()
    assert (p["mode"], p["model"], p["level"]) == ("heuristic", "builtin", "less")
    assert "AI level is Less" in p["note"] and "planning roles" in p["note"]
    assert provider.calls == []
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "ai.propose")).one()
    assert entry.details["level"] == "less" and "Less" in entry.details["built_in_because"]


def test_the_preview_says_which_of_the_two_would_answer(
    model, make_user, login, make_target, db
) -> None:
    model(level="less")
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    finding = _finding(db, target)

    rated = c.get(f"/api/ai/preview?agent=triage&subject_id={finding.id}").json()
    assert rated["model_called"] is False and "AI level is Less" in rated["note"]
    planned = c.get(f"/api/ai/preview?agent=planner&subject_id={target.id}").json()
    assert planned["model_called"] is True and planned["note"] == ""


def test_at_half_a_model_rates_what_matters_and_the_rules_rate_the_rest(
    model, make_user, login, make_target, db
) -> None:
    provider = model(level="half")
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    high = _finding(db, target, severity=Severity.HIGH, confidence=Confidence.HIGH)
    lead = _finding(db, target, severity=Severity.LOW, confidence=Confidence.MEDIUM)
    sure_and_low = _finding(db, target, severity=Severity.LOW, confidence=Confidence.HIGH)

    assert _propose(c, "triage", high.id).json()["mode"] == "self_hosted"
    assert _propose(c, "triage", lead.id).json()["mode"] == "self_hosted"
    low = _propose(c, "triage", sure_and_low.id).json()
    assert low["mode"] == "heuristic" and "High or Critical" in low["note"]
    assert len(provider.calls) == 2


def test_at_full_every_finding_is_a_models(model, make_user, login, make_target, db) -> None:
    provider = model(level="full")
    c = login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True), severity=Severity.LOW)
    p = _propose(c, "triage", finding.id).json()
    assert (p["mode"], p["level"], p["note"]) == ("self_hosted", "full", "")
    assert len(provider.calls) == 1


def test_with_the_built_in_proposer_there_is_no_level_to_speak_of(
    make_user, login, make_target, db
) -> None:
    c = login(make_user(Role.LEAD))
    p = _propose(c, "triage", _finding(db, make_target(ready=True)).id).json()
    assert (p["mode"], p["level"], p["note"]) == ("heuristic", "", "")


def test_whoever_asks_may_state_a_lower_level_for_one_proposal(
    model, make_user, make_target, db
) -> None:
    """An engagement states its own level (app/engagements.py): never more
    than the project's, and what it says is what the proposal records."""
    provider = model(level="full")
    lead = make_user(Role.LEAD)
    finding = _finding(db, make_target(ready=True))
    capped = service.propose(db, service.AgentKind.TRIAGE, finding.id, lead, level_cap="less")
    assert (capped.mode, capped.level) == ("heuristic", "less") and "Less" in capped.note
    assert provider.calls == []
    # A cap above the level in force changes nothing.
    model(level="less")
    still = service.propose(db, service.AgentKind.TRIAGE, finding.id, lead, level_cap="full")
    assert (still.mode, still.level) == ("heuristic", "less")


# ── a project's own level ────────────────────────────────────────────────────


def test_a_project_may_ask_for_less_than_the_installation_never_more(
    model, make_user, login, make_target, db
) -> None:
    provider = model(level="half")
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    finding = _finding(db, target, severity=Severity.CRITICAL)
    url = f"/api/projects/{target.project_id}/ai-level"

    r = c.put(url, json={"level": "full"})
    assert r.status_code == 422 and "Half" in r.json()["detail"]
    r = c.put(url, json={"level": "none"})
    assert r.status_code == 200 and r.json()["ai_level"] == "none"

    p = _propose(c, "triage", finding.id).json()
    assert (p["mode"], p["level"]) == ("heuristic", "none") and "No AI" in p["note"]
    assert provider.calls == []
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "project.ai_level")).one()
    assert entry.details == {"from": None, "to": "none"}

    # Given back, the project follows the installation again.
    assert c.put(url, json={"level": None}).json()["ai_level"] is None
    assert _propose(c, "triage", finding.id).json()["mode"] == "self_hosted"


def test_a_level_saved_above_a_lowered_installation_reads_as_the_installations(
    model, make_user, make_target, db
) -> None:
    model(level="less")
    target = make_target(ready=True)
    project = target.project
    project.ai_level = "full"  # saved while the installation allowed it
    db.commit()
    assert service.level_for(db, service.settings_for(db), project.id) == "less"


def test_only_who_manages_projects_sets_a_projects_level(make_user, login, make_target) -> None:
    target = make_target(ready=True)
    tester = login(make_user(Role.TESTER))
    r = tester.put(f"/api/projects/{target.project_id}/ai-level", json={"level": "none"})
    assert r.status_code == 403


# ── what a month may spend, and one account an hour ──────────────────────────


def test_a_months_cap_once_reached_leaves_the_rest_to_the_built_in_form(
    model, make_user, login, make_target, db
) -> None:
    provider = model(cap=100)  # one answer takes 120
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)

    first = _propose(c, "triage", _finding(db, target).id).json()
    assert first["mode"] == "self_hosted"
    second = _propose(c, "triage", _finding(db, target).id).json()
    assert second["mode"] == "heuristic" and "token cap of 100" in second["note"]
    assert len(provider.calls) == 1

    month = service.month_spend(db, service.settings_for(db))
    assert (month["proposals"], month["tokens"], month["reached"]) == (1, 120, True)
    assert month["by_role"] == {"reads_findings": 120}


def test_one_account_asks_a_model_only_so_often_in_an_hour(
    model, make_user, login, make_target, db
) -> None:
    provider = model(per_hour=1)
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    assert _propose(c, "triage", _finding(db, target).id).status_code == 201

    r = _propose(c, "triage", _finding(db, target).id)
    assert r.status_code == 429 and "in the last hour" in r.json()["detail"]
    assert len(provider.calls) == 1
    # Another account has its own hour.
    other = login(make_user(Role.LEAD, email="second-lead@example.test"))
    assert _propose(other, "triage", _finding(db, target).id).status_code == 201


def test_a_batch_stops_where_the_hours_limit_is_met(model, make_user, make_target, db) -> None:
    model(per_hour=2)
    lead = make_user(Role.LEAD)
    target = make_target(ready=True)
    for _ in range(4):
        _finding(db, target)
    out = service.propose_batch(db, service.AgentKind.TRIAGE, target.project_id, lead, limit=10)
    assert len(out["created"]) == 2 and "in an hour" in out["stopped"]
    assert out["remaining"] == 2


def test_the_roles_that_read_findings_ask_the_second_model(
    model, monkeypatch, make_user, login, make_target, db
) -> None:
    provider = model()
    asked_with: list[str] = []
    monkeypatch.setattr(
        service,
        "model_provider",
        lambda settings: asked_with.append(settings.ai_model) or provider,
    )
    real = get_settings().model_copy(
        update={
            "ai_mode": "self_hosted",
            "ai_base_url": "http://10.0.0.5:8000/v1",
            "ai_model": "big-model",
            "ai_bulk_model": "small-model",
            "ai_level": "full",
            "air_gapped": False,
        }
    )
    monkeypatch.setattr(service, "get_settings", lambda: real)
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    low = _finding(db, target, severity=Severity.LOW, confidence=Confidence.HIGH)
    assert _propose(c, "triage", low.id).status_code == 201
    assert asked_with == ["small-model"]
    # What matters most is rated by the run seat's model, which is the
    # planning seat's where the run seat is empty (app/ai/routing.py).
    assert _propose(c, "triage", _finding(db, target).id).status_code == 201
    assert asked_with == ["small-model", "big-model"]


# ── the level on the AI settings screen ──────────────────────────────────────

LEVEL_URL = "/api/ai/settings/level"


def test_who_manages_the_system_chooses_the_level(make_user, login, db) -> None:
    admin = login(make_user(Role.ADMIN))
    before = admin.get("/api/ai/settings").json()
    assert (before["level"], before["level_source"]) == ("full", "environment")  # conftest

    r = admin.put(
        LEVEL_URL, json={"level": "half", "bulk_model": "claude-haiku-5-5", "monthly_token_cap": 5}
    )
    assert r.status_code == 200, r.text
    s = r.json()
    assert (s["level"], s["level_source"]) == ("half", "saved")
    assert (s["bulk_model"], s["monthly_token_cap"]) == ("claude-haiku-5-5", 5)
    assert s["month"]["cap"] == 5 and s["month"]["tokens"] == 0
    assert s["status"]["level"] == "half"
    eff = ai_settings.effective(db)
    assert (eff.ai_level, eff.ai_bulk_model, eff.ai_monthly_token_cap) == (
        "half",
        "claude-haiku-5-5",
        5,
    )
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "ai_settings.level")).one()
    assert entry.details["level"] == {"from": None, "to": "half"}

    # Given back: the environment's again, and one model for every role.
    s = admin.put(LEVEL_URL, json={"level": None, "bulk_model": ""}).json()
    assert (s["level"], s["level_source"], s["bulk_model"]) == ("full", "environment", "")
    assert db.get(AiSettingsRow, 1).bulk_model is None


def test_the_level_is_not_for_everyone_to_choose_nor_any_word_a_level(make_user, login) -> None:
    assert login(make_user(Role.LEAD)).put(LEVEL_URL, json={"level": "none"}).status_code == 403
    admin = login(make_user(Role.ADMIN, email="admin-two@example.test"))
    assert admin.put(LEVEL_URL, json={"level": "most"}).status_code == 422
    assert admin.put(LEVEL_URL, json={"level": "less", "bulk_model": "x y"}).status_code == 422
    assert admin.put(LEVEL_URL, json={"level": "less", "monthly_token_cap": -1}).status_code == 422


def test_choosing_the_level_leaves_the_model_and_its_key_as_they_were(
    make_user, login, db, monkeypatch
) -> None:
    monkeypatch.setattr(get_settings(), "ai_mode", "heuristic")
    monkeypatch.setattr(get_settings(), "air_gapped", False)
    admin = login(make_user(Role.ADMIN))
    key = "sk-ant-test-0123456789abcdefWXYZ"
    saved = admin.put(
        "/api/ai/settings", json={"mode": "anthropic", "model": "claude-opus-5-5", "api_key": key}
    )
    assert saved.status_code == 200, saved.text
    s = admin.put(LEVEL_URL, json={"level": "less"}).json()
    assert (s["mode"], s["model"], s["has_saved_key"], s["level"]) == (
        "anthropic",
        "claude-opus-5-5",
        True,
        "less",
    )
    # …and the other way round.
    s = admin.put("/api/ai/settings", json={"mode": "heuristic"}).json()
    assert s["level"] == "less"


# ── the review's fixes ───────────────────────────────────────────────────────


def test_a_proposal_of_another_organization_is_not_there_to_decide(
    make_user, login, make_target, db
) -> None:
    """AI-1: reading a proposal checked whose it was; deciding one did not."""
    lead = login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True))
    before = (finding.severity, finding.status)
    p = _propose(lead, "triage", finding.id).json()

    elsewhere = Organization(name="Another Client", notes="")
    db.add(elsewhere)
    db.commit()
    outsider = login(
        make_user(Role.LEAD, email="lead-elsewhere@example.test", organization_id=elsewhere.id)
    )
    assert outsider.get(f"/api/ai/proposals/{p['id']}").status_code == 404
    assert outsider.post(f"/api/ai/proposals/{p['id']}/approve").status_code == 404
    r = outsider.post(f"/api/ai/proposals/{p['id']}/reject", json={"note": "no"})
    assert r.status_code == 404

    db.expire_all()
    stored = db.get(AiProposal, p["id"])
    assert stored.status == "pending"
    assert (finding.severity, finding.status) == before


def test_a_model_call_that_failed_is_on_record(model, make_user, login, make_target, db) -> None:
    """AI-6: the prompt had been sent; nothing said so."""
    model(ProviderError("the model's server answered 500"))
    c = login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True))

    r = _propose(c, "triage", finding.id)
    assert r.status_code == 502
    assert db.scalars(select(AiProposal)).all() == []
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "ai.propose_failed")).one()
    assert entry.project_id == finding.project_id and str(entry.entity_id) == str(finding.id)
    assert entry.details["agent"] == "triage" and entry.details["mode"] == "self_hosted"
    assert entry.details["error"] == "ProviderError" and "500" in entry.details["says"]
    # What was sent is not what is recorded.
    assert "Hunter2" not in str(entry.details)


def _settings(**kw):
    return types.SimpleNamespace(
        **{
            "ai_enabled": True,
            "ai_mode": "self_hosted",
            "air_gapped": True,
            "ai_base_url": "http://10.0.0.5:8000/v1",
            "ai_model": "m",
            "ai_api_key": None,
            **kw,
        }
    )


def test_an_air_gapped_installation_asks_no_model_outside_its_network() -> None:
    """AI-4: "self-hosted" said where the model was configured, not where it was."""
    assert current_mode(_settings()) == "self_hosted"
    assert current_mode(_settings(ai_base_url="http://localhost:11434/v1")) == "self_hosted"
    with pytest.raises(AiConfigError, match="outside the network"):
        current_mode(_settings(ai_base_url="https://8.8.8.8/v1"))
    # Not air-gapped, that is the operator's own choice.
    assert current_mode(_settings(ai_base_url="https://8.8.8.8/v1", air_gapped=False))


def test_a_name_is_judged_by_where_it_leads() -> None:
    def public(host, port):
        return [(2, 1, 6, "", ("93.184.216.34", 0))]

    def private(host, port):
        return [(2, 1, 6, "", ("10.1.2.3", 0))]

    def nowhere(host, port):
        raise OSError("no such host")

    assert "93.184.216.34" in public_address_of("https://llm-a.example/v1", resolve=public)
    assert public_address_of("http://llm-b.internal:8000/v1", resolve=private) == ""
    assert public_address_of("http://llm-c.internal/v1", resolve=nowhere) == ""
    assert public_address_of("not a url", resolve=nowhere) == ""
