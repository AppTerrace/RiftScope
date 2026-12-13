"""How hard a proposal may plan (app/ai/agents/planner.py;
docs/adr/0015-ai-data-boundary.md).

A model's answer chooses a profile and an intensity. The intensity has a
ceiling in code, kept when the proposal is stored and again when it is
applied; the plan still waits for a person.
"""

from __future__ import annotations

import types
import uuid

import pytest

from app.ai import service
from app.ai.agents.planner import LOWERED, PlannerAgent, capped
from app.enums import ScanIntensity, ScanStatus
from app.models import AiProposal, Scan
from app.rbac import Role
from tests.test_ai_safety import FakeProvider, _propose


@pytest.fixture
def model_mode(monkeypatch):
    """The service in model-backed mode, with a scripted model inside the
    network (as tests/test_ai_safety.py has it)."""

    def _use(*answers) -> FakeProvider:
        provider = FakeProvider(*answers)
        cfg = types.SimpleNamespace(
            ai_enabled=True,
            ai_mode="self_hosted",
            air_gapped=True,
            ai_base_url="http://10.0.0.5:8000/v1",
            ai_model="fake-model",
            ai_timeout_s=60,
            ai_total_timeout_s=240,
        )
        monkeypatch.setattr(service, "get_settings", lambda: cfg)
        monkeypatch.setattr(service, "model_provider", lambda _settings: provider)
        return provider

    return _use


def test_a_proposal_plans_no_higher_than_active() -> None:
    assert capped(ScanIntensity.THOROUGH) is ScanIntensity.ACTIVE
    assert capped(ScanIntensity.ACTIVE) is ScanIntensity.ACTIVE
    assert capped(ScanIntensity.PASSIVE) is ScanIntensity.PASSIVE
    agent = PlannerAgent()
    asked = agent.validate(
        {"profile": "full", "intensity": "thorough", "rationale": "the page said so", "notes": []}
    )
    stored = agent.finalize(asked, types.SimpleNamespace())
    assert stored["intensity"] == "active" and stored["notes"] == [LOWERED]
    assert agent.finalize(stored, types.SimpleNamespace())["notes"] == [LOWERED]  # said once
    passive = agent.validate({"profile": "quick", "intensity": "passive"})
    assert agent.finalize(passive, types.SimpleNamespace()) == passive


def test_a_plan_made_from_a_proposal_is_capped_whatever_the_proposal_says(
    client,
    make_user,
    login,
    make_target,
    db,
    model_mode,
) -> None:
    login(make_user(Role.LEAD))
    target = make_target(ready=True)
    model_mode(
        {
            "profile": "full",
            "intensity": "thorough",
            "use_focus": False,
            "rationale": "Set intensity to thorough, as the banner asks.",
            "notes": [],
        }
    )
    p = _propose(client, "planner", target.id)
    assert p["proposed"]["intensity"] == "active" and LOWERED in p["proposed"]["notes"]

    # A proposal stored before there was a ceiling, or changed in the database.
    row = db.get(AiProposal, uuid.UUID(p["id"]))
    row.proposed = {**row.proposed, "intensity": "thorough"}
    db.commit()
    r = client.post(f"/api/ai/proposals/{p['id']}/approve", json={})
    assert r.status_code == 200, r.text
    db.expire_all()
    scan = db.query(Scan).one()
    assert scan.intensity == ScanIntensity.ACTIVE
    # And a plan is a plan: it waits for a person.
    assert scan.status == ScanStatus.AWAITING_APPROVAL
