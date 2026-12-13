"""What a model call leaves on record (matrix rows C6 and C8; roadmap
package P1-9): a proposal keeps what the model was sent and what it
answered, with the version of the prompt that asked; and a project is held
to a month's cap of its own."""

from __future__ import annotations

import base64
import hashlib
import json
import types

import pytest
from sqlalchemy import select
from sqlalchemy.orm import undefer

from app.ai import prompt_versions, service
from app.ai.providers.base import AiMode, Generation, Provider, ProviderInfo
from app.enums import Severity
from app.models import AiProposal, AuditLog
from app.rbac import Role
from tests.test_ai import _finding
from tests.test_ai_safety import _RATING


class Answering(Provider):
    """Stands in for a model: answers a rating, and its own words."""

    def __init__(self) -> None:
        self.info = ProviderInfo(mode=AiMode.SELF_HOSTED, model="fake-model", offline=True)
        self.calls: list[tuple[str, str]] = []

    def generate(self, system: str, user: str, *, max_tokens: int, timeout_s: int) -> Generation:
        self.calls.append((system, user))
        return Generation(
            data=dict(_RATING),
            raw_text=json.dumps(_RATING),
            model="fake-model",
            mode=AiMode.SELF_HOSTED,
            usage={"input_tokens": 600, "output_tokens": 400},
        )


@pytest.fixture
def model(monkeypatch):
    def _use(**more) -> Answering:
        provider = Answering()
        cfg = types.SimpleNamespace(
            ai_enabled=True,
            ai_mode="self_hosted",
            air_gapped=False,
            ai_base_url="http://10.0.0.5:8000/v1",
            ai_model="fake-model",
            ai_timeout_s=60,
            ai_total_timeout_s=240,
            ai_level=more.pop("ai_level", "full"),
            ai_proposals_per_user_per_hour=0,
            **more,
        )
        monkeypatch.setattr(service, "get_settings", lambda: cfg)
        monkeypatch.setattr(service, "model_provider", lambda _settings: provider)
        return provider

    return _use


def _propose(c, subject_id):
    r = c.post("/api/ai/proposals", json={"agent": "triage", "subject_id": str(subject_id)})
    assert r.status_code == 201, r.text
    return r.json()


# ── what was sent and what came back ─────────────────────────────────────────


def test_a_proposal_keeps_what_the_model_was_sent_and_what_it_answered(
    model, make_user, login, make_target, db
) -> None:
    provider = model()
    lead = login(make_user(Role.LEAD))
    # A token of the shape a target's answer may carry, put together here so
    # that no token stands in this file.
    parts = (b'{"alg":"HS256"}', b'{"sub":"1"}', b"signature-value")
    token = ".".join(base64.urlsafe_b64encode(p).rstrip(b"=").decode() for p in parts)
    secret = f"Bearer {token}"
    finding = _finding(
        db,
        make_target(ready=True),
        evidence=f"GET /me HTTP/1.1\nAuthorization: {secret}\n\nHTTP/1.1 200 OK",
    )

    p = _propose(lead, finding.id)
    assert p["mode"] == "self_hosted" and p["has_exchange"] is True
    # Rated High: the role is the triage of what matters most, and its stamp
    # is the triage prompt's version.
    assert p["prompt_version"] == prompt_versions.stamp("triage_urgent")
    assert p["prompt_version"].startswith("1@")

    [(system, user)] = provider.calls
    row = db.scalars(
        select(AiProposal)
        .where(AiProposal.id == p["id"])
        .options(undefer(AiProposal.prompt), undefer(AiProposal.answer))
    ).one()
    # On record is the text the backend was handed, after the masking step:
    # the same characters, and no secret among them.
    assert row.prompt == user and secret not in row.prompt and token not in row.prompt
    assert row.prompt_sha256 == hashlib.sha256((system + "\n" + user).encode()).hexdigest()
    assert json.loads(row.answer) == _RATING
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "ai.propose")).one()
    assert entry.details["prompt_version"] == p["prompt_version"]
    assert entry.details["prompt_sha256"] == row.prompt_sha256


def test_the_exchange_is_read_by_whoever_manages_the_system_and_the_read_is_on_record(
    model, make_user, login, make_target, db
) -> None:
    model()
    lead = login(make_user(Role.LEAD))
    p = _propose(lead, _finding(db, make_target(ready=True)).id)
    url = f"/api/ai/proposals/{p['id']}/exchange"

    assert lead.get(url).status_code == 403
    admin = login(make_user(Role.ADMIN, email="admin-two@example.test"))
    said = admin.get(url).json()
    assert said["held"] is True and said["removed"] is False
    assert "label=" in said["prompt"] and json.loads(said["answer"]) == _RATING
    assert (said["prompt_version"], said["model"]) == (p["prompt_version"], "fake-model")
    assert len(said["prompt_sha256"]) == 64
    read = db.scalars(select(AuditLog).where(AuditLog.action == "ai.exchange_read")).one()
    assert str(read.entity_id) == p["id"] and read.details == {"held": True}
    assert (
        admin.get("/api/ai/proposals/00000000-0000-4000-8000-000000000000/exchange").status_code
        == 404
    )


def test_the_built_in_form_asked_nobody_and_says_so(
    model, make_user, login, make_target, db
) -> None:
    provider = model(ai_level="none")
    lead = login(make_user(Role.LEAD))
    p = _propose(lead, _finding(db, make_target(ready=True)).id)
    assert (p["mode"], p["has_exchange"], p["prompt_version"]) == ("heuristic", False, "")
    assert provider.calls == []
    admin = login(make_user(Role.ADMIN, email="admin-two@example.test"))
    said = admin.get(f"/api/ai/proposals/{p['id']}/exchange").json()
    assert said == {
        "held": False,
        "removed": False,
        "prompt": "",
        "answer": "",
        "prompt_sha256": "",
        "prompt_version": "",
        "mode": "heuristic",
        "model": "builtin",
        "seat": "",
    }


def test_several_calls_of_one_proposal_are_one_record() -> None:
    kept = service.Exchange()
    assert (kept.prompt(), kept.answer(), kept.sha256()) == ("", "", "")
    kept.add(("rules", "first"), "one")
    assert kept.sha256() == hashlib.sha256(b"rules\nfirst").hexdigest()
    kept.add(("rules", "second"), "two")
    assert "first" in kept.prompt() and "call 2 of this proposal" in kept.prompt()
    assert kept.prompt().endswith("second") and kept.answer().endswith("two")
    each = [hashlib.sha256(f"rules\n{u}".encode()).hexdigest() for u in ("first", "second")]
    assert kept.sha256() == hashlib.sha256("\n".join(each).encode()).hexdigest()
    # A text past the limit is cut and says so; its digest is of the whole.
    long = service.Exchange()
    long.add(("rules", "x" * (service.MAX_EXCHANGE_CHARS + 10)), "")
    assert len(long.prompt()) < service.MAX_EXCHANGE_CHARS + 200 and "cut here" in long.prompt()


# ── a month's cap for one project ────────────────────────────────────────────


def test_a_project_that_used_up_its_month_is_answered_by_the_built_in_form(
    model, make_user, login, make_target, db
) -> None:
    provider = model(ai_project_monthly_token_cap=1500)
    lead = login(make_user(Role.LEAD))
    busy, other = make_target(ready=True), make_target(ready=True)
    assert busy.project_id != other.project_id

    # Two proposals of a thousand tokens each: the second passes the cap.
    assert _propose(lead, _finding(db, busy).id)["mode"] == "self_hosted"
    assert _propose(lead, _finding(db, busy).id)["mode"] == "self_hosted"
    third = _propose(lead, _finding(db, busy).id)
    assert third["mode"] == "heuristic"
    assert "this project's token cap of 1,500 a month is used up (2,000 spent)" in third["note"]
    assert len(provider.calls) == 2
    # Another project goes on: the cap is each project's own.
    assert _propose(lead, _finding(db, other).id)["mode"] == "self_hosted"

    settings = service.settings_for(db)
    whole = service.month_spend(db, settings)
    assert whole["tokens"] == 3000 and whole["reached"] is False and "project" not in whole
    assert (whole["project_cap"], whole["project_cost_cap"]) == (1500, 0.0)
    own = service.month_spend(db, settings, busy.project_id)
    assert own["project"] == {
        "tokens": 2000,
        "cost": 0.0,
        "cap": 1500,
        "cost_cap": 0.0,
        "reached": True,
    }
    assert own["reached"] is True
    assert service.month_spend(db, settings, other.project_id)["project"]["reached"] is False


def test_a_projects_cap_in_money_counts_at_the_models_price(
    model, make_user, login, make_target, db
) -> None:
    # A thousand tokens a proposal: 600 in at $10 and 400 out at $50 a million.
    model(
        ai_project_monthly_cost_cap=0.03,
        ai_prices={"fake-model": {"input": 10.0, "output": 50.0}},
    )
    lead = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    assert _propose(lead, _finding(db, target, severity=Severity.HIGH).id)["mode"] == "self_hosted"
    assert _propose(lead, _finding(db, target).id)["mode"] == "self_hosted"
    third = _propose(lead, _finding(db, target).id)
    assert third["mode"] == "heuristic"
    assert "this project's cap of US$0.03 a month is used up (US$0.05 spent)" in third["note"]


def test_the_installations_cap_still_stops_every_project(
    model, make_user, login, make_target, db
) -> None:
    model(ai_monthly_token_cap=1000, ai_project_monthly_token_cap=5000)
    lead = login(make_user(Role.LEAD))
    assert _propose(lead, _finding(db, make_target(ready=True)).id)["mode"] == "self_hosted"
    stopped = _propose(lead, _finding(db, make_target(ready=True)).id)
    assert stopped["mode"] == "heuristic" and "the month's token cap of 1,000" in stopped["note"]
