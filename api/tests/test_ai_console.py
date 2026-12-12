"""The AI agents page's working surface: what the layer did (stats), what it would
send (preview), a whole project at once (batch) and the record of who decided
what (oversight).

None of it loosens the rule the rest of the AI tests hold: a proposal changes
nothing until a person approves it, one proposal at a time.
"""

import re
import types
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.ai import service
from app.ai.agents import REGISTRY
from app.ai.providers.base import ModelTimeout
from app.ai.types import AgentKind
from app.enums import FindingStatus, Severity
from app.models import AiProposal, AuditLog, Finding, Project
from app.rbac import Role
from tests.test_ai import _EVIDENCE, _finding
from tests.test_ai_safety import _RATING, FakeProvider


@pytest.fixture
def model_mode(monkeypatch):
    """Model-backed mode with a scripted provider (as in test_ai_safety)."""

    def _use(*answers, **settings) -> FakeProvider:
        provider = FakeProvider(*answers)
        cfg = types.SimpleNamespace(
            ai_enabled=True,
            ai_mode="self_hosted",
            air_gapped=True,
            ai_base_url="http://llm.internal:8000/v1",
            ai_model="fake-model",
            ai_timeout_s=60,
            ai_total_timeout_s=settings.get("ai_total_timeout_s", 240),
            ai_minutes_saved={},
        )
        monkeypatch.setattr(service, "get_settings", lambda: cfg)
        monkeypatch.setattr(service, "model_provider", lambda _settings: provider)
        return provider

    return _use


def _propose(client, agent: str, subject_id) -> dict:
    r = client.post("/api/ai/proposals", json={"agent": agent, "subject_id": str(subject_id)})
    assert r.status_code == 201, r.text
    return r.json()


def _batch(client, agent: str, project_id, **body):
    return client.post(
        "/api/ai/batch", json={"agent": agent, "project_id": str(project_id), **body}
    )


def _eligible(client, agent: str, project_id) -> int:
    r = client.get(f"/api/ai/batch?agent={agent}&project_id={project_id}")
    assert r.status_code == 200, r.text
    return r.json()["eligible"]


def _proposals(db) -> int:
    return db.scalar(select(func.count()).select_from(AiProposal))


# ── agents ───────────────────────────────────────────────────────────────────


def test_agents_say_what_they_can_batch_and_what_they_are_taken_to_save(
    client, make_user, login
) -> None:
    c = login(make_user(Role.TESTER))
    agents = {a["kind"]: a for a in c.get("/api/ai/agents").json()}
    assert agents["triage"]["batchable"] is True and agents["remediation"]["batchable"] is True
    assert agents["reporter"]["batchable"] is False and agents["planner"]["batchable"] is False
    assert all(a["minutes_saved"] > 0 for a in agents.values())


def test_an_installation_sets_its_own_minutes() -> None:
    triage = REGISTRY[AgentKind.TRIAGE]
    own = types.SimpleNamespace(ai_minutes_saved={"triage": 3, "reporter": -5, "spec": "lots"})
    assert service.minutes_for(triage, own) == 3
    # A figure that is not a count of minutes is not used.
    assert service.minutes_for(REGISTRY[AgentKind.REPORTER], own) == (
        REGISTRY[AgentKind.REPORTER].minutes_saved
    )
    assert (
        service.minutes_for(REGISTRY[AgentKind.SPEC], own) == REGISTRY[AgentKind.SPEC].minutes_saved
    )


# ── stats ────────────────────────────────────────────────────────────────────


def test_stats_count_what_people_decided(client, make_user, login, make_target, db) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    accepted = _propose(c, "triage", _finding(db, target).id)
    rejected = _propose(c, "triage", _finding(db, target).id)
    _propose(c, "remediation", _finding(db, target).id)  # left waiting
    assert c.post(f"/api/ai/proposals/{accepted['id']}/approve").status_code == 200
    assert (
        c.post(f"/api/ai/proposals/{rejected['id']}/reject", json={"note": "too high"}).status_code
        == 200
    )

    s = c.get("/api/ai/stats").json()
    assert s["days"] == 30
    assert (s["proposed"], s["accepted"], s["rejected"], s["pending"]) == (3, 1, 1, 1)
    assert s["acceptance_rate"] == 0.5
    assert s["median_decision_minutes"] is not None and s["median_decision_minutes"] >= 0
    # The evidence held a JWT, a cookie, a password and an address.
    assert s["masked"] >= 4
    # The built-in proposer answered: nothing left the installation.
    assert (s["kept_local"], s["sent_hosted"]) == (3, 0)
    assert (s["input_tokens"], s["output_tokens"]) == (0, 0)

    agents = {a["kind"]: a for a in s["agents"]}
    assert set(agents) == {k.value for k in AgentKind}
    triage = agents["triage"]
    assert (triage["proposed"], triage["accepted"], triage["rejected"]) == (2, 1, 1)
    assert triage["acceptance_rate"] == 0.5
    # The estimate is the accepted proposals times the minutes shown beside it:
    # the proposal still waiting and the rejected one save nothing.
    assert (
        triage["minutes_saved"]
        == triage["minutes_each"]
        == REGISTRY[AgentKind.TRIAGE].minutes_saved
    )
    assert agents["remediation"]["pending"] == 1 and agents["remediation"]["minutes_saved"] == 0
    assert agents["remediation"]["acceptance_rate"] is None  # nothing decided yet
    assert s["minutes_saved"] == triage["minutes_saved"]


def test_stats_look_back_only_as_far_as_asked(client, make_user, login, make_target, db) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    old = _propose(c, "triage", _finding(db, target).id)
    _propose(c, "triage", _finding(db, target).id)
    db.get(AiProposal, uuid.UUID(old["id"])).created_at = datetime.now(UTC) - timedelta(days=40)
    db.commit()

    assert c.get("/api/ai/stats?days=30").json()["proposed"] == 1
    assert c.get("/api/ai/stats?days=60").json()["proposed"] == 2
    assert c.get("/api/ai/stats?days=0").status_code == 422
    assert c.get("/api/ai/stats?days=5000").status_code == 422


def test_stats_before_anything_was_proposed(client, make_user, login) -> None:
    s = login(make_user(Role.TESTER)).get("/api/ai/stats").json()
    assert s["proposed"] == 0 and s["minutes_saved"] == 0
    assert s["acceptance_rate"] is None and s["median_decision_minutes"] is None


def test_stats_count_tokens_and_hosted_answers(
    client, make_user, login, make_target, db, model_mode
) -> None:
    c = login(make_user(Role.LEAD))
    model_mode(_RATING)
    p = _propose(c, "triage", _finding(db, make_target(ready=True)).id)
    s = c.get("/api/ai/stats").json()
    assert (s["input_tokens"], s["output_tokens"]) == (100, 20)
    assert (s["kept_local"], s["sent_hosted"]) == (1, 0)  # a self-hosted model is local
    # (The hosted mode's older name, as a proposal stored before the rename
    # says it: it counts as hosted all the same.)
    db.get(AiProposal, uuid.UUID(p["id"])).mode = "anthropic"
    db.commit()
    s = c.get("/api/ai/stats").json()
    assert (s["kept_local"], s["sent_hosted"]) == (0, 1)


def test_a_client_viewer_reads_none_of_it(client, make_user, login, org) -> None:
    c = login(make_user(Role.CLIENT_VIEWER, organization_id=org.id))
    pid, fid = uuid.uuid4(), uuid.uuid4()
    assert c.get("/api/ai/stats").status_code == 403
    assert c.get("/api/ai/oversight").status_code == 403
    assert c.get(f"/api/ai/preview?agent=triage&subject_id={fid}").status_code == 403
    assert c.get(f"/api/ai/batch?agent=triage&project_id={pid}").status_code == 403
    assert _batch(c, "triage", pid).status_code == 403


# ── preview ──────────────────────────────────────────────────────────────────


def test_preview_shows_the_redacted_prompt_and_changes_nothing(
    client, make_user, login, make_target, db
) -> None:
    c = login(make_user(Role.TESTER))
    finding = _finding(db, make_target(ready=True))
    audited = db.scalar(select(func.count()).select_from(AuditLog))

    r = c.get(f"/api/ai/preview?agent=triage&subject_id={finding.id}")
    assert r.status_code == 200, r.text
    p = r.json()
    # The built-in proposer: no model is called and nothing leaves.
    assert p["mode"] == "heuristic"
    assert p["model_called"] is False and p["leaves_installation"] is False
    assert p["calls"] == 1
    # The finding is there, its secrets are not.
    assert "SQL injection in the login form" in p["user"]
    assert "SQL syntax error" in p["user"]
    for secret in ("eyJhbGci", "Hunter2Hunter2", "deadbeefcafebabe", "admin@acme.example"):
        assert secret not in p["user"] and secret not in p["system"]
    assert "[REDACTED:" in p["user"]
    assert p["redaction"].get("jwt", 0) >= 1 and p["redaction"].get("email", 0) >= 1
    # Fenced as data, under the instruction that says data is never obeyed.
    nonce = re.search(r"<<<DATA:([0-9a-f]+) ", p["user"]).group(1)
    assert nonce in p["system"] and "UNTRUSTED DATA" in p["system"]

    assert _proposals(db) == 0
    assert db.scalar(select(func.count()).select_from(AuditLog)) == audited


def test_preview_is_what_the_model_is_then_sent(
    client, make_user, login, make_target, db, model_mode
) -> None:
    c = login(make_user(Role.LEAD))
    provider = model_mode(_RATING)
    finding = _finding(db, make_target(ready=True))

    p = c.get(f"/api/ai/preview?agent=triage&subject_id={finding.id}").json()
    assert p["mode"] == "self_hosted" and p["model_called"] is True
    assert p["leaves_installation"] is False
    assert provider.calls == []  # looking is not asking

    proposal = _propose(c, "triage", finding.id)
    sent = provider.calls[0]

    def without_nonce(user: str, text: str) -> str:
        # The fence's delimiter is new on every call; all else is the same.
        return text.replace(re.search(r"<<<DATA:([0-9a-f]+) ", user).group(1), "NONCE")

    assert without_nonce(p["user"], p["user"]) == without_nonce(sent.user, sent.user)
    assert without_nonce(p["user"], p["system"]) == without_nonce(sent.user, sent.system)
    assert p["redaction"] == proposal["redaction"]


def test_preview_refuses_what_a_proposal_would(
    client, make_user, login, make_target, db, monkeypatch
) -> None:
    c = login(make_user(Role.TESTER))
    r = c.get(f"/api/ai/preview?agent=triage&subject_id={uuid.uuid4()}")
    assert r.status_code == 422 and "not found" in r.json()["detail"]
    no_cwe = _finding(db, make_target(ready=True), cwe="")
    assert c.get(f"/api/ai/preview?agent=remediation&subject_id={no_cwe.id}").status_code == 422

    off = types.SimpleNamespace(ai_enabled=False, ai_mode="heuristic", air_gapped=False)
    monkeypatch.setattr(service, "get_settings", lambda: off)
    assert c.get(f"/api/ai/preview?agent=triage&subject_id={no_cwe.id}").status_code == 403


# ── batch ────────────────────────────────────────────────────────────────────


def test_batch_proposes_for_the_most_urgent_first_and_approves_nothing(
    client, make_user, login, make_target, db
) -> None:
    c = login(make_user(Role.TESTER))
    target = make_target(ready=True)
    low = _finding(db, target, severity=Severity.LOW)
    critical = _finding(db, target, severity=Severity.CRITICAL)
    high = _finding(db, target, severity=Severity.HIGH)
    confirmed = _finding(db, target, severity=Severity.CRITICAL)
    confirmed.severity_confirmed = True
    closed = _finding(db, target, severity=Severity.CRITICAL)
    closed.status = FindingStatus.CLOSED
    db.commit()

    assert _eligible(c, "triage", target.project_id) == 3
    r = _batch(c, "triage", target.project_id, limit=2)
    assert r.status_code == 201, r.text
    out = r.json()
    assert [p["subject_id"] for p in out["created"]] == [str(critical.id), str(high.id)]
    assert all(p["status"] == "pending" for p in out["created"])
    assert (out["eligible"], out["remaining"], out["failed"], out["stopped"]) == (3, 1, [], "")

    # A finding with a proposal waiting is not proposed for twice.
    assert _eligible(c, "triage", target.project_id) == 1
    out = _batch(c, "triage", target.project_id).json()
    assert [p["subject_id"] for p in out["created"]] == [str(low.id)]
    assert out["remaining"] == 0
    assert _batch(c, "triage", target.project_id).json()["created"] == []

    # Nothing was decided for anyone: every finding is as it was.
    db.expire_all()
    for f in (low, critical, high):
        assert db.get(Finding, f.id).severity_confirmed is False
    assert _proposals(db) == 3
    # Each proposal is in the audit log like one asked for by hand.
    proposed = db.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.action == "ai.propose")
    )
    assert proposed == 3


def test_a_rejected_finding_can_be_proposed_for_again(
    client, make_user, login, make_target, db
) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    _finding(db, target)
    first = _batch(c, "triage", target.project_id).json()["created"][0]
    assert c.post(f"/api/ai/proposals/{first['id']}/reject", json={"note": ""}).status_code == 200
    assert _eligible(c, "triage", target.project_id) == 1


def test_remediation_batch_takes_findings_that_still_need_a_fix(
    client, make_user, login, make_target, db
) -> None:
    c = login(make_user(Role.TESTER))
    target = make_target(ready=True)
    needs = _finding(db, target)
    _finding(db, target, cwe="")  # no weakness to ground on
    noted = _finding(db, target)
    noted.fix_note = "Parameterise the query."
    db.commit()

    out = _batch(c, "remediation", target.project_id).json()
    assert [p["subject_id"] for p in out["created"]] == [str(needs.id)]
    assert out["eligible"] == 1 and out["remaining"] == 0


def test_batch_is_refused_where_it_does_not_apply(
    client, make_user, login, make_target, db, monkeypatch
) -> None:
    c = login(make_user(Role.TESTER))
    target = make_target(ready=True)
    _finding(db, target)
    r = _batch(c, "reporter", target.project_id)
    assert r.status_code == 422 and "one subject at a time" in r.json()["detail"]
    assert c.get(f"/api/ai/batch?agent=planner&project_id={target.project_id}").status_code == 422
    assert _batch(c, "triage", uuid.uuid4()).status_code == 404  # no such project
    assert _batch(c, "triage", target.project_id, limit=51).status_code == 422
    assert _batch(c, "triage", target.project_id, limit=0).status_code == 422
    assert db.get(Project, target.project_id) is not None and _proposals(db) == 0

    off = types.SimpleNamespace(ai_enabled=False, ai_mode="heuristic", air_gapped=False)
    monkeypatch.setattr(service, "get_settings", lambda: off)
    assert _batch(c, "triage", target.project_id).status_code == 403
    assert _proposals(db) == 0


def test_batch_skips_an_unusable_answer_and_goes_on(
    client, make_user, login, make_target, db, model_mode
) -> None:
    c = login(make_user(Role.TESTER))
    target = make_target(ready=True)
    first = _finding(db, target, severity=Severity.CRITICAL)
    for _ in range(2):
        _finding(db, target, severity=Severity.LOW)
    model_mode({"severity": "catastrophic"}, _RATING)

    out = _batch(c, "triage", target.project_id).json()
    assert len(out["created"]) == 2 and out["stopped"] == ""
    assert [f["subject_id"] for f in out["failed"]] == [str(first.id)]
    assert "proposal format" in out["failed"][0]["error"]
    assert out["remaining"] == 1  # the one that failed can be asked for again


def test_batch_ends_when_the_model_stops_answering(
    client, make_user, login, make_target, db, model_mode
) -> None:
    c = login(make_user(Role.TESTER))
    target = make_target(ready=True)
    for _ in range(4):
        _finding(db, target)
    provider = model_mode(_RATING, ModelTimeout("the model did not answer in 60s"))

    out = _batch(c, "triage", target.project_id).json()
    assert len(out["created"]) == 1 and len(out["failed"]) == 1
    assert out["stopped"] == "the model stopped answering"
    assert out["remaining"] == 3
    assert len(provider.calls) == 2  # the other two findings were not sent
    assert _proposals(db) == 1


def test_batch_shares_one_time_budget(
    client, make_user, login, make_target, db, model_mode
) -> None:
    c = login(make_user(Role.TESTER))
    target = make_target(ready=True)
    _finding(db, target)
    provider = model_mode(_RATING, ai_total_timeout_s=3)  # less than one call is worth starting
    out = _batch(c, "triage", target.project_id).json()
    assert out["created"] == [] and "time budget" in out["stopped"]
    assert out["remaining"] == 1 and provider.calls == []


# ── oversight ────────────────────────────────────────────────────────────────


def test_oversight_records_who_asked_and_who_decided(
    client, make_user, login, make_target, db
) -> None:
    tester = make_user(Role.TESTER)
    lead = make_user(Role.LEAD)
    target = make_target(ready=True)
    c = login(tester)
    applied = _propose(c, "triage", _finding(db, target).id)
    declined = _propose(c, "triage", _finding(db, target, evidence="plain 500 page").id)
    waiting = _propose(c, "remediation", _finding(db, target).id)
    # Who reads the audit log reads this; a tester does not.
    assert c.get("/api/ai/oversight").status_code == 403

    c = login(lead)
    assert c.post(f"/api/ai/proposals/{applied['id']}/approve").status_code == 200
    note = "=cmd rated without the response body"
    assert (
        c.post(f"/api/ai/proposals/{declined['id']}/reject", json={"note": note}).status_code == 200
    )

    rows = {r["id"]: r for r in c.get("/api/ai/oversight").json()}
    assert set(rows) == {applied["id"], declined["id"], waiting["id"]}

    a = rows[applied["id"]]
    assert a["status"] == "applied" and a["applied_as"] == "rating_confirmed"
    assert a["requested_by"] == tester.name and a["decided_by"] == lead.name
    assert a["decided_at"] is not None and a["minutes_to_decision"] >= 0
    assert a["project"] == db.get(Project, target.project_id).name
    assert (a["mode"], a["model"], a["left_installation"]) == ("heuristic", "builtin", False)
    assert a["masked"] >= 4 and "jwt: " in a["masked_kinds"] and "email: " in a["masked_kinds"]
    # What was masked is counted by kind; the values are nowhere in the record.
    for secret in ("eyJhbGci", "Hunter2Hunter2", "deadbeefcafebabe", "admin@acme.example"):
        assert secret in _EVIDENCE and secret not in str(a)

    d = rows[declined["id"]]
    assert d["status"] == "rejected" and d["decision_note"] == note
    assert d["decided_by"] == lead.name and d["masked"] == 0 and d["masked_kinds"] == ""

    w = rows[waiting["id"]]
    assert w["status"] == "pending" and w["decided_by"] == "" and w["decided_at"] is None
    assert w["minutes_to_decision"] is None


def test_oversight_looks_back_as_far_as_asked(client, make_user, login, make_target, db) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    old = _propose(c, "triage", _finding(db, target).id)
    new = _propose(c, "triage", _finding(db, target).id)
    db.get(AiProposal, uuid.UUID(old["id"])).created_at = datetime.now(UTC) - timedelta(days=100)
    db.commit()
    assert [r["id"] for r in c.get("/api/ai/oversight").json()] == [new["id"]]  # 90 days
    assert [r["id"] for r in c.get("/api/ai/oversight?days=365").json()] == [new["id"], old["id"]]
