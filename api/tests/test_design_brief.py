"""The design brief: from the approved rules of a target's design, what to go
after. It names rules, families, oracles and accounts from lists it was
given, and nothing else of what it says is used."""

from __future__ import annotations

import types

import pytest

from app.ai import service
from app.ai.agents import brief as design_brief
from app.ai.providers.base import AiMode, Generation, Provider, ProviderInfo
from app.ai.types import AgentKind
from app.design import rules as design_rules
from app.models import AiProposal
from app.rbac import Role
from tests.test_design_rules import _item


class Planner(Provider):
    takes_effort = True

    def __init__(self, answer: dict) -> None:
        self.info = ProviderInfo(mode=AiMode.SELF_HOSTED, model="big", offline=True)
        self.answer = answer
        self.calls: list[types.SimpleNamespace] = []

    def generate(self, system, user, *, max_tokens, timeout_s, effort=""):
        self.calls.append(types.SimpleNamespace(system=system, user=user, effort=effort))
        return Generation(
            data=self.answer,
            raw_text="",
            model="big",
            mode=AiMode.SELF_HOSTED,
            usage={"input_tokens": 3000, "output_tokens": 600},
        )


def _rules(db, target) -> None:
    _item(db, target, 1, "role", "Desk staff", role="Desk staff",
          links={"account": "primary", "account_confirmed": True})  # fmt: skip
    _item(db, target, 2, "permission", "Only desk staff open the daily report.",
          role="Desk staff", rule="only", method="GET", path="/desk/report")  # fmt: skip
    _item(db, target, 3, "ownership", "A customer sees only their own parcels.",
          role="Customer", rule="own", method="GET", path="/parcels/{id}")  # fmt: skip
    _item(db, target, 4, "input_rule", "The declared value is 0 or more.",
          field="declared_value", rule="min", value="0", method="POST",
          path="/parcels")  # fmt: skip
    _item(db, target, 5, "input_rule", "An account's tier is set by the desk.", field="tier",
          rule="set_only_by", value="Desk staff", method="POST", path="/register")  # fmt: skip
    _item(db, target, 6, "flow", "A parcel is paid before it is handed over.", rule="before")
    _item(db, target, 7, "limit", "A coupon is used once.", rule="once", method="POST",
          path="/coupon")  # fmt: skip
    db.commit()


def _propose(c, target):
    return c.post("/api/ai/proposals", json={"agent": "design_brief", "subject_id": str(target.id)})


def test_without_a_model_each_rule_gets_what_a_tester_would_try_first(
    make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    c = login(make_user(Role.LEAD))
    assert _propose(c, target).status_code in (400, 404, 409, 422)  # no rule to plan from
    _rules(db, target)
    out = _propose(c, target)
    assert out.status_code == 201, out.text
    body = out.json()
    assert body["mode"] == "heuristic" and body["title"].startswith("Design brief — 5 hypotheses")
    by_rule = {h["rule"]: h for h in body["proposed"]["hypotheses"]}
    assert by_rule[2]["family"] == "access_matrix" and by_rule[2]["oracle"] == "served_to_another"
    assert (by_rule[2]["both_keys"], by_rule[2]["path"]) == (False, "/desk/report")
    # An account the target does not have is not named, whatever a rule says.
    assert by_rule[2]["account"] == ""
    assert by_rule[4]["family"] == "api_input_validation" and by_rule[4]["both_keys"] is True
    assert by_rule[5]["family"] == "api_access_control" and "tier" in by_rule[5]["attack"]
    assert by_rule[7]["priority"] == 3
    # What comes first is what matters most.
    assert [h["priority"] for h in body["proposed"]["hypotheses"]] == [1, 1, 1, 2, 3]
    assert body["proposed"]["left_for_person"] == [
        "Rule 6: A parcel is paid before it is handed over."
    ]
    # Nothing is the target's brief before a person approves one.
    assert c.get(f"/api/targets/{target.id}/design/brief").json() == {}
    approved = c.post(f"/api/ai/proposals/{body['id']}/approve", json={})
    assert approved.status_code == 200, approved.text
    current = c.get(f"/api/targets/{target.id}/design/brief").json()
    assert len(current["hypotheses"]) == 5 and current["proposal_id"] == body["id"]

    # A run is handed each rule with what the brief says to try for it.
    handed = {r["number"]: r for r in design_rules.for_run(db, target.id)}
    assert handed[2]["oracle"] == "served_to_another" and "leaves out" in handed[2]["attack"]
    assert "attack" not in handed[6]
    lines = design_rules.said_at(list(handed.values()), "https://t.example/parcels/17", "id")
    assert lines and lines[0].startswith(
        "the application's design says (rule 3): A customer sees only their own parcels."
    )
    assert "to try:" in lines[0] and "(oracle: served_to_another)" in lines[0]
    # By a field's name too, wherever the field is sent.
    assert design_rules.said_at(list(handed.values()), "/elsewhere", "declaredValue")
    assert design_rules.said_at(list(handed.values()), "/elsewhere", "q") == []


def test_a_models_brief_is_held_to_the_lists_it_was_given(
    monkeypatch, make_user, login, make_target, db
) -> None:
    answer = {
        "hypotheses": [
            {"rule": 3, "attack": "Read a parcel of one customer as another.", "family":
             "access_matrix", "oracle": "served_to_another", "function": 0, "account": "nobody",
             "both_keys": False, "priority": 1, "why": "Object numbers in the address."},
            # A rule that was not shown, a family there is none of, no attack.
            {"rule": 99, "attack": "x", "family": "access_matrix"},
            {"rule": 2, "attack": "x", "family": "port_knocking"},
            {"rule": 2, "attack": "", "family": "access_matrix"},
            # Lists it was not given are ignored, not obeyed.
            {"rule": 4, "attack": "Send a negative value.", "family": "api_input_validation",
             "oracle": "root_shell", "function": 7, "account": "admin@elsewhere",
             "both_keys": False, "priority": 9, "why": "w",
             "also_test": "https://other.example/"},
            "not a hypothesis",
        ],
        "left_for_person": ["Rule 6 is a business process.", 5],
        "rationale": "Access first.",
    }  # fmt: skip
    provider = Planner(answer)
    cfg = types.SimpleNamespace(
        ai_enabled=True, ai_mode="self_hosted", air_gapped=False,
        ai_base_url="http://10.0.0.5:8000/v1", ai_api_key=None, ai_model="big",
        ai_run_model="mid", ai_reading_model="small", ai_bulk_model=None,
        ai_reading_base_url=None, ai_reading_api_key=None, ai_roles={}, ai_prices={},
        ai_timeout_s=60, ai_planning_timeout_s=150, ai_total_timeout_s=240, ai_level="less",
        ai_redact_pii=True, ai_monthly_token_cap=0, ai_monthly_cost_cap=0.0,
        ai_proposals_per_user_per_hour=0,
    )  # fmt: skip
    monkeypatch.setattr(service, "get_settings", lambda: cfg)
    monkeypatch.setattr(service, "model_provider", lambda _settings: provider)
    target = make_target(ready=True)
    c = login(make_user(Role.LEAD))
    _rules(db, target)
    out = _propose(c, target)
    assert out.status_code == 201, out.text
    body = out.json()
    # A planning role: asked at the Less level, of the planning seat, to think.
    assert (body["mode"], body["seat"], body["model"]) == ("self_hosted", "planning", "big")
    assert provider.calls[0].effort == "high"
    kept = body["proposed"]["hypotheses"]
    assert [h["rule"] for h in kept] == [3, 4] and body["proposed"]["dropped"] == 4
    assert kept[0]["account"] == "nobody" and kept[0]["path"] == "/parcels/{id}"
    value = kept[1]
    assert (value["oracle"], value["account"], value["priority"]) == ("", "", 2)
    assert value["both_keys"] is True  # its function writes, whatever the model said
    assert "also_test" not in value and "other.example" not in str(body["proposed"])
    assert body["proposed"]["left_for_person"] == ["Rule 6 is a business process."]
    # The rules are shown as data, fenced; the document itself is not there.
    call = provider.calls[0]
    nonce = call.system.split("<<<DATA:")[1].split(">>>")[0]
    assert f"<<<DATA:{nonce} label=approved rules of the design>>>" in call.user
    assert "ONLY from the list of families" in call.system
    proposal = db.get(AiProposal, body["id"])
    assert proposal.agent == AgentKind.DESIGN_BRIEF and proposal.subject_id == target.id


def test_a_brief_written_from_other_rules_is_not_approved(
    make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    c = login(make_user(Role.LEAD))
    _rules(db, target)
    body = _propose(c, target).json()
    _item(db, target, 8, "permission", "Only couriers see the route.", role="Courier",
          rule="only", method="GET", path="/route")  # fmt: skip
    db.commit()
    stale = c.post(f"/api/ai/proposals/{body['id']}/approve", json={})
    assert stale.status_code == 409, stale.text
    assert design_brief.current(db, target.id) is None


def test_the_built_in_form_leaves_a_rule_that_held_alone() -> None:
    held = design_rules.Rule(
        id="", number=1, kind="permission", rule="only", statement="s", quote="", section="",
        page=0, functions=[{"method": "POST", "path": "/x", "function_id": ""}],
    )  # fmt: skip
    made = design_brief._by_rule(held)
    assert made is not None and made["both_keys"] is True
    assert made["family"] == "api_access_control"
    flow = design_rules.Rule(
        id="", number=2, kind="flow", rule="before", statement="s", quote="", section="", page=0
    )
    assert design_brief._by_rule(flow) is None
    with pytest.raises(KeyError):
        _ = {"access_matrix": 1}["port_knocking"]
