"""Ask: when a question may be answered, and what is kept of it (app/ai/ask).

- The rules of decision 5: which model, at which AI level, under which
  licence, inside the month's cap — and nothing answered where they say no,
  with the setting that would change it.
- What a design document says stays in, unless the project lets it out.
- A conversation is its owner's, and goes with its project.
- Each question is a row of the oversight record and a line of the audit
  log, without its words.
- The preview shows what would be sent, sends nothing and stores nothing.

The loop itself, its scope and the citation check are tests/test_ask.py.
"""

from __future__ import annotations

import json

import pytest
from sqlalchemy import func, select

from app.ai import service
from app.ai.ask import front, loop, prompt
from app.ai.ask import service as ask_service
from app.design.catalog import FROM_DESIGN
from app.enums import CatalogFunctionStatus, DataSensitivity, Severity, SpecFormat
from app.models import (
    AiConversation,
    AiMessage,
    AuditLog,
    CatalogFunction,
    DesignItem,
    Project,
    SpecDocument,
)
from app.rbac import Role
from tests import agent_seed
from tests.ask_model import answer, ask, install, results, wants

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
# A model at an address outside the installation's network.
OUTSIDE = {"ai_base_url": "http://8.8.8.8/v1"}


@pytest.fixture
def world(db, make_user, make_target):
    return agent_seed.world(db, make_user, make_target)


def _status(c, project_id) -> dict:
    r = c.get(f"/api/ai/ask/status?project_id={project_id}")
    assert r.status_code == 200, r.text
    return r.json()


def _count(db, model) -> int:
    db.expire_all()
    return int(db.scalar(select(func.count()).select_from(model)) or 0)


def _asked(db) -> list[AuditLog]:
    db.expire_all()
    return list(db.scalars(select(AuditLog).where(AuditLog.action == "ai.ask")))


# ── who answers, and when nobody does ────────────────────────────────────────


@pytest.mark.parametrize(
    ("config", "state", "says", "setting", "code"),
    [
        ({"ai_enabled": False}, "disabled", "switched off", "RS_AI_ENABLED", 403),
        (
            {"ai_mode": "heuristic"},
            "no_model",
            "the built-in proposer answers no questions",
            "Admin → AI settings: choose a hosted or a self-hosted model",
            409,
        ),
        ({"ai_level": "none"}, "level", "the AI level is No AI", "Half or Full", 409),
        ({"ai_level": "less"}, "level", "the AI level is Less", "Half or Full", 409),
        (
            {"ai_mode": "anthropic", "ai_api_key": "k", "air_gapped": True},
            "misconfigured",
            "not allowed on an air-gapped deployment",
            "Admin → AI settings",
            409,
        ),
        (
            {**OUTSIDE, "air_gapped": True},
            "misconfigured",
            "outside the network",
            "Admin → AI settings",
            409,
        ),
    ],
)
def test_where_no_model_may_answer_nothing_does_and_the_setting_is_named(
    monkeypatch, world, login, db, config, state, says, setting, code
) -> None:
    model = install(monkeypatch, "An answer.", **config)
    c = login(world.lead)
    status = _status(c, world.project_id)
    assert status["state"] == state and says in status["says"] and setting in status["setting"]

    r = ask(c, world.project_id)
    assert r.status_code == code, r.text
    detail = r.json()["detail"]
    assert (detail["code"], detail["state"]) == ("ask_unavailable", state)
    assert says in detail["message"] and setting in detail["setting"]
    # No model was asked, and nothing is kept of a question nobody took.
    assert model.turns == 0
    assert _count(db, AiConversation) == 0 and _asked(db) == []


@pytest.mark.parametrize("level", ["half", "full"])
def test_a_model_answers_at_half_and_at_full(monkeypatch, world, login, level) -> None:
    install(monkeypatch, "An answer.", ai_level=level)
    c = login(world.lead)
    assert _status(c, world.project_id)["state"] == "ready"
    assert answer(ask(c, world.project_id))["status"] == "answered"


def test_a_project_below_half_is_not_answered_for(monkeypatch, world, login, db) -> None:
    model = install(monkeypatch, "An answer.")
    db.get(Project, world.project_id).ai_level = "less"
    db.commit()
    c = login(world.lead)
    status = _status(c, world.project_id)
    assert status["state"] == "project_level" and status["level"] == "less"
    assert "this project" in status["says"] and "project's AI level" in status["setting"]
    r = ask(c, world.project_id)
    assert r.status_code == 409 and r.json()["detail"]["state"] == "project_level"
    assert model.turns == 0


def test_without_the_licence_no_model_answers(monkeypatch, world, login, db, community) -> None:
    model = install(monkeypatch, "An answer.")
    c = login(world.lead)
    status = _status(c, world.project_id)
    assert status["state"] == "not_licensed" and status["setting"] == "Admin → License"
    r = ask(c, world.project_id)
    assert r.status_code == 403, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "feature" and detail["feature"] == "ai.models"
    assert model.turns == 0 and _count(db, AiConversation) == 0
    # The preview is not refused: it says that nothing would be sent.
    r = c.post("/api/ai/ask/preview", json={"project_id": str(world.project_id), "question": "x"})
    assert r.status_code == 200 and r.json()["state"] == "not_licensed"
    assert r.json()["model_called"] is False


def test_a_hosted_model_is_said_to_leave_the_installation(monkeypatch, world, login, db) -> None:
    install(monkeypatch, "An answer.", ai_mode="anthropic", ai_api_key="k")  # noqa: S106
    c = login(world.lead)
    assert _status(c, world.project_id)["leaves_installation"] is True
    said = answer(ask(c, world.project_id))
    assert said["left_installation"] is True and said["mode"] == "anthropic"
    (entry,) = _asked(db)
    assert entry.details["left_installation"] is True and entry.details["mode"] == "anthropic"


def test_questions_count_toward_the_month_and_a_reached_cap_answers_nothing(
    monkeypatch, world, login, db
) -> None:
    model = install(monkeypatch, wants("list_findings"), "An answer.", ai_monthly_token_cap=200)
    c = login(world.lead)
    assert answer(ask(c, world.project_id))["status"] == "answered"
    month = service.month_spend(db, service.settings_for(db))
    assert month["tokens"] == 240 and month["by_role"] == {"answers": 240} and month["reached"]

    status = _status(c, world.project_id)
    assert status["state"] == "cap" and "token cap of 200 is used up" in status["says"]
    assert "the month's cap" in status["setting"]
    r = ask(c, world.project_id)
    assert r.status_code == 409 and r.json()["detail"]["state"] == "cap"
    assert model.turns == 2 and len(_asked(db)) == 1
    # Deleting the conversation takes no token from the month.
    conversation = db.scalars(select(AiConversation)).one()
    assert c.delete(f"/api/ai/ask/conversations/{conversation.id}").status_code == 204
    assert service.month_spend(db, service.settings_for(db))["tokens"] == 240


def test_one_person_asks_no_more_in_an_hour_than_they_may(monkeypatch, world, login) -> None:
    install(monkeypatch, "An answer.")
    monkeypatch.setattr(ask_service, "MAX_QUESTIONS_PER_USER_PER_HOUR", 2)
    c = login(world.lead)
    assert ask(c, world.project_id).status_code == 200
    assert ask(c, world.project_id).status_code == 200
    r = ask(c, world.project_id)
    assert r.status_code == 429 and "2 questions in the last hour" in r.json()["detail"]


def test_a_question_needs_words(monkeypatch, world, login) -> None:
    install(monkeypatch, "An answer.")
    c = login(world.lead)
    assert ask(c, world.project_id, "   ").status_code == 422
    assert ask(c, world.project_id, "x" * (prompt.MAX_QUESTION_CHARS + 1)).status_code == 422


# ── the design document ──────────────────────────────────────────────────────

RULE = "Only a branch manager may approve a transfer above 10,000."
QUOTE = "Transfers above 10,000 require the approval of a branch manager before they are sent."


def _design(db, world) -> tuple:
    """A design item of the target, a finding of the design check that quotes
    it, and a function the catalog has from the design alone."""
    db.add(
        DesignItem(
            project_id=world.project_id,
            target_id=world.target.id,
            kind="rule",
            statement=RULE,
            quote=QUOTE,
            status="approved",
            links={"function_ids": [str(world.function.id)]},
        )
    )
    quoting = agent_seed.finding(
        db,
        world.target,
        "A customer approved a large transfer",
        Severity.HIGH,
        description=f"The design says: {RULE} A customer account was allowed to.",
        evidence=f"From the design document: “{QUOTE}”\n\nPOST /api/transfers/9/approve → 200",
    )
    spec = SpecDocument(
        project_id=world.project_id,
        target_id=world.target.id,
        filename=FROM_DESIGN,
        source_format=SpecFormat.MARKDOWN,
        data=b"",
        uploaded_by=world.lead.id,
    )
    db.add(spec)
    db.flush()
    designed = CatalogFunction(
        spec_document_id=spec.id,
        project_id=world.project_id,
        target_id=world.target.id,
        name="Approve a transfer",
        method="POST",
        path="/api/transfers/{id}/approve",
        params=[],
        role_required="branch manager",
        data_sensitivity=DataSensitivity.CONFIDENTIAL,
        status=CatalogFunctionStatus.APPROVED,
    )
    db.add(designed)
    db.commit()
    return quoting, designed


def _read_design(monkeypatch, world, login, db, **config) -> tuple[dict, dict, dict, object]:
    quoting, designed = _design(db, world)
    read: list = []

    def then(messages):
        read.extend(results(messages))
        return "Read."

    model = install(
        monkeypatch,
        [
            ("get_finding", {"finding_id": str(quoting.id)}),
            ("get_catalog", {"target_id": str(world.target.id)}),
        ],
        then,
        **config,
    )
    said = answer(ask(login(world.lead), world.project_id))
    finding, catalog = read
    return finding, catalog, said, (model, designed)


def test_what_the_design_says_stays_in_when_the_model_is_outside(
    monkeypatch, world, login, db
) -> None:
    finding, catalog, said, (model, designed) = _read_design(
        monkeypatch, world, login, db, **OUTSIDE
    )
    # Neither the rule's sentence nor the document's own reached the model.
    assert RULE not in model.read() and QUOTE not in model.read()
    assert "branch manager" not in model.read()
    assert finding["untrusted_description"] == "" and finding["untrusted_evidence"] == ""
    assert finding["design_withheld"] == front.WITHHELD_NOTE
    # The function the catalog has from the design alone is not listed; the
    # one a design item was linked to is listed without what the design may
    # have filled in.
    listed = {item["id"]: item for item in catalog["items"]}
    assert str(designed.id) not in listed
    assert listed[str(world.function.id)]["role_required"] is None
    assert listed[str(world.function.id)]["untrusted_parameters"] == ""
    assert said["withheld"] >= 3 and said["left_installation"] is True
    assert _status(login(world.lead), world.project_id)["design_withheld"] is True
    (entry,) = _asked(db)
    assert entry.details["design_withheld"] == said["withheld"]


def test_the_project_may_let_the_design_be_read_by_that_model(
    monkeypatch, world, login, db
) -> None:
    db.get(Project, world.project_id).allow_design_to_model = True
    db.commit()
    finding, catalog, said, (model, designed) = _read_design(
        monkeypatch, world, login, db, **OUTSIDE
    )
    assert RULE in finding["untrusted_description"] and "design_withheld" not in finding
    assert str(designed.id) in {item["id"] for item in catalog["items"]}
    assert said["withheld"] == 0


def test_a_model_inside_the_installation_reads_the_design(monkeypatch, world, login, db) -> None:
    finding, catalog, said, (model, designed) = _read_design(monkeypatch, world, login, db)
    assert RULE in finding["untrusted_description"] and QUOTE in model.read()
    assert said["withheld"] == 0 and said["left_installation"] is False


# ── what is kept, and whose it is ────────────────────────────────────────────


def test_a_question_is_kept_as_it_was_sent_and_its_words_are_not_in_the_audit_log(
    monkeypatch, world, login, db
) -> None:
    model = install(monkeypatch, wants("list_findings"), "Nothing about a zebra was found.")
    c = login(world.lead)
    r = ask(c, world.project_id, f"Is the zebra token Bearer {JWT} still accepted?")
    conversation = r.json()
    question, said = conversation["messages"]
    # The secret in the question was masked before a model read it, and is not stored.
    assert "zebra" in question["text"] and JWT not in question["text"]
    assert JWT not in model.exchanges[0][-1].text and said["masked"] >= 1
    assert conversation["title"] == question["text"][:120] and conversation["questions"] == 1
    db.expire_all()
    assert not [m for m in db.scalars(select(AiMessage)) if JWT in m.text]
    # The audit log says who asked, which model, where, how much — not what.
    (entry,) = _asked(db)
    assert entry.actor_id == world.lead.id and entry.project_id == world.project_id
    assert str(entry.entity_id) == conversation["id"]
    details = entry.details
    assert "zebra" not in json.dumps(details) and JWT not in json.dumps(details)
    assert (details["status"], details["mode"], details["model"]) == (
        "answered",
        "self_hosted",
        "fake-model",
    )
    assert details["left_installation"] is False and details["tools"] == {"list_findings": 1}
    assert details["turns"] == 2 and details["usage"]["input_tokens"] == 200
    assert sum(details["masked"].values()) == said["masked"]


def test_a_conversation_goes_on_and_may_name_what_it_named_before(
    monkeypatch, world, login, db
) -> None:
    def first(messages):
        return f"The XSS is [finding:{results(messages)[0]['items'][0]['id']}]."

    model = install(
        monkeypatch,
        wants("list_findings", severity="high"),
        first,
        # The second question: answered from the conversation, without reading again.
        f"As said, it is [finding:{world.xss.id}]. Not [finding:{world.header.id}].",
    )
    c = login(world.lead)
    conversation = ask(c, world.project_id, "Which is the worst?").json()
    r = ask(c, world.project_id, "Say it again.", conversation_id=conversation["id"])
    said = answer(r)
    assert [m["role"] for m in r.json()["messages"]] == ["user", "assistant"] * 2
    assert r.json()["questions"] == 2
    # The model was handed the earlier question and its answer, then the new one.
    handed = model.exchanges[2]
    assert [m.role for m in handed] == ["user", "assistant", "user"]
    assert handed[0].text == "Which is the worst?" and str(world.xss.id) in handed[1].text
    # What the first answer was shown with may be named; what nobody read may not.
    assert f"[finding:{world.xss.id}]" in said["text"] and str(world.header.id) not in said["text"]
    assert said["left_out"] == 1 and said["tool_calls"] == 0
    assert [r["id"] for r in said["records"]] == [str(world.xss.id)]


def test_a_conversation_is_its_owners(monkeypatch, world, login, make_user, db) -> None:
    install(monkeypatch, "An answer.")
    c = login(world.lead)
    mine = ask(c, world.project_id, "Mine.").json()
    on_target = ask(c, world.project_id, "On the target.", target_id=world.target.id).json()
    # The owner reads them, each on the page it was asked on.
    rows = c.get(f"/api/ai/ask/conversations?project_id={world.project_id}").json()
    assert [row["id"] for row in rows] == [mine["id"]]
    rows = c.get(
        f"/api/ai/ask/conversations?project_id={world.project_id}&target_id={world.target.id}"
    ).json()
    assert [row["id"] for row in rows] == [on_target["id"]]
    assert c.get(f"/api/ai/ask/conversations/{mine['id']}").json()["messages"][0]["text"] == "Mine."
    # A conversation is continued where it was begun.
    assert (
        ask(c, world.project_id, "x", conversation_id=mine["id"], target_id=world.target.id)
    ).status_code == 404

    # An administrator, who sees the project and reads the audit log, does not see it.
    other = login(make_user(Role.ADMIN))
    assert other.get(f"/api/ai/ask/conversations?project_id={world.project_id}").json() == []
    assert other.get(f"/api/ai/ask/conversations/{mine['id']}").status_code == 404
    assert ask(other, world.project_id, "x", conversation_id=mine["id"]).status_code == 404
    r = other.post(
        "/api/ai/ask/preview",
        json={"project_id": str(world.project_id), "conversation_id": mine["id"], "question": "x"},
    )
    assert r.status_code == 404
    assert other.delete(f"/api/ai/ask/conversations/{mine['id']}").status_code == 404
    # Nothing of theirs was added to it, and nothing was taken from it.
    assert (_count(db, AiConversation), _count(db, AiMessage)) == (2, 4)


def test_the_owner_deletes_a_conversation_and_the_record_of_asking_stays(
    monkeypatch, world, login, db
) -> None:
    install(monkeypatch, "An answer.")
    c = login(world.lead)
    conversation = ask(c, world.project_id).json()
    assert c.delete(f"/api/ai/ask/conversations/{conversation['id']}").status_code == 204
    assert _count(db, AiConversation) == 0 and _count(db, AiMessage) == 0
    assert c.get(f"/api/ai/ask/conversations/{conversation['id']}").status_code == 404
    assert len(_asked(db)) == 1
    gone = db.scalars(select(AuditLog).where(AuditLog.action == "ai.ask.delete")).one()
    assert gone.actor_id == world.lead.id and gone.details == {"messages": 2}


def test_conversations_go_with_the_project(monkeypatch, world, login, make_user, db) -> None:
    install(monkeypatch, "An answer.")
    c = login(world.lead)
    ask(c, world.project_id)
    ask(c, world.project_id, target_id=world.target.id)
    assert (_count(db, AiConversation), _count(db, AiMessage)) == (2, 4)
    r = login(make_user(Role.ADMIN)).delete(f"/api/projects/{world.project_id}")
    assert r.status_code == 204, r.text
    assert (_count(db, AiConversation), _count(db, AiMessage)) == (0, 0)
    # That the questions were asked is still on record.
    assert len(_asked(db)) == 2


def test_a_targets_conversations_go_with_the_target(
    monkeypatch, world, login, make_user, db
) -> None:
    install(monkeypatch, "An answer.")
    c = login(world.lead)
    on_project = ask(c, world.project_id).json()
    ask(c, world.project_id, target_id=world.target.id)
    r = login(make_user(Role.ADMIN)).delete(f"/api/targets/{world.target.id}")
    assert r.status_code == 204, r.text
    db.expire_all()
    assert [str(row.id) for row in db.scalars(select(AiConversation))] == [on_project["id"]]


# ── the oversight record ─────────────────────────────────────────────────────


def test_each_question_is_a_row_of_the_oversight_record(
    monkeypatch, world, login, make_user, db
) -> None:
    install(monkeypatch, wants("get_finding", finding_id=str(world.xss.id)), "An answer.")
    c = login(world.lead)
    ask(c, world.project_id, "What does the zebra evidence show?")
    ask(c, world.project_id, "And on the target?", target_id=world.target.id)

    rows = login(make_user(Role.ADMIN)).get("/api/ai/oversight").json()
    asked = [row for row in rows if row["source"] == "ask"]
    assert len(asked) == 2
    on_target, on_project = asked  # newest first
    assert (on_project["agent"], on_project["subject_type"]) == ("ask", "project")
    assert on_project["subject_id"] == str(world.project_id)
    assert (on_target["subject_type"], on_target["subject_id"]) == ("target", str(world.target.id))
    assert on_project["requested_by"] == world.lead.name
    assert on_project["project"] == "Q4 External Assessment"
    assert (on_project["mode"], on_project["model"]) == ("self_hosted", "fake-model")
    assert on_project["left_installation"] is False and on_project["status"] == "answered"
    # The evidence held a token and a cookie: masked, and counted by kind.
    assert on_project["masked"] >= 2 and "auth_header: 1" in on_project["masked_kinds"]
    # No word of the question, and nobody "decided" an answer.
    assert on_project["title"] == "" and on_project["decided_by"] == ""
    assert "zebra" not in json.dumps(rows)
    # The tool calls the model made are part of that row, not rows of their own.
    assert not [row for row in rows if row["source"] == "agent_access"]
    assert _count(db, AuditLog) >= 4  # …while each call is still a line of the audit log
    calls = db.scalars(select(AuditLog).where(AuditLog.action == "agent.tool")).all()
    # (The script read for the first question only.)
    assert len(calls) == 1 and calls[0].details["front"] == "ask"


# ── the preview ──────────────────────────────────────────────────────────────


def test_the_preview_shows_what_would_be_sent_and_sends_nothing(
    monkeypatch, world, login, db
) -> None:
    model = install(monkeypatch, "An answer.")
    c = login(world.lead)
    before = (_count(db, AuditLog), _count(db, AiConversation))
    r = c.post(
        "/api/ai/ask/preview",
        json={
            "project_id": str(world.project_id),
            "target_id": str(world.target.id),
            "question": f"Is Bearer {JWT} still accepted?",
        },
    )
    assert r.status_code == 200, r.text
    shown = r.json()
    assert (shown["state"], shown["model_called"], shown["leaves_installation"]) == (
        "ready",
        True,
        False,
    )
    assert (shown["mode"], shown["model"]) == ("self_hosted", "fake-model")
    assert shown["system"] == prompt.SYSTEM and shown["history"] == []
    assert f"[project:{world.project_id}]" in shown["user"]
    assert f"[target:{world.target.id}]" in shown["user"]
    assert JWT not in shown["user"] and sum(shown["redaction"].values()) >= 1
    assert [t["name"] for t in shown["tools"]] == list(front.OFFERED)
    assert (shown["turns_at_most"], shown["tool_calls_at_most"]) == (
        loop.MAX_ROUNDS,
        loop.MAX_TOOL_CALLS,
    )
    # No model was asked, no tool was called, nothing was written.
    assert model.turns == 0
    assert (_count(db, AuditLog), _count(db, AiConversation)) == before

    # It is exactly what the question then sends first.
    ask(c, world.project_id, f"Is Bearer {JWT} still accepted?", target_id=world.target.id)
    assert model.systems[0] == shown["system"]
    assert model.exchanges[0][-1].text == shown["user"]
    assert [t.name for t in model.tools[0]] == [t["name"] for t in shown["tools"]]


def test_the_preview_of_a_later_question_shows_the_conversation_so_far(
    monkeypatch, world, login
) -> None:
    install(monkeypatch, "The first answer.")
    c = login(world.lead)
    conversation = ask(c, world.project_id, "The first question.").json()
    r = c.post(
        "/api/ai/ask/preview",
        json={
            "project_id": str(world.project_id),
            "conversation_id": conversation["id"],
            "question": "The second.",
        },
    )
    assert r.json()["history"] == [
        {"role": "user", "text": "The first question."},
        {"role": "assistant", "text": "The first answer."},
    ]


def test_the_preview_says_where_nothing_would_be_sent(monkeypatch, world, login) -> None:
    install(monkeypatch, "x", ai_mode="heuristic")
    r = login(world.lead).post(
        "/api/ai/ask/preview", json={"project_id": str(world.project_id), "question": "x"}
    )
    shown = r.json()
    assert shown["state"] == "no_model" and shown["model_called"] is False
    assert "Admin → AI settings" in shown["setting"]
