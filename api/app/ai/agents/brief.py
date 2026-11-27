"""Design brief — what to go after, given what the application's design says.

The design reader (app/design/reader.py) writes down what a design document
says; a person approves it. This agent reads the *approved rules* — never
the document — beside what RiftScope knows of the target, and proposes
**hypotheses**: for a rule, what would break it, where, with which family of
tests, which oracle would prove it, as which account, and whether it needs
both keys.

It chooses from fixed lists: a rule by its number, a function by the
reference it was shown under, a family of app/scanning/families.py, an
oracle of app/scanning/oracles.py, an account by its label. A hypothesis
that names anything else is dropped. It writes no address, no value and no
request; what it says in words is shown to people and to the round designer
and the composer as data.

Approving the brief makes it the target's brief: the round designer is
shown it, and a run's composer opens its first cases where a hypothesis
points (app/design/rules.py). It starts nothing and sends nothing.

Without a model, the built-in form answers: one hypothesis a rule, by the
kind of rule — what a tester would try first, said plainly.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.agents.base import Agent, AgentError, AgentInput
from app.ai.redaction import redact
from app.ai.types import AgentKind, ProposalStatus
from app.config import get_settings
from app.design import items as design_items
from app.design import linking
from app.design import rules as design_rules
from app.models import AiProposal, DesignItem, Target
from app.rbac import Permission
from app.scanning import families, oracles

MAX_RULES_SHOWN = 120
MAX_HYPOTHESES = 60
MAX_TEXT = 300

# The family a tester would reach for first, by the kind of rule, and the
# oracle that would show the rule broken.
_READS = "access checks, read-only"
ACCESS_READS = "access_matrix"
_FAMILY_KEYS = (*families.FAMILIES, ACCESS_READS)
_ORACLE_KEYS = tuple(o.key for o in oracles.ORACLES)


class Hypothesis(BaseModel):
    """One hypothesis as a model answers for it. Read leniently — checked,
    and cut to size, in :meth:`DesignBriefAgent.finalize`."""

    rule: Any = None
    attack: Any = ""
    family: Any = ""
    oracle: Any = ""
    function: Any = None
    account: Any = ""
    both_keys: Any = False
    priority: Any = 2
    why: Any = ""


class BriefOut(BaseModel):
    hypotheses: Any = None
    left_for_person: Any = None
    rationale: Any = ""


def _text(value: object, limit: int = MAX_TEXT) -> str:
    return " ".join(str(value).split())[:limit] if isinstance(value, str) else ""


def _by_rule(rule: design_rules.Rule) -> dict[str, Any] | None:
    """The built-in hypothesis for one rule (None: nothing a scan can try)."""
    writes = any(f["method"] != "GET" for f in rule.functions)
    base: dict[str, Any] = {
        "rule": rule.number,
        "function": 0 if rule.functions else None,
        "account": rule.account,
        "priority": 2,
    }
    if rule.kind == design_items.PERMISSION:
        return {
            **base,
            "attack": "Ask for it as an account the rule leaves out, and with no session.",
            "family": "api_access_control" if writes else ACCESS_READS,
            "oracle": "served_to_another",
            "both_keys": writes,
            "priority": 1,
            "why": "A function that checks that somebody is signed in, and not who, is the "
            "weakness found most often behind a rule like this.",
        }
    if rule.kind == design_items.OWNERSHIP:
        return {
            **base,
            "attack": "Read or change an object of one account as another account.",
            "family": "api_access_control" if writes else ACCESS_READS,
            "oracle": "change_taken" if writes else "served_to_another",
            "both_keys": writes,
            "priority": 1,
            "why": "A function that takes an object's number from its address often checks "
            "the session and not whose the object is.",
        }
    if rule.kind == design_items.INPUT_RULE and rule.rule == "set_only_by":
        return {
            **base,
            "attack": f"Send '{rule.field or 'the field'}' as an account that may not set it, "
            "in a body that does not offer it.",
            "family": "api_access_control",
            "oracle": "change_taken",
            "both_keys": True,
            "priority": 1,
            "why": "A function that fills an object from whatever its body holds takes a "
            "field its form never shows.",
        }
    if rule.kind == design_items.INPUT_RULE:
        return {
            **base,
            "attack": f"Send '{rule.field or 'the field'}' outside what the rule allows "
            f"({rule.rule or 'its limit'} {rule.value}).".replace("  ", " "),
            "family": "api_input_validation",
            "oracle": "change_taken",
            "both_keys": True,
            "why": "A limit a page enforces is often not enforced by the function behind it.",
        }
    if rule.kind == design_items.LIMIT and rule.rule in ("once", "at_most"):
        return {
            **base,
            "attack": "Do it more often than the limit allows, and see whether each is taken.",
            "family": "brute_force" if "sign" in rule.statement.lower() else "model_requests",
            "oracle": "change_taken",
            "both_keys": True,
            "priority": 3,
            "why": "A limit kept in a page, or counted after the fact, does not hold against "
            "requests sent directly.",
        }
    return None


class DesignBriefAgent(Agent):
    kind = AgentKind.DESIGN_BRIEF
    title = "Design brief"
    description = "From the approved rules of a target's design: what to go after, and how."
    subject_type = "target"
    apply_permission = Permission.SCANS_RUN
    output_model = BriefOut
    max_output_tokens = 5000
    minutes_saved = 45
    task_instructions = (
        "You are planning an authorized penetration test. A person has approved a list of "
        "RULES that the application's own design document states: who may do what, whose an "
        "object is, what a field may hold, limits. For the rules worth testing, write a "
        "HYPOTHESIS: the one thing a tester would try that would show the rule is not held.\n\n"
        'For each hypothesis give: "rule", the rule\'s number; "attack", one plain sentence '
        'of what to try (no address, no value); "family", ONLY from the list of families you '
        'are given; "oracle", ONLY from the list of oracles, or "" where none fits; '
        '"function", the number of one of the rule\'s functions as listed, or null; '
        '"account", the label of the account to ask as, ONLY from the list of accounts, or '
        '""; "both_keys", true where trying it would change anything on the target; '
        '"priority", 1 (first), 2 or 3; "why", one sentence.\n\n'
        "Put first the rules whose breaking would matter most: another account's data, a "
        "role's privileges, money. A rule that was already tested and held needs no "
        "hypothesis unless you would try something else. A rule that cannot be tested by "
        'requests (a business process, something over days) goes to "left_for_person" as '
        "one sentence. Write nothing a rule does not support, and at most one hypothesis a "
        "rule unless two ways are really different."
    )
    schema_hint = (
        '{"hypotheses": [{"rule": <number>, "attack": "…", "family": "<key>", "oracle": '
        '"<key or empty>", "function": <number or null>, "account": "<label or empty>", '
        '"both_keys": true|false, "priority": 1|2|3, "why": "…"}], '
        '"left_for_person": ["…"], "rationale": "…"}'
    )

    # ── proposing ────────────────────────────────────────────────────────────
    def gather(self, db: Session, subject_id: uuid.UUID) -> AgentInput:
        target = db.get(Target, subject_id)
        if target is None:
            raise AgentError("target not found")
        ledger = design_rules.ledger(db, target.id)
        if not ledger["rules"]:
            raise AgentError(
                "this target has no approved rule of a design to plan from: upload its design "
                "document and approve what was read, or write the rules"
            )
        settings = get_settings()
        counts: dict[str, int] = {}
        shown = []
        for rule in ledger["rules"][:MAX_RULES_SHOWN]:
            said = redact(rule["statement"], redact_pii=settings.ai_redact_pii)
            for kind, n in said.hits.items():
                counts[kind] = counts.get(kind, 0) + n
            shown.append(
                json.dumps(
                    {
                        "rule": rule["number"],
                        "kind": rule["kind"],
                        "says": said.text[:MAX_TEXT],
                        "role": rule["role"][:80],
                        "account": rule["account"],
                        "field": rule["field"][:80],
                        "limit": f"{rule['rule']} {rule['value']}".strip()[:80],
                        "functions": [
                            {"n": n, "method": f["method"], "path": f["path"][:200]}
                            for n, f in enumerate(rule["functions"])
                        ],
                        "so_far": rule["verdict"],
                    },
                    ensure_ascii=False,
                )
            )
        accounts = linking.accounts_of(db, target.id)
        context = {
            "rules": ledger["total"],
            "rules_shown": len(shown),
            "tested_so_far": ledger["tested"],
            "by_verdict": ledger["counts"],
            "families": {key: families.FAMILIES[key].title for key in families.FAMILIES}
            | {ACCESS_READS: _READS},
            "oracles": {o.key: o.shows for o in oracles.ORACLES},
            "accounts": [{"label": a["label"], "rank": a["rank"]} for a in accounts],
        }
        return AgentInput(
            subject_id=target.id,
            project_id=target.project_id,
            data_blocks=[("approved rules of the design", "\n".join(shown))],
            context=context,
            redaction=counts,
        )

    def heuristic(self, inp: AgentInput) -> dict:
        # (Read again: the built-in form needs the rules themselves, which
        # ``gather`` hands on as text.)
        rules = [json.loads(line) for line in inp.data_blocks[0][1].splitlines() if line]
        hypotheses, left = [], []
        for shown in rules:
            if shown["so_far"] == design_rules.HELD:
                continue
            rule = design_rules.Rule(
                id="",
                number=shown["rule"],
                kind=shown["kind"],
                rule=shown["limit"].split(" ")[0] if shown["limit"] else "",
                statement=shown["says"],
                quote="",
                section="",
                page=0,
                role=shown["role"],
                account=shown["account"],
                field=shown["field"],
                value=" ".join(shown["limit"].split(" ")[1:]),
                functions=[
                    {"method": f["method"], "path": f["path"], "function_id": ""}
                    for f in shown["functions"]
                ],
            )
            made = _by_rule(rule)
            if made is None:
                left.append(f"Rule {rule.number}: {rule.statement}")
            else:
                hypotheses.append(made)
        hypotheses.sort(key=lambda h: (h["priority"], h["rule"]))
        return {
            "hypotheses": hypotheses,
            "left_for_person": left,
            "rationale": (
                "One hypothesis a rule, by the kind of rule: what a tester would try first. "
                "No model was asked."
            ),
        }

    def finalize(self, payload: dict, inp: AgentInput) -> dict:
        """Hold a brief to the lists: a rule that was shown, a family and an
        oracle there are, an account the target has, a function of the rule."""
        rules = {
            shown["rule"]: shown
            for shown in (json.loads(line) for line in inp.data_blocks[0][1].splitlines() if line)
        }
        accounts = {a["label"] for a in inp.context.get("accounts", [])}
        kept, dropped = [], 0
        raw = payload.get("hypotheses")
        for entry in raw if isinstance(raw, list) else []:
            if not isinstance(entry, dict):
                dropped += 1
                continue
            number = entry.get("rule")
            family = _text(entry.get("family"), 40)
            attack = _text(entry.get("attack"))
            if (
                isinstance(number, bool)
                or not isinstance(number, int)
                or number not in rules
                or family not in _FAMILY_KEYS
                or not attack
            ):
                dropped += 1
                continue
            functions = rules[number]["functions"]
            ref = entry.get("function")
            function = (
                functions[ref]
                if isinstance(ref, int) and not isinstance(ref, bool) and 0 <= ref < len(functions)
                else (functions[0] if functions else None)
            )
            oracle = _text(entry.get("oracle"), 40)
            account = _text(entry.get("account"), 40)
            priority = entry.get("priority")
            kept.append(
                {
                    "rule": number,
                    "says": rules[number]["says"],
                    "attack": attack,
                    "family": family,
                    "oracle": oracle if oracle in _ORACLE_KEYS else "",
                    "method": function["method"] if function else "",
                    "path": function["path"] if function else "",
                    "account": account if account in accounts else "",
                    "both_keys": entry.get("both_keys") is True
                    or (function is not None and function["method"] != "GET"),
                    "priority": priority if priority in (1, 2, 3) else 2,
                    "why": _text(entry.get("why")),
                }
            )
            if len(kept) >= MAX_HYPOTHESES:
                break
        kept.sort(key=lambda h: (h["priority"], h["rule"]))
        left = payload.get("left_for_person")
        return {
            "hypotheses": kept,
            "left_for_person": [
                _text(line) for line in (left if isinstance(left, list) else []) if _text(line)
            ][:20],
            "rationale": _text(payload.get("rationale"), 600),
            "dropped": dropped,
            "rules": inp.context.get("rules", 0),
        }

    def summarize(self, payload: dict, inp: AgentInput) -> tuple[str, str]:
        n = len(payload.get("hypotheses") or [])
        first = sum(1 for h in payload.get("hypotheses") or [] if h.get("priority") == 1)
        return (
            f"Design brief — {n} hypothes{'is' if n == 1 else 'es'} from "
            f"{payload.get('rules', 0)} rule(s)",
            payload.get("rationale")
            or f"{first} to try first; {len(payload.get('left_for_person') or [])} left for a "
            "person.",
        )

    # ── applying ─────────────────────────────────────────────────────────────
    def subject_state(self, db: Session, subject_id: uuid.UUID) -> dict | None:
        """The approved rules a brief was written from: one written from
        other rules is no longer this target's brief."""
        rows = db.execute(
            select(DesignItem.number, DesignItem.updated_at)
            .where(
                DesignItem.target_id == subject_id,
                DesignItem.status == design_items.APPROVED,
                DesignItem.kind.in_(design_items.RULE_KINDS),
            )
            .order_by(DesignItem.number)
        ).all()
        return {"rules": [number for number, _ in rows]}

    def apply(self, db: Session, proposal, actor) -> str:
        # Advisory: the approved brief is read where it is used
        # (:func:`current`). Nothing is written, started or sent.
        return ""


def current(db: Session, target_id: uuid.UUID) -> dict[str, Any] | None:
    """The target's brief: the last one a person approved (None: none)."""
    row = db.scalar(
        select(AiProposal)
        .where(
            AiProposal.agent == AgentKind.DESIGN_BRIEF,
            AiProposal.subject_id == target_id,
            AiProposal.status.in_([ProposalStatus.APPROVED, ProposalStatus.APPLIED]),
        )
        .order_by(AiProposal.reviewed_at.desc().nulls_last(), AiProposal.created_at.desc())
        .limit(1)
    )
    if row is None or not isinstance(row.proposed, dict):
        return None
    return {
        "proposal_id": str(row.id),
        "approved_at": row.reviewed_at,
        "mode": row.mode,
        "model": row.model,
        **row.proposed,
    }
