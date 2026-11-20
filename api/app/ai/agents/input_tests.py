"""Input-test designer — proposes, for the inputs a scan's crawl found, what each
is for and which tests of the fixed catalog to send it.

It reads the scan's input inventory (app/scanning/inputs.py): each control's
type, label, placeholder and the rules its page states — all of it written by
the target's pages, so all of it fenced as untrusted data. For each input the
engine can send (``applicable``), it says what the field holds ("an amount of
money", "a postal code"), how much a broken rule there would matter, and which
tests of the catalog (app/scanning/input_tests.py, ``TESTS``) are worth
sending. It may propose a valid sample for a field whose pattern the engine
cannot satisfy by itself, and the value for a pattern breaker or a choice not
offered.

What it cannot do is decide what is sent. A test outside the catalog, or one
that does not apply to the field, is dropped; a proposed value is kept only
when the engine's own check finds it breaks (or, for a sample, keeps) exactly
the rule in question (:meth:`InputTestsAgent.finalize`). Approving the
proposal makes a scan plan — input tests only — that still AWAITS HUMAN
APPROVAL before it runs; the forms sent by POST go into it only where the
project's destructive authorization allows them (the two keys). The AI never
starts a scan and never sends traffic.

Without a model configured (or licensed), the built-in proposer answers: every
test the page's own rules call for, input by input, business rules first.
"""

from __future__ import annotations

import json
import re
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app import audit, entitlements, notify
from app.ai.agents.base import Agent, AgentError, AgentInput
from app.ai.redaction import redact
from app.ai.types import AgentKind
from app.config import get_settings
from app.enums import (
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    TargetAuthKind,
    TargetType,
    TestClass,
)
from app.gate import (
    MOBILE_APP_REASON,
    NETWORK_RANGE_REASON,
    TargetNotActionable,
    assert_actionable,
)
from app.models import Scan
from app.rbac import Permission
from app.scanning import input_tests, inputs, killswitch, plan_basis, wordlists
from app.scanning import settings as scan_settings
from app.scanning.inputs import InputEntry
from app.scanning.planner import build_plan

# Inputs shown to a model in one call: a site with hundreds of inputs is
# designed for in several calls.
BATCH_INPUTS = 40
_RISK_ORDER = {"high": 0, "medium": 1, "low": 2}
# Business rules first: a price below zero matters more than a name too long.
_TEST_ORDER = {
    kind: i
    for i, kind in enumerate(
        [
            "below_min",
            "above_max",
            "negative_number",
            "not_an_option",
            "required_empty",
            "pattern_mismatch",
            "wrong_type",
            "too_long",
            "too_short",
            "special_characters",
            "oversized",
        ]
    )
}
# Values a plan may propose: for these tests the value is the point.
_PROPOSABLE = frozenset({"pattern_mismatch", "not_an_option"})

# What a field is for, read off its name, label and type by the built-in
# proposer: (pattern, purpose, risk).
_PURPOSES: tuple[tuple[re.Pattern[str], str, str], ...] = tuple(
    (re.compile(p, re.I), purpose, risk)
    for p, purpose, risk in (
        (r"price|amount|total|sum|balance|credit|payment|fee|cost", "an amount of money", "high"),
        (r"qty|quantity|count|units|items|seats", "a quantity", "high"),
        (r"discount|coupon|voucher|promo", "a discount or voucher code", "high"),
        (r"plan|tier|role|level|type|category|status", "a choice of option", "medium"),
        (r"e-?mail", "an e-mail address", "medium"),
        (r"phone|tel|mobile", "a phone number", "low"),
        (r"zip|postal|postcode", "a postal code", "low"),
        (r"birth|dob|date|day", "a date", "low"),
        (r"\bage\b|^age$|years", "an age", "medium"),
        (r"url|website|link|homepage|callback|redirect", "a web address", "medium"),
        (r"search|query|^q$|keyword|term", "search terms", "medium"),
        (r"comment|message|bio|about|description|note|text|body|content", "free text", "medium"),
        (r"user|login|handle|nick", "a user name", "medium"),
        (r"name", "a name", "low"),
        (r"pass", "a password", "medium"),
        (r"file|path|dir", "a file name or path", "high"),
    )
)


class ProposedInput(BaseModel):
    key: str = Field(max_length=64)
    purpose: str = Field(default="", max_length=160)
    risk: Literal["low", "medium", "high"] = "low"
    sample: str | None = Field(default=None, max_length=200)
    tests: list[str] = Field(default_factory=list, max_length=20)
    values: dict[str, str] = Field(default_factory=dict)
    why: str = Field(default="", max_length=500)


class InputTestsOut(BaseModel):
    inputs: list[ProposedInput] = Field(default_factory=list, max_length=400)
    rationale: str = Field(default="", max_length=2000)
    notes: list[str] = Field(default_factory=list, max_length=20)


@dataclass
class _Gathered(AgentInput):
    """What the agent gathered, with the inventory it gathered it from: kept
    beside the prompt, never in it, so that what the model answers is checked
    against what the scan found, not against what the model was told."""

    entries: dict[str, InputEntry] = field(default_factory=dict)


def _form_of(entry: InputEntry) -> str:
    return f"{entry.form_method} {entry.path}"


def _shown(entry: InputEntry) -> dict:
    """One input as the model is shown it: its rules and the tests that apply."""
    rules = {
        k: v
        for k, v in (
            ("required", entry.required or None),
            ("pattern", entry.pattern or None),
            ("minlength", entry.minlength),
            ("maxlength", entry.maxlength),
            ("min", entry.min or None),
            ("max", entry.max or None),
            ("step", entry.step or None),
            ("options", entry.options[:10] or None),
            ("inputmode", entry.inputmode or None),
            ("autocomplete", entry.autocomplete or None),
        )
        if v is not None
    }
    return {
        "key": entry.key,
        "name": entry.name,
        "type": entry.kind,
        "label": entry.label,
        "placeholder": entry.placeholder,
        "rules": rules,
        "tests": input_tests.applicable(entry),
    }


class InputTestsAgent(Agent):
    kind = AgentKind.INPUT_TESTS
    title = "Input tests"
    description = (
        "Propose what each input a scan found is for, and which validation tests to send it."
    )
    subject_type = "scan"
    apply_permission = Permission.SCANS_RUN
    output_model = InputTestsOut
    max_output_tokens = 4000
    minutes_saved = 45
    task_instructions = (
        "Design input-validation tests for the inputs of one authorized web application. "
        "Each input below comes from a form the scanner found; its page states rules "
        "(required, pattern, length, type, range, the options offered) that the browser "
        "enforces. The question is whether the SERVER enforces them too.\n\n"
        "For each input: say in a few words what it holds (purpose, e.g. 'an amount of "
        "money', 'a postal code'), rate how much a broken rule there would matter (risk: "
        "high for money, quantities, prices, discounts, roles and choices that change what a "
        "user gets; medium for identity and free text shown to others; low otherwise), and "
        "choose the tests worth sending. Choose ONLY from that input's own 'tests' list; "
        "each name means:\n"
        "- required_empty: an empty value for a required field\n"
        "- too_long / too_short: one character past the page's maxlength / minlength\n"
        "- pattern_mismatch: a value the page's pattern refuses\n"
        "- wrong_type: a value not of the field's type (an email that is not one)\n"
        "- below_min / above_max: past the page's minimum / maximum\n"
        "- negative_number: -1 in a numeric field with no minimum\n"
        "- not_an_option: a choice the page does not offer\n"
        "- special_characters: quotes and angle brackets (reflection, query errors)\n"
        "- oversized: a 5,000-character value where the page gives no maxlength\n"
        "Prefer business rules (amounts, choices) and fields whose value is shown back to "
        "users. Skip tests that would only repeat what another field of the same form "
        "already shows. You may give 'sample': a VALID value for a field whose pattern a "
        "generic value would break, and in 'values' the value to send for pattern_mismatch "
        "or not_an_option. Every value: plain printable text, under 200 characters, nothing "
        "that reads, deletes or changes data beyond the form's own purpose. The engine makes "
        "and checks every value itself and drops what does not fit; a person approves the "
        "plan before anything is sent."
    )
    schema_hint = (
        '{"inputs": [{"key": "…", "purpose": "…", "risk": "low|medium|high", '
        '"sample": "… or null", "tests": ["…"], "values": {"pattern_mismatch": "…"}, '
        '"why": "…"}], "rationale": "…", "notes": ["…"]}'
    )

    # ── gathering ────────────────────────────────────────────────────────────

    def gather(self, db: Session, subject_id: uuid.UUID) -> AgentInput:
        scan = db.get(Scan, subject_id)
        if scan is None:
            raise AgentError("scan not found")
        target = scan.target
        if target.type == TargetType.MOBILE_APP:
            raise AgentError(MOBILE_APP_REASON)
        if target.type == TargetType.NETWORK_RANGE:
            raise AgentError(NETWORK_RANGE_REASON)
        entries = inputs.stored(scan.engines)
        if not entries:
            raise AgentError(
                "this scan has no input inventory: run a scan with a crawl (with rendering, "
                "for a single-page application) and propose from that one"
            )
        testable = [e for e in entries if input_tests.applicable(e)]
        if not testable:
            ways = Counter(e.submit for e in entries)
            raise AgentError(
                f"none of the {len(entries)} input(s) this scan found can be sent by the "
                f"engine: {ways.get(inputs.SUBMIT_SCRIPT, 0)} are sent by the page's own "
                f"script, {ways.get(inputs.SUBMIT_ELSEWHERE, 0)} go to another site, and the "
                "rest have no rule to test"
            )
        settings = get_settings()
        counts: Counter[str] = Counter()
        blocks: list[tuple[str, str]] = []
        # One block per form, its testable inputs one JSON line each: the
        # model sees the fields of a form together, as a visitor does.
        by_form: dict[str, list[InputEntry]] = {}
        for e in testable:
            by_form.setdefault(_form_of(e), []).append(e)
        for form, members in by_form.items():
            text = "\n".join(json.dumps(_shown(e), ensure_ascii=False) for e in members)
            r = redact(text, redact_pii=settings.ai_redact_pii)
            counts.update(r.hits)
            blocks.append((f"form {form}"[:120], r.text))
        project = target.project
        context = {
            "target_type": target.type.value,
            "tech_stack": target.tech_stack.value,
            "inputs_found": len(entries),
            "inputs_testable": len(testable),
            "forms": len(by_form),
            "post_forms_authorized": bool(project.allow_destructive),
            "signed_in_scan": target.auth_kind not in (None, TargetAuthKind.NONE),
        }
        return _Gathered(
            subject_id=scan.id,
            project_id=scan.project_id,
            data_blocks=blocks,
            context=context,
            redaction=dict(counts),
            entries={e.key: e for e in testable},
        )

    # ── asking a model ───────────────────────────────────────────────────────

    def batches(self, inp: AgentInput) -> list[AgentInput]:
        groups: list[list[tuple[str, str]]] = [[]]
        size = 0
        for label, text in inp.data_blocks:
            lines = text.count("\n") + 1
            if groups[-1] and size + lines > BATCH_INPUTS:
                groups.append([])
                size = 0
            groups[-1].append((label, text))
            size += lines
        return [
            AgentInput(
                subject_id=inp.subject_id,
                project_id=inp.project_id,
                data_blocks=group,
                context={**inp.context, "forms_shown": len(group)},
            )
            for group in groups
            if group
        ]

    def output_budget(self, inp: AgentInput) -> int:
        shown = sum(text.count("\n") + 1 for _label, text in inp.data_blocks)
        return min(8000, 600 + 160 * shown)

    def merge(self, parts: list[dict], inp: AgentInput, *, total: int, stopped: str = "") -> dict:
        merged: list[dict] = []
        for part in parts:
            merged.extend(part.get("inputs") or [])
        notes = [n for part in parts for n in part.get("notes") or []][:20]
        if len(parts) < total:
            notes.append(
                f"{len(parts)} of {total} parts of the inventory were designed for"
                + (f": {stopped}" if stopped else "")
            )
        rationale = " ".join(p.get("rationale", "") for p in parts if p.get("rationale"))
        return {"inputs": merged, "rationale": rationale[:2000], "notes": notes[:20]}

    # ── the built-in proposer ────────────────────────────────────────────────

    def heuristic(self, inp: AgentInput) -> dict:
        entries = inp.entries if isinstance(inp, _Gathered) else {}
        proposed: list[dict] = []
        for entry in entries.values():
            purpose, risk = _purpose(entry)
            tests = input_tests.applicable(entry)
            if any(input_tests.TESTS[t].business for t in tests) and risk == "low":
                risk = "medium"
            proposed.append(
                {
                    "key": entry.key,
                    "purpose": purpose,
                    "risk": risk,
                    "sample": None,
                    "tests": tests,
                    "values": {},
                    "why": "Every test the page's own rules call for.",
                }
            )
        return {
            "inputs": proposed,
            "rationale": (
                "Built-in proposer: each input is given every test its page's rules call for "
                "(what it marks required, its lengths, pattern, type, range and options), the "
                "fields that hold amounts and choices first. A model-backed proposal can say "
                "more about what each field is for and leave out what repeats."
            ),
            "notes": [],
        }

    # ── checking what was proposed ───────────────────────────────────────────

    def finalize(self, payload: dict, inp: AgentInput) -> dict:
        """Keep what the engine can send: inputs of the inventory, tests of the
        catalog that apply to them, values the engine's own checks accept —
        within the run's bounds, the riskiest first."""
        entries = inp.entries if isinstance(inp, _Gathered) else {}
        kept: list[dict] = []
        seen: set[str] = set()
        dropped_tests = dropped_inputs = dropped_values = 0
        for raw in payload.get("inputs") or []:
            entry = entries.get(str(raw.get("key", "")))
            if entry is None or entry.key in seen:
                dropped_inputs += 1
                continue
            seen.add(entry.key)
            can = input_tests.applicable(entry)
            tests = [t for t in dict.fromkeys(str(t) for t in raw.get("tests") or []) if t in can]
            dropped_tests += len(raw.get("tests") or []) - len(tests)
            if not tests:
                continue
            values = {}
            for test, value in (raw.get("values") or {}).items():
                if (
                    test in _PROPOSABLE
                    and test in tests
                    and isinstance(value, str)
                    and input_tests.case_value(test, entry, value) == value
                ):
                    values[test] = value
                    continue
                dropped_values += 1
            sample = raw.get("sample")
            if isinstance(sample, str) and not input_tests.keeps_rules(entry, sample):
                sample, dropped_values = None, dropped_values + 1
            tests.sort(key=lambda t: _TEST_ORDER.get(t, 99))
            kept.append(
                {
                    "key": entry.key,
                    "name": entry.name,
                    "label": entry.label or entry.placeholder,
                    "kind": entry.kind,
                    "method": entry.form_method,
                    "action": entry.form_action,
                    "page": entry.page,
                    "path": entry.path,
                    "purpose": str(raw.get("purpose", ""))[:160],
                    "risk": raw.get("risk") if raw.get("risk") in _RISK_ORDER else "low",
                    "sample": sample if isinstance(sample, str) else None,
                    "tests": tests,
                    "values": values,
                    "why": str(raw.get("why", ""))[:500],
                }
            )
        kept.sort(key=lambda x: _RISK_ORDER[x["risk"]])
        # The run's bounds: forms and tests, the riskiest inputs first.
        forms: list[str] = []
        budget = input_tests.MAX_CASES
        bounded: list[dict] = []
        over = 0
        for item in kept:
            form = f"{item['method']} {item['action']}"
            if form not in forms and len(forms) >= input_tests.MAX_FORMS:
                over += len(item["tests"])
                continue
            take = item["tests"][:budget]
            over += len(item["tests"]) - len(take)
            if not take:
                continue
            if form not in forms:
                forms.append(form)
            budget -= len(take)
            bounded.append({**item, "tests": take})
        notes = [str(n)[:300] for n in payload.get("notes") or []][:10]
        if dropped_inputs:
            notes.append(f"{dropped_inputs} proposed input(s) were not in the inventory: left out")
        if dropped_tests:
            notes.append(
                f"{dropped_tests} proposed test(s) were not in the catalog or did not apply to "
                "their field: left out"
            )
        if dropped_values:
            notes.append(
                f"{dropped_values} proposed value(s) did not break (or keep) the rule they were "
                "for: the engine makes its own"
            )
        if over:
            notes.append(
                f"{over} test(s) past the run's bounds ({input_tests.MAX_CASES} tests on "
                f"{input_tests.MAX_FORMS} forms) were left out, the lowest-risk first"
            )
        tests_total = sum(len(i["tests"]) for i in bounded)
        post_forms = len({f"{i['action']}" for i in bounded if i["method"] == "POST"})
        return {
            "inputs": bounded,
            "rationale": str(payload.get("rationale", ""))[:2000],
            "notes": notes,
            "tests_total": tests_total,
            "forms_total": len(forms),
            "post_forms": post_forms,
            "post_forms_authorized": bool(inp.context.get("post_forms_authorized")),
        }

    def summarize(self, payload: dict, inp: AgentInput) -> tuple[str, str]:
        n_inputs = len(payload.get("inputs") or [])
        title = (
            f"Input tests — {payload.get('tests_total', 0)} test(s) on {n_inputs} input(s) "
            f"of {payload.get('forms_total', 0)} form(s)"
        )
        summary = payload.get("rationale", "")
        if payload.get("post_forms") and not payload.get("post_forms_authorized"):
            summary += (
                f" {payload['post_forms']} form(s) are sent by POST: the project does not "
                "authorize destructive testing, so their tests will be left out of the plan."
            )
        return title, summary.strip()

    # ── applying ─────────────────────────────────────────────────────────────

    def apply(self, db: Session, proposal, actor) -> str:
        if killswitch.is_halted():
            raise AgentError("scanning is halted by the kill switch")
        source = db.get(Scan, proposal.subject_id)
        if source is None:
            raise AgentError("the scan this proposal was made from no longer exists")
        target = source.target
        try:
            assert_actionable(target)
        except TargetNotActionable as e:
            raise AgentError(f"target is not actionable: {', '.join(e.reasons)}") from e
        plan_doc = plan_from_proposal(proposal.proposed, inputs.stored(source.engines))
        if not plan_doc["forms"]:
            raise AgentError("this proposal has no test the engine can send")
        has_post = any(f["method"] == "POST" for f in plan_doc["forms"])
        held = entitlements.current(db)
        # The second key is the project's, and the license must carry it: the
        # POST forms are sent only then. Without it they are left out of the
        # plan, and the plan says so.
        destructive = bool(
            has_post
            and target.project.allow_destructive
            and held.has(entitlements.Feature.SCAN_DESTRUCTIVE)
        )
        entitlements.assert_feature(
            held,
            *entitlements.plan_features(
                ScanProfile.FULL, [TestClass.INPUT_VALIDATION.value], destructive, target
            ),
        )
        plan = build_plan(
            ScanProfile.FULL,
            ScanIntensity.ACTIVE,
            target,
            destructive=destructive,
            wordlists=wordlists.load(db),
            settings=scan_settings.load(db),
            only_checks=[],
            input_test_plan=plan_doc,
            attack_classes=False,
        )
        if TestClass.INPUT_VALIDATION not in plan.test_classes:
            left = "; ".join(
                dict.fromkeys(
                    str(x.get("reason", "")) for x in plan.input_tests.get("left_out") or []
                )
            )
            raise AgentError(
                "this plan has nothing to run"
                + (f": {left}" if left else ": input validation is switched off")
            )
        scan = Scan(
            project_id=target.project_id,
            target_id=target.id,
            requested_by=actor.id,
            status=ScanStatus.AWAITING_APPROVAL,
            profile=ScanProfile.FULL,
            intensity=ScanIntensity.ACTIVE,
            severity_floor=plan.severity_floor,
            test_classes=[t.value for t in plan.test_classes],
            destructive=destructive,
            plan=plan_basis.stamp(plan.as_dict(), db, target),
        )
        db.add(scan)
        db.flush()
        forms, cases = input_tests.counts(plan.input_tests)
        audit.record(
            db,
            actor=actor,
            action="scan.plan",
            entity_type="scan",
            entity_id=scan.id,
            project_id=target.project_id,
            target_id=target.id,
            details={
                "profile": ScanProfile.FULL.value,
                "intensity": ScanIntensity.ACTIVE.value,
                "estimated_requests": plan.estimated_requests,
                "destructive": destructive,
                "checks": [t.value for t in plan.test_classes],
                "rate_per_second": plan.rate_per_second,
                "crawl": False,
                "input_tests": {"forms": forms, "tests": cases, "from_scan": str(source.id)},
                "via": "ai_proposal",
                "proposal_id": str(proposal.id),
            },
        )
        notify.scan_awaiting_approval(db, scan)
        return f"scan:{scan.id}"


def _purpose(entry: InputEntry) -> tuple[str, str]:
    """What a field holds, read off its name, label, placeholder and type."""
    words = " ".join((entry.name, entry.label, entry.placeholder, entry.autocomplete))
    for pattern, purpose, risk in _PURPOSES:
        if pattern.search(words):
            return purpose, risk
    by_kind = {
        "email": ("an e-mail address", "medium"),
        "url": ("a web address", "medium"),
        "tel": ("a phone number", "low"),
        "number": ("a number", "medium"),
        "range": ("a number", "medium"),
        "date": ("a date", "low"),
        "select": ("a choice of option", "medium"),
        "textarea": ("free text", "medium"),
        "search": ("search terms", "medium"),
    }
    return by_kind.get(entry.kind, ("text", "low"))


def plan_from_proposal(proposed: dict, inventory: list[InputEntry]) -> dict:
    """The input-test plan an approved proposal makes: its inputs grouped by
    the form that sends them, each test a case, read against the inventory
    the scan stored (an input it no longer has is left out, and said so)."""
    entries = {e.key: e for e in inventory}
    forms: dict[tuple[str, str], dict] = {}
    left_out: list[dict] = []
    for item in proposed.get("inputs") or []:
        entry = entries.get(str(item.get("key", "")))
        if entry is None or not input_tests.applicable(entry):
            left_out.append(
                {
                    "key": str(item.get("key", "")),
                    "name": str(item.get("name", "")),
                    "test": "",
                    "reason": "the input is not one the engine can send",
                }
            )
            continue
        form = forms.setdefault(
            (entry.form_method, entry.form_action),
            {
                "page": entry.page,
                "method": entry.form_method,
                "action": entry.form_action,
                "samples": {},
                "cases": [],
            },
        )
        if isinstance(item.get("sample"), str) and input_tests.keeps_rules(entry, item["sample"]):
            form["samples"][entry.name] = item["sample"]
        values = item.get("values") or {}
        for test in item.get("tests") or []:
            if test not in input_tests.applicable(entry):
                continue
            case = {
                "key": entry.key,
                "name": entry.name,
                "test": test,
                "purpose": str(item.get("purpose", ""))[:160],
            }
            if isinstance(values.get(test), str):
                case["value"] = values[test]
            form["cases"].append(case)
    return {
        "forms": [f for f in forms.values() if f["cases"]][: input_tests.MAX_FORMS],
        "left_out": left_out,
    }
