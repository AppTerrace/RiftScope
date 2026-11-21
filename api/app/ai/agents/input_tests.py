"""Input-test designer — proposes, for the inputs a scan's crawl found, what each
is for and which tests of the fixed catalog to send it.

It reads the scan's input inventory (app/scanning/inputs.py): each control's
type, label, placeholder and the rules its page states — all of it written by
the target's pages, so all of it fenced as untrusted data. For each input the
engine can send (``applicable``), it says what the field holds ("an amount of
money", "a postal code"), how much a broken rule there would matter, and which
tests of the catalog (app/scanning/input_tests.py, ``TESTS``) are worth
sending.

What it decides is which tests; what is sent is the engine's. A test outside
the catalog, or one that does not apply to the field, is dropped. Three kinds
of value may come from the model, and only these: a valid sample for a field
with a pattern, a value that breaks a pattern, and a choice the page does not
offer — each short, written with letters, digits and a few separators only
(``input_tests.proposable``), kept only when the engine's own check finds it
keeps, or breaks, exactly the rule in question
(:meth:`InputTestsAgent.finalize`), checked again when the plan is made and
again when it runs, and shown to whoever approves. What the model says in
words (a field's purpose, its reasons) is shown to people and sent nowhere.

A model's answer is read leniently and checked strictly: a slip in one field
of one input costs that field, not the proposal.

Approving the proposal makes a scan plan — input tests only — that still
AWAITS HUMAN APPROVAL before it runs; the forms sent by POST go into it only
where the project's destructive authorization allows them (the two keys). The
AI never starts a scan and never sends traffic.

Without a model configured (or licensed), the built-in proposer answers: every
test the page's own rules call for, input by input, business rules first.
"""

from __future__ import annotations

import json
import re
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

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
            # A field the page keeps from its visitor, changed: a price, a role.
            "hidden_changed",
            "readonly_changed",
            "disabled_sent",
            "below_min",
            "above_max",
            "negative_number",
            "not_an_option",
            "zero_amount",
            "decimal_places",
            "huge_number",
            "exponent_number",
            "impossible_date",
            "required_empty",
            # Rules only the page's script knows: sent where it refuses them.
            "script_required",
            "pattern_mismatch",
            "wrong_type",
            "too_long",
            "too_short",
            "script_too_long",
            "script_too_short",
            "special_characters",
            "oversized",
            # How the application reads what it is sent: last, and the first
            # to go where a field has more tests than a plan carries of one.
            "array_parameter",
            "nul_byte",
            "unicode_text",
            "duplicate_parameter",
        ]
    )
}
# The tests of how an application reads what it is sent, whatever the field.
_HOW_IT_IS_READ = frozenset({"unicode_text", "nul_byte", "duplicate_parameter", "array_parameter"})
# Values a plan may propose: for these tests the value is the point.
_PROPOSABLE = frozenset({"pattern_mismatch", "not_an_option"})

# What a field is for, read off the words of its name, label and placeholder
# by the built-in proposer: (words, purpose, risk). English and Indonesian;
# the first that matches is taken, so the specific come before the general.
_A_CHOICE = "a choice of option"
_TYPE = re.compile(r"\btype\b")
_PURPOSES: tuple[tuple[re.Pattern[str], str, str], ...] = tuple(
    (re.compile(rf"\b(?:{words})\b"), purpose, risk)
    for words, purpose, risk in (
        # The words the engine itself goes by, where a test is made for what
        # a field holds (input_tests.holds): one list, read in both places.
        (input_tests.MONEY_WORDS, "an amount of money", "high"),
        (input_tests.COUNT_WORDS, "a quantity", "high"),
        (
            "discount|coupon|voucher|promo|diskon|kupon|potongan",
            "a discount or voucher code",
            "high",
        ),
        (
            "role|roles|permission|permissions|privilege|admin|peran|hak akses|akses",
            "a role or permission",
            "high",
        ),
        ("file|filename|path|dir|directory|berkas|folder", "a file name or path", "high"),
        (
            "api ?key|apikey|secret|token|passphrase|kunci api|rahasia",
            "a key or secret",
            "medium",
        ),
        # "type" is read in a field's name only (:data:`_TYPE`): a label says
        # "type your …" of any field.
        (
            "plan|tier|level|category|status|paket|jenis|tipe|kategori|tingkat",
            _A_CHOICE,
            "medium",
        ),
        ("e ?mail|surel", "an e-mail address", "medium"),
        (
            "phone|telephone|tel|mobile|whatsapp|telepon|telp|ponsel|hp|no hp|nomor hp",
            "a phone number",
            "low",
        ),
        ("zip|zipcode|postal|postcode|kode ?pos", "a postal code", "low"),
        (input_tests.AGE_WORDS, "an age", "medium"),
        (input_tests.DATE_WORDS, "a date", "low"),
        (
            "url|website|link|homepage|callback|redirect|return|next|situs|tautan",
            "a web address",
            "medium",
        ),
        (
            "search|query|q|keyword|keywords|term|cari|pencarian|kata kunci",
            "search terms",
            "medium",
        ),
        (
            "comment|comments|message|bio|about|description|note|notes|text|body|content|review|"
            "feedback|komentar|pesan|catatan|keterangan|deskripsi|ulasan|isi|saran",
            "free text",
            "medium",
        ),
        (
            "user|username|login|handle|nick|nickname|pengguna|nama pengguna",
            "a user name",
            "medium",
        ),
        ("pass|password|passwd|kata sandi|sandi", "a password", "medium"),
        ("id|nik|ktp|npwp|ssn|passport|paspor|account|rekening", "an identifier", "medium"),
        ("address|street|city|alamat|jalan|kota|provinsi|kecamatan", "an address", "low"),
        ("name|nama|firstname|lastname|fullname", "a name", "low"),
    )
)
# What a model says in words is shown to people: kept to one line of text
# that is not markup.
_NOT_TEXT = re.compile(r"[<>`\x00-\x1f\x7f]")


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _dict(value: Any) -> dict[Any, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _plain(value: Any, cap: int) -> str:
    """A model's words as they are shown: text, on one line, cut to ``cap``."""
    if not isinstance(value, str):
        return ""
    return " ".join(_NOT_TEXT.sub(" ", value).split())[:cap]


class ProposedInput(BaseModel):
    """One input as a model answers for it. Read leniently — every field is
    checked, and cut to size, in :meth:`InputTestsAgent.finalize`."""

    id: Any = ""
    purpose: Any = ""
    risk: Any = "low"
    sample: Any = None
    tests: Any = None
    values: Any = None
    why: Any = ""


class InputTestsOut(BaseModel):
    inputs: list[ProposedInput] = Field(default_factory=list)
    rationale: Any = ""
    notes: Any = None


@dataclass
class _Gathered(AgentInput):
    """What the agent gathered, with the inventory it gathered it from: kept
    beside the prompt, never in it, so that what the model answers is checked
    against what the scan found, not against what the model was told.

    ``entries`` is by the short id each input is shown under (``i1``, ``i2``
    …). Not by its key: a key is sixteen hexadecimal digits, which the
    redaction that runs before any model — rightly — takes for a secret and
    masks, and an id a model cannot read is an answer nobody can place."""

    entries: dict[str, InputEntry] = field(default_factory=dict)
    # Whether forms a page's script sends are among what can be tested
    # (:func:`input_tests.scripted`).
    scripted: bool = False
    # Whether the scanner has a browser to ask a page what its script says
    # of a value (:func:`input_tests.asking`).
    asking: bool = False


# A form's name as a block of the prompt is labelled with it: the path is the
# target's text, and the label is written beside the fence that holds the data.
_LABEL_UNSAFE = re.compile(r"[^A-Za-z0-9/_.~%-]")


def _form_of(entry: InputEntry) -> str:
    return f"{entry.form_method} {_LABEL_UNSAFE.sub('?', entry.path)[:100]}"


def _shown(entry: InputEntry, ref: str, scripted: bool = False, asking: bool = False) -> dict:
    """One input as the model is shown it, under the id it answers with: its
    rules and the tests that apply."""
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
            # Kept from the visitor: its value is the page's to write.
            ("readonly", entry.readonly or None),
            ("disabled", entry.disabled or None),
        )
        if v is not None
    }
    return {
        "id": ref,
        "name": entry.name,
        "type": entry.kind,
        "label": entry.label,
        "placeholder": entry.placeholder,
        "rules": rules,
        "tests": input_tests.applicable(entry, scripted=scripted, asking=asking),
        # Whether a sample may be given: only a pattern is something the
        # engine's own valid value may fail to fit.
        "sample": "allowed" if entry.pattern else "not used",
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
        "For each input (answer with its 'id'): say in a few words what it holds (purpose, "
        "e.g. 'an amount of money', 'a postal code'), rate how much a broken rule there would "
        "matter (risk: "
        "high for money, quantities, prices, discounts, roles and choices that change what a "
        "user gets; medium for identity and free text shown to others; low otherwise), and "
        "choose the tests worth sending. Choose ONLY from that input's own 'tests' list; "
        "each name means:\n"
        "- required_empty: an empty value for a required field\n"
        "- too_long / too_short: one character past the page's maxlength / minlength\n"
        "- pattern_mismatch: a value the page's pattern refuses\n"
        "- wrong_type: a value not of the field's type (an email that is not one)\n"
        "- below_min / above_max: past the page's minimum / maximum\n"
        "- negative_number: -1 in a field that holds an amount, with no minimum\n"
        "- not_an_option: a choice the page does not offer\n"
        "- special_characters: quotes and angle brackets (reflection, query errors); in a "
        "form that keeps what it is sent, the value is also looked for on other pages\n"
        "- oversized: a 5,000-character value where the page gives no maxlength\n"
        "Where the page states no rule, by what the field holds:\n"
        "- zero_amount / huge_number / decimal_places / exponent_number: 0, twenty digits, "
        "1.005 and 1e3 in a field that holds an amount or a count\n"
        "- impossible_date: 2023-02-31 in a date typed as text\n"
        "- unicode_text / nul_byte / duplicate_parameter / array_parameter: how the "
        "application reads what it is sent (one field of a form is usually enough)\n"
        "Rules only the page's script would know (offered only where the scanner can ask "
        "the page; each is sent only if the page's own script is seen to refuse it):\n"
        "- script_required / script_too_short / script_too_long: an empty value, a single "
        "character, 300 characters, in a field whose markup states no such rule — choose "
        "them for fields a single-page application is likely to check in its script\n"
        "A field the page keeps from its visitor (type hidden, or readonly / disabled in "
        "its rules) has only these, which send it with another value of the same kind:\n"
        "- hidden_changed / readonly_changed / disabled_sent: choose them where the field "
        "decides something — a price, a total, a role, a plan, a state — not for a field "
        "that only carries display settings\n"
        f"At most {input_tests.MAX_TESTS_PER_FIELD} tests an input. "
        "Prefer business rules (amounts, choices), fields the page fixes that decide what a "
        "user gets, and fields whose value is shown back to users. Skip tests that would "
        "only repeat what another field of the same form "
        "already shows. Three values may be given, and no others. 'sample': a VALID value "
        "for a field that has a pattern (where 'sample' says allowed), for the engine to "
        "send in that field while it tests the others. In 'values': the value to send for "
        "pattern_mismatch (one the pattern refuses) and for not_an_option (a choice not "
        "among the options, e.g. a plan or a role the page does not offer). Each value: at "
        "most 64 characters, written with letters, digits, spaces and . , : @ + / # - _ "
        "only — no quotes, brackets or other punctuation; anything else is dropped. The "
        "engine makes every other value itself, checks these, and a person approves the "
        "plan before anything is sent."
    )
    schema_hint = (
        '{"inputs": [{"id": "i1", "purpose": "…", "risk": "low|medium|high", '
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
        entries = inputs.stored(scan)
        if not entries:
            raise AgentError(
                "this scan has no input inventory: run a scan with a crawl (with rendering, "
                "for a single-page application) and propose from that one"
            )
        # On a target the scan signs in to, a password is not the engine's to
        # send: it would be set for the account the scan itself uses.
        scripted = input_tests.scripted(target)
        asking = input_tests.asking()
        with_tests = input_tests.testable(entries, _signs_in(target), scripted, asking)
        testable = [e for e in entries if e.key in with_tests]
        if not testable:
            ways = Counter(e.submit for e in entries)
            raise AgentError(
                f"none of the {len(entries)} input(s) this scan found can be tested by the "
                f"engine: {ways.get(inputs.SUBMIT_SCRIPT, 0)} are sent by the page's own "
                f"script, {ways.get(inputs.SUBMIT_ELSEWHERE, 0)} go to another site, and the "
                "rest are hidden or disabled fields, or in a form that is left alone (a "
                "login, an upload, one named for what it does)"
                + (
                    ""
                    if scripted
                    else ". A form its page's script sends is tested where the project "
                    "authorizes destructive testing and the scanner has a browser"
                )
            )
        settings = get_settings()
        counts: Counter[str] = Counter()
        blocks: list[tuple[str, str]] = []
        # One block per form, its testable inputs one JSON line each: the
        # model sees the fields of a form together, as a visitor does.
        refs = {f"i{n}": e for n, e in enumerate(testable, 1)}
        by_form: dict[str, list[tuple[str, InputEntry]]] = {}
        for ref, e in refs.items():
            by_form.setdefault(_form_of(e), []).append((ref, e))
        for form, members in by_form.items():
            text = "\n".join(
                json.dumps(_shown(e, ref, scripted, asking), ensure_ascii=False)
                for ref, e in members
            )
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
            "signed_in_scan": _signs_in(target),
            # Forms a page's script sends: tested through the scan's browser.
            "script_forms": len(
                {(e.form_method, e.form_action) for e in testable if input_tests.sent_by_script(e)}
            ),
        }
        return _Gathered(
            subject_id=scan.id,
            project_id=scan.project_id,
            data_blocks=blocks,
            context=context,
            redaction=dict(counts),
            entries=refs,
            scripted=scripted,
            asking=asking,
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
        notes: list[Any] = []
        for part in parts:
            merged.extend(part.get("inputs") or [])
            if isinstance(part.get("notes"), list):
                notes.extend(part["notes"])
        if len(parts) < total:
            notes.append(
                f"{len(parts)} of {total} parts of the inventory were designed for"
                + (f": {stopped}" if stopped else "")
            )
        rationale = " ".join(_plain(p.get("rationale"), 2000) for p in parts)
        return {"inputs": merged, "rationale": rationale.strip()[:2000], "notes": notes[:20]}

    # ── the built-in proposer ────────────────────────────────────────────────

    def heuristic(self, inp: AgentInput) -> dict:
        entries = inp.entries if isinstance(inp, _Gathered) else {}
        proposed: list[dict] = []
        # How an application reads what it is sent (a field twice, as a list,
        # with a NUL byte) is one parser's doing: asked of one field a form.
        read_once: set[tuple[str, str]] = set()
        for ref, entry in entries.items():
            purpose, risk = _purpose(entry)
            can = input_tests.applicable(
                entry,
                scripted=getattr(inp, "scripted", False),
                asking=getattr(inp, "asking", False),
            )
            form = (entry.form_method, entry.form_action)
            if form in read_once:
                can = [t for t in can if t not in _HOW_IT_IS_READ]
            elif _HOW_IT_IS_READ & set(can):
                read_once.add(form)
            tests = _bounded(can)
            if any(input_tests.TESTS[t].business for t in tests) and risk == "low":
                risk = "medium"
            proposed.append(
                {
                    "id": ref,
                    "purpose": purpose,
                    "risk": risk,
                    "sample": None,
                    "tests": tests,
                    "values": {},
                    "why": "",
                }
            )
        return {
            "inputs": proposed,
            "rationale": (
                "Built-in proposer: each input is given every test its page's rules call for "
                "(what it marks required, its lengths, pattern, type, range and options), the "
                "tests of what it holds where the page states no rule (an amount of zero, a "
                "date that does not exist), and — for a field the page keeps from its visitor "
                "— that field with another value; the fields that hold amounts and choices "
                "first. A model-backed proposal can say more about what each field is for and "
                "leave out what repeats. How an application reads what it is sent (a field "
                "twice, as a list, with a NUL byte) is asked of one field of each form."
            ),
            "notes": [],
        }

    # ── checking what was proposed ───────────────────────────────────────────

    def finalize(self, payload: dict, inp: AgentInput) -> dict:
        """Keep what the engine can send: inputs of the inventory, tests of the
        catalog that apply to them, values the engine's own checks accept —
        within the run's bounds, the riskiest first. Whatever else an answer
        holds is dropped here, and counted."""
        entries = inp.entries if isinstance(inp, _Gathered) else {}
        kept: list[dict] = []
        seen: set[str] = set()
        dropped_tests = dropped_inputs = dropped_values = dropped_per_field = 0
        for raw in _list(payload.get("inputs")):
            entry = entries.get(_text(raw.get("id")).strip())
            if entry is None or entry.key in seen:
                dropped_inputs += 1
                continue
            seen.add(entry.key)
            can = input_tests.applicable(
                entry,
                scripted=getattr(inp, "scripted", False),
                asking=getattr(inp, "asking", False),
            )
            asked = _list(raw.get("tests"))
            tests = [t for t in dict.fromkeys(t for t in asked if isinstance(t, str)) if t in can]
            dropped_tests += len(asked) - len(tests)
            if not tests:
                continue
            values = {}
            for test, value in _dict(raw.get("values")).items():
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
            if sample is not None and not input_tests.takes_sample(entry, sample):
                sample, dropped_values = None, dropped_values + (1 if sample else 0)
            # A field's own bound, the tests that matter most first.
            dropped_per_field += len(tests) - len(_bounded(tests))
            tests = _bounded(tests)
            risk = _text(raw.get("risk")).lower()
            kept.append(
                {
                    "key": entry.key,
                    "name": entry.name,
                    "label": entry.label or entry.placeholder,
                    "kind": entry.kind,
                    # A form its page's script sends is never sent by GET.
                    "method": "POST" if input_tests.sent_by_script(entry) else entry.form_method,
                    **(
                        {"sent_by": input_tests.SCRIPT} if input_tests.sent_by_script(entry) else {}
                    ),
                    "action": entry.form_action,
                    "page": entry.page,
                    "path": entry.path,
                    "purpose": _plain(raw.get("purpose"), 80),
                    "risk": "high"
                    if risk == "critical"
                    else risk
                    if risk in _RISK_ORDER
                    else "low",
                    "sample": sample,
                    "tests": tests,
                    "values": values,
                    "why": _plain(raw.get("why"), 300),
                }
            )
        kept.sort(key=lambda x: _RISK_ORDER[x["risk"]])
        # The run's bounds: forms and tests, the riskiest inputs first.
        forms: list[str] = []
        budget = input_tests.MAX_CASES
        bounded: list[dict] = []
        over = dropped_per_field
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
            bounded.append(
                {
                    **item,
                    "tests": take,
                    "values": {t: v for t, v in item["values"].items() if t in take},
                }
            )
        notes = [
            text for text in (_plain(n, 300) for n in _list(payload.get("notes"))[:10]) if text
        ]
        if dropped_inputs:
            notes.append(f"{dropped_inputs} proposed input(s) were not in the inventory: left out")
        if dropped_tests:
            notes.append(
                f"{dropped_tests} proposed test(s) were not in the catalog or did not apply to "
                "their field: left out"
            )
        if dropped_values:
            notes.append(
                f"{dropped_values} proposed value(s) were not ones a plan may carry, or did not "
                "break (or keep) the rule they were for: the engine makes its own"
            )
        if over:
            notes.append(
                f"{over} test(s) past the run's bounds ({input_tests.MAX_CASES} tests on "
                f"{input_tests.MAX_FORMS} forms, {input_tests.MAX_TESTS_PER_FIELD} a field) "
                "were left out, the lowest-risk first"
            )
        tests_total = sum(len(i["tests"]) for i in bounded)
        post_forms = len({i["action"] for i in bounded if i["method"] == "POST"})
        return {
            "inputs": bounded,
            "rationale": _plain(payload.get("rationale"), 2000),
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
        # What approving it comes to. (Its reasons are the proposal's
        # rationale, shown with it.)
        summary = "Approving plans a scan of these tests, which waits for approval itself."
        if payload.get("post_forms") and not payload.get("post_forms_authorized"):
            summary += (
                f" {payload['post_forms']} form(s) are sent by POST: the project does not "
                "authorize destructive testing, so their tests will be left out of the plan."
            )
        elif payload.get("post_forms"):
            summary += (
                f" {payload['post_forms']} form(s) are sent by POST: that scan submits each "
                "of them — once with valid values, once per test — and each submission does "
                "what the form does."
            )
        return title, summary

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
        plan_doc = plan_from_proposal(
            proposal.proposed,
            inputs.stored(source),
            _signs_in(target),
            _crawled(source),
            scripted=input_tests.scripted(target),
            asking=input_tests.asking(),
        )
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


_words = input_tests.words_of


def _bounded(tests: list[str]) -> list[str]:
    """A field's tests in the order they matter, as many as a plan carries
    of one field."""
    ordered = sorted(tests, key=lambda t: _TEST_ORDER.get(t, 99))
    return ordered[: input_tests.MAX_TESTS_PER_FIELD]


def _purpose(entry: InputEntry) -> tuple[str, str]:
    """What a field holds, read off its name, label, placeholder and type."""
    words = _words(entry.name, entry.label, entry.placeholder, entry.autocomplete)
    named = _words(entry.name)
    for pattern, purpose, risk in _PURPOSES:
        if pattern.search(words) or (purpose == _A_CHOICE and _TYPE.search(named)):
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
        "password": ("a password", "medium"),
    }
    return by_kind.get(entry.kind, ("", "low"))


def _signs_in(target: Any) -> bool:
    return target.auth_kind not in (None, TargetAuthKind.NONE)


def _crawled(scan: Scan) -> list[str]:
    """The pages the scan's crawl handed to the per-page checks, as
    addresses of the target."""
    target = scan.target
    crawl = (scan.engines or {}).get("crawl") or {}
    out: list[str] = []
    for path in crawl.get("pages") or []:
        if isinstance(path, str) and path.startswith("/") and target is not None:
            out.append(urljoin(target.base_url, path))
    return out


def plan_from_proposal(
    proposed: dict,
    inventory: list[InputEntry],
    signed_in: bool = False,
    pages: list[str] | tuple[str, ...] = (),
    scripted: bool = False,
    asking: bool = False,
) -> dict:
    """The input-test plan an approved proposal makes: its inputs grouped by
    the form that sends them, each test a case, read against the inventory
    the scan stored (an input it no longer has is left out, and said so).

    A form of the plan: the page it is on, its method and address; ``cases``
    (``key``, ``name``, ``test`` and, where the plan carries one, ``value``),
    a field's tests together; ``samples`` and ``purposes`` by field name; and
    ``conceal``, the fields of the form a browser showed to be kept from the
    visitor, which the engine leaves as the page has them. ``signed_in``: the
    scan of this plan signs in to its target, and tests no password — and its
    forms sent by POST are also sent as another site would send them
    (``form_tests``). ``pages``: the pages the scan's crawl found, which —
    with those it found inputs on — are read again when the tests are done
    (``sweep``)."""
    entries = {e.key: e for e in inventory}
    with_tests = input_tests.testable(inventory, signed_in, scripted, asking)
    forms: dict[tuple[str, str], dict] = {}
    left_out: list[dict] = []
    for item in _list(proposed.get("inputs")):
        if not isinstance(item, dict):
            continue
        entry = entries.get(_text(item.get("key")))
        can = with_tests.get(entry.key, []) if entry is not None else []
        if entry is None or not can:
            left_out.append(
                {
                    "key": str(item.get("key", ""))[:64],
                    "name": str(item.get("name", ""))[:100],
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
                # A form its page's script sends: the scan's browser is
                # asked what the script sends, and the engine sends that.
                # Never a GET, so both keys; found again on its page by
                # the fields it holds.
                **(
                    {
                        "method": "POST",
                        "sent_by": input_tests.SCRIPT,
                        "fields": sorted(
                            {
                                e.name
                                for e in inventory
                                if e.name
                                and (e.form_method, e.form_action)
                                == (entry.form_method, entry.form_action)
                            }
                        )[:60],
                    }
                    if input_tests.sent_by_script(entry)
                    else {}
                ),
                "samples": {},
                "purposes": {},
                "conceal": sorted(
                    e.name
                    for e in inventory
                    if e.name
                    and e.visible is False
                    and e.kind != "hidden"
                    and (e.form_method, e.form_action) == (entry.form_method, entry.form_action)
                ),
                "cases": [],
            },
        )
        if input_tests.takes_sample(entry, item.get("sample")):
            form["samples"][entry.name] = item["sample"]
        if _plain(item.get("purpose"), 80):
            form["purposes"][entry.name] = _plain(item.get("purpose"), 80)
        values = _dict(item.get("values"))
        for test in dict.fromkeys(t for t in _list(item.get("tests")) if isinstance(t, str)):
            if test not in can:
                continue
            case = {"key": entry.key, "name": entry.name, "test": test}
            value = values.get(test)
            if (
                test in _PROPOSABLE
                and isinstance(value, str)
                and input_tests.case_value(test, entry, value) == value
            ):
                case["value"] = value
            form["cases"].append(case)
    planned = [f for f in forms.values() if f["cases"]][: input_tests.MAX_FORMS]
    for form in planned:
        if signed_in and form["method"] == "POST" and not form.get("sent_by"):
            # A form that changes something for a signed-in visitor is also
            # sent as another site would send it (input_tests._forgery_tests).
            form["form_tests"] = [input_tests.FORGERY]
    return {
        "forms": planned,
        "left_out": left_out,
        # Tests of rules only a page's script knows are in it: the run asks
        # each such page, in the scan's browser, before it sends any of them.
        **(
            {"asks_page": True}
            if any(input_tests.TESTS[c["test"]].asked for form in planned for c in form["cases"])
            else {}
        ),
        # The pages the scan found inputs on, read once more when the tests
        # are done: a value a form keeps is as often shown on another page.
        "sweep": list(dict.fromkeys([*pages, *(e.page for e in inventory if e.page)]))[
            : input_tests.MAX_SWEEP_PAGES
        ],
    }
