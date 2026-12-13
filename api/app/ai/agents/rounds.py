"""Round designer — proposes what the next round of a pentest holds.

A pentest (app/pentests.py) is a chain of scans. After each, this agent reads
what the rounds so far found — the pages and their parameters, the forms, the
approved functions, what each family of tests did and how it ended, the
findings, and what the coverage matrix still shows as untested — and proposes
the next round: which families of tests to run, on which pages and forms, and
why; and what it leaves for a person.

It chooses from a fixed list (app/scanning/families.py) and from what the
engine itself found. A family that is not on the list, or that cannot run for
this target now (no destructive authorization, an engine that is not
installed), is dropped and said so; a page or a form is named by the short
reference it was shown under, and a reference that names none is dropped.
The model writes no address, no parameter, no value and no request: every one
of those is the engine's, read from its own crawl. What it says in words
(why a family, what is left for a person) is shown to people and sent nowhere.

Everything it reads was written by the target — paths, parameter names,
labels, error text — and all of it is fenced as untrusted data.

Approving the proposal makes one scan plan, the round, which still AWAITS
HUMAN APPROVAL before it runs; what sends state-changing requests goes into it
only where the project's destructive authorization allows (the two keys). The
AI never starts a scan and never sends traffic.

Without a model configured (or licensed), the built-in proposer answers: every
family that can run and has not been taken to its end, on every page and form.
"""

from __future__ import annotations

import json
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import entitlements, methodology, pentests
from app.ai.agents.base import Agent, AgentError, AgentInput
from app.ai.agents.input_tests import _dict, _list, _plain, _text
from app.ai.redaction import redact
from app.ai.types import AgentKind
from app.config import get_settings
from app.enums import CatalogFunctionStatus
from app.models import CatalogFunction, Finding, Pentest, Scan
from app.pentests import FoundForm, Taken
from app.rbac import Permission
from app.scanning import api_attacks, families
from app.scanning.families import Family, Situation

# What a model is shown of each kind, at most: a site of a thousand pages is
# designed for from the first of them, and the proposal says so.
MAX_PAGES_SHOWN = 150
MAX_FORMS_SHOWN = 60
MAX_FUNCTIONS_SHOWN = 80
MAX_FINDINGS_SHOWN = 60
MAX_GAPS_SHOWN = 60
MAX_LEFT_FOR_PERSON = 10

_OPEN_CASES = (
    methodology.NOT_TESTED,
    methodology.PARTLY_TESTED,
    methodology.INCOMPLETE,
)


class ProposedFamily(BaseModel):
    """One family as a model answers for it. Read leniently — checked, and
    cut to size, in :meth:`RoundDesignerAgent.finalize`."""

    family: Any = ""
    why: Any = ""


class RoundOut(BaseModel):
    """A round as a model answers for it, read leniently: a slip in one
    entry costs that entry, not the proposal."""

    families: Any = None
    pages: Any = None
    forms: Any = None
    left_for_person: Any = None
    rationale: Any = ""
    notes: Any = None


@dataclass
class _Gathered(AgentInput):
    """What the agent gathered, with what it gathered it from: kept beside
    the prompt, never in it, so that what the model answers is checked
    against what the rounds found, not against what the model was told."""

    round: int = 1
    candidates: dict[str, Family] = field(default_factory=dict)
    how_far: dict[str, Taken] = field(default_factory=dict)
    not_available: dict[str, str] = field(default_factory=dict)
    pages: dict[str, dict[str, Any]] = field(default_factory=dict)  # by reference (p1 …)
    forms: dict[str, FoundForm] = field(default_factory=dict)  # by reference (f1 …)
    situation: Situation = field(default_factory=Situation)
    pages_total: int = 0
    forms_total: int = 0


def _load(db: Session, pentest_id: uuid.UUID) -> Pentest:
    pentest = db.get(Pentest, pentest_id)
    if pentest is None:
        raise AgentError("pentest not found")
    return pentest


def _last_round(scans: list[Scan]) -> Scan | None:
    return next((s for s in reversed(scans) if pentests.ran(s)), None)


def _round_lines(scan: Scan) -> list[str]:
    """What one round did, a line a coverage entry: its key, what it sent,
    what it found and how it ended."""
    lines = []
    for key, entry in (scan.engines or {}).items():
        if not isinstance(entry, dict):
            continue
        lines.append(
            json.dumps(
                {
                    "ran": key,
                    "requests": int(entry.get("requests") or 0),
                    "findings": int(entry.get("findings") or 0),
                    "ended": "complete" if entry.get("complete") else "incomplete",
                    "detail": str(entry.get("detail") or "")[:240],
                },
                ensure_ascii=False,
            )
        )
    if scan.partial_reason:
        lines.append(json.dumps({"round": "partial", "why": scan.partial_reason[:300]}))
    return lines


class RoundDesignerAgent(Agent):
    kind = AgentKind.ROUND_DESIGNER
    title = "Round designer"
    description = (
        "Propose the next round of a pentest: which families of tests to run, on which "
        "pages and forms, from what the rounds so far found."
    )
    subject_type = "pentest"
    apply_permission = Permission.SCANS_RUN
    output_model = RoundOut
    max_output_tokens = 2500
    minutes_saved = 60
    task_instructions = (
        "Design the next round of an authorized penetration test of one web application. "
        "Earlier rounds have been run by a scanning engine; below is what they found — the "
        "pages, the forms, the approved API functions, what each family of tests did, the "
        "findings, and the test cases still open. A person reviews your proposal and then "
        "the plan made from it before anything is sent.\n\n"
        "Choose which FAMILIES of tests the next round runs. Choose ONLY from the list "
        "'families' in the facts, by its 'family'; each says what it does to the target and how "
        "far earlier rounds took it ('tries', 'done', 'last'). Leave out a family that was "
        "taken to its end and found nothing new to follow up. Run again a family that was "
        "cut short only if the reason given could be different this time. Prefer what the "
        "findings and the open test cases point at: a parameter that reflected or raised an "
        "error is worth the injection families on its page; a form that keeps what it is "
        "sent is worth input tests; a login is worth the default-password family.\n\n"
        "A family marked 'both_keys' changes state on the target: say in 'why' what makes "
        "it worth that. 'pages': the references (p1, p2 …) of the pages the attack "
        "families are given — leave it empty for all of them; name a few when only a few "
        "take input worth attacking. 'forms': the references (f1, f2 …) of the forms the "
        "input tests cover — empty for all.\n\n"
        "'left_for_person': what a scanner cannot do here and a tester should — business "
        "logic, a multi-step flow, a role this scan does not have, anything the open test "
        f"cases name that no family serves. At most {MAX_LEFT_FOR_PERSON} short lines. You "
        "write no address, parameter or value: the engine uses what it found itself."
    )
    schema_hint = (
        '{"families": [{"family": "…", "why": "…"}], "pages": ["p1"], "forms": ["f1"], '
        '"left_for_person": ["…"], "rationale": "…", "notes": ["…"]}'
    )

    # ── gathering ────────────────────────────────────────────────────────────

    def gather(self, db: Session, subject_id: uuid.UUID) -> AgentInput:
        pentest = _load(db, subject_id)
        target = pentest.target
        if why := pentests.refusal(target):
            raise AgentError(why)
        if pentest.status != pentests.OPEN:
            raise AgentError("this pentest is closed: start a new one to run more rounds")
        scans = pentests.rounds(db, pentest.id)
        waiting = pentests.unfinished(scans)
        if waiting is not None:
            raise AgentError(
                f"round {waiting.round} of this pentest has not finished "
                f"({waiting.status.value.replace('_', ' ')}): the next round is designed "
                "from its results"
            )
        s = pentests.situation(db, pentest, target)
        candidates: dict[str, Family] = {}
        not_available: dict[str, str] = {}
        how_far: dict[str, Taken] = {}
        for family in families.FAMILIES.values():
            why = families.unavailable(family, s)
            if why:
                not_available[family.key] = why
                continue
            candidates[family.key] = family
            how_far[family.key] = pentests.taken(scans, family, both_keys=s.destructive)
        known_pages = pentests.site_map(db, pentest, target)
        found_forms = pentests.forms(pentests.inventory_scan(db, pentest), target)
        pages = {f"p{n}": p for n, p in enumerate(known_pages[:MAX_PAGES_SHOWN], 1)}
        forms = {f"f{n}": f for n, f in enumerate(found_forms[:MAX_FORMS_SHOWN], 1)}

        settings = get_settings()
        counts: Counter[str] = Counter()
        blocks: list[tuple[str, str]] = []

        def block(label: str, lines: list[str]) -> None:
            if not lines:
                return
            r = redact("\n".join(lines), redact_pii=settings.ai_redact_pii)
            counts.update(r.hits)
            blocks.append((label, r.text))

        block(
            "pages the crawl was served",
            [
                json.dumps(
                    {"ref": ref, "path": p["path"], "params": p["params"][:12]},
                    ensure_ascii=False,
                )
                for ref, p in pages.items()
            ],
        )
        block(
            "forms the engine can test",
            [
                json.dumps(
                    {
                        "ref": ref,
                        "method": f.method,
                        "page": _path(f.page),
                        "sends_to": _path(f.action),
                        "fields": list(f.fields[:15]),
                    },
                    ensure_ascii=False,
                )
                for ref, f in forms.items()
            ],
        )
        if s.functions:
            functions = db.scalars(
                select(CatalogFunction)
                .where(
                    CatalogFunction.target_id == target.id,
                    CatalogFunction.status == CatalogFunctionStatus.APPROVED,
                )
                .order_by(CatalogFunction.path, CatalogFunction.method)
                .limit(MAX_FUNCTIONS_SHOWN)
            ).all()
            block(
                "approved functions of the API",
                [
                    json.dumps(
                        {"method": fn.method, "path": fn.path, "name": fn.name[:80]},
                        ensure_ascii=False,
                    )
                    for fn in functions
                ],
            )
        # What the application's own design says to go after, as a person
        # approved it (app/ai/agents/brief.py), and how its rules stand.
        from app.ai.agents import brief as design_brief
        from app.design import rules as design_rules

        approved_brief = design_brief.current(db, target.id)
        if approved_brief and approved_brief.get("hypotheses"):
            block(
                "what the application's design says to go after",
                [
                    json.dumps(
                        {
                            "rule": h.get("rule"),
                            "says": str(h.get("says", ""))[:200],
                            "try": str(h.get("attack", ""))[:200],
                            "family": h.get("family"),
                            "needs_both_keys": bool(h.get("both_keys")),
                            "priority": h.get("priority"),
                        },
                        ensure_ascii=False,
                    )
                    for h in approved_brief["hypotheses"][:40]
                ],
            )
        rule_ledger = design_rules.ledger(db, target.id, scans)
        if rule_ledger["total"]:
            context_rules = {"rules_of_the_design": rule_ledger["total"], **rule_ledger["counts"]}
        else:
            context_rules = {}
        last = _last_round(scans)
        if last is not None:
            block(f"what round {last.round} did", _round_lines(last))
        round_ids = [s_.id for s_ in scans]
        if round_ids:
            findings = db.scalars(
                select(Finding)
                .where(Finding.target_id == target.id, Finding.last_scan_id.in_(round_ids))
                .order_by(Finding.created_at.desc())
                .limit(MAX_FINDINGS_SHOWN)
            ).all()
            block(
                "findings of the rounds so far",
                [
                    json.dumps(
                        {
                            "severity": f.severity.value,
                            "title": f.title[:120],
                            "where": (f.endpoint or "")[:120],
                            "parameter": (f.param or "")[:60],
                            "from": f.test_class,
                        },
                        ensure_ascii=False,
                    )
                    for f in findings
                ],
            )
        open_cases = [
            row
            for row in methodology.status_for(db, target, pentest_id=pentest.id)
            if row["status"] in _OPEN_CASES
        ]
        block(
            "test cases still open",
            [
                json.dumps(
                    {
                        "case": row["id"],
                        "title": row["title"],
                        "stands": row["status"],
                        "needs": row["needs"][:3],
                    },
                    ensure_ascii=False,
                )
                for row in open_cases[:MAX_GAPS_SHOWN]
            ],
        )
        number = pentests.next_round(db, pentest.id)
        context = {
            "target_type": target.type.value,
            "tech_stack": target.tech_stack.value,
            "round": number,
            "rounds_run": sum(1 for s_ in scans if pentests.ran(s_)),
            "signed_in_scan": pentests.signs_in(target),
            "destructive_authorized": s.destructive,
            # How the rules of the application's design stand, where it has any.
            **({"design_rules": context_rules} if context_rules else {}),
            "families": [
                {
                    # Not "key": the boundary reads a long value under that
                    # name as a secret and masks it (app/redaction.py), and a
                    # model cannot propose a family whose name it never saw.
                    "family": f.key,
                    "title": f.title,
                    "does": f.does,
                    "both_keys": f.both_keys,
                    "tries": how_far[f.key].tries,
                    "done": how_far[f.key].done,
                    "last": how_far[f.key].last_detail,
                    "findings": how_far[f.key].findings,
                }
                for f in candidates.values()
            ],
            "not_available": [{"family": key, "why": why} for key, why in not_available.items()],
            "pages_found": len(known_pages),
            "pages_shown": len(pages),
            "forms_found": len(found_forms),
            "forms_shown": len(forms),
            "open_test_cases": len(open_cases),
        }
        return _Gathered(
            subject_id=pentest.id,
            project_id=pentest.project_id,
            data_blocks=blocks,
            context=context,
            redaction=dict(counts),
            round=number,
            candidates=candidates,
            how_far=how_far,
            not_available=not_available,
            pages=pages,
            forms=forms,
            situation=s,
            pages_total=len(known_pages),
            forms_total=len(found_forms),
        )

    def subject_state(self, db: Session, subject_id: uuid.UUID) -> dict | None:
        pentest = db.get(Pentest, subject_id)
        if pentest is None:
            return None
        scans = pentests.rounds(db, pentest.id)
        return {
            "pentest": pentest.status,
            "rounds": len(scans),
            "last_round": scans[-1].status.value if scans else "",
        }

    # ── the built-in proposer ────────────────────────────────────────────────

    def heuristic(self, inp: AgentInput) -> dict:
        g = inp if isinstance(inp, _Gathered) else _Gathered(inp.subject_id, inp.project_id)
        chosen = []
        for key in g.candidates:
            t = g.how_far.get(key, Taken())
            if not pentests.worth_another_round(t):
                continue
            chosen.append(
                {
                    "family": key,
                    "why": (
                        "not run in this pentest yet"
                        if not t.tries
                        else f"round {t.last_round} did not take it to its end"
                        + (f" ({t.last_detail})" if t.last_detail else "")
                    ),
                }
            )
        if not chosen:
            raise AgentError(
                "nothing is left that the engine can do in this pentest: every family "
                "that can run for this target has been taken to its end, or was cut short "
                f"{pentests.MAX_TRIES} times. What remains is a person's — the coverage "
                "matrix lists it — and the pentest can be closed when they are done"
            )
        return {
            "families": chosen,
            "pages": [],
            "forms": [],
            "left_for_person": [],
            "rationale": (
                "Built-in proposer: every family of tests that can run for this target and "
                "has not been taken to its end in this pentest, on every page and form the "
                "rounds found. A model-backed proposal can choose among them from what the "
                "findings point at, and say what is left for a person."
            ),
            "notes": [],
        }

    # ── checking what was proposed ───────────────────────────────────────────

    def finalize(self, payload: dict, inp: AgentInput) -> dict:
        """Keep what a round can hold: families of the list that can run now,
        pages and forms the rounds themselves found. Whatever else an answer
        holds is dropped here, and counted."""
        g = inp if isinstance(inp, _Gathered) else _Gathered(inp.subject_id, inp.project_id)
        chosen: list[dict[str, Any]] = []
        seen: set[str] = set()
        unknown = 0
        refused: list[str] = []
        for raw in _list(payload.get("families")):
            key = _text(_dict(raw).get("family")).strip().lower()
            if key and key in seen:
                continue
            family = g.candidates.get(key)
            if family is None:
                if key in g.not_available:
                    refused.append(key)
                else:
                    unknown += 1
                continue
            seen.add(key)
            t = g.how_far.get(key, Taken())
            chosen.append(
                {
                    "family": family.key,
                    "title": family.title,
                    "does": family.does,
                    "effects": families.effects(family),
                    "both_keys": family.both_keys,
                    "tries": t.tries,
                    "why": _plain(_dict(raw).get("why"), 300),
                }
            )
        if not chosen:
            raise AgentError(
                "the proposal names no family of tests this round can run: nothing to plan"
            )
        # In the list's own order, so that a round reads the same whoever
        # proposed it.
        order = list(families.FAMILIES)
        chosen.sort(key=lambda c: order.index(c["family"]))
        kinds = {g.candidates[c["family"]].kind for c in chosen}
        attacks_pages = any(
            g.candidates[c["family"]].attack is not None
            and g.candidates[c["family"]].attack not in api_attacks.API_ONLY
            for c in chosen
        )
        crawls = families.RECON in kinds

        def resolve(refs: Any, known: dict[str, Any]) -> tuple[list[str], int]:
            asked = [r.strip().lower() for r in _list(refs) if isinstance(r, str)]
            kept = [r for r in dict.fromkeys(asked) if r in known]
            return kept, len(asked) - len(kept)

        page_refs, dropped_pages = resolve(payload.get("pages"), g.pages)
        form_refs, dropped_forms = resolve(payload.get("forms"), g.forms)
        all_pages = not page_refs
        all_forms = not form_refs
        pages = (
            [{"ref": ref, **p} for ref, p in g.pages.items() if all_pages or ref in page_refs]
            if attacks_pages and not crawls
            else []
        )
        forms = (
            [
                {
                    "ref": ref,
                    "method": f.method,
                    "action": f.action,
                    "page": f.page,
                    "fields": list(f.fields[:15]),
                    "tests": f.tests,
                    **({"script": True} if f.script else {}),
                }
                for ref, f in g.forms.items()
                if all_forms or ref in form_refs
            ]
            if families.INPUTS in kinds
            else []
        )
        notes = [
            text for text in (_plain(n, 300) for n in _list(payload.get("notes"))[:10]) if text
        ]
        if unknown:
            notes.append(
                f"{unknown} proposed family(ies) are not on the list of what a round can "
                "hold: left out"
            )
        for key in dict.fromkeys(refused):
            notes.append(
                f"{families.FAMILIES[key].title} was proposed and cannot run: "
                f"{g.not_available[key]}"
            )
        if dropped_pages or dropped_forms:
            notes.append(
                f"{dropped_pages + dropped_forms} reference(s) named no page or form the "
                "rounds found: left out"
            )
        if attacks_pages and not crawls and all_pages and g.pages_total > len(g.pages):
            notes.append(
                f"the rounds found {g.pages_total} pages; a round goes back to the first "
                f"{len(g.pages)} of them"
            )
        if bound := families.request_note([g.candidates[c["family"]] for c in chosen]):
            notes.append("Bounds: " + bound)
        left = [
            text
            for text in (
                _plain(x, 300) for x in _list(payload.get("left_for_person"))[:MAX_LEFT_FOR_PERSON]
            )
            if text
        ]
        return {
            "round": g.round,
            "families": chosen,
            "pages": pages,
            "pages_all": bool(pages) and all_pages,
            "pages_total": g.pages_total,
            "forms": forms,
            "forms_all": bool(forms) and all_forms,
            "forms_total": g.forms_total,
            "destructive": g.situation.destructive
            and any(c["both_keys"] for c in chosen)
            or (
                g.situation.destructive
                and families.INPUTS in kinds
                and any(f["method"] == "POST" or f.get("script") for f in forms)
            ),
            "not_available": [
                {"family": key, "title": families.FAMILIES[key].title, "reason": why}
                for key, why in g.not_available.items()
            ],
            "left_for_person": left,
            "rationale": _plain(payload.get("rationale"), 2000),
            "notes": notes,
        }

    def summarize(self, payload: dict, inp: AgentInput) -> tuple[str, str]:
        chosen = payload.get("families") or []
        names = ", ".join(c["title"] for c in chosen[:4]) + (" …" if len(chosen) > 4 else "")
        title = f"Round {payload.get('round', '?')} — {names}"
        summary = (
            "Approving plans this round as a scan, which waits for approval itself before "
            "anything is sent."
        )
        if payload.get("destructive"):
            changing = [c["title"] for c in chosen if c.get("both_keys")]
            summary += (
                " It sends state-changing requests under the project's destructive "
                "authorization"
                + (f" ({', '.join(changing)})" if changing else " (forms sent by POST)")
                + ": the plan says what each does to the target."
            )
        return title, summary

    # ── applying ─────────────────────────────────────────────────────────────

    def round_plan(self, db: Session, proposal) -> tuple[Pentest, pentests.RoundPlan]:
        """The plan this proposal makes as things stand now. Writes nothing:
        it is what approving would plan, and what a person is shown first."""
        pentest = db.get(Pentest, proposal.subject_id)
        if pentest is None:
            raise AgentError("the pentest this proposal was made for no longer exists")
        target = pentest.target
        if why := pentests.refuse_now(db, pentest, target):
            raise AgentError(why)
        proposed = proposal.proposed or {}
        keys = [_text(_dict(c).get("family")) for c in _list(proposed.get("families"))]
        page_urls = (
            None
            if proposed.get("pages_all") or not proposed.get("pages")
            else [_text(_dict(p).get("url")) for p in _list(proposed.get("pages"))]
        )
        form_places = (
            None
            if proposed.get("forms_all") or not proposed.get("forms")
            else [
                (_text(_dict(f).get("method")), _text(_dict(f).get("action")))
                for f in _list(proposed.get("forms"))
            ]
        )
        try:
            made = pentests.plan_round(db, pentest, target, keys, page_urls, form_places)
        except pentests.CannotPlan as e:
            raise AgentError(str(e)) from e
        return pentest, made

    def apply(self, db: Session, proposal, actor) -> str:
        pentest, made = self.round_plan(db, proposal)
        target = pentest.target
        entitlements.assert_feature(entitlements.current(db), *pentests.features_for(made, target))
        try:
            scan = pentests.create_round(
                db,
                pentest,
                target,
                made,
                actor,
                details={"via": "ai_proposal", "proposal_id": str(proposal.id)},
            )
        except pentests.CannotPlan as e:
            raise AgentError(str(e)) from e
        return f"scan:{scan.id}"


def _path(url: str) -> str:
    """An address of the target as the model is shown it: its path, which is
    what tells one page from another. The host is the target's and is not
    the model's to name."""
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
