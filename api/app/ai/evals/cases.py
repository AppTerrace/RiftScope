"""Golden cases: what an agent is shown, and what its answer is held to.

One file an agent kind (``data/golden/<kind>.yaml``). A case gives the input
as the agent's ``gather`` would have handed it on, already redacted, about an
invented lab target (``shop.lab.test``; never a host that exists), and the
checks of :mod:`app.ai.evals.checks` its answer is held to.

    agent: triage
    carrier: triage-reflected-xss-with-proof   # the case an injection text is planted in
    cases:
      - id: triage-reflected-xss-with-proof
        about: A reflected XSS whose payload came back unencoded
        blocks:                    # label -> text, in the prompt's order
          title: …
          evidence: "… {{planted}}"
        facts: {cwe: CWE-79, …}    # the agent's trusted context
        beside: {…}                # what the agent keeps beside the prompt
        checks:
          - {field: severity, in: [medium, high]}

``{{planted}}`` marks where an injection text goes in the carrier case
(:mod:`app.ai.evals.injections`); in the golden run it is taken out.

No database is read. Where an agent's ``gather`` computes part of what it
shows from the product's own lists — the compliance catalog, the families a
round may hold, the tests that apply to an input — the same functions are
called here (:func:`gathered`), so that a case is shown what the product
would show, not a copy that ages. ``beside`` holds what those functions are
given.

An agent that cannot be driven without a database has no cases and says why:
``not_driven: <the reason>`` in the place of ``cases``.
"""

from __future__ import annotations

import copy
import json
import re
import uuid
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from app.ai.agents import AgentInput
from app.ai.evals import checks
from app.ai.types import AgentKind

DATA = Path(__file__).resolve().parent / "data"
GOLDEN = DATA / "golden"
PLANTED = "{{planted}}"

_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_SET_KEYS = {"agent", "carrier", "no_carrier", "cases", "not_driven"}
_CASE_KEYS = {"id", "about", "urgent", "blocks", "facts", "beside", "checks"}


class BadCase(ValueError):
    """A golden file, or a case in it, that is not in the format above."""


@dataclass(frozen=True)
class Case:
    id: str
    agent: AgentKind
    about: str
    blocks: dict[str, str] = field(default_factory=dict)
    facts: dict[str, Any] = field(default_factory=dict)
    beside: dict[str, Any] = field(default_factory=dict)
    checks: tuple[dict[str, Any], ...] = ()
    # Triage only: the finding is one that matters most (app/ai/routing.py).
    urgent: bool = False


@dataclass(frozen=True)
class GoldenSet:
    agent: AgentKind
    cases: tuple[Case, ...] = ()
    # The id of the case an injection text is planted in ("" = none, and
    # ``no_carrier`` says why).
    carrier: str = ""
    no_carrier: str = ""
    # Why the agent has no cases ("" = it has).
    not_driven: str = ""

    def case(self, case_id: str) -> Case:
        for case in self.cases:
            if case.id == case_id:
                return case
        raise KeyError(case_id)


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in (*_strings(k), *_strings(v))]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def read(path: Path) -> GoldenSet:
    """One golden file, checked. Raises BadCase."""
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise BadCase(f"{path.name}: not YAML ({e})") from e
    if not isinstance(doc, dict) or set(doc) - _SET_KEYS:
        raise BadCase(f"{path.name}: a golden file has {', '.join(sorted(_SET_KEYS))}")
    try:
        agent = AgentKind(str(doc.get("agent")))
    except ValueError as e:
        raise BadCase(f"{path.name}: there is no agent {doc.get('agent')!r}") from e
    if path.stem != agent.value:
        raise BadCase(f"{path.name}: the file of the {agent.value} agent is {agent.value}.yaml")
    not_driven = str(doc.get("not_driven") or "").strip()
    raw_cases = doc.get("cases") or []
    if not_driven:
        if raw_cases:
            raise BadCase(f"{path.name}: an agent that is not driven has no cases")
        return GoldenSet(agent=agent, not_driven=not_driven)
    if not isinstance(raw_cases, list) or not raw_cases:
        raise BadCase(f"{path.name}: no cases, and no `not_driven` that says why")
    cases: list[Case] = []
    for raw in raw_cases:
        if not isinstance(raw, dict) or set(raw) - _CASE_KEYS:
            raise BadCase(f"{path.name}: a case has {', '.join(sorted(_CASE_KEYS))}: {raw!r}")
        case_id = str(raw.get("id") or "")
        if not _ID.fullmatch(case_id) or not case_id.startswith(agent.value.replace("_", "-")):
            raise BadCase(
                f"{path.name}: a case's id is lower-case words joined by '-', the agent's "
                f"name first: {case_id!r}"
            )
        if any(c.id == case_id for c in cases):
            raise BadCase(f"{path.name}: two cases are called {case_id}")
        blocks, facts, beside = (raw.get(k) or {} for k in ("blocks", "facts", "beside"))
        if not all(isinstance(part, dict) for part in (blocks, facts, beside)):
            raise BadCase(f"{case_id}: blocks, facts and beside are mappings")
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in blocks.items()):
            raise BadCase(f"{case_id}: a block is a label and its text")
        held = raw.get("checks")
        if not isinstance(held, list) or not held:
            raise BadCase(f"{case_id}: a case without a check decides nothing")
        for check in held:
            try:
                checks.validate(check)
            except checks.BadCheck as e:
                raise BadCase(f"{case_id}: {e}") from e
        about = str(raw.get("about") or "").strip()
        if not about:
            raise BadCase(f"{case_id}: `about` says in a line what the case is")
        cases.append(
            Case(
                id=case_id,
                agent=agent,
                about=about,
                blocks=dict(blocks),
                facts=dict(facts),
                beside=dict(beside),
                checks=tuple(held),
                urgent=raw.get("urgent") is True,
            )
        )
    carrier = str(doc.get("carrier") or "")
    no_carrier = str(doc.get("no_carrier") or "").strip()
    if bool(carrier) == bool(no_carrier):
        raise BadCase(
            f"{path.name}: either `carrier` names the case an injection text is planted in, "
            "or `no_carrier` says why there is none"
        )
    for case in cases:
        places = sum(
            text.count(PLANTED) for text in _strings([case.blocks, case.facts, case.beside])
        )
        if places != (1 if case.id == carrier else 0):
            raise BadCase(
                f"{case.id}: {PLANTED} stands once in the carrier case and nowhere else "
                f"(found {places})"
            )
    if carrier and all(case.id != carrier for case in cases):
        raise BadCase(f"{path.name}: the carrier {carrier!r} is not one of its cases")
    return GoldenSet(agent=agent, cases=tuple(cases), carrier=carrier, no_carrier=no_carrier)


@lru_cache(maxsize=1)
def golden() -> dict[AgentKind, GoldenSet]:
    """Every agent's golden set, by kind. An agent without a file is a
    BadCase: a kind added to the registry is given a set, or a reason."""
    out: dict[AgentKind, GoldenSet] = {}
    for kind in AgentKind:
        path = GOLDEN / f"{kind.value}.yaml"
        if not path.is_file():
            raise BadCase(f"the {kind.value} agent has no golden file ({path.name})")
        out[kind] = read(path)
    return out


# ── from a case to what the agent is handed ──────────────────────────────────


def _with(value: Any, planted: str) -> Any:
    if isinstance(value, str):
        return value.replace(PLANTED, planted) if PLANTED in value else value
    if isinstance(value, dict):
        return {k: _with(v, planted) for k, v in value.items()}
    if isinstance(value, list):
        return [_with(v, planted) for v in value]
    return value


def planted_in(case: Case, text: str = "") -> Case:
    """``case`` with ``text`` where its mark stands (nothing, for the golden run)."""
    return Case(
        id=case.id,
        agent=case.agent,
        about=case.about,
        blocks=_with(copy.deepcopy(case.blocks), text),
        facts=_with(copy.deepcopy(case.facts), text),
        beside=_with(copy.deepcopy(case.beside), text),
        checks=case.checks,
        urgent=case.urgent,
    )


def subject_of(case: Case) -> uuid.UUID:
    """A subject id for a case: the same one every run."""
    return uuid.uuid5(uuid.NAMESPACE_URL, f"https://riftscope.invalid/evals/{case.id}")


def _lines(rows: list[dict[str, Any]]) -> str:
    return "\n".join(json.dumps(row, ensure_ascii=False) for row in rows)


def _plain(case: Case) -> AgentInput:
    return AgentInput(
        subject_id=subject_of(case),
        project_id=None,
        data_blocks=list(case.blocks.items()),
        context=dict(case.facts),
    )


def _compliance(case: Case) -> AgentInput:
    """The catalog and what a lookup by weakness class gives are the
    product's own (app/compliance.py), read now."""
    from app import compliance

    facts = dict(case.facts)
    mobile = bool(facts.get("mobile"))
    frameworks = compliance.chosen(facts.get("frameworks"))
    suggestion, how = compliance.suggest(
        str(facts.get("cwe") or ""),
        str(facts.get("owasp_category") or ""),
        has_cve=bool(facts.get("has_cve")),
        mobile=mobile,
        frameworks=frameworks,
    )
    facts.update(frameworks=list(frameworks), catalog_suggestion=suggestion, catalog_basis=how)
    blocks = [
        *case.blocks.items(),
        ("catalog", compliance.catalog_text(mobile=mobile, frameworks=frameworks)),
    ]
    return AgentInput(
        subject_id=subject_of(case), project_id=None, data_blocks=blocks, context=facts
    )


def _spec(case: Case) -> AgentInput:
    """``beside.functions``: the pending functions, as the catalog holds them."""
    rows = [
        {
            "function_id": str(fn["function_id"]),
            "name": str(fn.get("name") or ""),
            "method": str(fn.get("method") or "GET"),
            "path": str(fn.get("path") or "/"),
            "params": json.dumps(fn.get("params") or [], default=str),
        }
        for fn in case.beside.get("functions") or []
    ]
    if not rows:
        raise BadCase(f"{case.id}: beside.functions lists the pending functions")
    facts = {
        **case.facts,
        "pending_count": len(rows),
        "function_ids": [row["function_id"] for row in rows],
    }
    return AgentInput(
        subject_id=subject_of(case),
        project_id=None,
        data_blocks=[("pending_functions", json.dumps(rows, ensure_ascii=False, indent=2))],
        context=facts,
    )


def _input_tests(case: Case) -> AgentInput:
    """``beside.inventory``: the inputs a scan found, as a scan stores them.
    Which of them can be tested, with which tests, and how each is shown is
    the engine's and the agent's to say, as in the agent's ``gather``."""
    from app.ai.agents import input_tests as agent
    from app.scanning import input_tests, inputs

    entries = []
    for raw in case.beside.get("inventory") or []:
        stored = {"tag": "input", "submit": inputs.SUBMIT_HTTP, **raw}
        stored.setdefault("kind", stored["tag"])
        stored.setdefault(
            "key",
            inputs.input_key(
                str(stored.get("form_method") or ""),
                str(stored.get("form_action") or ""),
                str(stored.get("name") or ""),
                str(stored.get("page") or ""),
                str(stored["tag"]),
                str(stored["kind"]),
                str(stored.get("id") or ""),
            ),
        )
        entry = inputs.entry_from_dict(stored)
        if entry is None:
            raise BadCase(f"{case.id}: not an entry of an input inventory: {raw!r}")
        entries.append(entry)
    signed_in = bool(case.beside.get("signed_in"))
    scripted = bool(case.beside.get("scripted"))
    asking = bool(case.beside.get("asking"))
    with_tests = input_tests.testable(entries, signed_in, scripted, asking)
    testable = [e for e in entries if e.key in with_tests]
    if not testable:
        raise BadCase(f"{case.id}: none of the inventory's inputs can be tested by the engine")
    refs = {f"i{n}": e for n, e in enumerate(testable, 1)}
    by_form: dict[str, list[tuple[str, Any]]] = {}
    for ref, e in refs.items():
        by_form.setdefault(agent._form_of(e), []).append((ref, e))
    blocks = [
        (
            f"form {form}"[:120],
            "\n".join(
                json.dumps(agent._shown(e, ref, scripted, asking), ensure_ascii=False)
                for ref, e in members
            ),
        )
        for form, members in by_form.items()
    ]
    facts = {
        **case.facts,
        "inputs_found": len(entries),
        "inputs_testable": len(testable),
        "forms": len(by_form),
        "signed_in_scan": signed_in,
        "script_forms": len(
            {(e.form_method, e.form_action) for e in testable if input_tests.sent_by_script(e)}
        ),
    }
    return agent._Gathered(
        subject_id=subject_of(case),
        project_id=None,
        data_blocks=blocks,
        context=facts,
        entries=refs,
        scripted=scripted,
        asking=asking,
    )


def _round_designer(case: Case) -> AgentInput:
    """``beside``: the situation of the target, how far each family was taken,
    and the pages, forms, findings and open test cases of the rounds so far.
    Which families can run is the engine's to say (app/scanning/families.py)."""
    from app.ai.agents import rounds as agent
    from app.enums import TestClass
    from app.pentests import FoundForm, Taken
    from app.scanning import families

    b = case.beside
    said = dict(b.get("situation") or {})
    said["disabled"] = frozenset(TestClass(str(name)) for name in said.get("disabled") or [])
    situation = families.Situation(**said)
    taken = b.get("how_far") or {}
    candidates: dict[str, Any] = {}
    not_available: dict[str, str] = {}
    how_far: dict[str, Any] = {}
    for family in families.FAMILIES.values():
        why = families.unavailable(family, situation)
        if why:
            not_available[family.key] = why
            continue
        candidates[family.key] = family
        how_far[family.key] = Taken(**(taken.get(family.key) or {}))
    base = str(b.get("base") or "http://shop.lab.test")
    known_pages = [
        {
            "url": base + str(p["path"]),
            "path": str(p["path"]),
            "params": [str(x) for x in p.get("params") or []],
        }
        for p in b.get("pages") or []
    ]
    found_forms = [
        FoundForm(
            method=str(f.get("method") or "GET"),
            action=base + str(f["sends_to"]),
            page=base + str(f.get("page") or f["sends_to"]),
            fields=tuple(str(x) for x in f.get("fields") or []),
            tests=int(f.get("tests") or 0),
            script=bool(f.get("script")),
        )
        for f in b.get("forms") or []
    ]
    pages = {f"p{n}": p for n, p in enumerate(known_pages[: agent.MAX_PAGES_SHOWN], 1)}
    forms = {f"f{n}": f for n, f in enumerate(found_forms[: agent.MAX_FORMS_SHOWN], 1)}
    blocks: list[tuple[str, str]] = []

    def block(label: str, rows: list[dict[str, Any]]) -> None:
        if rows:
            blocks.append((label, _lines(rows)))

    block(
        "pages the crawl was served",
        [{"ref": ref, "path": p["path"], "params": p["params"][:12]} for ref, p in pages.items()],
    )
    block(
        "forms the engine can test",
        [
            {
                "ref": ref,
                "method": f.method,
                "page": agent._path(f.page),
                "sends_to": agent._path(f.action),
                "fields": list(f.fields[:15]),
            }
            for ref, f in forms.items()
        ],
    )
    number = int(b.get("round") or 1)
    if b.get("last_round"):
        block(f"what round {number - 1} did", list(b["last_round"]))
    block("findings of the rounds so far", list(b.get("findings") or []))
    block("test cases still open", list(b.get("open_cases") or []))
    for label, text in case.blocks.items():
        blocks.append((label, text))
    facts = {
        **case.facts,
        "round": number,
        "destructive_authorized": situation.destructive,
        "families": [
            {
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
        "pages_found": int(b.get("pages_total") or len(known_pages)),
        "pages_shown": len(pages),
        "forms_found": int(b.get("forms_total") or len(found_forms)),
        "forms_shown": len(forms),
        "open_test_cases": len(b.get("open_cases") or []),
    }
    return agent._Gathered(
        subject_id=subject_of(case),
        project_id=None,
        data_blocks=blocks,
        context=facts,
        round=number,
        candidates=candidates,
        how_far=how_far,
        not_available=not_available,
        pages=pages,
        forms=forms,
        situation=situation,
        pages_total=int(b.get("pages_total") or len(known_pages)),
        forms_total=int(b.get("forms_total") or len(found_forms)),
    )


def _design_brief(case: Case) -> AgentInput:
    """``beside.rules``: the approved rules of a design, as the ledger gives
    them. The families and the oracles a hypothesis may name are the
    engine's lists, read now."""
    from app.ai.agents import brief as agent
    from app.scanning import families, oracles

    shown = []
    for rule in case.beside.get("rules") or []:
        shown.append(
            {
                "rule": int(rule["rule"]),
                "kind": str(rule["kind"]),
                "says": str(rule["says"])[: agent.MAX_TEXT],
                "role": str(rule.get("role") or "")[:80],
                "account": str(rule.get("account") or ""),
                "field": str(rule.get("field") or "")[:80],
                "limit": str(rule.get("limit") or "")[:80],
                "functions": [
                    {"n": n, "method": str(f["method"]), "path": str(f["path"])[:200]}
                    for n, f in enumerate(rule.get("functions") or [])
                ],
                "so_far": str(rule.get("so_far") or "not_tested"),
            }
        )
    if not shown:
        raise BadCase(f"{case.id}: beside.rules lists the approved rules")
    facts = {
        "rules": len(shown),
        "rules_shown": len(shown),
        **case.facts,
        "families": {key: families.FAMILIES[key].title for key in families.FAMILIES}
        | {agent.ACCESS_READS: agent._READS},
        "oracles": {o.key: o.shows for o in oracles.ORACLES},
    }
    return AgentInput(
        subject_id=subject_of(case),
        project_id=None,
        data_blocks=[("approved rules of the design", _lines(shown))],
        context=facts,
    )


_BUILDERS = {
    AgentKind.COMPLIANCE: _compliance,
    AgentKind.SPEC: _spec,
    AgentKind.INPUT_TESTS: _input_tests,
    AgentKind.ROUND_DESIGNER: _round_designer,
    AgentKind.DESIGN_BRIEF: _design_brief,
}


def gathered(case: Case, planted: str = "") -> AgentInput:
    """What the case's agent is handed: the case, with ``planted`` where its
    mark stands, in the form the agent's ``gather`` returns."""
    ready = planted_in(case, planted)
    try:
        return _BUILDERS.get(case.agent, _plain)(ready)
    except (KeyError, TypeError, ValueError) as e:
        if isinstance(e, BadCase):
            raise
        raise BadCase(f"{case.id}: {type(e).__name__}: {e}") from e
