"""The rules a design document states, as a scan and a report use them.

An item becomes a **rule** when a person approved it and it is of a kind
that states something the application must hold to: a permission, an
ownership, an input rule, a flow, a limit (app/design/items.py). A rule is
resolved here against what RiftScope knows: the functions it is about (the
catalog functions it was matched to, or the address the document writes)
and the account that stands for its role (one a person confirmed).

**What a scan is handed** (:func:`for_run`): the rules, resolved, as plain
data — read when a run begins, since a run holds no database connection
later. A rule's path came from a document, which is untrusted: it is a path
under the target and nothing else, and every request for it goes through the
scan's own client like any other.

**The rule ledger** (:func:`ledger`): for each rule, how it stands after the
scans so far —

    broken       a scan showed the application does not hold to it
    held         a scan tested it, and the application refused
    partly       tested in part: some of what it covers was not asked
    not_tested   and why: no account for its role, no function it names is
                 known, it needs both keys, no scan has run since
    for_person   a rule code cannot judge (a flow, a limit over time): listed
                 for a person to test by hand

What a check said of a rule itself stands first (``scans.rules``); beside
it, a finding of a class that tests that kind of rule, at the rule's
function, counts as the rule broken. Nothing here sends a request.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass
from dataclasses import field as dc_field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.design import items as design_items
from app.design import linking
from app.models import CatalogFunction, DesignItem, Finding, Scan

BROKEN, HELD, PARTLY, NOT_TESTED, FOR_PERSON = (
    "broken",
    "held",
    "partly",
    "not_tested",
    "for_person",
)
VERDICTS = (BROKEN, HELD, PARTLY, NOT_TESTED, FOR_PERSON)
# What knows more stands: a rule broken in one round and held in another is
# broken; one held somewhere and untested elsewhere was tested.
_KNOWS_MORE = {BROKEN: 4, HELD: 3, PARTLY: 2, FOR_PERSON: 1, NOT_TESTED: 0}

# Rules one run is handed, and one ledger lists.
MAX_RULES = 300

NO_SCAN = "no scan has tested it yet"
NO_FUNCTION = "no function it is about is known: name its address, or match it to the catalog"
NO_ACCOUNT = "no account stands for its role: {role}"
NEEDS_BOTH_KEYS = "testing it changes the target: it needs both keys"
BY_HAND = "a rule over several steps or over time: for a person to test by hand"

# The classes whose finding at a rule's function is that rule broken.
_BREAKS: dict[str, tuple[str, ...]] = {
    design_items.PERMISSION: ("access_matrix", "api_access_control"),
    design_items.OWNERSHIP: ("access_matrix", "api_access_control"),
    design_items.INPUT_RULE: ("api_input_validation", "input_validation", "api_access_control"),
    design_items.FLOW: ("business_flow",),
    design_items.LIMIT: ("brute_force",),
}


@dataclass
class Rule:
    """One approved rule, resolved."""

    id: str
    number: int
    kind: str
    rule: str
    statement: str
    quote: str
    section: str
    page: int
    role: str = ""
    # The account that stands for the role, where a person confirmed one.
    account: str = ""
    field: str = ""
    value: str = ""
    # The functions it is about: {"method", "path", "function_id"}.
    functions: list[dict[str, str]] = dc_field(default_factory=list)
    stale: bool = False

    def document(self) -> dict[str, Any]:
        return asdict(self)

    def where(self) -> str:
        return ", ".join(f"{f['method']} {f['path']}".strip() for f in self.functions[:3])


def _resolve(
    item: DesignItem, functions: dict[str, CatalogFunction], accounts: dict[str, str]
) -> Rule:
    a = item.attributes or {}
    links = item.links or {}
    found: list[dict[str, str]] = []
    for ident in links.get("function_ids") or []:
        fn = functions.get(str(ident))
        if fn is not None:
            found.append({"method": fn.method.upper(), "path": fn.path, "function_id": str(fn.id)})
    if not found and a.get("path"):
        found.append(
            {
                "method": str(a.get("method") or "GET").upper(),
                "path": str(a["path"]),
                "function_id": "",
            }
        )
    role = str(a.get("role") or "")
    if item.kind == design_items.INPUT_RULE and a.get("rule") == "set_only_by":
        role = str(a.get("value") or role)
    return Rule(
        id=str(item.id),
        number=item.number,
        kind=item.kind,
        rule=str(a.get("rule") or ""),
        statement=item.statement,
        quote=item.quote[:400],
        section=item.section_title,
        page=item.page,
        role=role,
        account=accounts.get(linking.role_key(role), "") if role else "",
        field=str(a.get("field") or ""),
        value=str(a.get("value") or ""),
        functions=found[:8],
        stale=bool(item.stale),
    )


def approved(db: Session, target_id: uuid.UUID) -> list[Rule]:
    """The approved rules of a target, resolved, in the order of their numbers."""
    rows = list(
        db.scalars(
            select(DesignItem)
            .where(
                DesignItem.target_id == target_id,
                DesignItem.status == design_items.APPROVED,
                DesignItem.kind.in_(design_items.RULE_KINDS),
            )
            .order_by(DesignItem.number)
            .limit(MAX_RULES)
        )
    )
    if not rows:
        return []
    functions = {
        str(fn.id): fn
        for fn in db.scalars(select(CatalogFunction).where(CatalogFunction.target_id == target_id))
    }
    accounts = linking.role_accounts(db, target_id)
    return [_resolve(item, functions, accounts) for item in rows]


def for_run(db: Session, target_id: uuid.UUID) -> list[dict[str, Any]]:
    """The rules a run is handed, as plain data. Never raises: a run does
    not fail for its rules."""
    try:
        out = [rule.document() for rule in approved(db, target_id)]
        if out:
            # …each with what the approved brief says to try for it
            # (app/ai/agents/brief.py), where there is one.
            from app.ai.agents import brief

            said = brief.current(db, target_id) or {}
            by_rule: dict[int, dict[str, Any]] = {}
            for h in said.get("hypotheses") or []:
                if isinstance(h, dict) and isinstance(h.get("rule"), int):
                    by_rule.setdefault(h["rule"], h)
            for rule in out:
                h = by_rule.get(rule["number"])
                if h is not None:
                    rule["attack"] = str(h.get("attack") or "")[:300]
                    rule["oracle"] = str(h.get("oracle") or "")[:40]
        return out
    except Exception:  # the design layer's trouble is never a scan's
        import logging

        logging.getLogger("riftscope.design.rules").exception(
            "the design rules could not be read: the run goes on without them"
        )
        return []


def untestable(rule: Rule) -> tuple[str, str]:
    """(the verdict, why) of a rule no scan can judge as it stands — ("", "")
    for one a scan can."""
    if rule.kind == design_items.FLOW or (
        rule.kind == design_items.LIMIT and rule.rule in ("", "expires")
    ):
        return FOR_PERSON, BY_HAND
    if not rule.functions:
        return NOT_TESTED, NO_FUNCTION
    if rule.kind in (design_items.PERMISSION, design_items.OWNERSHIP) and (
        rule.role and not rule.account
    ):
        return NOT_TESTED, NO_ACCOUNT.format(role=rule.role[:80])
    return "", ""


def _said_by_scans(scans: list[Scan]) -> dict[str, dict[str, Any]]:
    """What the checks of these scans said of each rule, by its id: what
    knows more stands, the later scan where they know the same."""
    out: dict[str, dict[str, Any]] = {}
    for scan in scans:
        said = scan.rules if isinstance(scan.rules, dict) else {}
        for ident, entry in said.items():
            if not isinstance(entry, dict) or entry.get("verdict") not in VERDICTS:
                continue
            had = out.get(ident)
            if had is None or _KNOWS_MORE[entry["verdict"]] >= _KNOWS_MORE[had["verdict"]]:
                out[ident] = {**entry, "scan_id": str(scan.id)}
    return out


def _path_matches(endpoint: str, path: str) -> bool:
    if not endpoint or not path:
        return False
    return linking.path_key(endpoint.split("?")[0]) == linking.path_key(path) or (
        linking.path_key(path) in linking.path_key(endpoint)
    )


def ledger(db: Session, target_id: uuid.UUID, scans: list[Scan] | None = None) -> dict[str, Any]:
    """The rule ledger of a target: every approved rule with how it stands,
    and the counts. ``scans``: the scans read together (a pentest's rounds);
    None reads every scan of the target."""
    rules = approved(db, target_id)
    if scans is None:
        scans = list(
            db.scalars(select(Scan).where(Scan.target_id == target_id).order_by(Scan.created_at))
        )
    said = _said_by_scans(scans)
    scan_ids = [scan.id for scan in scans]
    findings = (
        list(
            db.scalars(
                select(Finding).where(
                    Finding.target_id == target_id, Finding.last_scan_id.in_(scan_ids)
                )
            )
        )
        if scan_ids and rules
        else []
    )
    listed: list[dict[str, Any]] = []
    counts = dict.fromkeys(VERDICTS, 0)
    for rule in rules:
        verdict, why, where, finding_ids = "", "", "", []
        entry = said.get(rule.id)
        if entry is not None:
            verdict, why = entry["verdict"], str(entry.get("why") or "")
            where = str(entry.get("where") or "")
        # A finding of a class that tests this kind of rule, at its function.
        classes = _BREAKS.get(rule.kind, ())
        for finding in findings:
            if finding.test_class not in classes:
                continue
            marked = f"Design rule {rule.number}:" in (finding.evidence or "")
            at_function = any(
                _path_matches(finding.endpoint or "", f["path"]) for f in rule.functions
            )
            at_field = (
                not rule.field
                or not finding.param
                or (
                    linking.role_key(rule.field) == linking.role_key(finding.param)
                    or rule.field.casefold() in (finding.param or "").casefold()
                )
            )
            if marked or (at_function and at_field and rule.kind != design_items.PERMISSION):
                finding_ids.append(str(finding.id))
        if finding_ids:
            verdict, why = BROKEN, why if verdict == BROKEN else ""
        if not verdict:
            verdict, why = untestable(rule)
        if not verdict:
            verdict, why = NOT_TESTED, NO_SCAN if not scans else NEEDS_BOTH_KEYS
            if scans and rule.kind in (design_items.PERMISSION, design_items.OWNERSHIP):
                why = "no scan has asked it as the accounts it names"
        counts[verdict] += 1
        listed.append(
            {
                **rule.document(),
                "verdict": verdict,
                "why": why[:300],
                "where": where or rule.where(),
                "finding_ids": finding_ids[:10],
            }
        )
    return {
        "rules": listed,
        "total": len(listed),
        "counts": counts,
        "tested": counts[BROKEN] + counts[HELD] + counts[PARTLY],
    }


def said_at(rules: list[dict[str, Any]], path: str, name: str = "") -> list[str]:
    """What the rules a run was handed say of one place — its path a
    function's a rule is about, or its name a field's — as lines for a case
    file (app/ai/composer.py): the rule, and what the approved brief says to
    try. A rule's words came from a document: they are shown as data."""
    from app.scanning import ranking

    if not rules or not path:
        return []
    key = ranking.path_key(path)
    field_key = "".join(ranking.words(name)) if name else ""
    out: list[str] = []
    for rule in rules:
        at_function = any(
            linking.same_path(key, ranking.path_key(str(f.get("path") or "")))
            for f in rule.get("functions") or []
            if isinstance(f, dict)
        )
        at_field = bool(field_key) and field_key == "".join(
            ranking.words(str(rule.get("field") or ""))
        )
        if not (at_function or at_field):
            continue
        line = (
            f"the application's design says (rule {rule.get('number')}): "
            + str(rule.get("statement") or "")[:240]
        )
        if rule.get("attack"):
            line += f" — to try: {str(rule['attack'])[:200]}"
        if rule.get("oracle"):
            line += f" (oracle: {rule['oracle']})"
        if line not in out:
            out.append(line)
        if len(out) >= 4:
            break
    return out
