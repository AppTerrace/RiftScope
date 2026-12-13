"""The mappings a finding was issued under, and the standards a report used.

A finding is read against published lists: the OWASP Top 10 of 2021 and of
2025, the API Security Top 10 of 2023, and the controls of the frameworks a
project is held to. Until this module those were worked out each time a
finding was shown, from the tables of the release that showed it: a changed
table refiled every old finding, and nothing said so.

Now each mapping is a row (``finding_mappings``): the standard, its version,
the item, and where it came from — how it was arrived at, and from what.

- It is written when the finding is filed (:func:`issue`), under the tables
  of that day.
- It is written again when the finding's own weakness or category changes
  (:func:`reissue`): a person edited it, or a scan filed it anew. The audit
  log keeps what it was.
- A change to a mapping table moves nothing. A person who wants a project's
  findings read under today's tables asks for it (:func:`reissue` again, per
  finding, from the route in app/routers/standards.py), and the audit log
  says which findings moved, from what to what.
- The controls a person approved are stored with the version of the
  framework they were approved under (:func:`set_controls`).

A finding with no Top 10 row at all was never issued (it was stored by
something that does not go through here): what is shown for it is worked out
from today's tables and marked ``computed`` wherever it is exported, and a
report's manifest counts such findings.

A stored report carries a manifest (:func:`manifest`): every standard and
version it used, where each list was read and when, and the digest of the
vendored file, the CWE list among them (app/cwe.py). EPSS is named with the
version of the model that made the scores the findings keep
(app/exploitation.py); where a finding keeps a score without one (the feed
that scored it did not say), the manifest says that and guesses nothing.

The ATT&CK techniques a finding is mapped to (app/attack.py) are rows of the
same kind: worked out from the finding's weakness by a crosswalk of ours,
issued with the version of ATT&CK, and moved only when the finding is filed
again. A finding may have several of one version.

docs/adr/0014-traceability.md has the decision.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, object_session

from app import (
    attack,
    compliance,
    crypto_inventory,
    cvss_version,
    methodology,
    methods,
    provisions,
    top10,
)
from app import cwe as cwe_list
from app import standards_registry as registry
from app.enums import TargetType
from app.models import Finding, FindingMapping, Target

TOP10, API_TOP10 = top10.TOP10, top10.API_TOP10
ATTACK = attack.ATTACK
CWE, CVSS, EPSS = "cwe", "cvss", "epss"
# Held by the list, and not for classifying a vulnerability by its own word.
_LISTED_BUT_NOT_ALLOWED = cwe_list.NOT_FOR_CLASSIFYING - {cwe_list.UNKNOWN}


def lists() -> dict[str, tuple[str, str]]:
    """A list of app/top10.py, as a mapping names it: the key a finding is
    shown with → (standard, version). Every list that is installed."""
    return top10.lists()


@registry.cached
def _keys() -> dict[tuple[str, str], str]:
    return {named: key for key, named in top10.lists().items()}


def _is_api_list(key: str | None) -> bool:
    return key is not None and lists()[key][0] == API_TOP10


def __getattr__(name: str) -> Any:
    # The names from before the lists were found by a loader (PEP 562).
    if name == "LISTS":
        return lists()
    if name == "_KEY":
        return _keys()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# Where a mapping came from, beside those of app/top10.py (the finding's own
# stored category, OWASP's list of CWEs, the 2021 category carried on, our
# choice for the API list, what a person wrote).
APPROVED = "person"  # a control a person approved
PROPOSED = "ai_approved"  # a control a model proposed and a person approved
MIGRATION = "migration"  # derived when the table was introduced
COMPUTED = "computed"  # not on record: worked out when shown. Never stored.

ORIGINS = (
    top10.FILED,
    top10.BY_CWE,
    top10.CONTINUED,
    top10.OURS,
    top10.WRITTEN,
    PROPOSED,
    MIGRATION,
)


def is_api(db: Session, finding: Finding) -> bool:
    target = db.get(Target, finding.target_id)
    return target is not None and target.type == TargetType.API


def _lists(finding: Finding, api: bool) -> dict[tuple[str, str], tuple[str, str, str]]:
    """The Top 10 mappings of ``finding`` under today's tables:
    ``{(standard, version): (item, origin, basis)}``."""
    typed = finding.is_manual and not getattr(finding, "source_tool", "")
    out = {}
    for key, (item, how, basis) in top10.derived(
        finding.cwe, finding.owasp_category, api=api, check=finding.check_id or ""
    ).items():
        # The stored category of a finding a person typed is what they wrote.
        origin = top10.WRITTEN if typed and how == top10.FILED else how
        out[lists()[key]] = (item, origin, basis)
    return out


def _techniques(finding: Finding) -> dict[tuple[str, str, str], tuple[str, str]]:
    """The ATT&CK techniques of ``finding`` under today's crosswalk
    (app/attack.py): ``{(standard, version, technique): (origin, basis)}``."""
    read = attack.installed()
    if read is None:
        return {}
    db = object_session(finding)
    target = db.get(Target, finding.target_id) if db is not None else None
    mobile = target is not None and target.type == TargetType.MOBILE_APP
    found = attack.of_finding(finding.cwe, has_cve=bool(finding.cve), mobile=mobile)
    return {(read.id, read.version, item): (attack.ORIGIN, basis) for item, basis in found.items()}


def _tests(finding: Finding) -> dict[tuple[str, str, str], tuple[str, str]]:
    """The tests of the AI Testing Guide ``finding`` is filed under, by the
    check that filed it (app/top10.py, ``ai_tests``):
    ``{(standard, version, test): (origin, basis)}``."""
    check = finding.check_id or ""
    return {
        row: (top10.OURS, f"{top10.BY_CHECK}{check}"[:64])
        for row in top10.ai_tests().get(check, ())
    }


def _derived(standard: str, version: str) -> bool:
    """Whether a row of this standard is worked out from the finding's own
    classification (a Top 10 list, ATT&CK) or from the check that filed it
    (a test of the AI Testing Guide), and not approved by a person."""
    return (standard, version) in _keys() or standard in (ATTACK, top10.AITG)


def _wanted(finding: Finding, api: bool) -> dict[tuple[str, str, str], tuple[str, str]]:
    """Every derived mapping of ``finding`` under today's tables:
    ``{(standard, version, item): (origin, basis)}``."""
    out = {
        (standard, version, item): (origin, basis)
        for (standard, version), (item, origin, basis) in _lists(finding, api).items()
    }
    out.update(_techniques(finding))
    out.update(_tests(finding))
    return out


def _rows(db: Session, finding_id: uuid.UUID) -> list[FindingMapping]:
    return list(db.scalars(select(FindingMapping).where(FindingMapping.finding_id == finding_id)))


def _said(rows: Iterable[tuple[str, str, str]]) -> list[str]:
    return sorted(" ".join(part for part in row if part) for row in rows)


def issue(db: Session, finding: Finding, *, api: bool) -> None:
    """File ``finding`` under each list it is not filed under yet, by today's
    tables. What is on record stays as it is."""
    db.flush()
    have = {(m.standard, m.version) for m in _rows(db, finding.id)}
    now = datetime.now(UTC)
    for (standard, version, item), (origin, basis) in _wanted(finding, api).items():
        if (standard, version) not in have:
            db.add(
                FindingMapping(
                    finding_id=finding.id,
                    standard=standard,
                    version=version,
                    item=item,
                    origin=origin,
                    basis=basis,
                    issued_at=now,
                )
            )
    db.flush()


def reissue(db: Session, finding: Finding, *, api: bool, dry_run: bool = False) -> dict | None:
    """File ``finding`` again under today's tables. Returns what moved, as an
    audit entry says it (``{"before": [...], "after": [...]}``), or ``None``
    where nothing did. The caller records it and commits."""
    db.flush()
    rows = [m for m in _rows(db, finding.id) if _derived(m.standard, m.version)]
    want = _wanted(finding, api)
    before = {(m.standard, m.version, m.item) for m in rows}
    after = set(want)
    if before == after:
        return None
    moved = {"before": _said(before), "after": _said(after)}
    if dry_run:
        return moved
    now = datetime.now(UTC)
    for m in rows:
        if (m.standard, m.version, m.item) not in after:
            db.delete(m)
    db.flush()
    for (standard, version, item), (origin, basis) in want.items():
        if (standard, version, item) not in before:
            db.add(
                FindingMapping(
                    finding_id=finding.id,
                    standard=standard,
                    version=version,
                    item=item,
                    origin=origin,
                    basis=basis,
                    issued_at=now,
                )
            )
    db.flush()
    return moved


def audit_event(
    finding: Finding, moved: dict, why: str, scan_id: uuid.UUID | None = None
) -> dict[str, Any]:
    """The audit entry of a finding filed again, as ``audit.record`` takes it
    (without the actor): what it was filed under, what it is filed under
    now, and why — ``scan`` (a scan changed its weakness or category),
    ``edit`` (a person did), ``tables`` (a person asked for today's tables)."""
    return {
        "action": "finding.mappings",
        "entity_type": "finding",
        "entity_id": finding.id,
        "project_id": finding.project_id,
        "target_id": finding.target_id,
        "details": {
            **moved,
            "why": why,
            **({"scan_id": str(scan_id)} if scan_id else {}),
        },
    }


def set_controls(db: Session, finding: Finding, origin: str = APPROVED, basis: str = "") -> None:
    """Store the controls ``finding`` bears on (``finding.compliance``, as a
    person approved them) with the version of each framework today. A control
    that stays approved keeps the version it was approved under. ``basis``:
    what the person approved (a model's proposal, by its id)."""
    db.flush()
    rows = [m for m in _rows(db, finding.id) if not _derived(m.standard, m.version)]
    wanted: dict[tuple[str, str], None] = {}
    for ref in finding.compliance if isinstance(finding.compliance, list) else []:
        if isinstance(ref, dict) and ref.get("framework") and ref.get("control"):
            wanted[(str(ref["framework"])[:32], str(ref["control"])[:64])] = None
    kept = set()
    for m in rows:
        if (m.standard, m.item) in wanted:
            kept.add((m.standard, m.item))
        else:
            db.delete(m)
    now = datetime.now(UTC)
    for framework, control in wanted:
        if (framework, control) in kept:
            continue
        fw = compliance.FRAMEWORKS.get(framework)
        db.add(
            FindingMapping(
                finding_id=finding.id,
                standard=framework,
                version=fw.version if fw else "",
                item=control,
                origin=origin,
                basis=basis[:64],
                issued_at=now,
            )
        )
    db.flush()


def of(db: Session, ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, list[FindingMapping]]:
    """The mappings on record of each finding, in one query."""
    wanted = list(ids)
    out: dict[uuid.UUID, list[FindingMapping]] = {i: [] for i in wanted}
    if not wanted:
        return out
    rows = db.scalars(
        select(FindingMapping)
        .where(FindingMapping.finding_id.in_(wanted))
        .order_by(FindingMapping.standard, FindingMapping.version, FindingMapping.item)
    )
    for m in rows:
        out[m.finding_id].append(m)
    return out


def issued(rows: Iterable[FindingMapping]) -> bool:
    """Whether a finding was ever filed under a list (app/top10.py)."""
    return any((m.standard, m.version) in _keys() for m in rows)


def shown(rows: Iterable[FindingMapping], finding: Finding, *, api: bool) -> dict[str, str]:
    """The categories ``finding`` is shown with, as :func:`app.top10.shown`
    gives them: those on record; for a finding never issued, those of today's
    tables. The API list's is shown on a target that is an API."""
    kept = list(rows)
    if not issued(kept):
        return top10.shown(
            finding.cwe, finding.owasp_category, api=api, check=finding.check_id or ""
        )
    out = {}
    for m in kept:
        key = _keys().get((m.standard, m.version))
        if key is not None and (api or not _is_api_list(key)):
            out[key] = m.item
    return {key: out[key] for key in lists() if key in out}


def listed(rows: Iterable[FindingMapping], finding: Finding, *, api: bool) -> list[dict[str, str]]:
    """Every mapping of ``finding`` as an export carries it: the standard, the
    version, the item, where it came from and when it was issued."""
    kept = list(rows)
    out: list[dict[str, str]] = [
        {
            "standard": m.standard,
            "version": m.version,
            "item": m.item,
            "origin": m.origin,
            "basis": m.basis,
            "issued_at": m.issued_at.isoformat() if m.issued_at else "",
        }
        for m in kept
        if api or not _is_api_list(_keys().get((m.standard, m.version)))
    ]
    if not issued(kept):
        out += [
            {
                "standard": lists()[key][0],
                "version": lists()[key][1],
                "item": item,
                "origin": COMPUTED,
                "basis": basis,
                "issued_at": "",
            }
            for key, (item, _how, basis) in top10.derived(
                finding.cwe, finding.owasp_category, api=api, check=finding.check_id or ""
            ).items()
        ]
        out += [
            {
                "standard": standard,
                "version": version,
                "item": item,
                "origin": COMPUTED,
                "basis": basis,
                "issued_at": "",
            }
            for (standard, version, item), (_origin, basis) in (
                *_techniques(finding).items(),
                *_tests(finding).items(),
            )
        ]
    for m in out:
        if m["standard"] == ATTACK:
            # A technique is an identifier few read: its name goes with it.
            m["title"] = _technique(m["version"], m["item"])["name"]
        elif m["standard"] in (top10.LLM_TOP10, top10.AGENTIC_TOP10):
            # A list few know by its numbers, renumbered between editions.
            m["title"] = top10.name(m["item"])
    # Where the editions of the Top 10 do not say the same, why.
    notes = top10_notes(out, finding.cwe, stored=finding.owasp_category)
    for m in out:
        if m["standard"] == TOP10 and m["version"] in notes:
            m["note"] = notes[m["version"]]
    return sorted(out, key=lambda m: (m["standard"], m["version"], m["item"]))


def top10_notes(
    listed_rows: Iterable[dict[str, str]], cwe: str, lang: str = "en", *, stored: str = ""
) -> dict[str, str]:
    """Per edition of the Top 10, why a finding's category of it is not the
    one the other edition would lead a reader to expect (app/top10.py,
    ``explain``); nothing for an edition that agrees. From the finding's
    mappings as :func:`listed` gives them. Rows that are not on record say
    only that they were worked out, so for those the tables are asked how:
    ``stored`` is the category the finding stores."""
    rows = [m for m in listed_rows if m["standard"] == TOP10]
    if any(m["origin"] == COMPUTED for m in rows):
        filed = {
            key: value
            for key, value in top10.derived(cwe, stored).items()
            if key in top10.editions()
        }
    else:
        filed = {m["version"]: (m["item"], m["origin"], m["basis"]) for m in rows}
    return top10.explain(filed, cwe, lang)


def _technique(version: str, item: str) -> dict[str, Any]:
    """A technique as the version it was issued under has it: its name and
    its tactics by name. One that version no longer holds keeps its id."""
    read = registry.find(ATTACK, version)
    found = ((read.document.get("techniques") or {}).get(item) if read else None) or {}
    tactics = (read.document.get("tactics") or {}) if read else {}
    return {
        "id": item,
        "version": version,
        "name": str(found.get("name") or ""),
        "tactics": [
            str((tactics.get(t) or {}).get("name") or t) for t in found.get("tactics") or []
        ],
    }


def techniques(listed_rows: Iterable[dict[str, str]]) -> list[dict[str, Any]]:
    """The ATT&CK techniques among a finding's mappings (as :func:`listed`
    gives them), each with its name and tactics as the version it was issued
    under has them; a technique that version no longer holds keeps its id."""
    return [_technique(m["version"], m["item"]) for m in listed_rows if m["standard"] == ATTACK]


# ── A report's manifest ──────────────────────────────────────────────────────


def _list_entry(key: str) -> dict[str, Any]:
    read = top10.standard(key)
    return {
        "standard": read.id,
        "version": read.version,
        "title": read.title,
        "source": read.published_at,
        "retrieved": read.retrieved,
        "file": read.file,
        "sha256": read.sha256,
    }


def _framework_entry(standard: str, version: str) -> dict[str, Any]:
    fw = compliance.all_frameworks().get(standard)
    read = registry.find(standard, version)
    if read is not None and read.kind == registry.CONTROLS:
        # The file this version's controls were read from.
        return {
            "standard": standard,
            "version": version,
            "title": read.title,
            "source": read.published_at,
            "retrieved": read.retrieved,
            "file": read.file,
            "sha256": read.sha256,
        }
    if fw is None:
        return {"standard": standard, "version": version, "title": standard}
    # A control approved under a version that is no longer installed is
    # named by that version.
    title = fw.label if version == fw.version else f"{fw.short} ({version})"
    entry: dict[str, Any] = {"standard": standard, "version": version, "title": title}
    if fw.citation:
        entry["source"] = fw.citation[0][1]
    return entry


def _attack_entry(version: str) -> dict[str, Any]:
    read = registry.find(ATTACK, version)
    if read is None:
        # Issued under a version that is no longer installed.
        return {"standard": ATTACK, "version": version, "title": f"MITRE ATT&CK v{version}"}
    return {
        "standard": read.id,
        "version": read.version,
        "title": read.title,
        "source": read.published_at,
        "retrieved": read.retrieved,
        "file": read.file,
        "sha256": read.sha256,
    }


# The lists and the guide for AI applications: what a finding is filed under
# by the table of ours that a manifest names beside them.
_AI = frozenset({top10.LLM_TOP10, top10.AGENTIC_TOP10, top10.AITG})


def _guide_entry(version: str) -> dict[str, Any]:
    """The AI Testing Guide, in the version a finding was filed under."""
    read = registry.find(top10.AITG, version)
    if read is None:  # issued under a version that is no longer installed
        return {"standard": top10.AITG, "version": version, "title": top10.AITG}
    return {
        "standard": read.id,
        "version": read.version,
        "title": read.title,
        "source": read.published_at,
        "retrieved": read.retrieved,
        "file": read.file,
        "sha256": read.sha256,
    }


def _ours(standard_id: str) -> dict[str, Any] | None:
    """One of our own files (a crosswalk), in its newest version, as a
    manifest names it."""
    found = registry.versions(standard_id)
    if not found:
        return None
    read = registry.get(standard_id, found[-1])
    return {
        "standard": read.id,
        "version": read.version,
        "title": read.title,
        "source": read.source,
        "file": read.file,
        "sha256": read.sha256,
    }


def manifest(dataset: dict) -> list[dict[str, Any]]:
    """Every standard and version a report used: the lists and frameworks
    its findings are mapped to, the list its table counts by, the versions of
    the ratings its findings carry, and the testing guide its coverage section
    follows. ``findings``: how many of the report's findings are mapped to the
    entry on record; ``computed``: how many were never issued and were worked
    out from today's tables."""
    rows = [
        *dataset.get("findings", []),
        *dataset.get("not_observed", []),
        *dataset.get("leads", []),
    ]
    counted_by = lists().get(str((dataset.get("owasp_top10") or {}).get("edition") or ""))
    entries: dict[tuple[str, str], dict[str, Any]] = {}

    def entry(standard: str, version: str) -> dict[str, Any]:
        if (standard, version) not in entries:
            key = _keys().get((standard, version))
            if key:
                made = _list_entry(key)
            elif standard == ATTACK:
                made = _attack_entry(version)
            elif standard == top10.AITG:
                made = _guide_entry(version)
            else:
                made = _framework_entry(standard, version)
            entries[(standard, version)] = {**made, "findings": 0, "computed": 0}
        return entries[(standard, version)]

    if counted_by:
        entry(*counted_by)["counted_by"] = True
    for key in dataset.get("compliance_frameworks") or []:
        fw = compliance.FRAMEWORKS.get(str(key))
        if fw is not None:
            entry(fw.key, fw.version)["held_to"] = True
    ratings = {"2.0": 0, "3.0": 0, "3.1": 0, "4.0": 0}
    with_cwe = not_in_list = not_for_classifying = 0
    # The EPSS scores the findings keep, by the model version that made them:
    # how many findings, and the days of the scores.
    scored: dict[str, list[str]] = {}
    for row in rows:
        for m in row.get("mappings") or []:
            made = entry(m["standard"], m["version"])
            made["computed" if m["origin"] == COMPUTED else "findings"] += 1
        # Each rating by the version its vector declares (app/cvss_version.py):
        # a 2.0 vector, which carries no label, is counted as 2.0.
        for vector in (row.get("cvss3_vector"), row.get("cvss4_vector")):
            version = cvss_version.declared(vector)
            if version in ratings:
                ratings[version] += 1
        listed = cwe_list.state(row.get("cwe"))
        with_cwe += listed != cwe_list.NONE
        not_in_list += listed in (cwe_list.UNKNOWN, cwe_list.MALFORMED)
        not_for_classifying += listed in _LISTED_BUT_NOT_ALLOWED
        epss = row.get("epss")
        if isinstance(epss, dict) and epss.get("known"):
            days = scored.setdefault(str(epss.get("model_version") or ""), [])
            days.append(str(epss.get("scored_on") or ""))
    out = sorted(entries.values(), key=lambda e: (e["standard"], e["version"]))
    # What is ours and no publisher's: the choices the lists leave open, and
    # the classes that lead from a weakness to a framework's controls.
    used = {standard for standard, _version in entries}
    if used & {TOP10, API_TOP10}:
        out += [made for made in [_ours(top10.CHOICES)] if made]
    if used & _AI:
        out += [made for made in [_ours(top10.AI_CHOICES)] if made]
    if used - {TOP10, API_TOP10} - _AI:
        out += [made for made in [_ours(compliance.CLASSES)] if made]
    if ATTACK in used:
        out += [made for made in [_ours(attack.CROSSWALK)] if made]
    for version, count in ratings.items():
        if count:
            out.append(
                {
                    "standard": CVSS,
                    "version": version,
                    "title": f"CVSS v{version}",
                    "source": "https://www.first.org/cvss/",
                    "findings": count,
                }
            )
    if with_cwe:
        # The list the identifiers were read against (app/cwe.py): which
        # version, the file it was read from, and how many of the report's
        # findings carry an identifier that version does not hold or allow.
        read = cwe_list.installed()
        out.append(
            {
                "standard": CWE,
                "version": read.version,
                "title": read.title,
                "source": read.published_at,
                "retrieved": read.retrieved,
                "file": read.file,
                "sha256": read.sha256,
                "findings": with_cwe,
                "not_in_list": not_in_list,
                "not_for_classifying": not_for_classifying,
                "note": "Identifiers as the checks and people filed them, read against "
                "this version of the list.",
            }
        )
    for model, days in sorted(scored.items()):
        out.append(
            {
                "standard": EPSS,
                "version": model,
                "title": "EPSS",
                "source": "https://www.first.org/epss/",
                "findings": len(days),
                # The latest day among the scores these findings keep.
                "as_of": max(days),
                "note": "Scores as the findings keep them, made by the model version "
                "shown; each finding says the day its score is as of."
                if model
                else "Scores as the findings keep them; the feed that gave them did "
                "not say which model version scored them.",
            }
        )
    if dataset.get("methods"):
        # The methods the report names and the table of ours that says which
        # records count toward which of their phases (app/methods.py).
        out += methods.manifest_entries()
    if dataset.get("engagement_provisions"):
        out += [made for made in [provisions.manifest_entry()] if made]
    if dataset.get("crypto_inventory"):
        # The publication the cryptographic inventory is read against, and
        # the table of ours that says which name falls under which of its
        # rows (app/crypto_inventory.py).
        out += crypto_inventory.manifest_entries()
    covered = {
        str(item.get("framework"))
        for target in dataset.get("methodology") or []
        for item in target.get("items") or []
    }
    if covered:
        # The lists the coverage section's cases are of, and the table of
        # ours that says which checks test which case (app/methodology.py).
        # A list the findings are mapped to as well is named once, above.
        named = {(made["standard"], made["version"]) for made in out}
        out += [
            made
            for made in methodology.manifest_entries(covered)
            if (made["standard"], made["version"]) not in named
        ]
    return out
