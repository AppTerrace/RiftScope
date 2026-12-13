"""The check registry: everything that can file a finding, declared as data.

A finding is traced to a published standard through the check that filed it.
So every place in the engine that makes a finding names a **check** by its
id, and ``check_registry.yaml`` (beside this file) says of each check:

  ``id``          ``<stage>.<what it reports>``, lower case; never reused.
  ``version``     a whole number from 1. Raised whenever what the check sends,
                  what it takes as proof, or what it files changes.
  ``test_class``  the stage of a scan that runs it: a name of
                  ``app.enums.TestClass`` or ``DestructiveClass``, or one of
                  ``OTHER_STAGES``. The check's impact class is its stage's
                  (app/scanning/impact.py).
  ``title``       what it reports, in a line.
  ``cwe``         the weaknesses it files a finding under (CWE ids of the
                  installed list). ``cwe_from`` says where the id comes from
                  when the check does not fix it (a rule, an engine's result).
  ``cvss``        the base vectors it files; ``cvss_from`` likewise.
  ``wstg``        the OWASP WSTG test cases it tests, each one that the table
                  of test sources (app/standards/riftscope_test_sources.json)
                  names its stage for.
  ``references``  pages that describe the weakness or the test.

The other lists a finding is shown under (the OWASP Top 10, the API Security
Top 10, the lists for AI applications, MITRE ATT&CK, the control frameworks)
are not repeated here: they follow from the finding's CWE through the tables
of app/standards, which are data too. ``standards_of`` gives them for a check.

The file carries a version of its own (``metadata.version``): the
**definitions version**. A finding stores the id and version of its check and
the definitions version it was filed under (``Finding.check_id``,
``check_version``, ``definitions_version``), so that a finding can be traced
to what the check was when it filed it.

``docs/checks.md`` is this registry written out (``python -m
app.scanning.check_registry``), and a test holds the two together. Another
test reads the engine's source and fails on a finding made without a
registered check.
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from app.enums import DestructiveClass, TestClass

FILE = Path(__file__).with_name("check_registry.yaml")
API_VERSION = "defs.riftscope/v1"
KIND = "CheckRegistry"

# What a finding filed before the registry existed says of its check's
# version (migration 0089 writes it; nothing else does).
BEFORE = "before registry"

# Stages that are not a test class of a scan: what reads an uploaded app or
# its source without sending anything, and what a person or a model files.
# One of them sends: the requests a model writes, which the engine screens,
# sends and judges under a declaration of their own (impact.MODEL_REQUESTS).
OTHER_STAGES: dict[str, str] = {
    "apk": "reads an uploaded Android package; sends nothing",
    "ipa": "reads an uploaded iOS package; sends nothing",
    "design": "compares what a scan saw with the rules of a design document; sends nothing",
    "model": "a finding a model proposed and a person approved",
    "model_requests": "a request a model wrote, sent by the engine and judged by its oracles",
    "engine": "kept from an engine's own output where no check of ours names it",
}

_ID = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9][a-z0-9_]*){1,3}$")
_CWE = re.compile(r"^CWE-[1-9]\d{0,5}$")
_CVSS = re.compile(r"^CVSS:(3\.1|4\.0)(/[A-Za-z]{1,3}:[A-Za-z]{1,2})+$")
_WSTG = re.compile(r"^WSTG-[A-Z]{4}-\d{2}$")
_VERSION = re.compile(r"^\d{4}\.\d{1,2}\.\d{1,3}$")
# Where the pages of the testing guide are read (docs/checks.md names a
# reference that is one of them by its case).
_WSTG_PAGES = (
    "https://owasp.org/www-project-web-security-testing-guide/v42/"
    "4-Web_Application_Security_Testing/"
)
_FIELDS = frozenset(
    {
        "id",
        "version",
        "test_class",
        "title",
        "cwe",
        "cwe_from",
        "cvss",
        "cvss_from",
        "wstg",
        "references",
        "note",
    }
)
MAX_CHECKS = 2000


class RegistryError(ValueError):
    """The registry file says something this engine cannot take."""


@dataclass(frozen=True)
class Check:
    id: str
    version: int
    test_class: str
    title: str
    cwe: tuple[str, ...] = ()
    cwe_from: str = ""
    cvss: tuple[str, ...] = ()
    cvss_from: str = ""
    wstg: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    note: str = ""


@dataclass(frozen=True)
class Registry:
    version: str  # the definitions version
    checks: dict[str, Check]


def stages() -> frozenset[str]:
    """Every name a check may give as its stage."""
    return frozenset(
        [t.value for t in TestClass] + [d.value for d in DestructiveClass] + list(OTHER_STAGES)
    )


def _texts(where: str, value: Any, pattern: re.Pattern[str] | None, limit: int) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > limit:
        raise RegistryError(f"{where}: a list of at most {limit}")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item or len(item) > 500:
            raise RegistryError(f"{where}: each entry is a text")
        if pattern is not None and not pattern.match(item):
            raise RegistryError(f"{where}: not taken: {item!r}")
        if item in out:
            raise RegistryError(f"{where}: {item!r} twice")
        out.append(item)
    return tuple(out)


def _text(where: str, value: Any, limit: int, required: bool = False) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or (required and not value.strip()) or len(value) > limit:
        raise RegistryError(f"{where}: a text of at most {limit} characters")
    return " ".join(value.split())


def _check(row: Any, allowed: frozenset[str]) -> Check:
    if not isinstance(row, dict) or not isinstance(row.get("id"), str):
        raise RegistryError("a check is a mapping with an id")
    cid = row["id"]
    where = f"check {cid}"
    if not _ID.match(cid) or len(cid) > 120:
        raise RegistryError(f"{where}: an id is <stage>.<what it reports>, lower case")
    unknown = set(row) - _FIELDS
    if unknown:
        raise RegistryError(f"{where}: unknown field(s): {', '.join(sorted(unknown))}")
    version = row.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or not 1 <= version <= 9999:
        raise RegistryError(f"{where}: its version is a whole number from 1")
    stage = row.get("test_class")
    if stage not in allowed:
        raise RegistryError(f"{where}: its test_class is not a stage of this engine: {stage!r}")
    cwe = _texts(f"{where}: cwe", row.get("cwe"), _CWE, 40)
    cwe_from = _text(f"{where}: cwe_from", row.get("cwe_from"), 300)
    if not cwe and not cwe_from:
        raise RegistryError(f"{where}: name its CWE, or say where it comes from (cwe_from)")
    cvss = _texts(f"{where}: cvss", row.get("cvss"), _CVSS, 40)
    cvss_from = _text(f"{where}: cvss_from", row.get("cvss_from"), 300)
    if not cvss and not cvss_from:
        raise RegistryError(f"{where}: name its CVSS vector, or say where it comes from")
    references = _texts(f"{where}: references", row.get("references"), None, 12)
    for ref in references:
        if not ref.startswith("https://"):
            raise RegistryError(f"{where}: a reference is an https address: {ref!r}")
    return Check(
        id=cid,
        version=version,
        test_class=stage,
        title=_text(f"{where}: title", row.get("title"), 200, required=True),
        cwe=cwe,
        cwe_from=cwe_from,
        cvss=cvss,
        cvss_from=cvss_from,
        wstg=_texts(f"{where}: wstg", row.get("wstg"), _WSTG, 12),
        references=references,
        note=_text(f"{where}: note", row.get("note"), 600),
    )


def parse(body: bytes | str) -> Registry:
    """A registry file's content as the engine uses it, or RegistryError."""
    try:
        doc = yaml.safe_load(body)
    except yaml.YAMLError as e:
        raise RegistryError(f"not YAML: {e}") from e
    if not isinstance(doc, dict) or doc.get("apiVersion") != API_VERSION:
        raise RegistryError(f"apiVersion is {API_VERSION}")
    if doc.get("kind") != KIND:
        raise RegistryError(f"kind is {KIND}")
    metadata = doc.get("metadata")
    version = metadata.get("version") if isinstance(metadata, dict) else None
    if not isinstance(version, str) or not _VERSION.match(version):
        raise RegistryError("metadata.version is the definitions version: YYYY.M.N")
    spec = doc.get("spec")
    rows = spec.get("checks") if isinstance(spec, dict) else None
    if not isinstance(rows, list) or not rows or len(rows) > MAX_CHECKS:
        raise RegistryError(f"spec.checks is a list of 1 to {MAX_CHECKS} checks")
    allowed = stages()
    checks: dict[str, Check] = {}
    for row in rows:
        check = _check(row, allowed)
        if check.id in checks:
            raise RegistryError(f"check {check.id}: twice")
        checks[check.id] = check
    return Registry(version=version, checks=checks)


@functools.cache
def registry() -> Registry:
    return parse(FILE.read_bytes())


def definitions_version() -> str:
    return registry().version


def get(check_id: str) -> Check | None:
    return registry().checks.get(check_id)


def everything() -> list[Check]:
    return list(registry().checks.values())


def stamp(check_id: str) -> tuple[str, str, str]:
    """(check id, check version, definitions version) as a finding stores
    them. A finding whose check is not registered (an engine's result filed
    before its site was named; a row made by hand) stores none of the three."""
    check = get(check_id) if check_id else None
    if check is None:
        return "", "", ""
    return check.id, str(check.version), definitions_version()


def score(vector: str) -> float:
    """The base score of one of a check's vectors (0.0 where it has none)."""
    from app.scanning.normalize import cvss_base_score

    return cvss_base_score(vector)


def highest_score(check: Check) -> float | None:
    """The highest base score the check files, or None where its vector is
    not fixed (``cvss_from``): a profile that selects by score keeps it."""
    if check.cvss_from or not check.cvss:
        return None
    return max(score(v) for v in check.cvss)


# ── the other lists, and the registry written out ────────────────────────────

WSTG = "wstg"
_APPS = frozenset({"apk", "ipa"})


def standards_of(check: Check) -> dict[str, tuple[str, ...]]:
    """What the weaknesses a check fixes map to in the other lists, by the
    tables the engine files a finding with — nothing here is a second
    crosswalk:

    - each OWASP list app/top10.py reads (``derived``, by the weakness
      alone): the Top 10 of 2025, the API Security Top 10, the lists for AI
      applications. The key is the standard and its version as the registry
      of standards names them: ``owasp_top10_2025``, ``owasp_api_top10_2023``,
      ``owasp_llm_top10_2026``. An entry of a list for AI applications, and
      a test of the AI Testing Guide (``owasp_aitg_1.0``), may follow from
      the check itself where the table of ours names it
      (``riftscope_ai_lists``, ``by_check``);
    - MITRE ATT&CK, by the class of the weakness (app/attack.py,
      ``of_finding``): ``mitre_attack``;
    - and under ``wstg`` the test cases the entry itself names.

    A list that holds nothing for the check is left out, and a check whose
    CWE comes from somewhere else (``cwe_from`` alone) has its ``wstg`` only.

    What it does not say. The Top 10 of 2021 is not given: a finding stores
    its 2021 category, which the place that files it writes, and that is
    not always the one OWASP's list puts the weakness in. Where the 2025
    list holds a weakness in no category, a finding is still filed under
    the one its 2021 category continues as (app/top10.py); none follows
    from the weakness, so none is given. The API list is a finding's only
    where its target is an API, and no technique is mapped for a finding
    of an app's file (app/mappings.py)."""
    from app import attack, top10

    found: dict[str, list[str]] = {}

    def add(key: str, item: str) -> None:
        held = found.setdefault(key, [])
        if item and item not in held:
            held.append(item)

    lists = top10.lists()
    stored = top10.stored_edition()
    for weakness in check.cwe:
        derived = top10.derived(weakness, "", api=True, check=check.id)
        for key, (item, _how, _basis) in derived.items():
            if key != stored:
                add("_".join(lists[key]), item)
        for technique in attack.of_finding(weakness, mobile=check.test_class in _APPS):
            add(attack.ATTACK, technique)
    for standard, version, test in top10.ai_tests().get(check.id, ()):
        add(f"{standard}_{version}", test)
    for case in check.wstg:
        add(WSTG, case)
    return {key: tuple(items) for key, items in found.items() if items}


def _impact_of(stage: str) -> tuple[str, str]:
    """(the impact class of a stage's requests, what it sends), as
    docs/checks.md says them."""
    from app.scanning import impact

    declared = impact.DECLARED.get(stage)
    if declared is None:
        return "sends nothing", OTHER_STAGES.get(stage, "")
    own = f"`{declared.impact.value}`"
    if declared.with_keys is not None:
        own += f"; with both keys `{declared.with_keys.value}`"
    return own, declared.sends


def _from(where: str) -> str:
    """Where a check's CWE or vector comes from, as a cell says it: the
    registry's own words where they say there is none."""
    return where if where.startswith("none") or not where else f"from {where}"


def _reference(address: str, cases: dict[str, str]) -> str:
    """A reference as a link: named by the test case or the weakness whose
    page it is, else by its host."""
    name = cases.get(address, "")
    if not name:
        found = re.fullmatch(r"https://cwe\.mitre\.org/data/definitions/(\d+)\.html", address)
        name = f"CWE-{found.group(1)}" if found else address.split("/")[2]
    return f"[{name}]({address})"


def written_out() -> str:
    """``docs/checks.md``: every check, stage by stage, with what follows
    from its CWE in the other lists."""
    from app import attack, methodology, top10
    from app import standards_registry as standards

    def cell(text: str) -> str:
        return text.replace("|", "\\|") or "–"

    lists = {key: "_".join(named) for key, named in top10.lists().items()}
    # The page of each case of the testing guide, to name a reference by.
    pages: dict[str, str] = {}
    for held in methodology.manifest_entries({methodology.WSTG}):
        guide = standards.find(str(held["standard"]), str(held["version"]))
        for area in (guide.document.get("areas") or []) if guide is not None else []:
            for case in area.get("cases") or [] if isinstance(area, dict) else []:
                page = str(case.get("page") or "").removesuffix(".md")
                if page:
                    pages[f"{_WSTG_PAGES}{page}"] = str(case.get("id"))
    reg = registry()
    by_stage: dict[str, list[Check]] = {}
    for check in reg.checks.values():
        by_stage.setdefault(check.test_class, []).append(check)
    fixed = sum(1 for c in reg.checks.values() if c.cwe)
    lines = [
        "# The checks: everything that can file a finding",
        "",
        "Generated from `api/app/scanning/check_registry.yaml` by `python -m "
        "app.scanning.check_registry` (run in `api/`); a test fails when this file and "
        "the registry differ. Do not edit it by hand.",
        "",
        "A **check** is one thing the engine can report. Every place in the code that "
        "makes a finding names its check by an id, `<stage>.<what it reports>`, and the "
        "registry says of each check what it files: its weakness (CWE), its CVSS "
        "vectors, the OWASP WSTG test cases it tests, and pages that describe the "
        "weakness or the test. A test reads the code and fails on a finding made "
        "without a registered check, and on a check whose entry names another CWE or "
        "vector than the code beside it writes.",
        "",
        f"Definitions version **{reg.version}**: {len(reg.checks)} checks in "
        f"{len(by_stage)} stages. A check has a version of its own, raised whenever what "
        "it sends, what it takes as proof or what it files changes; the definitions "
        "version is raised with it. A finding stores the id and version of its check "
        "and the definitions version it was filed under.",
        "",
        "## How to read the tables",
        "",
        "One table for each stage, in the order the registry lists them. A stage is a "
        "test class of a scan, a destructive class, or one of the few names for what is "
        "not a stage of a scan (an uploaded app's file, a model's requests). The line "
        "under a stage's name says what its requests may do, from "
        "[impact-classes.md](impact-classes.md).",
        "",
        '- **CWE**: the weaknesses the check files a finding under. "from …" where the '
        "check does not fix it: a rule's, an engine's result; \"none\" where what it "
        "reports is no weakness.",
        "- **CVSS**: the highest base score among the vectors the check files (the "
        'registry lists each vector); "from …" where the vector is not the check\'s '
        'to fix, "none" where none is filed.',
        "- **WSTG**: the cases of the OWASP Web Security Testing Guide v4.2 the check "
        "tests, each one that the table of test sources "
        "(`api/app/standards/riftscope_test_sources.json`) names its stage for. A dash: "
        "that table names the stage for none of what this check reports.",
        "- **Top 10:2025**, **API Top 10**, **ATT&CK**: not written in the registry. "
        "They follow from the CWE through the tables of `api/app/standards` (OWASP's "
        "own lists of the CWEs of each category, and this product's crosswalk to MITRE "
        f"ATT&CK), the way a finding is filed. So {len(reg.checks) - fixed} checks "
        "whose CWE is not fixed show a dash there: their findings are filed by the CWE "
        "each one carries. Where OWASP's 2025 list holds a weakness in no category, a "
        "finding is still filed under the category its 2021 one continues as; nothing "
        "follows from the weakness, and the column shows a dash. The API list is a "
        "finding's only where its target is an API, and no technique is mapped for a "
        "finding of an app's file.",
        "- **Impact**: the impact class of the stage's requests.",
        "",
    ]
    for stage, checks in by_stage.items():
        impact_class, sends = _impact_of(stage)
        lines += [
            f"## `{stage}`",
            "",
            f"Impact class: {impact_class}. {sends[:1].upper()}{sends[1:]}."
            if sends
            else f"Impact class: {impact_class}.",
            "",
            "| Check | v | What it reports | CWE | CVSS | WSTG | Top 10:2025 | API Top 10 "
            "| ATT&CK | Impact | References |",
            "|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for check in checks:
            follows = standards_of(check)
            weakness = ", ".join(check.cwe)
            if check.cwe_from:
                weakness = (
                    f"{weakness}; {_from(check.cwe_from)}" if weakness else _from(check.cwe_from)
                )
            highest = highest_score(check)
            rated = f"{highest:.1f}" if highest is not None else _from(check.cvss_from)
            lines.append(
                f"| `{check.id}` | {check.version} | {cell(check.title)} | {cell(weakness)} "
                f"| {cell(rated)} | {cell(', '.join(check.wstg))} "
                f"| {cell(', '.join(follows.get(lists.get(top10.Y2025, ''), ())))} "
                f"| {cell(', '.join(follows.get(lists.get(top10.API_2023, ''), ())))} "
                f"| {cell(', '.join(follows.get(attack.ATTACK, ())))} "
                f"| {impact_class} "
                f"| {cell(' '.join(_reference(r, pages) for r in check.references))} |"
            )
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":  # pragma: no cover
    import sys

    sys.stdout.write(written_out())
