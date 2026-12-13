"""Both SARIF files (the findings' own, app/sarif.py, and a report's,
app/reporting/machine.py) held against the standard's own schema and against
what its text asks of a taxonomy.

The schema is OASIS's, as published with SARIF 2.1.0 Errata 01 (the file
beside these tests says where it was read from). It is JSON Schema draft 4.
What the schema cannot say is checked by hand below, each with the clause it
comes from."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft4Validator

from app import cwe as cwe_list
from app import mappings, sarif, top10
from app import standards_registry as registry
from app.enums import Confidence, ScanEngine, Severity
from app.models import Finding, FindingMapping
from app.reporting import machine

SCHEMA_FILE = Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json"
# sha256 of the file OASIS publishes at
# https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
# as read on 11 December 2026.
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


@pytest.fixture(scope="module")
def validator() -> Draft4Validator:
    raw = SCHEMA_FILE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SCHEMA_SHA256
    schema = json.loads(raw)
    Draft4Validator.check_schema(schema)
    return Draft4Validator(schema)


def _problems(validator: Draft4Validator, doc: dict[str, Any]) -> list[str]:
    return [
        f"{'/'.join(str(p) for p in e.absolute_path)}: {e.message[:200]}"
        for e in validator.iter_errors(doc)
    ]


def _finding(db, target, **over) -> Finding:
    values = {
        "project_id": target.project_id,
        "target_id": target.id,
        "fingerprint": over.pop("fingerprint", "f" * 64),
        "title": "SQL injection, shown",
        "description": "…",
        "severity": Severity.HIGH,
        "engine_severity": Severity.HIGH,
        "confidence": Confidence.HIGH,
        "cwe": "CWE-89",
        "cvss_score": 8.6,
        "endpoint": "/api/items",
        "param": "id",
        "evidence": "…",
        "engine": ScanEngine.BASELINE,
        "test_class": "injection_probes",
        "last_seen_at": datetime(2026, 12, 1, tzinfo=UTC),
        **over,
    }
    f = Finding(**values)
    db.add(f)
    db.commit()
    return f


def _mixed(db, target) -> dict[str, Finding]:
    """Findings of every sort a taxonomy has to carry."""
    out = {
        # A listed weakness that a Top 10 category cites.
        "sqli": _finding(db, target),
        # The same rule at another address: one rule, two results.
        "sqli2": _finding(db, target, fingerprint="a" * 64, endpoint="/api/other"),
        # A weakness the LLM list is reached by.
        "prompt": _finding(
            db,
            target,
            fingerprint="b" * 64,
            title="The assistant follows instructions placed in a document",
            cwe="CWE-1427",
            endpoint="/chat",
            param="",
            test_class="",
        ),
        # A number the installed list does not hold.
        "unknown": _finding(
            db,
            target,
            fingerprint="c" * 64,
            title="A weakness with a number nobody issued",
            cwe="CWE-999999",
            endpoint="/x",
            param="",
        ),
        # No weakness at all.
        "none": _finding(
            db,
            target,
            fingerprint="d" * 64,
            title="Something a person noted",
            cwe="",
            severity=Severity.INFO,
            cvss_score=0.0,
            endpoint="/y",
            param="",
        ),
    }
    return out


def _issued(db, findings: dict[str, Finding]) -> dict[Any, list[FindingMapping]]:
    """A technique and a control a person approved, on record for one finding;
    the others are filed by today's tables."""
    f = findings["sqli"]
    attack = registry.get(mappings.ATTACK, registry.versions(mappings.ATTACK)[-1])
    rows = [
        FindingMapping(
            finding_id=f.id,
            standard="mitre_attack",
            version=attack.version,
            item="T1190",
            origin=mappings.MIGRATION,
            basis="weakness",
        ),
        FindingMapping(
            finding_id=f.id,
            standard="iso_27001",
            version="2022",
            item="A.8.28",
            origin=mappings.APPROVED,
            basis="",
        ),
    ]
    for row in rows:
        db.add(row)
    db.commit()
    return {f.id: rows}


def _taxonomy_checks(doc: dict[str, Any]) -> dict[str, Any]:
    """What the text asks and the schema cannot say; returns the run."""
    (run,) = doc["runs"]
    driver = run["tool"]["driver"]
    taxonomies = run.get("taxonomies", [])
    names = [t["name"] for t in taxonomies]
    # 3.14.8: "an array of zero or more unique toolComponent objects".
    assert len(set(names)) == len(names)
    assert len({t["guid"] for t in taxonomies}) == len(taxonomies)
    for t in taxonomies:
        # 3.19.3: a standard taxonomy "SHALL contain a taxa property … and
        # SHALL NOT contain a rules property".
        assert t["taxa"] and "rules" not in t and "notifications" not in t
        ids = [x["id"] for x in t["taxa"]]
        assert len(set(ids)) == len(ids)
        # Only what the run uses is listed, and the file says so (3.19.23).
        assert t["isComprehensive"] is False
    # 3.19.26: the taxonomies the driver's rules are classified by.
    supported = driver.get("supportedTaxonomies", [])
    assert [(s["name"], s["index"], s["guid"]) for s in supported] == [
        (t["name"], at, t["guid"]) for at, t in enumerate(taxonomies)
    ]

    def resolves(ref: dict[str, Any]) -> tuple[str, str]:
        """3.52, 3.54: a reference's index, name and guid name one thing."""
        component = ref["toolComponent"]
        taxonomy = taxonomies[component["index"]]
        assert taxonomy["name"] == component["name"]
        assert taxonomy["guid"] == component["guid"]
        assert taxonomy["taxa"][ref["index"]]["id"] == ref["id"]
        return taxonomy["properties"]["standard"], ref["id"]

    used: set[tuple[str, str]] = set()
    by_rule: dict[str, dict[tuple[str, str], list[str]]] = {}
    for rule in driver["rules"]:
        kinds: dict[tuple[str, str], list[str]] = {}
        for relationship in rule.get("relationships", []):
            at = resolves(relationship["target"])
            assert at not in kinds, "a rule names a taxon once"
            # 3.53.3: the kinds this file uses.
            assert relationship["kinds"] in (["superset"], ["relevant"])
            kinds[at] = relationship["kinds"]
            used.add(at)
        by_rule[rule["id"]] = kinds
    for result in run["results"]:
        kinds = by_rule[result["ruleId"]]
        for ref in result.get("taxa", []):
            at = resolves(ref)
            # 3.27.8: a result's taxa are among its rule's, and those it has
            # by a superset relationship are not repeated.
            assert kinds[at] == ["relevant"]
    # No taxon is listed that nothing points at.
    assert used == {(t["properties"]["standard"], x["id"]) for t in taxonomies for x in t["taxa"]}
    return run


def _by_standard(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Each standard's taxonomy; of a list with several editions, the newest."""
    out: dict[str, dict[str, Any]] = {}
    for t in sorted(run.get("taxonomies", []), key=lambda t: t.get("version", "")):
        out[t["properties"]["standard"]] = t
    return out


def _editions(run: dict[str, Any], standard: str) -> dict[str, dict[str, Any]]:
    return {t["version"]: t for t in run["taxonomies"] if t["properties"]["standard"] == standard}


def _taxa_of(run: dict[str, Any], result: dict[str, Any]) -> set[tuple[str, str]]:
    taxonomies = run["taxonomies"]
    return {
        (taxonomies[ref["toolComponent"]["index"]]["properties"]["standard"], ref["id"])
        for ref in result.get("taxa", [])
    }


def test_the_schema_refuses_what_is_not_sarif(validator) -> None:
    """The check below would mean nothing if the validator let anything by."""
    good = sarif.document([], [])
    assert _problems(validator, good) == []
    assert _problems(validator, {**good, "version": "2.0.0"})
    assert _problems(validator, {"version": "2.1.0"})  # no runs
    bad = sarif.document([], [{"message": {"text": "x"}, "level": "fatal"}])
    assert any("level" in p for p in _problems(validator, bad))
    bad = sarif.document([], [{"level": "error"}])  # a result has a message
    assert _problems(validator, bad)


def test_the_findings_file_is_valid_and_names_its_standards(db, make_target, validator) -> None:
    target = make_target(ready=True)
    findings = _mixed(db, target)
    issued = _issued(db, findings)
    doc = sarif.build(
        findings.values(),
        {target.id: target},
        version="1.2.3",
        public_url="https://app.example.test",
        issued=issued,
    )
    assert _problems(validator, doc) == []
    run = _taxonomy_checks(doc)
    by = _by_standard(run)

    # The weakness list, with its version and the file it was read from.
    listed = by[cwe_list.CWE]
    assert listed["version"] == cwe_list.version() and listed["organization"] == "MITRE"
    held = registry.get(cwe_list.CWE, cwe_list.version())
    assert listed["properties"]["sha256"] == held.sha256
    assert listed["properties"]["file"] == held.file
    weaknesses = {x["id"]: x for x in listed["taxa"]}
    # A number the list does not hold is no taxon of it.
    assert set(weaknesses) == {"CWE-89", "CWE-1427"}
    assert weaknesses["CWE-89"]["shortDescription"]["text"] == cwe_list.name("CWE-89")
    assert weaknesses["CWE-89"]["helpUri"].endswith("/definitions/89.html")

    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    results = {r["properties"]["id"]: r for r in run["results"]}
    sqli = results[str(findings["sqli"].id)]
    # A rule's weakness is a superset relationship; the result does not
    # repeat it (3.27.8).
    kinds = {
        (run["taxonomies"][r["target"]["toolComponent"]["index"]]["properties"]["standard"]): r[
            "kinds"
        ]
        for r in rules[sqli["ruleId"]]["relationships"]
    }
    assert kinds[cwe_list.CWE] == ["superset"]
    assert all(standard != cwe_list.CWE for standard, _ in _taxa_of(run, sqli))
    # What is on record for the finding: the technique and the control.
    assert _taxa_of(run, sqli) >= {("mitre_attack", "T1190"), ("iso_27001", "A.8.28")}
    technique = by["mitre_attack"]["taxa"][0]
    assert technique["id"] == "T1190" and technique["shortDescription"]["text"]
    assert by["mitre_attack"]["version"] == registry.versions(mappings.ATTACK)[-1]
    assert by["iso_27001"]["version"] == "2022"
    # The same rule at another address has no mapping on record: today's
    # tables file it, and its taxa are its own, not its neighbour's.
    other = results[str(findings["sqli2"].id)]
    assert other["ruleId"] == sqli["ruleId"]
    assert ("iso_27001", "A.8.28") not in _taxa_of(run, other)
    # Each edition of a list is a taxonomy of its own, under its own name.
    editions = _editions(run, "owasp_top10")
    filed = top10.derived("CWE-89", "", api=False)
    for key, (standard, version) in top10.lists().items():
        if standard != "owasp_top10":
            continue
        edition = editions[version]
        assert edition["organization"] == "OWASP" and version in edition["name"]
        assert filed[key][0] in {x["id"] for x in edition["taxa"]}
        assert (standard, filed[key][0]) in _taxa_of(run, other)
        assert all(x["shortDescription"]["text"] for x in edition["taxa"])
    assert len(editions) >= 2

    # The list for LLM applications is reached by its weakness.
    prompt = results[str(findings["prompt"].id)]
    assert (top10.LLM_TOP10, "LLM01:2026") in _taxa_of(run, prompt)
    assert by[top10.LLM_TOP10]["taxa"][0]["shortDescription"]["text"] == "Prompt Injection"

    # Nothing is said of a finding that nothing is known of.
    for key in ("unknown", "none"):
        bare = results[str(findings[key].id)]
        assert "taxa" not in bare
        assert "relationships" not in rules[bare["ruleId"]]
    # What a taxon cannot carry stays in the property bag.
    assert {m["origin"] for m in sqli["properties"]["mappings"]} >= {
        mappings.MIGRATION,
        mappings.APPROVED,
    }


def test_a_file_with_no_standard_to_name_has_no_taxonomies(db, make_target, validator) -> None:
    target = make_target(ready=True)
    f = _finding(db, target, cwe="", title="Something a person noted", param="")
    doc = sarif.build([f], {target.id: target})
    assert _problems(validator, doc) == []
    run = _taxonomy_checks(doc)
    assert "taxonomies" not in run and "supportedTaxonomies" not in run["tool"]["driver"]
    assert _problems(validator, sarif.build([], {})) == []


def test_two_files_name_one_standard_the_same_way(db, make_target) -> None:
    """A taxonomy's GUID is made from the standard and its version, so that a
    reader of two files can tell they speak of one list (3.19.6)."""
    target = make_target(ready=True)
    one = sarif.build([_finding(db, target)], {target.id: target})
    two = sarif.build(
        [_finding(db, target, fingerprint="e" * 64, cwe="CWE-79", title="Reflected XSS")],
        {target.id: target},
    )
    first = _by_standard(one["runs"][0])[cwe_list.CWE]
    second = _by_standard(two["runs"][0])[cwe_list.CWE]
    assert first["guid"] == second["guid"]
    assert first["taxa"] != second["taxa"]
    # Another version of the list is another taxonomy.
    assert sarif._guid(cwe_list.CWE, "4.0") != first["guid"]


def _dataset_finding(f: Finding, listed: list[dict[str, str]], **over) -> dict[str, Any]:
    return {
        "id": str(f.id),
        "title": f.title,
        "engine_title": f.title,
        "description": f.description,
        "severity": f.severity.value,
        "cwe": f.cwe,
        "cve": "",
        "owasp_category": "",
        "cvss4_score": 8.7,
        "cvss4_vector": "",
        "priority": "P2",
        "status": f.status.value,
        "confidence": f.confidence.value,
        "severity_confirmed": True,
        "endpoint": f.endpoint,
        "target_hostname": "api.example.test",
        "fingerprint": f.fingerprint,
        "mappings": listed,
        "compliance": [],
        **over,
    }


def test_a_report_s_file_is_valid_and_names_its_standards(db, make_target, validator) -> None:
    target = make_target(ready=True)
    findings = _mixed(db, target)
    issued = _issued(db, findings)
    rows = [
        _dataset_finding(f, mappings.listed(issued.get(f.id, []), f, api=False))
        for f in findings.values()
    ]
    dataset = {
        "meta": {"version": "1.2.3"},
        "project": {"name": "A project"},
        "findings": rows[:-1],
        "leads": rows[-1:],
        "standards": [{"id": "cwe", "version": cwe_list.version()}],
    }
    doc = json.loads(machine.sarif_bytes(dataset))
    assert _problems(validator, doc) == []
    run = _taxonomy_checks(doc)
    by = _by_standard(run)
    assert {x["id"] for x in by[cwe_list.CWE]["taxa"]} == {"CWE-89", "CWE-1427"}
    assert set(by) == {cwe_list.CWE, "mitre_attack", "iso_27001", "owasp_top10", top10.LLM_TOP10}
    # The report's file and the findings' own name a standard the same way.
    own = sarif.build(findings.values(), {target.id: target}, issued=issued)
    theirs = _by_standard(own["runs"][0])
    for standard, taxonomy in by.items():
        assert taxonomy["guid"] == theirs[standard]["guid"]
        assert {x["id"] for x in taxonomy["taxa"]} == {x["id"] for x in theirs[standard]["taxa"]}
    assert {t["guid"] for t in run["taxonomies"]} == {
        t["guid"] for t in own["runs"][0]["taxonomies"]
    }
    # A lead is still a result of kind review, and valid as one.
    assert run["results"][-1]["kind"] == "review" and run["results"][-1]["level"] == "none"
    assert run["properties"]["standards"] == dataset["standards"]


def test_both_files_carry_the_cvss_4_rating_and_the_3_x_rating_beside_it(
    db, make_target, validator
) -> None:
    """D4b: a reader who still counts in 3.1 finds that rating too, and a
    person's rating is the one given where there is one."""
    target = make_target(ready=True)
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
    v3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    theirs = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
    f = _finding(db, target, cvss4_score=9.3, cvss4_vector=v4, cvss_score=9.1, cvss_vector=v3)
    doc = sarif.build([f], {target.id: target})
    assert _problems(validator, doc) == []
    bag = doc["runs"][0]["results"][0]["properties"]
    assert (bag["cvss4Score"], bag["cvss4Vector"]) == (9.3, v4)
    assert (bag["cvss3Score"], bag["cvss3Vector"]) == (9.1, v3)
    # With the CVSS version that rating is in, as stored with the vector: a
    # 3.0 vector is not called 3.1, and a 2.0 one an import gave says 2.0.
    assert bag["cvss3Version"] == "3.1"
    for vector, version in (
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "3.0"),
        ("AV:N/AC:L/Au:N/C:P/I:P/A:P", "2.0"),
        ("", ""),
    ):
        f.cvss_vector = vector
        bag = sarif.build([f], {target.id: target})["runs"][0]["results"][0]["properties"]
        assert (bag["cvss3Vector"], bag["cvss3Version"]) == (vector, version)
    f.cvss_vector = v3
    f.person_cvss3_score, f.person_cvss3_vector = 7.4, theirs
    bag = sarif.build([f], {target.id: target})["runs"][0]["results"][0]["properties"]
    assert (bag["cvss3Score"], bag["cvss3Vector"]) == (7.4, theirs)
    assert bag["cvss3Version"] == "3.1"

    row = _dataset_finding(
        f, [], cvss4_vector=v4, cvss3_score=7.4, cvss3_vector=theirs, cvss3_version="3.1"
    )
    dataset = {
        "meta": {"version": "1.2.3"},
        "project": {"name": "A project"},
        "findings": [row],
        "leads": [],
        "standards": [],
    }
    doc = json.loads(machine.sarif_bytes(dataset))
    assert _problems(validator, doc) == []
    bag = doc["runs"][0]["results"][0]["properties"]
    assert (bag["cvss4_score"], bag["cvss4_vector"]) == (8.7, v4)
    assert (bag["cvss3_score"], bag["cvss3_vector"]) == (7.4, theirs)
    assert bag["cvss3_version"] == "3.1"


def test_both_files_carry_what_a_finding_keeps_of_exploitation(db, make_target, validator) -> None:
    """SC3, SC4: the EPSS score as of its day with the model that made it,
    and the day CISA added the CVE with the catalogue that was read. A
    finding that keeps none says so with an empty value, never a zero."""
    from datetime import date

    target = make_target(ready=True)
    f = _finding(db, target, cve="CVE-2021-44228")
    plain = sarif.build([f], {target.id: target})
    assert _problems(validator, plain) == []
    bag = plain["runs"][0]["results"][0]["properties"]
    assert bag["epss"] is None and bag["knownExploited"] is False
    assert (
        bag["knownExploitedAddedOn"],
        bag["knownExploitedCatalogVersion"],
        bag["knownExploitedCatalogDate"],
    ) == ("", "", "")

    f.known_exploited = True
    f.kev_added_on, f.kev_catalog_version = date(2021, 12, 10), "2026.11.27"
    f.kev_catalog_date = date(2026, 11, 27)
    f.epss_score, f.epss_percentile = 0.99999, 1.0
    f.epss_scored_on, f.epss_model_version = date(2026, 11, 27), "v2026.06.15"
    doc = sarif.build([f], {target.id: target})
    assert _problems(validator, doc) == []
    bag = doc["runs"][0]["results"][0]["properties"]
    assert bag["epss"] == {
        "score": 0.99999,
        "percentile": 1.0,
        "scoredOn": "2026-11-27",
        "modelVersion": "v2026.06.15",
    }
    assert (
        bag["knownExploited"],
        bag["knownExploitedAddedOn"],
        bag["knownExploitedCatalogVersion"],
        bag["knownExploitedCatalogDate"],
    ) == (True, "2021-12-10", "2026.11.27", "2026-11-27")

    kept = {
        "known": True,
        "cve": "CVE-2021-44228",
        "score": 0.99999,
        "percentile": 1.0,
        "scored_on": "2026-11-27",
        "model_version": "v2026.06.15",
        "age_days": 15,
        "stale": False,
        # What the feed says on the day of the report is not the finding's
        # own: the property bag carries the kept score only.
        "now": {"cve": "CVE-2021-44228", "score": 0.5, "percentile": 0.9},
    }
    row = _dataset_finding(
        f,
        [],
        cve="CVE-2021-44228",
        known_exploited=True,
        known_exploited_added_on="2021-12-10",
        known_exploited_catalog_version="2026.11.27",
        known_exploited_catalog_date="2026-11-27",
        epss=kept,
    )
    bare = _dataset_finding(f, [], cve="CVE-2099-0001", epss={"known": False, "now": None})
    dataset = {
        "meta": {"version": "1.2.3"},
        "project": {"name": "A project"},
        "findings": [row, bare],
        "leads": [],
        "standards": [],
    }
    doc = json.loads(machine.sarif_bytes(dataset))
    assert _problems(validator, doc) == []
    bag, none = (r["properties"] for r in doc["runs"][0]["results"])
    assert bag["epss"] == {
        "score": 0.99999,
        "percentile": 1.0,
        "scored_on": "2026-11-27",
        "model_version": "v2026.06.15",
    }
    assert (
        bag["known_exploited"],
        bag["known_exploited_added_on"],
        bag["known_exploited_catalog_version"],
        bag["known_exploited_catalog_date"],
    ) == (True, "2021-12-10", "2026.11.27", "2026-11-27")
    assert none["epss"] is None and none["known_exploited"] is False
    assert none["known_exploited_added_on"] == ""


def test_the_exports_a_person_downloads_are_valid(
    client, db, make_target, make_user, login, validator
) -> None:
    from app.rbac import Role

    target = make_target(ready=True)
    _mixed(db, target)
    login(make_user(Role.TESTER))
    doc = client.get(f"/api/targets/{target.id}/findings.sarif?unresolved=false").json()
    assert _problems(validator, doc) == []
    run = _taxonomy_checks(doc)
    assert cwe_list.CWE in _by_standard(run)


def test_the_checks_here_catch_a_reference_that_points_elsewhere(db, make_target) -> None:
    """The hand checks above are worth what they refuse."""
    import copy

    target = make_target(ready=True)
    doc = sarif.build([_finding(db, target)], {target.id: target})
    _taxonomy_checks(doc)

    moved = copy.deepcopy(doc)
    moved["runs"][0]["results"][0]["taxa"][0]["id"] = "A00:0000"
    with pytest.raises(AssertionError):
        _taxonomy_checks(moved)

    repeated = copy.deepcopy(doc)
    rule = repeated["runs"][0]["tool"]["driver"]["rules"][0]
    weakness = next(r["target"] for r in rule["relationships"] if r["kinds"] == ["superset"])
    repeated["runs"][0]["results"][0]["taxa"].append(weakness)
    with pytest.raises(AssertionError):
        _taxonomy_checks(repeated)

    unlisted = copy.deepcopy(doc)
    del unlisted["runs"][0]["tool"]["driver"]["supportedTaxonomies"][0]
    with pytest.raises(AssertionError):
        _taxonomy_checks(unlisted)

    unused = copy.deepcopy(doc)
    unused["runs"][0]["taxonomies"][0]["taxa"].append({"id": "CWE-1"})
    with pytest.raises(AssertionError):
        _taxonomy_checks(unused)
