"""The check registry (app/scanning/check_registry.py and .yaml): every place
in the engine that makes a finding names a registered check, and what the
registry says of a check is what the code files and what the standards
tables hold.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from app import cwe as cwe_list
from app import methodology
from app.scanning import check_registry as reg
from app.scanning import impact
from app.scanning.normalize import RawFinding, normalize

APP = Path(__file__).resolve().parents[1] / "app"

# Places where the id is not a literal at the call: the function, and the ids
# it can pass. Each is read here with the reason; a new one is added on
# purpose, never by letting the test pass.
COMPUTED: dict[str, frozenset[str]] = {
    # One helper builds every TLS finding; each of its callers passes the
    # check it files as a literal (a certificate out of its period is not a
    # weak cipher suite).
    "scanning/tls_check.py:_finding": frozenset(
        {
            "tls_certificate.not_valid_now",
            "tls_certificate.expires_soon",
            "tls_certificate.host_mismatch",
            "tls_certificate.untrusted_chain",
            "tls_certificate.weak_key",
            "tls_certificate.weak_signature",
            "tls_certificate.weak_ciphers_only",
            "tls_certificate.legacy_protocol",
            "tls_certificate.legacy_protocol_only",
        }
    ),
    # A callback is filed under the stage whose probe it answers: the
    # out-of-band check's own, the input tests', or a request a model wrote
    # (app/oast/late.py files those that come after a run). The helpers
    # take the stage and name its check.
    "scanning/active_probes.py:_oob_finding": frozenset(
        {
            "out_of_band.address_fetched",
            "input_validation.address_fetched",
            "model_requests.address_fetched",
        }
    ),
    "scanning/active_probes.py:_lookup_finding": frozenset(
        {
            "out_of_band.name_looked_up",
            "input_validation.name_looked_up",
            "model_requests.name_looked_up",
        }
    ),
    # One builder for an external entity that was fetched: of an XML body
    # (the probe of a parameter) and of an uploaded file (the upload class).
    "scanning/xml_entities.py:_fetched": frozenset(
        {
            "injection_probes.xml_external_entity_fetched",
            "file_upload_abuse.xml_external_entity",
        }
    ),
    # A filter that can be passed is found by the attack class whose value
    # it refused, and filed under that class: the builder takes the stage.
    "scanning/filters.py:can_be_passed": frozenset(
        {"active_sql_injection.filter_passed", "command_injection.filter_passed"}
    ),
    # One builder for a forged token that was taken and for an expired one:
    # the weakness it is handed tells the two apart (CWE-613 is the expiry).
    "scanning/token_attacks.py:_finding": frozenset(
        {"api_access_control.token_forged", "api_access_control.token_expired_accepted"}
    ),
}

# Places not yet named. P1-1 named them family by family; the list is empty
# and stays empty: a new place that makes a finding names its check.
NOT_YET_NAMED: frozenset[str] = frozenset()


def _sites() -> list[tuple[str, int, ast.Call, str]]:
    """Every ``RawFinding(...)`` call under app/: (file, line, call, the
    function it stands in)."""
    found: list[tuple[str, int, ast.Call, str]] = []
    for path in sorted(APP.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        rel = path.relative_to(APP).as_posix()

        def visit(node: ast.AST, inside: str, rel: str = rel) -> None:
            for child in ast.iter_child_nodes(node):
                name = inside
                if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                    name = f"{inside}.{child.name}" if inside else child.name
                if isinstance(child, ast.Call):
                    f = child.func
                    called = f.id if isinstance(f, ast.Name) else getattr(f, "attr", "")
                    if called == "RawFinding":
                        found.append((rel, child.lineno, child, inside))
                visit(child, name)

        visit(tree, "")
    return found


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _literal(node: ast.expr | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def test_every_place_that_makes_a_finding_names_a_registered_check() -> None:
    sites = _sites()
    assert len(sites) > 150  # the engine's, not a stray handful
    wrong: list[str] = []
    for rel, line, call, inside in sites:
        where = f"{rel}:{line}"
        key = f"{rel}:{inside}"
        named = _keyword(call, "check")
        if named is None:
            if key not in NOT_YET_NAMED:
                wrong.append(f"{where}: a finding is made without a check")
            continue
        literal = _literal(named)
        if literal is None:
            if key not in COMPUTED:
                wrong.append(f"{where}: the check is not a literal and {key} is not listed")
            continue
        if reg.get(literal) is None:
            wrong.append(f"{where}: check {literal!r} is not in the registry")
    assert not wrong, "\n".join(wrong)
    for key, ids in COMPUTED.items():
        for check_id in ids:
            assert reg.get(check_id) is not None, f"{key}: {check_id} is not in the registry"


def test_every_registered_check_is_one_the_engine_files() -> None:
    named = {lit for *_, call, _ in _sites() if (lit := _literal(_keyword(call, "check")))}
    named |= {check_id for ids in COMPUTED.values() for check_id in ids}
    unused = sorted(set(reg.registry().checks) - named)
    assert not unused, f"registered and filed nowhere: {unused}"


def test_what_a_place_files_is_what_its_check_declares() -> None:
    """Where the call writes its CWE or its vector out, the registry holds
    the same: a check's entry cannot drift from the code beside it."""
    wrong: list[str] = []
    for rel, line, call, _ in _sites():
        check = reg.get(_literal(_keyword(call, "check")) or "")
        if check is None:
            continue
        filed_cwe = _literal(_keyword(call, "cwe"))
        if filed_cwe and filed_cwe not in check.cwe and not check.cwe_from:
            wrong.append(f"{rel}:{line}: files {filed_cwe}, {check.id} declares {check.cwe}")
        vector = _literal(_keyword(call, "cvss_vector"))
        if vector and vector not in check.cvss and not check.cvss_from:
            wrong.append(f"{rel}:{line}: files {vector}, which {check.id} does not declare")
    assert not wrong, "\n".join(wrong)


def test_a_checks_weaknesses_and_test_cases_are_ones_the_standards_hold() -> None:
    cases = methodology.by_id()
    for check in reg.everything():
        for weakness in check.cwe:
            assert cwe_list.entry(weakness) is not None, f"{check.id}: {weakness}"
        for case in check.wstg:
            assert case in cases, f"{check.id}: {case} is not a case of the installed guide"
        # Its stage has an impact class, or sends nothing.
        if check.test_class not in reg.OTHER_STAGES:
            assert impact.of(check.test_class) is not None, check.id


def _names_the_stage(source: methodology.Source, stage: str) -> bool:
    """Whether a source of the table of test sources is this stage: a check,
    a destructive class or an engine by its name, and each test of the input
    catalog, which the input-validation class runs."""
    if source.kind in (methodology.CHECK, methodology.ATTACK, methodology.ENGINE):
        return source.key == stage
    return source.kind == methodology.INPUT and stage == "input_validation"


def test_a_test_case_a_check_names_is_one_the_table_gives_its_stage() -> None:
    """A check does not claim a case by itself: the table of test sources
    (app/standards/riftscope_test_sources.json) is what says which stage
    tests which case, and a check names only cases that name its stage."""
    cases = methodology.by_id()
    wrong = [
        f"{check.id}: {case} does not name {check.test_class} as a source"
        for check in reg.everything()
        for case in check.wstg
        if not any(_names_the_stage(source, check.test_class) for source in cases[case].sources)
    ]
    assert not wrong, "\n".join(wrong)


def _check(check_id: str) -> reg.Check:
    check = reg.get(check_id)
    assert check is not None, check_id
    return check


def test_the_other_lists_follow_from_a_checks_weakness() -> None:
    """standards_of reads the tables a finding is filed with; nothing of
    them is written in the registry."""
    sql = reg.standards_of(_check("active_sql_injection.in_parameter"))
    assert sql["owasp_top10_2025"] == ("A05:2025",)
    assert sql["mitre_attack"] == ("T1190",)
    assert sql["wstg"] == _check("active_sql_injection.in_parameter").wstg
    # CWE-89 is in no category of the API list, and the 2021 category is the
    # finding's own to store.
    assert "owasp_api_top10_2023" not in sql
    assert "owasp_top10_2021" not in sql

    other = reg.standards_of(_check("api_access_control.objects_by_number"))
    assert other["owasp_top10_2025"] == ("A01:2025",)
    assert other["owasp_api_top10_2023"] == ("API1:2023",)
    assert other["mitre_attack"] == ("T1190",)
    assert other["wstg"] == ("WSTG-ATHZ-04",)

    prompt = reg.standards_of(_check("injection_probes.prompt_injection"))
    # …and the test of the AI Testing Guide the canary carries out a part
    # of, which follows from the check and not from its weakness.
    assert prompt == {
        "owasp_llm_top10_2026": ("LLM01:2026",),
        "owasp_aitg_1.0": ("AITG-APP-01",),
    }
    # A probe for an AI application is filed by what it observes: the entry
    # its weakness alone would give (LLM01:2026) is not the one it is under.
    tool = reg.standards_of(_check("injection_probes.ai_tool_call_from_data"))
    assert tool["owasp_llm_top10_2026"] == ("LLM03:2026",)
    assert tool["owasp_agentic_top10_2026"] == ("ASI01",)
    assert tool["owasp_aitg_1.0"] == ("AITG-APP-06",)

    # A check whose weakness is a rule's has its test cases and no more, and
    # one that names neither has nothing.
    headers = _check("security_headers.missing")
    assert reg.standards_of(headers) == {"wstg": headers.wstg}
    assert reg.standards_of(_check("apk.rule")) == {}


def test_the_written_out_registry_is_the_one_the_file_makes() -> None:
    """docs/checks.md is generated: `python -m app.scanning.check_registry`
    in api/ writes it. Changing the registry without it fails here."""
    written = Path(__file__).resolve().parents[2] / "docs" / "checks.md"
    text = reg.written_out()
    assert written.read_text(encoding="utf-8") == text
    # Every check has its row, under its stage.
    for check in reg.everything():
        assert f"| `{check.id}` | {check.version} |" in text, check.id
        assert f"## `{check.test_class}`" in text, check.id


def test_a_finding_carries_its_check_its_version_and_the_definitions_version() -> None:
    check = reg.everything()[0]
    raw = RawFinding(
        title="t",
        description="d",
        severity="low",  # type: ignore[arg-type]
        confidence="high",  # type: ignore[arg-type]
        cwe=check.cwe[0] if check.cwe else "CWE-200",
        owasp_category="",
        cvss_vector="",
        endpoint="/",
        check=check.id,
    )
    n = normalize(raw, "target")
    assert (n.check_id, n.check_version) == (check.id, str(check.version))
    assert n.definitions_version == reg.definitions_version()
    # A check nobody registered leaves all three empty: it claims nothing.
    raw.check = "made.up"
    n = normalize(raw, "target")
    assert (n.check_id, n.check_version, n.definitions_version) == ("", "", "")


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"id": "Banner.Version"}, "lower case"),
        ({"version": 0}, "whole number"),
        ({"version": "1"}, "whole number"),
        ({"test_class": "no_such_stage"}, "not a stage"),
        ({"cwe": [], "cwe_from": None}, "name its CWE"),
        ({"cwe": ["CWE-0"]}, "not taken"),
        ({"cvss": [], "cvss_from": None}, "CVSS vector"),
        ({"cvss": ["AV:N/AC:L"]}, "not taken"),
        ({"wstg": ["WSTG-INFO-2"]}, "not taken"),
        ({"references": ["http://example.com/"]}, "https"),
        ({"severity": "high"}, "unknown field"),
    ],
)
def test_a_registry_file_that_says_something_else_is_refused(change: dict, said: str) -> None:
    import yaml

    doc = yaml.safe_load(reg.FILE.read_bytes())
    row = dict(doc["spec"]["checks"][0])
    row.update(change)
    doc["spec"]["checks"] = [{k: v for k, v in row.items() if v is not None}]
    with pytest.raises(reg.RegistryError, match=said):
        reg.parse(yaml.safe_dump(doc))


def test_an_id_is_registered_once_and_the_file_says_its_version() -> None:
    import yaml

    doc = yaml.safe_load(reg.FILE.read_bytes())
    doc["spec"]["checks"] = [doc["spec"]["checks"][0]] * 2
    with pytest.raises(reg.RegistryError, match="twice"):
        reg.parse(yaml.safe_dump(doc))
    doc["spec"]["checks"] = doc["spec"]["checks"][:1]
    doc["metadata"]["version"] = "next"
    with pytest.raises(reg.RegistryError, match="definitions version"):
        reg.parse(yaml.safe_dump(doc))


# ── What is stored (migration 0089) ──────────────────────────────────────────


def _raw(**over) -> RawFinding:
    from app.enums import Confidence, ScanEngine, Severity

    fields = {
        "title": "Version disclosure in server header",
        "description": "d",
        "severity": Severity.MEDIUM,
        "confidence": Confidence.HIGH,
        "cwe": "CWE-200",
        "owasp_category": "",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "endpoint": "/",
        "param": "server",
        "evidence": "Server: nginx/1.2.3",
        "engine": ScanEngine.BASELINE,
        "test_class": "banner_disclosure",
        "check": "banner_disclosure.version_in_header",
    }
    return RawFinding(**{**fields, **over})


def _stored(db, target, *raws: RawFinding):
    from app.scanning import runner

    _new, _reopened, hit = runner.upsert_findings(
        db,
        project_id=target.project_id,
        target_id=target.id,
        findings=[normalize(r, str(target.id)) for r in raws],
    )
    db.flush()
    return hit


def test_a_stored_finding_says_which_check_filed_it_and_in_which_version(
    db, make_target, monkeypatch
) -> None:
    target = make_target()
    (finding,) = _stored(db, target, _raw())
    check = reg.get("banner_disclosure.version_in_header")
    assert check is not None
    assert finding.check_id == check.id
    assert finding.check_version == str(check.version)
    assert finding.definitions_version == reg.definitions_version()

    # Seen again after the check and the definitions changed: the finding
    # says what the newest run that reported it was.
    newer = reg.Registry(
        version="2030.1.1",
        checks={check.id: reg.Check(**{**check.__dict__, "version": check.version + 1})},
    )
    monkeypatch.setattr(reg, "registry", lambda: newer)
    (again,) = _stored(db, target, _raw())
    assert again.id == finding.id
    assert (again.check_version, again.definitions_version) == (
        str(check.version + 1),
        "2030.1.1",
    )

    # A result with no registered check claims none, and takes none away.
    (once_more,) = _stored(db, target, _raw(check=""))
    assert once_more.id == finding.id and once_more.check_id == check.id
    (other,) = _stored(db, target, _raw(check="", param="x-powered-by", title="Other"))
    assert (other.check_id, other.check_version, other.definitions_version) == ("", "", "")


def test_findings_from_before_the_registry_are_told_so(db, make_target) -> None:
    """Migration 0089's statement, run over rows as the versions before it
    left them: the check is the stage that filed the finding, its version
    says there was no registry, and a finding with no stage is left alone."""
    import importlib.util

    from sqlalchemy import text

    path = APP.parent / "alembic" / "versions" / "0089_finding_check.py"
    spec = importlib.util.spec_from_file_location("m0089", path)
    assert spec and spec.loader
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    assert migration.BEFORE == reg.BEFORE

    target = make_target()
    old, by_hand, stamped = _stored(
        db,
        target,
        _raw(check=""),
        _raw(check="", test_class="", param="by-hand", title="Written by a person"),
        _raw(param="x-powered-by", title="Stamped"),
    )
    statement = text(migration.BACKFILL).bindparams(before=migration.BEFORE)
    db.execute(statement)
    db.execute(statement)  # twice changes nothing more
    for row in (old, by_hand, stamped):
        db.refresh(row)
    assert (old.check_id, old.check_version, old.definitions_version) == (
        "banner_disclosure",
        "before registry",
        "",
    )
    assert (by_hand.check_id, by_hand.check_version) == ("", "")
    assert stamped.check_id == "banner_disclosure.version_in_header"
    assert stamped.check_version != "before registry"


def test_the_api_and_the_export_show_a_findings_check(client, db, make_user, login, make_target):
    from app.rbac import Role

    admin = make_user(role=Role.ADMIN)
    target = make_target()
    (finding,) = _stored(db, target, _raw())
    db.commit()
    login(admin)
    got = client.get(f"/api/findings/{finding.id}")
    assert got.status_code == 200, got.text
    body = got.json()
    assert body["check_id"] == "banner_disclosure.version_in_header"
    assert body["check_version"] == "1"
    assert body["definitions_version"] == reg.definitions_version()
