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
COMPUTED: dict[str, frozenset[str]] = {}

# Places not yet named. P1-1 names them family by family; the list only ever
# shrinks, and it is empty when the package is done.
NOT_YET_NAMED: frozenset[str] = frozenset(
    {
        "ai/agents/apk_review.py:ApkReviewAgent.apply",
        "apk/checks.py:_rule_finding",
        "apk/mobsf.py:_Reader._add",
        "ipa/analyzer.py:_finding",
        "scanning/access_matrix.py:_finding",
        "scanning/access_matrix.py:_guarded_by_method",
        "scanning/access_matrix.py:_open_pages",
        "scanning/active_probes.py:_header_finding",
        "scanning/active_probes.py:_lookup_finding",
        "scanning/active_probes.py:_oob_finding",
        "scanning/active_probes.py:_template_finding",
        "scanning/active_probes.py:_traversal_finding",
        "scanning/api_attacks.py:_accepted_finding",
        "scanning/api_attacks.py:_failed_finding",
        "scanning/api_attacks.py:_forged_token",
        "scanning/api_attacks.py:_neighbours",
        "scanning/api_attacks.py:_open_function",
        "scanning/api_attacks.py:_written_by_nobody",
        "scanning/api_attacks.py:check_brute_force",
        "scanning/api_objects.py:_password_as_other",
        "scanning/api_objects.py:_remove_as_others",
        "scanning/api_objects.py:_served",
        "scanning/api_objects.py:_written",
        "scanning/api_properties.py:_finding",
        "scanning/api_registration.py:_judge",
        "scanning/attacks.py:_command_finding",
        "scanning/attacks.py:_guess",
        "scanning/attacks.py:_served",
        "scanning/attacks.py:_sql_finding",
        "scanning/attacks.py:_taken_finding",
        "scanning/cache_deception.py:_kept",
        "scanning/cache_deception.py:_served",
        "scanning/checks.py:_any_parameter_error",
        "scanning/checks.py:_catalogue_versions",
        "scanning/checks.py:_cors_finding",
        "scanning/checks.py:_cross_domain_policies",
        "scanning/checks.py:_reflection_finding",
        "scanning/checks.py:banner_finding",
        "scanning/checks.py:check_api_exposure",
        "scanning/checks.py:check_client_scripts",
        "scanning/checks.py:check_client_scripts.known_vulnerable",
        "scanning/checks.py:check_directory_listing",
        "scanning/checks.py:check_host_discovery",
        "scanning/checks.py:check_host_header",
        "scanning/checks.py:check_http_methods",
        "scanning/checks.py:check_input_reflection",
        "scanning/checks.py:check_insecure_cookies",
        "scanning/checks.py:check_open_redirect.finding",
        "scanning/checks.py:check_page_content",
        "scanning/checks.py:check_security_headers",
        "scanning/checks.py:check_sensitive_files",
        "scanning/checks.py:check_transport_security",
        "scanning/checks.py:check_verbose_errors",
        "scanning/checks.py:check_well_known_files",
        "scanning/content_discovery.py:backup_copies",
        "scanning/content_discovery.py:directories_below",
        "scanning/design_checks.py:_only_for_a_role_not_here",
        "scanning/design_checks.py:_permission",
        "scanning/dom_xss.py:check",
        "scanning/dom_xss.py:check_view",
        "scanning/engines.py:_finding_of",
        "scanning/filters.py:can_be_passed",
        "scanning/flows.py:_both",
        "scanning/flows.py:_left_out",
        "scanning/flows.py:_twice",
        "scanning/flows.py:_value",
        "scanning/framing.py:check",
        "scanning/function_writes.py:_escalates",
        "scanning/function_writes.py:_makes_accounts_finding",
        "scanning/function_writes.py:_raises",
        "scanning/function_writes.py:_remove_as_lower",
        "scanning/function_writes.py:_taken_marked",
        "scanning/graphql_check.py:_names_given_away",
        "scanning/graphql_check.py:check_graphql",
        "scanning/graphql_check.py:consoles",
        "scanning/graphql_mutations.py:_command_in",
        "scanning/graphql_mutations.py:_stored_finding",
        "scanning/graphql_mutations.py:fetch_finding",
        "scanning/input_tests.py:_failure_finding",
        "scanning/input_tests.py:_findings",
        "scanning/input_tests.py:_forgery_tests",
        "scanning/input_tests.py:_kept_finding",
        "scanning/input_tests.py:_purpose_finding",
        "scanning/input_tests.py:_reflection_finding",
        "scanning/input_tests.py:_stored",
        "scanning/netscan.py:findings_for",
        "scanning/oracles.py:finding",
        "scanning/prompt_canary.py:prompt_canary",
        "scanning/prototype_pollution.py:_finding",
        "scanning/prototype_pollution.py:check_client",
        "scanning/resource_limits.py:alias_finding",
        "scanning/resource_limits.py:depth_finding",
        "scanning/resource_limits.py:page_size",
        "scanning/serialized.py:findings",
        "scanning/session_checks.py:_after_logout",
        "scanning/session_checks.py:_before_the_code",
        "scanning/session_checks.py:_default_sign_in",
        "scanning/session_checks.py:_kept_in_storage",
        "scanning/session_checks.py:_not_renewed",
        "scanning/session_checks.py:_token_findings",
        "scanning/session_lifetime.py:after_password_change",
        "scanning/session_lifetime.py:ask_idle",
        "scanning/session_lifetime.py:concurrent",
        "scanning/session_lifetime.py:identifiers",
        "scanning/session_lifetime.py:remember_me",
        "scanning/signin_flow.py:ask_again",
        "scanning/signin_flow.py:read",
        "scanning/signin_tests.py:_code_limit",
        "scanning/signin_tests.py:_enumeration",
        "scanning/signin_tests.py:_password_limit",
        "scanning/signin_tests.py:_reset",
        "scanning/signin_tests.py:_sql_field.finding",
        "scanning/storage_names.py:check",
        "scanning/tactics.py:nosql_operator",
        "scanning/tactics.py:redirect_allow_list",
        "scanning/tactics.py:sql_error",
        "scanning/tls_check.py:_finding",
        "scanning/token_attacks.py:_as_another",
        "scanning/token_attacks.py:_finding",
        "scanning/token_attacks.py:_key_address",
        "scanning/xml_entities.py:_fetched",
        "scanning/xml_entities.py:entity_file",
        "scanning/zap.py:_attack_findings",
        "scanning/zap.py:parse_report",
    }
)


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
