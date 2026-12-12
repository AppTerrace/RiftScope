"""A Quick scan keeps High and Critical findings only — and no longer pays
for what it would throw away.

Its floor was applied when findings were stored: a Quick scan sent what a
Full scan sends and dropped most of the result. The checks none of whose
rules is rated above Medium are now left out of its plan, which says so;
and a script injection a browser confirmed is rated High, as the same
weakness is where a page's own script writes it, so that a Quick scan keeps
it.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

from app.enums import ScanIntensity, ScanProfile, Severity, TargetType, TestClass
from app.scanning import checks, xss_confirm
from app.scanning.normalize import RawFinding
from app.scanning.planner import build_plan

_SOURCE = Path(checks.__file__).read_text()
_TREE = ast.parse(_SOURCE)
_FUNCS = {n.name: n for n in ast.walk(_TREE) if isinstance(n, ast.FunctionDef)}


def _reached(name: str, seen: set[str]) -> set[str]:
    """Every function of checks.py a check can get to."""
    if name in seen or name not in _FUNCS:
        return seen
    seen.add(name)
    for node in ast.walk(_FUNCS[name]):
        if isinstance(node, ast.Name) and node.id in _FUNCS:
            _reached(node.id, seen)
    return seen


def test_every_check_a_quick_scan_leaves_out_writes_its_severities_out() -> None:
    """The list is held to the code: each severity such a check files is a
    literal of its own code at Medium or below. One that takes a severity
    from a rule, a feed or a variable cannot be on the list."""
    allowed = {"Severity.INFO", "Severity.LOW", "Severity.MEDIUM"}
    for test_class in checks.NEVER_ABOVE_MEDIUM:
        fn = checks.CHECKS[test_class].__name__
        said: set[str] = set()
        for name in _reached(fn, set()):
            for node in ast.walk(_FUNCS[name]):
                if isinstance(node, ast.keyword) and node.arg == "severity":
                    said.add(ast.unparse(node.value))
                if (
                    isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Name)
                    and node.value.id == "Severity"
                ):
                    said.add(f"Severity.{node.attr}")
        assert said, f"{fn} files nothing this test can read"
        assert said <= allowed, f"{fn} can rate a finding {sorted(said - allowed)}"


def _target() -> SimpleNamespace:
    return SimpleNamespace(
        id="t",
        type=TargetType.WEB_APP,
        base_url="http://shop.test/",
        hostname="shop.test",
        auth_kind=None,
    )


def test_a_quick_plan_leaves_them_out_and_says_so() -> None:
    quick = build_plan(ScanProfile.QUICK, ScanIntensity.THOROUGH, _target(), [])
    full = build_plan(ScanProfile.FULL, ScanIntensity.THOROUGH, _target(), [])
    left_out = {c.value for c in checks.NEVER_ABOVE_MEDIUM}
    assert left_out <= set(full.test_classes)
    assert not left_out & set(quick.test_classes)
    assert quick.estimated_requests < full.estimated_requests
    said = " ".join(quick.notes)
    assert "none of their findings is rated above Medium" in said
    assert "open redirect" in said and "A Full scan runs them" in said
    assert "rated above Medium" not in " ".join(full.notes)
    # It also says that it stays on one page.
    assert "does not crawl unless asked to" in said
    crawling = build_plan(ScanProfile.QUICK, ScanIntensity.ACTIVE, _target(), [], crawl=True)
    assert "does not crawl unless asked to" not in " ".join(crawling.notes)


def test_a_check_asked_for_by_name_runs_in_a_quick_scan_too() -> None:
    plan = build_plan(
        ScanProfile.QUICK,
        ScanIntensity.ACTIVE,
        _target(),
        [],
        only_checks=[TestClass.OPEN_REDIRECT, TestClass.INPUT_REFLECTION],
    )
    assert TestClass.OPEN_REDIRECT.value in plan.test_classes
    assert "rated above Medium" not in " ".join(plan.notes)


def _reflection() -> RawFinding:
    return RawFinding(
        title="Parameter 'q' is written back unescaped",
        description="x",
        severity=Severity.MEDIUM,
        confidence=xss_confirm.Confidence.MEDIUM,
        cwe="CWE-79",
        owasp_category="A03:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        endpoint="/search",
        param="q",
    )


def test_a_script_a_browser_ran_is_high() -> None:
    finding = _reflection()
    result = xss_confirm.Confirmation(tried=1, ran=True, value="<x>", context="markup")
    xss_confirm.apply(finding, result)
    assert finding.severity == Severity.HIGH
    assert finding.cvss_vector == xss_confirm.CONFIRMED_VECTOR
    # One the browser did not run stays as the reflection check rated it.
    other = _reflection()
    xss_confirm.apply(other, xss_confirm.Confirmation(tried=1, ran=False))
    assert other.severity == Severity.MEDIUM


def test_the_check_registry_says_the_same_of_each_check_left_out() -> None:
    """The list is held to the registry as well: every registered check of a
    stage a Quick scan leaves out has its vectors written out, and none of
    them scores 7.0 (High) or more."""
    from app.scanning import check_registry

    by_stage: dict[str, list[check_registry.Check]] = {}
    for check in check_registry.everything():
        by_stage.setdefault(check.test_class, []).append(check)
    for test_class in checks.NEVER_ABOVE_MEDIUM:
        registered = by_stage.get(test_class.value, [])
        assert registered, f"{test_class.value} has no check in the registry"
        for check in registered:
            highest = check_registry.highest_score(check)
            assert highest is not None, f"{check.id} takes its vector from elsewhere"
            assert highest < 7.0, f"{check.id} can score {highest}"
