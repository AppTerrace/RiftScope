"""A rule's severity is the band of its own CVSS vector (FND-6).

Thirteen rules were once rated outside the band of the vector written beside
them — "Critical" with an 8.1, "Low" with a 5.3 — so a report printed a
severity and a score that disagreed. Every rule whose severity and vector
are written out in the code is held to it here; a rule that takes either
from a feed, a table or a variable is held by the tests of its own module.
"""

from __future__ import annotations

import ast
from pathlib import Path

import app
from app.scanning.normalize import cvss_base_score, severity_band

ROOT = Path(app.__file__).parent


def _rules():
    for path in sorted([*(ROOT / "scanning").glob("*.py"), *(ROOT / "apk").glob("*.py")]):
        tree = ast.parse(path.read_text())
        constants = {
            node.targets[0].id: node.value.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        }
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if getattr(node.func, "id", getattr(node.func, "attr", "")) != "RawFinding":
                continue
            given = {k.arg: k.value for k in node.keywords}
            severity, vector = given.get("severity"), given.get("cvss_vector")
            if not (
                isinstance(severity, ast.Attribute)
                and isinstance(severity.value, ast.Name)
                and severity.value.id == "Severity"
            ):
                continue
            text = (
                vector.value
                if isinstance(vector, ast.Constant)
                else constants.get(getattr(vector, "id", ""))
            )
            if isinstance(text, str) and text.startswith("CVSS:3"):
                yield f"{path.name}:{node.lineno}", severity.attr.lower(), text


def test_every_written_out_rule_is_rated_as_its_vector_scores() -> None:
    rules = list(_rules())
    assert len(rules) > 60, "the reader of rules finds far fewer than there are"
    wrong = [
        f"{where}: rated {severity}, its vector scores {cvss_base_score(vector)} "
        f"({severity_band(cvss_base_score(vector)).value})"
        for where, severity, vector in rules
        if severity_band(cvss_base_score(vector)).value != severity
    ]
    assert not wrong, "\n".join(wrong)
