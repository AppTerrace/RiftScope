"""tools/static_checks.py (matrix rows PO.5, PW.7, E10): the workflows are
held to four rules a linter for Python or TypeScript does not read, and a
suppression of one of the linter's injection rules has a written reason.

The workflows have not run on GitHub (matrix row CI-0). These tests read
them, and write bad ones to show that each rule finds what it is for."""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
_spec = importlib.util.spec_from_file_location("static_checks", ROOT / "tools" / "static_checks.py")
assert _spec and _spec.loader
static_checks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(static_checks)

SHA = "0123456789abcdef0123456789abcdef01234567"
GOOD = f"""
name: Good
on:
  pull_request:
permissions:
  contents: read
jobs:
  one:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}  # v9.9.9
      - run: echo "${{{{ github.event_name }}}}"
"""


def _workflow(name: str) -> dict[str, Any]:
    loaded = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    if True in loaded:
        loaded["on"] = loaded.pop(True)
    return loaded


def _commands(job: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    for step in job["steps"]:
        for line in str(step.get("run", "")).splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                lines.append(line)
    return lines


def _findings(tmp_path: Path, text: str, name: str = "w.yml") -> list[str]:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return static_checks.workflow_findings(path)


# ---------------------------------------------------------------- the repository


def test_the_repository_passes_its_own_static_checks() -> None:
    done = subprocess.run(  # noqa: S603 - this repository's own script, no input
        [sys.executable, str(ROOT / "tools" / "static_checks.py")],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "nothing found" in done.stdout


def test_every_workflow_reads_the_repository_and_only_the_release_job_writes() -> None:
    names = sorted(path.name for path in WORKFLOWS.glob("*.yml"))
    assert {"audit.yml", "benchmark.yml", "ci.yml", "release.yml"} <= set(names)
    for name in names:
        doc = _workflow(name)
        assert doc["permissions"] == {"contents": "read"}, name
        for job_name, job in doc["jobs"].items():
            if "permissions" in job:
                assert (name, job_name) == ("release.yml", "images")
    writes = {
        scope
        for scope, level in _workflow("release.yml")["jobs"]["images"]["permissions"].items()
        if level == "write"
    }
    assert writes and writes <= set(static_checks.ALLOWED_WRITES["release.yml"])


def test_every_action_is_named_by_a_commit_with_its_version_beside_it() -> None:
    seen = 0
    for path in WORKFLOWS.glob("*.yml"):
        for line in path.read_text(encoding="utf-8").splitlines():
            if "uses:" not in line or "uses: ./" in line:
                continue
            seen += 1
            assert re.search(r"uses: [\w.-]+/[\w./-]+@[0-9a-f]{40}  # v\d+\.\d+", line), line
    assert seen >= 15
    # Dependabot is what proposes the next commit of each.
    dependabot = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    assert "github-actions" in {u["package-ecosystem"] for u in dependabot["updates"]}


def test_the_ci_api_job_and_the_gate_run_the_static_checks_after_the_secret_scan() -> None:
    commands = _commands(_workflow("ci.yml")["jobs"]["api"])
    scan = commands.index("uv run python ../tools/secret_scan.py")
    assert commands[scan + 1] == "uv run python ../tools/static_checks.py"
    gate = (ROOT / "tools" / "gate.sh").read_text(encoding="utf-8")
    assert gate.index("../tools/secret_scan.py") < gate.index("../tools/static_checks.py")


def test_the_daily_audit_runs_what_the_ci_jobs_of_the_same_names_run() -> None:
    audit = _workflow("audit.yml")
    assert "schedule" in audit["on"] and "workflow_dispatch" in audit["on"]
    assert set(audit["on"]) == {"schedule", "workflow_dispatch"}
    ci = _workflow("ci.yml")["jobs"]
    assert set(audit["jobs"]) == {"audit", "images"}
    for job in ("audit", "images"):
        assert _commands(audit["jobs"][job]) == _commands(ci[job]), job
        assert "continue-on-error" not in str(audit["jobs"][job])


# ---------------------------------------------------------------- each rule finds its case


def test_a_workflow_that_follows_the_rules_has_no_finding(tmp_path: Path) -> None:
    assert _findings(tmp_path, GOOD) == []


def test_w1_no_permissions_and_a_write_that_is_not_named(tmp_path: Path) -> None:
    without = GOOD.replace("permissions:\n  contents: read\n", "")
    assert any("W1 no top-level" in f for f in _findings(tmp_path, without))
    everything = GOOD.replace("permissions:\n  contents: read", "permissions: write-all")
    assert any("write-all" in f for f in _findings(tmp_path, everything))
    job_write = GOOD.replace(
        "    runs-on: ubuntu-latest",
        "    runs-on: ubuntu-latest\n    permissions: {contents: write}",
    )
    assert any("job one takes `contents: write`" in f for f in _findings(tmp_path, job_write))
    # The same write in the release workflow is the one the list names.
    assert _findings(tmp_path, job_write, "release.yml") == []
    other = job_write.replace("contents: write", "id-token: write")
    assert any("id-token: write" in f for f in _findings(tmp_path, other, "release.yml"))


@pytest.mark.parametrize("trigger", ["pull_request_target", "workflow_run"])
def test_w2_a_trigger_that_runs_with_secrets_on_someone_elses_change(
    tmp_path: Path, trigger: str
) -> None:
    found = _findings(tmp_path, GOOD.replace("  pull_request:", f"  {trigger}:"))
    assert found == [f"w.yml: W2 starts on `{trigger}`"]


@pytest.mark.parametrize("used", ["actions/checkout@v4", "actions/checkout@main", "a/b@0123abc"])
def test_w3_an_action_named_by_something_that_can_move(tmp_path: Path, used: str) -> None:
    found = _findings(tmp_path, GOOD.replace(f"actions/checkout@{SHA}", used))
    assert len(found) == 1 and "W3" in found[0] and used in found[0]


def test_w3_reads_a_whole_job_that_is_another_workflow(tmp_path: Path) -> None:
    called = GOOD + "  two:\n    uses: other/repo/.github/workflows/x.yml@v1\n"
    assert any("W3 job two uses" in f for f in _findings(tmp_path, called))
    local = GOOD + "  two:\n    uses: ./.github/workflows/ci.yml\n"
    assert _findings(tmp_path, local) == []


@pytest.mark.parametrize(
    "value",
    [
        "github.event.pull_request.title",
        "github.head_ref",
        "github.event.issue.body",
        "github.event.comment.body",
        "github.event.head_commit.message",
    ],
)
def test_w4_a_value_an_outsider_writes_inside_a_command(tmp_path: Path, value: str) -> None:
    bad = GOOD.replace("github.event_name", value)
    found = _findings(tmp_path, bad)
    assert len(found) == 1 and "W4" in found[0]
    # Passed through the environment, the shell reads it as data.
    through_env = GOOD.replace(
        '      - run: echo "${{ github.event_name }}"',
        f'      - env:\n          TITLE: ${{{{ {value} }}}}\n        run: echo "$TITLE"',
    )
    assert _findings(tmp_path, through_env) == []


# ---------------------------------------------------------------- the suppressions


def test_a_suppression_of_an_injection_rule_is_counted_per_file(tmp_path: Path) -> None:
    app = tmp_path / "api" / "app"
    app.mkdir(parents=True)
    (app / "a.py").write_text(
        "x = 1  # noqa: S608\n"
        "y = 2  # noqa: E501, S608 - two rules\n"
        "z = 3  # noqa: S101\n"
        "w = 4  # noqa\n",
        encoding="utf-8",
    )
    assert static_checks.suppressions(app, tmp_path) == {("api/app/a.py", "S608"): 2}


def test_an_unlisted_suppression_and_a_stale_line_are_both_findings() -> None:
    have = {("api/app/a.py", "S608"): 2}
    assert static_checks.compare(have, {("api/app/a.py", "S608"): 2}) == []
    more = static_checks.compare(have, {("api/app/a.py", "S608"): 1})
    assert len(more) == 1 and "write the reason there" in more[0]
    new = static_checks.compare(have, {})
    assert len(new) == 1 and "lists 0" in new[0]
    stale = static_checks.compare({}, {("api/app/gone.py", "S307"): 1})
    assert len(stale) == 1 and "take the line out" in stale[0]


def test_the_list_holds_a_reason_for_each_line_and_matches_the_code(tmp_path: Path) -> None:
    listed, wrong = static_checks.register()
    assert wrong == []
    assert listed == static_checks.suppressions()
    assert listed, "the application suppresses at least one of the rules today"
    for (rel, _code), _count in listed.items():
        assert (ROOT / rel).is_file()
    bad = tmp_path / "list.txt"
    bad.write_text("api/app/a.py S608 1 fine\napi/app/a.py S608 one a long enough reason\n")
    assert len(static_checks.register(bad)[1]) == 2


def test_the_rules_held_are_ones_the_linter_runs() -> None:
    pyproject = (ROOT / "api" / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(r'select = \[[^\]]*"S"', pyproject), "ruff's security rules are selected"
    ignored = re.search(r"\nignore = \[([^\]]*)\]", pyproject)
    assert ignored and not re.search(r'"S\d*"', ignored.group(1))
    for rule in static_checks.REGISTERED_RULES:
        assert re.fullmatch(r"S\d{3}", rule)
