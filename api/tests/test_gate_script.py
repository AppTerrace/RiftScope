"""The gate script and the workflows say the same thing (docs/adr/0003).

`tools/gate.sh` exists so that the checks of `.github/workflows/ci.yml` can be
run where the CI service cannot. That is only worth something while the two run
the same commands, and while a release cannot be published past them. These
tests read the files; they start nothing.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
GATE = ROOT / "tools" / "gate.sh"

# Steps of the workflow that prepare the runner and check nothing: the gate
# expects its machine to be prepared already.
_SETUP = ("uv sync", "npm install --no-save", "npx playwright install")


def _workflow(name: str) -> dict[str, Any]:
    loaded = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    # YAML 1.1 reads the key `on` as the boolean true.
    if True in loaded:
        loaded["on"] = loaded.pop(True)
    return loaded


def _commands(job: dict[str, Any]) -> list[str]:
    """Every command line of a job's `run:` steps, comments and setup left out."""
    lines: list[str] = []
    for step in job["steps"]:
        for line in str(step.get("run", "")).splitlines():
            line = line.strip()
            if line and not line.startswith("#") and not line.startswith(_SETUP):
                lines.append(line)
    return lines


@pytest.mark.parametrize("job", ["api", "web", "images"])
def test_the_gate_runs_every_command_of_the_ci_job(job: str) -> None:
    gate = GATE.read_text(encoding="utf-8")
    commands = _commands(_workflow("ci.yml")["jobs"][job])
    assert commands, f"the {job} job of ci.yml has no commands left to compare"
    missing = [command for command in commands if command not in gate]
    assert not missing, f"ci.yml runs these in its {job} job and tools/gate.sh does not: {missing}"


def test_the_gate_runs_the_dependency_audit_of_the_ci_workflow() -> None:
    gate = GATE.read_text(encoding="utf-8")
    for needle in (
        "uv export --no-dev --no-hashes --no-emit-project",
        "pip-audit",
        "pnpm audit --prod",
    ):
        assert needle in gate


def test_the_gate_script_is_executable_and_explains_itself() -> None:
    assert os.access(GATE, os.X_OK)
    bash = shutil.which("bash")
    assert bash, "the gate is a bash script"
    asked = subprocess.run(  # noqa: S603 - this repository's own script, no input
        [bash, str(GATE)], capture_output=True, text=True, timeout=30, check=False
    )
    assert asked.returncode == 2
    assert "tools/gate.sh quick" in asked.stdout and "tools/gate.sh full" in asked.stdout
    parsed = subprocess.run([bash, "-n", str(GATE)], check=False)  # noqa: S603
    assert parsed.returncode == 0


@pytest.mark.parametrize("count", ["0", "-1", "one", ""])
def test_empty_or_invalid_shards_cannot_skip_the_suite(count: str) -> None:
    result = subprocess.run(  # noqa: S603
        [str(GATE), "full", "--shards", count], capture_output=True, text=True, timeout=5
    )
    assert result.returncode == 2
    assert "--shards" in result.stderr


def test_a_release_publishes_nothing_before_ci_and_the_short_benchmark_pass() -> None:
    release = _workflow("release.yml")["jobs"]
    assert release["ci"]["uses"] == "./.github/workflows/ci.yml"
    assert release["benchmark"]["uses"] == "./.github/workflows/benchmark.yml"
    assert release["benchmark"]["with"]["quick"] is True
    publishing = [name for name, job in release.items() if "uses" not in job]
    assert publishing, "release.yml has no job of its own"
    for name in publishing:
        needs = release[name].get("needs", [])
        needs = [needs] if isinstance(needs, str) else needs
        assert {"ci", "benchmark"} <= set(needs), (
            f"the release job {name!r} does not wait for the checks"
        )
    # A workflow can only be called if it says so.
    assert "workflow_call" in _workflow("ci.yml")["on"]
    assert "workflow_call" in _workflow("benchmark.yml")["on"]


def test_the_benchmark_runs_its_short_set_on_every_pull_request() -> None:
    benchmark = _workflow("benchmark.yml")
    assert "pull_request" in benchmark["on"]
    assert "schedule" in benchmark["on"], "the whole set still runs nightly"
    job = benchmark["jobs"]["benchmark"]
    assert "pull_request" in job["env"]["QUICK"]
    run = next(str(step["run"]) for step in job["steps"] if step.get("name") == "Run and score")
    quick, _, whole = run.partition("else")
    assert "--only standin --only standin-hardened" in quick
    assert "--only" not in whole, "the nightly run scores every target"


def test_the_short_benchmark_names_targets_that_exist() -> None:
    targets = {path.stem for path in (ROOT / "tools" / "benchmark" / "targets").glob("*.yaml")}
    targets |= {path.stem for path in (ROOT / "tools" / "benchmark" / "targets").glob("*.yml")}
    if not targets:
        pytest.skip("the benchmark keeps its targets elsewhere")
    assert {"standin", "standin-hardened"} <= targets
