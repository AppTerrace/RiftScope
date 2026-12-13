"""The gate script and the workflows say the same thing (docs/adr/0003).

`tools/gate.sh` exists so that the checks of `.github/workflows/ci.yml` can be
run where the CI service cannot. That is only worth something while the two run
the same commands, and while a release cannot be published past them. These
tests read the workflows and exercise the gate against an isolated Git fixture
with a stubbed uv command.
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


def test_weekly_reviews_run_independently_after_a_failure() -> None:
    job = _workflow("maintenance.yml")["jobs"]["deadlines"]
    checks = [s for s in job["steps"] if "run" in s]
    assert checks[0]["run"] == "uv lock --check"
    assert {s["run"] for s in checks[1:]} >= {
        "uv run --frozen python ../tools/support_calendar.py",
        "uv run --frozen python ../tools/standards_watch.py --alignment",
        "uv run --frozen python ../tools/review_accuracy.py --self-check",
        "uv run --frozen python ../tools/standards_watch.py",
    }
    for step in checks[1:]:
        assert step.get("if") == "${{ !cancelled() }}"
        assert not step.get("continue-on-error")


def test_ci_checks_the_lock_before_using_it() -> None:
    jobs = _workflow("ci.yml")["jobs"]
    api = [step["run"] for step in jobs["api"]["steps"] if "run" in step]
    assert api[:2] == ["uv lock --check", "uv sync --frozen"]
    for line in _commands(jobs["api"]):
        if line.startswith("uv run "):
            assert line.startswith("uv run --frozen ")
    for source in (GATE.read_text(), "\n".join(_commands(jobs["audit"]))):
        assert "uv export --no-dev --no-hashes --no-emit-project --locked" in source


@pytest.mark.parametrize("state", ["clean", "staged", "untracked", "stale-lock"])
def test_quick_gate_records_input_state_and_accepts_long_selections(
    tmp_path: Path, state: str
) -> None:
    git = shutil.which("git")
    assert git
    tree = tmp_path / "checkout"
    (tree / "tools").mkdir(parents=True)
    (tree / "api").mkdir()
    gate = tree / "tools/gate.sh"
    shutil.copy2(GATE, gate)
    # Run only this fixture's stub. Do not inherit an alternate index or Git directory.
    uv = tmp_path / "uv"
    uv.write_text(
        "#!/bin/sh\n"
        'echo "$*" >> "$HOME/calls"\n'
        'if [ "$*" = "lock --check" ]; then exit "$LOCK_EXIT"; fi\n'
        'if [ "$3" = "pytest" ]; then echo "9 passed"; fi\n'
    )
    uv.chmod(0o700)
    env = {
        "HOME": str(tmp_path),
        "GIT_CONFIG_NOSYSTEM": "1",
        "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
        "LOCK_EXIT": "1" if state == "stale-lock" else "0",
        "GATE_OUT": str(tree / "gate-output"),
    }

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed Git commands and a local fixture
            args, cwd=tree, env=env, capture_output=True, text=True, timeout=15
        )

    assert run(git, "init", "--quiet").returncode == 0
    assert run(git, "add", "tools/gate.sh").returncode == 0
    identity = ["-c", "user.name=Test", "-c", "user.email=test@example.test"]
    assert run(git, *identity, "commit", "-qm", "fixture").returncode == 0
    if state in {"staged", "untracked"}:
        (tree / "api/extra.py").touch()
        if state == "staged":
            assert run(git, "add", "api/extra.py").returncode == 0

    selection = [f"tests/test_example_with_long_name_{i}.py" for i in range(9)]
    result = run(str(gate), "quick", *selection)
    assert result.returncode == (1 if state == "stale-lock" else 0), result.stderr
    calls = (tmp_path / "calls").read_text().splitlines()
    assert calls[0] == "lock --check"
    assert calls[-1] == "run --frozen pytest -q " + " ".join(selection)
    summary = (tree / "gate-output/summary.txt").read_text()
    assert ("with uncommitted changes" in summary) == (state in {"staged", "untracked"})
    assert ("FAIL  api: lockfile" in summary) == (state == "stale-lock")
    assert " ".join(selection) in summary and "9 passed" in summary
