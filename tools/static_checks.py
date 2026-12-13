#!/usr/bin/env python3
"""Static checks of what a linter for one language does not read.

    uv run python ../tools/static_checks.py          (from api/, as CI does)

Two things are read, and nothing is run or sent anywhere.

1. The workflows (.github/workflows). A workflow is code that runs with a
   token of the repository, and the usual ways one is turned against its
   repository can be seen in its text:

   W1  it declares its token's permissions, and grants no write that the
       list below does not name;
   W2  it does not start on `pull_request_target` or `workflow_run`, which
       run with secrets on someone else's change;
   W3  every action it uses is named by the commit it was read at (forty hex
       digits), not by a tag its publisher can move;
   W4  no `run:` line has a value an outsider chooses (the title of a pull
       request, a branch name) put into it by the workflow's `${{ }}`: such
       a value is put into the script before the shell reads it.

2. The suppressions of the linter's injection rules in the application
   (`# noqa: S608` and the like, in api/app). Ruff's security rules run in
   the same gate (api/pyproject.toml, the "S" set); a suppression is a
   person saying "this one is safe". For the rules where being wrong means
   injection or code execution, each such statement is listed with its reason
   in tools/static-suppressions.txt. One that is not listed, or a file that
   has more than the list says, fails here: the list changes in the same
   commit, where a second person reads it (.github/CODEOWNERS).

Ends 0 when nothing is found, 1 with one line per finding.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
APP = ROOT / "api" / "app"
REGISTER = ROOT / "tools" / "static-suppressions.txt"

# W1. The writes a workflow may be given, and why. Everything else is read.
ALLOWED_WRITES: dict[str, dict[str, str]] = {
    "release.yml": {
        "packages": "pushes the two images to the registry",
        "contents": "attaches the release's files to the tag",
    },
}

# W4. Values of the event that whoever opens a pull request or an issue
# writes. `github.event_name` and the inputs of a manual run are not among
# them: the first is GitHub's word, the second a maintainer's.
_OUTSIDER = re.compile(
    r"\$\{\{[^}]*\b("
    r"github\.event\.(pull_request|issue|comment|review|discussion|head_commit|commits|pages)\b"
    r"|github\.head_ref\b"
    r"|github\.event\.workflow_run\b"
    r")[^}]*\}\}"
)
_PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")

# The rules whose suppression is registered. S102 exec, S202 unpacking an
# archive, S301/S302 unpickling, S307 eval, S501 a certificate not checked
# where it is not the scanner's own choice, S506 a YAML loader, S602/S604/S605
# a shell, S608 SQL built from text, S701 templates without escaping.
REGISTERED_RULES = frozenset(
    {"S102", "S202", "S301", "S302", "S307", "S506", "S602", "S604", "S605", "S608", "S701"}
)
_NOQA = re.compile(r"#\s*noqa(?::\s*(?P<codes>[A-Z]+[0-9]+(?:\s*,\s*[A-Z]+[0-9]+)*))?", re.I)


def _load(path: Path) -> dict[str, Any]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        return {}
    # YAML 1.1 reads the key `on` as the boolean true.
    if True in loaded:
        loaded["on"] = loaded.pop(True)
    return loaded


def _writes(permissions: Any) -> set[str] | None:
    """The scopes a `permissions:` value gives write to; None when it gives
    everything at once."""
    if isinstance(permissions, str):
        return None if permissions.strip() == "write-all" else set()
    if isinstance(permissions, dict):
        return {str(scope) for scope, level in permissions.items() if str(level) == "write"}
    return set()


def workflow_findings(path: Path) -> list[str]:
    name = path.name
    doc = _load(path)
    found: list[str] = []
    allowed = set(ALLOWED_WRITES.get(name, {}))

    # W1
    if "permissions" not in doc:
        found.append(f"{name}: W1 no top-level `permissions:` (the token's default may be write)")
    jobs = doc.get("jobs") or {}
    blocks = [("the workflow", doc.get("permissions"))] + [
        (f"job {job_name}", job.get("permissions"))
        for job_name, job in jobs.items()
        if isinstance(job, dict) and "permissions" in job
    ]
    for where, permissions in blocks:
        writes = _writes(permissions)
        if writes is None:
            found.append(f"{name}: W1 {where} takes `write-all`")
            continue
        for scope in sorted(writes - allowed):
            found.append(
                f"{name}: W1 {where} takes `{scope}: write`, which "
                "tools/static_checks.py (ALLOWED_WRITES) does not name"
            )

    # W2
    triggers = doc.get("on")
    names = (
        {triggers}
        if isinstance(triggers, str)
        else set(triggers)
        if isinstance(triggers, (dict, list))
        else set()
    )
    for trigger in sorted(names & {"pull_request_target", "workflow_run"}):
        found.append(f"{name}: W2 starts on `{trigger}`")

    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        uses = [("", job["uses"])] if "uses" in job else []
        for n, step in enumerate(job.get("steps") or [], 1):
            if not isinstance(step, dict):
                continue
            if "uses" in step:
                uses.append((f" step {n}", step["uses"]))
            # W4
            for line in str(step.get("run", "")).splitlines():
                hit = _OUTSIDER.search(line)
                if hit:
                    found.append(
                        f"{name}: W4 job {job_name} step {n} puts `{hit.group(1)}` into a "
                        "command line: pass it through `env:` and quote the variable"
                    )
        # W3
        for where, used in uses:
            used = str(used)
            if used.startswith("./") or _PINNED.match(used):
                continue
            found.append(
                f"{name}: W3 job {job_name}{where} uses `{used}`, not named by a commit "
                "(owner/name@<40 hex digits>  # the version)"
            )
    return found


def suppressions(root: Path = APP, base: Path = ROOT) -> dict[tuple[str, str], int]:
    """How often each registered rule is suppressed in each file."""
    counted: dict[tuple[str, str], int] = {}
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(base).as_posix()
        for line in path.read_text(encoding="utf-8").splitlines():
            if "noqa" not in line:
                continue
            for hit in _NOQA.finditer(line):
                codes = hit.group("codes")
                if not codes:
                    continue
                for code in re.split(r"\s*,\s*", codes.upper()):
                    if code in REGISTERED_RULES:
                        counted[(rel, code)] = counted.get((rel, code), 0) + 1
    return counted


def register(path: Path = REGISTER) -> tuple[dict[tuple[str, str], int], list[str]]:
    """The listed suppressions, and what is wrong with the list itself."""
    listed: dict[tuple[str, str], int] = {}
    wrong: list[str] = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 3)
        if len(parts) < 4 or not parts[2].isdigit() or len(parts[3]) < 12:
            wrong.append(
                f"{path.name}:{n}: expected `path rule count reason` with a reason someone "
                "else can check"
            )
            continue
        listed[(parts[0], parts[1])] = int(parts[2])
    return listed, wrong


def compare(have: dict[tuple[str, str], int], listed: dict[tuple[str, str], int]) -> list[str]:
    """What the code suppresses against what the list allows, both ways."""
    found: list[str] = []
    for (rel, code), count in sorted(have.items()):
        allowed = listed.get((rel, code), 0)
        if count > allowed:
            found.append(
                f"{rel}: suppresses {code} {count} time(s) and tools/static-suppressions.txt "
                f"lists {allowed}: write the reason there, in this change"
            )
    for (rel, code), count in sorted(listed.items()):
        if have.get((rel, code), 0) < count:
            found.append(
                f"tools/static-suppressions.txt lists {count} of {code} in {rel}, which has "
                f"{have.get((rel, code), 0)}: take the line out or lower its count"
            )
    return found


def suppression_findings() -> list[str]:
    listed, wrong = register()
    return wrong + compare(suppressions(), listed)


def main() -> int:
    found: list[str] = []
    workflows = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))
    for path in workflows:
        found += workflow_findings(path)
    found += suppression_findings()
    for line in found:
        print(line)
    if found:
        print(f"static checks: {len(found)} finding(s)")
        return 1
    held = sum(suppressions().values())
    print(
        f"static checks: {len(workflows)} workflows and {held} registered suppressions read, "
        "nothing found"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
