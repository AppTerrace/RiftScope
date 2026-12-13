"""Offline review of runtime support and time-limited exceptions. See docs/support-calendar.md."""

import argparse
import os
import re
from collections import defaultdict
from datetime import UTC, date, datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WARNING_DAYS = 90
# Python schedules specify a month. Require migration before that month starts.
# https://peps.python.org/pep-0693/ and PEPs 719, 745, 790.
# https://github.com/nodejs/Release/blob/main/schedule.json (LTS lines)
# https://www.postgresql.org/support/versioning/
DEADLINES = {
    "python": {
        "3.12": "2028-10-01",
        "3.13": "2029-10-01",
        "3.14": "2030-10-01",
        "3.15": "2031-10-01",
    },
    "node": {"22": "2027-04-30", "24": "2028-04-30", "26": "2029-04-30"},
    "postgres": {"16": "2028-11-09", "17": "2029-11-08", "18": "2030-11-14"},
}
DOCKERFILES = {
    "api/Dockerfile": {"python", "node"},
    "deploy/Dockerfile.api": {"python", "node"},
    "web/Dockerfile": {"node"},
    "deploy/Dockerfile.web": {"node"},
}
COMPOSE = ("compose.yaml", "deploy/docker-compose.coolify.yml", "deploy/docker-compose.offline.yml")
EXCEPTIONS = "deploy/image-scan-exceptions.yaml"


def _runtime(image: str) -> tuple[str, str]:
    name, _, tag = image.split("@", 1)[0].rpartition("/")[2].partition(":")
    # A digest alone, a floating tag or a build argument has no checkable release line.
    version = tag.split("-", 1)[0]
    if not re.fullmatch(r"\d+(?:\.\d+){0,2}", version):
        return name, "unknown"
    parts = version.split(".")
    return name, ".".join(parts[:2] if name == "python" else parts[:1])


def _pins(root: Path) -> dict[tuple[str, str], set[str]]:
    pins: dict[tuple[str, str], set[str]] = defaultdict(set)
    for path, required in DOCKERFILES.items():
        images = re.findall(
            r"^\s*FROM\s+(?:--\S+\s+)*(\S+)", (root / path).read_text(), re.I | re.M
        )
        found = set()
        for image in images:
            name, line = _runtime(image)
            if name in DEADLINES:
                found.add(name)
                pins[name, line].add(path)
        for missing in required - found:
            pins[missing, "unknown"].add(path)
    for path in COMPOSE:
        services = yaml.safe_load((root / path).read_text())["services"]
        name, line = _runtime(str(services["db"]["image"]))
        pins["postgres", line if name == "postgres" else "unknown"].add(path)
    return pins


def _exceptions(root: Path) -> dict[date, list[str]]:
    rows = yaml.safe_load((root / EXCEPTIONS).read_text())["vulnerabilities"]
    if not isinstance(rows, list):
        raise ValueError(f"{EXCEPTIONS} requires a vulnerabilities list")
    groups: dict[date, list[str]] = defaultdict(list)
    for i, row in enumerate(rows, start=1):
        if not isinstance(row, dict) or not row.get("id"):
            raise ValueError(f"{EXCEPTIONS} entry {i} needs an id")
        try:
            deadline = date.fromisoformat(str(row.get("expired_at")))
        except ValueError as exc:
            raise ValueError(f"{EXCEPTIONS} {row['id']} needs a valid expired_at date") from exc
        groups[deadline].append(row["id"])
    return groups


def check(root: Path, today: date) -> int:
    print(f"Support review for {today} UTC (warning period {WARNING_DAYS} days)")
    failed = False

    def report(label: str, deadline: date) -> None:
        nonlocal failed
        days = (deadline - today).days
        if days <= 0:
            failed = True
            level = "OVERDUE"
        else:
            level = "REVIEW" if days <= WARNING_DAYS else "OK"
        message = f"{level} {deadline} ({days} days) {label}"
        if level == "REVIEW" and os.environ.get("GITHUB_ACTIONS") == "true":
            print(f"::warning::{message}")
        else:
            print(message)

    try:
        for (name, line), paths in sorted(_pins(root).items()):
            label = f"{name} {line} in {', '.join(sorted(paths))}"
            end = DEADLINES[name].get(line)
            if end is None:
                print(f"UNKNOWN {label}. Check the image tag and add a verified support deadline.")
                failed = True
            else:
                report(label, date.fromisoformat(end))
        for deadline, ids in sorted(_exceptions(root).items()):
            report(f"{len(ids)} image exceptions in {EXCEPTIONS}", deadline)
    except (OSError, yaml.YAMLError, KeyError, ValueError, TypeError) as exc:
        print(f"ERROR Check the deployment files and exception dates. {exc}")
        return 1
    return int(failed)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--as-of", type=date.fromisoformat, default=datetime.now(UTC).date())
    return check(ROOT, parser.parse_args().as_of)


if __name__ == "__main__":
    raise SystemExit(main())
