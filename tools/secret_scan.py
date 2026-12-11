#!/usr/bin/env python3
"""Look for credentials in the files this repository tracks.

    cd api && uv run python ../tools/secret_scan.py            the tracked files
    cd api && uv run python ../tools/secret_scan.py --history  every version of
                                                               every file, ever

It uses the rules the product itself finds credentials with
(api/app/secret_patterns.py: private keys, vendors' API keys and tokens,
addresses that carry a password) and one of its own: a value given to one of
this product's secret settings (``RS_..._KEY=``, ``..._PASSWORD=``, ...).

Some files hold credential-shaped strings on purpose: the tests of those very
rules, and the development signing key. tools/secret-scan-allow.txt lists
them, with how many of which kind each holds. A file that holds more, or
another kind, fails the scan: the list allows a count, not a file.

What it prints never includes a value: the place, the kind, and the value
masked. Exit status 0: nothing unexpected. 1: something was found. The gate
runs it (tools/gate.sh), and so does the test suite
(api/tests/test_secret_scan.py).
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "api"))

from app import secret_patterns  # noqa: E402

ALLOW = ROOT / "tools" / "secret-scan-allow.txt"
SETTING = "riftscope_setting"
# A value given to one of this product's secret settings, in an environment
# file, a compose file or a workflow.
_SETTING = re.compile(
    rb"\b(RS_[A-Z0-9_]*(?:KEY|PASSWORD|SECRET|TOKEN)[A-Z0-9_]*|POSTGRES_PASSWORD)"
    rb"""[ \t]*[=:][ \t]*["']?([^\s"'#]{12,})"""
)
# …that is not a real one: a reference to another variable, a placeholder, a
# file's path, a word.
_NOT_A_VALUE = re.compile(
rb"\$|\{|\}|<|change-?me|example|placeholder|^[./]|^(?:true|false|none|null)$|^(.)\1+$|^(..)\2+$",
    re.I,
)
# Larger than this, a file is not source: a font, an image, an archive.
MAX_BYTES = 5 * 1024 * 1024


def found_in(data: bytes) -> Iterator[tuple[str, bytes, int]]:
    """(kind, value, line) for each credential-shaped string in ``data``."""
    for kind, value in secret_patterns.find(data):
        at = data.find(value)
        yield kind, value, data.count(b"\n", 0, max(at, 0)) + 1
    for m in _SETTING.finditer(data):
        value = m.group(2)
        if _NOT_A_VALUE.search(value) or len(set(value)) < secret_patterns.MIN_DISTINCT:
            continue
        yield SETTING, value, data.count(b"\n", 0, m.start()) + 1


def allowed(path: Path = ALLOW) -> Counter[tuple[str, str]]:
    """(file, kind) → how many the list allows."""
    out: Counter[tuple[str, str]] = Counter()
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].split()
        if not line:
            continue
        if len(line) != 3 or not line[2].isdigit():
            raise SystemExit(f"{path.name}: not `file kind count`: {raw!r}")
        out[(line[0], line[1])] = int(line[2])
    return out


def tracked(root: Path) -> list[str]:
    listed = subprocess.run(  # noqa: S603
        ["git", "ls-files", "-z"],  # noqa: S607
        cwd=root,
        capture_output=True,
        check=True,
    ).stdout
    return [name.decode("utf-8", "surrogateescape") for name in listed.split(b"\0") if name]


def scan(root: Path = ROOT, allow: Counter[tuple[str, str]] | None = None) -> list[str]:
    """What the tracked files of ``root`` hold beyond what the list allows,
    a line each; and what the list allows that is no longer there."""
    allow = allowed() if allow is None else allow
    problems: list[str] = []
    seen: Counter[tuple[str, str]] = Counter()
    places: dict[tuple[str, str], list[str]] = {}
    for name in tracked(root):
        file = root / name
        try:
            if file.is_symlink() or file.stat().st_size > MAX_BYTES:
                continue
            data = file.read_bytes()
        except OSError:
            continue
        for kind, value, line in found_in(data):
            seen[(name, kind)] += 1
            places.setdefault((name, kind), []).append(
                f"{name}:{line}: {kind} {secret_patterns.mask(value)}"
            )
    for key, count in sorted(seen.items()):
        if count > allow.get(key, 0):
            problems += places[key] if key not in allow else [
                f"{key[0]}: {count} of kind {key[1]}, and the list allows {allow[key]}",
                *places[key],
            ]
    for key, count in sorted(allow.items()):
        if seen.get(key, 0) < count:
            problems.append(
                f"{ALLOW.name} allows {count} of kind {key[1]} in {key[0]}, which holds "
                f"{seen.get(key, 0)}: lower the count, so the room is not used by something else"
            )
    return problems


def history(root: Path = ROOT) -> list[str]:
    """Kinds of credential in any version of any file ever committed, by
    path, that the current files do not account for. Slow; run by hand."""
    listed = subprocess.run(  # noqa: S603
        ["git", "rev-list", "--all", "--objects"],  # noqa: S607
        cwd=root,
        capture_output=True,
        check=True,
        text=True,
    ).stdout
    allow = allowed()
    out: set[str] = set()
    for line in listed.splitlines():
        blob, _, name = line.partition(" ")
        if not name:
            continue
        kind_of = subprocess.run(  # noqa: S603
            ["git", "cat-file", "-t", blob],  # noqa: S607
            cwd=root,
            capture_output=True,
            text=True,
        ).stdout.strip()
        if kind_of != "blob":
            continue
        data = subprocess.run(  # noqa: S603
            ["git", "cat-file", "blob", blob],  # noqa: S607
            cwd=root,
            capture_output=True,
        ).stdout
        if len(data) > MAX_BYTES:
            continue
        for kind, value, _line in found_in(data):
            if (name, kind) not in allow:
                out.add(f"{name} (blob {blob[:12]}): {kind} {secret_patterns.mask(value)}")
    return sorted(out)


def main(argv: list[str]) -> int:
    if argv not in ([], ["--history"]):
        print(__doc__, file=sys.stderr)
        return 2
    problems = history() if argv else scan()
    for line in problems:
        print(line)
    if problems:
        print(
            f"\n{len(problems)} line(s). A real credential: remove it, and change it where "
            "it is used (it is in the history now). A sample in a test: list it in "
            f"tools/{ALLOW.name}.",
            file=sys.stderr,
        )
        return 1
    print("secret scan: nothing beyond what tools/secret-scan-allow.txt lists")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
