#!/usr/bin/env python3
"""What a model buys: the same pentest at No AI, at Full, and at Full with a
model that writes requests — held against each other.

    cd api && uv run python ../tools/benchmark/compare.py \\
        --password 'Benchmark-admin-2026' --start --only standin --runs 3

For each condition the installation's AI level is set, the benchmark is run
``--runs`` times (``run.py``, stored as ``history/<date>-<condition>-<n>.json``),
and at the end one table says, per condition: found, established, false
reports, and the tokens the models were asked for.

Three things to know before reading a number it prints:

- **Use a target no model has read about.** Juice Shop, DVWA, DVGA and VAmPI
  are famous; a model that writes requests may find their weaknesses from
  memory. ``standin`` is the benchmark's own application and the default
  here. A result on the others says less than it seems to.
- **It needs a model.** With the built-in proposer as the mode every level
  is No AI, and the three conditions are the same run three times. The script
  says so and stops, unless ``--without-a-model`` asks for exactly that (a
  check of the harness, and of how much a run varies by itself).
- **A hosted model costs money and sends target content to its provider.**
  Here the target is a container on this host. The provider's own terms for
  security work apply to whoever holds the key.

The installation's AI level is put back to what it was when the script ends.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import riftscope  # noqa: E402
import score as scoring  # noqa: E402
from run import _yaml, keys  # noqa: E402

# (name, the installation's AI level, whether a model may write requests)
CONDITIONS: tuple[tuple[str, str, bool], ...] = (
    ("no-ai", "none", False),
    ("full", "full", False),
    ("full-writes", "full", True),
)
MODEL_MODES = ("anthropic", "self_hosted")


def summarize(paths: list[str]) -> dict[str, Any]:
    """The runs of one condition, added up: found and established as a
    range over the runs, false reports and tokens as totals."""
    truth = keys()
    judgements = scoring.judgements_of(_yaml(os.path.join(HERE, "adjudicated.yaml")))
    found: list[int] = []
    established: list[int] = []
    false = false_established = tokens = 0
    in_reach = 0
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            run = json.load(fh)
        run_found = run_established = run_reach = 0
        for entry in run["targets"]:
            weaknesses = truth[entry["truth"]][1]
            s = scoring.score(
                entry["name"], entry["findings"], weaknesses, judgements, twin=entry["twin"]
            )
            if not entry["twin"]:
                hit, of = s.rate(weaknesses)
                run_found += hit
                run_reach += of
                run_established += len(s.established(weaknesses))
            false += len(s.false)
            false_established += len(s.false_established())
        found.append(run_found)
        established.append(run_established)
        in_reach = run_reach
        tokens += int((run.get("model_tokens") or {}).get("tokens") or 0)
    return {
        "runs": len(paths),
        "in_reach": in_reach,
        "found": found,
        "established": established,
        "false": false,
        "false_established": false_established,
        "tokens": tokens,
    }


def _range(values: list[int]) -> str:
    if not values:
        return "—"
    low, high = min(values), max(values)
    return str(low) if low == high else f"{low} to {high}"


def table(rows: dict[str, dict[str, Any]]) -> str:
    out = [
        "| Condition | Runs | In reach | Found | Established | False reports | of them established "
        "| Model tokens |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for name, r in rows.items():
        out.append(
            f"| {name} | {r['runs']} | {r['in_reach']} | {_range(r['found'])} | "
            f"{_range(r['established'])} | {r['false']} | {r['false_established']} | "
            f"{r['tokens']:,} |"
        )
    return "\n".join(out)


def verdict(rows: dict[str, dict[str, Any]]) -> str:
    """Whether the composer earned its place, by the plan's own rule: it
    finds more than Full without it, and files no established false report."""
    full, writes = rows.get("full"), rows.get("full-writes")
    if not full or not writes or not full["found"] or not writes["found"]:
        return "No verdict: both the full and the full-writes conditions are needed."
    more = min(writes["found"]) > max(full["found"])
    clean = writes["false_established"] == 0
    if more and clean:
        return (
            "A model that writes requests found more in every run than Full without it, and "
            "filed no established false report."
        )
    reasons = []
    if not more:
        reasons.append("it did not find more in every run than Full without it")
    if not clean:
        reasons.append(f"it filed {writes['false_established']} established false report(s)")
    return "A model that writes requests did not earn its place here: " + "; ".join(reasons) + "."


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--api", default="http://127.0.0.1:8088")
    ap.add_argument("--email", default="admin@riftscope.local")
    ap.add_argument("--password", default=os.environ.get("RS_ADMIN_PASSWORD", ""))
    ap.add_argument("--only", action="append", help="a target by name (default: standin)")
    ap.add_argument("--runs", type=int, default=3, help="runs of each condition")
    ap.add_argument("--start", action="store_true", help="start the targets' containers here")
    ap.add_argument("--mirror", default="")
    ap.add_argument("--without-a-model", action="store_true", help="run where no model is set")
    ap.add_argument("--summarize-only", action="store_true", help="read the stored runs of today")
    args = ap.parse_args()
    if not args.password and not args.summarize_only:
        raise SystemExit("give the administrator's password (--password or RS_ADMIN_PASSWORD)")
    only = args.only or ["standin", "standin-hardened"]
    when = f"{datetime.now(UTC):%Y-%m-%d}"
    stored: dict[str, list[str]] = {
        name: [
            os.path.join(HERE, "history", f"{when}-{name}-{n}.json")
            for n in range(1, args.runs + 1)
        ]
        for name, _level, _writes in CONDITIONS
    }
    if not args.summarize_only:
        admin = riftscope.Api(args.api, args.email, args.password)
        settings = admin.get("/api/ai/settings")
        if settings.get("mode") not in MODEL_MODES and not args.without_a_model:
            raise SystemExit(
                "no model is configured (Admin → AI settings): the three conditions would be "
                "the same run. Configure one, or pass --without-a-model to run them anyway."
            )
        was = settings.get("level") if settings.get("level_source") == "saved" else None
        try:
            for name, level, writes in CONDITIONS:
                admin.put("/api/ai/settings/level", json={"level": level})
                for n, path in enumerate(stored[name], start=1):
                    print(f"── {name}, run {n} of {args.runs}", flush=True)
                    command = [
                        sys.executable,
                        os.path.join(HERE, "run.py"),
                        "--api", args.api, "--email", args.email, "--password", args.password,
                        "--tag", f"{name}-{n}", "--no-scorecard",
                    ]  # fmt: skip
                    for target in only:
                        command += ["--only", target]
                    if args.start:
                        command += ["--start"]
                    if args.mirror:
                        command += ["--mirror", args.mirror]
                    if writes:
                        command += ["--model-requests"]
                    # run.py ends non-zero where a run is worse than the
                    # baseline; a comparison keeps the run all the same.
                    subprocess.run(command, check=False)  # noqa: S603
                    if not os.path.exists(path):
                        raise SystemExit(f"{name}, run {n}: nothing was stored")
        finally:
            admin.put("/api/ai/settings/level", json={"level": was})
    rows = {
        name: summarize([p for p in paths if os.path.exists(p)])
        for name, paths in stored.items()
        if any(os.path.exists(p) for p in paths)
    }
    print()
    print(table(rows))
    print()
    print(verdict(rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
