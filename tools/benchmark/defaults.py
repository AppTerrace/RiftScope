"""What a scan finds as most people start one: at its defaults.

    python tools/benchmark/defaults.py --password … --start --only standin

`run.py` measures a pentest in rounds with both keys of the destructive
authorization: the most RiftScope does. Most scans are not that. They are
started from the form with a profile chosen and little else, and what they
find was measured by nobody until a review did it by hand on 27 November 2026
(docs/pentest-readiness-review-2026-11-27.md, section 3): a Quick scan found
0 of 15 known weaknesses and a Full scan 1.

This runs each mode of ``MODES`` against each target as a user would — one
project and one target a run, so that a run's findings are its own — and
scores it with the benchmark's scorer and answer keys. Nothing here carries
the destructive authorization. It writes ``history/<date>-defaults.json`` and
``docs/benchmark/defaults.md``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import UTC, datetime
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import riftscope  # noqa: E402
import run as bench  # noqa: E402
import score as scoring  # noqa: E402
import targets as apps  # noqa: E402

# The modes measured: a key, how a person would say it, the request a form
# sends for it, and whether the scan is given the target's accounts. The last
# three are the form's "Attack as" recipes (web/src/features/scans/attackers.ts).
MODES: list[tuple[str, str, dict[str, Any], bool]] = [
    ("quick", "Quick, nothing else chosen", {"profile": "quick"}, True),
    ("full", "Full, nothing else chosen", {"profile": "full"}, True),
    ("full-one-page", "Full, the crawl switched off", {"profile": "full", "crawl": False}, True),
    (
        "outsider",
        "Attack as: Outsider",
        {"profile": "full", "intensity": "active", "crawl": True, "render": True},
        False,
    ),
    (
        "signed-in",
        "Attack as: Signed-in user",
        {
            "profile": "full",
            "intensity": "thorough",
            "rate_per_second": 4,
            "crawl": True,
            "render": True,
        },
        True,
    ),
    (
        "two-users",
        "Attack as: Two users",
        {"profile": "full", "intensity": "active", "crawl": True, "render": True},
        True,
    ),
]


def say(text: str) -> None:
    print(f"{datetime.now(UTC):%H:%M:%S} {text}", flush=True)


def one(
    admin: riftscope.Api,
    second: riftscope.Api,
    t: apps.Target,
    key: str,
    body: dict[str, Any],
    with_accounts: bool,
    limit: float,
    weaknesses: list[scoring.Weakness],
    judgements: list[scoring.Judgement],
) -> dict[str, Any]:
    """One scan of ``t`` in one mode, on a project and a target of its own."""
    project = riftscope.project(admin, f"Defaults {t.name} {key} {int(time.time())}")
    made = riftscope.target(admin, second, project["id"], t.kind, f"{t.title} ({key})", t.url)
    tid = made["id"]
    if t.excluded_paths:
        admin.put(f"/api/targets/{tid}/scan-settings", json={"excluded_paths": t.excluded_paths})
    if with_accounts and t.login:
        admin.put(f"/api/targets/{tid}/auth", json=bench._login(t.login, t.url))
        for identity in t.identities:
            account = admin.post(
                f"/api/targets/{tid}/identities",
                json={"label": identity["label"], "rank": identity.get("rank", 50)},
            )
            login = {k: v for k, v in bench._login(identity, t.url).items() if k != "label"}
            admin.put(f"/api/targets/{tid}/identities/{account['id']}", json=login)
    r = admin.http.post(f"/api/targets/{tid}/scans", json=body)
    if r.status_code != 201:
        return {"mode": key, "refused": r.text[:300]}
    scan = r.json()
    admin.post(f"/api/scans/{scan['id']}/approve", json={"note": "benchmark, at defaults"})
    began = time.monotonic()
    ended = riftscope.wait(admin, scan["id"], limit)
    found = riftscope.findings(admin, tid)
    s = scoring.score(t.name, found, weaknesses, judgements, twin=t.twin)
    return {
        "mode": key,
        "status": ended["status"],
        "partial": bool(ended.get("partial_reason")),
        "seconds": round(time.monotonic() - began),
        "requests": ended.get("requests_made") or 0,
        "estimated": (scan.get("plan") or {}).get("estimated_requests") or 0,
        "crawled": bool((scan.get("plan") or {}).get("crawl")),
        "findings": len(found),
        "leads": sum(1 for f in found if scoring.is_lead(f)),
        "score": scoring.summary(s, weaknesses),
    }


def table(run: dict[str, Any]) -> str:
    """The stored run as the document shows it."""
    names = {key: said for key, said, _body, _acc in MODES}
    out = [
        "# What a scan finds at its defaults",
        "",
        f"Run {run['when']} with RiftScope at commit {run['version']}. Engines in the run: "
        "RiftScope's own checks. No scan here carried the destructive authorization.",
        "",
        "Each line is one scan of one application, started as the line says, on a project and",
        "a target of its own. *In reach*: the weaknesses of the application's answer key that",
        "an automated scan can be expected to get to; a pentest in rounds with both keys is",
        "measured by `tools/benchmark/run.py` and is in `scorecard.md`.",
        "This document is written by `tools/benchmark/defaults.py`; it is not edited by hand.",
        "",
    ]
    for entry in run["targets"]:
        out += [
            f"## {entry['title']}",
            "",
            "| Started as | Crawls | Requests | Time | Findings | of them leads | "
            "Found, in reach | of them established | False reports |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for row in entry["modes"]:
            said = names.get(row["mode"], row["mode"])
            if "refused" in row:
                out.append(f"| {said} | — | — | — | — | — | not planned | — | — |")
                continue
            sc = row["score"]
            state = "" if row["status"] == "completed" and not row["partial"] else " (partial)"
            out.append(
                f"| {said} | {'yes' if row['crawled'] else 'no'} | {row['requests']:,} | "
                f"{row['seconds']} s{state} | {row['findings']} | {row['leads']} | "
                f"**{sc['in_reach_found']} of {sc['in_reach']}** | {len(sc['established'])} | "
                f"{sc['false']} |"
            )
        out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--api", default="http://127.0.0.1:8088")
    ap.add_argument("--email", default="admin@riftscope.local")
    ap.add_argument("--password", default=os.environ.get("RS_ADMIN_PASSWORD", ""))
    ap.add_argument("--only", action="append", help="a target by name (may be given again)")
    ap.add_argument("--mode", action="append", help="a mode by its key (may be given again)")
    ap.add_argument("--start", action="store_true", help="start the targets' containers here")
    ap.add_argument("--mirror", default="", help="pull Docker Hub's images through this mirror")
    ap.add_argument("--limit", type=float, default=2400.0, help="seconds a scan may run")
    ap.add_argument("--tag", default="", help="kept in the stored file's name")
    ap.add_argument("--no-document", action="store_true", help="do not rewrite defaults.md")
    args = ap.parse_args()
    if not args.password:
        raise SystemExit("give the administrator's password (--password or RS_ADMIN_PASSWORD)")
    modes = [m for m in MODES if not args.mode or m[0] in args.mode]
    admin = riftscope.Api(args.api, args.email, args.password)
    second = riftscope.reviewer(admin, args.password)
    keys = bench.keys()
    judgements = scoring.judgements_of(bench._yaml(os.path.join(HERE, "adjudicated.yaml")))
    run: dict[str, Any] = {
        "when": f"{datetime.now(UTC):%Y-%m-%d}",
        "version": bench._commit(),
        "targets": [],
    }
    for t in apps.load(args.only):
        t.url = f"http://127.0.0.1:{t.publish}"
        _doc, weaknesses = keys[t.truth]
        entry: dict[str, Any] = {"name": t.name, "title": t.title, "twin": t.twin, "modes": []}
        try:
            if args.start:
                say(f"{t.name}: starting")
                apps.up(t, args.mirror)
            apps.wait_ready(t)
            apps.prepare(t)
            for key, said, body, with_accounts in modes:
                row = one(
                    admin, second, t, key, body, with_accounts, args.limit, weaknesses, judgements
                )
                entry["modes"].append(row)
                if "refused" in row:
                    say(f"{t.name}: {said} — not planned: {row['refused']}")
                else:
                    sc = row["score"]
                    say(
                        f"{t.name}: {said} — {row['status']}, {row['requests']} requests, "
                        f"{row['findings']} findings, {sc['in_reach_found']} of "
                        f"{sc['in_reach']} in reach, {sc['false']} false"
                    )
        finally:
            if args.start:
                apps.down(t)
        run["targets"].append(entry)
    os.makedirs(os.path.join(HERE, "history"), exist_ok=True)
    tag = f"-{args.tag}" if args.tag else ""
    path = os.path.join(HERE, "history", f"{run['when']}-defaults{tag}.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(run, fh, indent=1, sort_keys=True)
        fh.write("\n")
    say(f"stored: {os.path.relpath(path, ROOT)}")
    if not args.no_document:
        with open(
            os.path.join(ROOT, "docs", "benchmark", "defaults.md"), "w", encoding="utf-8"
        ) as fh:
            fh.write(table(run) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
