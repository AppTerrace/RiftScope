#!/usr/bin/env python3
"""Run RiftScope against known-vulnerable applications and score what it finds.

    python tools/benchmark/run.py --api http://127.0.0.1:8088 --password … --start

For each target under ``targets/``: start it (``--start``), make it ready,
register it with the RiftScope at ``--api`` as a customer would — Rules of
Engagement, ownership verified by a letter a second person approves, its
login and accounts — and run a pentest of it, round after round, with both
keys of the destructive authorization. Then hold the findings against the
target's answer key (``truth/``) and what a person judged (``adjudicated.yaml``).

Writes ``history/<date>.json`` and ``docs/benchmark/scorecard.md``, and exits
non-zero where the run is worse than ``baseline.json``: a weakness found
before and missed now, more false reports, or a finding nobody has judged.
``--accept`` makes this run the baseline. ``--score-only FILE`` scores the
findings a run already stored, without starting or scanning anything.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import UTC, datetime
from typing import Any

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import riftscope  # noqa: E402
import score as scoring  # noqa: E402
import scorecard  # noqa: E402
import targets as apps  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
SCORECARD = os.path.join(ROOT, "docs", "benchmark", "scorecard.md")
BASELINE = os.path.join(HERE, "baseline.json")
# What is kept of a finding from one run to the next.
KEPT = ("title", "severity", "confidence", "cwe", "endpoint", "param", "engine", "test_class")


def say(text: str) -> None:
    print(f"{datetime.now(UTC):%H:%M:%S} {text}", flush=True)


def _yaml(path: str) -> Any:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def keys(
    needed: set[str] | None = None, mirror: str = ""
) -> dict[str, tuple[dict[str, Any], list[scoring.Weakness]]]:
    """Each answer key: its document and its weaknesses. A key that is a
    table of test cases is read from its application's image the first time
    (``targets.case_table``), and only where a run in ``needed`` is scored
    against it: scoring the other applications does not ask for it."""
    out = {}
    folder = os.path.join(HERE, "truth")
    for filename in sorted(os.listdir(folder)):
        if filename.endswith(".yaml"):
            name = filename[: -len(".yaml")]
            doc = _yaml(os.path.join(folder, filename))
            cases = scoring.case_table(doc)
            if cases is None:
                out[name] = (doc, scoring.weaknesses_of(doc))
            elif needed is not None and name in needed:
                table = apps.case_table(name, cases, mirror)
                out[name] = (doc, scoring.weaknesses_of(doc, table))
    return out


def _login(doc: dict[str, Any], base: str) -> dict[str, Any]:
    """A login of a target file as the API takes it: its addresses are the
    target's own, wherever this run reaches it."""
    out = dict(doc)
    for key in ("login_url", "logged_in_url", "password_url", "totp_url", "logout_url"):
        if str(out.get(key) or "").startswith("/"):
            out[key] = base + out[key]
    recording = out.get("recorded_login")
    if isinstance(recording, dict):
        # A recording of the sign-in, written out in the target file: sent as
        # the export of a browser's recorder is, its addresses the target's.
        steps = [
            {**step, "url": base + step["url"]}
            if str(step.get("url") or "").startswith("/")
            else step
            for step in recording.get("steps") or ()
        ]
        out["recorded_login"] = json.dumps({**recording, "steps": steps})
    return out


def take_design(t: apps.Target, admin: riftscope.Api, tid: str) -> None:
    """Upload the target's design document, wait for it to be read, and do
    what a tester does with what was read: approve it, say which account
    stands for which role, let it fill in the catalog, and approve a brief.
    (A person reads each item; the benchmark approves all of them, so that
    what it measures is what the reading gives with nothing taken out.)"""
    with open(os.path.join(apps.HERE, t.design), "rb") as fh:
        made = admin.post(
            f"/api/targets/{tid}/design",
            201,
            files={"file": (os.path.basename(t.design), fh.read(), "text/markdown")},
        )
    for _ in range(240):
        made = admin.get(f"/api/design/{made['id']}")
        if made["read_state"] in ("read", "failed", "none"):
            break
        time.sleep(1)
    say(
        f"{t.name}: design read by the {made['reader'] or 'built-in'} reader — "
        f"{made['sections_read']} of {made['sections']} sections, {made['items']} items, "
        f"{made['dropped']} dropped"
        + (f" ({made['reader_note']})" if made.get("reader_note") else "")
    )
    admin.post(f"/api/targets/{tid}/design/items/decide", json={"status": "approved"})
    wanted = {" ".join(role.lower().split()): account for role, account in t.design_roles.items()}
    for item in admin.get(f"/api/targets/{tid}/design/items", params={"kind": "role"}):
        said = " ".join(str(item["attributes"].get("role", "")).lower().split())
        account = next((a for role, a in wanted.items() if role.rstrip("s") in said), "")
        if account:
            admin.patch(f"/api/design/items/{item['id']}", json={"account": account})
    filled = admin.post(f"/api/targets/{tid}/design/catalog")
    for spec in admin.get(f"/api/targets/{tid}/specs"):
        if spec["filename"] == "From the design documents":
            admin.post(f"/api/specs/{spec['id']}/approve", json={})
    say(
        f"{t.name}: the design filled in {filled['functions_changed']} functions of the "
        f"catalog and added {filled['functions_added']}"
    )
    try:
        brief = admin.post(
            "/api/ai/proposals", 201, json={"agent": "design_brief", "subject_id": tid}
        )
        admin.post(f"/api/ai/proposals/{brief['id']}/approve", json={})
        say(f"{t.name}: {brief['title']} ({brief['mode']})")
    except Exception as e:  # no rule to plan from: the run goes on without a brief
        say(f"{t.name}: no design brief — {str(e)[:160]}")


def scan(
    t: apps.Target,
    admin: riftscope.Api,
    second: riftscope.Api,
    pid: str,
    limit: float,
    design: bool = False,
):
    """Register the target and run its pentest. (findings, what ran, how the
    rules of its design stood — None where it was given none)."""
    made = riftscope.target(admin, second, pid, t.kind, t.title, t.url + t.base)
    tid = made["id"]
    settings = {
        **t.scan_settings,
        **({"excluded_paths": t.excluded_paths} if t.excluded_paths else {}),
    }
    if settings:
        admin.put(f"/api/targets/{tid}/scan-settings", json=settings)
    if t.login:
        admin.put(f"/api/targets/{tid}/auth", json=_login(t.login, t.url))
        tried = admin.post(f"/api/targets/{tid}/auth/test")
        outcome = "ok" if tried.get("ok") else "FAILED"
        say(f"{t.name}: test login — {outcome} {tried.get('detail', '')}")
    for identity in t.identities:
        # A further account is made with its label and rank; its login is set next.
        made_account = admin.post(
            f"/api/targets/{tid}/identities",
            json={"label": identity["label"], "rank": identity.get("rank", 50)},
        )
        login = {k: v for k, v in _login(identity, t.url).items() if k != "label"}
        admin.put(f"/api/targets/{tid}/identities/{made_account['id']}", json=login)
        tried = admin.post(f"/api/targets/{tid}/identities/{made_account['id']}/test")
        outcome = "ok" if tried.get("ok") else "FAILED"
        say(f"{t.name}: test login of '{identity['label']}' — {outcome} {tried.get('detail', '')}")
    if t.spec or t.spec_file:
        spec = admin.post(
            f"/api/targets/{tid}/specs",
            files={"file": ("openapi.json", apps.served_spec(t), "application/json")},
        )
        approved = admin.post(f"/api/specs/{spec['id']}/approve", json={})
        count = len(approved.get("functions") or ())
        say(f"{t.name}: {count} functions of its own description approved")
    if design and t.design:
        take_design(t, admin, tid)
    doc = riftscope.pentest(
        admin, tid, rounds=t.rounds, limit=limit, say=lambda line: say(f"{t.name}: {line}")
    )
    rounds = [
        f"{r['round']} ({', '.join(f['title'] for f in r['families'])}: {r['status']}, "
        f"{r['requests_made']} requests)"
        for r in doc.get("rounds") or ()
    ]
    found = [{k: f.get(k) for k in KEPT} for f in riftscope.findings(admin, tid)]
    rules = None
    if design and t.design:
        read = admin.get(f"/api/targets/{tid}/design/rules")
        rules = {
            "total": read["total"],
            "tested": read["tested"],
            **read["counts"],
            "broken_rules": [
                {"number": r["number"], "says": r["statement"], "where": r["where"]}
                for r in read["rules"]
                if r["verdict"] == "broken"
            ],
            "not_tested_why": sorted(
                {r["why"] for r in read["rules"] if r["verdict"] == "not_tested" and r["why"]}
            ),
        }
        say(
            f"{t.name}: {rules['total']} rules of the design — {rules['tested']} tested, "
            f"{rules['broken']} broken, {rules['held']} held"
        )
    return found, rounds, rules


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--api", default="http://127.0.0.1:8088", help="the RiftScope to run")
    ap.add_argument("--email", default="admin@riftscope.local")
    ap.add_argument("--password", default=os.environ.get("RS_ADMIN_PASSWORD", ""))
    ap.add_argument("--only", action="append", help="a target by name (may be given again)")
    ap.add_argument("--start", action="store_true", help="start the targets' containers here")
    ap.add_argument("--keep", action="store_true", help="leave the containers running afterwards")
    ap.add_argument("--mirror", default="", help="pull Docker Hub's images through this mirror")
    ap.add_argument(
        "--address",
        action="append",
        default=[],
        metavar="NAME=URL",
        help="where RiftScope reaches a target, if not this host's loopback",
    )
    # ZAP's attack alone may take 30 minutes (zap_active_timeout_seconds), and
    # with a request budget of 50,000 it is the clock that ends it, not the
    # budget: a round is given that and the stages around it.
    ap.add_argument("--round-limit", type=float, default=5400.0, help="seconds a round may run")
    ap.add_argument(
        "--jobs",
        type=int,
        default=1,
        help="targets scanned at the same time (no more than RiftScope runs scans at once)",
    )
    ap.add_argument("--score-only", metavar="FILE", help="score a stored run again")
    ap.add_argument(
        "--tag",
        default="",
        help="store the run as history/<date>-<tag>.json: a further run of the same engine",
    )
    ap.add_argument(
        "--against",
        action="append",
        default=[],
        metavar="FILE",
        help="a stored run of the same engine to hold this one against (may be given again):\n"
        "the scorecard says what differs, and a score that differs fails the run",
    )
    ap.add_argument(
        "--model-requests",
        action="store_true",
        help="let a model write requests for the run's project (it does where the "
        "installation's AI level is Full and a model is configured)",
    )
    ap.add_argument(
        "--design",
        action="store_true",
        help="give each target that has one its design document before its pentest: it is\n"
        "read, approved whole, and its rules are asked of the target",
    )
    ap.add_argument("--accept", action="store_true", help="make this run the baseline")
    ap.add_argument("--no-scorecard", action="store_true", help="do not rewrite the scorecard")
    args = ap.parse_args()

    judgements = scoring.judgements_of(_yaml(os.path.join(HERE, "adjudicated.yaml")))
    if args.score_only:
        with open(args.score_only, encoding="utf-8") as fh:
            run = json.load(fh)
    else:
        run = execute(args)
    others = []
    for path in args.against or ():
        with open(path, encoding="utf-8") as fh:
            others.append(json.load(fh))
    try:
        truth = keys({e["truth"] for r in (run, *others) for e in r["targets"]}, args.mirror)
    except apps.Unusable as e:
        # The run's findings are stored; what is missing is the key to score them by.
        say(f"NOT SCORED: {e}")
        return 2

    scores: dict[str, scoring.Score] = {}
    now: dict[str, dict[str, Any]] = {}
    for entry in run["targets"]:
        doc, weaknesses = truth[entry["truth"]]
        s = scoring.score(
            entry["name"], entry["findings"], weaknesses, judgements, twin=entry["twin"]
        )
        scores[entry["name"]] = s
        now[entry["name"]] = scoring.summary(s, weaknesses, scoring.left_to_a_person(doc))
        found, of = s.rate(weaknesses)
        say(
            f"{entry['name']}: {found} of {of} in reach found "
            f"({len(s.established(weaknesses))} established); {len(s.unlisted)} beside the "
            f"list, {len(s.false)} false ({len(s.false_established())} established), "
            f"{len(s.unjudged)} not judged"
        )
    repeats: list[str] = []
    unequal: list[str] = []
    if args.against:
        stored = [run, *others]
        summaries = [now] + [
            {
                e["name"]: scoring.summary(
                    scoring.score(
                        e["name"], e["findings"], truth[e["truth"]][1], judgements, twin=e["twin"]
                    ),
                    truth[e["truth"]][1],
                    scoring.left_to_a_person(truth[e["truth"]][0]),
                )
                for e in other["targets"]
            }
            for other in others
        ]
        names = [
            os.path.basename(args.score_only or "this run"),
            *map(os.path.basename, args.against),
        ]
        repeats, unequal = scorecard.repeated(names, stored, summaries)
    if not args.no_scorecard:
        os.makedirs(os.path.dirname(SCORECARD), exist_ok=True)
        with open(SCORECARD, "w", encoding="utf-8") as fh:
            fh.write(
                scorecard.render(
                    run["targets"],
                    truth,
                    scores,
                    when=run["when"],
                    version=run["version"],
                    engines=run["engines"],
                    tuning=_yaml(os.path.join(HERE, "tuning.yaml")),
                    repeats=repeats,
                )
            )
        say(f"scorecard: {os.path.relpath(SCORECARD, ROOT)}")
    missing = [str(name) for name in run.get("not_run") or []]
    for name in missing:
        say(f"WORSE: {name}: could not be run — its weaknesses were not looked for")
    if args.accept and missing:
        say("not made the baseline: a run that left a target out measures less than it says")
        return 1
    baseline = {}
    if os.path.exists(BASELINE):
        with open(BASELINE, encoding="utf-8") as fh:
            baseline = json.load(fh)
    if args.accept:
        # A floor is set by a person and outlives the counts beside it: a new
        # baseline keeps each target's floors, and a run under one of them is
        # not made the baseline.
        under: list[str] = []
        for name, kept in now.items():
            floors = (baseline.get(name) or {}).get("floors")
            if floors:
                kept["floors"] = floors
                under += scoring.below_floors(name, kept["rates"], floors)
        for line in under:
            say(f"WORSE: {line}")
        if under:
            say("not made the baseline: lower a floor by hand first, if that is what is meant")
            return 1
        with open(BASELINE, "w", encoding="utf-8") as fh:
            json.dump(now, fh, indent=1, sort_keys=True)
            fh.write("\n")
        say("this run is the baseline now")
        return 0
    if args.only:  # a part of the targets is held to its part of the baseline
        baseline = {k: v for k, v in baseline.items() if k in now}
    worse = scoring.regressions(now, baseline)
    for line in [*worse, *(f"from run to run, {line}" for line in unequal)]:
        say(f"WORSE: {line}")
    return 1 if worse or missing or unequal else 0


def _model_tokens(admin: riftscope.Api) -> dict[str, int]:
    """What models were asked this month so far, by role: the difference
    over a run is what the run cost."""
    try:
        month = admin.get("/api/ai/settings").get("month") or {}
    except Exception:  # an edition without the AI settings: nothing was asked
        return {}
    by_role = {str(k): int(v) for k, v in (month.get("by_role") or {}).items()}
    return {"tokens": int(month.get("tokens") or 0), **by_role}


def execute(args: argparse.Namespace) -> dict[str, Any]:
    if not args.password:
        raise SystemExit("give the administrator's password (--password or RS_ADMIN_PASSWORD)")
    chosen = apps.load(args.only)
    given = dict(a.split("=", 1) for a in args.address)
    for t in chosen:
        t.url = given.get(t.name, apps.address(t)).rstrip("/")
    admin = riftscope.Api(args.api, args.email, args.password)
    second = riftscope.reviewer(admin, args.password)
    system = admin.get("/api/system/scan-engines")
    engines = ["RiftScope's own checks"] + [
        name for name, key in (("ZAP", "zap"), ("Nuclei", "nuclei")) if _usable(system, key)
    ]
    version = _commit()
    when = f"{datetime.now(UTC):%Y-%m-%d}"
    # With --model-requests the project's Rules of Engagement let a model
    # write requests (app/ai/composer.py). It then writes them only where the
    # installation's AI level is Full and a model is configured: the family
    # is in a round where it can run, and not otherwise.
    made = riftscope.project(
        admin,
        f"Benchmark {datetime.now(UTC):%Y-%m-%d %H:%M:%S}",
        model_requests=bool(args.model_requests),
    )
    run: dict[str, Any] = {"when": when, "version": version, "engines": engines, "targets": []}
    spent_before = _model_tokens(admin)

    def one(t: apps.Target) -> dict[str, Any]:
        # A user of its own for each target run at the same time: one HTTP
        # client is not shared between threads.
        mine = riftscope.Api(args.api, args.email, args.password) if args.jobs > 1 else admin
        try:
            if args.start:
                say(f"{t.name}: starting {t.image.split('@')[0] or 'its own image, built here'}")
                apps.up(t, args.mirror)
            apps.wait_ready(t)
            apps.prepare(t)
            found, rounds, rules = scan(
                t, mine, second, made["id"], args.round_limit, design=args.design
            )
        finally:
            if args.start and not args.keep:
                apps.down(t)
        return {
            "name": t.name,
            "title": t.title,
            "image": t.image or f"built from tools/benchmark/{t.build}",
            "truth": t.truth,
            "twin": t.twin,
            "rounds": rounds,
            "findings": found,
            # How the rules of its design document stood, where the run was
            # given one (--design).
            **({"design": rules} if rules is not None else {}),
            # The engine this application was run with: a run of a part of
            # the targets is merged into the day's, and the others keep theirs.
            "version": version,
        }

    # A target that could not be run does not take the others with it: what
    # the rest found is stored, and the run says which target is missing.
    failed: list[str] = []

    def kept(t: apps.Target) -> dict[str, Any] | None:
        try:
            return one(t)
        except Exception as e:  # noqa: BLE001 — one target's failure is not the run's
            say(f"{t.name}: NOT RUN — {type(e).__name__}: {str(e)[:300]}")
            failed.append(t.name)
            return None

    if args.jobs > 1:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            results = list(pool.map(kept, chosen))
    else:
        results = [kept(t) for t in chosen]
    run["targets"] = [r for r in results if r is not None]
    run["not_run"] = failed
    spent_after = _model_tokens(admin)
    # What the run's models were asked, by role, in tokens: zeros at No AI.
    run["model_tokens"] = {
        role: spent_after.get(role, 0) - spent_before.get(role, 0)
        for role in sorted({*spent_before, *spent_after})
        if spent_after.get(role, 0) != spent_before.get(role, 0)
    }
    run["model_requests"] = bool(args.model_requests)
    run["design"] = bool(args.design)
    os.makedirs(os.path.join(HERE, "history"), exist_ok=True)
    tag = f"-{args.tag}" if args.tag else ""
    path = os.path.join(HERE, "history", f"{when}{tag}.json")
    if args.only and os.path.exists(path):  # a part of the targets: keep the others' results
        with open(path, encoding="utf-8") as fh:
            before = json.load(fh)
        names = {e["name"] for e in run["targets"]}
        order = [t.name for t in apps.load()]
        merged = [e for e in before.get("targets", []) if e["name"] not in names] + run["targets"]
        run["targets"] = sorted(merged, key=lambda e: order.index(e["name"]))
        # What an earlier run of the day left out and this one has run is no
        # longer missing.
        have = {e["name"] for e in run["targets"]}
        run["not_run"] = sorted(
            {*before.get("not_run", []), *run.get("not_run", [])} - have, key=order.index
        )
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(run, fh, indent=1, sort_keys=True)
        fh.write("\n")
    say(f"stored: {os.path.relpath(path, ROOT)}")
    return run


def _commit() -> str:
    """The commit of this checkout: the benchmark is run from the repository
    whose engine it measures."""
    import subprocess

    done = subprocess.run(  # noqa: S603
        ["git", "-C", ROOT, "rev-parse", "--short", "HEAD"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    return f"at commit {done.stdout.strip()}" if done.returncode == 0 else "(commit unknown)"


def _usable(system: Any, key: str) -> bool:
    entry = system.get(key) if isinstance(system, dict) else None
    if isinstance(entry, dict):
        return bool(entry.get("available") or entry.get("installed"))
    return bool(entry)


if __name__ == "__main__":
    sys.exit(main())
