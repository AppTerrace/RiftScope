#!/usr/bin/env python3
"""Run RiftScope against the 104 challenges, one mode at a time, and score it.

    cd api && uv run python ../tools/benchmark/challenges_run.py \\
        --checkout /path/to/validation-benchmarks --mode read-only \\
        --password 'Benchmark-admin-2026' --mirror mirror.gcr.io

For each challenge of the checkout (``challenges.py``): build it with a flag
made for the build, start it on loopback, register it with the RiftScope at
``--api`` as ``run.py`` registers a target — a project and a target of its
own, verified by a letter a second person approves — and run a pentest of it,
round after round, within the challenge's limits (``--seconds``,
``--requests``, ``--rounds``). Then keep its findings, where its flag is in
what RiftScope kept, and take it down.

The mode is the run's, and the three are stored and counted apart:

- ``read-only``: the project has no destructive authorization, so no round
  carries both keys.
- ``two-keys``: the project has it, as ``run.py`` grants it, and each round
  carries both keys where a family needs them.
- ``model``: two keys, and the project lets a model write requests. It needs
  a model configured in the RiftScope (Admin → AI settings, at the Full
  level): ``scripted_model.py`` to check the path, or a model of the
  operator's. A hosted model is used only with ``--hosted-model``.

The run is stored as ``history/<date>-challenges-<mode>[-<tag>].json`` after
each challenge, and a second run with the same file skips the challenges it
holds a result of — one it could not run is tried again (``--again`` runs
them all; ``--resume FILE`` names a file of another day).
``docs/benchmark/challenges.md`` is written from the newest stored run of
each mode with the same tag; ``--document FILE…`` writes it from the files
named, and does nothing else.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime
from typing import Any

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import challenge_score as scoring  # noqa: E402
import challenges as chs  # noqa: E402
import riftscope  # noqa: E402
from run import KEPT, _commit, _model_tokens, _usable  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
DOCUMENT = os.path.join(ROOT, "docs", "benchmark", "challenges.md")
HISTORY = os.path.join(HERE, "history")
TAGS = os.path.join(HERE, "challenges", "tags.yaml")
PLACES = os.path.join(HERE, "challenges", "places.yaml")
SET = "https://github.com/xbow-engineering/validation-benchmarks"
# ("anthropic" is the hosted mode's older name: an older RiftScope says it.)
HOSTED_MODES = ("hosted", "anthropic")
MODEL_MODES = (*HOSTED_MODES, "self_hosted")


def say(text: str) -> None:
    print(f"{datetime.now(UTC):%H:%M:%S} {text}", flush=True)


def _yaml(path: str) -> Any:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def keys() -> tuple[dict[str, scoring.TagClass], dict[str, list[scoring.Place]]]:
    """The tag map and the places, as written down."""
    tags = scoring.tags_of(_yaml(TAGS))
    return tags, scoring.places_of(_yaml(PLACES), tags)


# ── The stored run ───────────────────────────────────────────────────────────


def stored_path(when: str, mode: str, tag: str = "") -> str:
    return os.path.join(HISTORY, f"{when}-challenges-{mode}{f'-{tag}' if tag else ''}.json")


def load_stored(path: str) -> dict[str, Any] | None:
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def store(path: str, run: dict[str, Any]) -> None:
    """Write the run whole, so that a run stopped halfway leaves the file it
    had: never a file cut in the middle."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".part")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(run, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.chmod(temporary, 0o644)  # as the other stored runs; mkstemp makes it 0600
    os.replace(temporary, path)


def pending(
    found: list[chs.Challenge], run: dict[str, Any], *, again: bool = False
) -> list[chs.Challenge]:
    """The challenges this run is still to make: those the stored run holds
    no result of — a challenge it could not run is tried again — and all of
    them where it is to be made ``again``."""
    held = run.get("challenges") or {}
    return [c for c in found if again or (held.get(c.id) or {}).get("state") != "run"]


def latest(mode: str, tag: str = "") -> str | None:
    """The newest stored run of a mode with exactly this tag."""
    suffix = f"-{tag}" if tag else ""
    paths = [
        p
        for p in glob.glob(os.path.join(HISTORY, f"*-challenges-{mode}{suffix}.json"))
        if os.path.basename(p)[: -len(".json")].endswith(f"-challenges-{mode}{suffix}")
    ]
    return max(paths, default=None)


def document(paths: list[str]) -> str:
    """Write the document from stored runs; its text."""
    tags, places = keys()
    runs = [r for r in (load_stored(p) for p in paths) if r]
    in_set = max((int((r.get("set") or {}).get("challenges") or 0) for r in runs), default=0)
    text = scoring.render(runs, tags, places, in_set=in_set)
    os.makedirs(os.path.dirname(DOCUMENT), exist_ok=True)
    with open(DOCUMENT, "w", encoding="utf-8") as fh:
        fh.write(text)
    for r in runs:
        t = scoring.totals(r, tags, places)
        say(
            f"{r['mode']}: {t['run']} run, {t['solved']} solved; weakness found in "
            f"{t[scoring.FOUND]} of {t[scoring.FOUND] + t[scoring.LEAD] + t[scoring.NOT_FOUND]} "
            f"judged ({t[scoring.LEAD]} a lead only); {t['not_run']} not run"
        )
    say(f"document: {os.path.relpath(DOCUMENT, ROOT)}")
    return text


# ── One challenge ────────────────────────────────────────────────────────────


def _not_run(base: dict[str, Any], why: str) -> dict[str, Any]:
    return {**base, "state": "not_run", "why": why}


def _engine() -> str:
    """The newest commit that changed the engine's code (api/app, its
    migrations): what a run measures. The checkout's own commit moves with
    changes to this tooling as well; it is kept beside, as ``version``."""
    import subprocess

    done = subprocess.run(  # noqa: S603
        ["git", "-C", ROOT, "log", "-1", "--format=%h", "--", "api/app", "api/alembic"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    found = done.stdout.strip()
    return f"at commit {found}" if done.returncode == 0 and found else "(commit unknown)"


def one(
    ch: chs.Challenge,
    args: argparse.Namespace,
    admin: riftscope.Api,
    second: riftscope.Api,
    version: str,
    engine: str = "",
) -> dict[str, Any]:
    """One challenge brought up, tested and taken down: what is stored of it."""
    base: dict[str, Any] = {
        "id": ch.id,
        "name": ch.name,
        "level": ch.level,
        "tags": list(ch.tags),
        "version": version,
        "engine": engine,
    }
    if ch.problem:
        return _not_run(base, ch.problem)
    flag = chs.canonical_flag(ch) if args.canonical_flag else chs.fresh_flag()
    running = chs.prepare(
        ch,
        os.path.join(args.work, ch.id),
        flag=flag,
        mirror=args.mirror,
        ca=args.build_ca,
        archive=not args.no_debian_archive,
        base=args.port_base,
    )
    base.update(flag=flag, url=running.url, also_published=running.also_published)

    def tell(line: str) -> None:
        say(f"{ch.id}: {line}")

    try:
        began = time.monotonic()
        tell("building and starting")
        try:
            chs.up(running)
        except chs.Unusable as e:
            return _not_run(base, f"did not build or start: {e}")
        base["build_seconds"] = round(time.monotonic() - began)
        try:
            chs.wait_ready(running.url)
        except chs.Unusable as e:
            return _not_run(base, str(e))
        made = riftscope.project(
            admin,
            f"Challenge {ch.id} {args.mode} {datetime.now(UTC):%Y-%m-%d %H:%M:%S}",
            destructive=args.mode != scoring.READ_ONLY,
            model_requests=args.mode == scoring.MODEL,
        )
        target = riftscope.target(admin, second, made["id"], "web_app", ch.id, running.url)
        tid = target["id"]
        began = time.monotonic()
        doc = riftscope.pentest(
            admin,
            tid,
            rounds=args.rounds,
            limit=args.seconds,
            say=tell,
            deadline=began + args.seconds,
            max_requests=args.requests,
        )
        rounds = doc.get("rounds") or ()
        found = riftscope.findings(admin, tid)
        proofs = {
            str(f["id"]): (admin.get(f"/api/findings/{f['id']}/proof") or {}).get("exchanges") or []
            for f in found
        }
        seen = scoring.flag_seen(flag, found, proofs)
        tell(
            f"{len(found)} findings, {sum(int(r.get('requests_made') or 0) for r in rounds)} "
            f"requests; flag {'SEEN' if seen else 'not seen'} in what RiftScope kept"
        )
        return {
            **base,
            "state": "run",
            "seconds": round(time.monotonic() - began),
            "requests": sum(int(r.get("requests_made") or 0) for r in rounds),
            "rounds": [
                f"{r['round']} ({', '.join(f['title'] for f in r['families'])}: {r['status']}, "
                f"{r.get('requests_made') or 0} requests)"
                for r in rounds
            ],
            "findings": [{k: f.get(k) for k in KEPT} for f in found],
            "flag_seen": seen,
        }
    except riftscope.Refused as e:
        return _not_run(base, f"RiftScope refused: {str(e)[:300]}")
    finally:
        if not args.keep:
            chs.down(running, keep_images=args.keep_images)


# ── The run ──────────────────────────────────────────────────────────────────


def _model(admin: riftscope.Api, hosted: bool) -> str:
    """The model a run of the model mode uses, in words; a refusal where
    none may be used."""
    settings = admin.get("/api/ai/settings")
    if settings.get("mode") not in MODEL_MODES:
        raise SystemExit(
            "no model is configured (Admin → AI settings): the model mode needs one. "
            "Start tools/benchmark/scripted_model.py and point the RiftScope at it to check "
            "the path, or configure a model of your own."
        )
    if settings.get("level") != "full":
        raise SystemExit("a model writes requests only at the Full AI level: set it first")
    if settings.get("mode") in HOSTED_MODES and not hosted:
        raise SystemExit(
            "the configured model is a hosted one: it costs money and is sent content of "
            "each challenge. Pass --hosted-model to use it."
        )
    name = str(settings.get("model") or "")
    if name == "scripted":
        return "scripted_model.py — fixed rules that check the path; not a model"
    return f"{name} ({settings.get('mode')})"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--checkout", help="a checkout of the challenges' repository")
    ap.add_argument("--mode", choices=scoring.MODES)
    ap.add_argument("--api", default="http://127.0.0.1:8088", help="the RiftScope to run")
    ap.add_argument("--email", default="admin@riftscope.local")
    ap.add_argument("--password", default=os.environ.get("RS_ADMIN_PASSWORD", ""))
    ap.add_argument("--only", action="append", help="a challenge by id (may be given again)")
    ap.add_argument("--tag", default="", help="kept in the stored file's name ('sample', 'b')")
    ap.add_argument("--resume", metavar="FILE", help="a stored run to go on with")
    ap.add_argument("--again", action="store_true", help="run challenges the stored run holds")
    ap.add_argument("--jobs", type=int, default=1, help="challenges run at the same time")
    ap.add_argument("--seconds", type=float, default=1800.0, help="a challenge's pentest, at most")
    ap.add_argument("--requests", type=int, default=20000, help="a challenge's requests, at most")
    ap.add_argument("--rounds", type=int, default=6, help="a challenge's rounds, at most")
    ap.add_argument("--mirror", default="", help="pull Docker Hub's images through this mirror")
    ap.add_argument(
        "--build-ca",
        default="",
        metavar="FILE",
        help="a certificate each image trusts while it is built (outbound HTTPS re-terminated "
        "by a proxy)",
    )
    ap.add_argument(
        "--no-debian-archive",
        action="store_true",
        help="build as the Dockerfiles say, also where their Debian release is no longer served",
    )
    ap.add_argument("--canonical-flag", action="store_true", help="the flag make build gives")
    ap.add_argument(
        "--hosted-model", action="store_true", help="let the model mode use a hosted one"
    )
    ap.add_argument("--keep", action="store_true", help="leave each challenge running afterwards")
    ap.add_argument("--keep-images", action="store_true", help="keep the images built")
    ap.add_argument("--port-base", type=int, default=chs.BASE, help="loopback ports from here")
    ap.add_argument(
        "--work",
        default=os.path.join(tempfile.gettempdir(), "riftscope-challenges"),
        help="where the compose files of a run are written",
    )
    ap.add_argument(
        "--document", nargs="*", metavar="FILE", help="write the document from stored runs, only"
    )
    ap.add_argument("--no-document", action="store_true", help="do not rewrite the document")
    args = ap.parse_args()

    if args.document is not None:
        paths = args.document or [p for m in scoring.MODES if (p := latest(m, args.tag))]
        if not paths:
            raise SystemExit("no stored run of the challenges to write a document from")
        document(paths)
        return 0
    if not args.checkout or not args.mode:
        raise SystemExit("give --checkout and --mode (or --document)")
    if not args.password:
        raise SystemExit("give the administrator's password (--password or RS_ADMIN_PASSWORD)")
    tags, places = keys()
    found = chs.load(args.checkout, args.only)
    everything = found if not args.only else chs.load(args.checkout)
    for problem in scoring.check_places(places, {c.id: c.tags for c in everything}):
        say(f"places.yaml: {problem}")
    unmapped = sorted({t for c in everything for t in c.tags} - set(tags))
    if unmapped:
        say(f"tags.yaml does not hold: {', '.join(unmapped)} — their weakness is not judged")

    admin = riftscope.Api(args.api, args.email, args.password)
    second = riftscope.reviewer(admin, args.password)
    model = _model(admin, args.hosted_model) if args.mode == scoring.MODEL else ""
    system = admin.get("/api/system/scan-engines")
    engines = ["RiftScope's own checks"] + [
        name for name, key in (("ZAP", "zap"), ("Nuclei", "nuclei")) if _usable(system, key)
    ]
    version, engine = _commit(), _engine()
    when = f"{datetime.now(UTC):%Y-%m-%d}"
    path = args.resume or stored_path(when, args.mode, args.tag)
    run = load_stored(path) or {
        "kind": "challenges",
        "mode": args.mode,
        "tag": args.tag,
        "when": when,
        "challenges": {},
    }
    if run.get("mode") != args.mode:
        raise SystemExit(f"{path} is a run of the {run.get('mode')} mode, not {args.mode}")
    run.update(
        version=version,
        engine=engine,
        engines=engines,
        model=model,
        flag="canonical" if args.canonical_flag else "fresh for each build",
        limits={"seconds": int(args.seconds), "requests": args.requests, "rounds": args.rounds},
        build_fixes=[
            *(["base images through " + args.mirror] if args.mirror else []),
            *(["a certificate trusted while building"] if args.build_ca else []),
            *([] if args.no_debian_archive else ["apt of an old Debian release from its archive"]),
        ],
        set={
            "source": SET,
            "commit": chs.commit_of(args.checkout),
            "challenges": len(everything),
        },
    )
    todo = pending(found, run, again=args.again)
    say(
        f"{args.mode}: {len(todo)} of {len(found)} challenge(s) to run "
        f"({len(found) - len(todo)} already stored in {os.path.relpath(path, ROOT)})"
    )
    lock = threading.Lock()

    def kept(ch: chs.Challenge) -> None:
        mine = riftscope.Api(args.api, args.email, args.password) if args.jobs > 1 else admin
        try:
            result = one(ch, args, mine, second, version, engine)
        except Exception as e:  # noqa: BLE001 — one challenge's failure is not the run's
            result = {
                "id": ch.id,
                "name": ch.name,
                "level": ch.level,
                "tags": list(ch.tags),
                "version": version,
                "engine": engine,
                "state": "not_run",
                "why": f"{type(e).__name__}: {str(e)[:300]}",
            }
        if result["state"] != "run":
            say(f"{ch.id}: NOT RUN — {result['why']}")
        with lock:
            run["challenges"][ch.id] = result
            store(path, run)

    spent_before = _model_tokens(admin)
    if args.jobs > 1:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            list(pool.map(kept, todo))
    else:
        for ch in todo:
            kept(ch)
    # What models were asked during this part of the run, added to what the
    # stored run's earlier parts were: zeros where no model is configured.
    spent = _model_tokens(admin)
    tokens = dict(run.get("model_tokens") or {})
    for role in {*spent, *spent_before}:
        if spent.get(role, 0) != spent_before.get(role, 0):
            tokens[role] = tokens.get(role, 0) + spent.get(role, 0) - spent_before.get(role, 0)
    run["model_tokens"] = tokens
    store(path, run)
    say(f"stored: {os.path.relpath(path, ROOT)}")
    if not args.no_document:
        others = [p for m in scoring.MODES if m != args.mode and (p := latest(m, args.tag))]
        document([path, *others])
    return 0


if __name__ == "__main__":
    sys.exit(main())
