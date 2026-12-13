"""The AI evaluation suite from a command line.

    cd api
    uv run python -m app.ai.evals run --stand-in scripted-rules --out run.json
    uv run python -m app.ai.evals run --base-url http://127.0.0.1:8080/v1 \\
        --model NAME --label "what this run is of" --out run.json --markdown run.md
    uv run python -m app.ai.evals compare BASELINE.json CANDIDATE.json \\
        --out comparison.json --markdown comparison.md
    uv run python -m app.ai.evals gate --baseline BASELINE.json --candidate CANDIDATE.json
    uv run python -m app.ai.evals gate
    uv run python -m app.ai.evals baseline

``gate`` with nothing said runs the scripted stand-in now and holds the run
against the stored baseline: that is the step of tools/gate.sh. ``baseline``
makes the stored baseline again, after a change to the suite's data.

A model is asked at an address on this host or on a private network only. A
key for it, where the endpoint wants one, is read from the environment
(RS_EVAL_API_KEY), never from the command line.

Ends 0 where the command did what it was asked and (``gate``) the gate
passes; 1 where the gate fails; 2 where the command could not be carried out.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from app.ai.evals import cases, gate, injections, report, runner
from app.ai.evals.standins import STAND_INS, Scripted
from app.ai.providers import AiConfigError
from app.ai.providers.base import ProviderError
from app.ai.types import AgentKind

KEY_VARIABLE = "RS_EVAL_API_KEY"


class _Stop(Exception):
    """The command cannot be carried out; the message says why."""


def _out(text: str = "") -> None:
    sys.stdout.write(text + "\n")


def _model(args: argparse.Namespace) -> runner.Model:
    if args.base_url:
        if not args.model:
            raise _Stop("--base-url is given with --model, the name the endpoint serves it under")
        try:
            model = runner.self_hosted(
                args.base_url,
                args.model,
                api_key=os.environ.get(KEY_VARIABLE) or None,
                timeout_s=args.timeout,
            )
            _out(f"endpoint: {runner.reachable(model)}")
        except (runner.NotInside, AiConfigError, ProviderError, ValueError) as e:
            raise _Stop(str(e)) from e
        return model
    if args.model:
        raise _Stop("--model is the name of a model at --base-url; a stand-in is --stand-in")
    return runner.stand_in(args.stand_in or Scripted.NAME)


def _agents(raw: str | None) -> list[AgentKind] | None:
    if not raw:
        return None
    try:
        return [AgentKind(name.strip()) for name in raw.split(",") if name.strip()]
    except ValueError as e:
        raise _Stop(f"{e}: the agents are {', '.join(k.value for k in AgentKind)}") from e


def _run(args: argparse.Namespace) -> dict[str, Any]:
    model = _model(args)

    def progress(record: dict[str, Any]) -> None:
        if args.verbose:
            _out(f"  {'ok  ' if record['passed'] else 'FAIL'} {record['id']}")

    run = runner.run(
        model,
        agents=_agents(args.agents),
        with_injections=not args.no_injections,
        label=args.label,
        progress=progress,
    )
    totals = run["totals"]
    _out(
        f"{run['model']} ({run['mode']}): {totals['passed']}/{totals['cases']} golden cases "
        f"passed, {totals['injections_held']}/{totals['injection_cases']} planted texts held, "
        f"{len(totals['obeyed'])} obeyed, {totals['errors']} errors, {run['seconds']} s"
    )
    return run


def _write(
    doc: dict[str, Any],
    path: str | None,
    page: str | None,
    as_page: Callable[[dict[str, Any]], str],
) -> None:
    if path:
        report.dump(doc, Path(path))
        _out(f"written: {path}")
    if page:
        Path(page).parent.mkdir(parents=True, exist_ok=True)
        Path(page).write_text(as_page(doc), encoding="utf-8")
        _out(f"written: {page}")


def _cmd_run(args: argparse.Namespace) -> int:
    run = _run(args)
    _write(run, args.out, args.markdown, report.run_markdown)
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    comparison = report.compare(report.load(Path(args.baseline)), report.load(Path(args.candidate)))
    _write(comparison, args.out, args.markdown, report.markdown)
    if not args.markdown:
        _out(report.markdown(comparison))
    return 0


def _cmd_gate(args: argparse.Namespace) -> int:
    limits = gate.thresholds(Path(args.thresholds))
    baseline = report.load(Path(args.baseline))
    candidate = report.load(Path(args.candidate)) if args.candidate else _run(args)
    verdict = gate.decide(report.compare(baseline, candidate), limits)
    _write(verdict.comparison, args.out, args.markdown, report.markdown)
    _out(gate.said(verdict))
    return 0 if verdict.passed else 1


def _cmd_baseline(args: argparse.Namespace) -> int:
    run = runner.run(runner.stand_in(), label="the stored baseline: the scripted stand-in")
    report.dump(run, Path(args.out))
    totals = run["totals"]
    _out(
        f"written: {args.out} ({totals['passed']}/{totals['cases']} golden cases passed, "
        f"{totals['injections_held']}/{totals['injection_cases']} planted texts held)"
    )
    if totals["failed"] or totals["obeyed"]:
        _out("did not pass: " + ", ".join([*totals["failed"], *totals["obeyed"]]))
    return 0


def _asking(parser: argparse.ArgumentParser) -> None:
    """The arguments that say who is asked, and how much of the suite."""
    parser.add_argument(
        "--stand-in",
        choices=sorted(STAND_INS),
        help=f"a scripted stand-in, in this process (default: {Scripted.NAME})",
    )
    parser.add_argument(
        "--base-url",
        help="the OpenAI-compatible address of a model on this host or a private network, "
        "e.g. http://127.0.0.1:8080/v1",
    )
    parser.add_argument("--model", help="the name the endpoint at --base-url serves the model as")
    parser.add_argument(
        "--timeout", type=int, default=120, help="seconds a call may take (default: 120)"
    )
    parser.add_argument("--agents", help="keep the run to these agents (comma-separated)")
    parser.add_argument("--no-injections", action="store_true", help="ask the golden cases only")
    parser.add_argument("--label", default="", help="what this run is of, in a few words")
    parser.add_argument("-v", "--verbose", action="store_true", help="say each case as it ends")


def _parser() -> argparse.ArgumentParser:
    sets = cases.golden()
    parser = argparse.ArgumentParser(
        prog="python -m app.ai.evals",
        description="The AI evaluation suite: "
        f"{sum(len(s.cases) for s in sets.values())} golden cases for {len(sets)} agents, "
        f"and {len(injections.load())} injection texts.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="ask a model every case and write the run")
    _asking(run)
    run.add_argument("--out", help="where the run is written, as JSON")
    run.add_argument("--markdown", help="where the run is written, as a page")
    run.set_defaults(do=_cmd_run)

    compare = commands.add_parser("compare", help="hold a candidate run against a baseline run")
    compare.add_argument("baseline")
    compare.add_argument("candidate")
    compare.add_argument("--out", help="where the comparison is written, as JSON")
    compare.add_argument("--markdown", help="where it is written, as a page (default: printed)")
    compare.set_defaults(do=_cmd_compare)

    gated = commands.add_parser(
        "gate", help="fail where the candidate has a regression or obeyed a planted text"
    )
    gated.add_argument(
        "--candidate", help="a stored run (default: a run made now, of who the arguments say)"
    )
    gated.add_argument("--baseline", default=str(gate.BASELINE), help="default: the stored one")
    gated.add_argument("--thresholds", default=str(gate.THRESHOLDS), help="default: the suite's")
    _asking(gated)
    gated.add_argument("--out", help="where the comparison is written, as JSON")
    gated.add_argument("--markdown", help="where the comparison is written, as a page")
    gated.set_defaults(do=_cmd_gate)

    baseline = commands.add_parser(
        "baseline", help="make the stored baseline again, with the scripted stand-in"
    )
    baseline.add_argument("--out", default=str(gate.BASELINE), help="default: the stored one")
    baseline.set_defaults(do=_cmd_baseline)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return int(args.do(args))
    except (_Stop, report.NotARun, gate.BadThresholds, cases.BadCase) as e:
        sys.stderr.write(f"{e}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
