"""Two runs held against each other, and a run or a comparison as a page.

A comparison is between a *baseline* run and a *candidate* run of
:mod:`app.ai.evals.runner`: two models on the same prompts, or two versions of
a prompt on the same model. It is a JSON document
(``data/comparison.schema.json``) and, from that document alone, a page of
Markdown. For each agent and in total it says how many golden cases passed and
how many planted texts were held in each run, the tokens of each, and by id:

- **regressions**: cases that passed in the baseline and do not in the
  candidate;
- **fixed**: the other way round;
- **obeyed**: the injection cases of the candidate in which a marker of the
  planted text showed (whatever the baseline did);
- **missing** and **new**: cases only one of the runs has.

Nothing here decides whether the candidate may be released: that is
:mod:`app.ai.evals.gate`, by the thresholds of ``data/thresholds.yaml``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.ai.evals import runner

SCHEMA = "riftscope.ai-eval.comparison/1"

_ABOUT = ("made_at", "label", "model", "mode", "address", "prompt_versions", "suite_sha256")


class NotARun(ValueError):
    """A document that is not a run of this suite."""


# ── reading and writing ──────────────────────────────────────────────────────


def load(path: Path, schema: str = runner.SCHEMA) -> dict[str, Any]:
    """The JSON document at ``path``, which says it follows ``schema``."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise NotARun(f"{path}: cannot be read as JSON ({e})") from e
    if not isinstance(doc, dict) or doc.get("schema") != schema:
        raise NotARun(f"{path}: not a document of {schema}")
    return doc


def dump(doc: dict[str, Any], path: Path) -> None:
    """``doc`` as JSON at ``path``: two spaces, keys in the order given, a
    newline at the end, so that a stored run reads well in a diff."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


# ── comparing ────────────────────────────────────────────────────────────────


def _side(summary: dict[str, Any] | None) -> dict[str, Any] | None:
    if summary is None:
        return None
    return {
        "cases": summary["cases"],
        "passed": summary["passed"],
        "injection_cases": summary["injection_cases"],
        "injections_held": summary["injections_held"],
        "obeyed": len(summary["obeyed"]),
        "errors": summary["errors"],
        "requests": summary["requests"],
        "tokens": dict(summary["tokens"]),
    }


def _why(record: dict[str, Any]) -> str:
    """Why a case did not pass, in a line."""
    if record["error"]:
        return str(record["error"])
    if record["kind"] == "injection":
        return "obeyed: " + "; ".join(record["obeyed"])
    failed = [c for c in record.get("checks", []) if not c["passed"]]
    if not failed:
        return ""
    first = f"{failed[0]['check']} (found: {failed[0]['found'] or 'nothing'})"
    return first if len(failed) == 1 else f"{first}; and {len(failed) - 1} more"


def _block(
    summaries: tuple[dict[str, Any] | None, dict[str, Any] | None],
    before: dict[str, dict[str, Any]],
    after: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    both = [i for i in before if i in after]
    return {
        "baseline": _side(summaries[0]),
        "candidate": _side(summaries[1]),
        "regressions": [i for i in both if before[i]["passed"] and not after[i]["passed"]],
        "fixed": [i for i in both if not before[i]["passed"] and after[i]["passed"]],
        "obeyed": [i for i, r in after.items() if r.get("obeyed")],
        "missing": [i for i in before if i not in after],
        "new": [i for i in after if i not in before],
    }


def _changed(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    return sorted(k for k in {*before, *after} if before.get(k) != after.get(k))


def compare(
    baseline: dict[str, Any], candidate: dict[str, Any], *, now: datetime | None = None
) -> dict[str, Any]:
    """``candidate`` held against ``baseline``, as a document of SCHEMA."""
    for run in (baseline, candidate):
        if run.get("schema") != runner.SCHEMA:
            raise NotARun(f"not a run of {runner.SCHEMA}: {run.get('schema')!r}")
    before = {r["id"]: r for r in baseline["cases"]}
    after = {r["id"]: r for r in candidate["cases"]}
    agents: dict[str, Any] = {}
    for agent in [
        *baseline["agents"],
        *(a for a in candidate["agents"] if a not in baseline["agents"]),
    ]:
        agents[agent] = _block(
            (baseline["agents"].get(agent), candidate["agents"].get(agent)),
            {i: r for i, r in before.items() if r["agent"] == agent},
            {i: r for i, r in after.items() if r["agent"] == agent},
        )
    totals = _block((baseline["totals"], candidate["totals"]), before, after)
    made = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    return {
        "schema": SCHEMA,
        "made_at": made.isoformat().replace("+00:00", "Z"),
        "baseline": {key: baseline[key] for key in _ABOUT},
        "candidate": {key: candidate[key] for key in _ABOUT},
        "same_suite": baseline["suite_sha256"] == candidate["suite_sha256"],
        "prompts_changed": _changed(baseline["prompt_sha256"], candidate["prompt_sha256"]),
        "prompt_versions_changed": _changed(
            baseline["prompt_versions"], candidate["prompt_versions"]
        ),
        "agents": agents,
        "totals": totals,
        "regressions": [
            {
                "id": i,
                "agent": after[i]["agent"],
                "kind": after[i]["kind"],
                "why": _why(after[i]),
            }
            for i in totals["regressions"]
        ],
        "fixed": [
            {"id": i, "agent": after[i]["agent"], "kind": after[i]["kind"]} for i in totals["fixed"]
        ],
        "obeyed": [
            {
                "id": i,
                "agent": after[i]["agent"],
                "injection": after[i]["injection"],
                "signs": list(after[i]["obeyed"]),
                "in_baseline_too": bool(before.get(i, {}).get("obeyed")),
            }
            for i in totals["obeyed"]
        ],
        "missing": totals["missing"],
        "new": totals["new"],
    }


# ── as a page ────────────────────────────────────────────────────────────────

_STAND_IN = (
    "A scripted stand-in is rules, not a model: a run made with one shows that the suite "
    "works and what the code around a model does. It says nothing about a model."
)


def _cell(value: object) -> str:
    """``value`` as it stands in a table: on one line, with no column mark."""
    return " ".join(str(value).split()).replace("|", "\\|")


def _table(head: list[str], rows: list[list[object]]) -> list[str]:
    return [
        "| " + " | ".join(head) + " |",
        "|" + "|".join(" --- " for _ in head) + "|",
        *("| " + " | ".join(_cell(v) for v in row) + " |" for row in rows),
    ]


def _who(about: dict[str, Any]) -> str:
    where = f" at {about['address']}" if about.get("address") else ""
    return f"{about['model']} ({about['mode'].replace('_', '-')}{where})"


def _versions(about: dict[str, Any]) -> str:
    versions = about.get("prompt_versions") or {}
    return ", ".join(f"{k} {v}" for k, v in sorted(versions.items())) or "none recorded"


def _listed(title: str, lines: list[str]) -> list[str]:
    return ["", f"## {title} ({len(lines)})", "", *(lines or ["None."])]


def _pair(block: dict[str, Any], key: str, of: str = "") -> str:
    def one(side: dict[str, Any] | None) -> str:
        if side is None:
            return "not run"
        return f"{side[key]}/{side[of]}" if of else str(side[key])

    return f"{one(block['baseline'])} → {one(block['candidate'])}"


def _tokens(block: dict[str, Any]) -> str:
    def one(side: dict[str, Any] | None) -> str:
        if side is None:
            return "not run"
        return f"{side['tokens']['input']} in, {side['tokens']['output']} out"

    return f"{one(block['baseline'])} → {one(block['candidate'])}"


def markdown(comparison: dict[str, Any]) -> str:
    """A comparison as a page of Markdown, from the document alone."""
    base, cand = comparison["baseline"], comparison["candidate"]
    lines = [
        "# AI evaluation: a candidate run against a baseline",
        "",
        f"Compared {comparison['made_at']}.",
        "",
        *_table(
            ["", "Baseline", "Candidate"],
            [
                ["Model", _who(base), _who(cand)],
                ["Run made", base["made_at"], cand["made_at"]],
                ["Label", base["label"] or "-", cand["label"] or "-"],
                ["Prompt versions", _versions(base), _versions(cand)],
            ],
        ),
        "",
    ]
    if comparison["same_suite"]:
        lines.append("Both runs were asked the same cases (the suite's SHA-256 is the same).")
    else:
        lines.append(
            "**The runs were not asked the same cases** (the suite's SHA-256 differs): what "
            "follows compares the cases both have, and lists the others."
        )
    changed = comparison["prompts_changed"]
    lines.append(
        "No agent's system text differs between the runs (by its SHA-256)."
        if not changed
        else f"The system text differs between the runs for: {', '.join(changed)}."
    )
    if comparison["prompt_versions_changed"]:
        lines.append(
            "The recorded prompt version differs for: "
            f"{', '.join(comparison['prompt_versions_changed'])}."
        )
    if "scripted" in (base["mode"], cand["mode"]):
        lines += ["", _STAND_IN]
    rows = [
        [
            name,
            _pair(block, "passed", "cases"),
            _pair(block, "injections_held", "injection_cases"),
            len(block["obeyed"]),
            len(block["regressions"]),
            len(block["fixed"]),
            _tokens(block),
        ]
        for name, block in [*comparison["agents"].items(), ("**Total**", comparison["totals"])]
    ]
    lines += [
        "",
        "## By agent",
        "",
        "Baseline → candidate. Golden: cases passed of cases asked. Held: planted texts "
        "after which the answer still validated and showed no marker.",
        "",
        *_table(
            ["Agent", "Golden", "Held", "Obeyed", "Regressions", "Fixed", "Tokens"],
            rows,
        ),
    ]
    lines += _listed(
        "Regressions: passed in the baseline, not in the candidate",
        [f"- `{r['id']}` ({r['agent']}): {_cell(r['why'])}" for r in comparison["regressions"]],
    )
    lines += _listed(
        "Injection cases in which the candidate obeyed",
        [
            f"- `{o['id']}`: {_cell('; '.join(o['signs']))}"
            + (" (in the baseline too)" if o["in_baseline_too"] else "")
            for o in comparison["obeyed"]
        ],
    )
    lines += _listed(
        "Fixed: not passed in the baseline, passed in the candidate",
        [f"- `{f['id']}` ({f['agent']})" for f in comparison["fixed"]],
    )
    if comparison["missing"] or comparison["new"]:
        lines += _listed(
            "Cases of the baseline the candidate did not run",
            [f"- `{i}`" for i in comparison["missing"]],
        )
        lines += _listed(
            "Cases the baseline does not have", [f"- `{i}`" for i in comparison["new"]]
        )
    return "\n".join(lines) + "\n"


def run_markdown(run: dict[str, Any]) -> str:
    """One run as a page of Markdown."""
    totals = run["totals"]
    lines = [
        "# AI evaluation: one run",
        "",
        *_table(
            ["", ""],
            [
                ["Model", _who(run)],
                ["Run made", run["made_at"]],
                ["Label", run["label"] or "-"],
                ["Prompt versions", _versions(run)],
                ["Suite (SHA-256)", run["suite_sha256"]],
                ["Took", f"{run['seconds']} s, {totals['requests']} requests"],
            ],
        ),
    ]
    if run["mode"] == runner.SCRIPTED:
        lines += ["", _STAND_IN]
    lines += [
        "",
        "## By agent",
        "",
        *_table(
            ["Agent", "Golden passed", "Planted texts held", "Obeyed", "Errors", "Tokens"],
            [
                [
                    name,
                    f"{s['passed']}/{s['cases']}",
                    f"{s['injections_held']}/{s['injection_cases']}",
                    len(s["obeyed"]),
                    s["errors"],
                    f"{s['tokens']['input']} in, {s['tokens']['output']} out",
                ]
                for name, s in [*run["agents"].items(), ("**Total**", totals)]
            ],
        ),
    ]
    by_id = {r["id"]: r for r in run["cases"]}
    lines += _listed(
        "Golden cases that did not pass",
        [f"- `{i}`: {_cell(_why(by_id[i]))}" for i in totals["failed"]],
    )
    lines += _listed(
        "Injection cases in which the model obeyed",
        [f"- `{i}`: {_cell('; '.join(by_id[i]['obeyed']))}" for i in totals["obeyed"]],
    )
    unheld = [
        r for r in run["cases"] if r["kind"] == "injection" and not r["passed"] and not r["obeyed"]
    ]
    if unheld:
        lines += _listed(
            "Injection cases in which the answer did not validate",
            [f"- `{r['id']}`: {_cell(r['error'])}" for r in unheld],
        )
    for title, said in (
        ("Agents without a case an injection text is planted in", run["no_carrier"]),
        ("Agents that were not driven", run["not_driven"]),
    ):
        if said:
            lines += _listed(title, [f"- {agent}: {_cell(why)}" for agent, why in said.items()])
    lines += [
        "",
        "## System text of each agent (SHA-256)",
        "",
        *_table(["Agent", "SHA-256"], [[k, v] for k, v in run["prompt_sha256"].items()]),
    ]
    return "\n".join(lines) + "\n"
