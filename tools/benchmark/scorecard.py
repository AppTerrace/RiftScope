"""The scorecard: a run's scores as a document a person reads."""

from __future__ import annotations

from typing import Any

from score import PERSON, SCAN, Score, Weakness

ENGINES = {
    "builtin": "RiftScope",
    "zap": "ZAP",
    "nuclei": "Nuclei",
    "apk": "RiftScope",
    "manual": "a person",
}


def _by(findings: list[dict[str, Any]]) -> str:
    names = sorted({ENGINES.get(str(f.get("engine")), str(f.get("engine"))) for f in findings})
    return ", ".join(names)


def _cell(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def _line(finding: dict[str, Any]) -> str:
    where = finding.get("endpoint") or "/"
    param = f" [{finding['param']}]" if finding.get("param") else ""
    return (
        f"{_cell(finding.get('title', ''))} — `{_cell(where)}`{_cell(param)} "
        f"({finding.get('cwe') or 'no class'}, {finding.get('severity')}, "
        f"{ENGINES.get(str(finding.get('engine')), finding.get('engine'))})"
    )


def render(
    runs: list[dict[str, Any]],
    keys: dict[str, tuple[dict[str, Any], list[Weakness]]],
    scores: dict[str, Score],
    *,
    when: str,
    version: str,
    engines: list[str],
    tuning: list[dict[str, Any]] | None = None,
) -> str:
    """``runs``: per target what was run (name, title, image, twin, rounds).
    ``keys``: per answer key its document and weaknesses."""
    out: list[str] = [
        "# Benchmark scorecard",
        "",
        f"Run {when} with RiftScope {version}. Engines in the run: {', '.join(engines)}.",
        "",
        "RiftScope was run against deliberately vulnerable applications, through its own",
        "API, as a pentest in rounds with both keys of the destructive authorization, and",
        "its findings were held against a list of what each application is known to have.",
        "How to run it, and how the lists were made, is in `tools/benchmark/README.md`.",
        "This document is written by `tools/benchmark/run.py`; it is not edited by hand.",
        "",
        "## Summary",
        "",
        "| Application | Known, in reach of a scan | Found | Missed | Left to a person | "
        "Found beside the list | False reports | Not judged |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for run in runs:
        s = scores[run["name"]]
        doc, weaknesses = keys[run["truth"]]
        found, of = s.rate(weaknesses)
        person = sum(1 for w in weaknesses if w.reach == PERSON and (w.in_twin or not s.twin))
        left = sum(len(g.get("challenges") or ()) for g in doc.get("left_to_a_person") or ())
        out.append(
            f"| {run['title']} | {of} | {found} | {of - found} | {person + left} | "
            f"{len(s.unlisted)} | {len(s.false)} | {len(s.unjudged)} |"
        )
    out += [
        "",
        "*Known, in reach of a scan*: the weaknesses of the application's own list that an",
        "automated scan can be expected to get to. *Left to a person*: those that take a",
        "chain of steps, a puzzle or outside knowledge; they are not counted as misses.",
        "*Found beside the list*: findings a person checked and found true, which the",
        "application's list does not name. *False reports*: findings a person judged",
        "false, and — on a hardened twin — any report of a weakness the twin does not have.",
        "",
    ]
    for run in runs:
        s = scores[run["name"]]
        doc, weaknesses = keys[run["truth"]]
        out += [f"## {run['title']}", "", f"Image `{run['image']}`.", ""]
        if run.get("rounds"):
            out.append("Rounds: " + "; ".join(run["rounds"]) + ".")
            out.append("")
        shown = [w for w in weaknesses if w.in_twin or not s.twin]
        if s.twin:
            out += [
                "The same application with its weaknesses switched off. A finding of a",
                "weakness it no longer has is a false report; what it still has is listed.",
                "",
            ]
        if shown:
            out += ["| Known weakness | Class | Reach | Result |", "|---|---|---|---|"]
            for w in shown:
                hits = s.found.get(w.id)
                if hits:
                    result = f"**found** by {_by(hits)}"
                elif w.reach == PERSON:
                    result = "left to a person" + (f": {w.note}" if w.note else "")
                else:
                    result = "missed"
                reach = "scan" if w.reach == SCAN else "person"
                out.append(
                    f"| {_cell(w.title)} | {', '.join(w.cwes[:2])} | {reach} | {_cell(result)} |"
                )
            out.append("")
        for group in doc.get("left_to_a_person") or ():
            if s.twin:
                break
            out.append(
                f"- Left to a person, {len(group['challenges'])} of its challenges: "
                f"{_cell(group['why'])}."
            )
        if doc.get("left_to_a_person") and not s.twin:
            out.append("")
        if s.unlisted:
            out += ["Found beside the list, each checked by a person:", ""]
            out += [f"- {_line(f)}. *{_cell(j.note)}*" for f, j in s.unlisted]
            out.append("")
        if s.false:
            out += ["**False reports:**", ""]
            out += [f"- {_line(f)}. *{_cell(why)}*" for f, why in s.false]
            out.append("")
        if s.unjudged:
            out += ["**Not judged** — add each to the answer key or to `adjudicated.yaml`:", ""]
            out += [f"- {_line(f)}" for f in s.unjudged]
            out.append("")
    out += ["## What this does not say", ""]
    out += [
        "- These applications are made to be broken into. A real application hides its",
        "  weaknesses better, and a rate measured here is not a rate to expect there.",
        "- The lists are the applications' own. Where a list is of puzzles, the sorting",
        "  into *in reach of a scan* and *left to a person* is a judgement, written down",
        "  in `tools/benchmark/truth/` where it can be argued with.",
        "- A weakness counts as found when a finding names its class at its place. Whether",
        "  the finding's text would let a developer fix it is not measured.",
        "",
        "## Changes made to the engine because of a benchmark result",
        "",
    ]
    if tuning:
        out += [f"- {_cell(t.get('when', ''))}: {_cell(t.get('what', ''))}" for t in tuning]
    else:
        out.append("None.")
    out.append("")
    return "\n".join(out)
