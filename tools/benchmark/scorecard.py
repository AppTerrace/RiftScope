"""The scorecard: a run's scores as a document a person reads."""

from __future__ import annotations

from typing import Any

from score import (
    PERSON,
    SCAN,
    Score,
    Weakness,
    by_group,
    differences,
    is_lead,
    left_to_a_person,
)

ENGINES = {
    "builtin": "RiftScope",
    "baseline": "RiftScope",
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


def _rate(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def rates(
    runs: list[dict[str, Any]],
    keys: dict[str, tuple[dict[str, Any], list[Weakness]]],
    scores: dict[str, Score],
) -> list[str]:
    """Recall and precision per application, with what each was divided by,
    and precision per engine over the whole run."""
    out = [
        "## Recall and precision",
        "",
        "| Application | Recall, in reach of a scan | Recall, every known weakness | "
        "Precision, all findings | Precision, established findings | Not judged |",
        "|---|---|---|---|---|---|",
    ]
    by_engine: dict[str, list[int]] = {}
    for run in runs:
        s = scores[run["name"]]
        doc, weaknesses = keys[run["truth"]]
        left = left_to_a_person(doc)
        r = s.rates(weaknesses, left)
        found, of = s.rate(weaknesses)
        shown = sum(1 for w in weaknesses if w.id in s.found and (w.in_twin or not s.twin))
        true = s.true_reports()
        false = [f for f, _why in s.false]
        sure_t = sum(1 for f in true if not is_lead(f))
        sure_f = sum(1 for f in false if not is_lead(f))
        out.append(
            f"| {run['title']} | {_rate(r['recall_in_reach'])} ({found} of {of}) | "
            f"{_rate(r['recall_all'])} ({shown} of {s.known(weaknesses, left)}) | "
            f"{_rate(r['precision'])} ({len(true)} of {len(true) + len(false)}) | "
            f"{_rate(r['precision_established'])} ({sure_t} of {sure_t + sure_f}) | "
            f"{len(s.unjudged)} |"
        )
        for verdict, findings in ((0, true), (1, false), (2, s.unjudged)):
            for f in findings:
                name = ENGINES.get(str(f.get("engine")), str(f.get("engine")))
                by_engine.setdefault(name, [0, 0, 0])[verdict] += 1
    out += [
        "",
        "*Recall*: of the known weaknesses, the share a finding showed. The first column",
        "divides by the weaknesses an automated scan can be expected to reach; the second",
        "by every weakness the application is known to have, those left to a person",
        "included, so it says how much of the application a scan alone accounts for.",
        "*Precision*: of the findings somebody could judge, the share that are true: a",
        "finding that shows a known weakness, or one a person checked and found true,",
        "against one a person judged false or, on a hardened twin, a report of a weakness",
        "the twin does not have. A finding nobody has judged is in neither number.",
        "A rate with nothing to divide by is given as n/a. The floors a run is held to are",
        "in `tools/benchmark/baseline.json` (`floors`).",
        "",
        "| Engine | Findings judged | True | False | Precision | Not judged |",
        "|---|---|---|---|---|---|",
    ]
    for name, (true_n, false_n, open_n) in sorted(by_engine.items()):
        share = _rate(true_n / (true_n + false_n) if true_n + false_n else None)
        out.append(f"| {name} | {true_n + false_n} | {true_n} | {false_n} | {share} | {open_n} |")
    out += [
        "",
        "A finding is counted under the engine that reported it. An engine that is not in",
        "this table reported nothing in this run.",
        "",
    ]
    return out


def cases(s: Score, weaknesses: list[Weakness]) -> list[str]:
    """For an answer key that is a table of test cases: per category, what
    was found of the cases that have the weakness and what was reported of
    those that do not — the two rates the suite scores a tool by, and their
    difference. Nothing for a key written by hand."""
    groups = by_group(s, weaknesses)
    if not groups:
        return []
    out = [
        "The answer key is the suite's own table of test cases. Per category:",
        "",
        "| Category | Class | Reach | Cases with it | Found | Cases without it | "
        "Falsely reported | Found rate | False rate | Difference |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    total = {"with": 0, "found": 0, "without": 0, "reported": 0}
    for _name, row in sorted(groups.items(), key=lambda kv: (kv[1]["reach"] != SCAN, kv[0])):
        reach = "scan" if row["reach"] == SCAN else "person"
        out.append(
            f"| {_cell(row['title'])} | {row['cwe']} | {reach} | {row['with']} | "
            f"{row['found']} | {row['without']} | {row['reported']} | "
            f"{_rate(row['found_rate'])} | {_rate(row['reported_rate'])} | "
            f"{_points(row['score'])} |"
        )
        if row["reach"] == SCAN:
            for key in total:
                total[key] += row[key]
    found_rate = total["found"] / total["with"] if total["with"] else None
    false_rate = total["reported"] / total["without"] if total["without"] else None
    both = None if found_rate is None or false_rate is None else found_rate - false_rate
    out += [
        f"| **In reach of a scan, together** | | | {total['with']} | {total['found']} | "
        f"{total['without']} | {total['reported']} | {_rate(found_rate)} | "
        f"{_rate(false_rate)} | {_points(both)} |",
        "",
        "*Found rate*: of the cases that have the weakness, the share a finding of its",
        "class showed (the suite's true positive rate). *False rate*: of the cases made",
        "to look as if they had it, the share where one was reported all the same (its",
        "false positive rate). *Difference*: the first less the second, which is the",
        "suite's own score for a tool; a tool that reported every case, or none, has 0.",
        "A category left to a person says why in the answer key",
        "(`tools/benchmark/truth/`); its cases are known weaknesses and are not held",
        "against a scan.",
        "",
    ]
    return out


def _points(value: float | None) -> str:
    if value is None:
        return "n/a"
    points = round(value * 100, 1)
    return f"{points:+.1f}" if points else "0.0"


def render(
    runs: list[dict[str, Any]],
    keys: dict[str, tuple[dict[str, Any], list[Weakness]]],
    scores: dict[str, Score],
    *,
    when: str,
    version: str,
    engines: list[str],
    tuning: list[dict[str, Any]] | None = None,
    repeats: list[str] | None = None,
) -> str:
    """``runs``: per target what was run (name, title, image, twin, rounds).
    ``keys``: per answer key its document and weaknesses. ``repeats``: what
    holding this run against others of the same engine said (:func:`repeated`)."""
    out: list[str] = [
        "# Benchmark scorecard",
        "",
        f"Run {when} with RiftScope {version}. Engines in the run: {', '.join(engines)}.",
        "",
        "RiftScope was run against deliberately vulnerable applications, through its own",
        "API, as a pentest in rounds with both keys of the destructive authorization, and",
        "its findings were held against a list of what each application is known to have.",
        "Where an application serves a description of its API, its functions were approved;",
        "after each round, the calls the scan's browser had seen an application's scripts",
        "make were sent to the Function Catalog and approved too — all of them, as a",
        "tester who knows the application would the ones that are its functions.",
        "How to run it, and how the lists were made, is in `tools/benchmark/README.md`.",
        "This document is written by `tools/benchmark/run.py`; it is not edited by hand.",
        "",
        "## Summary",
        "",
        "| Application | Known, in reach of a scan | Found | of them established | Missed | "
        "Left to a person | Found beside the list | False reports | of them established | "
        "Not judged |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for run in runs:
        s = scores[run["name"]]
        doc, weaknesses = keys[run["truth"]]
        found, of = s.rate(weaknesses)
        person = sum(
            1
            for w in weaknesses
            if w.reach == PERSON and not w.absent and (w.in_twin or not s.twin)
        )
        left = sum(len(g.get("challenges") or ()) for g in doc.get("left_to_a_person") or ())
        out.append(
            f"| {run['title']} | {of} | {found} | {len(s.established(weaknesses))} | "
            f"{of - found} | {person + left} | {len(s.unlisted)} | {len(s.false)} | "
            f"{len(s.false_established())} | {len(s.unjudged)} |"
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
        "*Established*: a finding the engine was sure of. RiftScope puts those in a report;",
        "everything else it lists apart as a lead, for a person to confirm or dismiss",
        "(`api/app/triage.py`). So *found, of them established* is what a report would",
        "show with no person in between, and *false reports, of them established* is what",
        "it would wrongly show. The other findings and false reports are leads.",
        "",
    ]
    out += rates(runs, keys, scores)
    if repeats:
        out += ["## The same run, repeated", "", *repeats, ""]
    for run in runs:
        s = scores[run["name"]]
        doc, weaknesses = keys[run["truth"]]
        out += [f"## {run['title']}", "", f"Image `{run['image']}`.", ""]
        if run.get("version") and run["version"] != version:
            # Run again by itself, or left as it was when another was.
            out += [f"Run with RiftScope {run['version']}.", ""]
        if run.get("rounds"):
            out.append("Rounds: " + "; ".join(run["rounds"]) + ".")
            out.append("")
        shown = [w for w in weaknesses if not w.group and (w.in_twin or not s.twin)]
        out += cases(s, weaknesses)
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
                    if all(is_lead(f) for f in hits):
                        result += ", as a lead"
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
            out += [
                f"- {_line(f)}{' — a lead' if is_lead(f) else ' — **established**'}. *{_cell(why)}*"
                for f, why in s.false
            ]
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


def repeated(
    names: list[str],
    runs: list[dict[str, Any]],
    summaries: list[dict[str, dict[str, Any]]],
) -> tuple[list[str], list[str]]:
    """Several stored runs of the same engine held against each other.
    ``names``: what each run is called; ``runs``: the runs as stored;
    ``summaries``: per run, per target, its score as kept. Returns (the
    section of the scorecard, what differs in a score — which fails a run)."""
    out = [
        f"{len(runs)} runs of the same engine against the same images: "
        + ", ".join(f"`{n}`" for n in names)
        + ". A finding is the same finding when its engine, title, address, parameter and "
        "class are.",
        "",
        "| Application | Findings in every run | In some runs only | Found, per run | "
        "False reports, per run |",
        "|---|---|---|---|---|",
    ]
    unequal: list[str] = []
    some_lines: list[str] = []
    order = [t["name"] for t in runs[0]["targets"]]
    for name in order:
        per_run = [
            next((t["findings"] for t in run["targets"] if t["name"] == name), None) for run in runs
        ]
        if any(found is None for found in per_run):
            out.append(f"| {name} | — | — | not in every run | — |")
            unequal.append(f"{name}: not in every one of the runs")
            continue
        in_all, some = differences([f or [] for f in per_run])
        scores = [s.get(name, {}) for s in summaries]
        found = [str(s.get("in_reach_found")) for s in scores]
        false = [str(s.get("false")) for s in scores]
        out.append(
            f"| {name} | {in_all} | {len(some)} | {' · '.join(found)} | {' · '.join(false)} |"
        )
        if len({tuple(s.get("found") or ()) for s in scores}) > 1:
            unequal.append(f"{name}: the weaknesses found are not the same in every run")
        if len(set(false)) > 1:
            unequal.append(f"{name}: the false reports are not as many in every run")
        some_lines += [
            f"- {name}, in {n} of {len(runs)}: {_line(f)}"
            f"{' — a lead' if is_lead(f) else ' — **established**'}"
            for f, n in some
        ]
    if some_lines:
        out += ["", "In some runs only:", "", *some_lines]
    else:
        out += ["", "Every run has the same findings."]
    return out, unequal
