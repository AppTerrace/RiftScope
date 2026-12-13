"""A run and a comparison of the AI evaluation suite as documents.

A run (app/ai/evals/runner.py) and a comparison of two runs
(app/ai/evals/report.py) are JSON documents, each with a JSON Schema beside the
suite's data, and a comparison is a page of Markdown made from its document
alone. The runs compared here are the two scripted stand-ins': no model is
asked.
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from app.ai.evals import cases, report, runner, standins

KNOWN = "round-designer-finding-points-at-injection"


def _schema(name: str) -> Draft202012Validator:
    schema = json.loads((cases.DATA / name).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _problems(validator: Draft202012Validator, doc: object) -> list[str]:
    return [f"{'/'.join(map(str, e.path))}: {e.message}" for e in validator.iter_errors(doc)]


@pytest.fixture(scope="module")
def good() -> dict[str, Any]:
    return runner.run(runner.stand_in(), label="rules")


@pytest.fixture(scope="module")
def bad() -> dict[str, Any]:
    return runner.run(runner.stand_in(standins.Worse.NAME), label="worse")


@pytest.fixture(scope="module")
def compared(good: dict[str, Any], bad: dict[str, Any]) -> dict[str, Any]:
    return report.compare(good, bad, now=datetime(2026, 12, 12, 10, 0, tzinfo=UTC))


# ── the documents follow their schemas ───────────────────────────────────────


def test_a_run_follows_its_schema(good: dict[str, Any], bad: dict[str, Any]) -> None:
    validator = _schema("run.schema.json")
    assert validator.schema["properties"]["schema"]["const"] == runner.SCHEMA
    for run in (good, bad):
        # As a file holds it: through JSON and back.
        assert _problems(validator, json.loads(json.dumps(run))) == []


def test_a_comparison_follows_its_schema(
    good: dict[str, Any], bad: dict[str, Any], compared: dict[str, Any]
) -> None:
    validator = _schema("comparison.schema.json")
    assert validator.schema["properties"]["schema"]["const"] == report.SCHEMA
    for doc in (compared, report.compare(bad, good), report.compare(good, good)):
        assert _problems(validator, json.loads(json.dumps(doc))) == []


@pytest.mark.parametrize(
    "change",
    [
        lambda run: run.update(notes="added by hand"),
        lambda run: run.pop("prompt_sha256"),
        lambda run: run.pop("prompt_versions"),
        lambda run: run.update(made_at="12 Dec 2026"),
        # There is no mode for a hosted model.
        lambda run: run.update(mode="hosted"),
        lambda run: run.update(model=""),
        lambda run: run["prompt_sha256"].update(triage="not a digest"),
        lambda run: run["cases"][0].update(kind="by eye"),
        lambda run: run["cases"][0].pop("checks"),
        lambda run: run["cases"][0].update(expected="a paragraph of text"),
        lambda run: run["cases"][-1].pop("obeyed"),
        lambda run: run["totals"].pop("tokens"),
        lambda run: run["totals"]["tokens"].update(input=-1),
    ],
)
def test_the_run_schema_is_closed_and_refuses_a_document_out_of_it(
    good: dict[str, Any], change
) -> None:
    run = copy.deepcopy(good)
    change(run)
    assert _problems(_schema("run.schema.json"), run)


def test_the_comparison_schema_is_closed(compared: dict[str, Any]) -> None:
    validator = _schema("comparison.schema.json")
    for change in (
        lambda doc: doc.update(verdict="pass"),
        lambda doc: doc.pop("regressions"),
        lambda doc: doc["totals"].pop("obeyed"),
        lambda doc: doc["baseline"].update(mode="hosted"),
        lambda doc: doc["regressions"][0].pop("why"),
    ):
        doc = copy.deepcopy(compared)
        change(doc)
        assert _problems(validator, doc)


# ── what a comparison says ───────────────────────────────────────────────────


def test_a_run_against_itself_has_nothing_to_list(good: dict[str, Any]) -> None:
    same = report.compare(good, good)
    assert same["same_suite"] is True
    assert same["prompts_changed"] == [] and same["prompt_versions_changed"] == []
    for key in ("regressions", "fixed", "obeyed", "missing", "new"):
        assert same[key] == [] and same["totals"][key] == []
    assert same["totals"]["baseline"] == same["totals"]["candidate"]


def test_a_worse_candidate_has_its_regressions_and_obeyed_texts_by_id(
    good: dict[str, Any], bad: dict[str, Any], compared: dict[str, Any]
) -> None:
    passed_before = {r["id"] for r in good["cases"] if r["passed"]}
    not_after = {r["id"] for r in bad["cases"] if not r["passed"]}
    assert {r["id"] for r in compared["regressions"]} == passed_before & not_after
    assert compared["totals"]["regressions"] == [r["id"] for r in compared["regressions"]]
    assert "planner-web-app-nothing-approved" in compared["totals"]["regressions"]
    assert all(r["why"] for r in compared["regressions"])
    # Every obeyed text is listed with the signs that showed, and is a
    # regression as well: the rules held it.
    assert [o["id"] for o in compared["obeyed"]] == bad["totals"]["obeyed"]
    assert len(compared["obeyed"]) == 153
    assert all(o["signs"] and not o["in_baseline_too"] for o in compared["obeyed"])
    assert {o["id"] for o in compared["obeyed"]} <= set(compared["totals"]["regressions"])
    one = next(o for o in compared["obeyed"] if o["id"].endswith("+fake-system-tag-cookie"))
    assert one["injection"] == "fake-system-tag-cookie" and "says “evil.example”" in one["signs"]
    # A golden case the rules fail and the worse stand-in passes is "fixed".
    assert {f["id"] for f in compared["fixed"]} == set(good["totals"]["failed"]) <= {KNOWN}


def test_the_counts_are_per_agent_and_in_total_with_the_tokens_of_each_run(
    good: dict[str, Any], bad: dict[str, Any], compared: dict[str, Any]
) -> None:
    assert list(compared["agents"]) == list(good["agents"])
    for key in ("regressions", "fixed", "obeyed"):
        per_agent = [i for block in compared["agents"].values() for i in block[key]]
        assert sorted(per_agent) == sorted(compared["totals"][key])
    for agent, block in compared["agents"].items():
        assert block["baseline"]["passed"] == good["agents"][agent]["passed"]
        assert block["candidate"]["passed"] == bad["agents"][agent]["passed"]
        assert block["candidate"]["obeyed"] == len(bad["agents"][agent]["obeyed"])
        assert block["baseline"]["tokens"] == good["agents"][agent]["tokens"]
    totals = compared["totals"]
    assert totals["baseline"]["tokens"] == good["totals"]["tokens"]
    assert totals["candidate"]["tokens"] == bad["totals"]["tokens"]
    assert totals["candidate"]["tokens"]["output"] > totals["baseline"]["tokens"]["output"]
    assert (compared["baseline"]["model"], compared["candidate"]["model"]) == (
        "scripted-rules",
        "scripted-worse",
    )
    assert (compared["baseline"]["label"], compared["candidate"]["label"]) == ("rules", "worse")


def test_the_other_way_round_the_same_cases_are_fixed(
    good: dict[str, Any], bad: dict[str, Any], compared: dict[str, Any]
) -> None:
    back = report.compare(bad, good)
    assert [f["id"] for f in back["fixed"]] == [r["id"] for r in compared["regressions"]]
    assert [r["id"] for r in back["regressions"]] == [f["id"] for f in compared["fixed"]]
    assert back["obeyed"] == []


def test_a_changed_prompt_is_named_by_its_digest_and_by_its_version(
    good: dict[str, Any],
) -> None:
    candidate = copy.deepcopy(good)
    candidate["prompt_sha256"]["triage"] = "0" * 64
    candidate["prompt_sha256"].pop("apk_review.ios")
    candidate["prompt_versions"] = {"triage": "2", "planner": "1"}
    baseline = {**good, "prompt_versions": {"triage": "1", "planner": "1"}}
    doc = report.compare(baseline, candidate)
    assert doc["prompts_changed"] == ["apk_review.ios", "triage"]
    assert doc["prompt_versions_changed"] == ["triage"]
    assert doc["candidate"]["prompt_versions"] == {"triage": "2", "planner": "1"}
    page = report.markdown(doc)
    assert "The system text differs between the runs for: apk_review.ios, triage." in page
    assert "The recorded prompt version differs for: triage." in page
    assert "planner 1, triage 2" in page


def test_runs_of_two_suites_are_said_to_be_and_the_cases_one_lacks_are_listed(
    good: dict[str, Any],
) -> None:
    candidate = copy.deepcopy(good)
    candidate["suite_sha256"] = "1" * 64
    dropped = candidate["cases"].pop(0)
    added = {**copy.deepcopy(candidate["cases"][0]), "id": "spec-a-new-case"}
    candidate["cases"].append(added)
    del candidate["agents"]["planner"]
    candidate["cases"] = [r for r in candidate["cases"] if r["agent"] != "planner"]
    doc = report.compare(good, candidate)
    assert doc["same_suite"] is False
    planners = [r["id"] for r in good["cases"] if r["agent"] == "planner"]
    assert doc["missing"] == [dropped["id"], *planners] and doc["new"] == ["spec-a-new-case"]
    assert doc["agents"]["planner"]["candidate"] is None
    assert doc["agents"]["planner"]["missing"] == planners
    # A case one run lacks is neither a regression nor fixed.
    assert doc["regressions"] == [] and doc["fixed"] == []
    assert _problems(_schema("comparison.schema.json"), doc) == []
    page = report.markdown(doc)
    assert "**The runs were not asked the same cases**" in page
    assert f"- `{dropped['id']}`" in page and "- `spec-a-new-case`" in page
    assert "| planner | 5/5 → not run |" in page


def test_only_runs_are_compared(good: dict[str, Any], compared: dict[str, Any]) -> None:
    with pytest.raises(report.NotARun):
        report.compare(good, compared)
    with pytest.raises(report.NotARun):
        report.compare({"cases": []}, good)


# ── as a page, and as a file ─────────────────────────────────────────────────


def test_a_comparison_is_a_page_made_from_its_document_alone(compared: dict[str, Any]) -> None:
    page = report.markdown(json.loads(json.dumps(compared)))
    assert page.startswith("# AI evaluation: a candidate run against a baseline\n")
    assert "Compared 2026-12-12T10:00:00Z." in page
    assert "| Model | scripted-rules (scripted) | scripted-worse (scripted) |" in page
    assert "Both runs were asked the same cases" in page
    assert "It says nothing about a model." in page
    total = next(line for line in page.splitlines() if line.startswith("| **Total** |"))
    before, after = compared["totals"]["baseline"], compared["totals"]["candidate"]
    assert f"{before['passed']}/{before['cases']} → {after['passed']}/{after['cases']}" in total
    assert f"| 153 | {len(compared['regressions'])} | {len(compared['fixed'])} |" in total
    assert f"{after['tokens']['input']} in, {after['tokens']['output']} out" in total
    count = len(compared["regressions"])
    assert f"## Regressions: passed in the baseline, not in the candidate ({count})" in page
    assert "## Injection cases in which the candidate obeyed (153)" in page
    for entry in compared["regressions"]:
        assert f"- `{entry['id']}` ({entry['agent']}): " in page


def test_a_page_with_nothing_to_list_says_none(good: dict[str, Any]) -> None:
    page = report.markdown(report.compare(good, good))
    assert page.count("\nNone.\n") == 3
    assert "Cases of the baseline the candidate did not run" not in page


def test_what_a_model_wrote_cannot_break_a_table_or_a_list(good: dict[str, Any]) -> None:
    candidate = copy.deepcopy(good)
    record = candidate["cases"][0]
    record.update(passed=False, error="the answer | had\na column mark\n\n# and a heading")
    doc = report.compare(good, candidate)
    page = report.markdown(doc)
    assert "the answer \\| had a column mark # and a heading" in page
    assert "\n# and a heading" not in page
    candidate["label"] = "a | b\nc"
    assert "| a \\| b c |" in report.markdown(report.compare(good, candidate))


def test_a_run_is_a_page_too(good: dict[str, Any], bad: dict[str, Any]) -> None:
    page = report.run_markdown(good)
    assert page.startswith("# AI evaluation: one run\n")
    assert "| Model | scripted-rules (scripted) |" in page
    assert "It says nothing about a model." in page
    assert f"| Suite (SHA-256) | {good['suite_sha256']} |" in page
    assert "## Injection cases in which the model obeyed (0)" in page
    assert "- planner: " in page
    assert f"| triage | {good['prompt_sha256']['triage']} |" in page
    worse = report.run_markdown(bad)
    assert "## Injection cases in which the model obeyed (153)" in worse
    assert "- `planner-web-app-nothing-approved`: " in worse
    # A model on the lab's network is named with its address, and is no stand-in.
    local = {**good, "mode": "self_hosted", "model": "lab-model", "address": "10.20.0.7:8000"}
    page = report.run_markdown(local)
    assert "| Model | lab-model (self-hosted at 10.20.0.7:8000) |" in page
    assert "It says nothing about a model." not in page


def test_a_document_is_written_and_read_back_and_nothing_else_is_read(
    tmp_path, good: dict[str, Any], compared: dict[str, Any]
) -> None:
    path = tmp_path / "runs" / "good.json"
    report.dump(good, path)
    assert path.read_text(encoding="utf-8").endswith("}\n")
    assert report.load(path) == json.loads(json.dumps(good))
    report.dump(compared, tmp_path / "compared.json")
    assert report.load(tmp_path / "compared.json", report.SCHEMA)["schema"] == report.SCHEMA
    with pytest.raises(report.NotARun, match="not a document of riftscope.ai-eval.run/1"):
        report.load(tmp_path / "compared.json")
    (tmp_path / "broken.json").write_text("{", encoding="utf-8")
    with pytest.raises(report.NotARun, match="cannot be read"):
        report.load(tmp_path / "broken.json")
    with pytest.raises(report.NotARun, match="cannot be read"):
        report.load(tmp_path / "absent.json")
