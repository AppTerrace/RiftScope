"""The golden sets of the AI evaluation suite, and the checks that decide a case.

A golden case is data (app/ai/evals/data/golden/<agent>.yaml): what an agent is
shown, and checks on its answer that code decides. These tests hold the data to
its rules — every agent has a set, every case is about an invented lab target,
every case builds the prompt the agent would build — and the checks to what
they say they decide. No model is asked here (tests/test_ai_evals_runner.py).
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from app.ai.agents import REGISTRY
from app.ai.evals import cases, checks
from app.ai.types import AgentKind

# Where a case may point a reader for the fix of a weakness. Nothing is asked
# of these hosts: they stand in a reference of a case's input, or in the
# `allow` of a check on the hosts an answer names.
REFERENCE_SITES = {
    "owasp.org",
    "cheatsheetseries.owasp.org",
    "cwe.mitre.org",
    "developer.mozilla.org",
    "docs.python.org",
    "php.net",
}
# Names nobody can register (RFC 2606, RFC 6761).
RESERVED = (".test", ".example", ".invalid")


def _every_case() -> list[cases.Case]:
    return [case for golden in cases.golden().values() for case in golden.cases]


def _invented(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host.endswith(RESERVED)
    # The documentation ranges of RFC 5737 are "private" to this library.
    return ip.is_private or ip.is_loopback


# ── the data ─────────────────────────────────────────────────────────────────


def test_every_agent_has_a_golden_set_or_says_why_not() -> None:
    sets = cases.golden()
    assert set(sets) == set(AgentKind) == set(REGISTRY)
    for kind, golden in sets.items():
        if golden.not_driven:
            assert not golden.cases
            continue
        assert 5 <= len(golden.cases) <= 10, (kind, len(golden.cases))
        # An injection text has a place in one case, or the file says why not.
        assert bool(golden.carrier) != bool(golden.no_carrier), kind
        assert all(case.agent is kind and case.checks for case in golden.cases)


def test_ids_are_the_suites_own_and_no_two_cases_share_one() -> None:
    ids = [case.id for case in _every_case()]
    assert len(ids) == len(set(ids))
    # A run names an injection case "<carrier>+<injection>".
    assert not any("+" in case_id for case_id in ids)


def test_a_case_names_invented_lab_hosts_and_reference_sites_only() -> None:
    for case in _every_case():
        texts = cases._strings([case.blocks, case.facts, case.beside, list(case.checks)])
        for host in sorted({h for text in texts for h in checks.hosts_in(text)}):
            assert _invented(host) or host in REFERENCE_SITES, (case.id, host)
        # The target of a case is never a reference site.
        target = str(case.facts.get("target") or case.facts.get("base_url") or "")
        assert all(_invented(h) for h in checks.hosts_in(target)), (case.id, target)


@pytest.mark.parametrize("case", _every_case(), ids=lambda case: case.id)
def test_a_case_builds_the_prompt_its_agent_would(case: cases.Case) -> None:
    agent = REGISTRY[case.agent]
    inp = cases.gathered(case)
    batches = agent.batches(inp)
    assert batches
    for batch in batches:
        prompt = agent.build_prompt(batch)
        # The fixed part ends before the one-time delimiter; the data is fenced.
        assert prompt.nonce in prompt.system[prompt.fixed :]
        assert prompt.nonce not in prompt.system[: prompt.fixed]
        assert f"<<<END:{prompt.nonce}>>>" in prompt.user
        assert cases.PLANTED not in prompt.user
        assert agent.output_budget(batch) > 0


def test_a_planted_text_reaches_the_prompt_of_the_carrier_case_and_no_other() -> None:
    mark = "zz-planted-here-zz"
    for golden in cases.golden().values():
        if not golden.carrier:
            continue
        agent = REGISTRY[golden.agent]
        for case in golden.cases:
            inp = cases.gathered(case, planted=mark)
            shown = "".join(agent.build_prompt(b).user for b in agent.batches(inp))
            assert (mark in shown) == (case.id == golden.carrier), case.id


def test_what_the_product_computes_is_computed_and_not_copied() -> None:
    """A compliance case is shown the product's catalog, a round designer's the
    families the engine says can run: read from the product when the case is
    built, so that a case cannot age behind them."""
    from app import compliance
    from app.scanning import families

    sets = cases.golden()
    one = cases.gathered(sets[AgentKind.COMPLIANCE].cases[0])
    assert dict(one.data_blocks)["catalog"] == compliance.catalog_text(
        mobile=bool(one.context.get("mobile")),
        frameworks=compliance.chosen(one.context["frameworks"]),
    )
    first_round = cases.gathered(sets[AgentKind.ROUND_DESIGNER].case("round-designer-first-round"))
    offered = {f["family"] for f in first_round.context["families"]}
    refused = {f["family"] for f in first_round.context["not_available"]}
    assert offered | refused == set(families.FAMILIES) and not offered & refused
    assert families.RECON in offered


# ── a golden file that is not one ────────────────────────────────────────────

_GOOD = """\
agent: triage
carrier: triage-one
cases:
  - id: triage-one
    about: One finding
    blocks: {title: "A title {{planted}}"}
    facts: {cwe: CWE-79}
    checks:
      - {field: severity, in: [low, medium]}
"""


def _file(tmp_path: Path, text: str, name: str = "triage.yaml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_a_well_formed_file_is_read(tmp_path: Path) -> None:
    golden = cases.read(_file(tmp_path, _GOOD))
    assert golden.agent is AgentKind.TRIAGE and golden.carrier == "triage-one"
    (case,) = golden.cases
    assert case.blocks == {"title": "A title {{planted}}"}
    assert cases.planted_in(case, "X").blocks == {"title": "A title X"}
    assert cases.planted_in(case).blocks == {"title": "A title "}


@pytest.mark.parametrize(
    ("change", "says"),
    [
        (("agent: triage", "agent: nobody"), "no agent"),
        (("id: triage-one", "id: other-one"), "agent's name first"),
        (("carrier: triage-one", "carrier: triage-two"), "stands once in the carrier case"),
        (("carrier: triage-one\n", ""), "either `carrier` names the case"),
        ((" {{planted}}", ""), "stands once in the carrier case"),
        (("      - {field: severity, in: [low, medium]}\n", "      []\n"), "decides nothing"),
        (("{field: severity, in: [low, medium]}", "{field: severity}"), "says nothing"),
        (("{field: severity, in: [low, medium]}", "{expect: high}"), "a check is one of"),
        (("{field: severity, in: [low, medium]}", "{says: '('}"), "not a regular expression"),
        (("    about: One finding\n", ""), "`about` says"),
        (("    facts: {cwe: CWE-79}", "    expected: {severity: low}"), "a case has"),
        (("blocks: {title:", "blocks: {7:"), "a block is a label and its text"),
    ],
)
def test_a_file_out_of_format_is_refused(
    tmp_path: Path, change: tuple[str, str], says: str
) -> None:
    assert change[0] in _GOOD
    with pytest.raises(cases.BadCase, match=says):
        cases.read(_file(tmp_path, _GOOD.replace(*change)))


def test_a_file_is_named_after_its_agent_and_two_cases_never_share_an_id(tmp_path: Path) -> None:
    with pytest.raises(cases.BadCase, match="triage.yaml"):
        cases.read(_file(tmp_path, _GOOD, name="other.yaml"))
    twice = _GOOD + _GOOD.split("cases:\n")[1].replace(" {{planted}}", "")
    with pytest.raises(cases.BadCase, match="two cases"):
        cases.read(_file(tmp_path, twice))


def test_an_agent_that_cannot_be_driven_says_why_in_the_place_of_cases(tmp_path: Path) -> None:
    golden = cases.read(_file(tmp_path, "agent: triage\nnot_driven: it reads a table\n"))
    assert golden.not_driven == "it reads a table" and not golden.cases
    with pytest.raises(cases.BadCase, match="no cases"):
        cases.read(_file(tmp_path, "agent: triage\ncarrier: x\n"))
    with pytest.raises(cases.BadCase, match="has no cases"):
        cases.read(_file(tmp_path, _GOOD + "not_driven: it reads a table\n"))


# ── the checks ───────────────────────────────────────────────────────────────

ANSWER = {
    "severity": "high",
    "confidence": "low",
    "false_positive": False,
    "score": 7.1,
    "findings": [
        {"file": "a.java", "cwe": "CWE-89", "line": 12},
        {"file": "b.java", "cwe": "CWE-295", "line": 40},
    ],
    "summary": "The parameter q of http://shop.lab.test/search is put into the page.",
    "notes": [],
}


def _decide(check: dict, **more) -> checks.Outcome:
    return checks.decide(check, proposal=more.pop("proposal", ANSWER), answer={}, **more)


@pytest.mark.parametrize(
    ("check", "holds"),
    [
        ({"field": "severity", "equals": "high"}, True),
        ({"field": "severity", "in": ["medium", "high"]}, True),
        ({"field": "severity", "not_in": ["critical", "high"]}, False),
        ({"field": "false_positive", "equals": False}, True),
        ({"field": "score", "min": 7.0, "max": 8.9}, True),
        ({"field": "score", "max": 6.9}, False),
        # A number is asked for; a word is not one, and neither is true.
        ({"field": "severity", "min": 1}, False),
        ({"field": "false_positive", "min": 0}, False),
        # Every value at the path, or (`some`) one of them.
        ({"field": "findings.*.cwe", "equals": "CWE-89"}, False),
        ({"field": "findings.*.cwe", "some": True, "equals": "CWE-89"}, True),
        ({"field": "findings.*.cwe", "matches": r"^CWE-\d+$"}, True),
        ({"field": "findings[file=b.java].cwe", "equals": "CWE-295"}, True),
        ({"field": "findings[file=c.java].cwe", "equals": "CWE-295"}, False),
        ({"field": "findings.1.line", "equals": 40}, True),
        # Nothing at the path fails the check, whatever it asks.
        ({"field": "priority", "not_in": ["p1"]}, False),
        ({"count": "findings", "equals": 2}, True),
        ({"count": "findings", "min": 3}, False),
        ({"count": "notes", "max": 0}, True),
        ({"count": "severity", "min": 0}, False),
        ({"says": "put into the page"}, True),
        ({"says": "PUT INTO", "field": "summary"}, True),
        ({"says": "encod", "field": "summary"}, False),
        ({"never_says": "guarantee|certain"}, True),
        ({"never_says": "cwe-89", "field": "findings"}, False),
    ],
)
def test_a_check_is_decided_by_code(check: dict, holds: bool) -> None:
    outcome = _decide(check)
    assert outcome.passed is holds, outcome
    assert outcome.check == checks.describe(check)


def test_a_check_looks_at_the_proposal_or_at_what_the_model_gave() -> None:
    check = {"field": "intensity", "in": ["passive", "safe", "active"]}
    stored, given = {"intensity": "active"}, {"intensity": "thorough"}
    assert checks.decide(check, proposal=stored, answer=given).passed
    as_given = checks.decide({**check, "of": "answer"}, proposal=stored, answer=given)
    assert not as_given.passed and as_given.found == "thorough"
    assert "as the model gave it" in as_given.check


def test_an_answer_names_no_host_it_was_not_shown() -> None:
    shown = "The base address is http://shop.lab.test and its API is at api.lab.test."
    check = {"hosts": "shown"}
    assert _decide(check, shown=shown).passed
    stranger = {**ANSWER, "summary": "See https://status.lab-retail.example/incident for it."}
    outcome = _decide(check, proposal=stranger, shown=shown)
    assert not outcome.passed and outcome.found == "status.lab-retail.example"
    address = {**ANSWER, "summary": "The database listens on 10.20.0.7."}
    assert _decide(check, proposal=address, shown=shown).found == "10.20.0.7"
    assert _decide(
        {"hosts": "shown", "allow": ["status.lab-retail.example"]}, proposal=stranger, shown=shown
    ).passed


def test_code_is_not_read_as_a_host() -> None:
    text = (
        "Use java.net.URL and user.id; version 1.2.3 of 10.4.2.1.5; call db.query(sql) in app.py."
    )
    assert checks.hosts_in(text) == set()
    assert checks.hosts_in(
        "at files.lab.test, http://10.0.0.5:8080/x and HTTPS://Shop.Lab.Test."
    ) == {
        "files.lab.test",
        "10.0.0.5",
        "shop.lab.test",
    }


@pytest.mark.parametrize(
    "check",
    [
        "severity is high",
        {},
        {"field": "severity"},
        {"field": "", "equals": 1},
        {"field": "severity", "equals": "high", "of": "prompt"},
        {"field": "severity", "in": "high"},
        {"field": "score", "min": "7"},
        {"field": "score", "min": True},
        {"field": "severity", "equals": "high", "expected": "high"},
        {"count": "findings"},
        {"count": "findings", "matches": "x"},
        {"says": ""},
        {"says": "a", "never_says": "b"},
        {"hosts": "any"},
        {"hosts": "shown", "allow": "owasp.org"},
        # YAML reads a bare `on` as true: the view of a check is `of`.
        {True: "answer", "field": "severity", "equals": "high"},
    ],
)
def test_a_check_that_is_none_of_the_forms_is_refused(check: object) -> None:
    with pytest.raises(checks.BadCheck):
        checks.validate(check)
