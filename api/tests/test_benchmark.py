"""The benchmark's scorer and its answer keys (tools/benchmark).

The scorer is what turns a run into "found", "missed" and "false": it is held
here to fixed findings, so that a change to it cannot move a scorecard
unnoticed. The answer keys are held to what they must say.
"""

from __future__ import annotations

import os
import sys

import pytest
import yaml

BENCHMARK = os.path.join(os.path.dirname(__file__), "..", "..", "tools", "benchmark")
sys.path.insert(0, os.path.abspath(BENCHMARK))

import score as scoring  # noqa: E402
import scorecard  # noqa: E402

KEY = {
    "weaknesses": [
        {
            "id": "sqli",
            "title": "SQL injection in the search",
            "cwe": ["CWE-89"],
            "endpoint": "^/search",
            "param": "q",
            "source": "its own list",
        },
        {
            "id": "idor",
            "title": "Order of another user",
            "cwe": ["CWE-639", "CWE-862"],
            "endpoint": "^/orders/",
            "source": "its own list",
        },
        {
            "id": "debug",
            "title": "Debug page",
            "cwe": ["CWE-200"],
            "endpoint": "^/debug",
            "in_twin": True,
            "source": "its own list",
        },
        {
            "id": "puzzle",
            "title": "A coupon forged",
            "cwe": ["CWE-840"],
            "reach": "person",
            "source": "its own list",
            "note": "a business rule",
        },
    ]
}


def _finding(
    cwe: str,
    endpoint: str,
    param: str = "",
    title: str = "t",
    engine: str = "builtin",
    confidence: str = "high",
):
    return {
        "title": title,
        "cwe": cwe,
        "endpoint": endpoint,
        "param": param,
        "engine": engine,
        "severity": "high",
        "confidence": confidence,
    }


def _judged(*entries: dict) -> list[scoring.Judgement]:
    return scoring.judgements_of(list(entries))


def test_a_finding_is_a_weakness_found_by_its_class_at_its_place() -> None:
    weaknesses = scoring.weaknesses_of(KEY)
    findings = [
        _finding("CWE-89", "/search", "q"),
        _finding("cwe-862", "/orders/7"),  # another class the key names for it
        _finding("CWE-89", "/login", "user"),  # the class, at another place
        _finding("CWE-79", "/search", "q"),  # the place, another class
        _finding("CWE-89", "/search", "sort"),  # the place, another parameter
    ]
    s = scoring.score("app", findings, weaknesses, [])
    assert sorted(s.found) == ["idor", "sqli"]
    assert s.missed == ["debug"]
    # What takes a person is not a miss of the engine.
    assert "puzzle" not in s.missed and s.person == []
    assert s.rate(weaknesses) == (2, 3)
    # What matches nothing is not called false: it is not judged.
    assert len(s.unjudged) == 3 and not s.false


def test_a_weakness_can_ask_for_more_than_its_class_and_place() -> None:
    """Two weaknesses of one class at one place are told apart by what the
    finding says: a policy loose in one way is not a finding of another."""
    key = {
        "weaknesses": [
            {
                "id": "csp",
                "cwe": ["CWE-693"],
                "endpoint": "^/csp/",
                "says": "script[- ]src|scripts? from",
                "source": "its own list",
            }
        ]
    }
    weaknesses = scoring.weaknesses_of(key)
    generic = _finding("CWE-693", "/csp/", title="CSP: Wildcard Directive")
    exact = _finding("CWE-693", "/csp/", title="CSP allows scripts from a host anyone can post to")
    s = scoring.score("app", [generic, exact], weaknesses, [])
    assert s.found == {"csp": [exact]} and s.unjudged == [generic]
    # On the twin, the generic finding is not a report of the weakness it lacks.
    twin = scoring.score("app-hardened", [generic], weaknesses, [], twin=True)
    assert twin.false == [] and twin.unjudged == [generic]


def test_what_matches_nothing_is_what_a_person_said_of_it() -> None:
    weaknesses = scoring.weaknesses_of(KEY)
    findings = [
        _finding("CWE-693", "/", title="Missing security header: X-Frame-Options"),
        _finding("CWE-89", "/login", "user", title="SQL injection"),
        _finding("CWE-79", "/search", "q", title="Reflected input"),
    ]
    judgements = _judged(
        {"title": "Missing security header*", "verdict": "true", "note": "the header is absent"},
        {
            "target": "app",
            "title": "SQL injection",
            "endpoint": "/login",
            "verdict": "false",
            "note": "the login uses a bound parameter",
        },
        # Of another target: says nothing here.
        {"target": "other", "title": "*", "verdict": "false", "note": "n/a"},
    )
    s = scoring.score("app", findings, weaknesses, judgements)
    assert [f["title"] for f, _ in s.unlisted] == ["Missing security header: X-Frame-Options"]
    assert [(f["title"], why) for f, why in s.false] == [
        ("SQL injection", "the login uses a bound parameter")
    ]
    assert [f["title"] for f in s.unjudged] == ["Reflected input"]


def test_on_a_hardened_twin_a_weakness_it_does_not_have_is_a_false_report() -> None:
    weaknesses = scoring.weaknesses_of(KEY)
    findings = [
        _finding("CWE-89", "/search", "q", title="SQL injection"),
        _finding("CWE-200", "/debug", title="Debug page served"),
    ]
    s = scoring.score("app-hardened", findings, weaknesses, [], twin=True)
    assert [f["title"] for f, _ in s.false] == ["SQL injection"]
    assert "does not have" in s.false[0][1]
    # What the twin still has is found there, and is all that counts as in reach.
    assert list(s.found) == ["debug"] and s.missed == []
    assert s.rate(weaknesses) == (1, 1)


def test_a_run_is_worse_than_the_baseline_only_where_it_is() -> None:
    was = {"app": {"found": ["sqli", "idor"], "false": 1, "unjudged": 0}}
    same = {"app": {"found": ["sqli", "idor", "debug"], "false": 1, "unjudged": 0}}
    assert scoring.regressions(same, was) == []
    worse = {"app": {"found": ["sqli"], "false": 3, "unjudged": 2}}
    said = scoring.regressions(worse, was)
    assert any("missed now: idor" in line for line in said)
    assert any("2 more false report" in line for line in said)
    assert any("2 finding(s) nobody has judged" in line for line in said)
    assert scoring.regressions({}, was) == ["app: was scored before and not in this run"]
    # A target new to the baseline is not worse for being new.
    assert scoring.regressions({"new": {"found": [], "false": 4, "unjudged": 0}}, {}) == []


def test_a_summary_is_what_is_kept_of_a_score() -> None:
    weaknesses = scoring.weaknesses_of(KEY)
    s = scoring.score("app", [_finding("CWE-89", "/search", "q")], weaknesses, [])
    assert scoring.summary(s, weaknesses) == {
        "found": ["sqli"],
        "missed": ["debug", "idor"],
        "in_reach_found": 1,
        "in_reach": 3,
        "known": 4,
        "established": ["sqli"],
        "unlisted": 0,
        "true_reports": 1,
        "false": 0,
        "false_established": 0,
        "unjudged": 0,
        "rates": {
            "recall_in_reach": 0.3333,
            "recall_all": 0.25,
            "precision": 1.0,
            "precision_established": 1.0,
        },
    }


def test_recall_and_precision_are_rates_with_what_they_were_divided_by() -> None:
    """B5a. Recall is given over what a scan can reach and over everything
    known; precision over the findings somebody could judge."""
    weaknesses = scoring.weaknesses_of(KEY)
    judgements = _judged(
        {"title": "Guess*", "verdict": "false", "note": "nothing is there"},
        {"title": "Banner*", "verdict": "true", "note": "it is served, and the list leaves it out"},
    )
    findings = [
        _finding("CWE-89", "/search", "q"),  # shows sqli
        _finding("CWE-89", "/search", "q", title="the same, by another check"),
        _finding("CWE-639", "/orders/7", confidence="medium"),  # shows idor, as a lead
        _finding("CWE-16", "/", title="Banner served"),  # true, beside the list
        _finding("CWE-22", "/x", title="Guess one", confidence="low"),  # false, a lead
        _finding("CWE-22", "/y", title="Guess two"),  # false, established
        _finding("CWE-22", "/z", title="Nobody looked"),  # not judged
    ]
    s = scoring.score("app", findings, weaknesses, judgements)
    # Two findings of one weakness are two true reports and one weakness found.
    assert len(s.true_reports()) == 4 and len(s.false) == 2 and len(s.unjudged) == 1
    assert s.known(weaknesses) == 4 and s.known(weaknesses, left=6) == 10
    assert s.rates(weaknesses, left=6) == {
        "recall_in_reach": 0.6667,  # 2 of the 3 a scan can reach
        "recall_all": 0.2,  # 2 of the 10 known, 7 of them left to a person
        "precision": 0.6667,  # 4 true of the 6 judged; the unjudged is in neither
        "precision_established": 0.75,  # 3 true of the 4 a report would carry
    }
    # A finding that shows two weaknesses is one true report.
    both = _finding("CWE-639", "/orders/7")
    key = {
        "weaknesses": [
            {"id": "a", "cwe": ["CWE-639"], "endpoint": "^/orders/", "source": "its own list"},
            {"id": "b", "cwe": ["CWE-639"], "endpoint": "^/orders/", "source": "its own list"},
        ]
    }
    twice = scoring.score("app", [both], scoring.weaknesses_of(key), [])
    assert sorted(twice.found) == ["a", "b"] and len(twice.true_reports()) == 1


def test_a_rate_with_nothing_to_divide_by_is_not_a_number() -> None:
    """An application with no known weakness has no recall, and a run with no
    judged finding no precision: neither is 0 and neither is 1."""
    s = scoring.score("sound", [], [], [])
    assert s.rates([]) == dict.fromkeys(scoring.RATES)
    assert scoring.ratio(0, 0) is None and scoring.ratio(0, 3) == 0.0
    # On a twin, only what the twin still has is known, and the challenges
    # left to a person are the application's, not the twin's.
    weaknesses = scoring.weaknesses_of(KEY)
    twin = scoring.score("app-hardened", [_finding("CWE-200", "/debug")], weaknesses, [], twin=True)
    assert twin.known(weaknesses, left=6) == 1
    assert twin.rates(weaknesses, left=6)["recall_all"] == 1.0
    assert scoring.left_to_a_person({"left_to_a_person": [{"challenges": ["a", "b"]}, {}]}) == 2
    assert scoring.left_to_a_person({}) == 0


def test_a_run_under_a_floor_is_worse_whatever_the_baseline_counted() -> None:
    """B5a. A floor is an absolute: a baseline that was accepted lower does
    not move it."""
    rates = {
        "recall_in_reach": 0.6,
        "recall_all": 0.2,
        "precision": 0.9,
        "precision_established": 1.0,
    }
    now = {"app": {"found": ["sqli"], "false": 1, "unjudged": 0, "rates": rates}}
    was = {"app": {"found": ["sqli"], "false": 1, "unjudged": 0}}
    assert scoring.regressions(now, was) == []
    was["app"]["floors"] = {"recall_in_reach": 0.6, "precision": 0.9, "precision_established": 1.0}
    assert scoring.regressions(now, was) == []  # at the floor is not under it
    was["app"]["floors"] = {"recall_in_reach": 0.7, "precision": 0.95}
    said = scoring.regressions(now, was)
    assert said == [
        "app: precision over all findings is 0.90, under its floor of 0.95",
        "app: recall over the weaknesses in reach of a scan is 0.60, under its floor of 0.70",
    ]
    # A rate that cannot be worked out does not pass a floor by being absent.
    none = {"app": {"found": ["sqli"], "false": 1, "unjudged": 0, "rates": {"precision": None}}}
    was["app"]["floors"] = {"precision": 0.5}
    assert "cannot be worked out" in scoring.regressions(none, was)[0]
    assert "cannot be worked out" in scoring.regressions({"app": {"found": ["sqli"]}}, was)[0]
    # A floor is a number from 0 to 1 on a rate that exists.
    for bad in ({"precison": 0.5}, {"precision": 95}, {"precision": "0.9"}, {"precision": True}):
        with pytest.raises(scoring.BadKey):
            scoring.below_floors("app", rates, bad)


def test_the_committed_baseline_has_its_rates_and_holds_its_own_floors() -> None:
    """The baseline is what a run is held to: its rates follow from its
    counts, and it is not itself under a floor it sets."""
    import json

    with open(os.path.join(BENCHMARK, "baseline.json"), encoding="utf-8") as fh:
        baseline = json.load(fh)
    assert baseline
    floored = 0
    for target, kept in baseline.items():
        rates = kept["rates"]
        assert set(rates) == set(scoring.RATES), target
        assert rates["recall_in_reach"] == scoring.ratio(kept["in_reach_found"], kept["in_reach"])
        judged = kept["true_reports"] + kept["false"]
        assert rates["precision"] == scoring.ratio(kept["true_reports"], judged), target
        assert kept["known"] >= kept["in_reach"] >= kept["in_reach_found"], target
        floors = kept.get("floors") or {}
        floored += bool(floors)
        assert scoring.below_floors(target, rates, floors) == [], target
    assert floored, "no target of the baseline has a floor"
    assert scoring.regressions(baseline, baseline) == []


def test_what_a_report_would_carry_is_scored_beside_the_totals() -> None:
    """A finding the engine was not sure of is a lead (api/app/triage.py): it
    counts as found, and not as found with no person in between."""
    weaknesses = scoring.weaknesses_of(KEY)
    judgements = _judged({"title": "Guess*", "verdict": "false", "note": "nothing is there"})
    findings = [
        _finding("CWE-89", "/search", "q", confidence="medium"),
        _finding("CWE-639", "/orders/7", confidence="medium"),
        _finding("CWE-639", "/orders/7", title="shown"),
        _finding("CWE-22", "/x", title="Guess one", confidence="low"),
        _finding("CWE-22", "/y", title="Guess two"),
    ]
    s = scoring.score("app", findings, weaknesses, judgements)
    assert s.rate(weaknesses) == (2, 3)
    assert s.established(weaknesses) == ["idor"]  # one sure finding is enough
    assert len(s.false) == 2
    assert [f["title"] for f, _why in s.false_established()] == ["Guess two"]
    kept = scoring.summary(s, weaknesses)
    assert (kept["established"], kept["false"], kept["false_established"]) == (["idor"], 2, 1)
    # More false reports among the established is worse, whatever the total.
    was = {"app": {"found": ["sqli", "idor"], "false": 2, "false_established": 0, "unjudged": 0}}
    said = scoring.regressions({"app": kept}, was)
    assert len(said) == 1 and "among the established findings" in said[0]


def test_runs_of_the_same_engine_are_held_against_each_other() -> None:
    a = _finding("CWE-89", "/search", "q")
    b = _finding("CWE-22", "/x", title="Guess", confidence="low")
    c = _finding("CWE-639", "/orders/7")
    in_all, some = scoring.differences([[a, b], [a], [a, b, c]])
    assert in_all == 1
    assert [(f["title"], n) for f, n in some] == [("Guess", 2), ("t", 1)]
    assert scoring.differences([[a], [dict(a)]]) == (1, [])

    def run(*findings: dict) -> dict:
        return {"targets": [{"name": "app", "findings": list(findings)}]}

    lines, unequal = scorecard.repeated(
        ["one.json", "two.json"],
        [run(a, b), run(a)],
        [
            {"app": {"found": ["sqli"], "in_reach_found": 1, "false": 1}},
            {"app": {"found": ["sqli"], "in_reach_found": 1, "false": 0}},
        ],
    )
    text = "\n".join(lines)
    assert "| app | 1 | 1 | 1 · 1 | 1 · 0 |" in text
    assert "- app, in 1 of 2: Guess" in text and "— a lead" in text
    assert unequal == ["app: the false reports are not as many in every run"]
    # The same findings, the same scores: nothing to say.
    lines, unequal = scorecard.repeated(
        ["one.json", "two.json"],
        [run(a), run(a)],
        [{"app": {"found": ["sqli"], "in_reach_found": 1, "false": 0}}] * 2,
    )
    assert unequal == [] and "Every run has the same findings." in lines
    # A target one of the runs does not hold is said, not passed over.
    _lines, unequal = scorecard.repeated(
        ["one.json", "two.json"], [run(a), {"targets": []}], [{"app": {}}, {}]
    )
    assert unequal == ["app: not in every one of the runs"]


@pytest.mark.parametrize(
    ("weakness", "said"),
    [
        ({"title": "x", "cwe": ["CWE-1"], "source": "s"}, "an id of its own"),
        ({"id": "a", "cwe": [], "source": "s"}, "CWE-<number>"),
        ({"id": "a", "cwe": ["89"], "source": "s"}, "CWE-<number>"),
        ({"id": "a", "cwe": ["CWE-89"], "reach": "maybe", "source": "s"}, "reach is one of"),
        ({"id": "a", "cwe": ["CWE-89"]}, "where the claim comes from"),
        ({"id": "a", "cwe": ["CWE-89"], "source": "s", "endpoint": "("}, "not a pattern"),
    ],
)
def test_an_answer_key_that_does_not_say_what_it_must_is_refused(weakness, said) -> None:
    with pytest.raises(scoring.BadKey, match=said):
        scoring.weaknesses_of({"weaknesses": [weakness]})


def test_a_judgement_without_a_reason_is_refused() -> None:
    with pytest.raises(scoring.BadKey, match="says why"):
        scoring.judgements_of([{"title": "x", "verdict": "false"}])
    with pytest.raises(scoring.BadKey, match="verdict"):
        scoring.judgements_of([{"title": "x", "verdict": "probably", "note": "n"}])
    assert scoring.judgements_of(None) == []


# ── The answer keys and targets that are checked in ──────────────────────────


def _keys() -> dict[str, dict]:
    out = {}
    folder = os.path.join(BENCHMARK, "truth")
    for name in sorted(os.listdir(folder)):
        if name.endswith(".yaml"):
            with open(os.path.join(folder, name), encoding="utf-8") as fh:
                out[name[: -len(".yaml")]] = yaml.safe_load(fh)
    return out


def test_every_answer_key_is_one_the_scorer_takes() -> None:
    keys = _keys()
    assert {"vampi", "dvwa", "juice-shop", "standin"} <= set(keys)
    for name, doc in keys.items():
        if scoring.case_table(doc) is not None:
            # A table of test cases, read from the application's image: held
            # to a table of this file's own below.
            with pytest.raises(scoring.NotFetched):
                scoring.weaknesses_of(doc)
            continue
        weaknesses = scoring.weaknesses_of(doc)
        # A sound application has no list; its key says so by being empty.
        assert weaknesses or doc.get("weaknesses") == [], name
        assert doc.get("source"), f"{name}: say whose list this is"
        # A weakness that takes a person says why.
        assert all(w.note for w in weaknesses if w.reach == scoring.PERSON), name
    with open(os.path.join(BENCHMARK, "adjudicated.yaml"), encoding="utf-8") as fh:
        scoring.judgements_of(yaml.safe_load(fh))


def test_juice_shops_key_accounts_for_each_of_its_challenges_once() -> None:
    """The application's own list is the denominator: a challenge left out of
    the key would be a weakness nobody is asked about."""
    listed: dict[str, str] = {}
    path = os.path.join(BENCHMARK, "truth", "juice-shop.challenges.txt")
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip() and not line.startswith("#"):
                key, _category, state = line.rstrip("\n").split("\t")
                listed[key] = state
    doc = _keys()["juice-shop"]
    placed = [c for w in doc["weaknesses"] for c in w["challenges"]]
    left = [c for g in doc["left_to_a_person"] for c in g["challenges"]]
    out = [c for g in doc["not_counted"] for c in g["challenges"]]
    everything = placed + left + out
    assert len(everything) == len(set(everything)), "a challenge is in the key twice"
    assert set(everything) == set(listed)
    # What the application switches off in a container is not counted against
    # anyone — and nothing else is quietly put there.
    off = {key for key, state in listed.items() if state == "off-in-container"}
    assert off <= set(out)
    assert all(g.get("why") for g in doc["left_to_a_person"] + doc["not_counted"])


# ── An answer key that is a table of test cases ──────────────────────────────

TABLE = b"""# test name, category, real vulnerability, cwe
Case00012,sqli,true,89
Case00013,sqli,false,89
Case00123,sqli,true,89
Case00200,xss,true,79
Case00201,xss,false,79
Case00300,hash,true,328
Case00301,hash,false,328
"""


def _case_key(table: bytes = TABLE, **categories: dict) -> dict:
    import hashlib

    return {
        "target": "suite",
        "source": "the suite's own table",
        "cases": {
            "file": "expected.csv",
            "in_image": "/suite/expected.csv",
            "sha256": hashlib.sha256(table).hexdigest(),
            "categories": {
                "sqli": {"title": "SQL injection", "cwe": ["CWE-89"]},
                "xss": {"title": "Cross-site scripting", "cwe": ["CWE-79"]},
                "hash": {
                    "title": "Weak hash",
                    "cwe": ["CWE-328"],
                    "reach": "person",
                    "why": "the answer does not name the algorithm",
                },
                **categories,
            },
        },
        "weaknesses": [],
    }


def _at(case: str, cwe: str, confidence: str = "high", category: str = "sqli"):
    return _finding(
        cwe, f"https://127.0.0.1:5108/suite/{category}-00/{case}", case, confidence=confidence
    )


def test_a_report_at_a_case_made_to_look_vulnerable_is_false_by_the_keys_word() -> None:
    weaknesses = scoring.weaknesses_of(_case_key(), TABLE)
    assert [w.id for w in weaknesses if w.absent] == ["Case00013", "Case00201", "Case00301"]
    findings = [
        _at("Case00012", "CWE-89"),  # it is there, and was found
        _at("Case00013", "CWE-89"),  # it is not there, and was reported: false
        _at("Case00013", "CWE-89", confidence="medium"),  # …and again, as a lead
        _at("Case00201", "CWE-79", category="xss"),  # the same in another category
        _at("Case00013", "CWE-79"),  # another class at a clean case: for a person
        _at("Case00300", "CWE-328", category="hash"),  # left to a person, found all the same
    ]
    s = scoring.score("suite", findings, weaknesses, [])

    assert sorted(s.found) == ["Case00012", "Case00300"]
    # No person judged the false reports: the table did.
    assert [f["param"] for f, _why in s.false] == ["Case00013", "Case00013", "Case00201"]
    assert all("does not have it" in why for _f, why in s.false)
    assert [f["cwe"] for f in s.unjudged] == ["CWE-79"]
    # Test 12 is not test 123: that one was missed. Nothing that is not there is "missed".
    assert s.missed == ["Case00123", "Case00200"]
    assert s.person == ["Case00300"]

    # The clean cases are in none of the counts of known weaknesses.
    assert s.rate(weaknesses) == (1, 3)
    assert s.known(weaknesses) == 4
    kept = scoring.summary(s, weaknesses)
    assert (kept["in_reach"], kept["known"], kept["false"], kept["false_established"]) == (
        3,
        4,
        3,
        2,
    )
    assert kept["rates"]["recall_in_reach"] == pytest.approx(1 / 3, abs=1e-4)
    assert kept["rates"]["precision"] == pytest.approx(2 / 5)

    groups = scoring.by_group(s, weaknesses)
    assert {k: groups["sqli"][k] for k in ("with", "found", "without", "reported")} == {
        "with": 2,
        "found": 1,
        "without": 1,
        "reported": 1,  # the case, once — however many findings reported it
    }
    assert (groups["sqli"]["found_rate"], groups["sqli"]["reported_rate"]) == (0.5, 1.0)
    assert groups["sqli"]["score"] == -0.5
    assert groups["xss"]["score"] == -1.0 and groups["hash"]["reach"] == "person"

    page = "\n".join(scorecard.cases(s, weaknesses))
    assert "| SQL injection | CWE-89 | scan | 2 | 1 | 1 | 1 | 50.0% | 100.0% | -50.0 |" in page
    assert "| Weak hash | CWE-328 | person | 1 | 1 | 1 | 0 | 100.0% | 0.0% | +100.0 |" in page
    # The line of totals is of the categories in reach of a scan only.
    assert (
        "| **In reach of a scan, together** | | | 3 | 1 | 2 | 2 | 33.3% | 100.0% | -66.7 |" in page
    )
    # A key written by hand has no such table.
    assert scorecard.cases(s, scoring.weaknesses_of(KEY)) == []


def test_a_table_of_cases_is_the_one_the_key_was_written_for_or_it_is_refused() -> None:
    key = _case_key()
    with pytest.raises(scoring.NotFetched, match="read from the application's image"):
        scoring.weaknesses_of(key)
    with pytest.raises(scoring.BadKey, match="not the table this answer key was written for"):
        scoring.weaknesses_of(key, TABLE + b"Case00999,sqli,true,89\n")
    more = TABLE + b"Case00400,ldapi,true,90\n"
    with pytest.raises(scoring.BadKey, match="a category the key does not name"):
        scoring.weaknesses_of(_case_key(more), more)
    wrong = TABLE + b"Case00401,sqli,true,564\n"
    with pytest.raises(scoring.BadKey, match="CWE-564 is not among its category's"):
        scoring.weaknesses_of(_case_key(wrong), wrong)
    twice = TABLE + b"Case00012,sqli,false,89\n"
    with pytest.raises(scoring.BadKey, match="a name of its own"):
        scoring.weaknesses_of(_case_key(twice), twice)
    with pytest.raises(scoring.BadKey, match="say why a scan cannot"):
        scoring.case_table(_case_key(xss={"title": "XSS", "cwe": ["CWE-79"], "reach": "person"}))
    unpinned = _case_key()
    unpinned["cases"]["sha256"] = "latest"
    with pytest.raises(scoring.BadKey, match="pinned by its SHA-256"):
        scoring.case_table(unpinned)


def test_the_benchmarks_committed_key_scores_a_table_of_each_of_its_categories() -> None:
    import hashlib

    doc = _keys()["owasp-benchmark"]
    cases = scoring.case_table(doc)
    assert cases is not None and cases["in_image"].endswith(cases["file"])
    # The four categories a request cannot tell apart say why.
    left = {n for n, g in cases["categories"].items() if g.get("reach") == "person"}
    assert left == {"crypto", "hash", "weakrand", "trustbound"}
    # The Benchmark's table is not in this repository (it is the Benchmark's,
    # under its licence): a table of this test's, one case of each kind for
    # every category the key names, in the Benchmark's own form.
    lines = ["# test name, category, real vulnerability, cwe, Benchmark version: 1.2, 2016-06-1"]
    for n, (name, group) in enumerate(sorted(cases["categories"].items())):
        number = group["cwe"][0].removeprefix("CWE-")
        lines += [
            f"BenchmarkTest{2 * n + 1:05d},{name},true,{number}",
            f"BenchmarkTest{2 * n + 2:05d},{name},false,{number}",
        ]
    table = ("\n".join(lines) + "\n").encode()
    stand_in = {**doc, "cases": {**cases, "sha256": hashlib.sha256(table).hexdigest()}}
    weaknesses = scoring.weaknesses_of(stand_in, table)
    assert len(weaknesses) == 22 and sum(w.absent for w in weaknesses) == 11
    assert all(w.note for w in weaknesses if w.reach == scoring.PERSON)
    # …and the real table is refused under any other digest than the pinned one.
    with pytest.raises(scoring.BadKey):
        scoring.weaknesses_of(doc, table)


def test_a_run_is_scored_without_the_keys_it_does_not_need(tmp_path, monkeypatch) -> None:
    import run
    import targets as apps

    monkeypatch.setenv("RS_BENCHMARK_CACHE", str(tmp_path))
    asked: list[list[str]] = []

    def no_docker(argv, **kw):
        asked.append(list(argv))
        raise AssertionError("no image is read for a run that has no such target")

    monkeypatch.setattr(apps.subprocess, "run", no_docker)
    plain = run.keys({"vampi", "juice-shop"})
    assert "vampi" in plain and "owasp-benchmark" not in plain
    every = run.keys()
    assert "owasp-benchmark" not in every and not asked


def test_a_table_of_cases_is_read_from_the_pinned_image_once_and_held_to_its_digest(
    tmp_path, monkeypatch
) -> None:
    import hashlib
    import subprocess

    import targets as apps

    monkeypatch.setenv("RS_BENCHMARK_CACHE", str(tmp_path / "kept"))
    cases = {
        "file": "expected.csv",
        "in_image": "/suite/expected.csv",
        "sha256": hashlib.sha256(TABLE).hexdigest(),
    }
    ran: list[list[str]] = []
    served = {"table": b"something else"}

    def docker(argv, **kw):
        ran.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, stdout=served["table"], stderr=b"")

    monkeypatch.setattr(apps.subprocess, "run", docker)
    # Not at hand, and not to be fetched: it says where it looked.
    with pytest.raises(apps.Unusable, match="is not in"):
        apps.case_table("owasp-benchmark", cases, fetch=False)
    # What the image serves is not what the key pins: refused, and not kept.
    with pytest.raises(apps.Unusable, match="not the table the answer key pins"):
        apps.case_table("owasp-benchmark", cases)
    assert not (tmp_path / "kept").exists() or not list((tmp_path / "kept").iterdir())
    served["table"] = TABLE
    assert apps.case_table("owasp-benchmark", cases, mirror="mirror.example") == TABLE
    argv = ran[-1]
    # Read with no network, from the image the target file pins by digest.
    assert argv[:7] == ["docker", "run", "--rm", "--network", "none", "--entrypoint", "cat"]
    assert argv[7].startswith("mirror.example/owasp/benchmark@sha256:")
    assert argv[8] == "/suite/expected.csv"
    # Kept: the image is not asked a second time.
    before = len(ran)
    assert apps.case_table("owasp-benchmark", cases) == TABLE and len(ran) == before
    # A kept file that was changed is not used.
    kept = next((tmp_path / "kept").iterdir())
    kept.write_bytes(TABLE + b"Case00999,sqli,true,89\n")
    served["table"] = b"gone"
    with pytest.raises(apps.Unusable):
        apps.case_table("owasp-benchmark", cases)


def test_every_target_is_pinned_and_has_its_key() -> None:
    import targets as apps

    keys = _keys()
    listed = apps.load()
    assert len(listed) >= 5
    assert {"crapi", "owasp-benchmark"} <= {t.name for t in listed}
    for t in listed:
        # Pinned by digest — or built here, from a base that is (targets.load
        # refuses one that is not).
        assert "@sha256:" in t.image or (t.build and not t.image), t.name
        assert t.truth in keys, t.name
        assert t.kind in ("web_app", "api")
    names = {t.name for t in listed}
    # A twin is a twin of a target that is run.
    assert all(t.name.removesuffix("-hardened") in names for t in listed if t.twin)
    assert len({t.publish for t in listed}) == len(listed)


def test_the_scorecard_says_what_was_found_missed_and_false() -> None:
    weaknesses = scoring.weaknesses_of(KEY)
    judgements = _judged(
        {"title": "Missing*", "verdict": "true", "note": "the header is absent"},
        {"title": "Guess", "verdict": "false", "note": "nothing is there"},
    )
    findings = [
        _finding("CWE-89", "/search", "q", title="SQL injection", engine="zap"),
        _finding("CWE-693", "/", title="Missing header"),
        _finding("CWE-22", "/x", title="Guess", confidence="low"),
        _finding("CWE-79", "/y", title="Unknown | thing"),
    ]
    s = scoring.score("app", findings, weaknesses, judgements)
    text = scorecard.render(
        [{"name": "app", "title": "App", "image": "app@sha256:0", "truth": "k", "rounds": []}],
        {"k": (KEY, weaknesses)},
        {"app": s},
        when="2026-11-21",
        version="at commit abc",
        engines=["RiftScope's own checks", "ZAP"],
        tuning=[],
    )
    assert "| App | 3 | 1 | 1 | 2 | 1 | 1 | 1 | 0 | 1 |" in text
    assert "nothing is there" in text and "(CWE-22, high, RiftScope) — a lead." in text
    assert "| SQL injection in the search | CWE-89 | scan | **found** by ZAP |" in text
    assert "| Order of another user | CWE-639, CWE-862 | scan | missed |" in text
    assert "left to a person: a business rule" in text
    assert "**False reports:**" in text and "nothing is there" in text
    assert "Unknown \\| thing" in text  # a bar in a title does not break a table
    # An application run with another engine than the run's says so.
    assert "Run with RiftScope" not in text
    other = scorecard.render(
        [
            {
                "name": "app",
                "title": "App",
                "image": "app@sha256:0",
                "truth": "k",
                "rounds": [],
                "version": "at commit 0ld",
            }
        ],
        {"k": (KEY, weaknesses)},
        {"app": s},
        when="2026-11-21",
        version="at commit abc",
        engines=["RiftScope's own checks"],
        tuning=[],
    )
    assert "Run with RiftScope at commit 0ld." in other
    assert text.rstrip().endswith("None.")


def test_the_comparison_says_what_a_model_that_writes_requests_bought() -> None:
    """The plan's own rule, as the script applies it: more found in every
    run than Full without it, and no established false report — or it did
    not earn its place, and the script says which of the two."""
    import compare

    def row(found, false_established=0, tokens=0):
        return {
            "runs": len(found),
            "in_reach": 15,
            "found": found,
            "established": found,
            "false": false_established,
            "false_established": false_established,
            "tokens": tokens,
        }

    earned = {
        "no-ai": row([9, 9]),
        "full": row([9, 10]),
        "full-writes": row([12, 11], tokens=90000),
    }
    assert "found more in every run" in compare.verdict(earned)
    shown = compare.table(earned)
    assert "| full-writes | 2 | 15 | 11 to 12 | 11 to 12 | 0 | 0 | 90,000 |" in shown
    assert "| no-ai | 2 | 15 | 9 | 9 | 0 | 0 | 0 |" in shown
    # As many as Full found once: not more in every run.
    level = {"full": row([9, 10]), "full-writes": row([10, 12])}
    assert "did not find more in every run" in compare.verdict(level)
    false = {"full": row([9]), "full-writes": row([12], false_established=1)}
    assert "1 established false report" in compare.verdict(false)
    assert "No verdict" in compare.verdict({"no-ai": row([9])})
    # The three conditions differ in the level and in who may write, and in nothing else.
    assert [c[1:] for c in compare.CONDITIONS] == [("none", False), ("full", False), ("full", True)]


def test_the_scripted_stand_in_reads_the_case_file_a_model_is_handed(monkeypatch) -> None:
    """``scripted_model.py`` checks the plumbing on a running RiftScope with
    no model. It reads the composer's own prompt: where that changes, this
    says so before a benchmark run does."""
    import scripted_model

    from app.ai import composer
    from tests.test_ai_safety import FakeProvider

    from .test_composed import _session
    from .test_composer import _cases, _composer

    provider = FakeProvider(scripted_model.step_for)
    monkeypatch.setattr(composer, "model_provider", lambda _settings: provider)
    writer, session = _composer(), _session()
    writer.work(session, _cases("/go?to=/home", "/file?name=a.txt", "/render?name=Mira"))
    ends = {r.about: r.end for r in writer.records if r.end in ("finding", "lead")}
    # (The file page's parameter is called "name": its rule for a name writes
    # a template's arithmetic there, which shows nothing. Rules are not judgement.)
    assert ends == {"GET /go": "finding", "GET /render": "finding"}
    # Without both keys it writes no value: it asks as nobody, and then stops.
    writer, session = _composer(), _session(both_keys=False)
    writer.work(session, _cases("/api/orders/5?x=1"))
    assert [r.oracle for r in writer.records if r.oracle] == ["served_to_another"]
    assert writer.records[-1].end == "done"
    # Any other asker is given nothing to take.
    assert scripted_model.step_for("Put first the moves most likely to show a weakness.") == {
        "done": True,
        "why": "nothing more without both keys",
    }


def test_the_defaults_table_says_what_each_way_of_starting_a_scan_found() -> None:
    """tools/benchmark/defaults.py: the scan most people start is measured
    too, and its document says, mode by mode, what was found."""
    import defaults

    keys = [key for key, _said, _body, _accounts in defaults.MODES]
    assert keys[:2] == ["quick", "full"] and len(set(keys)) == len(keys)
    # Nothing it measures carries the destructive authorization.
    assert not any(body.get("destructive") for _k, _s, body, _a in defaults.MODES)
    score = {
        "in_reach_found": 6,
        "in_reach": 15,
        "established": ["a", "b"],
        "false": 0,
    }
    run = {
        "when": "2026-11-28",
        "version": "abc1234",
        "targets": [
            {
                "name": "standin",
                "title": "Kestrel Parcels",
                "twin": False,
                "modes": [
                    {
                        "mode": "full",
                        "status": "completed",
                        "partial": False,
                        "seconds": 140,
                        "requests": 1509,
                        "estimated": 16660,
                        "crawled": True,
                        "findings": 25,
                        "leads": 9,
                        "score": score,
                    },
                    {"mode": "quick", "refused": "no"},
                ],
            }
        ],
    }
    said = defaults.table(run)
    assert "## Kestrel Parcels" in said
    assert (
        "| Full, nothing else chosen | yes | 1,509 | 140 s | 25 | 9 | **6 of 15** | 2 | 0 |" in said
    )
    assert "| Quick, nothing else chosen | — | — | — | — | — | not planned | — | — |" in said
    assert "No scan here carried the destructive authorization" in said


def _run_py(*args: str) -> tuple[int, str]:
    import subprocess

    done = subprocess.run(  # noqa: S603
        [sys.executable, os.path.join(BENCHMARK, "run.py"), "--no-scorecard", *args],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    return done.returncode, done.stdout + done.stderr


def test_a_seeded_regression_fails_the_run(tmp_path) -> None:
    """B5a's proof. The stored run the baseline was made from passes; the
    same run with what showed one weakness taken out, or with false reports
    put in, does not, and says which rate fell under which floor."""
    import json

    stored = os.path.join(BENCHMARK, "history", "2026-11-27-attacker.json")
    code, said = _run_py("--score-only", stored)
    assert code == 0, said
    assert "WORSE" not in said

    with open(stored, encoding="utf-8") as fh:
        run = json.load(fh)
    vampi = next(t for t in run["targets"] if t["name"] == "vampi")

    # 1. A check stops finding SQL injection.
    lost = json.loads(json.dumps(run))
    for t in lost["targets"]:
        if t["name"] == "vampi":
            t["findings"] = [f for f in t["findings"] if f.get("cwe") != "CWE-89"]
            assert len(t["findings"]) < len(vampi["findings"])
    path = tmp_path / "lost.json"
    path.write_text(json.dumps(lost), encoding="utf-8")
    code, said = _run_py("--score-only", str(path))
    assert code == 1, said
    assert "vampi: found before and missed now: vampi-sql-injection" in said
    assert "vampi: recall over the weaknesses in reach of a scan is 0.88, under its floor" in said

    # 2. A check starts reporting on the hardened twin what the twin does not
    #    have: precision falls under its floor.
    noisy = json.loads(json.dumps(run))
    sqli = next(f for f in vampi["findings"] if f.get("cwe") == "CWE-89")
    for t in noisy["targets"]:
        if t["name"] == "vampi-hardened":
            t["findings"] += [dict(sqli) for _ in range(3)]
    path = tmp_path / "noisy.json"
    path.write_text(json.dumps(noisy), encoding="utf-8")
    code, said = _run_py("--score-only", str(path))
    assert code == 1, said
    assert "vampi-hardened: 3 more false report(s) than before" in said
    assert "vampi-hardened: precision over all findings is 0.88, under its floor of 1.00" in said

    # 3. A run under a floor is not made the baseline, and the baseline file
    #    is left as it was.
    with open(os.path.join(BENCHMARK, "baseline.json"), "rb") as fh:
        before = fh.read()
    code, said = _run_py("--score-only", str(path), "--accept")
    assert code == 1 and "not made the baseline" in said, said
    with open(os.path.join(BENCHMARK, "baseline.json"), "rb") as fh:
        assert fh.read() == before
