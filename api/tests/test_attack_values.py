"""What the attack classes write after a value, as data — and the promise
each class makes, as a lint every value passes before it is sent
(app/scanning/attack_values.py)."""

from __future__ import annotations

import json
import pathlib

import pytest

from app.scanning import attack_values as av
from app.scanning import attacks

from .test_scan_checks import HOST, _client

BASE = f"https://{HOST}"
CASES = json.loads(
    (pathlib.Path(__file__).parent / "fixtures" / "attack_values_cases.json").read_text()
)


def _value(case: dict) -> av.Value:
    return av.Value(**{k: v for k, v in case.items() if k != "why"})


@pytest.mark.parametrize(
    "case", CASES["allowed"], ids=lambda c: f"{c['tactic']} {c['text'][:30]!r}"
)
def test_a_value_that_keeps_its_classes_promise_passes(case) -> None:
    assert av.lint(_value(case)) == []


@pytest.mark.parametrize("case", CASES["refused"], ids=lambda c: c["why"])
def test_a_value_that_breaks_it_is_refused_and_told_why(case) -> None:
    reasons = av.lint(_value(case))
    assert reasons and all(isinstance(r, str) and len(r) > 20 for r in reasons), case["why"]


def test_every_built_in_value_passes_its_own_lint() -> None:
    assert [str(r) for r in av.DEFAULT.refused] == []
    assert len(av.DEFAULT) == len(av.BUILT_INS)
    assert {v.tactic for v in av.BUILT_INS} == set(av.TACTICS)


def test_a_set_keeps_what_passes_and_says_what_it_refused() -> None:
    good = av.Value(av.SQL_PAUSE, "') AND SLEEP({d}) AND ('a' LIKE 'a", database="MySQL")
    bad = av.Value(av.COMMAND_PAUSE, ";sleep {d};rm -rf /", source=av.CUSTOM)
    values = av.AttackValues([good, bad, good])
    assert good in list(values) and bad not in list(values)
    assert len(values) == len(av.BUILT_INS) + 1  # the same value twice is one
    assert [r.value for r in values.refused] == [bad] and "No other command" in str(
        values.refused[0]
    )
    # A set that differs is another set to a plan.
    assert values.digest() != av.DEFAULT.digest() == av.AttackValues().digest()


def test_a_set_holds_only_so_many_values_of_a_tactic() -> None:
    more = [
        av.Value(av.COMMAND_PAUSE, ";" * n + "sleep {d}", source=av.CUSTOM)
        for n in range(1, av.MAX_PER_TACTIC + 10)
    ]
    values = av.AttackValues(more)
    assert len(values.of(av.COMMAND_PAUSE)) == av.MAX_PER_TACTIC
    assert any("at most" in str(r) for r in values.refused)


def test_the_database_an_error_named_is_tried_first_and_the_rest_after() -> None:
    order = [v.database for v in av.DEFAULT.of(av.SQL_PAUSE, context=av.TEXT, database="Oracle")]
    assert order[0] == "Oracle" and set(order[1:]) == {"MySQL", "PostgreSQL", "SQL Server"}
    # Nothing named: the order they were written in.
    assert [v.database for v in av.DEFAULT.of(av.SQL_PAUSE, context=av.TEXT)][0] == "MySQL"
    # A value written for after a number is not written after text.
    assert all(v.context != av.NUMBER for v in av.DEFAULT.of(av.SQL_PAUSE, context=av.TEXT))
    assert av.database_named("Microsoft SQL Server") == "SQL Server"
    assert av.database_named("an SQL database") == "" and av.database_named("SQLite") == "SQLite"


# ── the classes send what the set holds ──────────────────────────────────────

_ORACLE_ERROR = "ORA-01756: quoted string not properly terminated"


def _two_keys(handler):
    from dataclasses import replace

    client = _client(handler)
    client.ctx = replace(client.ctx, allow_destructive=True)
    return client


def test_an_oracle_error_makes_oracles_pause_the_first_one_tried() -> None:
    sent: list[str] = []

    def site(m, u, h):
        from urllib.parse import parse_qs, urlsplit

        value = parse_qs(urlsplit(u).query, keep_blank_values=True).get("id", [""])[0]
        sent.append(value)
        if "'\"(" in value:
            return 500, {"Content-Type": "text/html"}, f"<html>{_ORACLE_ERROR}</html>"
        return 200, {"Content-Type": "text/html"}, "<html>item</html>"

    client = _two_keys(site)
    point = attacks.Point("GET", f"{BASE}/item", (("id", "abc"),), "id")
    finding = attacks._sql_point(client, point)
    # The quote was seen; nothing was followed (the stand-in follows nothing).
    assert finding is not None and "Oracle" in finding.description
    pauses = [
        v for v in sent if "SLEEP" in v or "pg_sleep" in v or "WAITFOR" in v or "DBMS_PIPE" in v
    ]
    assert pauses and "DBMS_PIPE.RECEIVE_MESSAGE" in pauses[0]
    # Never more than the bound a plan was approved with.
    assert len(client.records) <= attacks.SQL_REQUESTS_PER_POINT


def test_a_run_given_its_own_values_sends_them_and_never_one_that_was_refused() -> None:
    sent: list[str] = []

    def site(m, u, h):
        from urllib.parse import parse_qs, urlsplit

        sent.append(parse_qs(urlsplit(u).query, keep_blank_values=True).get("q", [""])[0])
        return 200, {"Content-Type": "text/html"}, "<html>ok</html>"

    client = _two_keys(site)
    own = av.Value(av.COMMAND_PAUSE, "&timeout /t {d} /nobreak&", system="windows")
    bad = av.Value(av.COMMAND_PAUSE, ";sleep {d};reboot")
    attacks.state_of(client).values = av.AttackValues([own, bad])
    point = attacks.Point("GET", f"{BASE}/run", (("q", "x"),), "q")
    attacks._command_point(client, point)
    assert not any("reboot" in v for v in sent)
    assert len(client.records) <= attacks.COMMAND_REQUESTS_PER_POINT
    assert attacks.COMMAND_REQUESTS_PER_POINT == 1 + 8 + 1 + 6 + 2
