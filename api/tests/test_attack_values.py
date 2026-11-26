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
    from app.scanning import filters

    # The page, the echoes and the repeat, the waits and their two checks —
    # and, where a filter is in scope, its control and spellings.
    assert attacks.COMMAND_REQUESTS_PER_POINT == 1 + 8 + 1 + 6 + 2 + filters.REQUESTS_PER_PLACE


# ── an administrator's own, a vendor's, and what a plan was approved with ────

URL = "/api/system/attack-values"
_OWN = {
    "tactic": "sql.pause",
    "text": "') AND SLEEP({d}) AND ('a' LIKE 'a",
    "database": "MySQL",
    "context": "text",
}


def test_an_administrator_adds_a_value_and_a_run_then_uses_it(make_user, login, db) -> None:
    from app.models import AuditLog
    from app.rbac import Role

    admin = login(make_user(Role.ADMIN))
    before = admin.get(URL).json()
    assert before["digest"] == av.DEFAULT.digest() and before["refused"] == []
    assert {v["source"] for v in before["values"]} == {"built-in"}
    assert before["per_place"]["sql.pause"] == attacks.MAX_SQL_PAUSES_PER_POINT

    r = admin.post(URL, json=_OWN)
    assert r.status_code == 201, r.text
    added = r.json()
    assert added["source"] == "custom" and added["id"]
    held = av.load(db)
    assert ("sql.pause", _OWN["text"]) in {v.key for v in held} and held.digest() != before[
        "digest"
    ]
    assert db.query(AuditLog).filter(AuditLog.action == "attack_value.add").count() == 1
    # The same value twice is refused; so is a built-in one.
    assert admin.post(URL, json=_OWN).status_code == 409
    assert (
        admin.post(URL, json={"tactic": "command.pause", "text": ";sleep {d};"}).status_code == 409
    )

    # Switched off it is kept, listed as off, and not sent.
    assert admin.patch(f"{URL}/{added['id']}", json={"enabled": False}).json()["enabled"] is False
    assert av.load(db).digest() == av.DEFAULT.digest()
    listed = {v["text"]: v for v in admin.get(URL).json()["values"]}
    assert listed[_OWN["text"]]["enabled"] is False
    assert admin.delete(f"{URL}/{added['id']}").status_code == 204
    assert _OWN["text"] not in {v["text"] for v in admin.get(URL).json()["values"]}


@pytest.mark.parametrize("case", CASES["refused"][:12], ids=lambda c: c["why"])
def test_a_value_that_breaks_the_promise_is_not_saved(case, make_user, login, db) -> None:
    from app.models import ScanAttackValue
    from app.rbac import Role

    admin = login(make_user(Role.ADMIN))
    body = {k: v for k, v in case.items() if k != "why"}
    r = admin.post(URL, json=body)
    assert r.status_code == 422 and len(r.json()["detail"]) > 20, r.text
    assert db.query(ScanAttackValue).count() == 0


def test_only_who_manages_the_system_adds_one(make_user, login) -> None:
    from app.rbac import Role

    lead = login(make_user(Role.LEAD))
    assert lead.post(URL, json=_OWN).status_code == 403


def test_a_row_the_lint_no_longer_passes_is_not_sent_and_is_said(make_user, login, db) -> None:
    """A value saved before a rule was tightened: read again through the
    lint every time, it stays in the table and out of the run."""
    from app.models import ScanAttackValue
    from app.rbac import Role

    admin_user = make_user(Role.ADMIN)
    db.add(
        ScanAttackValue(tactic="command.pause", text=";sleep {d};reboot", created_by=admin_user.id)
    )
    db.commit()
    held = av.load(db)
    assert not any("reboot" in v.text for v in held)
    out = login(admin_user).get(URL).json()
    assert [r["text"] for r in out["refused"]] == [";sleep {d};reboot"]
    assert "No other command" in out["refused"][0]["reasons"][0]


_SET = """apiVersion: defs.riftscope/v1
kind: AttackValueSet
metadata:
  id: probe-lists/attack-values
spec:
  values:
%s
"""


def test_a_definition_package_carries_values_held_to_the_same_lint(tmp_path) -> None:
    from app.offline import defs

    (tmp_path / "values.yaml").write_text(
        _SET
        % (
            "    - tactic: sql.pause\n"
            "      text: \"') AND SLEEP({d}) AND ('a' LIKE 'a\"\n"
            "      database: MySQL\n"
            "    - tactic: command.pause\n"
            "      text: '&timeout /t {d} /nobreak&'\n"
            "      system: windows\n"
            "    - tactic: command.pause\n"
            "      text: ';sleep {d};'\n"
            "      enabled: false\n"
        )
    )
    parsed = defs.parse_dir("probe-lists", str(tmp_path))
    assert [(v.tactic, v.source) for v in parsed.attack_values] == [
        ("sql.pause", "vendor"),
        ("command.pause", "vendor"),
    ]
    assert parsed.kinds == {"AttackValueSet": 1}

    (tmp_path / "values.yaml").write_text(
        _SET % "    - tactic: command.print\n      text: ';echo $(({a}*{b}));curl http://x.test/'\n"
    )
    with pytest.raises(defs.DefinitionError, match=r"values\[0\].*No other command"):
        defs.parse_dir("probe-lists", str(tmp_path))


def test_a_plan_is_stale_once_the_values_it_was_approved_with_changed(
    make_user, login, make_target, db
) -> None:
    from app.enums import DestructiveClass, TestClass
    from app.rbac import Role
    from app.scanning import plan_basis

    target = make_target(ready=True)
    sends = [DestructiveClass.ACTIVE_SQL_INJECTION.value, TestClass.SECURITY_HEADERS.value]
    reads = [TestClass.SECURITY_HEADERS.value]
    planned = plan_basis.fingerprint(db, target, sends)
    planned_reading = plan_basis.fingerprint(db, target, reads)
    # The built-in set is not named: a plan made before values could be added
    # keeps the fingerprint it was given.
    assert "attack_values" not in planned

    assert login(make_user(Role.ADMIN)).post(URL, json=_OWN).status_code == 201
    now = plan_basis.fingerprint(db, target, sends)
    assert plan_basis.changed_parts(planned, now) == ["attack_values"]
    assert "the values the attack classes send" in plan_basis.describe(["attack_values"])
    # A plan that sends none of them is as it was.
    assert (
        plan_basis.changed_parts(planned_reading, plan_basis.fingerprint(db, target, reads)) == []
    )
    plan = {"test_classes": reads, "destructive_classes": [sends[0]]}
    assert sends[0] in plan_basis.classes_of(plan)
