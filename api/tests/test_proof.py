"""Proof of impact: one harmless fact read where a weakness is proven, and
only where a project allows it (app/scanning/proof.py)."""

from __future__ import annotations

import re
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import pytest

from app.enums import ProjectStatus, ScanIntensity, ScanProfile
from app.rbac import Role
from app.scanning import attacks, proof
from app.scanning.planner import build_plan

from .test_scan_checks import HOST, _client

BASE = f"https://{HOST}"
VERSION = "8.0.36-0ubuntu0.22.04.1"


def _mysql(predicate: str, version: str = VERSION) -> bool:
    """What a MySQL would say of the predicates the proof asks. Another
    database's functions are an error: a page that is not the page."""
    predicate = predicate.strip()
    if m := re.fullmatch(r"(\d+)=(\d+)", predicate):
        return m.group(1) == m.group(2)
    if m := re.fullmatch(r"CHAR_LENGTH\(@@version\)>(\d+)", predicate):
        return len(version) > int(m.group(1))
    if m := re.fullmatch(r"ASCII\(SUBSTRING\(@@version,(\d+),1\)\)([>=])(\d+)", predicate):
        code, n = ord(version[int(m.group(1)) - 1]), int(m.group(3))
        return code > n if m.group(2) == ">" else code == n
    return False


# ── reading the one value ────────────────────────────────────────────────────


def test_the_version_is_read_a_character_at_a_time_and_nothing_else_is_asked() -> None:
    asked: list[str] = []

    def ask(predicate: str) -> bool:
        asked.append(predicate)
        return _mysql(predicate)

    read = proof.sql_version(ask, "MySQL")
    assert read is not None
    assert (read.database, read.value, read.whole) == ("MySQL", VERSION, True)
    assert read.says() == f"MySQL says its version is {VERSION!r}"
    assert read.requests == len(asked) <= proof.REQUESTS
    # Every question is about the version, its length or a number: no table,
    # no other value.
    allowed = re.compile(
        r"1=[12]|CHAR_LENGTH\(@@version\)>\d+|ASCII\(SUBSTRING\(@@version,\d+,1\)\)[>=]\d+"
    )
    assert all(allowed.fullmatch(p) for p in asked), [p for p in asked if not allowed.fullmatch(p)]


def test_a_long_version_is_read_to_a_bound_and_said_to_be_cut() -> None:
    long = "PostgreSQL 16.2 (Debian 16.2-1.pgdg120+2) on x86_64-pc-linux-gnu, compiled by gcc"

    def postgres(predicate: str) -> bool:
        if m := re.fullmatch(r"(\d+)=(\d+)", predicate):
            return m.group(1) == m.group(2)
        if m := re.fullmatch(r"LENGTH\(version\(\)\)>(\d+)", predicate):
            return len(long) > int(m.group(1))
        if m := re.fullmatch(r"ASCII\(SUBSTRING\(version\(\),(\d+),1\)\)([>=])(\d+)", predicate):
            code, n = ord(long[int(m.group(1)) - 1]), int(m.group(3))
            return code > n if m.group(2) == ">" else code == n
        return False

    read = proof.sql_version(postgres)
    assert read is not None and read.database == "PostgreSQL"
    assert read.value == long[: proof.MAX_CHARS] and read.whole is False
    assert f"its first {proof.MAX_CHARS} characters" in read.says()


@pytest.mark.parametrize(
    "ask",
    [
        lambda p: True,  # true is not told from false: no oracle
        lambda p: None,  # the question cannot be put
        lambda p: p == "1=1",  # no database answers to its own functions
    ],
)
def test_a_condition_that_answers_no_questions_proves_nothing(ask) -> None:
    assert proof.sql_version(ask) is None


def test_an_answer_that_changes_when_asked_again_is_not_a_proof() -> None:
    seen: list[str] = []

    def fickle(predicate: str) -> bool:
        seen.append(predicate)
        if "=" in predicate and "SUBSTRING" in predicate:
            return False  # the last question: the first character once more
        return _mysql(predicate)

    assert proof.sql_version(fickle, "MySQL") is None


def test_how_a_question_is_put_through_a_condition() -> None:
    assert proof.question("' AND '{n}' LIKE '{n}")("1=1") == "' AND (1=1) AND '1' LIKE '1"
    assert proof.question(" AND {n}={n}")("X>1") == " AND (X>1) AND 1=1"
    assert proof.question("%' AND '{n}' LIKE '{n}")("P") == "%' AND (P) AND '1' LIKE '1"
    assert proof.question("no condition here") is None


# ── in a scan: only where the project allows it ──────────────────────────────


def _injectable(m, u, h):
    """A search whose query follows a condition written after the value."""
    q = parse_qs(urlsplit(u).query, keep_blank_values=True).get("q", [""])[0]
    page = "<html><ul><li>red shoes</li><li>blue shoes</li></ul><p>2 results</p></html>"
    nothing = "<html><ul></ul><p>No results</p></html>"
    if not q.startswith("shoes"):
        return 200, {"Content-Type": "text/html"}, nothing
    rest = q[len("shoes") :]
    if not rest:
        return 200, {"Content-Type": "text/html"}, page
    # ' AND (<predicate>) AND '1' LIKE '1   — or the class's own plain pairs.
    if m_ := re.fullmatch(r"' AND \((.+)\) AND '1' LIKE '1", rest):
        return 200, {"Content-Type": "text/html"}, page if _mysql(m_.group(1)) else nothing
    if m_ := re.fullmatch(r"' AND '(\d+)' LIKE '(\d+)", rest):
        same = m_.group(1) == m_.group(2)
        return 200, {"Content-Type": "text/html"}, page if same else nothing
    return 200, {"Content-Type": "text/html"}, nothing


def _attack(*, proof_allowed: bool):
    client = _client(_injectable)
    client.ctx = replace(client.ctx, allow_destructive=True)
    attacks.state_of(client).proof_allowed = proof_allowed
    point = attacks.Point("GET", f"{BASE}/search", (("q", "shoes"),), "q")
    return attacks._sql_point(client, point), client


def test_without_the_projects_switch_nothing_is_read() -> None:
    finding, client = _attack(proof_allowed=False)
    assert finding is not None and finding.title == "SQL injection in parameter 'q'"
    assert "Nothing was read from it." in finding.description
    assert "version" not in finding.description + finding.evidence
    assert not any("@@version" in r.url for r in client.records)
    assert attacks.state_of(client).proofs == []


def test_with_it_the_finding_carries_the_databases_version() -> None:
    finding, client = _attack(proof_allowed=True)
    assert finding is not None
    assert f"MySQL says its version is {VERSION!r}" in finding.description
    assert "Nothing else was read from the database." in finding.description
    assert f"Proof of impact: MySQL says its version is {VERSION!r}" in finding.evidence
    [read] = attacks.state_of(client).proofs
    assert read.value == VERSION and read.requests <= proof.REQUESTS


def test_a_run_reads_only_so_many_facts() -> None:
    client = _client(_injectable)
    client.ctx = replace(client.ctx, allow_destructive=True)
    attacks.state_of(client).proof_allowed = True
    for n in range(proof.MAX_PROOFS_PER_RUN + 2):
        point = attacks.Point("GET", f"{BASE}/search{n}", (("q", "shoes"),), "q")
        assert attacks._sql_point(client, point) is not None
    assert len(attacks.state_of(client).proofs) == proof.MAX_PROOFS_PER_RUN


# ── the switch, and what a plan says of it ───────────────────────────────────


def test_a_person_switches_proof_on_for_a_project_and_the_plan_says_what_it_reads(
    client, make_user, login, make_project, make_target, db, permit
) -> None:
    lead = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    project = target.project
    assert project.allow_proof is False and project.filters_in_scope is False
    project.allow_destructive = True
    db.commit()
    permit(project, "proof")  # the record allows it; the switch is still off

    before = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, target, destructive=True)
    assert not any("Proof of impact" in n for n in before.notes)

    r = lead.patch(f"/api/projects/{project.id}", json={"allow_proof": True})
    assert r.status_code == 200, r.text
    assert r.json()["allow_proof"] is True and r.json()["filters_in_scope"] is False
    db.refresh(project)
    after = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, target, destructive=True)
    note = next(n for n in after.notes if n.startswith("Proof of impact is on"))
    assert "no table is named and no row is read" in note
    assert after.estimated_requests - before.estimated_requests == (
        proof.MAX_PROOFS_PER_RUN * proof.REQUESTS
    )
    # A tester does not switch it on.
    tester = login(make_user(Role.TESTER, email="t2@example.test"))
    assert (
        tester.patch(f"/api/projects/{project.id}", json={"allow_proof": False}).status_code == 403
    )
    assert project.status in (ProjectStatus.ACTIVE, ProjectStatus.DRAFT)
