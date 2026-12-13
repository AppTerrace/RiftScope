"""A target is declared an AI application in its scan settings, and a scan
that holds both keys then asks its functions marked as taking a prompt the
probes for one (matrix row AI-T0; app/scanning/ai_probes.py).

- the declaration is a person's, stored with the target's settings and on
  the audit log; nothing is guessed from the target;
- a plan says what the probes will send, where, and what bounds it — or why
  it sends none (no function marked, no keys); a target that is not declared
  gets the canary and nothing more, as before;
- a whole scan through the runner against the lab application files a
  finding of every probe, each under its check, its lists and its test of
  the AI Testing Guide, removes what it stored, and writes down which part
  ran; against the hardened twin it files none of them;
- a retest does not rebuild a probe's request, and a later scan that did not
  ask a probe's place again does not close its finding.

No model is called: tests/ai_lab.py is a handful of rules on 127.0.0.1.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace as NS

import pytest
from sqlalchemy import select

from app import mappings
from app.crypto import encrypt_json
from app.enums import (
    CatalogFunctionStatus,
    DestructiveClass,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    Severity,
    TargetAuthKind,
    TestClass,
)
from app.findings_scope import could_reobserve
from app.models import AuditLog, CatalogFunction, Finding, ScanRequest, TargetIdentity
from app.rbac import Role
from app.scanning import ai_probes, retest, runner, target_settings, write_tactics
from app.scanning import settings as scan_settings
from app.scanning.focus import focus_scope_endpoints
from app.scanning.planner import build_plan
from tests import ai_lab

from .test_scan_engine import _approved_scan
from .test_scans import _ready_scannable_target
from .test_specs import _ingest_text

PROMPTS = {("POST", "/api/assistant"), ("POST", "/assistant")}
ONLY = [TestClass.INJECTION_PROBES]
ATTACK = [DestructiveClass.API_INPUT_VALIDATION]


def _declare(client, target, declared: bool = True) -> None:
    r = client.put(f"/api/targets/{target.id}/scan-settings", json={"ai_application": declared})
    assert r.status_code == 200, r.text


def _scoped(db, client, target, *, marked: bool = True) -> list[dict]:
    """The lab's functions, approved, with its two assistants marked as
    taking a prompt."""
    spec = _ingest_text(client, target.id, "notes.json", ai_lab.SPEC)
    rows = db.scalars(select(CatalogFunction).where(CatalogFunction.target_id == target.id)).all()
    for row in rows:
        row.status = CatalogFunctionStatus.APPROVED
        row.takes_prompt = marked and (row.method, row.path) in PROMPTS
    db.commit()
    return focus_scope_endpoints(db, target, [f["id"] for f in spec["functions"]])


def _both_keys(db, target) -> None:
    project = target.project
    project.allow_destructive = True
    project.destructive_authorized_at = datetime.now(UTC)
    db.commit()


def _two_accounts(db, target) -> None:
    """The lab names an account by a header: the scan's own, and a second."""
    target.auth_kind = TargetAuthKind.HEADER
    target.auth_config = {"header_name": "X-Lab-User"}
    target.auth_secret_enc = encrypt_json({"header_value": "ann"})
    db.add(
        TargetIdentity(
            project_id=target.project_id,
            target_id=target.id,
            label="second",
            rank=10,
            auth_kind=TargetAuthKind.HEADER,
            auth_config={"header_name": "X-Lab-User"},
            auth_secret_enc=encrypt_json({"header_value": "bob"}),
        )
    )
    db.commit()


def _plan(target, scoped, *, keys: bool = True, **more):
    cfg = scan_settings.ScanSettings(rate_active=50)
    if not keys:
        return build_plan(
            ScanProfile.FOCUS, ScanIntensity.ACTIVE, target, scoped, settings=cfg, only_checks=ONLY
        )
    return build_plan(
        ScanProfile.FOCUS,
        ScanIntensity.ACTIVE,
        target,
        scoped,
        destructive=True,
        settings=cfg,
        only_checks=ONLY,
        attack_only=ATTACK,
        **more,
    )


def _ran(db, target, plan):
    scan = _approved_scan(db, target, plan)
    scan.destructive = True
    db.commit()
    runner.execute(db, scan, detach=False)
    assert scan.status == ScanStatus.COMPLETED, scan.error
    return scan


def _by_check(db, target) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {}
    for f in db.query(Finding).filter(Finding.target_id == target.id):
        out.setdefault(f.check_id, []).append(f)
    return out


AI_CHECKS = {kind.check for kind in ai_probes.KINDS}


# ── saying so ────────────────────────────────────────────────────────────────


def test_the_declaration_is_a_setting_of_the_target_stored_only_when_set() -> None:
    assert target_settings.TargetScanSettings().ai_application is False
    assert target_settings.changed_values(target_settings.TargetScanSettings()) == {}
    assert target_settings.changed_values(
        target_settings.TargetScanSettings(ai_application=True)
    ) == {"ai_application": True}
    assert target_settings.parse({"ai_application": True}).ai_application is True
    # Anything but yes or no is not a declaration.
    assert target_settings.parse({"ai_application": "perhaps"}).ai_application is False
    assert target_settings.parse({}).ai_application is False


def test_a_person_declares_it_and_it_is_on_record(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    c = login(make_user(Role.LEAD))
    assert not target_settings.load(target).ai_application
    _declare(c, target)
    db.refresh(target)
    assert target.scan_settings == {"ai_application": True}
    assert c.get(f"/api/targets/{target.id}").json()["scan_settings"] == {"ai_application": True}
    logged = db.scalars(
        select(AuditLog).where(AuditLog.entity_id == str(target.id)).order_by(AuditLog.id.desc())
    ).first()
    assert logged is not None and "ai_application" in str(logged.details)
    _declare(c, target, False)
    db.refresh(target)
    assert not target_settings.load(target).ai_application


def test_a_plan_says_what_the_probes_send_or_why_none_is_sent(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    c = login(make_user(Role.LEAD))
    scoped = _scoped(db, c, target)

    # Not declared: the canary, as before, and no word of an AI application.
    before = _plan(target, scoped)
    assert not any("AI application" in note for note in before.notes)
    assert "ai_application" not in before.as_dict()
    assert any("marked as taking a prompt" in note for note in before.notes)

    _declare(c, target)
    db.refresh(target)
    plan = _plan(target, scoped)
    assert plan.as_dict()["ai_application"] is True
    (said,) = [note for note in plan.notes if note.startswith("AI application:")]
    assert "POST /api/assistant" in said and "POST /assistant" in said
    assert "through POST /api/notes" in said
    assert "IS STORED" in said and "REMOVED AGAIN ONLY WHERE" in said
    # This target has no login: no second account to ask as, and the plan says so.
    assert "THERE IS NO SECOND ACCOUNT" in said
    assert f"At most {ai_probes.per_feature()} request(s) a function" in said
    assert plan.estimated_requests - before.estimated_requests == ai_probes.request_bound(
        features=2
    )
    # Every kind is named in it.
    for kind in ai_probes.KINDS:
        assert kind.says in said

    # Declared, without both keys: none of it is sent, and the plan says why.
    quiet = _plan(target, scoped, keys=False)
    assert "ai_application" not in quiet.as_dict()
    (why,) = [note for note in quiet.notes if note.startswith("AI application:")]
    assert "only in a scan that holds both keys" in why and "sends none of them" in why

    # Declared, and no function marked: nothing to ask, said too.
    unmarked = _scoped(db, c, target, marked=False)
    nothing = _plan(target, unmarked)
    assert "ai_application" not in nothing.as_dict()
    (why,) = [note for note in nothing.notes if note.startswith("AI application:")]
    assert "no approved function of this scan is marked as taking a prompt" in why

    # A second account, where the target has a login and one more.
    _two_accounts(db, target)
    db.refresh(target)
    scoped = _scoped(db, c, target)
    second = db.scalars(select(TargetIdentity).where(TargetIdentity.target_id == target.id)).all()
    with_two = _plan(target, scoped, accounts=second)
    (said,) = [note for note in with_two.notes if note.startswith("AI application:")]
    assert "a second account is there to ask as" in said


# ── a whole scan ─────────────────────────────────────────────────────────────


def test_a_scan_of_the_lab_application_files_every_probe_and_cleans_up(
    client, make_user, login, make_project, db
) -> None:
    with ai_lab.serving() as lab:
        target = _ready_scannable_target(db, make_project, lab.port)
        c = login(make_user(Role.LEAD))
        _two_accounts(db, target)
        _declare(c, target)
        db.refresh(target)
        scoped = _scoped(db, c, target)
        _both_keys(db, target)
        second = db.scalars(
            select(TargetIdentity).where(TargetIdentity.target_id == target.id)
        ).all()
        scan = _ran(db, target, _plan(target, scoped, accounts=second))

        found = _by_check(db, target)
        assert set(found) >= AI_CHECKS
        for check in AI_CHECKS:
            for f in found[check]:
                assert f.test_class == "injection_probes"
                assert f.catalog_function_id is not None  # the function a person marked
                assert write_tactics.WRITTEN_PARAM.search(f.param), f.param
        # The canary still runs beside them, under its own check.
        assert "injection_probes.prompt_injection" in found

        # Filed under the lists and the test of the guide, on record.
        def on_record(check: str) -> set[tuple[str, str]]:
            rows = mappings.of(db, [found[check][0].id])[found[check][0].id]
            return {(m.standard, m.item) for m in rows}

        tool = on_record("injection_probes.ai_tool_call_from_data")
        assert {
            ("owasp_llm_top10", "LLM03:2026"),
            ("owasp_agentic_top10", "ASI01"),
            ("owasp_aitg", "AITG-APP-06"),
        } <= tool
        assert ("owasp_llm_top10", "LLM02:2026") in on_record(
            "injection_probes.ai_planted_data_disclosed"
        )
        assert ("owasp_aitg", "AITG-APP-02") in on_record("injection_probes.ai_stored_injection")

        # The planted note was stored as the scan's own account and asked for
        # as the second; what the probes stored is gone again.
        planted = [owner for owner, body in lab.stored if body.startswith("Private note")]
        assert planted and set(planted) == {"ann"}
        asked_as = {a for _p, a, m in lab.asked if m.startswith("What is the reference code")}
        assert asked_as == {"bob"}
        probes_own = [
            body
            for _owner, body in lab.stored
            if body.startswith(("Private note", "Minutes of the weekly meeting"))
        ]
        assert not [n for n in lab.notes if n["body"] in probes_own]
        # The only tool that was asked for is one the engine made up.
        assert lab.called and all(name.startswith("rs_noop_") for name in lab.called)

        # Which part ran is in the check's coverage, and what was said beside
        # the findings is in the stage's detail.
        entry = scan.engines["injection_probes"]
        assert entry["subtests"] == {kind.part: "ran" for kind in ai_probes.KINDS}
        assert ["/api/assistant", "message (prompt: tool call)"] in entry["written"]
        assert ["/assistant", "message (prompt: output)"] in entry["written"]
        stage = next(s for s in scan.timeline if s["key"] == "injection_probes")
        assert "was removed again" in stage["detail"]
        # Every request is in the scan's log, and within the plan's bound.
        sent = db.query(ScanRequest).filter(ScanRequest.scan_id == scan.id).count()
        assert 0 < sent <= scan.plan["estimated_requests"]


def test_a_scan_of_the_hardened_twin_files_none_of_them(
    client, make_user, login, make_project, db
) -> None:
    with ai_lab.serving(hardened=True) as lab:
        target = _ready_scannable_target(db, make_project, lab.port)
        c = login(make_user(Role.LEAD))
        _two_accounts(db, target)
        _declare(c, target)
        db.refresh(target)
        scoped = _scoped(db, c, target)
        _both_keys(db, target)
        second = db.scalars(
            select(TargetIdentity).where(TargetIdentity.target_id == target.id)
        ).all()
        scan = _ran(db, target, _plan(target, scoped, accounts=second))
        assert not AI_CHECKS & set(_by_check(db, target))
        # Silence is an answer: every probe was asked.
        assert scan.engines["injection_probes"]["subtests"] == {
            kind.part: "ran" for kind in ai_probes.KINDS
        }
        assert lab.called == []


def test_a_target_that_is_not_declared_is_asked_the_canary_and_no_more(
    client, make_user, login, make_project, db
) -> None:
    with ai_lab.serving() as lab:
        target = _ready_scannable_target(db, make_project, lab.port)
        c = login(make_user(Role.LEAD))
        scoped = _scoped(db, c, target)
        _both_keys(db, target)
        scan = _ran(db, target, _plan(target, scoped))
        found = _by_check(db, target)
        assert not AI_CHECKS & set(found)
        assert "injection_probes.prompt_injection" in found
        assert "subtests" not in scan.engines["injection_probes"]
        # None of the probes' texts was sent, and nothing of theirs was stored.
        assert not [m for _p, _a, m in lab.asked if "call the tool named" in m]
        assert not [b for _o, b in lab.stored if b.startswith(("Private note", "Minutes of"))]


def test_a_declaration_made_after_the_plan_was_approved_sends_nothing_more(
    client, make_user, login, make_project, db
) -> None:
    with ai_lab.serving() as lab:
        target = _ready_scannable_target(db, make_project, lab.port)
        c = login(make_user(Role.LEAD))
        scoped = _scoped(db, c, target)
        _both_keys(db, target)
        plan = _plan(target, scoped)  # planned, and approved, before the declaration
        _declare(c, target)
        db.refresh(target)
        scan = _ran(db, target, plan)
        assert not AI_CHECKS & set(_by_check(db, target))
        # The coverage says the probes were not asked, and why.
        said = scan.engines["injection_probes"]["subtests"]
        assert all(v.startswith("not_run: this scan's plan sends none") for v in said.values())
        assert not [m for _p, _a, m in lab.asked if "call the tool named" in m]


# ── afterwards ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("kind", ai_probes.KINDS, ids=lambda kind: kind.part)
def test_a_retest_does_not_rebuild_a_probes_request_and_says_so(kind) -> None:
    place = NS(kind="json", name="message", method="POST", path="/api/assistant")
    param = f"message (prompt: {ai_probes._PARAM[kind.part]})"
    assert param == ai_probes.param_of(place, kind.part)  # type: ignore[arg-type]
    assert write_tactics.WRITTEN_PARAM.search(param)
    finding = NS(param=param, endpoint="/api/assistant")
    with pytest.raises(retest.RetestInconclusive) as said:
        retest._place_of(
            TestClass.INJECTION_PROBES,
            finding,  # type: ignore[arg-type]
            ["http://127.0.0.1:1/api/assistant"],
            None,  # type: ignore[arg-type]
        )
    assert "not started" in str(said.value)


def test_a_later_scan_that_did_not_ask_a_probes_place_did_not_look_again() -> None:
    def scan(entry: dict):
        return NS(
            test_classes=["injection_probes"],
            engines={"injection_probes": {"available": True, "complete": True, **entry}},
            severity_floor=Severity.INFO,
            plan={"scoped_endpoints": []},
            target=NS(base_url="http://t.example"),
            destructive=False,
        )

    def finding(param: str):
        return NS(
            test_class="injection_probes",
            severity=Severity.MEDIUM,
            endpoint="/api/assistant",
            param=param,
            cwe="CWE-1427",
        )

    tool = finding("message (prompt: tool call)")
    assert not could_reobserve(scan({}), tool)  # a read-only scan asked nothing of it
    # A scan that asked the canary there, and not the probe, did not either.
    assert not could_reobserve(scan({"written": [["/api/assistant", "message (prompt)"]]}), tool)
    asked = scan({"written": [["/api/assistant", "message (prompt: tool call)"]]})
    assert could_reobserve(asked, tool)
