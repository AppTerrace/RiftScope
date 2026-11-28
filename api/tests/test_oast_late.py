"""Callbacks that arrive after their run has ended (app/oast/late.py): filed
once with the place the probe went to, raised where a lead is already there,
and filed nowhere for a token nobody knows, a target that is gone, or a run
that already said it."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select, text

from app import sweeps
from app.config import get_settings
from app.db import get_sessionmaker
from app.enums import (
    Confidence,
    FindingStatus,
    ProjectStatus,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    Severity,
)
from app.models import AuditLog, Finding, OobHit, OobProbe, Scan, Target
from app.oast import late, store, tokens
from app.oast import session as oob_session
from app.rbac import Role

ZONE = "oast.example.test"
NOTHING = {"filed": 0, "raised": 0, "unknown": 0, "held": 0}


def _scan(db, target: Target, status: ScanStatus = ScanStatus.COMPLETED) -> Scan:
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=target.created_by,
        status=status,
        profile=ScanProfile.FULL,
        intensity=ScanIntensity.ACTIVE,
        plan={"test_classes": ["out_of_band"]},
    )
    db.add(scan)
    db.commit()
    return scan


def _planted(db, target, scan, *, owner="", endpoint="/api/preview", param="url", ago=10) -> str:
    """A probe a run sent ``ago`` minutes back, as the run writes it down."""
    token = tokens.mint()
    store.remember(
        db,
        token,
        target_id=target.id,
        scan_id=scan.id if scan is not None else None,
        owner=owner,
        endpoint=endpoint,
        param=param,
        sent=f"{param}=http://callback.test:8787/c/{token}",
        sent_at=datetime.now(UTC) - timedelta(minutes=ago),
    )
    return token


def _fetched(db, token: str, remote: str = "203.0.113.9") -> None:
    assert store.record(db, token, remote, "GET", f"/c/{token}", "python-requests/2.32")


def _looked_up(db, token: str) -> None:
    assert store.record(db, token, "198.51.100.53", "DNS", f"A {token}.{ZONE}", "", store.DNS)


def _findings(db, target) -> list[Finding]:
    db.expire_all()
    return list(db.scalars(select(Finding).where(Finding.target_id == target.id)))


def _target(db, make_user, make_target) -> Target:
    make_user(Role.ADMIN)
    return make_target(ready=True)


# ── Filed, once ──────────────────────────────────────────────────────────────


def test_a_callback_after_the_run_is_filed_with_the_place_it_belongs_to(
    db, make_user, make_target
) -> None:
    target = _target(db, make_user, make_target)
    scan = _scan(db, target)
    token = _planted(db, target, scan)
    assert late.sweep(db) == NOTHING and _findings(db, target) == []  # nothing came yet

    _fetched(db, token)
    assert late.sweep(db) == {**NOTHING, "filed": 1}
    (finding,) = _findings(db, target)
    assert (finding.endpoint, finding.param, finding.cwe) == ("/api/preview", "url", "CWE-918")
    assert finding.test_class == "out_of_band" and finding.severity == Severity.HIGH
    assert finding.status == FindingStatus.OPEN and finding.project_id == target.project_id
    # It belongs to the scan that sent the probe.
    assert finding.first_scan_id == scan.id and finding.last_scan_id == scan.id
    # The evidence says that it came late, when, and from what address.
    assert "came after the run that sent the probe had ended" in finding.evidence
    assert "203.0.113.9" in finding.evidence and "minutes later" in finding.evidence
    assert f"{datetime.now(UTC):%Y-%m-%d}" in finding.evidence
    # Not from an address the run saw the target answer from: not the surest.
    assert finding.confidence == Confidence.MEDIUM
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "finding.late_callback"))
    assert entry is not None and entry.details["kind"] == "http"
    assert entry.details["scan_id"] == str(scan.id) and entry.details["new"] is True


def test_a_callback_that_arrives_twice_is_one_finding(db, make_user, make_target) -> None:
    target = _target(db, make_user, make_target)
    token = _planted(db, target, _scan(db, target))
    _fetched(db, token)
    assert late.sweep(db)["filed"] == 1
    # The pass again, with nothing new: nothing.
    assert late.sweep(db) == NOTHING
    # The same address fetched again, and again.
    _fetched(db, token)
    _fetched(db, token, remote="203.0.113.10")
    assert late.sweep(db) == NOTHING
    (finding,) = _findings(db, target)
    assert finding.times_seen == 1
    assert db.scalar(select(text("count(*)")).select_from(OobHit).where(~OobHit.checked)) == 0
    # A second probe at the same place is the same weakness: seen again, not filed again.
    again = _planted(db, target, _scan(db, target))
    _fetched(db, again)
    assert late.sweep(db) == NOTHING
    (finding,) = _findings(db, target)
    assert finding.times_seen == 2


def test_a_callback_from_the_target_s_own_address_is_as_sure_as_in_a_run(
    db, make_user, make_target
) -> None:
    target = _target(db, make_user, make_target)
    token = _planted(db, target, _scan(db, target))
    store.mark_filed(db, [token], "", ["93.184.216.34"])  # what the run saw the target answer from
    _fetched(db, token, remote="93.184.216.34")
    late.sweep(db)
    (finding,) = _findings(db, target)
    assert finding.confidence == Confidence.HIGH
    assert "the target's own address" in finding.description


# ── Filed nowhere ────────────────────────────────────────────────────────────


def test_a_callback_for_a_token_nobody_knows_is_counted_and_files_nothing(
    db, make_user, make_target
) -> None:
    target = _target(db, make_user, make_target)
    _fetched(db, tokens.mint())
    _fetched(db, tokens.mint())
    assert late.sweep(db) == {**NOTHING, "unknown": 2}
    assert late.sweep(db) == NOTHING  # counted once
    assert db.scalar(select(text("count(*)")).select_from(Finding)) == 0

    # A token whose record has aged out with the callbacks of its time.
    old = _planted(db, target, _scan(db, target), ago=60 * 24 * (store.KEEP_DAYS + 1))
    store.purge(db)
    assert db.get(OobProbe, old) is None
    _fetched(db, old)
    assert late.sweep(db) == {**NOTHING, "unknown": 1}
    assert _findings(db, target) == []


def test_nothing_is_filed_for_a_target_that_was_deleted(
    client, db, make_user, login, make_target
) -> None:
    admin = make_user(Role.ADMIN)
    target = make_target(ready=True)
    token = _planted(db, target, _scan(db, target))
    target_id = target.id
    db.expire_all()
    login(admin)
    assert client.delete(f"/api/targets/{target_id}").status_code == 204
    # What its tokens were for went with it.
    assert db.get(OobProbe, token) is None
    _fetched(db, token)
    assert late.sweep(db) == {**NOTHING, "unknown": 1}
    assert db.scalar(select(text("count(*)")).select_from(Finding)) == 0


def test_nothing_is_filed_into_a_closed_project(db, make_user, make_target) -> None:
    target = _target(db, make_user, make_target)
    token = _planted(db, target, _scan(db, target))
    target.project.status = ProjectStatus.CLOSED
    db.commit()
    _fetched(db, token)
    assert late.sweep(db) == {**NOTHING, "held": 1}
    assert _findings(db, target) == [] and late.sweep(db) == NOTHING


def test_a_callback_of_a_run_that_is_still_going_is_left_for_the_run(
    db, make_user, make_target
) -> None:
    target = _target(db, make_user, make_target)
    scan = _scan(db, target, ScanStatus.RUNNING)
    token = _planted(db, target, scan, ago=1)
    _fetched(db, token)
    assert late.sweep(db) == NOTHING and _findings(db, target) == []
    # The run ends without having asked again: now it is the pass's.
    scan.status = ScanStatus.COMPLETED
    db.commit()
    assert late.sweep(db) == {**NOTHING, "filed": 1}


def test_what_the_run_reported_itself_is_not_filed_again(db, make_user, make_target) -> None:
    target = _target(db, make_user, make_target)
    token = _planted(db, target, _scan(db, target))
    _fetched(db, token)
    store.mark_filed(db, [token], store.HTTP, [])  # the run heard it and said so
    assert late.sweep(db) == NOTHING and _findings(db, target) == []


def test_a_retest_s_probe_is_the_pass_s_only_once_the_retest_has_had_its_time(
    db, make_user, make_target
) -> None:
    target = _target(db, make_user, make_target)
    fresh = _planted(db, target, None, ago=1)  # no scan: a retest planted it
    _fetched(db, fresh)
    assert late.sweep(db) == NOTHING
    db.execute(text("UPDATE oob_probes SET sent_at = now() - interval '10 minutes'"))
    db.commit()
    assert late.sweep(db) == {**NOTHING, "filed": 1}
    (finding,) = _findings(db, target)
    assert finding.first_scan_id is None


# ── A lookup, and the request that follows it ────────────────────────────────


def test_a_late_lookup_is_a_lead_and_the_request_after_it_raises_the_same_finding(
    db, make_user, make_target
) -> None:
    from app import triage

    target = _target(db, make_user, make_target)
    token = _planted(db, target, _scan(db, target))
    _looked_up(db, token)
    assert late.sweep(db) == {**NOTHING, "filed": 1}
    (lead,) = _findings(db, target)
    assert lead.confidence == Confidence.LOW and lead.severity == Severity.MEDIUM
    assert triage.is_lead(lead.status, lead.confidence) is True
    assert "looked up" in lead.title and "DNS responder was asked for A " in lead.evidence
    assert "came after the run" in lead.evidence
    lead_id = lead.id
    # More lookups say nothing more.
    _looked_up(db, token)
    assert late.sweep(db) == NOTHING

    _fetched(db, token)
    assert late.sweep(db) == {**NOTHING, "raised": 1}
    (finding,) = _findings(db, target)
    assert finding.id == lead_id  # the lead, raised: not a second finding beside it
    assert finding.severity == Severity.HIGH and finding.confidence == Confidence.MEDIUM
    assert "fetches the address" in finding.title
    assert (
        triage.is_lead(finding.status, finding.confidence) is True
    )  # until from the target, or confirmed
    assert "looked up by DNS as well" in finding.evidence


def test_a_lookup_after_the_request_was_reported_adds_nothing(db, make_user, make_target) -> None:
    target = _target(db, make_user, make_target)
    token = _planted(db, target, _scan(db, target))
    _fetched(db, token)
    assert late.sweep(db)["filed"] == 1
    _looked_up(db, token)
    assert late.sweep(db) == NOTHING
    (finding,) = _findings(db, target)
    assert finding.severity == Severity.HIGH and finding.times_seen == 1


# ── In whose words ───────────────────────────────────────────────────────────


def test_each_test_s_late_callback_is_filed_in_its_own_words(db, make_user, make_target) -> None:
    target = _target(db, make_user, make_target)
    scan = _scan(db, target)
    form = _planted(db, target, scan, owner="input tests", endpoint="/profile", param="website")
    mutation = _planted(
        db, target, scan, owner="graphql_mutations", endpoint="/graphql",
        param="mutation:importFeed.url",
    )  # fmt: skip
    model = _planted(db, target, scan, owner="model_requests", endpoint="/hook", param="target")
    store.mark_filed(db, [model], "", ["93.184.216.34"])
    _fetched(db, form)
    _fetched(db, mutation)
    _fetched(db, model, remote="93.184.216.34")
    assert late.sweep(db) == {**NOTHING, "filed": 3}
    by_param = {f.param: f for f in _findings(db, target)}
    assert by_param["website"].test_class == "input_validation"
    assert by_param["mutation:importFeed.url"].test_class == "graphql"
    assert "Mutation 'importFeed' fetches the address" in by_param["mutation:importFeed.url"].title
    assert "came after the run" in by_param["mutation:importFeed.url"].evidence
    # An address a model's request carried is never filed above a lead here,
    # even from the target's own address.
    written = by_param["target"]
    assert written.test_class == "model_requests" and written.confidence == Confidence.MEDIUM
    assert "written by a model" in written.description


def test_a_false_positive_rule_is_respected(db, make_user, make_target) -> None:
    from app import suppressions

    admin = make_user(Role.ADMIN)
    target = make_target(ready=True)
    first = _planted(db, target, _scan(db, target))
    _looked_up(db, first)
    late.sweep(db)
    (lead,) = _findings(db, target)
    suppressions.create_rule(db, lead, admin, reason="the mail filter resolves every name")
    db.commit()

    other = Target(
        project_id=target.project_id,
        type="web_app",
        label="Second",
        base_url="https://second.example.test",
        hostname="second.example.test",
        verification_token="x",
        created_by=admin.id,
    )
    db.add(other)
    db.commit()
    token = _planted(db, other, _scan(db, other))
    _looked_up(db, token)
    assert late.sweep(db) == {**NOTHING, "filed": 1}
    (marked,) = _findings(db, other)
    # Filed, and marked by the rule as a run's own finding would be.
    assert marked.status == FindingStatus.FALSE_POSITIVE


# ── What is written down, and by whom ────────────────────────────────────────


def test_a_run_writes_down_what_each_token_is_for_masked_and_what_it_reported(
    db, make_user, make_target, monkeypatch
) -> None:
    monkeypatch.setattr(get_settings(), "oast_public_url", "http://callback.test:8787")
    target = _target(db, make_user, make_target)
    scan = _scan(db, target, ScanStatus.RUNNING)
    session = oob_session.from_database(
        get_sessionmaker(),
        grace=0.0,
        target_id=target.id,
        scan_id=scan.id,
        mask=lambda value: value.replace("s3ss10n", "[masked]"),
    )
    assert session is not None
    planted = session.plant(
        "/account/s3ss10n/avatar",
        "url",
        "url={url} with password=hunter2hunter2",
        owner="input tests",
    )
    row = db.get(OobProbe, planted.token)
    assert (row.target_id, row.scan_id, row.owner) == (target.id, scan.id, "input tests")
    assert row.param == "url" and row.filed == ""
    # No secret in what is kept: the run's own mask, and the patterns of stored evidence.
    assert row.endpoint == "/account/[masked]/avatar"
    assert "hunter2" not in row.sent and planted.token in row.sent
    assert abs((row.sent_at - datetime.now(UTC)).total_seconds()) < 60

    # The run hears the callback itself and says so: nothing is left for the pass.
    _fetched(db, planted.token)
    heard = session.heard("input tests", settled=True, target_ips={"93.184.216.34"})
    assert [p.token for p, _hits in heard] == [planted.token]
    db.expire_all()
    row = db.get(OobProbe, planted.token)
    assert row.filed == "http" and row.target_ips == ["93.184.216.34"]
    scan.status = ScanStatus.COMPLETED
    db.commit()
    assert late.sweep(db) == NOTHING and _findings(db, target) == []


def test_a_session_without_a_target_keeps_what_it_planted_in_memory_only(db, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "oast_public_url", "http://callback.test:8787")
    session = oob_session.from_database(get_sessionmaker(), grace=0.0)
    assert session is not None
    planted = session.plant("/x", "url", "url={url}")
    assert planted.token in session.planted and db.get(OobProbe, planted.token) is None


def test_the_pass_runs_with_the_minute_s_housekeeping(db, make_user, make_target) -> None:
    target = _target(db, make_user, make_target)
    token = _planted(db, target, _scan(db, target))
    _fetched(db, token)
    assert "late_callbacks" in sweeps.MINUTE_JOBS
    results = sweeps.run_once(
        get_sessionmaker(), {"late_callbacks": sweeps.MINUTE_JOBS["late_callbacks"]}
    )
    assert results == {"late_callbacks": {**NOTHING, "filed": 1}}
    assert len(_findings(db, target)) == 1
