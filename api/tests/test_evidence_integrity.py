"""Stored evidence carries a digest and the time it was sent, is held to the
digest whenever it is read, and is kept when a newer scan stores proof of
the same finding (app/evidence_integrity.py, migration 0081; NIST SP 800-115
§7.4)."""

from __future__ import annotations

import importlib.util
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import select, text

from app import atrest, evidence_integrity, key_rotation
from app.enums import (
    Confidence,
    ScanEngine,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    Severity,
)
from app.models import AuditLog, Finding, FindingExchange, FindingScreenshot, Scan
from app.rbac import Role
from app.reporting import proof as report_proof
from app.scanning import exchanges
from app.scanning.normalize import NormalizedFinding, fingerprint
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.runner import upsert_findings
from app.scanning.transport import ScopedHttpClient

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
HOST = "shop.example.test"


def _sent(path: str, answer: str, *, sent_at: datetime | None = None) -> dict:
    """One stored-exchange row, as a scan's check hands it to the store."""
    ex = exchanges.Exchange(
        method="GET",
        url=f"https://{HOST}{path}",
        request_headers={"User-Agent": "RiftScope", "Accept": "*/*"},
        request_body=None,
        status=200,
        response_headers={"Content-Type": "text/html; charset=utf-8"},
        response_text=answer,
        elapsed_ms=41,
        sent_at=sent_at,
    )
    return exchanges.stored(exchanges.Proof(ex, exchanges.PROOF, "the marker came back"), str)


def _found(target, rows: list[dict], screenshot=None) -> NormalizedFinding:
    return NormalizedFinding(
        fingerprint=fingerprint(str(target.id), "/search", "q", "CWE-79"),
        title="Reflected input",
        description="d",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        cwe="CWE-79",
        owasp_category="A03:2021",
        cvss_vector="",
        cvss_score=0.0,
        endpoint="/search",
        param="q",
        evidence="seen",
        engine=ScanEngine.BASELINE,
        test_class="input_reflection",
        proof=rows,
        screenshot=screenshot,
    )


def _scan(db, target) -> Scan:
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=target.created_by,
        status=ScanStatus.COMPLETED,
        profile=ScanProfile.FULL,
        intensity=ScanIntensity.ACTIVE,
    )
    db.add(scan)
    db.flush()
    return scan


def _store(db, target, scan, rows, screenshot=None) -> Finding:
    _new, _reopened, hit = upsert_findings(
        db,
        project_id=target.project_id,
        target_id=target.id,
        findings=[_found(target, rows, screenshot)],
        scan_id=scan.id,
    )
    db.commit()
    return hit[0]


# ── at capture ───────────────────────────────────────────────────────────────


def test_a_request_the_scan_sends_carries_the_time_it_was_sent() -> None:
    now = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            window_start=now - timedelta(days=1),
            window_end=now + timedelta(days=1),
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["93.184.216.34"],
        sender=lambda method, url, timeout, headers=None, body=None: (200, {}, "ok"),
        now=lambda: now,
    )
    before = datetime.now(UTC)
    client.get(f"https://{HOST}/")
    kept = client.exchanges[-1]
    # This machine's clock when it was sent — not the clock the window is
    # read by, and not the time a finding is stored later.
    assert kept.sent_at is not None
    assert before - timedelta(seconds=5) <= kept.sent_at <= datetime.now(UTC)
    row = exchanges.stored(exchanges.Proof(kept), str)
    assert row["sent_at"] == kept.sent_at


def test_proof_is_stored_with_its_digest_and_reads_back_intact(db, make_target) -> None:
    target = make_target(ready=True)
    when = datetime(2026, 12, 11, 9, 30, 15, 123456, tzinfo=UTC)
    finding = _store(
        db,
        target,
        _scan(db, target),
        [_sent("/search?q=x", "<p>x — naïve ✓</p>", sent_at=when)],
        (PNG, "image/png"),
    )
    db.expire_all()
    (row,) = db.scalars(select(FindingExchange).where(FindingExchange.finding_id == finding.id))
    assert row.sent_at == when
    assert (row.digest_alg, row.digest_origin) == (evidence_integrity.ALG, "capture")
    assert len(row.digest) == 64
    # Through the database and back, the row is what was hashed.
    assert evidence_integrity.exchange_intact(row) is True
    shot = db.scalar(select(FindingScreenshot).where(FindingScreenshot.finding_id == finding.id))
    assert shot.digest == evidence_integrity.screenshot_digest(PNG)
    assert evidence_integrity.screenshot_intact(shot) is True


def test_the_digest_covers_what_a_reader_relies_on(db, make_target) -> None:
    target = make_target(ready=True)
    finding = _store(db, target, _scan(db, target), [_sent("/search?q=x", "<p>x</p>")])
    (row,) = db.scalars(select(FindingExchange).where(FindingExchange.finding_id == finding.id))
    digest = row.digest
    for column, value in (
        ("response_body", "<p>y</p>"),
        ("url", f"https://{HOST}/other"),
        ("status", 500),
        ("note", "another note"),
        ("request_headers", [["User-Agent", "someone else"]]),
        ("sent_at", datetime(2020, 1, 1, tzinfo=UTC)),
        ("role", exchanges.COMPARED),
    ):
        was = getattr(row, column)
        setattr(row, column, value)
        assert evidence_integrity.exchange_digest(row, row.finding_id) != digest, column
        setattr(row, column, was)
    # …and which finding it is proof of: a record moved to another finding
    # does not match.
    assert evidence_integrity.exchange_digest(row, "another-finding") != digest
    assert evidence_integrity.exchange_digest(row, row.finding_id) == digest
    db.rollback()


# ── on read ──────────────────────────────────────────────────────────────────


def test_a_record_changed_after_it_was_stored_is_said_and_audited(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    finding = _store(
        db,
        target,
        _scan(db, target),
        [_sent("/search?q=x", "<p>x</p>"), _sent("/search?q=y", "<p>y</p>")],
        (PNG, "image/png"),
    )
    login(make_user(Role.ADMIN))
    got = client.get(f"/api/findings/{finding.id}/proof").json()
    assert got["changed"] == 0 and got["earlier"] == []
    assert [e["intact"] for e in got["exchanges"]] == [True, True]
    assert got["exchanges"][0]["digest_alg"] == "sha-256/v1"
    assert got["screenshot"]["intact"] is True
    picture = client.get(f"/api/findings/{finding.id}/screenshot")
    assert picture.headers["X-Evidence-Integrity"] == "intact"
    assert picture.headers["X-Evidence-Digest"] == "sha-256/v1:" + got["screenshot"]["digest"]

    # One byte of one answer, and the picture, changed in the database by
    # someone who did not go through the application.
    db.execute(
        text(
            "UPDATE finding_exchanges SET response_body = '<p>z</p>' "
            "WHERE finding_id = :f AND url LIKE '%q=y'"
        ),
        {"f": finding.id},
    )
    db.execute(
        text("UPDATE finding_screenshots SET data = :d WHERE finding_id = :f"),
        {"f": finding.id, "d": PNG + b"\x01"},
    )
    db.commit()

    got = client.get(f"/api/findings/{finding.id}/proof").json()
    assert {e["url"][-3:]: e["intact"] for e in got["exchanges"]} == {"q=x": True, "q=y": False}
    assert got["screenshot"]["intact"] is False
    assert got["changed"] == 2
    assert client.get(f"/api/findings/{finding.id}/screenshot").headers["X-Evidence-Integrity"] == (
        "changed"
    )
    db.expire_all()
    (entry,) = db.scalars(select(AuditLog).where(AuditLog.action == "evidence.changed")).all()
    assert entry.entity_id == str(finding.id)
    assert len(entry.details["records"]) == 2
    assert any(r.startswith("screenshot ") for r in entry.details["records"])


def test_a_digest_of_an_unknown_algorithm_is_said_to_be_one(
    client, make_user, login, db, make_target
) -> None:
    """The reader goes by ``digest_alg``. A row that names an algorithm this
    version does not know is not checked as SHA-256 and found "changed", and
    is not shown as a row without a digest."""
    target = make_target(ready=True)
    finding = _store(
        db, target, _scan(db, target), [_sent("/search?q=x", "<p>x</p>")], (PNG, "image/png")
    )
    db.execute(
        text("UPDATE finding_screenshots SET digest_alg = 'sha3-256/v1' WHERE finding_id = :f"),
        {"f": finding.id},
    )
    db.execute(
        text("UPDATE finding_exchanges SET digest_alg = 'sha3-256/v1' WHERE finding_id = :f"),
        {"f": finding.id},
    )
    db.commit()
    login(make_user(Role.ADMIN))
    got = client.get(f"/api/findings/{finding.id}/proof").json()
    assert got["changed"] == 0
    assert got["exchanges"][0]["intact"] is None
    assert got["exchanges"][0]["digest_alg"] == "sha3-256/v1"
    assert got["screenshot"]["intact"] is None
    picture = client.get(f"/api/findings/{finding.id}/screenshot")
    assert picture.headers["X-Evidence-Integrity"] == "unknown-algorithm"
    assert picture.headers["X-Evidence-Digest"].startswith("sha3-256/v1:")
    assert not db.scalars(select(AuditLog).where(AuditLog.action == "evidence.changed")).all()


def test_a_report_prints_when_proof_was_sent_its_digest_and_a_mismatch(db, make_target) -> None:
    target = make_target(ready=True)
    when = datetime(2026, 12, 11, 9, 30, 15, tzinfo=UTC)
    finding = _store(
        db, target, _scan(db, target), [_sent("/search?q=x", "<p>x</p>", sent_at=when)]
    )
    (row,) = db.scalars(select(FindingExchange).where(FindingExchange.finding_id == finding.id))
    kept = report_proof.exchange_dict(row)
    assert kept["intact"] is True and kept["sent_at"] == when.isoformat()
    line = report_proof.integrity_line(kept, "en")
    assert line == (
        "sent 2026-12-11 09:30:15 UTC · SHA-256 of the stored record, taken when it was "
        f"stored: {row.digest}"
    )
    row.response_body = "<p>changed</p>"
    changed = report_proof.integrity_line(report_proof.exchange_dict(row), "en")
    assert "THE STORED RECORD NO LONGER MATCHES THIS DIGEST" in changed
    assert "CATATAN TERSIMPAN TIDAK LAGI COCOK" in report_proof.integrity_line(
        report_proof.exchange_dict(row), "id"
    )
    db.rollback()
    # A report built from data of before digests says nothing of them.
    assert report_proof.integrity_line({"role": "proof"}, "en") == ""


# ── kept per scan ────────────────────────────────────────────────────────────


def test_a_newer_scans_proof_supersedes_and_nothing_is_deleted(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    first, second = _scan(db, target), _scan(db, target)
    finding = _store(db, target, first, [_sent("/search?q=1", "<p>first</p>")], (PNG, "image/png"))
    again = _store(
        db, target, second, [_sent("/search?q=2", "<p>second</p>")], (PNG + b"2", "image/png")
    )
    assert again.id == finding.id
    db.expire_all()
    rows = db.scalars(
        select(FindingExchange)
        .where(FindingExchange.finding_id == finding.id)
        .order_by(FindingExchange.created_at, FindingExchange.superseded_at.desc())
    ).all()
    assert {(r.scan_id, r.superseded_at is None) for r in rows} == {
        (first.id, False),
        (second.id, True),
    }
    # The earlier record is still what was stored then.
    assert all(evidence_integrity.exchange_intact(r) is True for r in rows)
    shots = db.scalars(
        select(FindingScreenshot).where(FindingScreenshot.finding_id == finding.id)
    ).all()
    assert {(s.scan_id, s.superseded_at is None) for s in shots} == {
        (first.id, False),
        (second.id, True),
    }

    login(make_user(Role.ADMIN))
    got = client.get(f"/api/findings/{finding.id}/proof").json()
    assert [e["url"] for e in got["exchanges"]] == [f"https://{HOST}/search?q=2"]
    assert [e["url"] for e in got["earlier"]] == [f"https://{HOST}/search?q=1"]
    assert got["earlier"][0]["superseded_at"] and got["earlier"][0]["intact"] is True
    # The steps, the archive and the picture are the current proof's.
    steps = client.get(f"/api/findings/{finding.id}/steps").json()["steps"]
    assert all("q=2" in s["curl"] for s in steps) and steps
    assert client.get(f"/api/findings/{finding.id}/screenshot").content == PNG + b"2"


# ── rows from before digests ─────────────────────────────────────────────────


def _migration():
    path = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "0081_evidence_digests.py"
    spec = importlib.util.spec_from_file_location("m0081", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_migration_hashes_a_row_as_the_application_does(db, make_target) -> None:
    """Migration 0081 carries the canonical form by value. A row it hashed
    must be found intact by the application, so the two are held together."""
    migration = _migration()
    assert migration.ALG == evidence_integrity.ALG
    assert migration.FIELDS == evidence_integrity.EXCHANGE_FIELDS
    target = make_target(ready=True)
    finding = _store(
        db,
        target,
        _scan(db, target),
        [
            _sent("/a?q=ü", "<p>ü — ✓</p>", sent_at=datetime(2026, 12, 11, 9, 0, tzinfo=UTC)),
            _sent("/b", "plain"),
        ],
    )
    # The migration ran when evidence was not yet stored encrypted
    # (app/atrest.py): it reads the columns as they are, so the rows are put
    # as it found them.
    key_rotation.decrypt_evidence(db)
    rows = (
        db.execute(text("SELECT * FROM finding_exchanges WHERE finding_id = :f"), {"f": finding.id})
        .mappings()
        .all()
    )
    assert len(rows) == 2
    for row in rows:
        assert migration.exchange_digest(dict(row)) == row["digest"]


def test_rows_from_before_digests_are_hashed_and_marked_as_hashed_late(db, make_target) -> None:
    target = make_target(ready=True)
    finding = _store(
        db, target, _scan(db, target), [_sent("/a", "x"), _sent("/b", "y")], (PNG, "image/png")
    )
    for statement in (
        "UPDATE finding_exchanges SET digest = '', digest_alg = '', digest_origin = '' "
        "WHERE finding_id = :f",
        "UPDATE finding_screenshots SET digest = '', digest_alg = '', digest_origin = '' "
        "WHERE finding_id = :f",
    ):
        db.execute(text(statement), {"f": finding.id})
    db.commit()
    # As the migration found the rows: not yet encrypted (app/atrest.py).
    key_rotation.decrypt_evidence(db)

    _migration().hash_existing(db.connection())
    db.commit()
    db.expire_all()

    rows = db.scalars(select(FindingExchange).where(FindingExchange.finding_id == finding.id)).all()
    assert len(rows) == 2
    for row in rows:
        # Hashed as it stood at the upgrade: said so, and nothing is claimed
        # of the time before.
        assert (row.digest_origin, row.digest_alg) == ("migration", evidence_integrity.ALG)
        assert evidence_integrity.exchange_intact(row) is True
        line = report_proof.integrity_line(report_proof.exchange_dict(row), "en")
        assert "taken at an upgrade after it was stored" in line
    shot = db.scalar(select(FindingScreenshot).where(FindingScreenshot.finding_id == finding.id))
    assert shot.digest_origin == "migration"
    assert evidence_integrity.screenshot_intact(shot) is True


def test_a_row_with_no_digest_is_not_called_intact_or_changed(db, make_target) -> None:
    target = make_target(ready=True)
    finding = _store(db, target, _scan(db, target), [_sent("/a", "x")])
    db.execute(
        text("UPDATE finding_exchanges SET digest = '', digest_alg = '' WHERE finding_id = :f"),
        {"f": finding.id},
    )
    db.commit()
    db.expire_all()
    (row,) = db.scalars(select(FindingExchange).where(FindingExchange.finding_id == finding.id))
    assert evidence_integrity.exchange_intact(row) is None
    assert report_proof.exchange_dict(row)["intact"] is None


def test_a_stage_checkpoint_keeps_a_proof_records_send_time() -> None:
    """A run writes down what each stage found, as JSON, for the case that it
    dies (app/scanning/checkpoints.py). A proof record's send time is a
    datetime: it has to go in as text and come back as the same moment, or
    the checkpoint is not written at all and the proof of a run that died is
    lost. (It was, for one commit: the whole suite found it.)"""
    import json
    from datetime import UTC, datetime

    from app.enums import Confidence, ScanEngine, Severity
    from app.scanning import checkpoints
    from app.scanning.normalize import NormalizedFinding

    sent = datetime(2026, 12, 11, 9, 30, 15, 123456, tzinfo=UTC)
    record = {"position": 0, "method": "GET", "url": "http://lab.test/", "sent_at": sent}
    finding = NormalizedFinding(
        fingerprint="fp",
        title="Reflected input",
        description="",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        engine=ScanEngine.BASELINE,
        cwe="CWE-79",
        owasp_category="",
        cvss_vector="",
        cvss_score=0.0,
        endpoint="/",
        param="q",
        evidence="",
        proof=[record, {"position": 1, "method": "GET", "url": "http://lab.test/2"}],
    )
    as_json = json.loads(json.dumps(checkpoints.to_json(finding)))
    # The records are held encrypted, in one value (app/atrest.py).
    held = json.loads(atrest.decrypt_text(as_json["proof"]))
    assert held[0]["sent_at"] == "2026-12-11T09:30:15.123456+00:00"
    back = checkpoints.from_json(as_json)
    assert back.proof[0]["sent_at"] == sent
    assert "sent_at" not in back.proof[1]
    assert record["sent_at"] is sent, "the run's own record is left as it was"
    # A time nobody can read is a record whose send time is not known.
    held[0]["sent_at"] = "yesterday"
    assert checkpoints.from_json({**as_json, "proof": held}).proof[0]["sent_at"] is None
