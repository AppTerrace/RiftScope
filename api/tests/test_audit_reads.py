"""Reads of weight in the audit log (R4): who opened which finding, read its
proof or an attached file, took findings away as a file, or downloaded a
report. Once an hour per reader and thing read, except a report's download,
which is written each time; never in a finding's history, which is about
what changed."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta

from app import audit
from app.enums import Confidence, ScanEngine, Severity
from app.models import AuditLog, Finding, FindingScreenshot, Report
from app.rbac import Role


def _finding(db, target, endpoint: str = "/search") -> Finding:
    f = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint=hashlib.sha256(endpoint.encode()).hexdigest(),
        title="Parameter 'q' is reflected unescaped",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        cwe="CWE-79",
        endpoint=endpoint,
        param="q",
        engine=ScanEngine.BASELINE,
        test_class="input_reflection",
        last_seen_at=datetime.now(UTC),
    )
    db.add(f)
    db.commit()
    return f


def _reads(db, action: str, entity_id) -> list[AuditLog]:
    db.expire_all()
    return list(
        db.query(AuditLog)
        .filter(AuditLog.action == action, AuditLog.entity_id == str(entity_id))
        .order_by(AuditLog.id)
    )


def test_opening_a_finding_is_written_once_an_hour_per_reader(
    client, db, make_target, make_user, login
) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target)
    tester = make_user(Role.TESTER)
    login(tester)
    for _ in range(3):
        assert client.get(f"/api/findings/{finding.id}").status_code == 200
    [read] = _reads(db, "finding.read", finding.id)
    assert read.actor_id == tester.id and read.project_id == target.project_id
    assert read.target_id == target.id and read.entity_type == "finding"
    # Another reader is another line.
    lead = make_user(Role.LEAD)
    login(lead)
    assert client.get(f"/api/findings/{finding.id}").status_code == 200
    assert [r.actor_id for r in _reads(db, "finding.read", finding.id)] == [tester.id, lead.id]
    # A read is not a change: the finding's history does not show it.
    history = client.get(f"/api/findings/{finding.id}/history").json()
    assert all("read" not in entry.get("action", "") for entry in history)
    # The window is the reader's and the thing's: asked with none, it is written.
    assert audit.record_read(
        db,
        actor=lead,
        action="finding.read",
        entity_type="finding",
        entity_id=finding.id,
        every=None,
    )
    assert not audit.record_read(
        db,
        actor=lead,
        action="finding.read",
        entity_type="finding",
        entity_id=finding.id,
        every=timedelta(hours=1),
    )
    assert len(_reads(db, "finding.read", finding.id)) == 3
    # Nobody signed in reads nothing that is written.
    assert not audit.record_read(
        db, actor=None, action="finding.read", entity_type="finding", entity_id=finding.id
    )


def test_the_proof_and_the_screenshot_are_a_read_of_their_own(
    client, db, make_target, make_user, login
) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target)
    db.add(
        FindingScreenshot(finding_id=finding.id, content_type="image/png", size=4, data=b"\x89PNG")
    )
    db.commit()
    login(make_user(Role.TESTER))
    assert client.get(f"/api/findings/{finding.id}/proof").status_code == 200
    assert client.get(f"/api/findings/{finding.id}/screenshot").status_code == 200
    # One line for the proof within the hour, whichever part of it was read.
    assert len(_reads(db, "finding.proof_read", finding.id)) == 1
    # Nothing was kept to read: nothing is written.
    other = _finding(db, target, "/other")
    assert client.get(f"/api/findings/{other.id}/proof.har").status_code == 404
    assert _reads(db, "finding.proof_read", other.id) == []


def test_an_attached_file_read_names_the_file(client, db, make_target, make_user, login) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target)
    login(make_user(Role.TESTER))
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    added = client.post(
        f"/api/findings/{finding.id}/attachments",
        files={"file": ("shot.png", png, "image/png")},
    )
    assert added.status_code == 201, added.text
    attachment = added.json()
    got = client.get(f"/api/findings/{finding.id}/attachments/{attachment['id']}")
    assert got.status_code == 200
    [read] = _reads(db, "finding.attachment_read", attachment["id"])
    assert read.details["filename"] == "shot.png"
    assert read.details["finding_id"] == str(finding.id)
    assert read.details["sha256"] == hashlib.sha256(png).hexdigest()


def test_findings_taken_as_a_file_are_written(client, db, make_target, make_user, login) -> None:
    target = make_target(ready=True)
    _finding(db, target)
    login(make_user(Role.TESTER))
    assert client.get(f"/api/targets/{target.id}/findings.sarif").status_code == 200
    [read] = _reads(db, "findings.export", target.id)
    assert read.details == {"format": "sarif", "findings": 1}
    assert read.entity_type == "target"


def test_every_download_of_a_report_is_written_and_says_whether_it_was_a_draft(
    client, db, make_target, make_user, login
) -> None:
    target = make_target(ready=True)
    lead = make_user(Role.LEAD)
    report = Report(
        project_id=target.project_id,
        kind="technical",
        format="json",
        lang="en",
        title="Technical report",
        filename="r.json",
        content_type="application/json",
        size=2,
        data=b"{}",
        finding_count=0,
        generated_by=lead.id,
    )
    db.add(report)
    db.commit()
    login(lead)
    for _ in range(2):
        assert client.get(f"/api/reports/{report.id}/download").status_code == 200
    first, second = _reads(db, "report.download", report.id)
    assert first.details["draft"] is True and first.details["version"] == 1
    assert first.details["kind"] == "technical" and first.details["format"] == "json"
    assert second.actor_id == lead.id


def test_the_exported_chain_can_be_checked_with_nothing_of_this_installation(
    client, db, make_target, make_user, login
) -> None:
    """The recipe docs/guide/install.md gives, written out here with nothing
    imported from the application."""
    admin = make_user(Role.ADMIN)
    target = make_target(ready=True)
    finding = _finding(db, target)
    login(admin)
    client.get(f"/api/findings/{finding.id}")
    lines = [json.loads(x) for x in client.get("/api/audit/export").text.splitlines() if x]
    assert len(lines) >= 2
    previous = "genesis"
    for line in lines:
        content = {
            "created_at": line["at"],
            "actor_id": line["actor_id"],
            "actor_email": line["actor_email"],
            "action": line["action"],
            "entity_type": line["entity_type"],
            "entity_id": line["entity_id"],
            "engagement_id": line["project_id"],
            "target_id": line["target_id"],
            "ip": line["ip"],
            "details": line["details"],
        }
        # Entries since migration 0088 name their actor by a pseudonym, which
        # is then a field of the line and of the hash; the address is empty.
        if "actor_pseudonym" in line:
            content["actor_pseudonym"] = line["actor_pseudonym"]
            assert line["actor_email"] == ""
        canonical = json.dumps(content, sort_keys=True, separators=(",", ":"))
        assert line["prev_hash"] == previous
        assert line["hash"] == hashlib.sha256(f"{previous}\n{canonical}".encode()).hexdigest()
        previous = line["hash"]
