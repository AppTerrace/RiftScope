"""A stored report carries the SHA-256 of its file: taken when it is generated,
kept in the audit log, checked before a release and before every download, and
printed by the next version as the digest of the version it replaces."""

import base64
import hashlib
import io
import json
import uuid
import zipfile

import pytest
from sqlalchemy import text

from app import atrest, evidence_integrity
from app.enums import Confidence, FindingStatus, ScanEngine, Severity
from app.models import AuditLog, Finding, Project, Report
from app.rbac import Role
from app.reporting import firm_text


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def scene(db, make_user, make_target, login):
    lead = make_user(Role.LEAD)
    target = make_target(ready=True)
    db.add(
        Finding(
            project_id=target.project_id,
            target_id=target.id,
            fingerprint="fp-" + uuid.uuid4().hex[:12],
            title="Weak password rule",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            engine=ScanEngine.BASELINE,
            cwe="CWE-521",
            endpoint="/account",
            status=FindingStatus.OPEN,
            is_manual=True,
        )
    )
    db.commit()
    login(lead)
    return lead, target


def _gen(client, project_id, fmt="json"):
    made = client.post(
        f"/api/projects/{project_id}/reports",
        json={"kind": "technical", "format": fmt, "lang": "en"},
    )
    assert made.status_code in (200, 201), made.text
    return made.json()


def _entries(db, action: str, report_id: str) -> list[AuditLog]:
    db.expire_all()
    return list(
        db.query(AuditLog)
        .filter(AuditLog.action == action, AuditLog.entity_id == report_id)
        .order_by(AuditLog.id)
    )


def test_a_generated_report_stores_the_digest_of_each_rendition_and_logs_it(
    client, db, scene
) -> None:
    _lead, target = scene
    made = _gen(client, target.project_id, fmt="docx")
    row = db.get(Report, uuid.UUID(made["id"]))
    stored = db.execute(
        text("SELECT data, draft_data FROM reports WHERE id = :id"), {"id": row.id}
    ).one()
    # The digest is of the document. What the database holds is the document
    # encrypted (app/atrest.py), which is not what a recipient is given.
    assert bytes(stored.data).startswith(b"RSE1")
    assert row.sha256 == _sha(atrest.decrypt_bytes(bytes(stored.data)))
    assert stored.draft_data is not None, "a Word report has a marked draft rendition"
    assert row.draft_sha256 == _sha(atrest.decrypt_bytes(bytes(stored.draft_data)))
    assert row.sha256 != row.draft_sha256
    assert row.digest_origin == evidence_integrity.AT_CAPTURE

    # A draft is handed out as its marked rendition: that is the digest shown.
    assert made["sha256"] == row.draft_sha256
    assert made["digest_origin"] == "capture"
    logged = _entries(db, "report.generate", made["id"])
    assert len(logged) == 1
    assert logged[0].details["sha256"] == row.sha256
    assert logged[0].details["draft_sha256"] == row.draft_sha256


def test_a_download_is_the_file_of_the_digest_and_says_so(client, db, scene) -> None:
    _lead, target = scene
    made = _gen(client, target.project_id, fmt="docx")
    got = client.get(f"/api/reports/{made['id']}/download")
    assert got.status_code == 200, got.text
    assert _sha(got.content) == made["sha256"]
    # RFC 9530: sha-256=:<base64 of the digest>:
    header = got.headers["Repr-Digest"]
    assert header.startswith("sha-256=:") and header.endswith(":")
    assert base64.b64decode(header[len("sha-256=:") : -1]).hex() == made["sha256"]
    logged = _entries(db, "report.download", made["id"])
    assert logged and logged[-1].details["sha256"] == made["sha256"]

    # Released: the unmarked document, under the digest taken at generation.
    released = client.post(f"/api/reports/{made['id']}/release")
    assert released.status_code == 200, released.text
    row = db.get(Report, uuid.UUID(made["id"]))
    db.refresh(row)
    assert released.json()["sha256"] == row.sha256 != made["sha256"]
    assert _entries(db, "report.release", made["id"])[0].details["sha256"] == row.sha256
    final = client.get(f"/api/reports/{made['id']}/download")
    assert _sha(final.content) == row.sha256
    # What the draft was stays on record after its bytes are dropped.
    assert row.draft_sha256 == made["sha256"]


def test_a_report_changed_in_the_database_is_not_handed_out(client, db, scene) -> None:
    _lead, target = scene
    made = _gen(client, target.project_id)
    db.execute(
        text("UPDATE reports SET data = data || :more WHERE id = :id"),
        {"more": b" ", "id": made["id"]},
    )
    db.commit()
    refused = client.get(f"/api/reports/{made['id']}/download")
    assert refused.status_code == 409, refused.text
    assert "changed after it was stored" in refused.json()["detail"]
    logged = _entries(db, "report.changed", made["id"])
    assert len(logged) == 1
    details = logged[0].details
    assert details["found_at"] == "download"
    assert details["sha256_on_record"] == made["sha256"]
    assert details["sha256_of_stored_file"] != made["sha256"]
    assert not _entries(db, "report.download", made["id"])


def test_a_report_changed_in_the_database_is_not_released(client, db, scene) -> None:
    _lead, target = scene
    made = _gen(client, target.project_id)
    db.execute(
        text("UPDATE reports SET data = :other WHERE id = :id"),
        {"other": b'{"findings": []}', "id": made["id"]},
    )
    db.commit()
    refused = client.post(f"/api/reports/{made['id']}/release")
    assert refused.status_code == 409, refused.text
    db.expire_all()
    assert db.get(Report, uuid.UUID(made["id"])).released_at is None
    assert _entries(db, "report.changed", made["id"])[0].details["found_at"] == "release"
    assert not _entries(db, "report.release", made["id"])


def test_a_changed_digest_does_not_pass_either(client, db, scene) -> None:
    """Changing the file and its digest together passes this check: that pair
    is what the audit entry of the generation, and its checkpoint, hold."""
    _lead, target = scene
    made = _gen(client, target.project_id)
    db.execute(
        text("UPDATE reports SET sha256 = :d WHERE id = :id"), {"d": "0" * 64, "id": made["id"]}
    )
    db.commit()
    assert client.get(f"/api/reports/{made['id']}/download").status_code == 409
    logged = _entries(db, "report.generate", made["id"])
    assert logged[0].details["sha256"] == made["sha256"]


def test_the_next_version_names_the_digest_of_the_one_it_replaces(client, db, scene) -> None:
    _lead, target = scene
    first = _gen(client, target.project_id)
    second = _gen(client, target.project_id)
    assert second["version"] == 2
    body = json.loads(client.get(f"/api/reports/{second['id']}/download").content)
    assert body["meta"]["replaces"]["version"] == 1
    assert body["meta"]["replaces"]["sha256"] == first["sha256"]
    # Its own digest is not inside it: a file cannot contain its own digest.
    assert second["sha256"] not in json.dumps(body)

    line = firm_text.version_line(body, "en", lambda _when: "11 Dec 2026")
    assert line == (
        f"2 · replaces version 1 of 11 Dec 2026 (SHA-256 of that file: {first['sha256']})"
    )
    assert first["sha256"] in firm_text.version_line(body, "id", lambda _when: "11 Des 2026")
    # A report from before digests keeps the line it had.
    body["meta"]["replaces"]["sha256"] = ""
    assert firm_text.version_line(body, "en", lambda _when: "11 Dec 2026") == (
        "2 · replaces version 1 of 11 Dec 2026"
    )


def test_the_audit_pack_says_of_each_report_whether_it_is_the_file_on_record(
    client, db, make_user, login, scene
) -> None:
    _lead, target = scene
    made = _gen(client, target.project_id)
    login(make_user(Role.ADMIN))

    def listed() -> dict:
        got = client.get(f"/api/projects/{target.project_id}/audit-pack.zip")
        assert got.status_code == 200, got.text
        with zipfile.ZipFile(io.BytesIO(got.content)) as archive:
            reports = json.loads(archive.read("06-reports/reports.json"))
        (only,) = reports["newest_of_each_kind"]
        return only

    row = db.get(Report, uuid.UUID(made["id"]))
    assert listed()["sha256_on_record"] == row.sha256
    assert listed()["matches_record"] is True
    assert listed()["released"] is False and listed()["manifest"] == "draft"
    db.execute(
        text("UPDATE reports SET data = data || :more WHERE id = :id"),
        {"more": b" ", "id": made["id"]},
    )
    db.commit()
    assert listed()["matches_record"] is False


def test_the_digest_the_migration_takes_is_the_one_the_application_takes(db) -> None:
    """Migration 0082 hashes reports that were already stored, in SQL."""
    data = bytes(range(256)) * 3
    in_sql = db.execute(text("SELECT encode(sha256(:d), 'hex')"), {"d": data}).scalar_one()
    assert in_sql == evidence_integrity.file_digest(data)


def test_what_intact_means() -> None:
    data = b"report"
    assert evidence_integrity.file_intact(data, evidence_integrity.file_digest(data)) is True
    assert (
        evidence_integrity.file_intact(data + b" ", evidence_integrity.file_digest(data)) is False
    )
    # No digest on record: nothing to hold the file to, and it is said as such.
    assert evidence_integrity.file_intact(data, "") is None
    digests = evidence_integrity.report_digests(data, None)
    assert digests == {
        "sha256": hashlib.sha256(data).hexdigest(),
        "draft_sha256": "",
        "digest_origin": "capture",
    }


# ── the signed manifest of a released report ─────────────────────────────────


def _guides_check():
    """The function docs/guide/using.md prints for checking a manifest."""
    from pathlib import Path

    page = (Path(__file__).parents[2] / "docs" / "guide" / "using.md").read_text()
    section = page[page.index("**The signed manifest of a released report.**") :]
    code = section[section.index("```python") + len("```python") : section.index("```\n\nBefore ")]
    scope: dict = {}
    exec(code, scope)  # noqa: S102 (the guide's own text)
    return scope["check"]


def test_a_released_report_has_a_signed_manifest_that_the_guides_check_accepts(
    client, db, scene
) -> None:
    from cryptography.exceptions import InvalidSignature

    from app import installation_key

    lead, target = scene
    made = _gen(client, target.project_id, fmt="docx")
    draft = client.get(f"/api/reports/{made['id']}/manifest")
    assert draft.status_code == 409 and "A draft has no manifest" in draft.json()["detail"]
    assert client.post(f"/api/reports/{made['id']}/release").status_code == 200

    got = client.get(f"/api/reports/{made['id']}/manifest")
    assert got.status_code == 200, got.text
    assert got.headers["content-disposition"].endswith('.manifest.json"')
    manifest = got.json()
    released_file = client.get(f"/api/reports/{made['id']}/download").content
    fingerprint = installation_key.fingerprint(installation_key.signer().public_key_pem())
    assert manifest["key_fingerprint"] == fingerprint

    check = _guides_check()
    said = check(manifest, released_file, fingerprint)
    row = db.get(Report, uuid.UUID(made["id"]))
    db.refresh(row)
    assert said["report"]["sha256"] == row.sha256 == _sha(released_file)
    assert said["report"]["version"] == 1 and said["replaces"] is None
    assert said["report"]["released_by"] == (lead.name or "")
    assert "@" not in json.dumps(said["report"]), "a manifest carries names, not addresses"
    generated = _entries(db, "report.generate", made["id"])[0]
    assert said["audit"]["generated"] == {
        "id": generated.id,
        "hash": generated.hash,
        "recorded_the_digest": True,
    }
    assert said["audit"]["released"]["id"] == _entries(db, "report.release", made["id"])[0].id
    assert _entries(db, "report.manifest", made["id"])
    # The audit pack hands the manifest over beside the file.
    with zipfile.ZipFile(
        io.BytesIO(client.get(f"/api/projects/{target.project_id}/audit-pack.zip").content)
    ) as archive:
        (only,) = json.loads(archive.read("06-reports/reports.json"))["newest_of_each_kind"]
        assert only["released"] is True and only["manifest"].endswith(".manifest.json")
        packed = json.loads(archive.read("06-reports/" + only["manifest"]))
        check(packed, archive.read("06-reports/" + only["file"]), fingerprint)

    # Another file, a changed statement, and a key that is not the installation's.
    with pytest.raises(AssertionError):
        check(manifest, released_file + b" ", fingerprint)
    forged = {**manifest, "statement": manifest["statement"].replace(row.sha256, "0" * 64)}
    with pytest.raises(InvalidSignature):
        check(forged, released_file, fingerprint)
    with pytest.raises(AssertionError):
        check(manifest, released_file, "0" * 64)


def test_a_file_and_digest_changed_together_get_no_manifest(client, db, scene) -> None:
    """The row and the file agree with each other, so a download passes. They
    do not agree with the audit entry of the generation."""
    _lead, target = scene
    made = _gen(client, target.project_id)
    assert client.post(f"/api/reports/{made['id']}/release").status_code == 200
    other = b'{"findings": []}'
    db.execute(
        text("UPDATE reports SET data = :d, sha256 = :h, size = :n WHERE id = :id"),
        {"d": other, "h": _sha(other), "n": len(other), "id": made["id"]},
    )
    db.commit()
    assert client.get(f"/api/reports/{made['id']}/download").status_code == 200
    # The audit pack carries the file and says no manifest was signed for it.
    with zipfile.ZipFile(
        io.BytesIO(client.get(f"/api/projects/{target.project_id}/audit-pack.zip").content)
    ) as archive:
        (only,) = json.loads(archive.read("06-reports/reports.json"))["newest_of_each_kind"]
        assert only["manifest"].startswith("not signed: the report is not what the audit log")
        assert not [n for n in archive.namelist() if n.endswith(".manifest.json")]
    refused = client.get(f"/api/reports/{made['id']}/manifest")
    assert refused.status_code == 409, refused.text
    assert "not what the audit log recorded" in refused.json()["detail"]
    logged = _entries(db, "report.changed", made["id"])
    assert logged[-1].details["found_at"] == "manifest: the audit entry of the generation"
    assert logged[-1].details["sha256_on_record"] == made["sha256"]
    assert logged[-1].details["sha256_found"] == _sha(other)


def test_a_client_viewer_gets_the_manifest_of_a_released_report_only(
    client, db, make_user, login, scene
) -> None:
    _lead, target = scene
    first = _gen(client, target.project_id)
    assert client.post(f"/api/reports/{first['id']}/release").status_code == 200
    second = _gen(client, target.project_id)  # version 2, a draft
    project = db.get(Project, target.project_id)
    login(make_user(Role.CLIENT_VIEWER, organization_id=project.organization_id))
    assert client.get(f"/api/reports/{first['id']}/manifest").status_code == 200
    assert client.get(f"/api/reports/{second['id']}/manifest").status_code == 404
