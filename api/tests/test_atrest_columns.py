"""Evidence is stored encrypted and read back as it was (app/atrest.py,
app/evidence_rotation.py): what the database holds, what a dump of it holds,
the rows from before, a change of key, the way back, and a run of the
re-encryption that stops half way."""

from __future__ import annotations

import hashlib
import shutil
import subprocess

import pytest
from sqlalchemy import LargeBinary, select, text

from app import atrest, evidence_integrity, key_rotation, keys
from app import evidence_rotation as evidence
from app.config import get_settings
from app.db import Base
from app.enums import (
    Confidence,
    DocumentKind,
    ReportFormat,
    ReportKind,
    ReportLang,
    ScanEngine,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    Severity,
    SpecFormat,
)
from app.models import (
    AuditLog,
    DesignDocument,
    Document,
    Finding,
    FindingAttachment,
    FindingExchange,
    FindingScreenshot,
    Report,
    Scan,
    SpecDocument,
)
from app.scanning import checkpoints, exchanges
from app.scanning.normalize import NormalizedFinding, fingerprint
from app.scanning.runner import upsert_findings

KEY_A = "a" * 40
KEY_B = "b" * 40
# What must not be readable in the database: one marker per kind of evidence.
MARK = "KESTREL-7731"
PNG = b"\x89PNG\r\n\x1a\n" + MARK.encode() + b"\x00" * 64


@pytest.fixture
def setting(monkeypatch):
    def _set(**values) -> None:
        for name, value in values.items():
            monkeypatch.setattr(get_settings(), name, value)

    return _set


def _proof_row(path: str, answer: str) -> dict:
    ex = exchanges.Exchange(
        method="POST",
        url=f"https://shop.example.test{path}",
        request_headers={"User-Agent": "RiftScope", "X-Probe": f"{MARK}-request-header"},
        request_body=f"note={MARK}-request-body".encode(),
        status=200,
        response_headers={"Content-Type": "text/html", "X-Trace": f"{MARK}-response-header"},
        response_text=answer,
        elapsed_ms=12,
    )
    return exchanges.stored(exchanges.Proof(ex, exchanges.PROOF, "the marker came back"), str)


def _normalized(target, rows: list[dict], screenshot=None) -> NormalizedFinding:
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


def _everything(db, target) -> Finding:
    """One row of every kind of evidence, each holding the marker, stored the
    way the application stores it."""
    user_id = target.created_by
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=user_id,
        status=ScanStatus.COMPLETED,
        profile=ScanProfile.FULL,
        intensity=ScanIntensity.ACTIVE,
    )
    db.add(scan)
    db.flush()
    _new, _reopened, hit = upsert_findings(
        db,
        project_id=target.project_id,
        target_id=target.id,
        findings=[
            _normalized(
                target,
                [_proof_row("/search", f"<p>{MARK}-response-body naïve ✓</p>")],
                (PNG, "image/png"),
            )
        ],
        scan_id=scan.id,
    )
    finding = hit[0]
    file = f"%PDF-1.7 {MARK}-file".encode()
    db.add_all(
        [
            FindingAttachment(
                finding_id=finding.id,
                filename="note.pdf",
                content_type="application/pdf",
                size=len(file),
                sha256=hashlib.sha256(file).hexdigest(),
                data=file,
                uploaded_by=user_id,
            ),
            Document(
                kind=DocumentKind.ROE,
                filename="kestrel.pdf",
                content_type="application/pdf",
                size=len(file),
                sha256=hashlib.sha256(file).hexdigest(),
                data=file,
                uploaded_by=user_id,
            ),
            Report(
                project_id=target.project_id,
                kind=ReportKind.TECHNICAL,
                format=ReportFormat.PDF,
                lang=ReportLang.EN,
                filename="report.pdf",
                content_type="application/pdf",
                size=len(file),
                data=file,
                draft_data=file + b" draft",
                generated_by=user_id,
            ),
            SpecDocument(
                project_id=target.project_id,
                target_id=target.id,
                filename="api.md",
                source_format=SpecFormat.MARKDOWN,
                data=file,
                uploaded_by=user_id,
            ),
            DesignDocument(
                project_id=target.project_id,
                target_id=target.id,
                filename="design.md",
                data=file,
                uploaded_by=user_id,
            ),
        ]
    )
    db.commit()
    db.expire_all()
    return finding


def _raw(db) -> list[tuple[str, object]]:
    """Every stored evidence value as the database holds it."""
    out: list[tuple[str, object]] = []
    for model, column, _kind in evidence.EVIDENCE:
        table = model.__table__.name
        for (value,) in db.execute(
            text(f'SELECT "{column}" FROM "{table}" WHERE "{column}" IS NOT NULL')  # noqa: S608
        ):
            out.append(
                (f"{table}.{column}", bytes(value) if isinstance(value, memoryview) else value)
            )
    return out


def _shows_marker(value: object) -> bool:
    if isinstance(value, bytes):
        return MARK.encode() in value
    return MARK in (value if isinstance(value, str) else str(value))


def _read_back(db, finding) -> dict:
    """What the application reads, through its models."""
    db.expire_all()
    (ex,) = db.scalars(select(FindingExchange).where(FindingExchange.finding_id == finding.id))
    shot = db.scalar(select(FindingScreenshot).where(FindingScreenshot.finding_id == finding.id))
    report = db.scalars(select(Report)).one()
    return {
        "request_headers": ex.request_headers,
        "request_body": ex.request_body,
        "response_headers": ex.response_headers,
        "response_body": ex.response_body,
        "exchange_intact": evidence_integrity.exchange_intact(ex),
        "screenshot": shot.data,
        "screenshot_intact": evidence_integrity.screenshot_intact(shot),
        "attachment": db.scalars(select(FindingAttachment.data)).one(),
        "document": db.scalars(
            select(Document.data).where(Document.filename == "kestrel.pdf")
        ).one(),
        "report": report.data,
        "draft": report.draft_data,
        "spec": db.scalars(select(SpecDocument.data)).one(),
        "design": db.scalars(select(DesignDocument.data)).one(),
    }


# ── The list ────────────────────────────────────────────────────────────────


def test_every_encrypted_column_is_listed_for_rotation() -> None:
    """A model that gains an encrypted column must be listed, or a change of
    key, and the first encryption of earlier rows, leaves it behind."""
    kinds = {
        atrest.EncryptedBytes: evidence.BYTES,
        atrest.EncryptedText: evidence.TEXT,
        atrest.EncryptedJSON: evidence.JSON,
    }
    in_models = {
        (mapper.local_table.name, column.name, kinds[type(column.type)])
        for mapper in Base.registry.mappers
        for column in mapper.local_table.columns
        if type(column.type) in kinds
    }
    listed = {(model.__table__.name, column, kind) for model, column, kind in evidence.EVIDENCE}
    assert listed == in_models and len(listed) == len(evidence.EVIDENCE)
    # A file kept as bytes is either evidence (encrypted here), a small
    # secret (app/crypto.py, its name ends in _enc) or the one thing known to
    # be neither: the logo printed on reports.
    plain_bytes = {
        (mapper.local_table.name, column.name)
        for mapper in Base.registry.mappers
        for column in mapper.local_table.columns
        if type(column.type) is LargeBinary and not column.name.endswith("_enc")
    }
    assert plain_bytes == {("report_settings", "logo")}


# ── What the database holds ─────────────────────────────────────────────────


def test_nothing_of_the_evidence_is_readable_in_the_database(db, make_target) -> None:
    finding = _everything(db, make_target(ready=True))
    stored = _raw(db)
    assert {name for name, _ in stored} == {evidence.name(m, c) for m, c, _ in evidence.EVIDENCE}
    assert [name for name, value in stored if _shows_marker(value)] == []
    key = keys.data_key().id
    for _name, value in stored:
        if isinstance(value, bytes):
            assert value.startswith(b"RSE1" + key.encode())
        else:
            assert isinstance(value, str) and value.startswith(f"rse1.{key}.")

    # …and the application reads all of it, and the digests still hold.
    got = _read_back(db, finding)
    assert f"{MARK}-response-body naïve ✓" in got["response_body"]
    assert got["request_body"] == f"note={MARK}-request-body"
    assert ["X-Probe", f"{MARK}-request-header"] in got["request_headers"]
    assert ["X-Trace", f"{MARK}-response-header"] in got["response_headers"]
    assert got["exchange_intact"] is True and got["screenshot_intact"] is True
    assert got["screenshot"] == PNG
    file = f"%PDF-1.7 {MARK}-file".encode()
    assert got["attachment"] == got["document"] == got["report"] == file
    assert got["spec"] == got["design"] == file and got["draft"] == file + b" draft"

    found = evidence.standing(db)
    assert found.total[evidence.CURRENT] == found.stored == len(stored)


def test_a_dump_of_the_database_holds_no_readable_evidence(db, make_target) -> None:
    """Roadmap P0-11's first proof. pg_dump writes bytes as hexadecimal, so
    the marker is looked for in both forms."""
    pg_dump = shutil.which("pg_dump")
    if pg_dump is None:
        pytest.skip("no pg_dump on this machine")
    _everything(db, make_target(ready=True))
    url = get_settings().database_url.replace("postgresql+psycopg://", "postgresql://")
    tables = sorted({model.__table__.name for model, _c, _k in evidence.EVIDENCE})
    run = subprocess.run(  # noqa: S603
        [pg_dump, "--data-only", "--inserts", *[f"--table={t}" for t in tables], url],
        capture_output=True,
        timeout=120,
        check=False,
    )
    if run.returncode != 0 and b"server version mismatch" in run.stderr:
        pytest.skip("this machine's pg_dump is older than the database server")
    assert run.returncode == 0, run.stderr.decode()[-400:]
    dump = run.stdout
    assert b"INSERT INTO public.finding_exchanges" in dump and b"INSERT INTO public.reports" in dump
    assert MARK.encode() not in dump
    assert MARK.encode().hex().encode() not in dump.lower()


def test_a_run_s_checkpoint_holds_its_proof_encrypted(db, make_target) -> None:
    target = make_target(ready=True)
    found = _normalized(target, [_proof_row("/search", f"<p>{MARK}-response-body</p>")])
    held = checkpoints.to_json(found)
    assert isinstance(held["proof"], str) and MARK not in held["proof"]
    back = checkpoints.from_json(held)
    assert back.proof == found.proof
    # A checkpoint written before this holds a list, and is read as it is.
    before = {**held, "proof": [checkpoints._proof_out(p) for p in found.proof]}
    assert checkpoints.from_json(before).proof == found.proof
    # Proof that cannot be read costs the proof, not the finding.
    assert checkpoints.from_json({**held, "proof": "rse1.000000000000.AAAA"}).proof == []
    assert checkpoints.to_json(_normalized(target, []))["proof"] == []


# ── The rows from before, and a change of key ───────────────────────────────


def test_rows_from_before_are_read_and_then_encrypted(db, make_target, setting) -> None:
    finding = _everything(db, make_target(ready=True))
    before = _read_back(db, finding)
    key_rotation.decrypt_evidence(db)  # the database as an earlier version left it
    stored = _raw(db)
    # All but the letter a ready target comes with, which holds no marker.
    assert sum(_shows_marker(value) for _name, value in stored) == len(stored) - 1
    found = evidence.standing(db)
    assert found.total[evidence.PLAIN] == found.stored == len(stored)
    # Read as they are, digests intact.
    assert _read_back(db, finding) == before

    after = key_rotation.rotate_evidence(db)
    assert after.total[evidence.CURRENT] == after.stored == len(stored)
    assert [name for name, value in _raw(db) if _shows_marker(value)] == []
    assert _read_back(db, finding) == before
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "keys.rotate_evidence")).all()[-1]
    assert entry.details["rewritten"] == len(stored)
    assert entry.details["key"] == keys.data_key().id and MARK not in str(entry.details)
    # A second run writes nothing and records nothing.
    count = len(db.scalars(select(AuditLog).where(AuditLog.action == "keys.rotate_evidence")).all())
    key_rotation.rotate_evidence(db)
    assert (
        len(db.scalars(select(AuditLog).where(AuditLog.action == "keys.rotate_evidence")).all())
        == count
    )


def test_a_change_of_key_leaves_earlier_evidence_readable(db, make_target, setting) -> None:
    """Roadmap P0-11's third proof."""
    setting(data_key=KEY_A, data_key_previous="")
    finding = _everything(db, make_target(ready=True))
    before = _read_back(db, finding)
    key_a = keys.data_key().id

    setting(data_key=KEY_B, data_key_previous=KEY_A)
    assert _read_back(db, finding) == before
    found = evidence.standing(db)
    assert found.total[evidence.EARLIER] == found.stored and found.total[evidence.CURRENT] == 0

    after = key_rotation.rotate_evidence(db)
    assert after.total[evidence.CURRENT] == after.stored
    assert all(key_a not in str(value)[:40] for _name, value in _raw(db))
    # The earlier key can go.
    setting(data_key=KEY_B, data_key_previous="")
    assert _read_back(db, finding) == before


def test_evidence_under_a_key_that_is_not_held_is_counted_and_left(
    db, make_target, setting
) -> None:
    setting(data_key=KEY_A, data_key_previous="")
    finding = _everything(db, make_target(ready=True))
    stored = _raw(db)
    setting(data_key=KEY_B, data_key_previous="")
    found = evidence.standing(db)
    assert found.total[evidence.UNREADABLE] == found.stored
    after = key_rotation.rotate_evidence(db)
    assert after.total[evidence.UNREADABLE] == after.stored and _raw(db) == stored
    # What is read is not the evidence, and the digests say so.
    got = _read_back(db, finding)
    assert got["exchange_intact"] is False and got["screenshot_intact"] is False
    # The headers read as none, not as a string where a list is expected.
    db.expire_all()
    row = db.scalars(select(FindingExchange).where(FindingExchange.finding_id == finding.id)).one()
    assert row.request_headers == [] and row.response_headers == []
    assert row.response_body.startswith("rse1.")
    db.rollback()
    # With the key back, everything is.
    setting(data_key=KEY_B, data_key_previous=KEY_A)
    assert _read_back(db, finding)["exchange_intact"] is True


def test_a_run_that_stops_half_way_leaves_everything_readable(
    db, make_target, setting, monkeypatch
) -> None:
    """Roadmap, risks: "A failed run must leave data readable"."""
    finding = _everything(db, make_target(ready=True))
    before = _read_back(db, finding)
    key_rotation.decrypt_evidence(db)

    real = evidence._to_current
    seen = {"n": 0}

    def _fails_on_the_fourth(kind, stored, state):
        seen["n"] += 1
        if seen["n"] == 4:
            raise RuntimeError("the process was killed")
        return real(kind, stored, state)

    monkeypatch.setattr(evidence, "_to_current", _fails_on_the_fourth)
    with pytest.raises(RuntimeError):
        evidence.rotate(db)
    db.rollback()
    monkeypatch.setattr(evidence, "_to_current", real)

    found = evidence.standing(db)
    assert found.total[evidence.CURRENT] >= 1 and found.total[evidence.PLAIN] >= 1
    assert _read_back(db, finding) == before
    # Started again, it finishes.
    after = key_rotation.rotate_evidence(db)
    assert after.total[evidence.CURRENT] == after.stored
    assert _read_back(db, finding) == before


def test_values_in_a_later_form_are_counted_and_never_encrypted_again(db, make_target) -> None:
    """``RSE2`` and ``rse2.`` are what a later version would head its values
    with. Read by this one (a return to an earlier version), they are not
    plain values: writing again must leave them, in both directions, and
    the count must say they are there."""
    _everything(db, make_target(ready=True))
    for model, column, kind in evidence.EVIDENCE:
        table = model.__table__.name
        if kind == evidence.BYTES:
            sql = f'SET "{column}" = \'RSE2\'::bytea || substring("{column}" from 5)'
        elif kind == evidence.TEXT:
            sql = f'SET "{column}" = \'rse2\' || substring("{column}" from 5)'
        else:
            sql = (
                f"SET \"{column}\" = to_jsonb('rse2' || substring(\"{column}\" #>> '{{}}' from 5))"
            )
        db.execute(text(f'UPDATE "{table}" {sql} WHERE "{column}" IS NOT NULL'))  # noqa: S608
    db.commit()
    stored = _raw(db)
    assert stored and all(
        (value if isinstance(value, bytes) else str(value).encode())[:4] in (b"RSE2", b"rse2")
        for _name, value in stored
    )
    found = evidence.standing(db)
    assert found.total[evidence.UNREADABLE] == found.stored and found.total[evidence.PLAIN] == 0
    after = key_rotation.rotate_evidence(db)
    assert after.total[evidence.UNREADABLE] == after.stored and _raw(db) == stored
    after = key_rotation.decrypt_evidence(db)
    assert after.total[evidence.UNREADABLE] == after.stored and _raw(db) == stored
    # The headers read as none, not as a string where a list is expected.
    db.expire_all()
    row = db.scalars(select(FindingExchange)).first()
    assert row.request_headers == [] and row.response_body.startswith("rse2.")
    db.rollback()


def test_the_way_back_writes_everything_plain(db, make_target) -> None:
    finding = _everything(db, make_target(ready=True))
    before = _read_back(db, finding)
    after = key_rotation.decrypt_evidence(db)
    assert after.total[evidence.PLAIN] == after.stored
    # As a version from before this reads the columns: no decryption at all.
    row = db.execute(text("SELECT request_headers, response_body FROM finding_exchanges")).one()
    assert isinstance(row[0], list) and f"{MARK}-response-body" in row[1]
    assert bytes(db.execute(text("SELECT data FROM finding_screenshots")).scalar_one()) == PNG
    assert _read_back(db, finding) == before
    assert db.scalar(select(AuditLog).where(AuditLog.action == "keys.decrypt_evidence"))


def test_many_rows_are_gone_through_in_batches(db, make_target, monkeypatch) -> None:
    target = make_target(ready=True)
    _everything(db, target)
    user_id = target.created_by
    for n in range(9):
        data = f"file {n} {MARK}".encode()
        db.add(
            Document(
                kind=DocumentKind.ROE,
                filename=f"{n}.txt",
                content_type="text/plain",
                size=len(data),
                sha256=hashlib.sha256(data).hexdigest(),
                data=data,
                uploaded_by=user_id,
            )
        )
    db.commit()
    key_rotation.decrypt_evidence(db)
    monkeypatch.setitem(evidence.BATCH, evidence.BYTES, 4)
    said: list[tuple[str, int]] = []
    written = evidence.rotate(db, lambda column, n: said.append((column, n)))
    # Nine here, one of _everything, and the letter a ready target comes with.
    assert written["documents.data"] == 11
    assert [n for column, n in said if column == "documents.data"] == [4, 8, 11]
    assert all(MARK.encode() in d or d for d in db.scalars(select(Document.data)).all())
    assert not any(_shows_marker(v) for _n, v in _raw(db))
    assert evidence.standing(db).total[evidence.PLAIN] == 0


# ── The authorization document ──────────────────────────────────────────────


def test_the_authorization_document_is_still_held_to_its_hash(db, make_target) -> None:
    from types import SimpleNamespace

    from app import authorization

    _everything(db, make_target(ready=True))
    document = db.scalars(select(Document).where(Document.filename == "kestrel.pdf")).one()
    record = SimpleNamespace(document_id=document.id, document_sha256=document.sha256)
    assert authorization.stored_document_intact(db, record) is True
    # Changed in the database by someone who did not go through the
    # application: as plain bytes, or as a value encrypted under this key.
    for forged in (b"%PDF-1.7 another document", atrest.encrypt_bytes(b"%PDF-1.7 another")):
        db.execute(text("UPDATE documents SET data = :d"), {"d": forged})
        db.commit()
        assert authorization.stored_document_intact(db, record) is False
    assert authorization.stored_document_intact(db, SimpleNamespace(document_id=None)) is False


# ── The command and the system check ────────────────────────────────────────


def test_the_command_counts_and_encrypts_evidence(db, make_target, capsys) -> None:
    _everything(db, make_target(ready=True))
    key_rotation.decrypt_evidence(db)
    capsys.readouterr()

    assert key_rotation.main(["status"]) == 0
    said = capsys.readouterr().out
    assert "12 stored evidence value(s): 0 encrypted under the key in use" in said
    assert "finding_exchanges.response_body: 0 under an earlier key, 1 not encrypted" in said

    assert key_rotation.main(["rotate"]) == 0
    said = capsys.readouterr().out
    assert "12 stored evidence value(s): 12 encrypted under the key in use" in said
    assert MARK not in said

    assert key_rotation.main(["decrypt-evidence"]) == 2  # not without --yes
    assert key_rotation.main(["decrypt-evidence", "--yes"]) == 0
    assert "12 not encrypted" in capsys.readouterr().out


def test_the_system_check_says_how_the_evidence_stands(db, make_target, setting) -> None:
    from app import system_check

    setting(data_key=KEY_A, data_key_previous="", storage_encrypted=False)
    _everything(db, make_target(ready=True))

    row = system_check._evidence_at_rest(db)
    assert row.state == system_check.WARNING and "RS_STORAGE_ENCRYPTED" in (row.fix or "")
    assert "12 stored evidence value(s)" in row.says and keys.data_key().id in row.says
    setting(storage_encrypted=True)
    row = system_check._evidence_at_rest(db)
    assert row.state == system_check.OK and "this is not checked" in row.says

    key_rotation.decrypt_evidence(db)
    row = system_check._evidence_at_rest(db)
    assert row.state == system_check.WARNING and "12 stored evidence value(s)" in row.says
    assert "python -m app.keys rotate" in (row.fix or "")

    key_rotation.rotate_evidence(db)
    setting(data_key=KEY_B, data_key_previous="")
    row = system_check._evidence_at_rest(db)
    assert row.state == system_check.PROBLEM and "RS_DATA_KEY_PREVIOUS" in (row.fix or "")


# ── The command as a process, killed half way ───────────────────────────────


def test_the_real_command_killed_half_way_and_started_again(db, make_target) -> None:
    """The rehearsal the roadmap asks for (M6: "A failed run must leave data
    readable. It is rehearsed on a copy and can resume"), with the command as
    an operator runs it: a process of its own, killed without warning after
    its first batch. RS_REHEARSAL_SCALE makes it larger (20: 1,600 files, some
    115 megabytes)."""
    import os
    import signal
    import subprocess
    import sys
    from pathlib import Path

    scale = int(os.environ.get("RS_REHEARSAL_SCALE", "1"))
    target = make_target(ready=True)
    finding = _everything(db, target)
    user_id = target.created_by
    for n in range(40 * scale):
        data = os.urandom(96 * 1024) + f" document {n}".encode()
        db.add(
            Document(
                kind=DocumentKind.ROE,
                filename=f"rehearsal-{n}.pdf",
                content_type="application/pdf",
                size=len(data),
                sha256=hashlib.sha256(data).hexdigest(),
                data=data,
                uploaded_by=user_id,
            )
        )
        picture = os.urandom(48 * 1024)
        db.add(
            FindingAttachment(
                finding_id=finding.id,
                filename=f"rehearsal-{n}.png",
                content_type="image/png",
                size=len(picture),
                sha256=hashlib.sha256(picture).hexdigest(),
                data=picture,
                uploaded_by=user_id,
            )
        )
    db.commit()
    key_rotation.decrypt_evidence(db)
    db.commit()

    def digests() -> dict[str, str]:
        """A digest of every evidence value, as the application reads it."""
        db.expire_all()
        out: dict[str, str] = {}
        for model, column, _kind in evidence.EVIDENCE:
            attribute = getattr(model, column)
            for row_id, value in db.execute(select(model.id, attribute)):
                if value is None:
                    continue
                as_bytes = value if isinstance(value, bytes) else repr(value).encode()
                out[f"{evidence.name(model, column)}:{row_id}"] = hashlib.sha256(
                    as_bytes
                ).hexdigest()
        db.rollback()
        return out

    before = digests()
    total = evidence.standing(db).stored
    db.rollback()
    assert total == len(before) >= 80 * scale

    command = [sys.executable, "-m", "app.keys", "rotate"]
    api = Path(__file__).resolve().parents[1]
    process = subprocess.Popen(  # noqa: S603
        command, cwd=api, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    assert process.stdout is not None
    for line in process.stdout:
        if line.startswith("  documents.data:"):
            break
    process.send_signal(signal.SIGKILL)
    process.wait(timeout=30)
    assert process.returncode == -signal.SIGKILL

    half = evidence.standing(db)
    db.rollback()
    assert half.total[evidence.CURRENT] >= 4 and half.total[evidence.PLAIN] >= 40 * scale
    assert half.total[evidence.UNREADABLE] == 0
    assert digests() == before  # every value reads as it did

    again = subprocess.run(  # noqa: S603
        command, cwd=api, capture_output=True, text=True, timeout=900, check=False
    )
    assert again.returncode == 0, again.stdout + again.stderr
    assert f"{total} stored evidence value(s): {total} encrypted under the key in use" in (
        again.stdout
    )
    done = evidence.standing(db)
    db.rollback()
    assert done.total[evidence.CURRENT] == done.stored == total
    assert digests() == before
    # The files are still what their stored hashes say.
    for model in (Document, FindingAttachment):
        for sha, data in db.execute(select(model.sha256, model.data)):
            assert hashlib.sha256(data).hexdigest() == sha
