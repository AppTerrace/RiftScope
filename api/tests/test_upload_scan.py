"""Uploaded files are passed to a scanner the operator configured, and to
none where none is (app/upload_scan.py; ASVS 5.0.0 V5.4.3, roadmap package
P1-10).

The scanner of these tests is a few lines of Python written into the test's
own directory: it reads the file it is given and ends 0, 1 or 2, or sleeps,
by what the file holds, and writes down what it was started with."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import sys
import time
from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app import system_check, upload_scan, uploads
from app.config import get_settings
from app.models import AuditLog, Document, FindingAttachment
from app.rbac import Role
from tests.pieces import send_in_pieces
from tests.test_authorization import _draft, _file
from tests.test_finding_work import _attach, _manual, _png

FOUND, BREAK, SLOW = b"SCAN-TEST-REPORT-ME", b"SCAN-TEST-BREAK", b"SCAN-TEST-SLOW"

SCANNER = """
import json, os, sys, time
record, path = sys.argv[1], sys.argv[-1].rpartition("=")[2]
held = open(path, "rb").read()
with open(record, "a") as fh:
    fh.write(json.dumps({"argv": sys.argv[2:], "env": sorted(os.environ), "pid": os.getpid(),
                         "bytes": len(held)}) + "\\n")
if b"SCAN-TEST-SLOW" in held:
    time.sleep(60)
if b"SCAN-TEST-BREAK" in held:
    print("database of signatures is missing")
    sys.exit(2)
if b"SCAN-TEST-REPORT-ME" in held:
    print(path + ": Test-Signature\\x07 FOUND")
    sys.exit(1)
"""


@pytest.fixture
def scanner(tmp_path, monkeypatch):
    """Configure a scanner; returns what it wrote down each time it ran."""
    script, record = tmp_path / "scanner.py", tmp_path / "runs.jsonl"
    script.write_text(SCANNER, encoding="utf-8")

    def runs() -> list[dict]:
        if not record.exists():
            return []
        return [json.loads(line) for line in record.read_text().splitlines()]

    def configure(extra: str = "{file}", seconds: int = 20) -> None:
        command = f"{sys.executable} {script} {record} {extra}"
        monkeypatch.setattr(get_settings(), "upload_scan_command", command)
        monkeypatch.setattr(get_settings(), "upload_scan_timeout_seconds", seconds)

    configure()
    runs.configure = configure  # type: ignore[attr-defined]
    return runs


@pytest.fixture
def upload_log():
    lines: list[str] = []

    class Keep(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            lines.append(record.getMessage())

    handler = Keep(level=logging.WARNING)
    logger = logging.getLogger("riftscope.uploads")
    was_off, logger.disabled = logger.disabled, False
    logger.addHandler(handler)
    yield lines
    logger.removeHandler(handler)
    logger.disabled = was_off


def _check(data: bytes, actor=None) -> None:
    asyncio.run(upload_scan.check_bytes(data, what="attachment", actor=actor))


def _entries(db, action: str) -> list[AuditLog]:
    db.expire_all()
    return list(db.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)))


# ── Off by default ───────────────────────────────────────────────────────────


def test_with_no_scanner_configured_nothing_runs() -> None:
    assert get_settings().upload_scan_command == ""
    assert not upload_scan.configured() and upload_scan.problem() is None
    _check(FOUND)  # taken as it is: there is nothing to ask
    row = system_check._upload_scan()
    assert row.state == system_check.OFF and "ships none and contacts none" in row.says


# ── What the scanner answers ─────────────────────────────────────────────────


def test_a_file_the_scanner_passes_goes_on_and_one_it_reports_is_refused(
    db, make_user, scanner, upload_log
) -> None:
    tester = make_user(Role.TESTER)
    _check(b"an ordinary file", tester)
    assert _entries(db, "upload.scan_refused") == [] and upload_log == []

    data = b"before " + FOUND + b" after"
    with pytest.raises(HTTPException) as refused:
        _check(data, tester)
    assert refused.value.status_code == 422
    assert refused.value.detail == upload_scan.REFUSED_FOUND
    (entry,) = _entries(db, "upload.scan_refused")
    digest = hashlib.sha256(data).hexdigest()
    assert entry.actor_id == tester.id
    assert (entry.entity_type, entry.entity_id) == ("upload", digest)
    assert entry.details["what"] == "attachment" and entry.details["size"] == len(data)
    assert entry.details["sha256"] == digest
    # What the scanner printed is kept on one line, without its control characters.
    assert "Test-Signature" in entry.details["scanner_said"]
    assert entry.details["scanner_said"].isprintable()
    assert any(digest in line for line in upload_log)
    # The scanner was handed the whole file, both times.
    assert [run["bytes"] for run in scanner()] == [len(b"an ordinary file"), len(data)]


def test_a_scanner_that_fails_refuses_the_upload(db, make_user, scanner, upload_log) -> None:
    tester = make_user(Role.TESTER)
    for _ in range(3):
        with pytest.raises(HTTPException) as refused:
            _check(BREAK, tester)
        assert refused.value.status_code == 503
        assert refused.value.detail == upload_scan.REFUSED_FAILED
    # Every failure in the process log; the audit log once an hour for one person.
    assert sum("the scanner failed" in line for line in upload_log) == 3
    (entry,) = _entries(db, "upload.scan_failed")
    assert entry.actor_id == tester.id
    assert "status 2" in entry.details["why"]
    assert "database of signatures is missing" in entry.details["why"]
    assert _entries(db, "upload.scan_refused") == []


def test_a_scanner_that_does_not_finish_is_killed_and_the_upload_refused(scanner) -> None:
    scanner.configure(seconds=1)
    began = time.monotonic()
    with pytest.raises(HTTPException) as refused:
        _check(SLOW)
    assert refused.value.status_code == 503
    assert time.monotonic() - began < 15
    (run,) = scanner()
    with pytest.raises(ProcessLookupError):
        os.kill(run["pid"], 0)


@pytest.mark.parametrize(
    ("command", "says"),
    [
        ("/nonexistent/scanner --quiet {file}", "is not in the API's container"),
        ("scanner 'an unfinished quote {file}", "cannot be read as a command"),
    ],
)
def test_a_scanner_that_cannot_be_started_refuses_every_upload(monkeypatch, command, says) -> None:
    monkeypatch.setattr(get_settings(), "upload_scan_command", command)
    assert upload_scan.configured() and says in (upload_scan.problem() or "")
    with pytest.raises(HTTPException) as refused:
        _check(b"an ordinary file")
    assert refused.value.status_code == 503
    row = system_check._upload_scan()
    assert row.state == system_check.PROBLEM and "Every upload is refused" in row.says


# ── How it is started ────────────────────────────────────────────────────────


def test_the_command_is_run_without_a_shell(tmp_path, scanner) -> None:
    marker = tmp_path / "made-by-a-shell"
    scanner.configure(f"--note '$(touch {marker})' ; touch {marker} | cat `id` {{file}}")
    _check(b"an ordinary file")
    (run,) = scanner()
    # Each piece arrived as an argument, as written; nothing was carried out.
    assert run["argv"][:6] == ["--note", f"$(touch {marker})", ";", "touch", str(marker), "|"]
    assert "`id`" in run["argv"]
    assert not marker.exists()


def test_the_file_is_named_by_a_path_of_ours_where_the_command_says_or_at_the_end(
    scanner,
) -> None:
    scanner.configure("--one --file={file}")
    _check(b"an ordinary file")
    scanner.configure("--two")
    _check(b"an ordinary file")
    first, second = (run["argv"] for run in scanner())
    assert first[0] == "--one" and re.fullmatch(r"--file=/.+/rs-scan-\w+", first[1])
    assert second[0] == "--two" and re.fullmatch(r"/.+/rs-scan-\w+", second[1])
    # The temporary file is gone once the scanner has answered.
    assert not Path(second[1]).exists() and not Path(first[1].split("=", 1)[1]).exists()


def test_the_scanner_is_given_none_of_the_installation_s_settings(monkeypatch, scanner) -> None:
    monkeypatch.setenv("RS_SECRET_KEY", "k" * 40)
    monkeypatch.setenv("RS_DATA_KEY", "d" * 40)
    monkeypatch.setenv("RS_DATABASE_URL", os.environ.get("RS_DATABASE_URL", "x"))
    _check(b"an ordinary file")
    (run,) = scanner()
    assert set(run["env"]) <= {"PATH", "LANG", "TMPDIR", "LC_CTYPE"}
    assert not [name for name in run["env"] if name.startswith("RS_")]


def test_the_system_check_names_the_program_and_not_its_arguments(scanner) -> None:
    scanner.configure("--password hunter2-not-shown {file}")
    row = system_check._upload_scan()
    assert row.state == system_check.OK
    assert sys.executable in row.says and "hunter2" not in row.says + row.fix


# ── Through the application ──────────────────────────────────────────────────


def test_an_attachment_the_scanner_reports_is_not_stored(
    client, db, make_user, login, make_target, scanner
) -> None:
    target = make_target(ready=True)
    tester = make_user(Role.TESTER, email="priya@example.test")
    login(tester)
    finding = _manual(client, target)["id"]

    bad = _attach(client, finding, "notes.txt", b"see " + FOUND, kind="text/plain")
    assert bad.status_code == 422 and bad.json()["detail"] == upload_scan.REFUSED_FOUND
    assert db.scalars(select(FindingAttachment)).all() == []
    (entry,) = _entries(db, "upload.scan_refused")
    assert entry.actor_id == tester.id and entry.details["what"] == "attachment"
    # The name its sender gave it is not what is written down or handed over.
    assert "notes.txt" not in json.dumps(entry.details)
    assert not any("notes.txt" in " ".join(run["argv"]) for run in scanner())

    good = _attach(client, finding, "shot.png", _png(), kind="image/png")
    assert good.status_code == 201, good.text
    assert [a.filename for a in db.scalars(select(FindingAttachment))] == ["shot.png"]


def test_a_signed_document_goes_through_the_scanner_too(
    client, db, org, make_user, login, scanner
) -> None:
    login(make_user(Role.LEAD))
    project = _draft(client, org)
    bad = client.put(f"/api/projects/{project['id']}/roe", files={"file": _file(b"%PDF " + FOUND)})
    assert bad.status_code == 422 and bad.json()["detail"] == upload_scan.REFUSED_FOUND
    broken = client.put(f"/api/projects/{project['id']}/roe", files={"file": _file(BREAK)})
    assert broken.status_code == 503
    assert db.scalars(select(Document)).all() == []
    assert (
        client.put(f"/api/projects/{project['id']}/roe", files={"file": _file()}).status_code == 200
    )


def test_a_file_sent_in_pieces_is_scanned_before_it_is_used(
    client, db, make_user, login, staging_dir, scanner
) -> None:
    tester = make_user(Role.TESTER)
    login(tester)

    async def use(upload_id: str) -> bytes:
        given = uploads.incoming(None, upload_id, tester, uploads.APK)
        async with given.on_disk(".apk") as path:
            return Path(path).read_bytes()

    clean = bytes(range(256)) * 4
    assert asyncio.run(use(send_in_pieces(client, "apk", clean, "app.apk"))) == clean

    with pytest.raises(HTTPException) as refused:
        asyncio.run(use(send_in_pieces(client, "apk", clean + FOUND, "app.apk")))
    assert refused.value.status_code == 422
    (entry,) = _entries(db, "upload.scan_refused")
    assert entry.actor_id == tester.id and entry.details["what"] == "apk"
    # Nothing of either upload is left on disk.
    assert [p for p in staging_dir.rglob("*") if p.is_file()] == []


def test_every_upload_is_read_through_a_place_that_scans() -> None:
    """An upload is read by ``uploads.read_bounded`` or ``Incoming.on_disk``
    (app/uploads.py), or by ``documents.store_upload``: the three places that
    hand the file to the scanner. A new route that reads an upload itself
    would pass it by, and fails here."""
    app_dir = Path(upload_scan.__file__).parent
    direct = re.compile(r"await \w+(?:\.\w+)?\.read\(")
    readers = {
        str(path.relative_to(app_dir))
        for path in app_dir.rglob("*.py")
        if "scanning" not in path.parts
        for line in path.read_text(encoding="utf-8").splitlines()
        if direct.search(line)
        and "attachments.read(" not in line
        and not line.lstrip().startswith(("#", "`"))
    }
    assert readers == {"documents.py", "uploads.py"}
    for name, calls in (
        ("documents.py", "upload_scan.check_bytes("),
        ("uploads.py", "upload_scan.check_"),
    ):
        assert calls in (app_dir / name).read_text(encoding="utf-8")
