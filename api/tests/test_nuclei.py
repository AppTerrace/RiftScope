"""Nuclei engine wiring: command flags, templates resolution, availability, the
per-scan opt-in in the planner, and the API's engine-availability report. The
binary is never executed here — subprocess is faked."""

import io
import json
import os
import tarfile
import tempfile
import zipfile as _zip
from types import SimpleNamespace

import pytest

from app.config import get_settings
from app.enums import ScanEngine, ScanIntensity, ScanProfile
from app.enums import TestClass as _TC
from app.scanning import engines, nuclei
from app.scanning.engines import NucleiEngine
from app.scanning.planner import build_plan


def test_command_is_airgapped_and_proxied() -> None:
    cmd = NucleiEngine().command("http://t/", "http://127.0.0.1:9", "/tpl")
    assert "-proxy" in cmd and "http://127.0.0.1:9" in cmd
    assert "-templates" in cmd and "/tpl" in cmd
    assert "-disable-update-check" in cmd  # never fetch templates at runtime
    assert "-no-interactsh" in cmd  # no external OOB server
    assert "-dast=false" in cmd  # non-destructive only


def test_run_unavailable_without_binary() -> None:
    # Nuclei isn't installed in the test image.
    result = NucleiEngine().run("http://t/", "http://127.0.0.1:9", templates_dir="/tpl")
    assert result.available is False and "not installed" in result.detail


def test_run_needs_templates(monkeypatch) -> None:
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    result = NucleiEngine().run("http://t/", "http://127.0.0.1:9", templates_dir=None)
    assert result.available is False and "templates" in result.detail


def test_run_parses_jsonl(monkeypatch) -> None:
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    line = json.dumps(
        {
            "template-id": "CVE-2021-41773",
            "info": {
                "name": "Apache 2.4.49 Path Traversal",
                "severity": "critical",
                "classification": {
                    "cwe-id": ["CWE-22"],
                    "cve-id": ["cve-2021-41773"],
                    "cvss-metrics": "CVSS:3.1/..",
                },
            },
            "matched-at": "http://t/cgi-bin/.%2e/",
        }
    )
    monkeypatch.setattr(
        engines.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=line + "\n", stderr="")
    )
    result = NucleiEngine().run("http://t/", "http://127.0.0.1:9", templates_dir="/tpl")
    assert result.available is True and len(result.findings) == 1
    f = result.findings[0]
    assert f.engine == ScanEngine.NUCLEI and f.cwe == "CWE-22"
    assert f.cve == "CVE-2021-41773"
    assert f.severity.value == "critical" and f.endpoint.startswith("/cgi-bin")


def test_resolve_templates_from_configured_dir(monkeypatch) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "a.yaml"), "w") as fh:
            fh.write("id: x\n")
        monkeypatch.setattr(get_settings(), "nuclei_templates_dir", tmp)
        assert nuclei.resolve_templates_dir(db=None) == tmp


def test_resolve_templates_extracts_bundle_archive(monkeypatch) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        # Build a tiny templates tarball like a nuclei_templates bundle would carry.
        tdir = os.path.join(tmp, "src")
        os.makedirs(os.path.join(tdir, "http"))
        with open(os.path.join(tdir, "http", "t.yaml"), "w") as fh:
            fh.write("id: demo\n")
        archive = os.path.join(tmp, "templates.tar.gz")
        with tarfile.open(archive, "w:gz") as tf:
            tf.add(tdir, arcname=".")

        monkeypatch.setattr(get_settings(), "nuclei_templates_dir", "")
        monkeypatch.setattr(nuclei.offline_service, "active_content_path", lambda db, kind: archive)
        resolved = nuclei.resolve_templates_dir(db=None)
        assert resolved and os.path.isdir(resolved)
        assert os.path.exists(os.path.join(resolved, "http", "t.yaml"))
        # Second call is cached (marker present), still valid.
        assert nuclei.resolve_templates_dir(db=None) == resolved


def test_availability_false_without_binary(monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "nuclei_templates_dir", "")
    monkeypatch.setattr(nuclei.offline_service, "active_content_path", lambda db, kind: None)
    avail = nuclei.availability(db=None)
    assert avail["available"] is False and avail["templates"] is False


def _target():
    return SimpleNamespace(hostname="example.test")


def test_planner_includes_nuclei_only_when_requested_and_available() -> None:
    base = build_plan(ScanProfile.FULL, ScanIntensity.THOROUGH, _target())
    assert _TC.NUCLEI not in base.test_classes

    off = build_plan(
        ScanProfile.FULL, ScanIntensity.THOROUGH, _target(), use_nuclei=True, nuclei_available=False
    )
    assert _TC.NUCLEI not in off.test_classes  # requested but not runnable

    on = build_plan(
        ScanProfile.FULL, ScanIntensity.THOROUGH, _target(), use_nuclei=True, nuclei_available=True
    )
    assert _TC.NUCLEI in on.test_classes
    assert on.estimated_requests > base.estimated_requests


def test_scan_engines_endpoint(client, make_user, login) -> None:
    login(make_user(__import__("app.rbac", fromlist=["Role"]).Role.TESTER))
    r = client.get("/api/system/scan-engines")
    assert r.status_code == 200
    assert r.json()["nuclei"]["available"] is False  # no binary in test image


# ── direct templates upload ──────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _isolated_offline(monkeypatch, tmp_path):
    """Keep each test's uploaded/extracted templates in a fresh dir, and default the
    bundle lookup to absent (tests that need it override this)."""
    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path))
    monkeypatch.setattr(get_settings(), "nuclei_templates_dir", "")
    monkeypatch.setattr(nuclei.offline_service, "active_content_path", lambda db, kind: None)


def _templates_zip(entries=("http/cves/demo.yaml",)) -> bytes:
    buf = io.BytesIO()
    with _zip.ZipFile(buf, "w") as zf:
        for e in entries:
            zf.writestr(e, "id: demo\ninfo:\n  name: demo\n")
    return buf.getvalue()


def test_store_uploaded_archive_and_resolve() -> None:
    meta = nuclei.store_uploaded_archive(_templates_zip(), "nuclei-templates.zip")
    assert meta["count"] == 1 and meta["filename"] == "nuclei-templates.zip"
    assert nuclei.resolve_templates_dir(db=None) == nuclei.uploaded_dir()
    avail = nuclei.availability(db=None)
    assert avail["templates"] is True and avail["source"] == "uploaded" and avail["count"] == 1


def test_store_rejects_non_archive_and_empty() -> None:
    with pytest.raises(ValueError, match="archive"):
        nuclei.store_uploaded_archive(b"x", "notes.txt")
    with pytest.raises(ValueError, match="templates"):
        nuclei.store_uploaded_archive(_templates_zip(entries=("readme.md",)), "x.zip")


def test_clear_uploaded() -> None:
    nuclei.store_uploaded_archive(_templates_zip(), "t.zip")
    assert nuclei.clear_uploaded() is True
    assert nuclei.resolve_templates_dir(db=None) is None
    assert nuclei.clear_uploaded() is False  # idempotent


def test_upload_endpoint_requires_admin_and_works(client, make_user, login) -> None:
    from app.rbac import Role

    login(make_user(Role.LEAD))  # scans:run but not system:manage
    deny = client.post(
        "/api/system/nuclei-templates",
        files={"file": ("t.zip", _templates_zip(), "application/zip")},
    )
    assert deny.status_code == 403

    login(make_user(Role.ADMIN, email="admin2@example.test"))
    ok = client.post(
        "/api/system/nuclei-templates",
        files={"file": ("nuclei-templates.zip", _templates_zip(), "application/zip")},
    )
    assert ok.status_code == 200, ok.text
    body = ok.json()
    assert body["templates"] is True and body["source"] == "uploaded"

    # Reflected by the engines endpoint (binary still absent here, so not "available").
    engines_status = client.get("/api/system/scan-engines").json()["nuclei"]
    assert engines_status["templates"] is True and engines_status["count"] == 1

    # A non-archive upload is rejected.
    bad = client.post(
        "/api/system/nuclei-templates", files={"file": ("x.txt", b"nope", "text/plain")}
    )
    assert bad.status_code == 422

    removed = client.delete("/api/system/nuclei-templates").json()
    assert removed["templates"] is False
    assert client.get("/api/audit/verify").json()["ok"] is True
