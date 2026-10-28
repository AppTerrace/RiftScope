"""Phase 6: reporting. All report kinds and formats derive from the same stored
findings (single source); English and Bahasa Indonesia from one template."""

import csv
import io
import json
import time
from datetime import UTC, datetime
from functools import lru_cache

from app.enums import EngagementStatus
from app.rbac import Role


@lru_cache(maxsize=1)
def _pdf_renderable() -> bool:
    """Whether the node + playwright + chromium toolchain can actually render a
    PDF here. The API unit-test environment is Python-only, so PDF cases are
    skipped there; the Docker image and local dev bake the toolchain in and do
    exercise them (and the Docker Compose smoke test covers the built image)."""
    from app.reporting import pdf

    try:
        pdf.html_to_pdf("<html><body>probe</body></html>")
    except Exception:
        return False
    return True


DOCX_CT = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
XLSX_CT = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def _ready_scannable_target(db, make_engagement, vuln_server):
    from app.enums import TargetStatus, VerificationMethod, VerificationStatus
    from app.models import Target, User

    eng = make_engagement(status=EngagementStatus.ACTIVE)
    eng.allow_private_ips = True
    db.commit()
    creator = db.query(User).first()
    t = Target(
        engagement_id=eng.id,
        type="web_app",
        label="Local test app",
        base_url=f"http://localhost:{vuln_server}",
        hostname="localhost",
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
    )
    db.add(t)
    db.commit()
    return t


def _scan(client, target_id):
    r = client.post(
        f"/api/targets/{target_id}/scans",
        json={"profile": "full", "intensity": "thorough"},
    )
    scan = r.json()
    client.post(f"/api/scans/{scan['id']}/approve", json={})
    deadline = time.time() + 20
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan['id']}").json()
        if s["status"] in ("completed", "awaiting_triage", "failed"):
            return
        time.sleep(0.2)
    raise AssertionError("scan did not finish")


def _scanned_engagement(client, db, make_engagement, vuln_server):
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    _scan(client, target.id)
    return target.engagement_id, target.id


def _gen(client, eng_id, kind, fmt, lang="en", base=None):
    body = {"kind": kind, "format": fmt, "lang": lang}
    if base:
        body["base_report_id"] = base
    return client.post(f"/api/engagements/{eng_id}/reports", json=body)


# ── Formats & single source ──────────────────────────────────────────────────


def test_generate_and_download_formats(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    login(make_user(Role.LEAD))
    eng_id, _ = _scanned_engagement(client, db, make_engagement, vuln_server)

    cases = [
        ("executive", "pdf", b"%PDF-", "application/pdf"),
        ("technical", "docx", b"PK\x03\x04", DOCX_CT),
        ("technical", "sarif", b"{", "application/sarif+json"),
        ("tracker", "xlsx", b"PK\x03\x04", XLSX_CT),
        ("closure", "pdf", b"%PDF-", "application/pdf"),
    ]
    for kind, fmt, magic, ctype in cases:
        if fmt == "pdf" and not _pdf_renderable():
            continue  # PDF toolchain not installed in this environment
        r = _gen(client, eng_id, kind, fmt)
        assert r.status_code == 201, f"{kind}/{fmt}: {r.text}"
        meta = r.json()
        assert meta["content_type"] == ctype
        assert meta["finding_count"] > 0
        dl = client.get(f"/api/reports/{meta['id']}/download")
        assert dl.status_code == 200
        assert dl.content.startswith(magic)
        assert meta["filename"] in dl.headers["content-disposition"]


def test_invalid_kind_format_combo(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    login(make_user(Role.LEAD))
    eng_id, _ = _scanned_engagement(client, db, make_engagement, vuln_server)
    # Closure letters don't come as a spreadsheet.
    r = _gen(client, eng_id, "closure", "csv")
    assert r.status_code == 400
    assert "closure" in r.json()["detail"].lower()


def test_sarif_is_single_source(client, make_user, login, make_engagement, db, vuln_server) -> None:
    login(make_user(Role.LEAD))
    eng_id, target_id = _scanned_engagement(client, db, make_engagement, vuln_server)
    findings = client.get(f"/api/targets/{target_id}/findings").json()

    meta = _gen(client, eng_id, "technical", "sarif").json()
    sarif = json.loads(client.get(f"/api/reports/{meta['id']}/download").content)
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == len(findings)  # exactly the stored findings, nothing invented
    assert all(r["level"] in ("error", "warning", "note") for r in results)


def test_tracker_csv_rows_match_findings(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    login(make_user(Role.LEAD))
    eng_id, target_id = _scanned_engagement(client, db, make_engagement, vuln_server)
    findings = client.get(f"/api/targets/{target_id}/findings").json()

    meta = _gen(client, eng_id, "tracker", "csv").json()
    text = client.get(f"/api/reports/{meta['id']}/download").content.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text)))
    assert len(rows) == len(findings) + 1  # + header


# ── Bilingual (one template) ─────────────────────────────────────────────────


def test_bilingual_from_one_template(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    login(make_user(Role.LEAD))
    eng_id, _ = _scanned_engagement(client, db, make_engagement, vuln_server)

    en_id = _gen(client, eng_id, "tracker", "csv", "en").json()["id"]
    id_id = _gen(client, eng_id, "tracker", "csv", "id").json()["id"]
    en = client.get(f"/api/reports/{en_id}/download")
    idn = client.get(f"/api/reports/{id_id}/download")
    en_header = en.content.decode("utf-8-sig").splitlines()[0]
    id_header = idn.content.decode("utf-8-sig").splitlines()[0]
    assert "Severity" in en_header and "Keparahan" in id_header

    # Both languages render a PDF (where the PDF toolchain is available).
    if _pdf_renderable():
        for lang in ("en", "id"):
            r = _gen(client, eng_id, "executive", "pdf", lang)
            assert r.status_code == 201
            assert client.get(f"/api/reports/{r.json()['id']}/download").content.startswith(
                b"%PDF-"
            )


# ── Delta (diff against a prior report) ──────────────────────────────────────


def test_delta_detects_changes(client, make_user, login, make_engagement, db, vuln_server) -> None:
    from datetime import date, timedelta

    login(make_user(Role.LEAD))
    eng_id, target_id = _scanned_engagement(client, db, make_engagement, vuln_server)

    base = _gen(client, eng_id, "tracker", "json").json()  # snapshot of the baseline
    # Accept the risk on one finding, so the next delta sees a change.
    fid = client.get(f"/api/targets/{target_id}/findings").json()[0]["id"]
    until = (date.today() + timedelta(days=30)).isoformat()
    assert client.post(f"/api/findings/{fid}/risk-accept", json={"until": until}).status_code == 200

    meta = _gen(client, eng_id, "delta", "json", base=base["id"])
    assert meta.status_code == 201, meta.text
    payload = json.loads(client.get(f"/api/reports/{meta.json()['id']}/download").content)
    assert payload["delta"]["counts"]["newly_accepted"] >= 1
    assert payload["base"] is not None


# ── API basics ───────────────────────────────────────────────────────────────


def test_list_and_audit(client, make_user, login, make_engagement, db, vuln_server) -> None:
    login(make_user(Role.ADMIN))
    eng_id, _ = _scanned_engagement(client, db, make_engagement, vuln_server)
    _gen(client, eng_id, "executive", "json")
    _gen(client, eng_id, "technical", "sarif")

    reports = client.get(f"/api/engagements/{eng_id}/reports").json()
    assert len(reports) == 2
    assert all(r["generated_by_name"] for r in reports)
    actions = [e["action"] for e in client.get("/api/audit?limit=50").json()]
    assert "report.generate" in actions


def test_download_requires_auth(client, make_user, login, make_engagement, db, vuln_server) -> None:
    login(make_user(Role.LEAD))
    eng_id, _ = _scanned_engagement(client, db, make_engagement, vuln_server)
    rid = _gen(client, eng_id, "executive", "json").json()["id"]

    from fastapi.testclient import TestClient

    from app.main import create_app

    anon = TestClient(create_app())
    assert anon.get(f"/api/reports/{rid}/download").status_code == 401
