"""Phase 6: reporting. All report kinds and formats derive from the same stored
findings (single source); English and Bahasa Indonesia from one template."""

import csv
import io
import json
import time
from datetime import UTC, datetime

from app.enums import ProjectStatus
from app.rbac import Role

DOCX_CT = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
XLSX_CT = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def _ready_scannable_target(db, make_project, vuln_server):
    from app.enums import TargetStatus, VerificationMethod, VerificationStatus
    from app.models import Target, User

    eng = make_project(status=ProjectStatus.ACTIVE)
    eng.allow_private_ips = True
    db.commit()
    creator = db.query(User).first()
    t = Target(
        project_id=eng.id,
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
    deadline = time.time() + 60
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan['id']}").json()
        if s["status"] in ("completed", "failed"):
            return
        time.sleep(0.2)
    raise AssertionError("scan did not finish")


def _scanned_project(client, db, make_project, vuln_server):
    target = _ready_scannable_target(db, make_project, vuln_server)
    _scan(client, target.id)
    return target.project_id, target.id


def _gen(client, eng_id, kind, fmt, lang="en", base=None):
    body = {"kind": kind, "format": fmt, "lang": lang}
    if base:
        body["base_report_id"] = base
    return client.post(f"/api/projects/{eng_id}/reports", json=body)


# ── Formats & single source ──────────────────────────────────────────────────


def test_generate_and_download_formats(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    login(make_user(Role.LEAD))
    eng_id, _ = _scanned_project(client, db, make_project, vuln_server)
    # A report is released once a person has signed off each finding of its
    # body (app/signoff.py): the scan's own are signed off here, one by one.
    held = client.get("/api/findings?awaiting=true&limit=200").json()
    assert held
    for f in held:
        assert client.post(f"/api/findings/{f['id']}/sign-off").status_code == 200, f["title"]

    cases = [
        ("executive", "pdf", b"%PDF-", "application/pdf"),
        ("technical", "docx", b"PK\x03\x04", DOCX_CT),
        ("technical", "sarif", b"{", "application/sarif+json"),
        ("tracker", "xlsx", b"PK\x03\x04", XLSX_CT),
        ("closure", "pdf", b"%PDF-", "application/pdf"),
    ]
    for kind, fmt, magic, ctype in cases:
        r = _gen(client, eng_id, kind, fmt)
        assert r.status_code == 201, f"{kind}/{fmt}: {r.text}"
        meta = r.json()
        assert meta["content_type"] == ctype
        assert meta["finding_count"] > 0
        dl = client.get(f"/api/reports/{meta['id']}/download")
        assert dl.status_code == 200
        assert dl.content.startswith(magic)
        # A generated report is a draft, and its file says so in its name;
        # released, it is handed out under the name it was given.
        stem, _, ext = meta["filename"].partition(".")
        assert f'filename="{stem}-draft.{ext}"' in dl.headers["content-disposition"]
        assert client.post(f"/api/reports/{meta['id']}/release").status_code == 200
        dl = client.get(f"/api/reports/{meta['id']}/download")
        assert dl.content.startswith(magic)
        assert meta["filename"] in dl.headers["content-disposition"]


def test_invalid_kind_format_combo(client, make_user, login, make_project, db, vuln_server) -> None:
    login(make_user(Role.LEAD))
    eng_id, _ = _scanned_project(client, db, make_project, vuln_server)
    # Closure letters don't come as a spreadsheet.
    r = _gen(client, eng_id, "closure", "csv")
    assert r.status_code == 400
    assert "closure" in r.json()["detail"].lower()


def test_sarif_is_single_source(client, make_user, login, make_project, db, vuln_server) -> None:
    login(make_user(Role.LEAD))
    eng_id, target_id = _scanned_project(client, db, make_project, vuln_server)
    findings = client.get(f"/api/targets/{target_id}/findings").json()

    meta = _gen(client, eng_id, "technical", "sarif").json()
    sarif = json.loads(client.get(f"/api/reports/{meta['id']}/download").content)
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == len(findings)  # exactly the stored findings, nothing invented
    # A lead is a result to be reviewed, with no level; a finding has its level.
    leads = [r for r in results if r.get("kind") == "review"]
    assert len(leads) == sum(1 for f in findings if f["lead"]) > 0
    assert all(r["level"] == "none" for r in leads)
    assert all(r["level"] in ("error", "warning", "note") for r in results if r not in leads)
    # The report's file and the findings' own export name each finding the
    # same way: the same rule, the same fingerprint under the same key.
    own = client.get(f"/api/targets/{target_id}/findings.sarif?unresolved=false").json()
    theirs = {r["properties"]["id"]: r for r in own["runs"][0]["results"]}
    assert set(theirs) == {r["properties"]["id"] for r in results}
    for r in results:
        twin = theirs[r["properties"]["id"]]
        assert r["ruleId"] == twin["ruleId"]
        assert r["partialFingerprints"] == twin["partialFingerprints"] != {}


def test_tracker_csv_rows_match_findings(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    login(make_user(Role.LEAD))
    eng_id, target_id = _scanned_project(client, db, make_project, vuln_server)
    findings = client.get(f"/api/targets/{target_id}/findings").json()

    meta = _gen(client, eng_id, "tracker", "csv").json()
    text = client.get(f"/api/reports/{meta['id']}/download").content.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text)))
    # A tracker holds what is established: a lead is nobody's task yet.
    assert len(rows) == sum(1 for f in findings if not f["lead"]) + 1  # + header


# ── Bilingual (one template) ─────────────────────────────────────────────────


def test_bilingual_from_one_template(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    login(make_user(Role.LEAD))
    eng_id, _ = _scanned_project(client, db, make_project, vuln_server)

    en_id = _gen(client, eng_id, "tracker", "csv", "en").json()["id"]
    id_id = _gen(client, eng_id, "tracker", "csv", "id").json()["id"]
    en = client.get(f"/api/reports/{en_id}/download")
    idn = client.get(f"/api/reports/{id_id}/download")
    en_header = en.content.decode("utf-8-sig").splitlines()[0]
    id_header = idn.content.decode("utf-8-sig").splitlines()[0]
    assert "Severity" in en_header and "Keparahan" in id_header

    # Both languages render a PDF.
    for lang in ("en", "id"):
        r = _gen(client, eng_id, "executive", "pdf", lang)
        assert r.status_code == 201
        assert client.get(f"/api/reports/{r.json()['id']}/download").content.startswith(b"%PDF-")


# ── Delta (diff against a prior report) ──────────────────────────────────────


def test_delta_detects_changes(client, make_user, login, make_project, db, vuln_server) -> None:
    from datetime import date, timedelta

    login(make_user(Role.LEAD))
    eng_id, target_id = _scanned_project(client, db, make_project, vuln_server)

    base = _gen(client, eng_id, "tracker", "json").json()  # snapshot of the baseline
    # Accept the risk on one finding, so the next delta sees a change.
    listed = client.get(f"/api/targets/{target_id}/findings").json()
    fid = next(f["id"] for f in listed if not f["lead"])  # one a report carries
    until = (date.today() + timedelta(days=30)).isoformat()
    assert (
        client.post(
            f"/api/findings/{fid}/risk-accept",
            json={"until": until, "reason": "Compensating control"},
        ).status_code
        == 200
    )

    meta = _gen(client, eng_id, "delta", "json", base=base["id"])
    assert meta.status_code == 201, meta.text
    payload = json.loads(client.get(f"/api/reports/{meta.json()['id']}/download").content)
    assert payload["delta"]["counts"]["newly_accepted"] >= 1
    assert payload["base"] is not None


# ── API basics ───────────────────────────────────────────────────────────────


def test_list_and_audit(client, make_user, login, make_project, db, vuln_server) -> None:
    login(make_user(Role.ADMIN))
    eng_id, _ = _scanned_project(client, db, make_project, vuln_server)
    _gen(client, eng_id, "executive", "json")
    _gen(client, eng_id, "technical", "sarif")

    reports = client.get(f"/api/projects/{eng_id}/reports").json()
    assert len(reports) == 2
    assert all(r["generated_by_name"] for r in reports)
    actions = [e["action"] for e in client.get("/api/audit?limit=50").json()["items"]]
    assert "report.generate" in actions


def test_download_requires_auth(client, make_user, login, make_project, db, vuln_server) -> None:
    login(make_user(Role.LEAD))
    eng_id, _ = _scanned_project(client, db, make_project, vuln_server)
    rid = _gen(client, eng_id, "executive", "json").json()["id"]

    from fastapi.testclient import TestClient

    from app.main import create_app

    anon = TestClient(create_app())
    assert anon.get(f"/api/reports/{rid}/download").status_code == 401


# ── What the November 2026 review found the reports getting wrong ────────────


def test_coverage_says_what_the_latest_scan_of_each_target_did(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    """Every scanned target's row read: last scan "—", 0 checks, 0 requests —
    a comparison of a scan's id with the scan itself was never true."""
    login(make_user(Role.LEAD))
    eng_id, target_id = _scanned_project(client, db, make_project, vuln_server)
    scan = client.get(f"/api/targets/{target_id}/scans").json()[0]

    meta = _gen(client, eng_id, "technical", "json").json()
    payload = json.loads(client.get(f"/api/reports/{meta['id']}/download").content)
    coverage = payload["coverage"]
    (row,) = coverage["targets"]
    assert row["scans"] == 1 and row["last_scan_at"] is not None
    assert row["latest_profile"] == "full" and row["latest_intensity"] == "thorough"
    assert row["latest_requests"] == scan["requests_made"] > 0
    assert row["latest_checks"] >= 10
    assert coverage["requests_latest"] == row["latest_requests"]
    assert coverage["checks"] == row["latest_checks"]


def test_a_second_rendition_of_a_delta_compares_with_the_same_report_as_the_first(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    """The delta in English, then in Indonesian: the second used the first as
    its base — today's state against today's — and read "no changes"."""
    from datetime import date, timedelta

    login(make_user(Role.LEAD))
    eng_id, target_id = _scanned_project(client, db, make_project, vuln_server)
    baseline = _gen(client, eng_id, "tracker", "json").json()
    listed = client.get(f"/api/targets/{target_id}/findings").json()
    fid = next(f["id"] for f in listed if not f["lead"])  # one a report carries
    until = (date.today() + timedelta(days=30)).isoformat()
    assert (
        client.post(
            f"/api/findings/{fid}/risk-accept",
            json={"until": until, "reason": "Compensating control"},
        ).status_code
        == 200
    )

    first = _gen(client, eng_id, "delta", "json", lang="en").json()
    second = _gen(client, eng_id, "delta", "json", lang="id").json()
    assert first["base_report_id"] == second["base_report_id"] == baseline["id"]
    for meta in (first, second):
        payload = json.loads(client.get(f"/api/reports/{meta['id']}/download").content)
        assert payload["delta"]["counts"]["newly_accepted"] == 1

    # A report of another kind generated since is the latest prior report, as
    # ever: a delta against it truthfully reports no change.
    latest = _gen(client, eng_id, "technical", "json").json()
    quiet = _gen(client, eng_id, "delta", "json").json()
    assert quiet["base_report_id"] == latest["id"]
    payload = json.loads(client.get(f"/api/reports/{quiet['id']}/download").content)
    assert payload["delta"]["counts"]["newly_accepted"] == 0

    # And once something changes, the next delta is against the last one.
    rows = client.get(f"/api/targets/{target_id}/findings").json()
    other = next(r["id"] for r in rows if r["id"] != fid and r["status"] == "open")
    assert (
        client.post(
            f"/api/findings/{other}/risk-accept",
            json={"until": until, "reason": "Compensating control"},
        ).status_code
        == 200
    )
    later = _gen(client, eng_id, "delta", "json").json()
    assert later["base_report_id"] == quiet["id"]


def test_the_closure_letter_accounts_for_every_confirmed_finding() -> None:
    """ "5 identified, 1 remediated, 0 accepted … no further testing": four
    findings unaccounted for, one of them not a finding at all."""
    from app.reporting.dataset import _stats
    from app.reporting.i18n import closure_summary

    def f(status: str) -> dict:
        return {
            "status": status,
            "severity": "medium",
            "priority": None,
            "cvss4_score": 5.0,
            "confidence": "high",
        }

    stats = _stats([f("open"), f("open"), f("confirmed"), f("false_positive"), f("closed")])
    assert stats["total"] == 5 and stats["confirmed"] == 4
    assert stats["confirmed"] == stats["resolved"] + stats["risk_accepted"] + stats["open"]
    text = closure_summary("en", stats)
    assert text.startswith("A total of 4 finding(s) were confirmed. 1 have been remediated")
    assert "3 remain open at the date of this letter" in text
    assert text.endswith("No further testing is authorized under this project.")
    assert "3 masih terbuka" in closure_summary("id", stats)

    done = _stats([f("closed"), f("risk_accepted"), f("false_positive")])
    assert "None remain open." in closure_summary("en", done)
    assert "not seen by the most recent scan" not in closure_summary("en", done)
    # What the latest scan did not see was neither fixed nor verified: said so.
    assert "2 finding(s) reported earlier were not seen" in closure_summary(
        "en", {**done, "not_observed": 2}
    )


def test_a_closure_letter_with_open_findings_says_so_in_every_format(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    login(make_user(Role.LEAD))
    eng_id, _ = _scanned_project(client, db, make_project, vuln_server)
    from app.models import Project
    from app.reporting.dataset import build_dataset
    from app.reporting.html import DOCUMENT_CSP, render_html

    dataset = build_dataset(db, db.get(Project, eng_id), "en", make_user(Role.TESTER))
    stats = dataset["stats"]
    assert stats["open"] > 0
    page = render_html(dataset, "closure", "en")
    assert f"{stats['open']} remain open at the date of this letter" in page
    assert f"<b>{stats['confirmed']}</b>" in page
    # The window is two instants in UTC shown as days: the letter says which.
    assert "(UTC)" in page
    # And the document itself allows nothing to run or load.
    assert f'content="{DOCUMENT_CSP}"' in page and "script-src" not in DOCUMENT_CSP

    docx = _gen(client, eng_id, "closure", "docx")
    assert docx.status_code == 201, docx.text


def test_the_pdf_renderer_runs_no_script_and_fetches_nothing() -> None:
    """The report holds what targets sent. Every value is escaped where it is
    written; this is what happens on the day one is not."""
    import http.server
    import io
    import tempfile
    import threading

    import pypdf

    from app.reporting import pdf

    hits: list[str] = []

    class Seen(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"x")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Seen)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as local:
        local.write("LOCAL-FILE-MARKER")
    try:
        hostile = (
            "<!doctype html><html><head><meta charset=utf-8></head><body><h1>Report</h1>"
            f'<script>document.body.innerHTML="SCRIPT-RAN";fetch("http://127.0.0.1:{port}/js")'
            f'</script><img src="http://127.0.0.1:{port}/img">'
            f'<iframe src="file://{local.name}"></iframe>'
            f'<link rel=stylesheet href="http://127.0.0.1:{port}/css"><p>the-end</p></body></html>'
        )
        data = pdf.html_to_pdf(hostile)
    finally:
        server.shutdown()
        server.server_close()
    text = "".join(p.extract_text() or "" for p in pypdf.PdfReader(io.BytesIO(data)).pages)
    assert "the-end" in text and "Report" in text
    assert "SCRIPT-RAN" not in text and "LOCAL-FILE-MARKER" not in text
    assert hits == []


def test_a_report_names_the_engine_of_an_apk_finding() -> None:
    from app.reporting.i18n import t

    assert t("en", "engine.apk") == "APK analysis" and t("id", "engine.apk") == "Analisis APK"
