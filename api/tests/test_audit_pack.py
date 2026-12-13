"""The audit pack (app/reporting/audit_pack.py): one zip an auditor can be
handed. A project with a record of every kind — a signed Rules of Engagement,
a target with a login and a further account, a scan that ran and one that was
rejected, a mark on the coverage matrix, a mapping a person approved, a
report — and what its pack holds, what it does not, who may have it, and
that making it is on record.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile

from sqlalchemy import select

from app.models import AuditLog, Finding, Project
from app.rbac import Role
from tests.roles_app import PASSWORDS, Shop, serving
from tests.test_target_identities import _account, _finished, _login, _scan, _target

_PDF = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"


def _unpacked(body: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        assert archive.testzip() is None
        return {name: archive.read(name) for name in archive.namelist()}


def test_an_audit_pack_holds_who_decided_what_and_no_secret(
    client, make_user, login, make_project, db
) -> None:
    with serving(Shop(logout_ends=False)) as shop:
        target = _target(db, make_project, shop.port)
        project_id = target.project_id
        c = login(make_user(Role.ADMIN, email="admin@example.test"))
        # The project is active: its signed document changes with an amendment.
        roe = c.post(
            f"/api/projects/{project_id}/authorization",
            files={"file": ("Rules of Engagement.pdf", _PDF, "application/pdf")},
            data={"terms": json.dumps({"note": "the signed Rules of Engagement, as a PDF"})},
        )
        assert roe.status_code == 201, roe.text
        assert (
            c.put(f"/api/targets/{target.id}/auth", json=_login(shop, "admin")).status_code == 200
        )
        _account(c, target, shop, "alice")

        # A scan that ran, and one that was planned and rejected.
        ran = _scan(c, target)
        assert c.post(f"/api/scans/{ran['id']}/approve", json={}).status_code == 200
        assert _finished(c, ran["id"])["status"] == "completed"
        refused = _scan(c, target)
        r = c.post(f"/api/scans/{refused['id']}/reject", json={"note": "not in this window"})
        assert r.status_code == 200, r.text

        # A person's mark on the coverage matrix, a finding's status changed,
        # a mapping proposed and approved, and a report.
        r = c.put(f"/api/targets/{target.id}/methodology/WSTG-SESS-06", json={"status": "tested"})
        assert r.status_code == 200, r.text
        db.expire_all()
        finding = db.scalars(
            select(Finding).where(Finding.target_id == target.id, Finding.cwe == "CWE-862")
        ).first()
        assert finding is not None
        r = c.patch(f"/api/findings/{finding.id}", json={"status": "confirmed"})
        assert r.status_code == 200, r.text
        proposal = c.post(
            "/api/ai/proposals", json={"agent": "compliance", "subject_id": str(finding.id)}
        ).json()
        assert c.post(f"/api/ai/proposals/{proposal['id']}/approve").status_code == 200
        r = c.post(
            f"/api/projects/{project_id}/reports",
            json={"kind": "tracker", "format": "csv", "lang": "en"},
        )
        assert r.status_code == 201, r.text

        got = c.get(f"/api/projects/{project_id}/audit-pack.zip?lang=id")
        assert got.status_code == 200, got.text
        assert got.headers["content-type"] == "application/zip"
        assert "audit-pack-" in got.headers["content-disposition"]
        files = _unpacked(got.content)
        manifest = json.loads(files["manifest.json"])

        # Every part is there.
        for part in (
            "index.html",
            "01-authorization/authorization.json",
            "01-authorization/roe/Rules of Engagement.pdf",
            "03-scans/scans.json",
            "03-scans/pentests.json",
            "03-scans/ai-proposals.json",
            "05-findings/tracker.csv",
            "05-findings/tracker.xlsx",
            "05-findings/findings.json",
            "05-findings/standards.json",
            "06-reports/reports.json",
            "07-audit-log/audit-log.json",
            "07-audit-log/audit-log.csv",
        ):
            assert part in files, part
        assert files["01-authorization/roe/Rules of Engagement.pdf"] == _PDF
        assert any(name.startswith("02-targets/127.0.0.1/") for name in files)
        assert any(name.startswith("04-coverage/") for name in files)
        assert len([n for n in files if n.startswith("06-reports/") and n.endswith(".csv")]) == 1

        # The manifest lists every file but itself, with the hash each has.
        listed = {f["path"]: f for f in manifest["files"]}
        assert set(listed) == set(files) - {"manifest.json"}
        for path, entry in listed.items():
            assert entry["sha256"] == hashlib.sha256(files[path]).hexdigest(), path
            assert entry["size"] == len(files[path])
        assert manifest["audit_chain"]["verified"] is True
        assert "satu rantai untuk seluruh instalasi" in manifest["audit_chain"]["note"]
        assert manifest["counts"]["scans"] == 2 and manifest["counts"]["roe_document"] == 1
        index = files["index.html"].decode()
        assert "Paket audit" in index and "rantai audit instalasi terverifikasi" in index

        # Who decided: the RoE's uploader, the scan's approver, the rejection.
        authorization = json.loads(files["01-authorization/authorization.json"])
        document = authorization["rules_of_engagement"]["document"]
        assert document["sha256"] == hashlib.sha256(_PDF).hexdigest()
        assert "admin@example.test" in document["uploaded_by"]
        scans = json.loads(files["03-scans/scans.json"])
        assert [s["status"] for s in scans] == ["completed", "rejected"]
        assert "admin@example.test" in scans[0]["approved_by"] and scans[0]["approved_at"]
        assert scans[1]["decision_note"] == "not in this window"
        whole = json.loads(files[f"03-scans/0001-{ran['id']}.json"])
        assert whole["plan"]["accounts"][1]["label"] == "alice" and whole["plan"]["notes"]
        assert whole["coverage"]["access_matrix"]["complete"] is True

        # The target: how its scans sign in, by kind and label alone.
        shown = json.loads(files["02-targets/127.0.0.1/target.json"])
        assert shown["login"]["kind"] == "form"
        assert shown["login"]["further_accounts"] == [
            {"label": "alice", "rank": 10, "kind": "form"}
        ]
        assert shown["ownership"]["status"] == "verified"

        # A finding carries its history from the audit log, and its proof.
        index_of = {f["id"]: f["ref"] for f in json.loads(files["05-findings/findings.json"])}
        kept = json.loads(files[f"05-findings/{index_of[str(finding.id)]}.json"])
        assert kept["status"] == "confirmed"
        actions = [h["action"] for h in kept["history"]]
        assert "finding.update" in actions or any(a.startswith("finding.") for a in actions)
        assert kept["proof"] and kept["proof"][0]["role"] == "proof"
        assert kept["compliance"]  # the mapping a person approved
        # Each mapping with the standard's version and where it came from,
        # and the pack's own list of the standards and versions used.
        issued = {(m["standard"], m["version"]): m for m in kept["mappings"]}
        approved = [m for m in kept["mappings"] if m["origin"] == "ai_approved"]
        assert approved and all(m["version"] and m["basis"] for m in approved)
        used = json.loads(files["05-findings/standards.json"])
        assert set(issued) <= {(e["standard"], e["version"]) for e in used}
        # A stored report is listed with the standards it was issued under.
        [newest] = json.loads(files["06-reports/reports.json"])["newest_of_each_kind"]
        assert newest["standards"] and ("owasp_top10", "2025") in {
            (e["standard"], e["version"]) for e in newest["standards"]
        }
        proposals = json.loads(files["03-scans/ai-proposals.json"])
        assert proposals[0]["status"] == "applied" or proposals[0]["reviewed_by"]
        marks = json.dumps(json.loads(next(v for k, v in files.items() if k.startswith("04-"))))
        assert "WSTG-SESS-06" in marks

        # The project's audit entries, each with its place in the chain.
        entries = json.loads(files["07-audit-log/audit-log.json"])
        assert {"scan.approve", "scan.reject"} <= {e["action"] for e in entries}
        assert all(len(e["hash"]) == 64 and len(e["prev_hash"]) == 64 for e in entries)

        # No stored secret is in any file: no password, no session of the scan.
        everything = b"\n".join(files.values())
        for secret in (*PASSWORDS.values(), *shop.sessions):
            assert secret.encode() not in everything, secret
        assert b"auth_secret" not in everything and b"password_hash" not in everything

        # Making it is on record, with the hash of the manifest that was handed over.
        db.expire_all()
        made = db.scalars(
            select(AuditLog).where(AuditLog.action == "project.audit_pack").order_by(AuditLog.id)
        ).all()
        assert len(made) == 1
        assert (
            made[0].details["manifest_sha256"] == hashlib.sha256(files["manifest.json"]).hexdigest()
        )
        assert made[0].details["files"] == len(listed) and made[0].details["lang"] == "id"
        # A pack made again says that the first was made.
        again = _unpacked(c.get(f"/api/projects/{project_id}/audit-pack.zip").content)
        later = json.loads(again["07-audit-log/audit-log.json"])
        assert [e["action"] for e in later][-1] == "project.audit_pack"
        assert "Audit pack" in again["index.html"].decode()  # English, where none is asked for

        # Who may have it: whoever may generate reports and read the audit log.
        for role, expected in ((Role.CLIENT_VIEWER, 403), (Role.DEVELOPER, 403), (Role.LEAD, 200)):
            other = login(make_user(role, email=f"{role.value.lower()}-pack@example.test"))
            r = other.get(f"/api/projects/{project_id}/audit-pack.zip")
            assert r.status_code == expected, (role, r.status_code)
        assert c.get(f"/api/projects/{project_id}/audit-pack.zip?lang=fr").status_code == 422
        assert db.get(Project, project_id) is not None


def test_a_pack_of_another_organizations_project_is_not_found(
    client, make_user, login, make_project, db
) -> None:
    from app.models import Organization

    project = make_project()
    elsewhere = Organization(name="Elsewhere Ltd")
    db.add(elsewhere)
    db.commit()
    outsider = make_user(Role.LEAD, email="lead@elsewhere.test", organization_id=elsewhere.id)
    c = login(outsider)
    assert c.get(f"/api/projects/{project.id}/audit-pack.zip").status_code == 404


def test_a_stored_file_cannot_name_its_way_out_of_the_pack() -> None:
    from app.reporting.audit_pack import _Pack, _safe_name

    assert _safe_name("../../etc/passwd", "x") == "passwd"
    assert _safe_name("..\\..\\boot.ini", "x") == "boot.ini"
    assert _safe_name("/abs/Letter (signed).pdf", "x") == "Letter _signed_.pdf"
    assert _safe_name("...", "letter") == "letter"
    pack = _Pack()
    pack.add("06-reports/report.pdf", b"one")
    pack.add("06-reports/report.pdf", b"two")  # two of one name: both are kept
    assert list(pack.files) == ["06-reports/report.pdf", "06-reports/report-2.pdf"]
    # Two packs of the same records are the same bytes.
    assert pack.zipped() == pack.zipped()
