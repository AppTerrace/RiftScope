"""The mappings a finding was issued under (app/mappings.py,
docs/adr/0014-traceability.md).

A finding is filed under the published lists when it is stored, on record: a
change to a mapping table moves no finding and no report until a person asks
for it, and the audit log then says what moved. A stored report says which
standard, in which version, it used.
"""

from __future__ import annotations

import dataclasses
import importlib.util
import io
import json
import uuid
from pathlib import Path

from docx import Document
from sqlalchemy import select

from app import claims, compliance, mappings, top10
from app import standards_registry as registry
from app.enums import Confidence, ScanEngine, Severity, TargetType
from app.models import AuditLog, Finding, FindingMapping, Project, Report
from app.rbac import Role
from app.reporting import docx_report, firm_text
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from app.scanning import runner
from app.scanning.normalize import NormalizedFinding
from tests.test_api_tokens import _bearer, _create
from tests.test_compliance import _propose
from tests.test_finding_import import BURP
from tests.test_finding_import import _ok as _import
from tests.test_sign_off import _finding, _generate

API = Path(__file__).resolve().parents[1]
PCI, ISO = compliance.PCI, compliance.ISO


def _on_record(db, finding_id) -> list[tuple[str, str, str, str, str]]:
    """The lists and controls a finding is on record under. Its ATT&CK
    techniques are rows of the same table and are held in tests/test_attack.py."""
    db.expire_all()
    return [
        (m.standard, m.version, m.item, m.origin, m.basis)
        for m in mappings.of(db, [finding_id])[finding_id]
        if m.standard != mappings.ATTACK
    ]


def _lists(shown: list[dict]) -> list[dict]:
    """A finding's mappings as an answer carries them, without its ATT&CK
    techniques (tests/test_attack.py)."""
    return [m for m in shown if m["standard"] != mappings.ATTACK]


def _filed(db, target, title="SQL injection, shown", **over) -> Finding:
    """A finding as a scan stores it, filed under today's lists."""
    f = _finding(db, target, title, **over)
    mappings.issue(db, f, api=target.type == TargetType.API)
    db.commit()
    return f


def _moved(monkeypatch, cwe: int, to: str, edition: str = top10.Y2025) -> None:
    """A release whose table of ``edition`` puts ``cwe`` in another category."""
    real = top10._by_cwe

    def changed(which: str) -> dict[int, str]:
        table = dict(real(which))
        if which == edition:
            table[cwe] = to
        return table

    monkeypatch.setattr(top10, "_by_cwe", changed)


def _entries(db, finding, action="finding.mappings") -> list[AuditLog]:
    return list(
        db.scalars(
            select(AuditLog)
            .where(AuditLog.action == action, AuditLog.entity_id == str(finding.id))
            .order_by(AuditLog.id)
        )
    )


# ── a finding is filed when it is stored ─────────────────────────────────────


def test_a_finding_a_person_types_is_filed_under_the_lists_of_the_day(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    url = f"/api/targets/{target.id}/findings"
    body = {"title": "SQL injection in the order search", "severity": "high", "evidence": "id=1'"}

    by_cwe = client.post(url, json={**body, "cwe": "CWE-89"})
    assert by_cwe.status_code == 201, by_cwe.text
    assert [
        (m["standard"], m["version"], m["item"], m["origin"], m["basis"])
        for m in _lists(by_cwe.json()["mappings"])
    ] == [
        ("owasp_top10", "2021", "A03:2021", "cwe", "CWE-89"),
        ("owasp_top10", "2025", "A05:2025", "cwe", "CWE-89"),
    ]
    assert all(m["issued_at"] for m in by_cwe.json()["mappings"])
    assert by_cwe.json()["owasp_2025"] == "A05:2025"

    # The category a person wrote is filed as what they wrote; the 2025 one
    # is carried on from it, and says from what.
    written = client.post(url, json={**body, "title": "Weak cipher", "owasp_category": "A02:2021"})
    assert written.status_code == 201, written.text
    assert _on_record(db, uuid.UUID(written.json()["id"])) == [
        ("owasp_top10", "2021", "A02:2021", "person", ""),
        ("owasp_top10", "2025", "A04:2025", "continued", "A02:2021"),
    ]

    # Nothing to file it by: nothing on record, and nothing made up.
    bare = client.post(url, json={**body, "title": "Something odd"})
    assert bare.json()["mappings"] == [] and _on_record(db, uuid.UUID(bare.json()["id"])) == []


def test_an_imported_finding_is_filed_when_it_enters(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    assert _import(client, target, BURP)["imported"] > 0
    found = list(db.scalars(select(Finding).where(Finding.target_id == target.id)))
    fileable = [f for f in found if top10.derived(f.cwe, f.owasp_category)]
    assert fileable
    for f in fileable:
        rows = _on_record(db, f.id)
        assert {(s, v) for s, v, *_ in rows} >= {("owasp_top10", "2021")}
        # An import's stored category is the tool's, not a person's.
        assert all(origin != "person" for *_, origin, _basis in rows)


def _seen(target, **over) -> NormalizedFinding:
    fields = {
        "fingerprint": "fp-store-1",
        "title": "Reflected cross-site scripting",
        "description": "The page echoes the parameter.",
        "severity": Severity.MEDIUM,
        "confidence": Confidence.HIGH,
        "cwe": "CWE-79",
        "owasp_category": "",
        "cvss_vector": "",
        "cvss_score": 0.0,
        "endpoint": "/search",
        "param": "q",
        "evidence": "<script>alert(1)</script> came back unescaped",
        "engine": ScanEngine.ZAP,
    }
    return NormalizedFinding(**{**fields, **over})


def test_a_scan_files_what_it_stores_and_files_again_only_what_it_changed(
    db, make_target, monkeypatch
) -> None:
    target = make_target(ready=True)
    store = {"project_id": target.project_id, "target_id": target.id}

    [new], _, _ = runner.upsert_findings(db, findings=[_seen(target)], **store)
    db.commit()
    was = _on_record(db, new.id)
    assert was == [
        ("owasp_top10", "2021", "A03:2021", "cwe", "CWE-79"),
        ("owasp_top10", "2025", "A05:2025", "cwe", "CWE-79"),
    ]

    # A later release's table files the weakness elsewhere. The scan sees the
    # finding again and changes nothing about what it is: it stays as filed.
    _moved(monkeypatch, 79, "A06:2025")
    report = runner.StoreReport()
    runner.upsert_findings(db, findings=[_seen(target)], report=report, **store)
    db.commit()
    assert _on_record(db, new.id) == was
    assert [e for e in report.audit_events if e["action"] == "finding.mappings"] == []

    # A new finding of the same scan is filed by the table of its day.
    [other], _, _ = runner.upsert_findings(
        db, findings=[_seen(target, fingerprint="fp-store-2", endpoint="/profile")], **store
    )
    db.commit()
    assert ("owasp_top10", "2025", "A06:2025", "cwe", "CWE-79") in _on_record(db, other.id)


def test_a_scan_that_changes_a_finding_s_category_files_it_again_and_says_so(
    db, make_target
) -> None:
    target = make_target(ready=True)
    store = {"project_id": target.project_id, "target_id": target.id}
    app_rule = {"engine": ScanEngine.APK, "cwe": "", "fingerprint": "fp-apk-1"}

    first = _seen(target, owasp_category="A02:2021", **app_rule)
    [new], _, _ = runner.upsert_findings(db, findings=[first], **store)
    db.commit()
    assert _on_record(db, new.id) == [
        ("owasp_top10", "2021", "A02:2021", "filed", ""),
        ("owasp_top10", "2025", "A04:2025", "continued", "A02:2021"),
    ]

    # The rule's category was edited: the next analysis files it under it.
    report = runner.StoreReport()
    again = _seen(target, owasp_category="A05:2021", **app_rule)
    runner.upsert_findings(db, findings=[again], report=report, **store)
    db.commit()
    assert _on_record(db, new.id) == [
        ("owasp_top10", "2021", "A05:2021", "filed", ""),
        ("owasp_top10", "2025", "A02:2025", "continued", "A05:2021"),
    ]
    [said] = [e for e in report.audit_events if e["action"] == "finding.mappings"]
    assert said["entity_id"] == new.id and said["details"] == {
        "before": ["owasp_top10 2021 A02:2021", "owasp_top10 2025 A04:2025"],
        "after": ["owasp_top10 2021 A05:2021", "owasp_top10 2025 A02:2025"],
        "why": "scan",
    }


def test_the_api_list_is_filed_for_a_finding_on_an_api(db, make_target) -> None:
    target = make_target(ready=True)
    target.type = TargetType.API
    db.commit()
    on_api = _filed(db, target, "Order of another customer can be read", cwe="CWE-639")
    rows = _on_record(db, on_api.id)
    assert ("owasp_api_top10", "2023") in {(s, v) for s, v, *_ in rows}
    [api_row] = [r for r in rows if r[0] == "owasp_api_top10"]
    assert api_row[2] == top10.api_category("CWE-639") and api_row[4] == "CWE-639"

    web = make_target(ready=True)
    on_web = _filed(db, web, "Order of another customer can be read", cwe="CWE-639")
    assert "owasp_api_top10" not in {s for s, *_ in _on_record(db, on_web.id)}


# ── a changed table moves nothing until a person asks ────────────────────────


def test_a_changed_table_moves_no_finding_and_no_report_until_a_person_asks(
    client, db, make_user, login, make_target, monkeypatch
) -> None:
    target = make_target(ready=True)
    finding = _filed(db, target)  # CWE-89
    other = _filed(db, target, "Reflected cross-site scripting", cwe="CWE-79")
    pid = target.project_id
    lead = make_user(Role.LEAD)
    login(lead)

    old = _generate(client, pid)
    was = json.loads(client.get(f"/api/reports/{old['id']}/download").content)
    [was_f] = [f for f in was["findings"] if f["id"] == str(finding.id)]
    assert was_f["owasp"] == {"2021": "A03:2021", "2025": "A05:2025"}
    assert [(m["version"], m["item"], m["origin"]) for m in _lists(was_f["mappings"])] == [
        ("2021", "A03:2021", "filed"),
        ("2025", "A05:2025", "cwe"),
    ]
    assert client.get(f"/api/projects/{pid}/mappings/drift").json() == {
        "findings": 2,
        "moved": 0,
        "never_issued": 0,
        "moves": [],
    }

    # A later release: OWASP's list of 2025 puts CWE-89 somewhere else.
    _moved(monkeypatch, 89, "A04:2025")
    assert top10.shown("CWE-89", "A03:2021")["2025"] == "A04:2025"

    # The finding is shown as it was filed …
    assert client.get(f"/api/findings/{finding.id}").json()["owasp_2025"] == "A05:2025"
    listed = client.get(f"/api/findings?project_id={pid}").json()
    [row] = [r for r in listed if r["id"] == str(finding.id)]
    assert row["owasp_2025"] == "A05:2025"
    # … the report generated again says what the first one said …
    new = _generate(client, pid)
    now = json.loads(client.get(f"/api/reports/{new['id']}/download").content)
    [now_f] = [f for f in now["findings"] if f["id"] == str(finding.id)]
    assert now_f["owasp"] == was_f["owasp"] and now_f["mappings"] == was_f["mappings"]
    assert now["owasp_top10"] == was["owasp_top10"]
    assert now["standards"] == was["standards"]
    # … and the stored report is the file it was.
    assert json.loads(client.get(f"/api/reports/{old['id']}/download").content) == was

    # What today's table would move is there to see, and reading it moves nothing.
    drift = client.get(f"/api/projects/{pid}/mappings/drift").json()
    assert (drift["findings"], drift["moved"], drift["never_issued"]) == (2, 1, 0)
    assert drift["moves"] == [
        {
            "id": str(finding.id),
            "title": "SQL injection, shown",
            # Everything it is filed under by its classification, the
            # ATT&CK technique too; only the 2025 category moves.
            "before": [
                "mitre_attack 20.1 T1190",
                "owasp_top10 2021 A03:2021",
                "owasp_top10 2025 A05:2025",
            ],
            "after": [
                "mitre_attack 20.1 T1190",
                "owasp_top10 2021 A03:2021",
                "owasp_top10 2025 A04:2025",
            ],
        }
    ]
    assert ("owasp_top10", "2025", "A05:2025", "cwe", "CWE-89") in _on_record(db, finding.id)
    assert _entries(db, finding) == []

    # A person who releases reports asks for today's tables.
    done = client.post(f"/api/projects/{pid}/mappings/reissue")
    assert done.status_code == 200, done.text
    assert done.json()["moved"] == 1 and done.json()["moves"] == drift["moves"]
    rows = _on_record(db, finding.id)
    assert ("owasp_top10", "2025", "A04:2025", "cwe", "CWE-89") in rows
    # The mapping that did not move is the row it was.
    assert ("owasp_top10", "2021", "A03:2021", "filed", "") in rows and len(rows) == 2
    [entry] = _entries(db, finding)
    assert entry.actor_id == lead.id and entry.details == {
        "before": drift["moves"][0]["before"],
        "after": drift["moves"][0]["after"],
        "why": "tables",
    }
    assert _entries(db, other) == []
    whole = db.scalar(select(AuditLog).where(AuditLog.action == "project.mappings_reissue"))
    assert whole.details == {"findings": 2, "moved": 1, "never_issued": 0}

    # From then on it is shown, and reported, under the new category.
    assert client.get(f"/api/findings/{finding.id}").json()["owasp_2025"] == "A04:2025"
    after = _generate(client, pid)
    then = json.loads(client.get(f"/api/reports/{after['id']}/download").content)
    [then_f] = [f for f in then["findings"] if f["id"] == str(finding.id)]
    assert then_f["owasp"] == {"2021": "A03:2021", "2025": "A04:2025"}
    # Asked again, nothing moves and no finding gets an entry.
    assert client.post(f"/api/projects/{pid}/mappings/reissue").json()["moved"] == 0
    assert len(_entries(db, finding)) == 1


def test_who_may_ask_for_today_s_tables(client, db, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    _filed(db, target)
    pid = target.project_id

    # An API token asks for nothing here, whoever it belongs to.
    login(make_user(Role.LEAD))
    token = _bearer(_create(client)["token"])
    assert token.post(f"/api/projects/{pid}/mappings/reissue").status_code == 403

    # Who reads reports and does not release them reads what would move, and
    # does not move it.
    login(make_user(Role.DEVELOPER))
    assert client.get(f"/api/projects/{pid}/mappings/drift").status_code == 200
    assert client.post(f"/api/projects/{pid}/mappings/reissue").status_code == 403
    assert db.scalar(select(AuditLog).where(AuditLog.action == "project.mappings_reissue")) is None


def test_a_person_who_changes_the_weakness_files_the_finding_again(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    tester = make_user(Role.TESTER)
    login(tester)
    made = client.post(
        f"/api/targets/{target.id}/findings",
        json={"title": "Order search", "severity": "high", "cwe": "CWE-89", "evidence": "id=1'"},
    ).json()
    fid = uuid.UUID(made["id"])

    # A change to its text alone files nothing again.
    assert client.patch(f"/api/findings/{fid}/text", json={"param": "id"}).status_code == 200
    assert db.scalar(select(AuditLog).where(AuditLog.action == "finding.mappings")) is None

    r = client.patch(f"/api/findings/{fid}/text", json={"cwe": "CWE-327"})
    assert r.status_code == 200, r.text
    assert [(m["version"], m["item"], m["basis"]) for m in _lists(r.json()["mappings"])] == [
        ("2021", "A02:2021", "CWE-327"),
        ("2025", "A04:2025", "CWE-327"),
    ]
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "finding.mappings"))
    assert entry.actor_id == tester.id and entry.entity_id == str(fid)
    assert entry.details == {
        "before": [
            "mitre_attack 20.1 T1190",
            "owasp_top10 2021 A03:2021",
            "owasp_top10 2025 A05:2025",
        ],
        # Its techniques follow its weakness, as its categories do.
        "after": [
            "mitre_attack 20.1 T1557",
            "mitre_attack 20.1 T1689",
            "owasp_top10 2021 A02:2021",
            "owasp_top10 2025 A04:2025",
        ],
        "why": "edit",
    }


# ── a finding that was never filed ───────────────────────────────────────────


def test_a_finding_never_filed_is_shown_by_today_s_tables_and_marked(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    stray = _finding(db, target)  # stored past app/mappings.py: nothing on record
    filed = _filed(db, target, "Reflected cross-site scripting", cwe="CWE-79")
    assert _on_record(db, stray.id) == []
    lead = make_user(Role.LEAD)
    login(lead)

    shown = client.get(f"/api/findings/{stray.id}").json()
    assert shown["owasp_2025"] == "A05:2025"
    assert {m["origin"] for m in shown["mappings"]} == {"computed"}
    assert all(m["issued_at"] == "" for m in shown["mappings"])

    db.expire_all()
    data = build_dataset(db, db.get(Project, target.project_id), "en", lead)
    by_id = {f["id"]: f for f in data["findings"]}
    assert {m["origin"] for m in by_id[str(stray.id)]["mappings"]} == {"computed"}
    assert "computed" not in {m["origin"] for m in by_id[str(filed.id)]["mappings"]}
    # The report's manifest counts what was on record and what was worked out.
    top = {e["version"]: e for e in data["standards"] if e["standard"] == "owasp_top10"}
    assert (top["2025"]["findings"], top["2025"]["computed"]) == (1, 1)
    assert (top["2021"]["findings"], top["2021"]["computed"]) == (1, 1)

    # Asking for today's tables files it; nothing it was filed under is lost,
    # so no finding has an entry of its own.
    drift = client.get(f"/api/projects/{target.project_id}/mappings/drift").json()
    assert (drift["moved"], drift["never_issued"]) == (0, 1)
    done = client.post(f"/api/projects/{target.project_id}/mappings/reissue").json()
    assert (done["moved"], done["never_issued"]) == (0, 1)
    assert [(v, i, o) for _s, v, i, o, _b in _on_record(db, stray.id)] == [
        ("2021", "A03:2021", "filed"),
        ("2025", "A05:2025", "cwe"),
    ]
    assert _entries(db, stray) == []


# ── the controls a person approved ───────────────────────────────────────────


def test_an_approved_control_is_stored_with_its_framework_s_version(
    client, db, make_user, login, make_target, monkeypatch
) -> None:
    target = make_target(ready=True)
    finding = _filed(db, target)  # CWE-89
    lead = make_user(Role.LEAD)
    login(lead)

    p = _propose(client, finding.id)
    assert client.post(f"/api/ai/proposals/{p['id']}/approve").status_code == 200
    controls = [r for r in _on_record(db, finding.id) if r[0] not in ("owasp_top10",)]
    assert controls == [
        ("iso_27001", "2022", "A.8.28", "ai_approved", f"ai_proposal:{p['id']}"),
        ("owasp_asvs", "4.0.3", "V5.3", "ai_approved", f"ai_proposal:{p['id']}"),
        ("pci_dss", "4.0.1", "6.2.4", "ai_approved", f"ai_proposal:{p['id']}"),
    ]
    # The lists it is filed under are as they were.
    assert len(_on_record(db, finding.id)) == 5

    # The framework's next version arrives. A control that stays approved
    # keeps the version it was approved under; a new one gets today's.
    monkeypatch.setitem(
        compliance.FRAMEWORKS, PCI, dataclasses.replace(compliance.FRAMEWORKS[PCI], version="5.0")
    )
    row = db.get(Finding, finding.id)
    row.compliance = [
        {"framework": PCI, "control": "6.2.4"},
        {"framework": PCI, "control": "6.4.1"},
    ]
    mappings.set_controls(db, row)
    db.commit()
    assert [r for r in _on_record(db, finding.id) if r[0] != "owasp_top10"] == [
        ("pci_dss", "4.0.1", "6.2.4", "ai_approved", f"ai_proposal:{p['id']}"),
        ("pci_dss", "5.0", "6.4.1", "person", ""),
    ]

    # A report names each control with the version on record, and its
    # manifest has both versions.
    db.expire_all()
    project = db.get(Project, target.project_id)
    project.compliance_frameworks = [PCI]
    db.commit()
    data = build_dataset(db, project, "en", lead)
    [f] = [f for f in data["findings"] if f["id"] == str(finding.id)]
    assert [(c["control"], c["version"]) for c in f["compliance"]] == [
        ("6.2.4", "4.0.1"),
        ("6.4.1", "5.0"),
    ]
    pci = {e["version"]: e for e in data["standards"] if e["standard"] == PCI}
    assert pci["4.0.1"]["findings"] == 1 and pci["5.0"]["findings"] == 1
    assert pci["5.0"].get("held_to") is True and "held_to" not in pci["4.0.1"]


# ── what a stored report says it used ────────────────────────────────────────


def test_a_stored_report_says_which_standards_and_versions_it_used(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    finding = _filed(
        db,
        target,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        cvss4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    )
    login(make_user(Role.LEAD))

    made = _generate(client, target.project_id)
    by = {(e["standard"], e["version"]): e for e in made["standards"]}
    db.expire_all()
    assert db.get(Report, uuid.UUID(made["id"])).standards == made["standards"]

    # The list its table counts by, with where the vendored file was read,
    # when, and the digest of the file this release carries.
    counted = [e for e in made["standards"] if e.get("counted_by")]
    assert [(e["standard"], e["version"]) for e in counted] in (
        [("owasp_top10", "2021")],
        [("owasp_top10", "2025")],
    )
    for key in (top10.Y2021, top10.Y2025):
        entry = by[mappings.LISTS[key]]
        assert entry["findings"] == 1 and entry["computed"] == 0
        assert entry["source"].startswith("https://") and entry["retrieved"]
        assert entry["sha256"] == top10.standard(key).sha256 and len(entry["sha256"]) == 64
        assert (API / entry["file"]).is_file()
    # The ratings its findings carry, by version.
    assert by[("cvss", "3.1")]["findings"] == 1 and by[("cvss", "4.0")]["findings"] == 1
    # The CWE list the identifiers were read against, by version and file.
    listed = registry.get("cwe", registry.versions("cwe")[-1])
    cwe = by[("cwe", listed.version)]
    assert cwe["findings"] == 1 and (cwe["file"], cwe["sha256"]) == (listed.file, listed.sha256)
    assert (cwe["not_in_list"], cwe["not_for_classifying"]) == (0, 0)
    assert ("owasp_api_top10", "2023") not in by

    # The same in the report's own file, beside each finding's mappings.
    data = json.loads(client.get(f"/api/reports/{made['id']}/download").content)
    assert data["standards"] == made["standards"]
    [f] = [f for f in data["findings"] if f["id"] == str(finding.id)]
    assert [(m["standard"], m["version"], m["item"]) for m in _lists(f["mappings"])] == [
        ("owasp_top10", "2021", "A03:2021"),
        ("owasp_top10", "2025", "A05:2025"),
    ]

    # In SARIF: the manifest on the run, the mappings on each result.
    sarif_meta = _generate(client, target.project_id, format="sarif")
    sarif = json.loads(client.get(f"/api/reports/{sarif_meta['id']}/download").content)
    [run] = sarif["runs"]
    assert run["properties"]["standards"] == made["standards"]
    [result] = run["results"]
    assert result["properties"]["mappings"] == f["mappings"]
    # And in the findings' own SARIF export.
    own = client.get(f"/api/targets/{target.id}/findings.sarif?unresolved=false").json()
    [own_result] = own["runs"][0]["results"]
    assert own_result["properties"]["mappings"] == f["mappings"]

    # A report from before the manifest has none, and none is made up.
    older = db.get(Report, uuid.UUID(made["id"]))
    older.standards = None
    db.commit()
    assert client.get(f"/api/reports/{made['id']}").json()["standards"] is None


def test_the_printed_report_lists_its_standards_and_versions(db, make_user, make_target) -> None:
    target = make_target(ready=True)
    _filed(db, target)
    _finding(db, target, "Stored past the mappings", cwe="CWE-79")  # never filed
    lead = make_user(Role.LEAD)
    db.expire_all()
    project = db.get(Project, target.project_id)
    digest = top10.standard(top10.Y2025).sha256

    for lang, heading, worked_out in (
        ("en", "Standards and versions", "1 not on record: worked out when this report"),
        ("id", "Standar dan versi", "1 tidak tercatat: ditentukan saat laporan ini dibuat"),
    ):
        data = build_dataset(db, project, lang, lead)
        page = html_r.render_html(data, "technical", lang)
        word = Document(io.BytesIO(docx_report.render_docx(data, "technical", lang)))
        printed = "\n".join(
            [p.text for p in word.paragraphs]
            + [c.text for table in word.tables for row in table.rows for c in row.cells]
        )
        for text in (page, printed):
            assert heading in text and worked_out in text
            # The list, where it was read, and the digest of the file shipped.
            assert "https://owasp.org/Top10/2025/" in text and digest in text
        # A mapping is shown; no row of the section claims more (app/claims.py).
        rows = firm_text.standards_rows(data, lang)
        assert rows and not claims.has(" ".join(" ".join(row.values()) for row in rows))

    # A project with no finding still says what it is read by: the list its
    # table counts by and the frameworks it is held to, each with none mapped.
    bare = make_target(ready=True)
    db.expire_all()
    empty = build_dataset(db, db.get(Project, bare.project_id), "en", lead)
    assert empty["standards"] and {e.get("findings", 0) for e in empty["standards"]} == {0}
    assert [e["standard"] for e in empty["standards"] if e.get("counted_by")] == ["owasp_top10"]
    assert "Standards and versions" in html_r.render_html(empty, "technical", "en")
    # Data from before the manifest prints no such section.
    del empty["standards"]
    assert "Standards and versions" not in html_r.render_html(empty, "technical", "en")


# ── the findings that were there before ──────────────────────────────────────


def test_the_migration_files_what_was_there_and_marks_it(db, make_target) -> None:
    path = API / "alembic" / "versions" / "0085_finding_mappings.py"
    spec = importlib.util.spec_from_file_location("m0085", path)
    assert spec and spec.loader
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    web = make_target(ready=True)
    api = make_target(ready=True)
    api.type = TargetType.API
    db.commit()
    plain = _finding(db, web)  # CWE-89, A03:2021
    mapped = _finding(
        db,
        web,
        "Mapped before",
        compliance=[
            {"framework": PCI, "control": "6.2.4"},
            {"framework": "gone", "control": "X.1"},
            "not a reference",
        ],
    )
    on_api = _finding(db, api, "Order of another customer", cwe="CWE-639", owasp_category="")
    nothing = _finding(db, web, "Something odd", cwe="", owasp_category="")
    already = _filed(db, web, "Filed since", cwe="CWE-79")
    before = _on_record(db, already.id)

    written = migration.fill_in(db.connection())
    db.commit()
    assert written == 2 + 4 + len(_on_record(db, on_api.id))
    assert _on_record(db, plain.id) == [
        ("owasp_top10", "2021", "A03:2021", "migration", ""),
        ("owasp_top10", "2025", "A05:2025", "migration", "CWE-89"),
    ]
    assert [r for r in _on_record(db, mapped.id) if r[0] != "owasp_top10"] == [
        # A framework this release does not know is kept, with no version.
        ("gone", "", "X.1", "migration", ""),
        ("pci_dss", "4.0.1", "6.2.4", "migration", ""),
    ]
    assert ("owasp_api_top10", "2023") in {(s, v) for s, v, *_ in _on_record(db, on_api.id)}
    assert _on_record(db, nothing.id) == []
    # What was filed already is left as it is, and a second run writes nothing.
    assert _on_record(db, already.id) == before
    assert migration.fill_in(db.connection()) == 0
    assert db.scalar(select(FindingMapping).where(FindingMapping.origin == "computed")) is None
