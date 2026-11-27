"""Report content: every finding carries a fix, and reports follow each target's
latest scan instead of accumulating every run's findings."""

import json

from app.rbac import Role
from app.reporting.mitigation import mitigation_for
from app.scanning.engines import NucleiEngine
from app.scanning.normalize import normalize
from tests.test_reports import _gen, _ready_scannable_target, _scan


def _finding(**over) -> dict:
    base = {
        "title": "Some finding",
        "description": "",
        "severity": "low",
        "cwe": "CWE-0",
        "cve": "",
        "param": "",
        "remediation": "",
        "references": [],
    }
    return {**base, **over}


GUIDE = {
    "cwe": "CWE-200",
    "stack": "generic",
    "title": "Information exposure",
    "summary": "",
    "short_term": "Strip version banners at the proxy. Then more.",
    "permanent_fix": "Configure the server not to disclose versions.",
    "code_example": "",
    "code_language": "",
    "references": [],
}


def test_missing_header_gets_the_exact_header_to_send() -> None:
    f = _finding(
        title="Missing security header: cross-origin-resource-policy",
        param="cross-origin-resource-policy",
        cwe="CWE-1021",  # the clickjacking guide would be the wrong advice
    )
    m = mitigation_for(f, GUIDE, "en")
    assert m["source"] == "header"
    # The header itself first, then how to set it on a web server.
    assert m["code_example"].startswith("Cross-Origin-Resource-Policy: same-origin\n")
    assert 'add_header Cross-Origin-Resource-Policy "same-origin" always;' in m["code_example"]
    assert "Cross-Origin-Resource-Policy: same-origin" in m["action"]
    assert mitigation_for(f, None, "id")["action"].startswith("Kirim")


def test_known_cve_means_upgrade_with_nvd_links() -> None:
    f = _finding(cve="CVE-2021-41773, CVE-2021-42013", cwe="CWE-22", severity="critical")
    m = mitigation_for(f, GUIDE, "en")
    assert m["source"] == "component"
    assert m["references"] == [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-42013",
    ]


def test_library_guide_for_real_weaknesses_but_not_informational() -> None:
    assert mitigation_for(_finding(cwe="CWE-200"), GUIDE, "en")["source"] == "library"
    assert (
        mitigation_for(_finding(cwe="CWE-200"), GUIDE, "en")["action"]
        == "Strip version banners at the proxy."
    )
    # An IPv6 DNS record tagged CWE-200 is not an information leak to fix.
    info = mitigation_for(_finding(cwe="CWE-200", severity="info"), GUIDE, "en")
    assert info["source"] == "informational"


def test_engine_advice_when_the_library_has_none() -> None:
    f = _finding(remediation="Upgrade the plugin. Restrict admin.", references=["https://x/y"])
    m = mitigation_for(f, None, "en")
    assert m["source"] == "engine" and m["action"] == "Upgrade the plugin."
    assert m["references"] == ["https://x/y"]
    assert mitigation_for(_finding(), None, "en")["source"] == "generic"


def test_nuclei_remediation_and_references_are_kept() -> None:
    line = json.dumps(
        {
            "template-id": "exposed-panel",
            "info": {
                "name": "Exposed panel",
                "severity": "medium",
                "remediation": "Restrict the panel to the admin network.",
                "reference": "https://a.example/1, https://b.example/2\nnot-a-url",
            },
            "matched-at": "https://t/admin",
        }
    )
    raw = NucleiEngine().parse(line)[0]
    n = normalize(raw, "target")
    assert n.remediation == "Restrict the panel to the admin network."
    assert n.references == ["https://a.example/1", "https://b.example/2"]


def test_report_dataset_follows_the_latest_scan(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    from app.enums import ScanStatus
    from app.models import Finding, Project, Scan, User
    from app.reporting.dataset import build_dataset

    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    _scan(client, target.id)
    db.expire_all()
    eng = db.get(Project, target.project_id)
    user = db.query(User).first()
    first = build_dataset(db, eng, "en", user)
    assert first["findings"] and not first["not_observed"]
    assert all(f["mitigation"]["action"] for f in first["findings"])
    assert [f["ref"] for f in first["findings"]][:2] == ["RS-001", "RS-002"]

    # A later run that doesn't report one finding: it leaves the body and the
    # figures and is listed for verification instead.
    _scan(client, target.id)
    db.expire_all()
    scans = (
        db.query(Scan)
        .filter(Scan.target_id == target.id, Scan.status == ScanStatus.COMPLETED)
        .order_by(Scan.finished_at)
        .all()
    )
    assert len(scans) == 2
    gone = db.query(Finding).filter(Finding.project_id == eng.id).first()
    assert gone.last_scan_id == scans[1].id  # re-observed by the latest run
    gone.last_scan_id = scans[0].id  # ...pretend it wasn't
    db.commit()
    second = build_dataset(db, eng, "en", user)
    assert [f["id"] for f in second["not_observed"]] == [str(gone.id)]
    assert str(gone.id) not in {f["id"] for f in second["findings"]}
    assert second["stats"]["total"] == first["stats"]["total"] - 1
    assert second["stats"]["not_observed"] == 1


def test_pdf_and_docx_render_with_charts_and_fixes(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    from app.models import Project, User
    from app.reporting import html as html_r
    from app.reporting.dataset import build_dataset

    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    _scan(client, target.id)
    db.expire_all()
    eng = db.get(Project, target.project_id)
    data = build_dataset(db, eng, "en", db.query(User).first())
    for kind in ("executive", "technical", "delta", "closure"):
        page = html_r.render_html(data, kind, "en")
        assert "RiftScope" in page
    technical = html_r.render_html(data, "technical", "en")
    assert "Risk matrix" in technical and "Remediation roadmap" not in technical
    # Each finding, and each lead rated High or Critical — described as a
    # finding is, marked unconfirmed, and counted in none of the figures.
    described = len(data["findings"]) + data["stats"]["leads_high"]
    assert technical.count('<article class="tic">') == described
    assert technical.count('<div class="rem">') == described
    assert technical.count("Unconfirmed</span>") == data["stats"]["leads_high"]
    assert "Ringkasan Eksekutif" in html_r.render_html(data, "executive", "id")
    r = _gen(client, target.project_id, "technical", "docx")
    assert r.status_code == 201, r.text
