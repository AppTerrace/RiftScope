"""Findings as SARIF 2.1.0 (app/sarif.py): what a CI job or a code-scanning
dashboard reads."""

from datetime import UTC, datetime

from app import sarif
from app.enums import Confidence, FindingStatus, ScanEngine, Severity
from app.models import Finding
from app.rbac import Role


def _finding(db, target, **over) -> Finding:
    values = {
        "project_id": target.project_id,
        "target_id": target.id,
        "fingerprint": over.pop("fingerprint", "f" * 64),
        "title": "Parameter 'name' reads files outside the application (path traversal)",
        "description": "…",
        "severity": Severity.HIGH,
        "engine_severity": Severity.HIGH,
        "confidence": Confidence.HIGH,
        "cwe": "CWE-22",
        "cvss_score": 7.5,
        "endpoint": "/api/file",
        "param": "name",
        "evidence": "root:x:0:0:root:/root:/bin/bash",
        "engine": ScanEngine.BASELINE,
        "test_class": "injection_probes",
        "last_seen_at": datetime(2026, 11, 19, tzinfo=UTC),
        **over,
    }
    f = Finding(**values)
    db.add(f)
    db.commit()
    return f


def test_a_target_s_findings_as_sarif(client, db, make_target, make_user, login) -> None:
    target = make_target(ready=True)
    high = _finding(db, target)
    _finding(
        db,
        target,
        fingerprint="a" * 64,
        title="Missing security header: X-Frame-Options",
        severity=Severity.LOW,
        cwe="CWE-1021",
        cvss_score=0.0,
        endpoint="/",
        param="x-frame-options",
        test_class="security_headers",
    )
    _finding(
        db,
        target,
        fingerprint="b" * 64,
        title="Decided already",
        status=FindingStatus.FALSE_POSITIVE,
        endpoint="/old",
        param="",
    )
    login(make_user(Role.TESTER))

    r = client.get(f"/api/targets/{target.id}/findings.sarif")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/sarif+json")
    assert ".sarif" in r.headers["content-disposition"]
    doc = r.json()
    assert doc["version"] == "2.1.0" and doc["$schema"] == sarif.SCHEMA
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "RiftScope"
    # What still needs work, the worst first; the decided one is left out.
    results = run["results"]
    assert [x["level"] for x in results] == ["error", "note"]
    first = results[0]
    # A rule is the weakness and the title the check gave it; the check that
    # filed the finding is among the result's properties.
    assert first["ruleId"] == sarif.rule_id("CWE-22", high.title) and "CWE-22/" in first["ruleId"]
    assert first["properties"]["check"] == "injection_probes"
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "https://api.example.test/api/file"
    )
    assert first["partialFingerprints"] == {"riftscope/v1": "f" * 64}
    assert first["properties"]["security-severity"] == "7.5"
    assert first["hostedViewerUri"].endswith(f"/findings?finding={high.id}")
    # Evidence is what a target answered: it is not in a file made to travel.
    assert "root:x:0:0" not in r.text
    rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
    assert rules[first["ruleId"]]["helpUri"].endswith("/22.html")
    # No CVSS score of its own: the middle of the Low band.
    header = sarif.rule_id("CWE-1021", "Missing security header: X-Frame-Options")
    assert header == "CWE-1021/missing-security-header-x-frame-options"
    assert rules[header]["properties"]["security-severity"] == "2.5"

    # A floor, for a job that fails on High and above.
    only_high = client.get(f"/api/targets/{target.id}/findings.sarif?min_severity=high").json()
    assert [x["ruleId"] for x in only_high["runs"][0]["results"]] == [first["ruleId"]]

    # Everything, with what was decided marked as such rather than missing.
    everything = client.get(f"/api/targets/{target.id}/findings.sarif?unresolved=false").json()
    decided = [x for x in everything["runs"][0]["results"] if "suppressions" in x]
    assert len(everything["runs"][0]["results"]) == 3 and len(decided) == 1
    assert decided[0]["suppressions"][0]["justification"] == "marked a false positive"


def test_a_scan_s_findings_as_sarif_and_who_may_read_them(
    client, db, make_target, make_user, login
) -> None:
    from app.enums import ScanIntensity, ScanProfile, ScanStatus
    from app.models import Scan, User

    target = make_target(ready=True)
    seen = _finding(db, target)
    _finding(db, target, fingerprint="c" * 64, endpoint="/elsewhere")  # another run's
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=db.query(User).first().id,
        status=ScanStatus.COMPLETED,
        profile=ScanProfile.FULL,
        intensity=ScanIntensity.ACTIVE,
        finding_ids=[str(seen.id)],
    )
    db.add(scan)
    db.commit()

    assert client.get(f"/api/scans/{scan.id}/findings.sarif").status_code == 401
    login(make_user(Role.TESTER))
    doc = client.get(f"/api/scans/{scan.id}/findings.sarif").json()
    assert [x["properties"]["id"] for x in doc["runs"][0]["results"]] == [str(seen.id)]
    import uuid

    assert client.get(f"/api/scans/{uuid.uuid4()}/findings.sarif").status_code == 404
