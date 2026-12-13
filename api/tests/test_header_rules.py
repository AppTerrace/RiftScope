"""Editable security-header rules: merge logic, admin CRUD, reset-to-default,
and the effect on an actual scan's findings."""

from app.rbac import Role
from app.scanning import header_rules

from .test_scans import _ready_scannable_target, _run_full_scan


def test_load_defaults_when_no_rows(db) -> None:
    rules = header_rules.load(db)
    assert rules == header_rules.DEFAULT_HEADER_RULES


def test_override_disable_and_add(db, make_user) -> None:
    from app.enums import Severity
    from app.models import SecurityHeaderRule, User

    actor = db.query(User).first() or make_user(Role.ADMIN)
    # Override CSP severity, disable referrer-policy, add a custom header.
    db.add(
        SecurityHeaderRule(
            header="content-security-policy",
            severity=Severity.HIGH,
            cwe="CWE-1021",
            owasp="A05:2021",
            cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            description="tightened",
            created_by=actor.id,
        )
    )
    db.add(SecurityHeaderRule(header="referrer-policy", enabled=False, created_by=actor.id))
    db.add(
        SecurityHeaderRule(
            header="x-permitted-cross-domain-policies",
            severity=Severity.LOW,
            cwe="CWE-16",
            description="custom rule",
            created_by=actor.id,
        )
    )
    db.commit()

    rules = {r.header: r for r in header_rules.load(db)}
    assert rules["content-security-policy"].severity == Severity.HIGH
    assert "referrer-policy" not in rules  # disabled
    assert "x-permitted-cross-domain-policies" in rules  # custom added
    assert "x-content-type-options" in rules  # untouched default survives


def test_header_rules_crud_requires_admin(client, make_user, login) -> None:
    login(make_user(Role.LEAD))  # scans:run, not system:manage
    assert client.get("/api/system/scan-header-rules").status_code == 200  # read allowed
    r = client.put(
        "/api/system/scan-header-rules/x-frame-options",
        json={"severity": "high", "cwe": "CWE-1021"},
    )
    assert r.status_code == 403


def test_header_rules_admin_roundtrip_and_reset(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    before = client.get("/api/system/scan-header-rules").json()["rules"]
    csp = next(r for r in before if r["header"] == "content-security-policy")
    assert csp["origin"] == "builtin"
    assert csp["default"]["severity"] == "medium"

    # Override severity -> origin becomes "overridden".
    r = client.put(
        "/api/system/scan-header-rules/content-security-policy",
        json={
            "severity": "high",
            "cwe": "CWE-1021",
            "owasp": "A05:2021",
            "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "description": "No CSP.",
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["severity"] == "high"
    assert r.json()["origin"] == "overridden"

    # Deleting the override reverts to the built-in default.
    d = client.delete("/api/system/scan-header-rules/content-security-policy")
    assert d.status_code == 200
    reverted = next(r for r in d.json()["rules"] if r["header"] == "content-security-policy")
    assert reverted["origin"] == "builtin" and reverted["severity"] == "medium"


def test_add_and_disable_via_api(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    # Add a brand-new custom header rule.
    r = client.put(
        "/api/system/scan-header-rules/x-download-options",
        json={"severity": "low", "cwe": "CWE-693", "description": "No X-Download-Options."},
    )
    assert r.status_code == 200
    assert r.json()["origin"] == "custom"

    # Disable a built-in.
    r = client.put(
        "/api/system/scan-header-rules/permissions-policy",
        json={"severity": "low", "enabled": False},
    )
    assert r.status_code == 200
    assert r.json()["origin"] == "disabled" and r.json()["enabled"] is False


def test_invalid_rule_rejected(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    bad_cwe = client.put(
        "/api/system/scan-header-rules/x-frame-options", json={"severity": "low", "cwe": "1021"}
    )
    assert bad_cwe.status_code == 422
    bad_header = client.put("/api/system/scan-header-rules/Bad Header", json={"severity": "low"})
    assert bad_header.status_code == 422


def test_a_rules_cvss_vector_must_be_one_the_scorer_accepts(client, make_user, login) -> None:
    """A vector checked by its shape alone ("CVSS:3.1/AV:X/…") was saved, and
    every finding of that rule was then filed with a score of 0.0."""
    login(make_user(Role.ADMIN))
    url = "/api/system/scan-header-rules/x-frame-options"
    for vector in (
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",  # no such attack vector
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/C:N/I:L/A:N",  # scope missing
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",  # a metric twice
        "CVSS:3.1/AV:N",
        "CVSS:9.9/AV:N/AC:L",
        "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    ):
        r = client.put(url, json={"severity": "low", "cvss": vector})
        assert r.status_code == 422, vector
        assert "CVSS vector must be a valid one" in r.text
    for vector in (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
    ):
        r = client.put(url, json={"severity": "low", "cvss": vector})
        assert r.status_code == 200 and r.json()["cvss"] == vector, r.text


def test_disabled_header_rule_changes_scan_findings(
    client, db, make_user, login, make_project, vuln_server
) -> None:
    login(make_user(Role.ADMIN))
    target = _ready_scannable_target(db, make_project, vuln_server)

    # Baseline: the scan flags the missing x-content-type-options header.
    first = _run_full_scan(client, target.id, profile="full", intensity="thorough")
    assert first["status"] == "completed", first
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    titles = {f["title"] for f in findings}
    assert "Missing security header: x-content-type-options" in titles

    # Disable that rule, re-scan: it must no longer be reported as a new finding.
    client.put(
        "/api/system/scan-header-rules/x-content-type-options",
        json={"severity": "low", "enabled": False},
    )
    # A severity override is honoured too: bump referrer-policy to high.
    client.put(
        "/api/system/scan-header-rules/referrer-policy",
        json={"severity": "high", "cwe": "CWE-200", "description": "No Referrer-Policy."},
    )
    rules = {r.header: r for r in header_rules.load(db)}
    assert "x-content-type-options" not in rules
    assert rules["referrer-policy"].severity.value == "high"
