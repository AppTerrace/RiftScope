"""One weakness, one finding, with its addresses (FND-1).

A property of an answer — a wildcard CORS header, a page a cache may keep —
was filed once for every address a scan read it at: on Juice Shop two such
facts were 45 of 56 findings. A run now keeps one finding for it, at the
shortest address, and lists the others. A weakness at a parameter is not
grouped: the same name on two pages is two places to fix.
"""

from __future__ import annotations

from app.enums import Confidence, FindingStatus, ScanEngine, Severity
from app.models import Finding
from app.scanning.normalize import NormalizedFinding, fingerprint
from app.scanning.runner import _folded, upsert_findings


def _found(target, test_class, title, endpoint, *, cwe="CWE-942", param="", **kw):
    return NormalizedFinding(
        fingerprint=fingerprint(str(target), endpoint, param, cwe),
        title=title,
        description="d",
        severity=kw.pop("severity", Severity.MEDIUM),
        confidence=Confidence.HIGH,
        cwe=cwe,
        owasp_category="A05:2021",
        cvss_vector="",
        cvss_score=0.0,
        endpoint=endpoint,
        param=param,
        evidence=f"seen at {endpoint}",
        engine=kw.pop("engine", ScanEngine.BASELINE),
        test_class=test_class,
        **kw,
    )


def test_the_same_fact_about_many_answers_is_one_finding() -> None:
    cors = [
        _found("t", "cors_misconfig", "Permissive CORS policy", p)
        for p in ("/api/orders/list", "/api/a", "/api/b", "/")
    ]
    cache = [
        _found(
            "t",
            "page_content",
            "Authenticated page served without Cache-Control: no-store",
            p,
            cwe="CWE-525",
        )
        for p in ("/api/a", "/api/b")
    ]
    out = _folded([*cors, *cache])
    assert len(out) == 2
    one = next(n for n in out if n.test_class == "cors_misconfig")
    # Kept at the shortest address, which a later run reads again first.
    assert one.endpoint == "/"
    assert one.extra["affected"] == ["/api/a", "/api/b", "/api/orders/list"]
    assert "The same at 3 other address(es)" in one.evidence
    other = next(n for n in out if n.test_class == "page_content")
    assert other.endpoint == "/api/a" and other.extra["affected"] == ["/api/b"]


def test_what_differs_is_not_grouped() -> None:
    out = _folded(
        [
            # Another severity, another title, another parameter: other findings.
            _found("t", "cors_misconfig", "Permissive CORS policy", "/a"),
            _found("t", "cors_misconfig", "Permissive CORS policy", "/b", severity=Severity.HIGH),
            _found("t", "cors_misconfig", "CORS reflects any origin with credentials", "/c"),
            _found("t", "insecure_cookies", "Cookie without flags", "/a", param="sid"),
            _found("t", "insecure_cookies", "Cookie without flags", "/b", param="lang"),
        ]
    )
    assert len(out) == 5
    assert all(n.extra.get("affected") == [] for n in out)


def test_a_weakness_at_a_parameter_stays_one_finding_a_place() -> None:
    """The twin: the same parameter name written back on two pages is two
    places to fix, and an engine's findings are its own."""
    out = _folded(
        [
            _found(
                "t", "input_reflection", "Reflected XSS in 'q'", "/search", cwe="CWE-79", param="q"
            ),
            _found(
                "t", "input_reflection", "Reflected XSS in 'q'", "/find", cwe="CWE-79", param="q"
            ),
            _found("t", "zap", "Permissive CORS policy", "/a", engine=ScanEngine.ZAP),
            _found("t", "zap", "Permissive CORS policy", "/b", engine=ScanEngine.ZAP),
        ]
    )
    assert len(out) == 4
    assert not any("affected" in n.extra for n in out)


def test_the_list_is_stored_and_follows_the_newest_scan(db, make_target) -> None:
    target = make_target(ready=True)

    def run(paths):
        found = _folded(
            [_found(target.id, "cors_misconfig", "Permissive CORS policy", p) for p in paths]
        )
        new, _reopened, hit = upsert_findings(
            db, project_id=target.project_id, target_id=target.id, findings=found
        )
        db.commit()
        return new, hit

    new, hit = run(["/", "/api/a", "/api/b"])
    assert len(new) == 1 and new[0].affected == ["/api/a", "/api/b"]
    again_new, again_hit = run(["/", "/api/b", "/api/c"])
    assert again_new == [] and again_hit[0].id == new[0].id
    db.refresh(new[0])
    assert new[0].affected == ["/api/b", "/api/c"]
    assert db.query(Finding).filter(Finding.target_id == target.id).count() == 1


def test_findings_an_earlier_scan_filed_one_an_address_are_closed(db, make_target) -> None:
    target = make_target(ready=True)

    def old(path, status=FindingStatus.OPEN):
        f = Finding(
            project_id=target.project_id,
            target_id=target.id,
            fingerprint=fingerprint(str(target.id), path, "", "CWE-942"),
            title="Permissive CORS policy",
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            engine=ScanEngine.BASELINE,
            test_class="cors_misconfig",
            cwe="CWE-942",
            endpoint=path,
        )
        f.status = status
        db.add(f)
        return f

    at_root, untouched, confirmed = old("/"), old("/api/a"), old("/api/b", FindingStatus.CONFIRMED)
    elsewhere = old("/api/z")
    db.commit()

    found = _folded(
        [
            _found(target.id, "cors_misconfig", "Permissive CORS policy", p)
            for p in ("/", "/api/a", "/api/b")
        ]
    )
    new, _reopened, hit = upsert_findings(
        db, project_id=target.project_id, target_id=target.id, findings=found
    )
    db.commit()
    for f in (at_root, untouched, confirmed, elsewhere):
        db.refresh(f)
    assert new == [] and hit[0].id == at_root.id
    assert at_root.affected == ["/api/a", "/api/b"] and at_root.status == FindingStatus.OPEN
    # The one nobody had touched is closed, and says where its address went…
    assert untouched.status == FindingStatus.CLOSED
    assert "now stands for this address too" in untouched.triage_note
    # …one a person confirmed is theirs, and one at another address is another.
    assert confirmed.status == FindingStatus.CONFIRMED
    assert elsewhere.status == FindingStatus.OPEN


def test_an_alert_of_zap_that_repeats_a_built_in_finding_is_not_filed_twice() -> None:
    own = _found(
        "t",
        "security_headers",
        "Missing security header: content-security-policy",
        "/",
        cwe="CWE-693",
    )
    repeat = _found(
        "t",
        "zap",
        "Content Security Policy (CSP) Header Not Set",
        "/",
        cwe="CWE-693",
        param="zap-10038",
        engine=ScanEngine.ZAP,
    )
    other_header = _found(
        "t",
        "zap",
        "X-Content-Type-Options Header Missing",
        "/",
        cwe="CWE-693",
        param="zap-10021",
        engine=ScanEngine.ZAP,
    )
    of_its_own = _found(
        "t",
        "zap",
        "Absence of Anti-CSRF Tokens",
        "/",
        cwe="CWE-352",
        param="zap-10202",
        engine=ScanEngine.ZAP,
    )
    out = _folded([own, repeat, other_header, of_its_own])
    titles = {n.title for n in out}
    assert "Content Security Policy (CSP) Header Not Set" not in titles
    # The built-in check filed nothing about that header: ZAP's word stands.
    assert "X-Content-Type-Options Header Missing" in titles
    assert "Absence of Anti-CSRF Tokens" in titles and len(out) == 3
    # Without the built-in finding, the alert is the only word on it.
    assert len(_folded([repeat])) == 1


def test_a_report_lists_the_other_addresses(db, make_target) -> None:
    """The finding a report prints says where else the same thing is true."""
    from app.reporting.html import also_at

    assert also_at(["/a", "/b"], "en") == "/a, /b"
    many = [f"/p{n}" for n in range(15)]
    assert also_at(many, "en").endswith("/p11 and 3 more")
    assert also_at(many, "id").endswith("/p11 dan 3 lagi")

    target = make_target(ready=True)
    found = _folded(
        [_found(target.id, "cors_misconfig", "Permissive CORS policy", p) for p in ("/", "/x")]
    )
    new, _reopened, _hit = upsert_findings(
        db, project_id=target.project_id, target_id=target.id, findings=found
    )
    db.commit()
    from app.enums import ResolutionStack
    from app.reporting.dataset import _finding_dict

    row = _finding_dict(new[0], "h", ResolutionStack.GENERIC, {}, "")
    assert row["affected"] == ["/x"]
