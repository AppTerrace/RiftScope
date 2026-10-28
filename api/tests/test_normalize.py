"""Fingerprinting, CVSS scoring, redaction, and Nuclei parsing."""

from app.enums import Confidence, ScanEngine, Severity
from app.scanning.engines import NucleiEngine
from app.scanning.normalize import (
    RawFinding,
    canonical_cves,
    cvss_base_score,
    fingerprint,
    normalize,
    redact,
)


def test_fingerprint_is_stable_and_specific() -> None:
    a = fingerprint("t1", "/", "q", "CWE-79")
    assert a == fingerprint("t1", "/", "q", "CWE-79")
    assert a != fingerprint("t1", "/", "search", "CWE-79")  # different param
    assert a != fingerprint("t2", "/", "q", "CWE-79")  # different target


def test_cvss_matches_published_scores() -> None:
    assert cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N") == 5.3
    assert cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert cvss_base_score("garbage") == 0.0


def test_redaction_removes_secrets() -> None:
    out = redact("Authorization: Bearer abc.def.ghi\nSet-Cookie: s=secret; Path=/\nmail a@b.co")
    assert "abc.def.ghi" not in out
    assert "secret" not in out
    assert "a@b.co" not in out


def test_normalize_computes_fields() -> None:
    raw = RawFinding(
        title="t",
        description="d",
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        cwe="CWE-79",
        owasp_category="A03:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        endpoint="/",
        param="q",
        evidence="Authorization: Bearer xyz",
    )
    n = normalize(raw, "target-1")
    assert n.cvss_score == 6.1
    assert n.fingerprint == fingerprint("target-1", "/", "q", "CWE-79")
    assert "xyz" not in n.evidence


def test_nuclei_parse() -> None:
    out = "\n".join(
        [
            '{"template-id":"tech","info":{"name":"Nginx","severity":"info"},"matched-at":"https://t/"}',
            '{"info":{"name":"RCE","severity":"critical","classification":{"cwe-id":["cwe-78"]}},'
            '"matched-at":"https://t/a?x=1"}',
            "bad json",
        ]
    )
    findings = NucleiEngine().parse(out)
    assert len(findings) == 2
    assert findings[1].severity == Severity.CRITICAL
    assert findings[1].engine == ScanEngine.NUCLEI
    assert findings[1].cwe == "CWE-78"


def test_engines_report_unavailable_gracefully() -> None:
    result = NucleiEngine().run("https://t.example", "http://127.0.0.1:9", timeout=1)
    assert result.available is False and result.findings == []


def test_canonical_cves() -> None:
    assert canonical_cves("") == "" and canonical_cves(None) == ""
    assert canonical_cves(["cve-2021-41773", "CVE-2021-42013"]) == "CVE-2021-41773, CVE-2021-42013"
    assert canonical_cves("CVE-2021-41773,cve-2021-41773 CVE-2014-0160") == (
        "CVE-2021-41773, CVE-2014-0160"
    )
    assert canonical_cves("CWE-79 / not a cve") == ""
    # Capped to the column width without cutting an id in half.
    many = canonical_cves([f"CVE-2024-{n:05d}" for n in range(40)])
    assert len(many) <= 200 and many.endswith(many.split(", ")[-1])


def test_normalize_canonicalizes_cve() -> None:
    raw = RawFinding(
        title="t",
        description="d",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        cwe="CWE-22",
        owasp_category="",
        cvss_vector="",
        endpoint="/",
        cve="cve-2021-41773",
    )
    assert normalize(raw, "t1").cve == "CVE-2021-41773"


def test_rule_id_splits_fingerprint_only_when_present() -> None:
    base = fingerprint("t1", "/", "", "CWE-0")
    assert fingerprint("t1", "/", "", "CWE-0", "") == base  # pre-existing keys unchanged
    assert fingerprint("t1", "/", "", "CWE-0", "a") not in (
        base,
        fingerprint("t1", "/", "", "CWE-0", "b"),
    )


def test_nuclei_template_and_matcher_key_the_finding() -> None:
    out = "\n".join(
        [
            '{"template-id":"google-floc-disabled","info":{"name":"FLoC"},"matched-at":"https://t/"}',
            '{"template-id":"tech-detect","matcher-name":"nginx","info":{"name":"Tech"},'
            '"matched-at":"https://t/"}',
        ]
    )
    floc, tech = NucleiEngine().parse(out)
    assert floc.rule_id == "google-floc-disabled" and floc.param == ""
    assert tech.rule_id == "tech-detect:nginx" and tech.param == ""
    a, b = normalize(floc, "t1"), normalize(tech, "t1")
    assert a.fingerprint != b.fingerprint
    assert a.legacy_fingerprint == b.legacy_fingerprint == fingerprint("t1", "/", "", "CWE-0")
