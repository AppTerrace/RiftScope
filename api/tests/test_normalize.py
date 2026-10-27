"""Fingerprinting, CVSS scoring, redaction, and Nuclei parsing."""

from app.enums import Confidence, ScanEngine, Severity
from app.scanning.engines import NucleiEngine
from app.scanning.normalize import RawFinding, cvss_base_score, fingerprint, normalize, redact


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
