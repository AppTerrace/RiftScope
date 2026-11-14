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


# ── CVSS: scored by the version the vector states, or not at all ─────────────


def test_a_vector_is_scored_by_its_own_version() -> None:
    from app.scanning.normalize import cvss_score

    v31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert cvss_score(v31) == 9.8 and cvss_score(v31.replace("3.1", "3.0")) == 9.8
    # White space around a vector (a YAML template's line break) is not part of it.
    assert cvss_base_score(v31 + "\n") == 9.8 and cvss_base_score(f"  {v31} ") == 9.8
    # A 4.0 vector, as Nuclei templates write them, was 0.0 without a word.
    assert cvss_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") == 9.3
    # A 2.0 vector is scored by the 2.0 equations, with or without the prefix.
    assert cvss_score("AV:N/AC:L/Au:N/C:P/I:P/A:P") == 7.5
    assert cvss_score("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P") == 7.5
    # A real zero is a score; "not a vector" is None.
    assert cvss_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


def test_what_the_specification_rejects_is_not_scored() -> None:
    import pytest
    from cvss import CVSS3

    from app.scanning.normalize import cvss_score

    rejected = [
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # no prefix: scored 9.8 before
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H",  # no S: 9.8 before
        "CVSS:3.1/AV:N/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # AV twice: 6.8 before
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H",  # no such scope: 9.8 before
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",  # SA missing
        "CVSS:9.9/AV:N",
        "9.8",
        "",
    ]
    for vector in rejected:
        assert cvss_score(vector) is None and cvss_base_score(vector) == 0.0, vector
    # The same verdict as the library the 4.0 scoring already rests on.
    for vector in rejected[:7]:
        with pytest.raises(Exception):  # noqa: B017, PT011 — any of its error types
            CVSS3(vector)
    # Something that is not text is no vector, and no exception.
    for other in (None, 9.8, ["CVSS:3.1/AV:N"], b"CVSS:3.1/AV:N"):
        assert cvss_score(other) is None and cvss_base_score(other) == 0.0


def test_every_fallback_vector_scores_inside_its_own_band() -> None:
    """The 4.0 vector proposed for a finding rated Low scored 6.3 — Medium."""
    from app.scanning import cvss4
    from app.scanning.normalize import severity_band

    for severity, vector in cvss4._TEMPLATE_BY_SEVERITY.items():
        score, label = cvss4.score(vector)
        assert cvss4.is_valid(vector)
        assert label == severity and severity_band(score) == severity, (severity, vector, score)
        # Written in the specification's order, so it compares equal as text.
        names = [part.split(":")[0] for part in vector.split("/")[1:]]
        assert names == ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]
    assert cvss4.propose_from_cvss31("", Severity.LOW) == cvss4._TEMPLATE_BY_SEVERITY[Severity.LOW]
    # A finding that arrives with a 4.0 vector keeps it as the proposal.
    given = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
    assert cvss4.propose_from_cvss31(given + "\n", Severity.LOW) == given


def test_severity_bands() -> None:
    from app.scanning.normalize import severity_band

    assert [severity_band(s) for s in (0.0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0)] == [
        Severity.INFO,
        Severity.LOW,
        Severity.LOW,
        Severity.MEDIUM,
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.HIGH,
        Severity.CRITICAL,
        Severity.CRITICAL,
    ]


# ── Text the database can hold ───────────────────────────────────────────────


def test_no_text_field_keeps_what_postgresql_cannot_store() -> None:
    from dataclasses import asdict

    from app.scanning.normalize import storable

    assert storable("a\x00b\ud83dc") == "abc" and storable(None) == "" and storable(7) == "7"
    assert storable("plain é 日本 \U0001f600\n\t") == "plain é 日本 \U0001f600\n\t"

    bad = "x\x00y\udc80z"
    raw = RawFinding(
        title=f"title {bad}",
        description=f"description {bad}",
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        cwe=f"CWE-79{bad}",
        owasp_category=f"A03:2021{bad}",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N\x00\n",
        endpoint=f"/path{bad}",
        param=f"q{bad}",
        evidence=f"evidence {bad}",
        test_class=f"reflected_xss{bad}",
        cve="CVE-2021-41773\x00",
        remediation=f"fix {bad}",
        references=[f"https://example.test/{bad}", "ftp://not-a-link", None],  # type: ignore[list-item]
    )
    n = normalize(raw, "t1")
    for name, value in asdict(n).items():
        for text in value if isinstance(value, list) else [value]:
            if isinstance(text, str):
                assert "\x00" not in text and "\udc80" not in text, name
                text.encode("utf-8")  # what the driver does with it
    assert n.title == "title xyz" and n.evidence == "evidence xyz" and n.endpoint == "/pathxyz"
    assert n.references == ["https://example.test/xyz"]
    assert n.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" and n.cvss_score == 6.1
    # The identity is that of what is stored.
    assert n.fingerprint == fingerprint("t1", "/pathxyz", "qxyz", "CWE-79xyz")


def test_a_nul_cannot_hide_a_credential_from_the_redactor() -> None:
    raw = RawFinding(
        title="t",
        description="d",
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        cwe="CWE-200",
        owasp_category="",
        cvss_vector="",
        endpoint="/",
        evidence="db_pass\x00word=hunter2-s3cret-value",
    )
    # Taken out after redaction, the NUL would leave "db_password=hunter2…".
    assert "hunter2" not in normalize(raw, "t1").evidence


def test_a_finding_with_a_nul_in_it_is_stored(db, make_project) -> None:
    """One NUL in one finding's evidence failed the INSERT, and with it the
    store of everything the scan had found."""
    from app.models import Finding
    from app.scanning.runner import upsert_findings

    from .test_scans import _ready_scannable_target

    target = _ready_scannable_target(db, make_project, 1)
    raw = RawFinding(
        title="Reflected \x00 input",
        description="d\x00",
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        cwe="CWE-79",
        owasp_category="A03:2021",
        cvss_vector="",
        endpoint="/a\x00b",
        param="q\x00",
        evidence="<p>\x00 echoed</p>",
    )
    upsert_findings(
        db,
        project_id=target.project_id,
        target_id=target.id,
        findings=[normalize(raw, str(target.id))],
    )
    db.commit()
    stored = db.query(Finding).filter(Finding.target_id == target.id).one()
    assert stored.title == "Reflected  input" and stored.endpoint == "/ab"
