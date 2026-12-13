"""Import of other tools' results (app/imports/, app/routers/finding_import.py):
a file of each format, the host rule, the duplicate rule, files written to
attack the parser, the caps, and who may import where."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from sqlalchemy import select

from app import imports
from app.enums import Confidence, FindingStatus, ScanEngine, Severity
from app.imports import common, safexml
from app.models import AuditLog, Finding, FindingExchange, Project, Scan, User
from app.rbac import Role
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from app.scanning import engines
from app.scanning.normalize import fingerprint, normalize
from tests.test_api_tokens import _bearer, _create
from tests.test_suppressions import _other_org_target

FIXTURES = Path(__file__).parent / "fixtures" / "imports"
BURP = (FIXTURES / "burp_issues.xml").read_bytes()
ZAP_JSON = (FIXTURES / "zap_report.json").read_bytes()
ZAP_XML = (FIXTURES / "zap_report.xml").read_bytes()
NUCLEI = (FIXTURES / "nuclei.jsonl").read_bytes()
NESSUS = (FIXTURES / "scan.nessus").read_bytes()

# The fixtures' requests carry these; none may be stored.
SESSION = "7f3c9a1e55d04b2c8a6e"
BEARER = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI3In0.Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA"
API_KEY = "5f1c2d3e4a5b6c7d8e9f0a1b2c3d4e5f"


def _import(client, target, data: bytes, name: str = "export"):
    return client.post(
        f"/api/targets/{target.id}/findings/import",
        files={"file": (name, data, "application/octet-stream")},
    )


def _ok(client, target, data: bytes, name: str = "export") -> dict:
    r = _import(client, target, data, name)
    assert r.status_code == 200, r.text
    return r.json()


def _counts(out: dict) -> tuple[int, int, int, int, int]:
    return (
        out["parsed"],
        out["imported"],
        out["already_known"],
        out["not_this_target"],
        out["refused"],
    )


def _findings(db, target) -> dict[str, Finding]:
    db.expire_all()
    rows = db.scalars(select(Finding).where(Finding.target_id == target.id)).all()
    return {f.title: f for f in rows}


def _engine_finding(db, target, endpoint: str, param: str, cwe: str, **over) -> Finding:
    """A finding as the engine's store files one: under its fingerprint."""
    fields = {
        "title": "Reflected input in the page",
        "severity": Severity.HIGH,
        "confidence": Confidence.MEDIUM,
        "engine": ScanEngine.BASELINE,
        "test_class": "reflected_xss",
        **over,
    }
    f = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint=fingerprint(str(target.id), endpoint, param, cwe),
        endpoint=endpoint,
        param=param,
        cwe=cwe,
        status=FindingStatus.OPEN,
        **fields,
    )
    db.add(f)
    db.commit()
    return f


# ── A file of each format ────────────────────────────────────────────────────


def test_a_burp_issues_export_is_imported_with_its_requests_masked(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    tester = make_user(Role.TESTER, email="priya@example.test")
    tester.name = "Priya Raman"
    db.commit()
    login(tester)

    out = _ok(client, target, BURP, "issues.xml")
    assert out["tool"] == "burp" and out["filename"] == "issues.xml"
    assert out["sha256"] == hashlib.sha256(BURP).hexdigest()
    # Five results: three imported, one on another host, one that is not a
    # result Burp writes.
    assert _counts(out) == (5, 3, 0, 1, 1)
    assert [e["title"] for e in out["imported_examples"]] == [
        "Cross-site scripting (reflected)",
        "Strict transport security not enforced",
        "Email addresses disclosed",
    ]
    assert out["not_this_target_examples"] == [
        {
            "title": "SQL injection",
            "where": "other.example.net/login",
            "why": "On other.example.net",
            "finding_id": None,
        }
    ]
    assert out["other_hosts"] == ["other.example.net"]
    (refused,) = out["refused_examples"]
    assert refused["title"] == "Extension generated issue" and "Urgent" in refused["why"]

    found = _findings(db, target)
    assert set(found) == {
        "Cross-site scripting (reflected)",
        "Strict transport security not enforced",
        "Email addresses disclosed",
    }
    xss = found["Cross-site scripting (reflected)"]
    assert (xss.severity, xss.confidence) == (Severity.HIGH, Confidence.HIGH)
    assert (xss.endpoint, xss.param, xss.cwe) == ("/search", "q", "CWE-79")
    assert xss.source_tool == "burp" and xss.imported_by == tester.id
    assert xss.is_manual is True and xss.test_class == "" and xss.first_scan_id is None
    assert "Reflected cross-site scripting vulnerabilities arise" in xss.description
    assert "HTML-encoded at any point" in xss.remediation
    assert xss.reference_links == [
        "https://portswigger.net/web-security/cross-site-scripting",
        "https://portswigger.net/web-security/cross-site-scripting/reflected",
    ]
    assert xss.priority is not None and xss.cvss4_score > 0 and not xss.severity_confirmed
    # A result with no parameter is told apart by the kind of issue it is.
    hsts = found["Strict transport security not enforced"]
    assert (hsts.endpoint, hsts.param, hsts.cwe) == ("/", "burp-16777984", "CWE-523")
    assert hsts.severity == Severity.LOW
    email = found["Email addresses disclosed"]
    assert email.severity == Severity.INFO and email.cwe == "CWE-0"
    # What a tool quotes is masked like an engine's evidence.
    assert "support@example.test" not in email.description + email.evidence

    # Burp's request and answer are the finding's kept exchange, masked by the
    # redaction the engine's proof gets.
    proof = client.get(f"/api/findings/{xss.id}/proof").json()
    (kept,) = proof["exchanges"]
    assert kept["role"] == "proof" and kept["note"] == "Kept by Burp Suite"
    assert kept["method"] == "GET" and kept["status"] == 200
    assert kept["url"].startswith("https://api.example.test/search?q=")
    headers = dict(kept["request_headers"])
    assert headers["Cookie"] == "session=[REDACTED:credential]; theme=[REDACTED:credential]"
    assert headers["Authorization"] == "Bearer [REDACTED:credential]"
    assert dict(kept["response_headers"])["set-cookie"].startswith("session=[REDACTED:credential]")
    assert "<script>alert(1)</script>" in kept["response_body"]
    stored = json.dumps(
        [
            [e.url, e.request_headers, e.request_body, e.response_headers, e.response_body]
            for e in db.scalars(select(FindingExchange)).all()
        ]
    )
    assert SESSION not in stored and BEARER not in stored
    assert len(db.scalars(select(FindingExchange)).all()) == 2

    # It says which tool it came from and who imported it; it is a lead until
    # a person signs it off (another tool's word is not a person's), with its
    # requests on record behind it; and the engine has no check to retest it.
    shown = client.get(f"/api/findings/{xss.id}").json()
    assert shown["source_tool"] == "burp" and shown["imported_by_name"] == "Priya Raman"
    assert shown["is_manual"] is True and shown["lead"] is True
    assert shown["evidence_state"] == "recorded" and shown["signed_off_at"] is None
    assert "title" in shown["editable_fields"]
    r = client.post(f"/api/findings/{xss.id}/retest")
    assert r.status_code == 400 and "no automated check" in r.json()["detail"]
    row = next(
        f for f in client.get(f"/api/targets/{target.id}/findings").json() if f["id"] == str(xss.id)
    )
    assert row["source_tool"] == "burp" and row["lead"] is True

    # One audit entry, with the counts and the file's hash. Nothing was sent.
    (entry,) = db.scalars(select(AuditLog).where(AuditLog.action == "finding.import")).all()
    assert entry.actor_id == tester.id and entry.entity_type == "target"
    assert entry.entity_id == str(target.id) and entry.project_id == target.project_id
    assert entry.details == {
        "tool": "burp",
        "filename": "issues.xml",
        "sha256": hashlib.sha256(BURP).hexdigest(),
        "size": len(BURP),
        "parsed": 5,
        "imported": 3,
        "already_known": 0,
        "not_this_target": 1,
        "refused": 1,
        "other_hosts": ["other.example.net"],
    }
    assert db.scalars(select(Scan)).all() == []


def test_a_zap_report_is_imported_as_json_and_as_xml_alike(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    out = _ok(client, target, ZAP_JSON, "report.json")
    assert out["tool"] == "zap"
    # Two alerts on the target; one alert's place on a content network and
    # another site's alert are not the target's; one ZAP itself calls false.
    assert _counts(out) == (5, 2, 0, 2, 1)
    assert out["other_hosts"] == ["cdn.example-assets.net", "fonts.example-cdn.net"]
    assert out["refused_examples"][0]["why"] == "ZAP marked it a false positive"

    found = _findings(db, target)
    xss = found["Cross Site Scripting (Reflected): parameter 'q'"]
    assert (xss.endpoint, xss.param, xss.cwe) == ("/search", "q", "CWE-79")
    assert (xss.severity, xss.confidence) == (Severity.HIGH, Confidence.MEDIUM)
    assert "sent: </h1><scrIpt>alert(1);</scRipt>" in xss.evidence
    assert "vetted library" in xss.remediation
    assert xss.reference_links[0] == "https://owasp.org/www-community/attacks/xss/"
    # A passive alert is one finding for the host, at the shortest path it
    # fired on, under its rule — as the engine files its own ZAP alerts.
    csp = found["Content Security Policy (CSP) Header Not Set"]
    assert (csp.endpoint, csp.param, csp.cwe) == ("/", "zap-10038-1", "CWE-693")
    assert "cdn.example-assets.net" not in csp.evidence
    # Whatever confidence the tool reported, an imported finding is a lead
    # until a person signs it off.
    assert client.get(f"/api/findings/{xss.id}").json()["lead"] is True
    kept = client.get(f"/api/findings/{xss.id}/proof").json()["exchanges"]
    assert len(kept) == 1 and kept[0]["note"] == "Kept by ZAP"
    assert SESSION not in json.dumps(kept)

    # The XML report says the same of the same places: nothing new.
    again = _ok(client, target, ZAP_XML, "report.xml")
    assert again["tool"] == "zap" and _counts(again) == (2, 0, 2, 0, 0)
    assert {e["finding_id"] for e in again["already_known_examples"]} == {str(xss.id), str(csp.id)}
    assert len(_findings(db, target)) == 2
    # The same tool again is not "another tool reported it too".
    assert _findings(db, target)[xss.title].also_reported_by == []


def test_nuclei_results_are_imported_and_match_what_the_engine_files_for_the_same_template(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    # The engine filed this template's result at an earlier scan.
    first = json.loads(NUCLEI.splitlines()[1])
    filed = normalize(engines._finding_of(first), str(target.id))
    known = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint=filed.fingerprint,
        title=filed.title,
        severity=filed.severity,
        confidence=filed.confidence,
        engine=ScanEngine.NUCLEI,
        endpoint=filed.endpoint,
        param=filed.param,
        cwe=filed.cwe,
        test_class="nuclei",
    )
    db.add(known)
    db.commit()

    out = _ok(client, target, NUCLEI, "results.jsonl")
    assert out["tool"] == "nuclei"
    # One new, one the engine already filed, one on another host, and a
    # statistics line that is not a result.
    assert _counts(out) == (4, 1, 1, 1, 1)
    assert out["already_known_examples"][0]["finding_id"] == str(known.id)
    assert out["refused_examples"][0]["why"] == "Not a Nuclei result"
    assert out["other_hosts"] == ["staging.example.org"]

    found = _findings(db, target)
    cve = found["Apache 2.4.49 - Path Traversal and Remote Code Execution"]
    assert (cve.severity, cve.cwe, cve.cve) == (Severity.HIGH, "CWE-22", "CVE-2021-41773")
    assert cve.param == "CVE-2021-41773"
    assert cve.endpoint == "/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd"
    assert cve.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    assert cve.cvss_score == 7.5
    assert cve.remediation == "Update to Apache HTTP Server 2.4.50 or later."
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-41773" in cve.reference_links
    assert cve.is_manual and cve.source_tool == "nuclei" and cve.engine == ScanEngine.BASELINE
    (kept,) = db.scalars(select(FindingExchange).where(FindingExchange.finding_id == cve.id)).all()
    assert dict(kept.request_headers)["X-Api-Key"] == "[REDACTED:credential]"
    assert API_KEY not in json.dumps([kept.request_headers, kept.request_body])
    # A template's result cannot be retested from an imported finding: the
    # rule that allows a retest asks for the engine's own.
    assert client.post(f"/api/findings/{cve.id}/retest").status_code == 400

    # The engine's finding records that Nuclei, run by a person, reported it too.
    db.refresh(known)
    assert [e["tool"] for e in known.also_reported_by] == ["nuclei"]
    shown = client.get(f"/api/findings/{known.id}").json()
    assert [e["tool"] for e in shown["also_reported_by"]] == ["nuclei"]
    assert shown["also_reported_by"][0]["at"].startswith("20")
    assert "by" not in shown["also_reported_by"][0]
    assert shown["source_tool"] == "" and shown["is_manual"] is False

    # The array Nuclei's -json-export writes is read like its lines.
    as_array = json.dumps([json.loads(line) for line in NUCLEI.splitlines()]).encode()
    again = _ok(client, target, as_array)
    assert again["tool"] == "nuclei" and _counts(again) == (4, 0, 2, 1, 1)


def test_a_nessus_export_is_imported_by_any_name_the_host_goes_by(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    out = _ok(client, target, NESSUS, "scan.nessus")
    assert out["tool"] == "nessus"
    # The host was scanned by address and is the target by its name; another
    # host is not; the scanner's own note about the host is not a finding.
    assert _counts(out) == (4, 2, 0, 1, 1)
    assert out["other_hosts"] == ["198.51.100.9"]
    assert out["refused_examples"] == [
        {
            "title": "Nessus Scan Information",
            "where": "203.0.113.7",
            "why": "Informational: Nessus rates it None",
            "finding_id": None,
        }
    ]
    found = _findings(db, target)
    cert = found["SSL Certificate Cannot Be Trusted"]
    # Filed under the target's own name, whichever name the file used.
    assert (cert.endpoint, cert.param, cert.cwe) == (
        "api.example.test:443/tcp",
        "nessus-51192",
        "CWE-0",
    )
    assert cert.severity == Severity.MEDIUM and cert.cvss_score == 6.5
    assert cert.remediation == "Purchase or generate a proper SSL certificate for this service."
    assert cert.reference_links == [
        "https://www.itu.int/rec/T-REC-X.509/en",
        "https://en.wikipedia.org/wiki/X.509",
    ]
    assert "signed by an unknown" in cert.evidence
    ssh = found["SSH Terrapin Prefix Truncation Weakness (CVE-2023-48795)"]
    assert (ssh.endpoint, ssh.cwe, ssh.cve) == (
        "api.example.test:22/tcp",
        "CWE-354",
        "CVE-2023-48795",
    )
    assert ssh.severity == Severity.HIGH
    # The same export again adds nothing.
    assert _counts(_ok(client, target, NESSUS)) == (4, 0, 2, 1, 1)


# ── The duplicate rule ───────────────────────────────────────────────────────


def test_a_result_the_target_already_has_is_not_added_and_the_finding_says_who_else_saw_it(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    # The engine found the reflected input; a person wrote the missing HSTS by
    # hand, with the address, parameter and weakness Burp gives it.
    engine = _engine_finding(db, target, "/search", "q", "CWE-79")
    r = client.post(
        f"/api/targets/{target.id}/findings",
        json={"title": "No HSTS", "endpoint": "/", "param": "burp-16777984", "cwe": "CWE-523"},
    )
    assert r.status_code == 201, r.text
    by_hand = r.json()["id"]

    out = _ok(client, target, BURP)
    assert _counts(out) == (5, 1, 2, 1, 1)
    assert {e["finding_id"] for e in out["already_known_examples"]} == {str(engine.id), by_hand}
    found = _findings(db, target)
    assert set(found) == {"Reflected input in the page", "No HSTS", "Email addresses disclosed"}
    kept = found["Reflected input in the page"]
    assert [(e["tool"], bool(e["at"])) for e in kept.also_reported_by] == [("burp", True)]
    # Nothing else of the engine's finding was touched.
    assert kept.is_manual is False and kept.source_tool == "" and kept.times_seen == 1
    assert kept.title == "Reflected input in the page"

    # ZAP reports the same place: the finding now names both tools, each once.
    again = _ok(client, target, ZAP_JSON)
    assert again["already_known"] == 1 and again["imported"] == 1
    assert [e["tool"] for e in _findings(db, target)[kept.title].also_reported_by] == [
        "burp",
        "zap",
    ]
    _ok(client, target, BURP)
    assert [e["tool"] for e in _findings(db, target)[kept.title].also_reported_by] == [
        "zap",
        "burp",
    ]

    # The twin: the same weakness at the same address for another parameter is
    # another finding, and is added.
    other = BURP.replace(b"/search [q parameter]", b"/search [sort parameter]")
    added = _ok(client, target, other)
    assert added["imported"] == 1 and added["already_known"] == 2
    assert added["imported_examples"][0]["title"] == "Cross-site scripting (reflected)"


def test_a_file_names_the_same_result_twice_and_it_is_added_once(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    doubled = NUCLEI + NUCLEI.splitlines()[0] + b"\n"
    out = _ok(client, target, doubled)
    assert _counts(out) == (5, 2, 1, 1, 1)
    assert len(_findings(db, target)) == 2


# ── Files written to attack the parser ───────────────────────────────────────

BOMB = b"""<?xml version="1.0"?>
<!DOCTYPE issues [
 <!ENTITY a "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">
 <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
 <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
 <!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">
 <!ENTITY e "&d;&d;&d;&d;&d;&d;&d;&d;&d;&d;">
 <!ENTITY f "&e;&e;&e;&e;&e;&e;&e;&e;&e;&e;">
 <!ENTITY g "&f;&f;&f;&f;&f;&f;&f;&f;&f;&f;">
]>
<issues><issue><name>&g;</name><host>https://api.example.test</host><path>/</path>
<severity>High</severity><confidence>Certain</confidence></issue></issues>"""

EXTERNAL_ENTITY = b"""<?xml version="1.0"?>
<!DOCTYPE issues [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<issues><issue><name>&xxe;</name><host>https://api.example.test</host><path>/</path>
<severity>High</severity><confidence>Certain</confidence></issue></issues>"""

PARAMETER_ENTITY = b"""<?xml version="1.0"?>
<!DOCTYPE issues [ <!ENTITY % remote SYSTEM "http://127.0.0.1:9/evil.dtd"> %remote; ]>
<issues><issue><name>x</name><host>https://api.example.test</host><path>/</path>
<severity>High</severity><confidence>Certain</confidence></issue></issues>"""

EXTERNAL_DTD = b"""<?xml version="1.0"?>
<!DOCTYPE issues SYSTEM "http://127.0.0.1:9/issues.dtd">
<issues><issue><name>x</name><host>https://api.example.test</host><path>/</path>
<severity>High</severity><confidence>Certain</confidence></issue></issues>"""

PUBLIC_DTD = b"""<?xml version="1.0"?>
<!DOCTYPE OWASPZAPReport PUBLIC "-//X//DTD X//EN" "http://127.0.0.1:9/x.dtd">
<OWASPZAPReport><site name="https://api.example.test"><alerts/></site></OWASPZAPReport>"""

UNDECLARED_ENTITY = b"""<?xml version="1.0"?>
<issues><issue><name>&nope;</name></issue></issues>"""


@pytest.mark.parametrize(
    ("attack", "says"),
    [
        (BOMB, "declares an entity"),
        (EXTERNAL_ENTITY, "declares an entity"),
        (PARAMETER_ENTITY, "declares an entity"),
        (EXTERNAL_DTD, "external document type"),
        (PUBLIC_DTD, "external document type"),
        (UNDECLARED_ENTITY, "not well-formed XML"),
    ],
    ids=[
        "entity-bomb",
        "external-entity",
        "parameter-entity",
        "external-dtd",
        "public-dtd",
        "undeclared",
    ],
)
def test_xml_written_to_attack_the_parser_is_refused_whole(
    client, db, make_user, login, make_target, attack, says
) -> None:
    # The reader itself refuses it…
    with pytest.raises(safexml.XmlRefused) as e:
        safexml.parse(attack)
    assert says in str(e.value)
    # …and so the import does: nothing is expanded, fetched, stored or recorded.
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    r = _import(client, target, attack, "issues.xml")
    assert r.status_code == 422, r.text
    assert says in r.json()["detail"]
    assert "root:" not in r.text and "aaaaaaaaaa" not in r.text
    assert _findings(db, target) == {}
    assert db.scalars(select(AuditLog).where(AuditLog.action == "finding.import")).all() == []


def test_the_inline_document_type_burp_writes_is_read() -> None:
    # The twin of the attacks: element and attribute declarations declare no
    # entity, and every Burp export starts with them.
    assert b"<!DOCTYPE issues [" in BURP and b"<!ELEMENT" in BURP and b"<!ATTLIST" in BURP
    root = safexml.parse(BURP)
    assert root.tag == "issues" and len(root.findall("issue")) == 5
    # The five predefined character references are not entities of the file's.
    escaped = safexml.parse(b"<issues><name>a &amp; b &lt;c&gt; &#x41;</name></issues>")
    assert safexml.text(escaped, "name") == "a & b <c> A"


def test_xml_is_held_to_a_depth_and_a_number_of_elements() -> None:
    deep = b"<a>" * 80 + b"</a>" * 80
    with pytest.raises(safexml.XmlRefused) as e:
        safexml.parse(deep)
    assert "nested more than 64 levels" in str(e.value)
    assert safexml.parse(b"<a>" * 60 + b"</a>" * 60).tag == "a"
    wide = b"<a>" + b"<b/>" * 50 + b"</a>"
    with pytest.raises(safexml.XmlRefused) as e:
        safexml.parse(wide, max_elements=50)
    assert "more than 50 elements" in str(e.value)
    assert safexml.parse(wide, max_elements=51).tag == "a"


# ── The caps, and what is not one of the formats ─────────────────────────────


def test_a_file_with_too_many_results_or_too_many_bytes_is_refused_whole(
    client, db, make_user, login, make_target, monkeypatch
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    monkeypatch.setattr(common, "MAX_ITEMS", 2)
    monkeypatch.setattr(imports, "MAX_ITEMS", 2)
    for data in (
        BURP,
        ZAP_JSON,
        ZAP_XML.replace(
            b"</alerts>",
            b"<alertitem><name>x</name><riskcode>1</riskcode><confidence>2</confidence></alertitem></alerts>",
        ),
        NUCLEI,
        NESSUS,
    ):
        r = _import(client, target, data)
        assert r.status_code == 422, r.text
        assert "more than 2 results" in r.json()["detail"]
    # Half an export is not imported: nothing is.
    assert _findings(db, target) == {}
    monkeypatch.undo()

    monkeypatch.setattr(imports, "MAX_BYTES", len(BURP) - 1)
    r = _import(client, target, BURP)
    assert r.status_code == 413 and "The file exceeds" in r.json()["detail"]
    assert _findings(db, target) == {}
    # Within the cap it is read.
    monkeypatch.setattr(imports, "MAX_BYTES", len(BURP))
    assert _ok(client, target, BURP)["imported"] == 3


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"   \n",
        b"just some notes about the test",
        b"<html><body>a report</body></html>",
        b'<?xml version="1.0"?><nmaprun><host/></nmaprun>',
        b'{"findings": [{"title": "x"}]}',
        b'[{"title": "x"}]',
        b'{"template-id": "x"}\nnot json\n',
        b"{broken",
        b"\x89PNG\r\n\x1a\n\x00\x00",
        b"\xff\xfe<\x00i\x00",
    ],
)
def test_a_file_that_is_none_of_the_formats_is_refused_not_guessed_at(
    client, db, make_user, login, make_target, data
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    r = _import(client, target, data)
    assert r.status_code == 422, r.text
    assert _findings(db, target) == {}
    assert db.scalars(select(AuditLog).where(AuditLog.action == "finding.import")).all() == []


def test_a_result_that_names_no_host_is_refused_not_taken_for_the_targets(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    nowhere = {"template-id": "self-signed-ssl", "info": {"name": "Self Signed", "severity": "low"}}
    out = _ok(client, target, json.dumps(nowhere).encode())
    assert _counts(out) == (1, 0, 0, 0, 1)
    assert out["refused_examples"][0]["why"] == "It names no host"
    # A Burp issue whose host is not an address is not the target's either.
    hostless = BURP.replace(
        b'<host ip="203.0.113.7">https://api.example.test</host>', b"<host></host>"
    )
    out = _ok(client, target, hostless)
    assert out["imported"] == 0 and out["refused"] == 4 and out["not_this_target"] == 1
    assert _findings(db, target) == {}


# ── Who may import, and where ────────────────────────────────────────────────


def test_who_may_import_into_which_target(client, db, make_user, login, make_target, org) -> None:
    target = make_target(ready=True)
    # The permission that enters a finding by hand: not a developer's, not a
    # client viewer's.
    for role, email in (
        (Role.DEVELOPER, "dev@example.test"),
        (Role.CLIENT_VIEWER, "cv@client.test"),
    ):
        login(make_user(role, email=email, organization_id=org.id))
        assert _import(client, target, BURP).status_code == 403
        client.post("/api/auth/logout")

    # A tester pinned to one organization cannot import into another's target,
    # nor tell that the target is there.
    other = _other_org_target(db)
    pinned = make_user(Role.TESTER, email="pinned@example.test", organization_id=org.id)
    login(pinned)
    r = _import(client, other, BURP.replace(b"api.example.test", b"www.globex.test"))
    assert r.status_code == 404 and r.json()["detail"] == "Target not found"
    assert _findings(db, other) == {}
    assert db.scalars(select(AuditLog).where(AuditLog.action == "finding.import")).all() == []
    # Into their own organization's target they may.
    out = _ok(client, target, BURP)
    assert out["imported"] == 3
    client.post("/api/auth/logout")
    assert _import(client, target, BURP).status_code == 401

    # The client reads an imported finding and which tool it came from, not
    # who on the team imported it.
    login(make_user(Role.CLIENT_VIEWER, email="reads@client.test", organization_id=org.id))
    shown = client.get(f"/api/findings/{out['imported_examples'][0]['finding_id']}").json()
    assert shown["source_tool"] == "burp" and shown["imported_by_name"] == ""


def test_a_pipeline_imports_with_a_token_and_the_record_says_so(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    ci = _bearer(_create(client)["token"])
    r = ci.post(
        f"/api/targets/{target.id}/findings/import",
        files={"file": ("results.jsonl", NUCLEI, "application/x-ndjson")},
    )
    assert r.status_code == 200, r.text
    assert r.json()["imported"] == 2
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "finding.import")).one()
    assert entry.details["via_token"]
    # The token removes none of them: that takes a person.
    imported = r.json()["imported_examples"][0]["finding_id"]
    refused = ci.request("DELETE", f"/api/findings/{imported}", json={"reason": "Wrong file"})
    assert refused.status_code == 403
    # The person does, with a reason: an imported finding is a person's entry.
    assert (
        client.request(
            "DELETE", f"/api/findings/{imported}", json={"reason": "Imported from the wrong file"}
        ).status_code
        == 204
    )
    removed = db.scalars(select(AuditLog).where(AuditLog.action == "finding.remove")).one()
    assert removed.details["source_tool"] == "nuclei"


# ── The report ───────────────────────────────────────────────────────────────


def test_a_report_says_which_tool_a_finding_came_from(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    _engine_finding(
        db, target, "/search", "q", "CWE-79", confidence=Confidence.HIGH, title="Reflected input"
    )
    _ok(client, target, BURP)
    db.expire_all()
    user = db.scalars(select(User)).first()
    project = db.get(Project, target.project_id)
    # As imported, Burp's findings are leads: listed apart, not in the body.
    data = build_dataset(db, project, "en", user, with_proof=True)
    assert [f["title"] for f in data["findings"]] == ["Reflected input"]
    assert len(data["leads"]) == 2
    # A person signs each off, and it is a finding of the report.
    for lead in data["leads"]:
        assert client.post(f"/api/findings/{lead['id']}/sign-off").status_code == 200
    db.expire_all()
    data = build_dataset(db, db.get(Project, target.project_id), "en", user, with_proof=True)
    by_title = {f["title"]: f for f in data["findings"]}
    assert by_title["Strict transport security not enforced"]["source_tool"] == "burp"
    assert by_title["Reflected input"]["also_reported_by"] == ["burp"]
    # Burp's own advice is the fix printed for it, as an engine's is.
    advice = by_title["Strict transport security not enforced"]["mitigation"]
    assert "Strict-Transport-Security header" in advice["permanent_fix"] + advice["engine_advice"]
    page = html_r.render_html(data, "technical", "en")
    assert "Burp Suite · imported" in page
    assert "also reported by Burp Suite" in page
    # Signed off, an imported finding is in the body and counted.
    assert data["leads"] == [] and len(data["findings"]) == 3
    halaman = html_r.render_html(
        build_dataset(db, db.get(Project, target.project_id), "id", user, with_proof=True),
        "technical",
        "id",
    )
    assert "Burp Suite · diimpor" in halaman and "juga dilaporkan oleh Burp Suite" in halaman
