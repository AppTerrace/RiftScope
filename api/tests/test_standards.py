"""The standards a report is held to, as data: the two editions of the OWASP
Top 10 and the API list, ASVS 5.0 beside 4.0.3, and BSSN's standard for web
applications. Every identifier the code cites is in the list that was fetched
from the standard's own publisher; a few well-known weaknesses land where the
standard puts them; and a report shows the tables in both languages."""

import io
import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from docx import Document as read_docx

from app import compliance, top10
from app import methodology as m
from app.enums import Confidence, FindingStatus, ScanEngine, Severity, TargetType
from app.models import Project, User
from app.rbac import Role
from app.reporting import compliance_text
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from app.scanning.normalize import RawFinding, normalize
from tests.test_ai import _finding
from tests.test_reports import _gen

ASVS5, BSSN = compliance.ASVS5, compliance.BSSN
_DATA = Path(top10.__file__).parent / "standards"
_FILES = (
    "owasp_top10_2021.json",
    "owasp_top10_2025.json",
    "owasp_api_top10_2023.json",
    "owasp_asvs_5.0.0.json",
    "bssn_4_2021.json",
)


def _doc(name: str) -> dict:
    return json.loads((_DATA / name).read_text(encoding="utf-8"))


def _pairs(refs) -> list[tuple[str, str]]:
    return [(r["framework"], r["control"]) for r in refs]


# ── the lists as they were fetched ───────────────────────────────────────────


@pytest.mark.parametrize("name", _FILES)
def test_a_vendored_list_says_where_and_when_it_was_fetched(name: str) -> None:
    doc = _doc(name)
    assert doc["standard"].strip() and doc["source"].startswith("https://")
    assert date.fromisoformat(doc["retrieved"]) <= datetime.now(UTC).date()


def test_the_top_ten_lists_are_the_ten_of_each_edition() -> None:
    for edition in top10.EDITIONS:
        assert list(top10.categories(edition)) == [f"A{n:02d}:{edition}" for n in range(1, 11)]
    # How many weaknesses each page of 2025 maps to its category: the figure
    # its own score table gives ("CWEs Mapped").
    counts = [len(c["cwes"]) for c in top10.document(top10.Y2025)["categories"].values()]
    assert counts == [40, 16, 6, 32, 37, 39, 36, 14, 5, 24]
    names = top10.categories(top10.Y2025)
    assert names["A03:2025"] == "Software Supply Chain Failures"
    assert names["A10:2025"] == "Mishandling of Exceptional Conditions"
    assert top10.categories(top10.Y2021)["A10:2021"] == "Server-Side Request Forgery (SSRF)"
    assert list(top10.categories(top10.API_2023)) == [f"API{n}:2023" for n in range(1, 11)]
    # No weakness is on two lists of 2025; one is on two of 2021, and is read
    # as authentication's — where 2025 has it.
    seen: dict[int, list[str]] = {}
    for code, entry in top10.document(top10.Y2021)["categories"].items():
        for cwe in entry["cwes"]:
            seen.setdefault(cwe, []).append(code)
    assert {c: v for c, v in seen.items() if len(v) > 1} == {259: ["A02:2021", "A07:2021"]}
    assert top10.from_cwe("CWE-259", top10.Y2021) == "A07:2021"
    assert top10.from_cwe("CWE-259", top10.Y2025) == "A07:2025"


def test_every_category_the_module_cites_is_on_a_fetched_list() -> None:
    old, new = top10.categories(top10.Y2021), top10.categories(top10.Y2025)
    api = top10.categories(top10.API_2023)
    assert set(top10.CONTINUES_AS) == set(old) and set(top10.CONTINUES_AS.values()) <= set(new)
    assert set(top10._API_OURS.values()) <= set(api)
    assert {code for (_e, _c), code in top10._ONE_OF_TWO.items()} <= set(old)
    # Every category has a name in both report languages.
    for code in (*old, *new, *api):
        assert top10.name(code, "en").strip() and top10.name(code, "id").strip(), code
        assert top10.label(code, "id").startswith(code + " ")
    assert set(top10._NAMES_ID) == set(old) | set(new) | set(api)
    # The cases of the coverage catalog are the API list's entries, and what
    # the catalog files under an entry is that entry's here too.
    for item in m.catalog():
        if item.framework != m.API_TOP10:
            continue
        assert item.id in api
        for cwe in item.cwes:
            assert top10.api_category(cwe) in (item.id, ""), (item.id, cwe)


def test_a_well_known_weakness_lands_where_owasp_puts_it() -> None:
    def both(cwe: str, stored: str = "") -> tuple[str, str]:
        return (
            top10.category(cwe, stored, top10.Y2021),
            top10.category(cwe, stored, top10.Y2025),
        )

    assert both("CWE-89") == ("A03:2021", "A05:2025")  # SQL injection
    assert both("CWE-79") == ("A03:2021", "A05:2025")  # cross-site scripting
    assert both("CWE-639") == ("A01:2021", "A01:2025")  # an object of another's
    assert both("CWE-918") == ("A10:2021", "A01:2025")  # SSRF, folded into access control
    assert both("CWE-327") == ("A02:2021", "A04:2025")  # a broken algorithm
    assert both("CWE-16") == ("A05:2021", "A02:2025")  # configuration
    assert both("CWE-307") == ("A07:2021", "A07:2025")  # no limit on sign-ins
    assert both("CWE-209") == ("A04:2021", "A10:2025")  # an error that says too much
    assert both("CWE-1395") == ("", "A03:2025")  # a vulnerable component: new in 2025
    # What a finding stores is its 2021 category, whatever its weakness says…
    assert both("CWE-209", "A05:2021") == ("A05:2021", "A10:2025")
    assert both("CWE-209", "A05") == ("A05:2021", "A10:2025")
    # …and where the weakness is on no list of 2025, the 2021 category is
    # carried over as OWASP says it continues.
    assert top10.from_cwe("CWE-1336", top10.Y2025) == ""
    assert both("CWE-1336", "A03:2021") == ("A03:2021", "A05:2025")
    assert both("CWE-99999", "A06:2021") == ("A06:2021", "A03:2025")
    assert both("CWE-99999") == ("", "")
    assert both("", "") == ("", "")


def test_the_api_list_by_what_its_pages_cite_and_no_further() -> None:
    assert top10.api_category("CWE-639") == "API1:2023"
    assert top10.api_category("CWE-307") == "API2:2023"
    assert top10.api_category("CWE-915") == "API3:2023"
    assert top10.api_category("CWE-770") == "API4:2023"
    assert top10.api_category("CWE-918") == "API7:2023"
    assert top10.api_category("CWE-942") == "API8:2023"
    # Cited by two entries: the choice is on record.
    assert top10.api_category("CWE-285") == "API5:2023"
    assert top10.api_category("CWE-319") == "API8:2023"
    # Two numbers half of every list could claim are no entry's.
    assert top10.api_category("CWE-20") == "" and top10.api_category("CWE-200") == ""
    assert top10.api_category("CWE-79") == ""


def test_what_a_finding_is_shown_with() -> None:
    assert top10.shown("CWE-89", "A03:2021") == {"2021": "A03:2021", "2025": "A05:2025"}
    assert top10.shown("CWE-639", "", api=True) == {
        "2021": "A01:2021",
        "2025": "A01:2025",
        "api_2023": "API1:2023",
    }
    # An app's finding is filed under the Mobile Top 10: not re-read as the web's.
    assert top10.shown("CWE-312", "M9") == {}
    # A person who wrote the 2025 category is taken at their word.
    assert top10.shown("CWE-99999", "A02:2025") == {"2025": "A02:2025"}
    assert top10.shown("", "") == {}
    assert top10.edition_of("2025") == "2025" and top10.edition_of(None) == "2021"
    assert top10.edition_of("1999") == "2021"


# ── ASVS 5.0 ─────────────────────────────────────────────────────────────────


def test_every_asvs_5_identifier_is_in_owasps_own_list() -> None:
    doc = _doc("owasp_asvs_5.0.0.json")
    chapters = doc["chapters"]
    sections = {sid: s["name"] for c in chapters.values() for sid, s in c["sections"].items()}
    requirements = [
        r for c in chapters.values() for s in c["sections"].values() for r in s["requirements"]
    ]
    assert len(chapters) == 17 and len(requirements) == doc["requirements"] == 345
    for control, title in compliance.CONTROLS[ASVS5].items():
        official = sections.get(control) or chapters.get(control, {}).get("name")
        assert official, control
        # The title is the standard's own name for the section.
        assert title.lower() == official.lower(), control
    for topic in compliance.TOPICS:
        for control in topic.asvs5:
            assert control in compliance.CONTROLS[ASVS5], (topic.key, control)
        # A class with a place in 4.0.3 has one in 5.0, and the other way round.
        assert bool(topic.asvs) == bool(topic.asvs5), topic.key


def test_a_weakness_lands_in_the_section_of_asvs_5_that_asks_about_it() -> None:
    def of(cwe: str, mobile: bool = False) -> list[str]:
        refs, _how = compliance.suggest(cwe, "", mobile=mobile, frameworks=(ASVS5,))
        return [c for f, c in _pairs(refs) if f == ASVS5]

    assert of("CWE-89") == ["V1.2"]  # V1.2.4: parameterized queries
    assert of("CWE-78") == ["V1.2"]  # V1.2.5: OS command injection
    assert of("CWE-79") == ["V1.2", "V3.2"]  # V1.2.1 output encoding; V3.2.2 safe rendering
    assert of("CWE-1336") == ["V1.3"]  # V1.3.7: template injection
    assert of("CWE-918") == ["V1.3"]  # V1.3.6: SSRF
    assert of("CWE-611") == ["V1.5"]  # V1.5.1: XML parsers
    assert of("CWE-601") == ["V3.7"]  # V3.7.2: redirects to an allowlist
    assert of("CWE-352") == ["V3.5"]  # V3.5.1: cross-origin requests
    assert of("CWE-614") == ["V3.3"]  # V3.3.1: the Secure attribute
    assert of("CWE-1021") == ["V3.4"]  # V3.4.6: frame-ancestors
    assert of("CWE-22") == ["V5.3"]  # V5.3.2: file paths
    assert of("CWE-306") == ["V6"]
    assert of("CWE-307") == ["V6.3"]  # V6.3.1: brute force
    assert of("CWE-384") == ["V7.2"]  # V7.2.4: a new token at sign-in
    assert of("CWE-613") == ["V7.3", "V7.4"]
    assert of("CWE-639") == ["V8.2", "V8.3"]
    assert of("CWE-347") == ["V9.1"]  # V9.1.1: a token's signature
    assert of("CWE-327") == ["V11.3", "V12.1"]
    assert of("CWE-319") == ["V12.2"]  # V12.2.1: TLS for every connection
    assert of("CWE-548") == ["V13.4"]  # V13.4.3: directory listings
    assert of("CWE-209") == ["V16.5"]  # V16.5.1: a generic error message
    assert of("CWE-1395") == ["V15.2"]  # V15.2.1: components kept current
    # A mobile app is verified against MASVS, not either ASVS.
    assert of("CWE-89", mobile=True) == []


def test_the_two_versions_of_asvs_are_two_frameworks() -> None:
    both = compliance.suggest("CWE-89", "", frameworks=(compliance.ASVS, ASVS5))[0]
    assert _pairs(both) == [(compliance.ASVS, "V5.3"), (ASVS5, "V1.2")]
    # V5 is validation in 4.0.3 and file handling in 5.0: a stored reference
    # is read by the framework it names.
    kept = compliance.normalize([{"framework": ASVS5, "control": "V5.3"}], mobile=False)
    assert compliance.resolve(kept)[0]["title"] == "File storage"
    kept = compliance.normalize([{"framework": compliance.ASVS, "control": "V5.3"}], mobile=False)
    assert compliance.resolve(kept)[0]["title"] == "Output encoding and injection prevention"
    assert compliance.normalize([{"framework": ASVS5, "control": "V1.2"}], mobile=True) == []
    assert compliance.short_text([{"framework": ASVS5, "control": "V1.2"}]) == "ASVS 5.0 V1.2"
    assert compliance_text.label(ASVS5, "id") == "OWASP ASVS 5.0.0"
    assert compliance_text.title(ASVS5, "V1.2", "id") == "Pencegahan injeksi"
    # A project that chose nothing keeps 4.0.3; a new one starts with 5.0.
    assert compliance.chosen([]) == (
        compliance.PCI,
        compliance.ISO,
        compliance.ASVS,
        compliance.MASVS,
    )
    assert compliance.NEW_PROJECT_FRAMEWORKS == (
        compliance.PCI,
        compliance.ISO,
        ASVS5,
        compliance.MASVS,
    )
    assert "ASVS 5.0.0" in compliance.catalog_text(mobile=False, frameworks=(ASVS5,))
    assert compliance.catalog_text(mobile=True, frameworks=(ASVS5, BSSN)) == ""


# ── BSSN 4/2021 ──────────────────────────────────────────────────────────────


def test_every_provision_of_bssn_cited_is_one_the_regulation_has() -> None:
    doc = _doc("bssn_4_2021.json")
    assert len(doc["source_sha256"]) == 64 and "Nomor 4 Tahun 2021" in doc["standard"]
    functions = doc["functions"]
    # Pasal 26 lists thirteen functions, (a) to (m); Pasal 27 has a paragraph each.
    assert list(functions) == [f"Ps. 26({x})" for x in "abcdefghijklm"]
    assert [f["procedures"] for f in functions.values()] == [
        f"Pasal 27 ayat ({n})" for n in range(1, 14)
    ]
    assert set(compliance.CONTROLS[BSSN]) == set(functions) | set(doc["testing"])
    assert compliance.FRAMEWORKS[BSSN].testing == tuple(doc["testing"])
    for key, letters in compliance._BSSN_OF.items():
        assert key in compliance._BY_KEY, key
        assert letters and set(letters) <= set("abcdefghijklm"), key
    # Each control says where its procedures are, in both languages.
    for n, control in enumerate(functions, start=1):
        assert f"Ps. 27({n})" in compliance.CONTROLS[BSSN][control], control
        assert f"Ps. 27({n})" in compliance_text.title(BSSN, control, "id"), control
    [(title, url)] = compliance.FRAMEWORKS[BSSN].citation
    assert "Nomor 4 Tahun 2021" in title and url == doc["source"]


def test_a_weakness_bears_on_the_function_of_bssn_whose_procedures_name_it() -> None:
    def of(cwe: str, mobile: bool = False) -> list[str]:
        refs, _how = compliance.suggest(cwe, "", mobile=mobile, frameworks=(BSSN,))
        return [c for f, c in _pairs(refs) if f == BSSN]

    assert of("CWE-89") == ["Ps. 26(d)"]  # Ps. 27(4)h: database injection
    assert of("CWE-79") == ["Ps. 26(d)"]  # Ps. 27(4)g: script content
    assert of("CWE-307") == ["Ps. 26(a)"]  # Ps. 27(1)d: a maximum of wrong passwords
    assert of("CWE-521") == ["Ps. 26(a)"]  # Ps. 27(1)c: length, composition, age
    assert of("CWE-613") == ["Ps. 26(b)"]  # Ps. 27(2)d: when a session ends
    assert of("CWE-639") == ["Ps. 26(c)"]  # Ps. 27(3)a: users authorized
    assert of("CWE-327") == ["Ps. 26(e)", "Ps. 26(h)"]
    assert of("CWE-209") == ["Ps. 26(f)"]  # Ps. 27(6)a: what an error message shows
    assert of("CWE-319") == ["Ps. 26(h)"]  # Ps. 27(8)a: encrypted communication
    assert of("CWE-841") == ["Ps. 26(j)"]  # Ps. 27(10)a: steps in order
    assert of("CWE-434") == ["Ps. 26(k)"]  # Ps. 27(11)b: the content type expected
    assert of("CWE-16") == ["Ps. 26(m)"]  # Ps. 27(13)a: the server as recommended
    # What nothing more is known of still has to be found by the periodic test.
    assert of("CWE-99999") == ["Ps. 25(4)"]
    # Its standard for mobile applications is not catalogued.
    assert of("CWE-89", mobile=True) == []
    # The function for APIs is for a person to choose: no class suggests it.
    assert (BSSN, "Ps. 26(l)") in compliance.BY_CHOICE
    duties = compliance.testing_duties((BSSN,), "id")
    assert [(d["framework"], d["control"]) for d in duties] == [(BSSN, "Ps. 25(4)")]
    assert "pengujian penetrasi" in duties[0]["title"]
    assert compliance.cited((BSSN,))[0]["instruments"][0]["url"].startswith("https://")


# ── an engine's finding gets its category from its weakness ──────────────────


def _raw(**over) -> RawFinding:
    fields = {
        "title": "An alert",
        "description": "",
        "severity": Severity.MEDIUM,
        "confidence": Confidence.MEDIUM,
        "cwe": "CWE-89",
        "owasp_category": "",
        "cvss_vector": "",
        "endpoint": "/search",
        "param": "q",
        "engine": ScanEngine.ZAP,
        "test_class": "zap",
    }
    return RawFinding(**{**fields, **over})


def test_an_engine_finding_with_no_category_is_filed_by_its_weakness() -> None:
    assert normalize(_raw(), "t").owasp_category == "A03:2021"
    assert normalize(_raw(engine=ScanEngine.NUCLEI, cwe="CWE-22"), "t").owasp_category == "A01:2021"
    # A weakness OWASP's list of 2021 does not hold, or none at all: left empty.
    assert normalize(_raw(cwe="CWE-1336"), "t").owasp_category == ""
    assert normalize(_raw(cwe="CWE-0"), "t").owasp_category == ""
    # What a check wrote is kept, whatever its weakness would say.
    assert normalize(_raw(owasp_category="A05:2021", cwe="CWE-209"), "t").owasp_category == (
        "A05:2021"
    )
    # An app's finding is never filed under the web list.
    assert normalize(_raw(engine=ScanEngine.APK, cwe="CWE-312"), "t").owasp_category == ""
    assert normalize(_raw(engine=ScanEngine.APK, owasp_category="M9"), "t").owasp_category == "M9"


# ── a project's choice ───────────────────────────────────────────────────────


def _new_project(client, org) -> dict:
    now = datetime.now(UTC)
    r = client.post(
        "/api/projects",
        json={
            "organization_id": str(org.id),
            "name": "A new engagement",
            "window_start": (now + timedelta(days=1)).isoformat(),
            "window_end": (now + timedelta(days=30)).isoformat(),
        },
    )
    assert r.status_code == 201, r.text
    return r.json()


def test_a_new_project_starts_with_the_current_editions_and_an_old_one_keeps_its_own(
    client, make_user, login, make_project, org
) -> None:
    login(make_user(Role.LEAD))
    new = _new_project(client, org)
    assert new["owasp_top10"] == "2025"
    assert new["compliance_frameworks"] == ["pci_dss", "iso_27001", "owasp_asvs_5", "owasp_masvs"]
    # One that was there before it could be chosen (a row with nothing set).
    old = client.get(f"/api/projects/{make_project().id}").json()
    assert old["owasp_top10"] == "2021"
    assert old["compliance_frameworks"] == ["pci_dss", "iso_27001", "owasp_asvs", "owasp_masvs"]

    url = f"/api/projects/{old['id']}"
    r = client.patch(url, json={"owasp_top10": "2025"})
    assert r.status_code == 200 and r.json()["owasp_top10"] == "2025", r.text
    assert client.patch(url, json={"owasp_top10": "2017"}).status_code == 422
    # Both versions of ASVS and BSSN's standard can be chosen, in the catalog's order.
    r = client.patch(
        url, json={"compliance_frameworks": ["bssn_spbe", "owasp_asvs_5", "owasp_asvs"]}
    )
    assert r.status_code == 200, r.text
    assert r.json()["compliance_frameworks"] == ["owasp_asvs", "owasp_asvs_5", "bssn_spbe"]
    listed = {f["key"]: f for f in client.get("/api/system/compliance-frameworks").json()}
    assert listed["owasp_asvs_5"]["default"] is False and listed["owasp_asvs"]["default"] is True
    assert listed["bssn_spbe"]["controls"] == 14 and len(listed["bssn_spbe"]["instruments"]) == 1


def test_a_finding_shows_its_category_of_both_editions(
    client, make_user, login, make_target, db
) -> None:
    login(make_user(Role.LEAD))
    target = make_target(ready=True)
    f = _finding(db, target, cwe="CWE-639")
    body = client.get(f"/api/findings/{f.id}").json()
    assert (body["owasp_category"], body["owasp_2021"], body["owasp_2025"]) == (
        "A03:2021",
        "A03:2021",
        "A01:2025",
    )
    assert body["owasp_api"] == ""
    rows = client.get(f"/api/findings?target_id={target.id}").json()
    rows = rows["items"] if isinstance(rows, dict) else rows
    assert rows[0]["owasp_2025"] == "A01:2025"
    # On a target that is an API, its entry of the API list as well.
    target.type = TargetType.API
    db.commit()
    assert client.get(f"/api/findings/{f.id}").json()["owasp_api"] == "API1:2023"


# ── reports ──────────────────────────────────────────────────────────────────


@pytest.fixture
def held(client, make_user, login, make_target, db):
    """A project with an injection, an error that says too much, a false
    positive and a finding whose weakness no list holds."""
    lead = make_user(Role.LEAD)
    login(lead)
    target = make_target(ready=True)
    sure = {"confidence": Confidence.HIGH}
    _finding(db, target, severity=Severity.CRITICAL, **sure)
    _finding(db, target, title="Verbose error page", cwe="CWE-209", **sure)
    gone = _finding(db, target, title="Not a finding", cwe="CWE-79", **sure)
    gone.status = FindingStatus.FALSE_POSITIVE
    odd = _finding(db, target, title="Something else", cwe="CWE-99999", **sure)
    odd.owasp_category = ""
    db.commit()
    db.expire_all()
    return db.get(Project, target.project_id)


def _table(data: dict) -> dict[str, dict]:
    return {row["code"]: row for row in data["owasp_top10"]["rows"]}


def test_a_reports_table_is_of_the_edition_the_project_counts_by(held, db) -> None:
    user = db.query(User).first()
    data = build_dataset(db, held, "en", user)
    listed = data["owasp_top10"]
    assert (listed["edition"], listed["label"]) == ("2021", "OWASP Top 10:2021")
    rows = _table(data)
    assert list(rows) == [f"A{n:02d}:2021" for n in range(1, 11)]
    # The stored category is what counts for 2021: both are under injection.
    assert (rows["A03:2021"]["total"], rows["A03:2021"]["worst"]) == (2, "critical")
    assert rows["A01:2021"]["total"] == 0 and rows["A01:2021"]["worst"] is None
    # The false positive is in no row; what no list holds is counted beside it.
    assert (listed["filed"], listed["unfiled"]) == (2, 1)

    held.owasp_top10 = "2025"
    db.commit()
    data = build_dataset(db, held, "en", user)
    rows = _table(data)
    assert data["owasp_top10"]["label"] == "OWASP Top 10:2025"
    assert rows["A05:2025"]["name"] == "Injection" and rows["A05:2025"]["total"] == 1
    # The error message is its own category in 2025, by its weakness.
    assert rows["A10:2025"]["total"] == 1 and rows["A10:2025"]["open"] == 1
    by_title = {f["title"]: f for f in data["findings"]}
    assert rows["A10:2025"]["refs"] == [by_title["Verbose error page"]["ref"]]
    # A finding names both, the edition the report counts by first.
    assert by_title["Verbose error page"]["owasp_label"] == (
        "A10:2025 Mishandling of Exceptional Conditions · A03:2021 Injection"
    )
    assert by_title["Something else"]["owasp_label"] == ""
    json.dumps(data)


@pytest.mark.parametrize(("lang", "edition"), [("en", "2021"), ("id", "2025"), ("id", "2021")])
def test_the_technical_report_has_the_table_in_both_languages(held, db, lang, edition) -> None:
    held.owasp_top10 = edition
    db.commit()
    data = build_dataset(db, held, lang, db.query(User).first())
    page = html_r.render_html(data, "technical", lang)
    assert html_r.t(lang, "top10.title", list=f"OWASP Top 10:{edition}") in page
    assert html_r.t(lang, "top10.text")[:40] in page
    for code in top10.categories(edition):
        assert code in page and html_r._e(top10.name(code, lang)) in page, code
    assert html_r._plural(lang, 1, "top10.unfiled") in page
    if lang == "id":
        assert "Temuan menurut OWASP Top 10" in page
        assert ("Injeksi" in page) and ("Kegagalan Kriptografi" in page)
    # The executive report is not where the table goes.
    assert html_r.t(lang, "top10.text")[:40] not in html_r.render_html(data, "executive", lang)


def test_a_report_with_nothing_filed_still_says_what_was_not_tested(
    db, make_user, make_target
) -> None:
    """The table used to be left out of a report with no finding to count.
    It is printed now, because an absent table read as ten sound categories:
    each row says how far it was tested (tests/test_top10_tested.py)."""
    make_user(Role.LEAD)
    target = make_target(ready=True)
    db.expire_all()
    data = build_dataset(db, db.get(Project, target.project_id), "en", db.query(User).first())
    assert data["owasp_top10"]["filed"] == 0 and data["owasp_top10"]["tested"] is True
    page = html_r.render_html(data, "technical", "en")
    assert "Findings by OWASP Top 10" in page and "Not tested" in page


def test_the_word_report_has_the_table(held, client, db) -> None:
    held.owasp_top10 = "2025"
    db.commit()
    r = _gen(client, held.id, "technical", "docx", lang="id")
    assert r.status_code == 201, r.text
    docx = read_docx(io.BytesIO(client.get(f"/api/reports/{r.json()['id']}/download").content))
    text = "\n".join(p.text for p in docx.paragraphs) + "\n".join(
        cell.text for table in docx.tables for row in table.rows for cell in row.cells
    )
    assert "Temuan menurut OWASP Top 10:2025" in text
    assert "A10:2025 Kesalahan Penanganan Kondisi Tak Terduga" in text
    assert "A03:2025 Kegagalan Rantai Pasok Perangkat Lunak" in text


@pytest.mark.parametrize("lang", ["en", "id"])
def test_a_report_lists_the_new_frameworks_controls_in_both_languages(
    client, make_user, login, make_target, db, lang
) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    project = db.get(Project, target.project_id)
    project.compliance_frameworks = [ASVS5, BSSN]
    db.commit()
    f = _finding(db, target, severity=Severity.CRITICAL, confidence=Confidence.HIGH)
    r = c.post("/api/ai/proposals", json={"agent": "compliance", "subject_id": str(f.id)})
    assert r.status_code == 201, r.text
    assert c.post(f"/api/ai/proposals/{r.json()['id']}/approve").status_code == 200
    db.expire_all()
    data = build_dataset(db, db.get(Project, target.project_id), lang, db.query(User).first())
    [row] = data["findings"]
    assert row["compliance_text"] == "ASVS 5.0 V1.2 · BSSN Ps. 26(d)"
    assert [(s["framework"], s["control"]) for s in data["compliance_summary"]] == [
        (ASVS5, "V1.2"),
        (BSSN, "Ps. 26(d)"),
    ]
    page = html_r.render_html(data, "technical", lang)
    assert "OWASP ASVS 5.0.0" in page
    assert html_r._e(compliance_text.title(ASVS5, "V1.2", lang)) in page
    assert html_r._e(compliance_text.label(BSSN, lang)) in page
    assert html_r._e(compliance_text.title(BSSN, "Ps. 26(d)", lang)) in page
    # The provision a periodic test is due under, and where the rule was read.
    assert "Ps. 25(4)" in page and "Peraturan BSSN Nomor 4 Tahun 2021" in page
    if lang == "id":
        assert "Pencegahan injeksi" in page and "Sistem Pemerintahan Berbasis Elektronik" in page
