"""Every finding the newer tests file — what an application does with input
and what it serves — carries what a finding must: a title, a description, a
weakness, a CVSS vector in the band of its severity, and advice of its own in
English and in Indonesian (app/reporting/mitigation.py)."""

from __future__ import annotations

import re
from datetime import UTC, datetime

import pytest

from app.enums import Confidence, Severity
from app.oast.session import Planted
from app.oast.store import Hit
from app.reporting.dataset import CWE_NAMES
from app.reporting.mitigation import mitigation_for
from app.scanning import (
    attacks,
    checks,
    places,
    prompt_canary,
    prototype_pollution,
    resource_limits,
    serialized,
    tactics,
    xml_entities,
)
from app.scanning.checks import CheckContext
from app.scanning.normalize import RawFinding
from tests.body_target import serving
from tests.test_attacks import _client

from .test_prototype_page import _Browser
from .test_storage_names import SITE, _run


def _gathered() -> list[RawFinding]:
    """One finding of every kind the newer tests file, as they file it."""
    found: list[RawFinding] = []
    with serving() as target:
        run = tactics.Run(_client(), CheckContext(), both_keys=True)

        def at(place: places.Place, key: str) -> None:
            found.extend(tactics.REGISTRY[key].run(run, place).findings)

        body = places.of_whole_body
        at(body("POST", target.url + "/api/xml", "application/xml")[0], "xml.entity_file")
        profile = '{"name":"ada"}'
        for path in ("/api/profile", "/api/quiet-profile"):
            at(
                body("POST", target.url + path, "application/json", profile)[0],
                "prototype.property",
            )
        from dataclasses import replace

        for path in ("/api/chat", "/api/guarded-chat"):
            asked = places.of_json("POST", target.url + path, {"message": "hi"})[0]
            at(replace(asked, purpose="prompt"), "prompt.canary")
        for path in ("/api/items", "/api/few"):
            at(places.of_address(f"{target.url}{path}?limit=10")[0], "limit.page_size")
    planted = Planted(
        "t" * 32, "http://cb.test/c/t", "/api/xml", "XML body", "POST /api/xml with x"
    )
    hit = Hit("t" * 32, datetime.now(UTC), "203.0.113.9", "GET", "/c/t", "Java/17")
    found.append(
        xml_entities._fetched(planted, [hit], {"203.0.113.9"}, "XML body of POST /api/xml", [])
    )
    found.append(xml_entities.uploaded_finding(planted, [hit], set(), xml_entities.SVG))
    found.append(
        attacks._taken_finding(
            attacks._UploadTo("POST", "http://t/upload", [], "document"),
            ["riftscope-upload-a-1.php"],
        )
    )
    found.append(resource_limits.depth_finding("/graphql", "GET", "me", ("friends",), 12, 200))
    found.append(resource_limits.depth_finding("/graphql", "GET", "me", ("friends",), 3, 200))
    found.append(resource_limits.alias_finding("/graphql", "POST", 200))
    browser = _Browser({("__proto__", "query")})
    found.extend(prototype_pollution.check_client(browser, "https://shop.test/search"))
    held = [
        ("cookie", "prefs", serialized.JAVA, "rO0ABXNy"),
        ("hidden field", "__VIEWSTATE", serialized.VIEWSTATE, "/wEPBQVo"),
        ("parameter", "restore", serialized.PICKLE, "gASVJAAA"),
        ("cookie", "cart", serialized.PHP_OBJECT, 'O:8:"std'),
    ]
    found.extend(serialized.findings("/account", held, set()))
    site, _asked, _looked_up = _run(SITE)
    found.extend(f for f in site if f.param == "storage-addresses" or "resolve" in f.title)
    return found


@pytest.fixture(scope="module")
def gathered() -> list[RawFinding]:
    return _gathered()


def test_every_kind_is_there(gathered) -> None:
    by_cwe = {f.cwe for f in gathered}
    assert by_cwe == {
        "CWE-611",  # an external entity: in a body, in an uploaded file
        "CWE-1321",  # prototype pollution: in the page, on the server
        "CWE-1427",  # a target's own AI feature
        "CWE-770",  # a page size, GraphQL depth and aliases
        "CWE-434",  # an upload taken and not found
        "CWE-502",  # a serialized object handed out
        "CWE-200",  # storage addresses
        "CWE-610",  # a name that leads nowhere
    }
    assert len(gathered) == 21
    # The weaknesses have a name a report can print.
    assert all(CWE_NAMES.get(cwe) for cwe in by_cwe)


def test_each_carries_what_a_finding_must(gathered) -> None:
    for f in gathered:
        assert 20 <= len(f.title) <= 200, f.title
        assert len(f.description) > 200 and f.evidence, f.title
        assert re.fullmatch(r"CWE-\d+", f.cwe) and re.fullmatch(r"A\d\d:2021", f.owasp_category)
        assert f.endpoint.startswith("/") and f.param, f.title
        assert f.cvss_vector.startswith("CVSS:3.1/"), f.title
        # The vector's score stands in the band the severity names.
        assert checks._in_band(f.severity, f.cvss_vector), (f.title, f.severity, f.cvss_vector)
        # What the engine is not sure of is a lead, and its text says so.
        if f.confidence != Confidence.HIGH:
            assert "lead" in f.description.lower(), f.title
        if f.severity == Severity.INFO:
            assert f.confidence == Confidence.HIGH


@pytest.mark.parametrize("lang", ["en", "id"])
def test_each_gets_advice_of_its_own_in_both_languages(gathered, lang: str) -> None:
    seen: set[str] = set()
    for f in gathered:
        as_reported = {
            "title": f.title,
            "description": f.description,
            "severity": f.severity.value,
            "cwe": f.cwe,
            "cve": "",
            "param": f.param,
            "endpoint": f.endpoint,
            "evidence": f.evidence,
            "remediation": f.remediation,
            "references": [],
            "test_class": f.test_class,
            "base_url": "https://shop.example.test",
            "target_hostname": "shop.example.test",
        }
        m = mitigation_for(as_reported, None, lang)
        assert m["source"] == "playbook", f.title  # never the generic fallback
        for field in ("title", "short_term", "permanent_fix", "action"):
            assert m[field].strip(), (f.title, field)
            assert not m[field].startswith("mit."), m[field]
            assert not re.search(r"\{[a-z_]+\}", m[field]), m[field]
        assert m["references"] and all(r.startswith("https://") for r in m["references"])
        assert m["verify"] and all(v["expect"] for v in m["verify"])
        seen.add(m["title"])
    # Eight playbooks between them; two of them name what was found.
    assert len(seen) >= 8
    if lang == "id":
        assert any("prototipe" in title for title in seen)


def test_the_tactics_that_file_them_say_which_weakness_they_show() -> None:
    weakness = {t.key: t.weakness for t in tactics.REGISTRY.values()}
    assert weakness["xml.entity_file"] == weakness["xml.entity_callback"] == "CWE-611"
    assert weakness["prototype.property"] == "CWE-1321"
    assert weakness["prompt.canary"] == prompt_canary.CWE == "CWE-1427"
    assert weakness["limit.page_size"] == resource_limits.CWE == "CWE-770"
    assert weakness["template.body"] == "CWE-1336" and weakness["traversal.body"] == "CWE-22"
