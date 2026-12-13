"""A reference to the testing guide points at the version the product cites
(matrix row TR5).

The methodology cites the OWASP Web Security Testing Guide v4.2
(app/methodology.py). The guide's "latest" address is the edition in
development, whose cases are renumbered and renamed as it is written, so a
link through it stops saying what the report said. Each page named below was
fetched under the v4.2 address on 12 December 2026 and answered; a reference
that is added has to be looked up there and added here.
"""

from __future__ import annotations

import re
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import methodology
from app.models import ResolutionGuide
from app.reporting import mitigation
from app.resolutions_seed import _GUIDES, _MOVED_LINKS, seed_resolutions

APP = Path(mitigation.__file__).resolve().parents[1]
GUIDE = "https://owasp.org/www-project-web-security-testing-guide"

V42_PAGES = {
    "/01-Information_Gathering/02-Fingerprint_Web_Server",
    "/01-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage",
    "/01-Information_Gathering/05-Review_Webpage_Content_for_Information_Leakage",
    "/02-Configuration_and_Deployment_Management_Testing/",
    "/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
    "/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods",
    "/02-Configuration_and_Deployment_Management_Testing/11-Test_Cloud_Storage",
    "/03-Identity_Management_Testing/",
    "/04-Authentication_Testing/04-Testing_for_Bypassing_Authentication_Schema",
    "/04-Authentication_Testing/05-Testing_for_Vulnerable_Remember_Password",
    "/04-Authentication_Testing/06-Testing_for_Browser_Cache_Weaknesses",
    "/04-Authentication_Testing/07-Testing_for_Weak_Password_Policy",
    "/05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema",
    "/05-Authorization_Testing/03-Testing_for_Privilege_Escalation",
    "/06-Session_Management_Testing",
    "/06-Session_Management_Testing/03-Testing_for_Session_Fixation",
    "/06-Session_Management_Testing/06-Testing_for_Logout_Functionality",
    "/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection",
    "/09-Testing_for_Weak_Cryptography/01-Testing_for_Weak_Transport_Layer_Security",
    "/10-Business_Logic_Testing/02-Test_Ability_to_Forge_Requests",
    "/10-Business_Logic_Testing/05-Test_Number_of_Times_a_Function_Can_Be_Used_Limits",
    "/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows",
    "/11-Client-side_Testing/10-Testing_WebSockets",
    "/11-Client-side_Testing/11-Testing_Web_Messaging",
}
# A case the guide gained after v4.2: it has no page of that version (the
# v4.2 address answered 404 on the same day), so it is linked where it
# stands in the edition in development.
AFTER_V42 = {"/05-Authorization_Testing/05-Testing_for_OAuth_Weaknesses"}


def _source() -> str:
    return Path(mitigation.__file__).read_text(encoding="utf-8")


def test_the_guide_is_linked_at_the_version_the_methodology_cites() -> None:
    assert methodology.frameworks()[methodology.WSTG].endswith("Testing Guide v4.2")
    assert mitigation._WSTG.removeprefix(GUIDE) == "/v42/4-Web_Application_Security_Testing"
    in_development = mitigation._WSTG_IN_DEVELOPMENT
    assert in_development.removeprefix(GUIDE) == "/latest/4-Web_Application_Security_Testing"
    source = _source()
    named = set(re.findall(r'\{_WSTG\}([^"]*)"', source))
    # One advice picks its page of the business logic chapter by what the
    # finding is: each page it can pick is named where it picks.
    chapter = "/10-Business_Logic_Testing/"
    assert chapter + "{reference}" in named
    picked = set(re.findall(r'kind, reference = "[a-z]+", "([^"]+)"', source))
    named = (named - {chapter + "{reference}"}) | {chapter + page for page in picked}
    assert named == V42_PAGES
    assert set(re.findall(r'\{_WSTG_IN_DEVELOPMENT\}([^"]*)"', source)) == AFTER_V42
    assert not V42_PAGES & AFTER_V42


def test_nothing_else_links_the_edition_in_development() -> None:
    said: dict[str, int] = {}
    for path in sorted(APP.rglob("*.py")):
        count = path.read_text(encoding="utf-8").count("testing-guide/latest")
        if count:
            said[path.relative_to(APP).as_posix()] = count
    # The one constant, in the one module.
    assert said == {"reporting/mitigation.py": 1}
    for guide in _GUIDES:
        for link in guide["references"]:
            if GUIDE in link:
                page = link.removeprefix(f"{GUIDE}/v42/4-Web_Application_Security_Testing")
                assert page in V42_PAGES, link


def test_a_findings_advice_names_the_page_of_v42() -> None:
    finding = {
        "title": "Server banner discloses software version",
        "base_url": "https://shop.test",
        "endpoint": "/",
        "param": "server",
        "evidence": "Server: nginx/1.18.0",
        "description": "",
        "cwe": "CWE-200",
    }
    advice = mitigation._banner(finding, "en", "generic")
    assert advice["references"][0] == (
        f"{GUIDE}/v42/4-Web_Application_Security_Testing"
        "/01-Information_Gathering/02-Fingerprint_Web_Server"
    )


def test_a_guide_stored_before_gets_the_one_link_and_keeps_the_rest(db: Session) -> None:
    ((old, new),) = _MOVED_LINKS.items()
    assert old.removeprefix(GUIDE).startswith("/latest/")
    assert new.removeprefix(f"{GUIDE}/v42/4-Web_Application_Security_Testing") in V42_PAGES
    guide = db.scalars(
        select(ResolutionGuide).where(ResolutionGuide.references.contains([new]))
    ).one()
    seeded = (guide.summary, list(guide.references))
    try:
        # As an installation made before holds it, with a word of its own added.
        guide.references = [old if link == new else link for link in guide.references]
        guide.summary = "Edited here. " + guide.summary
        db.commit()
        assert seed_resolutions(db) == 0
        db.commit()
        db.refresh(guide)
        assert guide.references == seeded[1]
        assert guide.summary.startswith("Edited here. ")
        # A second start changes nothing.
        assert seed_resolutions(db) == 0
        db.refresh(guide)
        assert guide.references == seeded[1]
    finally:
        guide.summary, guide.references = seeded
        db.commit()
