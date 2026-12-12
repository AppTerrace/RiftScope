"""Compliance mapping: the catalog, the agent that proposes from it, and where
an approved mapping shows up.

What these hold: a finding is mapped only to controls the catalog carries, only
after a person approved it, and the agent is never given the finding's evidence.
"""

import collections
import json
import types
import uuid

import pytest
from sqlalchemy import select

from app import compliance
from app.ai import service
from app.enums import Confidence, FindingStatus, Severity, TargetType
from app.models import AiProposal, AuditLog, Finding, Project, User
from app.rbac import Role
from app.reporting import html as html_r
from app.reporting import machine, tracker
from app.reporting.dataset import build_dataset
from tests.test_ai import _finding
from tests.test_ai_safety import FakeProvider

PCI, ISO, ASVS, MASVS = compliance.PCI, compliance.ISO, compliance.ASVS, compliance.MASVS


def _pairs(refs) -> list[tuple[str, str]]:
    return [(r["framework"], r["control"]) for r in refs]


@pytest.fixture
def model_mode(monkeypatch):
    def _use(*answers) -> FakeProvider:
        provider = FakeProvider(*answers)
        cfg = types.SimpleNamespace(
            ai_enabled=True,
            ai_mode="self_hosted",
            air_gapped=True,
            ai_base_url="http://llm.internal:8000/v1",
            ai_model="fake-model",
            ai_timeout_s=60,
            ai_total_timeout_s=240,
            ai_minutes_saved={},
        )
        monkeypatch.setattr(service, "get_settings", lambda: cfg)
        monkeypatch.setattr(service, "model_provider", lambda _settings: provider)
        return provider

    return _use


def _propose(client, subject_id) -> dict:
    r = client.post(
        "/api/ai/proposals", json={"agent": "compliance", "subject_id": str(subject_id)}
    )
    assert r.status_code == 201, r.text
    return r.json()


# ── the catalog ──────────────────────────────────────────────────────────────


def test_the_catalog_is_consistent() -> None:
    used = set(compliance._BASELINE)
    everything = tuple(compliance.FRAMEWORKS)
    for topic in compliance.TOPICS:
        for mobile in (False, True):
            for framework, control in topic.refs(mobile=mobile, frameworks=everything):
                assert compliance.known(framework, control), (topic.key, framework, control)
                used.add((framework, control))
        assert topic.refs(mobile=False), topic.key  # every weakness class maps to something
    # What a regulator's rules name a class for, the catalog has a class for.
    assert set(compliance.REGULATORS) <= set(compliance._BY_KEY)
    # A periodic test is due under a control the catalog holds…
    duties = {(key, c) for key, fw in compliance.FRAMEWORKS.items() for c in fw.testing}
    assert all(compliance.known(f, c) for f, c in duties | compliance.BY_CHOICE)
    used |= duties | compliance.BY_CHOICE
    # A CWE belongs to one weakness class, so its mapping does not depend on order.
    counts = collections.Counter(cwe for topic in compliance.TOPICS for cwe in topic.cwes)
    assert [cwe for cwe, n in counts.items() if n > 1] == []
    # …and on a mobile app to at most one other, which the web reads otherwise.
    apps = collections.Counter(cwe for topic in compliance.TOPICS for cwe in topic.mobile_cwes)
    assert [cwe for cwe, n in apps.items() if n > 1] == []
    assert all(cwe in compliance._BY_CWE for cwe in apps)
    # Nothing is carried that no weakness leads to.
    carried = {(f, c) for f, controls in compliance.CONTROLS.items() for c in controls}
    assert carried - used == set()
    assert set(compliance._BY_OWASP) == {f"A{n:02d}" for n in range(1, 11)}
    assert all(key in compliance._BY_KEY for key in compliance._BY_OWASP.values())


def test_a_weakness_is_mapped_by_its_cwe() -> None:
    refs, how = compliance.suggest("CWE-89", "A03:2021")
    assert _pairs(refs) == [(PCI, "6.2.4"), (ISO, "A.8.28"), (ASVS, "V5.3")]
    assert how == "Mapped from CWE-89 by the built-in catalog."
    assert all("interpreter" in r["reason"] for r in refs)
    # The CWE decides, not the OWASP category beside it.
    assert _pairs(compliance.suggest("CWE-639", "A03:2021")[0])[:2] == [
        (PCI, "6.2.4"),
        (PCI, "7.3.1"),
    ]


def test_an_unknown_cwe_falls_back_to_the_owasp_category_then_to_the_baseline() -> None:
    refs, how = compliance.suggest("CWE-999999", "A06:2021")
    assert (PCI, "6.3.3") in _pairs(refs) and "OWASP A06:2021" in how
    for cwe in ("", "CWE-0", "CWE-999999"):
        refs, how = compliance.suggest(cwe, "")
        assert _pairs(refs) == [(PCI, "6.3.1"), (ISO, "A.8.8")]
        assert "not one the catalog maps" in how


def test_an_owasp_category_of_another_year_is_not_read_as_2021() -> None:
    # A03 is injection in 2021 and software supply chain in 2025.
    assert compliance.topic_for("", "A03:2021").key == "injection"
    assert compliance.topic_for("", "A03").key == "injection"
    assert compliance.topic_for("", "A03:2025") is None
    assert _pairs(compliance.suggest("", "A03:2025")[0]) == [(PCI, "6.3.1"), (ISO, "A.8.8")]


def test_mappings_follow_what_the_standards_cite() -> None:
    """The corrections a read against the standards produced: kept from
    drifting back."""

    def of(cwe: str, mobile: bool = False) -> list[tuple[str, str]]:
        return _pairs(compliance.suggest(cwe, "", mobile=mobile)[0])

    # ASVS cites file upload under file integrity and download, not V12.1 (size and quotas).
    assert [c for f, c in of("CWE-434") if f == ASVS] == ["V12.2", "V12.5"]
    # Cookie flags and error handling came from PCI v3.2.1's 6.5.x, now 6.2.4.
    assert (PCI, "6.2.4") in of("CWE-614") and (PCI, "2.2.6") not in of("CWE-614")
    assert (PCI, "6.2.4") in of("CWE-209")
    # 8.6.2 is about account passwords: a hard-coded key is not under it.
    assert (PCI, "8.6.2") in of("CWE-798") and (PCI, "8.6.2") not in of("CWE-321")
    # A weak hash is not a matter of data in transit.
    assert (PCI, "4.2.1") not in of("CWE-328") and (PCI, "4.2.1") in of("CWE-326")
    # MASWE: hard-coded secrets are a storage weakness; signatures are cryptography.
    assert (MASVS, "MASVS-STORAGE-1") in of("CWE-798", mobile=True)
    assert [c for f, c in of("CWE-347", mobile=True) if f == MASVS] == ["MASVS-CRYPTO-1"]
    # An exposed method has an ASVS home on the web, and a WebView one in an app.
    assert (ASVS, "V14.5") in of("CWE-749")
    assert (MASVS, "MASVS-PLATFORM-2") in of("CWE-749", mobile=True)


def test_a_known_vulnerability_also_bears_on_patching() -> None:
    refs, _ = compliance.suggest("CWE-79", "", has_cve=True)
    pairs = _pairs(refs)
    assert (PCI, "6.2.4") in pairs and (PCI, "6.3.3") in pairs and (ISO, "A.8.8") in pairs
    refs, how = compliance.suggest("", "", has_cve=True)
    assert (PCI, "6.3.3") in _pairs(refs) and "CVE" in how


def test_a_mobile_app_is_mapped_to_masvs_not_asvs() -> None:
    web = _pairs(compliance.suggest("CWE-295", "")[0])
    app = _pairs(compliance.suggest("CWE-295", "", mobile=True)[0])
    assert (ASVS, "V9.1") in web and not any(f == MASVS for f, _ in web)
    assert (MASVS, "MASVS-NETWORK-1") in app and not any(f == ASVS for f, _ in app)
    assert compliance.short_text(compliance.suggest("CWE-926", "", mobile=True)[0]).endswith(
        "MASVS-PLATFORM-1"
    )


def test_what_an_app_is_built_without_is_not_a_browser_protection() -> None:
    """CWE-693 is a header a browser reads on the web, and a protection the
    app's binaries are built without in an app ("Native libraries without full
    RELRO", an executable that is not PIE): each with its own reason and
    controls."""
    web, _ = compliance.suggest("CWE-693", "")
    assert _pairs(web) == [(PCI, "2.2.6"), (ISO, "A.8.9"), (ISO, "A.8.26"), (ASVS, "V14.4")]
    assert {r["reason"] for r in web} == {
        "The finding is about a browser protection the server does not switch on."
    }
    app, how = compliance.suggest("CWE-693", "M7:2024", mobile=True)
    assert _pairs(app) == [(PCI, "6.2.4"), (ISO, "A.8.28"), (MASVS, "MASVS-CODE-4")]
    assert {r["reason"] for r in app} == {
        "The finding is about a protection the app's binaries are built without."
    }
    assert how == "Mapped from CWE-693 by the built-in catalog."
    # The regulators' duty to code securely, not the one to keep servers configured.
    refs, _ = compliance.suggest("CWE-693", "", mobile=True, frameworks=(OJK, BI))
    assert _pairs(refs) == [(OJK, "SEOJK 29/2022 IV.3.i"), (BI, "PADG 24/2024 Ps. 23(c)")]
    # A CWE that means one thing on both is read the same on both.
    assert compliance.topic_for("CWE-295", "", mobile=True) is compliance.topic_for("CWE-295", "")


def test_only_what_the_catalog_holds_survives() -> None:
    refs = compliance.normalize(
        [
            {"framework": ASVS, "control": "V5.3", "reason": "  encodes output  "},
            {"framework": PCI, "control": "6.2.4"},
            {"framework": PCI, "control": " 6.2.4 "},  # the same control, once
            {"framework": PCI, "control": "6.6.6"},  # no such requirement
            {"framework": "nist_800_53", "control": "SI-10"},  # not a framework we carry
            {"framework": PCI},
            "pci_dss 6.2.4",
            None,
        ]
    )
    # In the catalog's order, whatever order they were named in.
    assert refs == [
        {"framework": PCI, "control": "6.2.4"},
        {"framework": ASVS, "control": "V5.3", "reason": "encodes output"},
    ]
    assert compliance.normalize("pci_dss 6.2.4") == [] and compliance.normalize(None) == []
    everything = [
        {"framework": f, "control": c} for f in compliance.CONTROLS for c in compliance.CONTROLS[f]
    ]
    assert len(compliance.normalize(everything)) == compliance.MAX_CONTROLS


def test_a_stored_reference_the_catalog_dropped_is_still_shown() -> None:
    shown = compliance.resolve(
        [{"framework": PCI, "control": "6.2.4"}, {"framework": PCI, "control": "9.9.9"}]
    )
    assert shown[0]["framework_label"] == "PCI DSS v4.0.1" and shown[0]["title"]
    assert shown[1]["control"] == "9.9.9" and shown[1]["title"] == ""
    assert compliance.short_text(shown) == "PCI DSS 6.2.4 · PCI DSS 9.9.9"


# ── the agent ────────────────────────────────────────────────────────────────


def test_a_mapping_reaches_the_finding_only_when_a_person_approves(
    client, make_user, login, make_target, db
) -> None:
    c = login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True))  # SQL injection, CWE-89

    p = _propose(c, finding.id)
    assert p["status"] == "pending" and p["mode"] == "heuristic"
    assert p["title"] == "3 controls · PCI DSS, ISO 27001, ASVS"
    controls = p["proposed"]["controls"]
    assert _pairs(controls) == [(PCI, "6.2.4"), (ISO, "A.8.28"), (ASVS, "V5.3")]
    # Shown with what the identifier means, and why it was chosen.
    assert controls[0]["framework_label"] == "PCI DSS v4.0.1" and controls[0]["title"]
    assert "interpreter" in controls[0]["reason"]
    assert p["proposed"]["not_in_catalog"] == 0
    assert c.get(f"/api/findings/{finding.id}").json()["compliance"] == []

    a = c.post(f"/api/ai/proposals/{p['id']}/approve")
    assert a.status_code == 200, a.text
    assert a.json()["status"] == "applied" and a.json()["apply_ref"] == "compliance:3 controls"

    shown = c.get(f"/api/findings/{finding.id}").json()["compliance"]
    assert [(s["framework_short"], s["control"]) for s in shown] == [
        ("PCI DSS", "6.2.4"),
        ("ISO 27001", "A.8.28"),
        ("ASVS", "V5.3"),
    ]
    assert shown[1]["title"] == "Secure coding"
    db.expire_all()
    # The finding keeps references, not copies of the catalog's text.
    assert db.get(Finding, finding.id).compliance == [
        {"framework": PCI, "control": "6.2.4"},
        {"framework": ISO, "control": "A.8.28"},
        {"framework": ASVS, "control": "V5.3"},
    ]
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "finding.compliance_map"))
    assert entry.details["controls"] == ["pci_dss:6.2.4", "iso_27001:A.8.28", "owasp_asvs:V5.3"]
    assert entry.details["previous"] == [] and entry.details["ai_proposal"] == p["id"]


def test_rejecting_leaves_the_finding_unmapped(client, make_user, login, make_target, db) -> None:
    c = login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True))
    p = _propose(c, finding.id)
    assert (
        c.post(f"/api/ai/proposals/{p['id']}/reject", json={"note": "out of PCI scope"}).status_code
        == 200
    )
    db.expire_all()
    assert db.get(Finding, finding.id).compliance == []


def test_a_model_cannot_add_a_control_the_catalog_does_not_hold(
    client, make_user, login, make_target, db, model_mode
) -> None:
    c = login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True))
    provider = model_mode(
        {
            "controls": [
                {"framework": "pci_dss", "control": "6.2.4", "reason": "Injection is named there."},
                {"framework": "pci_dss", "control": "6.5.1", "reason": "From an older version."},
                {"framework": "iso_27001", "control": "A.14.2.5", "reason": "The 2013 numbering."},
                {
                    "framework": "owasp_masvs",
                    "control": "MASVS-CODE-4",
                    "reason": "Not a mobile app.",
                },
                {"framework": "owasp_asvs", "control": "V5.3", "reason": ""},
            ],
            "rationale": "SQL injection in a login form.",
        }
    )

    p = _propose(c, finding.id)
    assert _pairs(p["proposed"]["controls"]) == [(PCI, "6.2.4"), (ASVS, "V5.3")]
    # The reviewer is told that the model named more than was kept.
    assert p["proposed"]["not_in_catalog"] == 3
    assert p["title"] == "2 controls · PCI DSS, ASVS"

    sent = provider.calls[0].user
    # The model chooses from the catalog it is shown …
    assert (
        "[pci_dss] PCI DSS v4.0.1" in sent
        and "  6.2.4: " in sent
        and "  A.8.28: Secure coding" in sent
    )
    assert "MASVS" not in sent  # … which, for a web target, has no mobile controls in it
    # … knowing the finding's classification, and nothing of its evidence.
    assert "CWE-89" in sent and "SQL injection in the login form" in sent
    assert "SQL syntax error" not in sent and "POST /login" not in sent
    assert "Hunter2Hunter2" not in sent

    assert c.post(f"/api/ai/proposals/{p['id']}/approve").status_code == 200
    db.expire_all()
    assert _pairs(db.get(Finding, finding.id).compliance) == [(PCI, "6.2.4"), (ASVS, "V5.3")]


def test_a_proposal_that_names_nothing_usable_cannot_be_approved(
    client, make_user, login, make_target, db, model_mode
) -> None:
    c = login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True))
    model_mode({"controls": [{"framework": "pci_dss", "control": "13.1"}], "rationale": "?"})
    p = _propose(c, finding.id)
    assert p["title"] == "No control proposed" and p["proposed"]["controls"] == []
    r = c.post(f"/api/ai/proposals/{p['id']}/approve")
    assert r.status_code == 409 and "names no control" in r.json()["detail"]
    db.expire_all()
    assert db.get(Finding, finding.id).compliance == []
    assert db.get(AiProposal, uuid.UUID(p["id"])).status.value == "pending"


def test_what_is_applied_is_checked_against_the_catalog_again(
    client, make_user, login, make_target, db
) -> None:
    """A stored proposal is data: a control slipped into it is not applied."""
    c = login(make_user(Role.LEAD))
    finding = _finding(db, make_target(ready=True))
    p = _propose(c, finding.id)
    stored = db.get(AiProposal, uuid.UUID(p["id"]))
    stored.proposed = {
        **stored.proposed,
        "controls": [*stored.proposed["controls"], {"framework": "pci_dss", "control": "99.9"}],
    }
    db.commit()
    assert c.post(f"/api/ai/proposals/{p['id']}/approve").status_code == 200
    db.expire_all()
    assert (PCI, "99.9") not in _pairs(db.get(Finding, finding.id).compliance)
    assert len(db.get(Finding, finding.id).compliance) == 3


def test_a_proposal_goes_stale_when_the_finding_is_reclassified_or_mapped(
    client, make_user, login, make_target, db
) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    reclassified = _finding(db, target)
    p = _propose(c, reclassified.id)
    reclassified.cwe = "CWE-79"
    db.commit()
    r = c.post(f"/api/ai/proposals/{p['id']}/approve")
    assert r.status_code == 409 and "CWE" in r.json()["detail"]

    twice = _finding(db, target)
    first, second = _propose(c, twice.id), _propose(c, twice.id)
    assert c.post(f"/api/ai/proposals/{first['id']}/approve").status_code == 200
    r = c.post(f"/api/ai/proposals/{second['id']}/approve")
    assert r.status_code == 409 and "compliance mapping" in r.json()["detail"]


def test_approving_takes_both_permissions(client, make_user, login, make_target, db) -> None:
    finding = _finding(db, make_target(ready=True))
    c = login(make_user(Role.TESTER))
    p = _propose(c, finding.id)  # a tester may ask …
    assert c.post(f"/api/ai/proposals/{p['id']}/approve").status_code == 403  # … not decide
    c = login(make_user(Role.DEVELOPER))  # triages findings, but does not approve proposals
    assert c.post(f"/api/ai/proposals/{p['id']}/approve").status_code == 403
    c = login(make_user(Role.LEAD))
    assert c.post(f"/api/ai/proposals/{p['id']}/approve").status_code == 200


def test_a_mobile_app_finding_is_mapped_to_masvs(client, make_user, login, make_target, db) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    target.type = TargetType.MOBILE_APP
    db.commit()
    finding = _finding(db, target, title="Exported activity without a permission", cwe="CWE-926")
    p = _propose(c, finding.id)
    assert (MASVS, "MASVS-PLATFORM-1") in _pairs(p["proposed"]["controls"])
    assert not any(f == ASVS for f, _ in _pairs(p["proposed"]["controls"]))
    preview = c.get(f"/api/ai/preview?agent=compliance&subject_id={finding.id}").json()
    assert (
        "[owasp_masvs] OWASP MASVS 2.1" in preview["user"] and "[owasp_asvs]" not in preview["user"]
    )


def test_an_apps_missing_build_protection_is_proposed_as_secure_coding(
    client, make_user, login, make_target, db
) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    target.type = TargetType.MOBILE_APP
    db.commit()
    finding = _finding(db, target, title="Native libraries without full RELRO (3)", cwe="CWE-693")
    p = _propose(c, finding.id)
    controls = p["proposed"]["controls"]
    assert _pairs(controls) == [(PCI, "6.2.4"), (ISO, "A.8.28"), (MASVS, "MASVS-CODE-4")]
    assert {x["reason"] for x in controls} == {
        "The finding is about a protection the app's binaries are built without."
    }
    assert p["rationale"] == "Mapped from CWE-693 by the built-in catalog."


def test_a_whole_project_is_mapped_in_one_request(
    client, make_user, login, make_target, db
) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    critical = _finding(db, target, severity=Severity.CRITICAL)
    low = _finding(db, target, severity=Severity.LOW, cwe="CWE-209")
    unclassified = _finding(db, target, cwe="CWE-0")
    unclassified.owasp_category = ""
    closed = _finding(db, target)
    closed.status = FindingStatus.CLOSED
    db.commit()

    r = c.post("/api/ai/batch", json={"agent": "compliance", "project_id": str(target.project_id)})
    assert r.status_code == 201, r.text
    out = r.json()
    # The closed finding and the one with nothing to map from are left out.
    assert [p["subject_id"] for p in out["created"]] == [str(critical.id), str(low.id)]
    assert out["remaining"] == 0

    for p in out["created"]:
        assert c.post(f"/api/ai/proposals/{p['id']}/approve").status_code == 200
    # A mapped finding is not proposed for again.
    again = c.get(f"/api/ai/batch?agent=compliance&project_id={target.project_id}").json()
    assert again["eligible"] == 0
    # A finding without a classification can still be asked for by hand: it gets the baseline.
    p = _propose(c, unclassified.id)
    assert _pairs(p["proposed"]["controls"]) == [(PCI, "6.3.1"), (ISO, "A.8.8")]


def test_the_agent_is_listed_and_counted(client, make_user, login, make_target, db) -> None:
    c = login(make_user(Role.LEAD))
    agent = next(a for a in c.get("/api/ai/agents").json() if a["kind"] == "compliance")
    assert agent["subject_type"] == "finding" and agent["batchable"] is True
    p = _propose(c, _finding(db, make_target(ready=True)).id)
    c.post(f"/api/ai/proposals/{p['id']}/approve")
    stats = next(a for a in c.get("/api/ai/stats").json()["agents"] if a["kind"] == "compliance")
    assert (stats["proposed"], stats["accepted"]) == (1, 1)


# ── where a mapping shows up ─────────────────────────────────────────────────


@pytest.fixture
def mapped(client, make_user, login, make_target, db) -> dict:
    """A project with one finding mapped (critical, SQL injection), one mapped
    to an overlapping control (low, XSS) and one not mapped at all."""
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    # Findings the engine was sure of: a report carries those (a lead is listed apart).
    sure = {"confidence": Confidence.HIGH}
    sqli = _finding(db, target, severity=Severity.CRITICAL, **sure)
    xss = _finding(
        db, target, title="Reflected XSS in search", severity=Severity.LOW, cwe="CWE-79", **sure
    )
    _finding(db, target, title="Verbose error page", cwe="CWE-209", **sure)
    for f in (sqli, xss):
        p = _propose(c, f.id)
        assert c.post(f"/api/ai/proposals/{p['id']}/approve").status_code == 200
    db.expire_all()
    return build_dataset(db, db.get(Project, target.project_id), "en", db.query(User).first())


def test_the_report_dataset_carries_the_mapping_and_its_summary(mapped) -> None:
    by_title = {f["title"]: f for f in mapped["findings"]}
    sqli = by_title["SQL injection in the login form"]
    assert sqli["compliance_text"] == "PCI DSS 6.2.4 · ISO 27001 A.8.28 · ASVS V5.3"
    assert by_title["Verbose error page"]["compliance"] == []
    assert by_title["Verbose error page"]["compliance_text"] == ""

    summary = mapped["compliance_summary"]
    assert [(r["framework"], r["control"]) for r in summary] == [
        (PCI, "6.2.4"),
        (ISO, "A.8.28"),
        (ASVS, "V5.3"),
    ]
    row = summary[0]
    # Both mapped findings bear on it; the worst of them sets the severity.
    assert sorted(row["refs"]) == sorted([sqli["ref"], by_title["Reflected XSS in search"]["ref"]])
    assert row["worst"] == "critical" and row["framework_label"] == "PCI DSS v4.0.1"


@pytest.mark.parametrize("lang", ["en", "id"])
def test_the_technical_report_shows_the_mapping(mapped, lang) -> None:
    page = html_r.render_html(mapped, "technical", lang)
    assert html_r.t(lang, "sec.compliance") in page
    assert html_r.t(lang, "compliance.text")[:40] in page
    assert "PCI DSS 6.2.4 · ISO 27001 A.8.28 · ASVS V5.3" in page  # on the finding
    # In the appendix — titled in the language the report's data was built
    # in, which here is English whatever the page's own words are in.
    assert "ISO/IEC 27001:2022 Annex A" in page and "Secure coding" in page


def test_a_report_without_mappings_has_no_compliance_section(db, make_user, make_target) -> None:
    make_user(Role.LEAD)
    target = make_target(ready=True)
    _finding(db, target)
    db.expire_all()
    data = build_dataset(db, db.get(Project, target.project_id), "en", db.query(User).first())
    assert data["compliance_summary"] == []
    page = html_r.render_html(data, "technical", "en")
    assert html_r.t("en", "sec.compliance") not in page
    assert html_r.t("en", "fld.compliance") not in page


def test_the_tracker_has_a_compliance_column(mapped) -> None:
    lines = tracker.csv_bytes(mapped, "en").decode("utf-8-sig").splitlines()
    # (The vectors' columns stand after it: tests/test_tracker_workbook.py.)
    at = lines[0].split(",").index("Compliance")
    assert at == 13
    assert any("PCI DSS 6.2.4 · ISO 27001 A.8.28 · ASVS V5.3" in line for line in lines[1:])
    assert tracker.csv_bytes(mapped, "id").decode("utf-8-sig").splitlines()[0].split(",")[at] == (
        "Kepatuhan"
    )
    assert tracker.xlsx_bytes(mapped, "en")[:2] == b"PK"


def test_the_sarif_export_names_the_controls(mapped) -> None:
    results = json.loads(machine.sarif_bytes(mapped))["runs"][0]["results"]
    mappings = [r["properties"]["compliance"] for r in results]
    assert len(mappings) == 3
    assert sum({"framework": "PCI DSS v4.0.1", "control": "6.2.4"} in m for m in mappings) == 2
    assert mappings.count([]) == 1  # the finding nobody mapped


# ── Indonesian regulators' rules, and a project's choice of frameworks ────────

OJK, BI, PDP = compliance.OJK, compliance.BI, compliance.PDP


def test_every_control_has_both_titles_and_every_regulator_its_citation() -> None:
    from app.reporting import compliance_text

    for framework, controls in compliance.CONTROLS.items():
        assert set(compliance_text.TITLES_ID[framework]) == set(controls), framework
        for control, english in controls.items():
            bahasa = compliance_text.title(framework, control, "id")
            assert english.strip() and bahasa.strip() and bahasa != english, (framework, control)
            assert compliance_text.title(framework, control, "en") == english
        assert compliance_text.label(framework, "id").strip()
    # A regulator's framework says which instruments it was read in, and where.
    for key in (OJK, BI, PDP):
        cited = compliance.FRAMEWORKS[key].citation
        assert cited and all(title and url.startswith("https://") for title, url in cited)
        # Every control of it names one of them — by its number, as it was read.
        if key != PDP:
            names = " ".join(title for title, _url in cited)
            for control in compliance.CONTROLS[key]:
                instrument = control.split(" Ps.")[0].split(" IV")[0].split(" VII")[0]
                instrument = instrument.split(" §")[0].split(" 1.0.2")[0]
                number = instrument.replace("/2022", "").replace("/2021", "")
                number = number.replace("/2023", "").replace("/2024", "")
                assert number.split()[0] in names and number.split()[-1].split("/")[0] in names, (
                    control
                )
    assert not compliance.FRAMEWORKS[PCI].citation  # a standard, not a regulation


def test_a_project_that_chose_nothing_is_held_to_the_four_there_always_were() -> None:
    assert compliance.chosen(None) == compliance.DEFAULT_FRAMEWORKS
    assert compliance.chosen([]) == compliance.DEFAULT_FRAMEWORKS
    assert compliance.chosen(["nonsense", 7]) == compliance.DEFAULT_FRAMEWORKS
    # In the catalog's order, whatever order they were chosen in.
    assert compliance.chosen([PDP, OJK, ISO]) == (ISO, OJK, PDP)
    # And what was mapped before comes out as it did.
    refs, how = compliance.suggest("CWE-89", "")
    assert _pairs(refs) == [(PCI, "6.2.4"), (ISO, "A.8.28"), (ASVS, "V5.3")]
    assert how == "Mapped from CWE-89 by the built-in catalog."


def test_a_weakness_bears_on_the_regulators_rules_by_its_class() -> None:
    bank = (PCI, ISO, ASVS, OJK, PDP)
    refs, _ = compliance.suggest("CWE-89", "", frameworks=bank)
    assert _pairs(refs) == [
        (PCI, "6.2.4"),
        (ISO, "A.8.28"),
        (ASVS, "V5.3"),
        (OJK, "SEOJK 29/2022 IV.3.i"),  # secure coding; nothing of the data law
    ]
    provider = (BI,)
    for cwe, expected in (
        ("CWE-89", ["PADG 24/2024 Ps. 23(c)"]),
        ("CWE-639", ["PADG 24/2024 Ps. 22(a)", "PADG 24/2024 Ps. 23(e)"]),
        ("CWE-307", ["PADG 24/2024 Ps. 23(e)"]),
        ("CWE-319", ["PADG 24/2024 Ps. 24"]),
        ("CWE-1104", ["PADG 24/2024 Ps. 23(d)"]),
        ("CWE-778", ["PADG 24/2024 Ps. 27(c)"]),
    ):
        refs, _ = compliance.suggest(cwe, "", frameworks=provider)
        assert [r["control"] for r in refs] == expected, cwe
    # Personal data exposed: the bank's own duty, and the law's three articles.
    refs, _ = compliance.suggest("CWE-359", "", frameworks=(OJK, PDP))
    assert _pairs(refs) == [
        (OJK, "POJK 11/2022 Ps. 44"),
        (OJK, "SEOJK 29/2022 IV.3.e"),
        (PDP, "Ps. 35"),
        (PDP, "Ps. 36"),
        (PDP, "Ps. 39"),
    ]
    # A weakness the catalog does not know still has to be found and treated.
    refs, _ = compliance.suggest("CWE-99999", "", frameworks=(OJK, BI))
    assert _pairs(refs) == [(OJK, "POJK 11/2022 Ps. 21"), (BI, "PBI 2/2024 Ps. 30")]
    # What depends on what the application is, no class suggests.
    suggested = {
        (f, c)
        for topic in compliance.TOPICS
        for f, c in topic.refs(mobile=False, frameworks=tuple(compliance.FRAMEWORKS))
    }
    assert not suggested & compliance.BY_CHOICE


def test_a_periodic_test_is_due_under_provisions_a_report_can_name() -> None:
    duties = compliance.testing_duties((PCI, OJK, BI, PDP), "en")
    assert [(d["framework"], d["control"]) for d in duties] == [
        (OJK, "POJK 11/2022 Ps. 24"),
        (OJK, "SEOJK 29/2022 VII"),
        (BI, "PADG 24/2024 Ps. 29"),
        (BI, "PBI 23/6/2021 Ps. 71"),
        (BI, "PBI 23/7/2021 Ps. 88"),
        (BI, "PADG 32/2025 Ps. 169(1)"),
    ]
    assert "penetration test" in duties[0]["title"]
    assert "end to end" in duties[-1]["title"]
    assert "sedikitnya setahun sekali" in compliance.testing_duties((BI,), "id")[1]["title"]
    assert compliance.testing_duties(compliance.DEFAULT_FRAMEWORKS) == []


def test_a_projects_choice_limits_what_is_proposed_and_what_a_report_lists(
    client, make_user, login, make_target, db, model_mode
) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    project = db.get(Project, target.project_id)
    shown = c.get(f"/api/projects/{project.id}").json()
    assert shown["compliance_frameworks"] == list(compliance.DEFAULT_FRAMEWORKS)
    for bad in ([], ["made_up"], [OJK, "made_up"]):
        r = c.patch(f"/api/projects/{project.id}", json={"compliance_frameworks": bad})
        assert r.status_code == 422, bad
    r = c.patch(f"/api/projects/{project.id}", json={"compliance_frameworks": [PDP, OJK, ISO]})
    assert r.status_code == 200 and r.json()["compliance_frameworks"] == [ISO, OJK, PDP]

    # The model is shown the chosen frameworks' controls and no other's, and
    # may propose no other: what it names of PCI DSS is left out.
    provider = model_mode(
        {
            "controls": [
                {"framework": PCI, "control": "6.2.4", "reason": "from memory"},
                {"framework": OJK, "control": "SEOJK 29/2022 IV.3.i", "reason": "coded"},
                {"framework": OJK, "control": "POJK 99/2099 Ps. 1", "reason": "invented"},
            ],
            "rationale": "…",
        }
    )
    finding = _finding(db, target, severity=Severity.HIGH, confidence=Confidence.HIGH)
    proposal = _propose(c, finding.id)
    sent = provider.calls[0].user
    assert "[ojk_bank]" in sent and "[uu_pdp]" in sent and "[iso_27001]" in sent
    assert "[pci_dss]" not in sent and "[bi_payment]" not in sent
    assert _pairs(proposal["proposed"]["controls"]) == [(OJK, "SEOJK 29/2022 IV.3.i")]
    assert proposal["proposed"]["not_in_catalog"] == 2
    assert c.post(f"/api/ai/proposals/{proposal['id']}/approve").status_code == 200

    # A report lists the chosen frameworks' controls, titled in its language,
    # says which provisions a periodic test is due under, and — for a bank —
    # carries the result in the shape it is reported in.
    db.expire_all()
    project = db.get(Project, target.project_id)
    data = build_dataset(db, project, "id", db.query(User).first())
    row = data["findings"][0]
    assert row["compliance_text"] == "OJK SEOJK 29/2022 IV.3.i"
    assert row["compliance"][0]["title"].startswith("Secure coding diterapkan")
    assert [d["control"] for d in data["testing_duties"]] == [
        "POJK 11/2022 Ps. 24",
        "SEOJK 29/2022 VII",
    ]
    assert [r["framework"] for r in data["regulations"]] == [OJK, PDP]
    assert data["ojk_annex"]["method"] == "black" and len(data["ojk_annex"]["findings"]) == 1
    page = html_r.render_html(data, "technical", "id")
    assert html_r.t("id", "compliance.duty") in page and "POJK 11/2022 Ps. 24" in page
    assert "Format 3.2.14" in page and html_r.t("id", "ojk.environment_unknown") in page
    assert "ojk.go.id" in page  # where the rules were read
    # A project that stops being held to OJK's rules stops listing them —
    # the mapping stays with the finding, for when it is again.
    project.compliance_frameworks = [ISO]
    db.commit()
    data = build_dataset(db, project, "en", db.query(User).first())
    assert data["findings"][0]["compliance"] == [] and data["ojk_annex"] is None
    assert data["testing_duties"] == []
    assert "Format 3.2.14" not in html_r.render_html(data, "technical", "en")
    db.expire_all()
    assert db.get(Finding, finding.id).compliance == [
        {"framework": OJK, "control": "SEOJK 29/2022 IV.3.i"}
    ]
