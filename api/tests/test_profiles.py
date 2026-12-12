"""Scan profiles and intensities are data (app/scanning/profiles.yaml): what
the file says is what is planned, a file that names something the engine
does not have is refused, and a Quick scan keeps findings by their CVSS base
score.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
import yaml

from app.enums import (
    BASELINE_TEST_CLASSES,
    Confidence,
    ScanIntensity,
    ScanProfile,
    Severity,
    TargetType,
    TestClass,
)
from app.scanning import profiles, runner
from app.scanning.normalize import RawFinding
from app.scanning.planner import build_plan

HIGH_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"  # 7.5
MEDIUM_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"  # 5.3
HIGH_VECTOR_4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"  # 8.7


def _target() -> SimpleNamespace:
    return SimpleNamespace(
        id="t",
        type=TargetType.WEB_APP,
        base_url="http://shop.test/",
        hostname="shop.test",
        auth_kind=None,
    )


def _doc() -> dict:
    return yaml.safe_load(profiles.FILE.read_bytes())


def _finding(severity: Severity, vector: str) -> RawFinding:
    return RawFinding(
        title="t",
        description="d",
        severity=severity,
        confidence=Confidence.HIGH,
        cwe="CWE-200",
        owasp_category="",
        cvss_vector=vector,
        endpoint="/",
    )


def test_the_file_declares_every_profile_and_intensity_the_engine_has() -> None:
    now = profiles.current()
    assert set(now.profiles) == set(ScanProfile)
    assert set(now.intensities) == {
        ScanIntensity.PASSIVE,
        ScanIntensity.ACTIVE,
        ScanIntensity.THOROUGH,
    }
    # The older name of Active plans what Active plans.
    assert profiles.checks_of(ScanIntensity.SAFE) == profiles.checks_of(ScanIntensity.ACTIVE)
    passive, active, thorough = (
        set(profiles.checks_of(i))
        for i in (ScanIntensity.PASSIVE, ScanIntensity.ACTIVE, ScanIntensity.THOROUGH)
    )
    assert passive < active < thorough == set(BASELINE_TEST_CLASSES)
    quick, full, focus = (profiles.get(p) for p in ScanProfile)
    assert quick.keeps_cvss_at_least == 7.0 and quick.severity_floor == Severity.HIGH
    assert full.keeps_everything and full.crawls == "default"
    assert focus.functions_only and focus.crawls == "never" and focus.keeps_everything


def test_a_changed_file_changes_the_plan_with_no_change_to_the_engine(tmp_path) -> None:
    before = build_plan(ScanProfile.QUICK, ScanIntensity.PASSIVE, _target(), [])
    assert before.cvss_floor == 7.0 and before.as_dict()["cvss_floor"] == 7.0
    assert TestClass.VERBOSE_ERRORS.value not in before.test_classes

    doc = _doc()
    doc["metadata"]["version"] = "a-test"
    doc["spec"]["profiles"]["quick"]["keeps_cvss_at_least"] = 4.0
    doc["spec"]["intensities"]["passive"].append("verbose_errors")
    changed = tmp_path / "profiles.yaml"
    changed.write_text(yaml.safe_dump(doc), encoding="utf-8")
    with profiles.also_read(changed):
        assert profiles.current().version == "a-test"
        after = build_plan(ScanProfile.QUICK, ScanIntensity.PASSIVE, _target(), [])
        assert after.cvss_floor == 4.0
        assert TestClass.VERBOSE_ERRORS.value in after.test_classes
        assert "CVSS base score of 4 or more" in " ".join(after.notes)
        # Medium is kept now, so no check is left out for filing nothing higher.
        assert "rated above Medium" not in " ".join(after.notes)
    again = build_plan(ScanProfile.QUICK, ScanIntensity.PASSIVE, _target(), [])
    assert again.cvss_floor == 7.0 and again.test_classes == before.test_classes


def test_a_quick_plan_says_its_floor_is_a_score() -> None:
    said = " ".join(build_plan(ScanProfile.QUICK, ScanIntensity.ACTIVE, _target(), []).notes)
    assert "CVSS base score of 7 or more (High and Critical)" in said
    assert "a finding with no vector is kept by its label" in said
    full = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, _target(), [])
    assert "report all severities" in " ".join(full.notes) and full.cvss_floor == 0.0


@pytest.mark.parametrize(
    ("severity", "vector", "kept"),
    [
        # The score decides where the check filed a vector, whatever the label.
        (Severity.MEDIUM, HIGH_VECTOR, True),
        (Severity.HIGH, MEDIUM_VECTOR, False),
        (Severity.HIGH, HIGH_VECTOR_4, True),
        # No vector, or none a specification accepts: the label decides.
        (Severity.HIGH, "", True),
        (Severity.CRITICAL, "not a vector", True),
        (Severity.MEDIUM, "", False),
    ],
)
def test_a_quick_scan_keeps_a_finding_by_its_base_score(severity, vector, kept) -> None:
    assert runner._kept(_finding(severity, vector), Severity.HIGH, 7.0) is kept
    # A profile that keeps everything keeps it.
    assert runner._kept(_finding(severity, vector), Severity.INFO, 0.0)


def test_a_plan_from_before_the_floor_was_a_score_is_read_by_label() -> None:
    scan = SimpleNamespace(plan={"severity_floor": "high"})
    assert runner._cvss_floor(scan) is None  # type: ignore[arg-type]
    assert runner._kept(_finding(Severity.HIGH, MEDIUM_VECTOR), Severity.HIGH, None)
    assert not runner._kept(_finding(Severity.MEDIUM, HIGH_VECTOR), Severity.HIGH, None)
    scan.plan = {"cvss_floor": 7.0}
    assert runner._cvss_floor(scan) == 7.0  # type: ignore[arg-type]
    scan.plan = {"cvss_floor": True}
    assert runner._cvss_floor(scan) is None  # type: ignore[arg-type]


def _with(change) -> str:
    doc = _doc()
    change(doc["spec"])
    return yaml.safe_dump(doc)


@pytest.mark.parametrize(
    ("change", "said"),
    [
        (lambda s: s["profiles"].pop("focus"), "declares exactly"),
        (lambda s: s["profiles"].update(deep={}), "declares exactly"),
        (lambda s: s["profiles"]["quick"].update(keeps_cvss_at_least=11), "0.0 to 10.0"),
        (lambda s: s["profiles"]["quick"].update(keeps_cvss_at_least="high"), "base score"),
        (lambda s: s["profiles"]["quick"].update(crawls="always"), "crawls is one of"),
        (lambda s: s["profiles"]["focus"].update(crawls="asked"), "never crawls"),
        (lambda s: s["profiles"]["full"].update(destructive=True), "unknown field"),
        (lambda s: s["intensities"].pop("thorough"), "declares exactly"),
        (lambda s: s["intensities"]["passive"].append("no_such_check"), "not a built-in check"),
        # An engine, a network check or an attack class is asked for by a
        # scan and approved with it: a list in a file cannot switch one on.
        (lambda s: s["intensities"]["passive"].append("nuclei"), "not a built-in check"),
        (lambda s: s["intensities"]["active"].append("brute_force"), "not a built-in check"),
        (lambda s: s["intensities"]["active"].append("graphql"), "twice"),
    ],
)
def test_a_file_that_names_what_the_engine_does_not_have_is_refused(change, said) -> None:
    with pytest.raises(profiles.ProfilesError, match=said):
        profiles.parse(_with(change))


def test_whether_a_scan_crawls_by_itself_is_the_profiles_to_say(tmp_path, monkeypatch) -> None:
    from app.config import get_settings
    from app.routers import scans as scans_router
    from app.schemas import ScanStartIn

    # (The installation's switch for it is on, as it is by default.)
    monkeypatch.setattr(get_settings(), "scan_full_crawls", True)
    assert scans_router._crawls(ScanStartIn(profile=ScanProfile.FULL)) is True
    assert scans_router._crawls(ScanStartIn(profile=ScanProfile.QUICK)) is False
    doc = _doc()
    doc["spec"]["profiles"]["full"]["crawls"] = "asked"
    changed = tmp_path / "profiles.yaml"
    changed.write_text(yaml.safe_dump(doc), encoding="utf-8")
    with profiles.also_read(changed):
        assert scans_router._crawls(ScanStartIn(profile=ScanProfile.FULL)) is False
        assert scans_router._crawls(ScanStartIn(profile=ScanProfile.FULL, crawl=True)) is True
