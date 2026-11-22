"""An iOS app, from its IPA: the analysis (app/ipa), its place in the upload
path beside an APK's, MobSF's report of it, the review of what was read, and
the advice a report gives. Every weak app here has a sound twin."""

from __future__ import annotations

import io
import plistlib
import uuid
import zipfile

import httpx
import pytest
from sqlalchemy import select

from app.ai.agents.apk_review import ApkReviewAgent
from app.apk import mobsf, pipeline
from app.apk.container import ApkError
from app.config import get_settings
from app.db import get_sessionmaker
from app.enums import Severity, TargetType
from app.ipa import analyzer, excerpts
from app.ipa import macho as macho_reader
from app.models import AiProposal, ApkAnalysis, Finding, Target
from app.rbac import Role
from app.reporting import mitigation
from tests import apk_builder as b
from tests import ipa_fixture as fx
from tests.test_apk_api import _file
from tests.test_apk_deep import KEY, jobs, mobsf_settings  # noqa: F401 — fixtures

WEAK_RULES = {
    "ats_arbitrary_loads",
    "ats_web_content",
    "ats_exception:api.bank.example",
    "ats_min_tls:legacy.partner.example",
    "url_scheme",
    "file_sharing",
    "min_os",
    "get_task_allow",
    "not_pie",
    "stack_execution",
    "no_stack_canary",
}


def _analyse(tmp_path, data: bytes, **kw):
    path = tmp_path / f"{uuid.uuid4().hex}.ipa"
    path.write_bytes(data)
    assert analyzer.is_ipa(str(path))
    return analyzer.analyze(str(path), **kw)


def _rules(report) -> set[str]:
    return {f.param for f in report.findings}


# ── The analysis ─────────────────────────────────────────────────────────────


def test_a_weak_app_is_reported_rule_by_rule_and_its_sound_twin_is_not(tmp_path) -> None:
    weak = _analyse(tmp_path, fx.weak_ipa())
    rules = _rules(weak)
    secrets = {r for r in rules if r.startswith("secret:")}
    assert rules - secrets == WEAK_RULES and len(secrets) == 1
    assert weak.package == fx.BUNDLE_ID and weak.metadata["platform"] == "ios"
    assert (weak.version_name, weak.version_code, weak.label) == ("4.2.0", "4200", "Example Bank")
    assert weak.min_sdk is None and weak.target_sdk is None
    assert weak.metadata["signing"]["profile"] == "development"
    assert weak.metadata["url_schemes"] == ["examplebank", "fb1234567890"]
    assert {f["name"] for f in weak.metadata["frameworks"]} == {"Alamofire", "libswiftCore"}
    assert all(entry["complete"] for entry in weak.checks.values()) and not weak.partial_reason
    # Each finding says where it is, what it is and how it maps.
    by_rule = {f.param: f for f in weak.findings}
    ats = by_rule["ats_arbitrary_loads"]
    assert (ats.cwe, ats.owasp_category, ats.test_class) == ("CWE-319", "M5:2024", "ipa_transport")
    assert ats.endpoint == f"ipa://{fx.BUNDLE_ID}/Info.plist"
    assert any("MASVS-NETWORK-1" in ref for ref in ats.references)
    # The credential is named and placed, never shown.
    secret = by_rule[next(iter(secrets))]
    assert fx.AWS_KEY not in secret.evidence + secret.description + secret.title
    assert "Config.plist" in secret.evidence

    sound = _analyse(tmp_path, fx.sound_ipa())
    assert sound.findings == []
    assert all(entry["complete"] for entry in sound.checks.values())
    assert set(sound.checks) == set(analyzer.CHECKS)


def test_an_encrypted_executable_is_not_judged_and_is_not_called_clean(tmp_path) -> None:
    # An App Store download: the executable's own bytes are ciphertext.
    data = fx.ipa(binary=fx.macho(encrypted=True, canary=False, pie=True))
    report = _analyse(tmp_path, data)
    assert report.metadata["binary"]["encrypted"] is True
    assert not report.checks["ipa_binary"]["complete"]
    assert not report.checks["ipa_secrets"]["complete"]
    assert "encrypted" in report.checks["ipa_binary"]["detail"]
    assert "ipa_binary" in report.partial_reason
    # No canary symbol can be read from ciphertext: that is not reported as missing.
    assert "no_stack_canary" not in _rules(report)
    # Its strings are not handed to a review either.
    assert not [e for e in report.excerpts if e["tool"] == "strings"]
    assert report.metadata["review"]["executable_read"] is False
    # The same build with the flag cleared is read like any other.
    clear = _analyse(tmp_path, fx.ipa(binary=fx.macho(encrypted=False)))
    assert clear.checks["ipa_binary"]["complete"] and clear.findings == []


def test_a_fat_executable_is_read_by_its_arm_slice(tmp_path) -> None:
    weak = _analyse(tmp_path, fx.ipa(binary=fx.macho(fat=True, pie=False, canary=False)))
    assert {"not_pie", "no_stack_canary"} <= _rules(weak)
    assert weak.metadata["binary"]["architectures"] == ["x86_64", "arm64"]
    sound = _analyse(tmp_path, fx.ipa(binary=fx.macho(fat=True)))
    assert sound.findings == [] and sound.checks["ipa_binary"]["complete"]


@pytest.mark.parametrize("kind", ["ad_hoc", "enterprise"])
def test_a_distribution_profile_is_not_a_development_build(tmp_path, kind) -> None:
    report = _analyse(tmp_path, fx.ipa(provisioning=fx.profile(kind=kind)))
    assert report.metadata["signing"]["profile"] == kind
    assert not {"get_task_allow", "development_profile"} & _rules(report)
    dev = _analyse(tmp_path, fx.ipa(provisioning=fx.profile(kind="development")))
    assert "get_task_allow" in _rules(dev)


def test_a_backend_of_the_project_reached_in_cleartext_is_told_apart(tmp_path) -> None:
    data = fx.weak_ipa()
    theirs = _analyse(tmp_path, data)
    ours = _analyse(tmp_path, data, target_hosts=("api.bank.example",))
    one = {f.param: f for f in theirs.findings}["ats_exception:api.bank.example"]
    other = {f.param: f for f in ours.findings}["ats_exception:api.bank.example"]
    assert (one.severity.value, other.severity.value) == ("low", "medium")
    assert "the project's own targets" in other.description
    assert "the project's own targets" not in one.description


def _zip(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return out.getvalue()


def test_what_is_not_an_ipa_is_refused_and_a_broken_one_says_what_is_broken(tmp_path) -> None:
    apk = tmp_path / "a.apk"
    apk.write_bytes(b.apk(b.manifest()))
    assert not analyzer.is_ipa(str(apk))
    text = tmp_path / "notes.ipa"
    text.write_bytes(b"not a zip at all")
    assert not analyzer.is_ipa(str(text))
    # A bundle whose Info.plist is not a property list.
    broken = tmp_path / "broken.ipa"
    broken.write_bytes(_zip({"Payload/Bank.app/Info.plist": b"\x00\x01garbage"}))
    assert analyzer.is_ipa(str(broken))
    with pytest.raises(ApkError, match="Info.plist could not be read"):
        analyzer.analyze(str(broken))
    # One that names no bundle identifier, or one no app could have.
    for bundle_id in ("", "../../etc/passwd", "a b"):
        nameless = tmp_path / "nameless.ipa"
        nameless.write_bytes(fx.ipa(info=fx.info_plist(CFBundleIdentifier=bundle_id)))
        with pytest.raises(ApkError, match="bundle identifier"):
            analyzer.analyze(str(nameless))


def test_a_hostile_bundle_makes_checks_incomplete_not_the_analysis_fail(tmp_path) -> None:
    # The executable is named outside the bundle; the profile is not a profile;
    # the "executable" is not a Mach-O file.
    outside = _analyse(tmp_path, fx.ipa(info=fx.info_plist(CFBundleExecutable="../../Bank")))
    assert not outside.checks["ipa_binary"]["complete"]
    assert "not in the archive" in outside.checks["ipa_binary"]["detail"]
    junk = _analyse(tmp_path, fx.ipa(binary=b"MZ" + b"\x00" * 200, provisioning=b"\x30\x82junk"))
    assert not junk.checks["ipa_binary"]["complete"]
    assert not junk.checks["ipa_signing"]["complete"]
    assert junk.checks["ipa_bundle"]["complete"]
    # Load commands that point past the file do not take the reader with them.
    cut = fx.macho(entitlements={"get-task-allow": True})[:60]
    short = _analyse(tmp_path, fx.ipa(binary=cut))
    assert "ipa_binary" in short.checks
    with pytest.raises(macho_reader.NotMachO):
        macho_reader.read(b"\xcf\xfa\xed\xfe" + b"\x00" * 8)


# ── Uploading ────────────────────────────────────────────────────────────────


def _ipa_file(data: bytes, name: str = "Bank.ipa") -> dict:
    return {"file": (name, io.BytesIO(data), "application/octet-stream")}


def test_an_ipa_is_added_to_a_project_as_its_own_ios_app(make_user, login, make_project, db):
    lead = login(make_user(Role.LEAD))
    project = make_project()
    r = lead.post(f"/api/projects/{project.id}/apk", files=_ipa_file(fx.weak_ipa()))
    assert r.status_code == 201, r.text
    body = r.json()
    assert (body["platform"], body["package"]) == ("ios", fx.BUNDLE_ID)
    assert body["min_sdk"] is None and body["report"]["minimum_os"] == "12.4"
    assert body["findings_total"] == len(WEAK_RULES) + 1
    target = db.get(Target, uuid.UUID(body["target_id"]))
    assert (target.type, target.base_url) == (TargetType.MOBILE_APP, f"ios://{fx.BUNDLE_ID}")
    assert target.hostname == fx.BUNDLE_ID and target.label == "Example Bank"
    filed = set(db.scalars(select(Finding.test_class).where(Finding.target_id == target.id)))
    assert filed == {"ipa_bundle", "ipa_transport", "ipa_signing", "ipa_binary", "ipa_secrets"}
    # Nothing decompiles an iOS app, and the stage says so rather than "not installed".
    assert body["stages"]["decompile"]["status"] == "unavailable"
    assert "not decompiled" in body["stages"]["decompile"]["detail"]
    # What a review would read is kept with the analysis and not sent to the page.
    assert "code_excerpts" not in body and fx.AWS_KEY not in r.text
    row = db.get(ApkAnalysis, uuid.UUID(body["id"]))
    assert row.platform == "ios"

    # The next build of the same app joins it, and says what it fixed.
    again = lead.post(f"/api/targets/{target.id}/apk", files=_ipa_file(fx.sound_ipa()))
    assert again.status_code == 201, again.text
    fixed = again.json()
    assert fixed["target_id"] == body["target_id"] and fixed["findings_total"] == 0
    assert fixed["summary"]["counts"]["no_longer_observed"] == len(WEAK_RULES) + 1
    listed = lead.get(f"/api/targets/{target.id}/apk").json()
    assert [a["platform"] for a in listed] == ["ios", "ios"]


def test_an_android_app_and_an_ios_app_of_one_name_are_two_targets(
    make_user, login, make_project, db
) -> None:
    lead = login(make_user(Role.LEAD))
    project = make_project()
    android = lead.post(
        f"/api/projects/{project.id}/apk", files=_file(b.apk(b.manifest(package=fx.BUNDLE_ID)))
    )
    ios = lead.post(f"/api/projects/{project.id}/apk", files=_ipa_file(fx.sound_ipa()))
    assert android.status_code == ios.status_code == 201, (android.text, ios.text)
    a, i = android.json(), ios.json()
    assert a["target_id"] != i["target_id"] and (a["platform"], i["platform"]) == ("android", "ios")
    # A build of the other platform is not a build of this app.
    wrong = lead.post(f"/api/targets/{a['target_id']}/apk", files=_ipa_file(fx.sound_ipa()))
    assert wrong.status_code == 422 and f"ios://{fx.BUNDLE_ID}" in wrong.json()["detail"]
    other = lead.post(
        f"/api/targets/{i['target_id']}/apk", files=_file(b.apk(b.manifest(package=fx.BUNDLE_ID)))
    )
    assert other.status_code == 422 and f"android://{fx.BUNDLE_ID}" in other.json()["detail"]
    # And an IPA of another app is not this one's either.
    stranger = fx.ipa(info=fx.info_plist(CFBundleIdentifier="com.example.other-app"))
    r = lead.post(f"/api/targets/{i['target_id']}/apk", files=_ipa_file(stranger))
    assert r.status_code == 422 and "com.example.other-app" in r.json()["detail"]


# ── MobSF's report of an IPA ─────────────────────────────────────────────────

# As MobSF's views/ios write it (read from its source): the sections an
# Android report does not have, and ``binary_analysis`` as a table.
IOS_REPORT = {
    "version": "v4.6.4",
    "bundle_id": fx.BUNDLE_ID,
    "app_name": "Bank",
    "ats_analysis": {
        "ats_findings": [
            {
                "issue": "App Transport Security AllowsArbitraryLoads is allowed",
                "severity": "high",
                "description": "App Transport Security restrictions are disabled for all "
                "network connections.",
            },
            {
                "issue": "Insecure media load is allowed",
                "severity": "high",
                "description": "App Transport Security restrictions are disabled for media.",
            },
            {
                "issue": "Insecure communication to api.bank.example is allowed",
                "severity": "high",
                "description": "NSExceptionAllowsInsecureHTTPLoads allows insecure HTTP loads.",
            },
            {
                "issue": "Insecure communication to other.example is allowed",
                "severity": "high",
                "description": "NSExceptionAllowsInsecureHTTPLoads allows insecure HTTP loads.",
            },
            {
                "issue": "NSRequiresCertificateTransparency set to NO for api.bank.example",
                "severity": "warning",
                "description": "Certificate Transparency is not required.",
            },
            {
                "issue": "NSRequiresCertificateTransparency set to NO for other.example",
                "severity": "warning",
                "description": "Certificate Transparency is not required.",
            },
            {"issue": "NSExceptionDomains", "severity": "info", "description": "api.bank.example"},
            {
                "issue": "NSExceptionMinimumTLSVersion set to TLSv1.3 on fine.example",
                "severity": "secure",
                "description": "TLS 1.3 is required.",
            },
        ],
        "ats_summary": {"high": 4, "warning": 2, "info": 1, "secure": 1},
    },
    "binary_analysis": {
        "Binary makes use of insecure API(s)": {
            "detailed_desc": "The binary may contain the following insecure API(s) _strcpy, "
            "_sprintf",
            "severity": "warning",
            "cvss": 6,
            "cwe": "CWE-676: Use of Potentially Dangerous Function",
            "owasp-mobile": "M7: Client Code Quality",
            "masvs": "MSTG-CODE-8",
        },
        "Binary makes use of Logging function": {
            "detailed_desc": "The binary may use _NSLog function for logging.",
            "severity": "info",
            "cvss": 7.5,
            "cwe": "CWE-532",
            "owasp-mobile": "",
            "masvs": "MSTG-STORAGE-3",
        },
        "Application is debuggable (get-task-allow enabled)": {
            "detailed_desc": "The entitlement get-task-allow is enabled.",
            "severity": "high",
            "cvss": 7.5,
            "cwe": "CWE-489: Active Debug Code",
            "owasp-mobile": "M8: Code Tampering",
            "masvs": "MSTG-RESILIENCE-2",
        },
    },
    "macho_analysis": {
        "name": "Bank",
        "nx": {"has_nx": True, "severity": "info", "description": "The binary has NX bit set."},
        "pie": {
            "has_pie": False,
            "severity": "high",
            "description": "The binary is built without Position Independent Code flag.",
        },
        "stack_canary": {
            "has_canary": True,
            "severity": "info",
            "description": "This binary has a stack canary value.",
        },
        "arc": {
            "has_arc": False,
            "severity": "high",
            "description": "The binary is not compiled with Automatic Reference Counting.",
        },
        "encrypted": {
            "is_encrypted": False,
            "severity": "warning",
            "description": "This binary is not encrypted.",
        },
        "symbol": {
            "is_stripped": True,
            "severity": "info",
            "description": "Debug Symbols are stripped",
        },
    },
    "dylib_analysis": [
        {
            "name": "Frameworks/libswiftCore.dylib",
            "stack_canary": {
                "has_canary": False,
                "severity": "high",
                "description": "This binary does not have a stack canary value.",
            },
        }
    ],
    "framework_analysis": [
        {
            "name": "Frameworks/Alamofire.framework/Alamofire",
            "stack_canary": {
                "has_canary": False,
                "severity": "high",
                "description": "This binary does not have a stack canary value.",
            },
            "nx": {"has_nx": True, "severity": "info", "description": "NX bit set."},
        }
    ],
    "code_analysis": {},
    "ios_api": {},
    "secrets": ['"apiSecret" : "sk_live_51Habcdefghijklmnop"'],
    "urls": [{"urls": ["https://api.bank.example/v2/accounts"], "path": "Bank"}],
    "appsec": {"security_score": 31, "high": [{}, {}], "warning": [{}], "secure": []},
    "trackers": {"detected_trackers": 0},
}


def test_mobsfs_report_of_an_ipa_is_read_in_its_own_shape() -> None:
    result = mobsf.parse_report(IOS_REPORT, fx.BUNDLE_ID, platform="ios")
    assert result.unread == []
    by_key = {f.param: f for f in result.findings}
    assert set(by_key) == {
        "mobsf:ats:arbitrary-loads",
        "mobsf:ats:media",
        "mobsf:ats:insecure-http",
        "mobsf:ats:certificate-transparency",
        "mobsf:binary:binary-makes-use-of-insecure-api-s",
        "mobsf:binary:application-is-debuggable-get-task-allow-enabled",
        "mobsf:macho:pie",
        "mobsf:macho:arc",
        "mobsf:macho:encrypted",
        "mobsf:libraries:stack_canary",
        "mobsf:secrets:possible-hardcoded-secrets",
    }
    # One finding per kind of exception, naming the domains.
    http = by_key["mobsf:ats:insecure-http"]
    assert http.title == "Cleartext HTTP is allowed to named domains (2)"
    assert "api.bank.example" in http.evidence and "other.example" in http.evidence
    assert http.endpoint == f"ipa://{fx.BUNDLE_ID}/Info.plist" and http.cwe == "CWE-319"
    api = by_key["mobsf:binary:binary-makes-use-of-insecure-api-s"]
    assert (api.cwe, api.confidence.value) == ("CWE-676", "low") and "_strcpy" in api.evidence
    assert "MASVS: MSTG-CODE-8" in api.description
    libs = by_key["mobsf:libraries:stack_canary"]
    assert libs.title == "Bundled libraries without stack canaries (2)"
    assert (
        "sk_live_51Habcdefghijklmnop"
        not in by_key["mobsf:secrets:possible-hardcoded-secrets"].evidence
    )
    assert result.urls == [("https://api.bank.example/v2/accounts", "Bank")]
    assert result.summary["security_score"] == 31

    # What a built-in rule said already is noted on it, not filed again.
    said = {"ats_arbitrary_loads", "ats_exception", "get_task_allow", "not_pie"}
    twice = mobsf.parse_report(IOS_REPORT, fx.BUNDLE_ID, said, platform="ios")
    assert set(by_key) - {f.param for f in twice.findings} == {
        "mobsf:ats:arbitrary-loads",
        "mobsf:ats:insecure-http",
        "mobsf:binary:application-is-debuggable-get-task-allow-enabled",
        "mobsf:macho:pie",
    }
    assert set(twice.corroborated) == said

    # Read as an Android report it would be another program's nonsense; it does not raise.
    assert "binary_analysis" in mobsf.parse_report(IOS_REPORT, fx.BUNDLE_ID).unread


@pytest.mark.parametrize(
    "report",
    [
        {"ats_analysis": []},
        {"ats_analysis": {"ats_findings": "x"}},
        {"binary_analysis": [1, 2]},
        {"macho_analysis": ["x"], "dylib_analysis": {"a": 1}},
        {"binary_analysis": {"x": "y"}, "macho_analysis": {"pie": 3}, "secrets": [1, None]},
    ],
)
def test_an_ios_report_of_another_shape_is_read_without_raising(report) -> None:
    assert mobsf.parse_report(report, fx.BUNDLE_ID, platform="ios").findings == []


def test_a_report_of_the_real_mobsf_is_read_whole() -> None:
    """Not a shape written from the documentation: the report MobSF v4.6.6
    (the release compose.yaml pins) made of its own public sample
    (github.com/MobSF/test_files, ios.ipa), as its API returned it."""
    import json
    import os

    path = os.path.join(os.path.dirname(__file__), "fixtures", "mobsf_ios_helloworld_v4.6.6.json")
    with open(path, encoding="utf-8") as fh:
        report = json.load(fh)
    result = mobsf.parse_report(report, "com.kthcorp.helloworld", platform="ios")
    assert result.unread == []
    assert result.summary["version"] == "v4.6.6" and result.summary["security_score"] == 78
    assert len(result.urls) == 11
    by = {f.title: f for f in result.findings}
    assert sorted(by) == [
        # Its table of the executable is under "findings" in this release.
        "Application is provisioned for Enterprise / All-Devices distribution",
        "The executable is not encrypted",
        "The executable is not stripped of debug symbols",
        "The executable is without stack canaries",
    ]
    provisioned = by["Application is provisioned for Enterprise / All-Devices distribution"]
    assert provisioned.cwe == "CWE-284" and provisioned.severity == Severity.MEDIUM
    assert "ProvisionsAllDevices" in provisioned.description
    # What it says right of the app (NX, PIE, ARC, a code signature) is no finding.
    assert not any("NX" in title or "PIE" in title for title in by)
    # What the built-in check of this build already said is not filed again.
    again = mobsf.parse_report(
        report, "com.kthcorp.helloworld", {"no_stack_canary"}, platform="ios"
    )
    assert "The executable is without stack canaries" not in {f.title for f in again.findings}
    assert list(again.corroborated) == ["no_stack_canary"]


def test_an_ipa_is_sent_to_mobsf_under_an_ipa_name(tmp_path, mobsf_settings) -> None:  # noqa: F811
    seen: dict = {}

    def fake(request: httpx.Request) -> httpx.Response:
        if request.headers.get("x-mobsf-api-key") != KEY:
            return httpx.Response(401, json={"error": "no"})
        path = request.url.path
        if path == "/api/v1/upload":
            seen["upload"] = request.read()
            return httpx.Response(200, json={"hash": "1" * 32, "scan_type": "ipa"})
        if path == "/api/v1/report_json":
            return httpx.Response(404, json={"report": "Report not Found"})
        if path == "/api/v1/scan":
            return httpx.Response(200, json=IOS_REPORT)
        if path == "/api/v1/delete_scan":
            return httpx.Response(200, json={"deleted": "yes"})
        return httpx.Response(404, json={})

    path = tmp_path / "kept.apk"  # the job keeps every file under one name
    path.write_bytes(fx.weak_ipa())
    result = mobsf.run(
        str(path),
        "Bank Release.ipa",
        fx.BUNDLE_ID,
        transport=httpx.MockTransport(fake),
        platform="ios",
    )
    assert b'filename="Bank_Release.ipa"' in seen["upload"]
    assert b"vnd.android" not in seen["upload"]
    assert len(result.findings) == 11 and result.summary["deleted_from_mobsf"] is True
    assert "package_mismatch" not in result.summary


def test_a_job_for_an_ipa_runs_mobsf_and_the_review_and_decompiles_nothing(
    make_user,
    login,
    make_project,
    db,
    jobs,  # noqa: F811
    mobsf_settings,  # noqa: F811
    monkeypatch,
) -> None:
    lead = login(make_user(Role.LEAD))
    project = make_project()
    seen: dict = {}

    def fake_run(path, filename, package, reported=(), platform="android"):
        seen.update(filename=filename, platform=platform, reported=set(reported))
        return mobsf.parse_report(IOS_REPORT, package, reported, platform)

    monkeypatch.setattr(mobsf, "run", fake_run)
    r = lead.post(f"/api/projects/{project.id}/apk", files=_ipa_file(_review_ipa()))
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["job_status"] == "queued"
    assert {name: s["status"] for name, s in body["stages"].items()} == {
        "mobsf": "queued",
        "decompile": "unavailable",
        "ai_review": "queued",
    }
    analysis_id = uuid.UUID(body["id"])
    builtin = body["findings_total"]
    pipeline.run_job(get_sessionmaker(), analysis_id, "api")

    assert seen["platform"] == "ios" and seen["filename"] == "Bank.ipa"
    assert {"ats_arbitrary_loads", "ats_exception", "get_task_allow", "not_pie"} <= seen["reported"]
    assert list(jobs["dir"].iterdir()) == []
    detail = lead.get(f"/api/apk/{analysis_id}").json()
    assert {name: s["status"] for name, s in detail["stages"].items()} == {
        "mobsf": "done",
        "decompile": "unavailable",
        "ai_review": "done",
    }
    # MobSF's eleven, less the four the built-in checks had said.
    assert detail["findings_total"] == builtin + 7
    assert detail["checks"]["apk_mobsf"]["findings"] == 7
    agreed = db.scalars(
        select(Finding).where(
            Finding.target_id == uuid.UUID(detail["target_id"]),
            Finding.evidence.contains("Also reported by MobSF."),
        )
    ).all()
    # The exception MobSF named is agreed with; no other domain's is.
    assert {f.param for f in agreed} == {
        "ats_arbitrary_loads",
        "ats_exception:api.bank.example",
        "get_task_allow",
        "not_pie",
    }
    proposal = db.scalar(select(AiProposal).where(AiProposal.subject_id == analysis_id))
    assert proposal.status.value == "pending" and proposal.mode == "heuristic"
    assert "waiting for a person to approve" in detail["stages"]["ai_review"]["detail"]


# ── The review of what was read ──────────────────────────────────────────────

REVIEW_STRINGS = (
    b"\x00setAllowsAnyHTTPSCertificate:forHost:\x00_CC_MD5\x00"
    b"SELECT * FROM accounts WHERE owner = '%@'\x00addScriptMessageHandler:name:\x00"
    b"_kSecAttrAccessibleAlways\x00login failed, password=%@\x00_strcpy\x00"
    b"http://api.bank.example/v1/login\x00viewDidLoad\x00https://api.bank.example/v2\x00"
)


def _review_ipa(strings: bytes = REVIEW_STRINGS) -> bytes:
    weak = fx.info_plist(
        NSAppTransportSecurity={
            "NSAllowsArbitraryLoads": True,
            "NSExceptionDomains": {
                "api.bank.example": {"NSExceptionAllowsInsecureHTTPLoads": True},
                "cdn.partner.example": {"NSExceptionAllowsInsecureHTTPLoads": True},
            },
        }
    )
    return fx.ipa(
        info=weak,
        binary=fx.macho(pie=False, entitlements={"get-task-allow": True}, strings=strings),
        files={
            "Config.plist": plistlib.dumps({"awsAccessKey": fx.AWS_KEY, "env": "production"}),
            "en.lproj/Localizable.strings": b'"hello" = "Hello";',
        },
    )


def test_what_a_review_reads_is_the_apps_text_numbered_and_masked(tmp_path) -> None:
    report = _analyse(tmp_path, _review_ipa())
    by_path = {e["path"]: e for e in report.excerpts}
    assert {"Info.plist", "Bank.entitlements", "Config.plist"} <= set(by_path)
    strings = {p for p in by_path if p.startswith("strings/Bank (")}
    assert "strings/Bank (network and TLS)" in strings and len(strings) >= 4
    # Numbered as the decompiler numbers code, one string to a line.
    tls = by_path["strings/Bank (network and TLS)"]["text"]
    assert "    1: setAllowsAnyHTTPSCertificate:forHost:" in tls
    # What says nothing to a review is not in it, and no credential survives.
    everything = "\n".join(e["text"] for e in report.excerpts)
    assert "viewDidLoad" not in everything and fx.AWS_KEY not in everything
    assert "NSAllowsArbitraryLoads" in by_path["Info.plist"]["text"]
    assert "get-task-allow" in by_path["Bank.entitlements"]["text"]
    assert "Localizable.strings" not in " ".join(by_path)
    assert report.metadata["review"]["excerpts"] == len(report.excerpts)
    # A string belongs to one subject, and each is listed once.
    grouped = excerpts.strings_of(REVIEW_STRINGS * 2)
    listed = [s for group in grouped.values() for s in group]
    assert len(listed) == len(set(listed)) and "_CC_MD5" in grouped["cryptography and randomness"]


@pytest.fixture
def reviewed(make_user, login, make_project, db):
    lead = login(make_user(Role.LEAD))
    r = lead.post(f"/api/projects/{make_project().id}/apk", files=_ipa_file(_review_ipa()))
    assert r.status_code == 201, r.text
    return db.get(ApkAnalysis, uuid.UUID(r.json()["id"]))


def test_the_builtin_review_of_an_ios_app_says_where_to_look(db, reviewed) -> None:
    agent = ApkReviewAgent()
    inp = agent.gather(db, reviewed.id)
    assert inp.context["platform"] == "ios" and inp.context["package"] == fx.BUNDLE_ID
    payload = agent.finalize(agent.validate(agent.heuristic(inp)), inp)
    by_title = {f["title"]: f for f in payload["findings"]}
    assert set(by_title) == {
        "The executable names an API that switches certificate validation off",
        "A JavaScript bridge is exposed to web view content",
        "Keychain items are readable while the device is locked",
        "MD5 or SHA-1 is used",
        "An unbounded C string function is imported",
        "A SQL statement is built from text",
        "A credential may be written to the log",
        "A cleartext HTTP URL is used",
    }
    # A name among the strings is a place to look: never more than low confidence.
    assert {f["confidence"] for f in payload["findings"]} == {"low"}
    tls = by_title["The executable names an API that switches certificate validation off"]
    assert tls["file"] == "strings/Bank (network and TLS)" and tls["line"] == 1
    assert "1: setAllowsAnyHTTPSCertificate:forHost:" in tls["evidence"]
    assert "nothing was decompiled" in payload["rationale"]
    # The Android rules are not run over an iOS app's text, nor the other way.
    assert not {f["title"] for f in payload["findings"]} & {
        "Certificate validation is overridden",
        "A JavaScript bridge is exposed to WebView content",
    }
    # A model is told what it is reading.
    prompt = agent.build_prompt(inp)
    told = prompt.system + prompt.user
    assert "Nothing was decompiled" in told and "jadx" not in told


def test_approving_the_review_files_its_findings_with_the_ios_app(
    db, reviewed, make_user, login
) -> None:
    from app.ai import service as ai_service

    lead = make_user(Role.LEAD, email="second-lead@example.test")
    proposal = ai_service.propose(db, ApkReviewAgent.kind, reviewed.id, lead)
    db.commit()
    client = login(lead)
    r = client.post(f"/api/ai/proposals/{proposal.id}/approve")
    assert r.status_code == 200, r.text
    filed = db.scalars(
        select(Finding).where(
            Finding.target_id == reviewed.target_id, Finding.test_class == "apk_ai_review"
        )
    ).all()
    assert len(filed) == 8
    assert {f.endpoint for f in filed} == {f"ipa://{fx.BUNDLE_ID}/code"}
    assert all("nothing was decompiled" in f.description for f in filed)


def test_the_sound_twin_gives_a_review_nothing_to_propose(make_user, login, make_project, db):
    lead = login(make_user(Role.LEAD))
    r = lead.post(f"/api/projects/{make_project().id}/apk", files=_ipa_file(fx.sound_ipa()))
    agent = ApkReviewAgent()
    inp = agent.gather(db, uuid.UUID(r.json()["id"]))
    assert agent.heuristic(inp)["findings"] == []


def test_ios_text_is_not_sent_to_a_hosted_model_unasked(monkeypatch) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "ai_mode", "anthropic")
    monkeypatch.setattr(s, "ai_api_key", "k")
    monkeypatch.setattr(s, "apk_review_hosted", False)
    stages = pipeline.plan("ios")
    assert stages["ai_review"]["status"] == "skipped"
    assert "strings of its executable" in stages["ai_review"]["detail"]
    assert stages["decompile"]["status"] == "unavailable"


# ── Advice ───────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("lang", ["en", "id"])
def test_every_ios_rule_has_advice_in_the_reports_language(tmp_path, lang) -> None:
    report = _analyse(tmp_path, fx.weak_ipa())
    advised = {}
    for raw in report.findings:
        f = {
            "title": raw.title,
            "param": raw.param,
            "engine": "apk",
            "test_class": raw.test_class,
            "remediation": raw.remediation,
            "references": raw.references,
            "severity": raw.severity.value,
            "cwe": raw.cwe,
            "cve": "",
            "endpoint": raw.endpoint,
        }
        advice = mitigation._choose(f, None, lang, "")
        assert advice["source"] == "playbook", raw.param
        assert advice["title"] and advice["short_term"] and advice["permanent_fix"]
        assert advice["verify"][0]["run"] and advice["verify"][0]["expect"]
        assert "{" not in advice["title"] + advice["action"]
        advised[raw.param.split(":")[0]] = advice
    assert set(advised) == set(analyzer.RULES) - {"development_profile"}
    assert "api.bank.example" in advised["ats_exception"]["title"]
    if lang == "id":
        assert "Aktifkan kembali" in advised["ats_arbitrary_loads"]["title"]
        # Not the check's own English advice.
        assert advised["get_task_allow"]["permanent_fix"] != next(
            raw.remediation for raw in report.findings if raw.param == "get_task_allow"
        )
    # The one rule the weak app does not trip has its texts too.
    lone = mitigation._ios({"param": "development_profile", "references": []}, lang)
    assert lone and lone["title"] and lone["verify"][0]["expect"]
