"""The APK analysis, where it read an app differently from the device, read
less of it than it said, or gave two things one name.

Each test here is about one such place: what the analysis says now, for an
input that used to be read wrong.
"""

from __future__ import annotations

import contextlib
import dataclasses
import io
import os
import struct
import threading
import time
import zipfile
import zlib

import httpx
import pytest
from sqlalchemy import select

from app.ai.agents import apk_review
from app.apk import (
    ApkError,
    Limits,
    analyze,
    axml,
    content,
    decompile,
    endpoints,
    mobsf,
    pipeline,
    rules,
    scope,
    signing,
)
from app.apk import checks as apk_checks
from app.apk import manifest as manifest_model
from app.apk.container import ApkArchive, Incomplete
from app.config import get_settings
from app.enums import Confidence, FindingStatus, ProjectStatus, Severity
from app.models import ApkAnalysis, Finding
from app.rbac import Role
from app.scanning.normalize import cvss_base_score, normalize
from tests import apk_builder as b

el = b.el
AWS_1 = "AKIAIOSFODNN7ABCDEFG"
AWS_2 = "AKIAZ7QWERTY12345678"
STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
BACKEND = "https://api.backend-corp.io/v1/login"
CIPHER = [("Ljavax/crypto/Cipher;", "getInstance")]


@pytest.fixture
def run(tmp_path):
    def _run(data: bytes, **kw):
        path = tmp_path / "app.apk"
        path.write_bytes(data)
        return analyze(str(path), **kw)

    return _run


def app(**kw) -> bytes:
    kw.setdefault("components", [b.launcher_activity()])
    apk_kw = {k: kw.pop(k) for k in list(kw) if k in ("dex_files", "resources", "files", "sign")}
    return b.apk(b.manifest(**kw), **apk_kw)


def params(report) -> set[str]:
    return {f.param for f in report.findings}


def by_param(report) -> dict:
    return {f.param: f for f in report.findings}


def of_rule(report, rule: str) -> list:
    return [f for f in report.findings if rules.rule_id(f.param) == rule]


def _upload(client, target, data: bytes):
    return client.post(
        f"/api/targets/{target.id}/apk",
        files={"file": ("a.apk", io.BytesIO(data), "application/vnd.android.package-archive")},
    )


# ── One finding per credential ───────────────────────────────────────────────


def test_each_credential_is_its_own_finding_and_its_key_is_not_the_credential(run):
    report = run(app(dex_files=[b.dex(strings=[AWS_1, AWS_2])]))
    found = of_rule(report, "secret:aws_access_key")
    assert len(found) == 2 and len({f.param for f in found}) == 2
    for f, key in zip(sorted(found, key=lambda f: f.evidence), (AWS_1, AWS_2), strict=True):
        assert (
            f.param
            == f"secret:aws_access_key:{content.secret_digest('aws_access_key', key.encode())}"
        )
        assert f.title == "Hardcoded AWS access key ID in the app"
        # A short hash of the value: not the value, nor any part of it.
        assert key not in f.param and key[:8] not in f.param and key not in f.evidence
        assert "in classes.dex" in f.evidence
    # The same key in the next build is the same finding; another key is not.
    again = of_rule(
        run(app(version_code=2, files={"assets/a.txt": AWS_1.encode()})), "secret:aws_access_key"
    )
    first = next(f for f in found if AWS_1[:6] in f.evidence)
    other = next(f for f in found if AWS_2[:6] in f.evidence)
    assert [normalize(f, "T").fingerprint for f in again] == [normalize(first, "T").fingerprint]
    assert normalize(other, "T").fingerprint != normalize(first, "T").fingerprint


def test_the_same_credential_in_three_files_is_one_finding_naming_them(run):
    files = {f"assets/{name}": AWS_1.encode() for name in ("a.json", "b.json", "c.json")}
    (f,) = of_rule(run(app(files=files)), "secret:aws_access_key")
    assert all(f"in assets/{name}" in f.evidence for name in ("a.json", "b.json", "c.json"))


def test_more_credentials_of_a_kind_than_are_reported_singly_are_summarised(run):
    # Keys that look issued: a value of one repeated character is a
    # placeholder, and is not reported at all.
    keys = [f"AKIAQWERTZUIOPAS{n:04d}" for n in range(apk_checks.MAX_SECRET_FINDINGS + 5)]
    report = run(app(files={"assets/keys.txt": "\n".join(keys).encode()}))
    found = of_rule(report, "secret:aws_access_key")
    single = [f for f in found if not f.param.endswith(":more")]
    (more,) = [f for f in found if f.param.endswith(":more")]
    assert len(single) == apk_checks.MAX_SECRET_FINDINGS
    assert "More values shaped like a AWS access key ID" in more.title
    assert more.evidence.count("assets/keys.txt") == 5 and more.confidence == Confidence.LOW
    # Which keys fall inside the cap changes with the build: one that is not
    # reported next time was not thereby looked for and found gone.
    entry = report.checks[apk_checks.SECRETS]
    assert entry["capped"] == ["secret:aws_access_key:"]
    assert scope.looked(entry, single[0].param) is False
    assert scope.looked(entry, "bundled_keystore") is True


def test_a_false_positive_decision_is_about_one_key_not_every_key_of_its_kind(
    make_user, login, db, make_app, make_project
):
    lead = login(make_user(Role.LEAD))
    project = make_project(status=ProjectStatus.ACTIVE)
    one = make_app(project=project, package="com.example.appa")
    two = make_app(project=project, package="com.example.appb")

    def build(package: str, key: str, code: int = 1) -> bytes:
        return b.apk(
            b.manifest(package=package, version_code=code), dex_files=[b.dex(strings=[key])]
        )

    def aws(target) -> list[Finding]:
        db.expire_all()
        rows = db.scalars(
            select(Finding).where(
                Finding.target_id == target.id, Finding.param.like("secret:aws_access_key:%")
            )
        )
        return sorted(rows, key=lambda f: f.created_at)

    assert _upload(lead, one, build("com.example.appa", AWS_1)).status_code == 201
    (sample,) = aws(one)
    r = lead.post(
        f"/api/findings/{sample.id}/false-positive-rule",
        json={"reason": "the sample key of the vendor SDK"},
    )
    assert r.status_code == 201, r.text

    # Another app, another key: not covered by what was said about the sample.
    assert _upload(lead, two, build("com.example.appb", AWS_2)).status_code == 201
    (real,) = aws(two)
    assert real.status == FindingStatus.OPEN and AWS_2[:6] in real.evidence

    # The next build of the first app ships another key: a new finding, open —
    # and the decision stays with the key it was made about.
    assert _upload(lead, one, build("com.example.appa", AWS_2, code=2)).status_code == 201
    old, new = aws(one)
    assert old.status == FindingStatus.FALSE_POSITIVE and AWS_1[:6] in old.evidence
    assert new.status == FindingStatus.OPEN and AWS_2[:6] in new.evidence


# ── A manifest attribute is its framework id, not its name ───────────────────


def _service(**attrs):
    return el(
        "service", el("intent-filter", el("action", name="com.example.SYNC")), name=".Sync", **attrs
    )


def _without_id(monkeypatch, *names: str) -> None:
    for name in names:
        monkeypatch.delitem(b.ATTR_IDS, name)


SYNC = "exported:service:com.example.app.Sync"


def test_exported_given_by_name_only_does_not_hide_an_exported_service(run, monkeypatch):
    assert SYNC in params(run(app(target_sdk=30, components=[_service()])))
    assert SYNC not in params(run(app(target_sdk=30, components=[_service(exported=False)])))
    _without_id(monkeypatch, "exported")
    # Android reads android:exported by its id and finds none: still exported.
    assert SYNC in params(run(app(target_sdk=30, components=[_service(exported=False)])))


def test_a_permission_given_by_name_only_does_not_guard_a_service(run, monkeypatch):
    guard = "android.permission.BIND_JOB_SERVICE"
    assert SYNC not in params(run(app(target_sdk=30, components=[_service(permission=guard)])))
    _without_id(monkeypatch, "permission")
    assert SYNC in params(run(app(target_sdk=30, components=[_service(permission=guard)])))


def test_allow_backup_and_cleartext_given_by_name_only_are_not_switched_off(run, monkeypatch):
    flags = {"allowBackup": False, "usesCleartextTraffic": False}
    assert not {"allow_backup", "cleartext_allowed"} & params(
        run(app(target_sdk=27, application=flags))
    )
    _without_id(monkeypatch, "allowBackup", "usesCleartextTraffic")
    report = run(app(target_sdk=27, application=flags))
    assert {"allow_backup", "cleartext_allowed"} <= params(report)
    assert report.metadata["flags"]["allow_backup"] is None
    assert report.metadata["flags"]["uses_cleartext_traffic"] is None


def test_debuggable_given_by_name_only_is_not_a_debuggable_app(run, monkeypatch):
    assert "debuggable" in params(run(app(application={"debuggable": True})))
    _without_id(monkeypatch, "debuggable")
    report = run(app(application={"debuggable": True}))
    assert "debuggable" not in params(report) and report.metadata["flags"]["debuggable"] is False


def test_names_without_ids_are_still_read_outside_the_manifest_and_where_android_reads_them(
    run, monkeypatch
):
    # res/xml files are read by name: no attribute there has a framework id.
    with monkeypatch.context() as patch:
        patch.delitem(b.ATTR_IDS, "name")
        paths = b.axml(el("paths", el("root-path", name="everything", path=".")))
    root = axml.parse(paths)
    assert root.first("root-path").attrs["path"].text == "."
    assert root.first("root-path").attrs["name"].text == "everything"
    # The same document read as a manifest would lose android:name — which is
    # why only the manifest is read that way.
    assert "name" not in axml.parse(paths, manifest=True).first("root-path").attrs
    # <manifest package="…"> has no namespace and no id, and is read by name.
    assert run(app()).package == "com.example.app"
    # Names stripped, ids kept: read by id, as before.
    stripped = b.apk(b.manifest(application={"debuggable": True}), strip_attr_names=True)
    assert "debuggable" in params(run(stripped))


# ── What a permission is worth as a guard ────────────────────────────────────


def test_a_guard_any_app_can_hold_is_not_a_guard(run):
    def svc(name: str, **attrs):
        return el("service", name=name, exported=True, **attrs)

    report = run(
        app(
            components=[
                svc(".Open"),
                svc(".Normal", permission="android.permission.INTERNET"),
                svc(".Dangerous", permission="android.permission.CAMERA"),
                svc(".System", permission="android.permission.BIND_JOB_SERVICE"),
                svc(".Signature", permission="android.permission.DUMP"),
                svc(".Push", permission="com.google.android.c2dm.permission.SEND"),
                svc(".Unknown", permission="android.permission.SOMETHING_NEW_IN_API_40"),
                svc(".Undeclared", permission="com.example.app.permission.NOT_DECLARED"),
                svc(".OwnWeak", permission="com.example.app.permission.WEAK"),
                svc(".OwnStrong", permission="com.example.app.permission.STRONG"),
                el(
                    "provider",
                    name=".Files",
                    exported=True,
                    authorities="com.example.app.files",
                    readPermission="android.permission.INTERNET",
                    writePermission="android.permission.VIBRATE",
                ),
            ],
            declared={
                "com.example.app.permission.WEAK": 0,
                "com.example.app.permission.STRONG": 2,
            },
        )
    )
    found = {f.param.rsplit(".", 1)[-1]: f for f in of_rule(report, "exported")}
    assert set(found) == {"Open", "Normal", "Dangerous", "Undeclared", "OwnWeak", "Files"}
    assert "without a permission" in found["Open"].title
    for name, level in (("Normal", "normal"), ("Dangerous", "dangerous")):
        assert "a permission any app can hold" in found[name].title
        assert f"a platform permission of protection level “{level}”" in found[name].evidence
        assert found[name].confidence == Confidence.MEDIUM
    assert "this app declares it with protection level “normal”" in found["OwnWeak"].evidence
    # Declared by nobody known: another app can declare it first. Reported,
    # with less certainty — it may be a signature permission of a sister app.
    undeclared = found["Undeclared"]
    assert "a permission no app is known to declare" in undeclared.title
    assert (
        undeclared.confidence == Confidence.LOW
        and "first app to declare it" in undeclared.description
    )
    assert "reading and writing is open to other apps" in found["Files"].evidence
    # A platform permission that is not in the table is not judged: no
    # accusation, and a note that says so.
    (note,) = [n for n in report.checks[apk_checks.MANIFEST]["notes"] if "not judged" in n]
    assert "android.permission.SOMETHING_NEW_IN_API_40 (1)" in note
    assert report.checks[apk_checks.MANIFEST]["complete"] is True


# ── The time limit holds inside one file ─────────────────────────────────────


def test_the_time_limit_is_asked_while_one_file_is_read_and_a_repeated_url_is_examined_once(
    monkeypatch,
):
    data = b"http://a.co/x " * 50_000
    examined: list[bytes] = []
    real = content.secret_patterns.carries_secret
    monkeypatch.setattr(
        content.secret_patterns, "carries_secret", lambda u: examined.append(u) or real(u)
    )
    asked = []
    corpus = content.Corpus()
    content._scan_urls(corpus, "classes.dex", data, lambda: asked.append(1))
    assert corpus.urls == {"http://a.co/x": "classes.dex"} and list(corpus.http_hosts) == ["a.co"]
    assert examined == [b"http://a.co/x"]  # not fifty thousand times
    assert len(asked) == 50_000 // content._DEADLINE_EVERY + 1

    def expired() -> None:
        if len(asked) > 60:
            raise Incomplete("the analysis time limit of 1 s was reached")
        asked.append(1)

    with pytest.raises(Incomplete):
        content._scan_urls(content.Corpus(), "classes.dex", data * 40, expired)


def test_a_file_of_nothing_but_urls_ends_the_analysis_at_its_limit_and_says_so(run, monkeypatch):
    filler = b"http://a.co/x " * 150_000
    code = b.dex()[:0x70] + filler  # a DEX header, then two megabytes of one URL
    monkeypatch.setattr(content, "_DEADLINE_EVERY", 512)
    # A clock that runs out at the hundredth time it is asked. Asked once per
    # file it never got that far: three files are a dozen questions.
    asked: list[int] = []

    def clock(self) -> None:
        asked.append(1)
        if len(asked) > 100:
            raise Incomplete("the analysis time limit of 120 s was reached")

    monkeypatch.setattr(ApkArchive, "check_deadline", clock)
    report = run(b.apk(b.manifest(), dex_files=[code, code, code]))
    for check in (apk_checks.NETWORK, apk_checks.SECRETS, apk_checks.CODE):
        assert report.checks[check]["complete"] is False
        assert "classes.dex: the analysis time limit" in report.checks[check]["detail"]
    # It stopped inside the first file, not after the third.
    assert len(asked) < 110


def test_more_urls_in_one_file_than_are_read_leaves_the_network_check_open(run, monkeypatch):
    monkeypatch.setattr(content, "MAX_URL_MATCHES", 100)
    urls = "\n".join(f"https://h{n}.backend-corp.io/x" for n in range(150)).encode()
    report = run(app(files={"assets/hosts.txt": urls}))
    assert report.metadata["host_count"] == 100
    network = report.checks[apk_checks.NETWORK]
    assert network["complete"] is False and "holds more than 100 URLs" in network["detail"]
    assert report.checks[apk_checks.SECRETS]["complete"] is True  # they were all searched


# ── Split APKs ───────────────────────────────────────────────────────────────


def test_a_split_uploaded_alone_is_refused_not_analysed_as_the_app(run):
    split = el(
        "manifest",
        el("application", hasCode=False),
        package="com.example.app",
        split="config.arm64_v8a",
        versionCode=7,
    )
    with pytest.raises(ApkError) as refused:
        run(b.apk(split, files={"lib/arm64-v8a/libapp.so": b"\x7fELF" + b"\0" * 64}, sign=("v2",)))
    assert "split APK (“config.arm64_v8a” of com.example.app)" in str(refused.value)
    assert "Upload the base APK" in str(refused.value)


def test_a_split_is_not_stored_as_the_next_build_of_the_app(make_user, login, db, make_app):
    tester = login(make_user(Role.TESTER))
    target = make_app()
    assert _upload(tester, target, app(application={"debuggable": True})).status_code == 201
    split = el("manifest", el("application"), package="com.example.app", split="config.en")
    r = _upload(tester, target, b.apk(split))
    assert r.status_code == 422 and "split APK" in r.json()["detail"]
    # The real build is still the latest, and what it reported still stands.
    assert len(db.scalars(select(ApkAnalysis).where(ApkAnalysis.target_id == target.id)).all()) == 1
    rows = tester.get(f"/api/targets/{target.id}/findings").json()
    assert {r["param"]: r["latest_run"] for r in rows} == {"debuggable": "reported"}


@pytest.mark.parametrize(
    "manifest",
    [
        b.manifest(application={"isSplitRequired": True}),
        el(
            "manifest",
            el("uses-sdk", minSdkVersion=26, targetSdkVersion=35),
            el("application", allowBackup=False),
            package="com.example.app",
            requiredSplitTypes="base__abi,base__density",
        ),
    ],
)
def test_a_base_apk_that_needs_its_splits_is_analysed_and_says_what_it_did_not_see(run, manifest):
    report = run(b.apk(manifest, dex_files=[b.dex()]))
    assert report.metadata["splits_required"] is True
    for check in (
        apk_checks.NETWORK,
        apk_checks.SECRETS,
        apk_checks.CODE,
        apk_checks.COMPONENTS,
    ):
        assert report.checks[check]["complete"] is False
        assert "the splits were not uploaded" in report.checks[check]["detail"]
    # The manifest and the signature are in the base: read whole.
    assert report.checks[apk_checks.MANIFEST]["complete"] is True
    assert "native libraries" in report.checks[apk_checks.MANIFEST]["notes"][0]
    assert report.checks[apk_checks.SIGNING]["complete"] is True
    assert run(app()).metadata["splits_required"] is False


def test_a_set_of_apks_is_refused_with_what_uploading_the_base_alone_means(run):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("base.apk", b"x")
        z.writestr("split_config.arm64_v8a.apk", b"x")
    with pytest.raises(ApkError) as refused:
        run(buf.getvalue())
    said = str(refused.value)
    assert "upload the base APK" in said and "were not seen" in said and "universal APK" in said


# ── Every file is searched, wherever the app keeps its strings ───────────────

BLOB = f"{AWS_1}\n{STRIPE}\n{BACKEND}\n".encode()


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def _gzip(data: bytes) -> bytes:
    packer = zlib.compressobj(wbits=31)
    return packer.compress(data) + packer.flush()


@pytest.mark.parametrize(
    ("files", "source"),
    [
        ({"assemblies/App.dll": BLOB}, "assemblies/App.dll"),
        ({"assemblies/assemblies.blob": BLOB}, "assemblies/assemblies.blob"),
        (
            {"assets/bin/Data/Managed/Assembly-CSharp.dll": BLOB.decode().encode("utf-16-le")},
            "assets/bin/Data/Managed/Assembly-CSharp.dll",
        ),
        ({"secrets.bin": BLOB}, "secrets.bin"),
        ({"config/settings.dat": BLOB}, "config/settings.dat"),
        ({"META-INF/services/app.cfg": BLOB}, "META-INF/services/app.cfg"),
        ({"assets/www.zip": _zip({"www/app.js": BLOB})}, "assets/www.zip!/www/app.js"),
        ({"assets/bundle.js.gz": _gzip(BLOB)}, "assets/bundle.js.gz"),
        (
            {"lib/arm64-v8a/libfoo.so": b"\x7fELF", "lib/armeabi-v7a/libonly32.so": BLOB},
            "lib/armeabi-v7a/libonly32.so",
        ),
        ({"res/aB.xml": BLOB}, "res/aB.xml"),
    ],
)
def test_a_credential_and_a_backend_are_found_wherever_the_app_keeps_them(run, files, source):
    report = run(app(dex_files=[b.dex()], files=files))
    aws = of_rule(report, "secret:aws_access_key")
    stripe = of_rule(report, "secret:stripe_secret_key")
    assert len(aws) == len(stripe) == 1
    assert f"in {source}" in aws[0].evidence and f"in {source}" in stripe[0].evidence
    if not source.startswith("META-INF/"):  # a build's leftovers name no server of the app's
        assert report.metadata["hosts"] == ["api.backend-corp.io"]
    for check in (apk_checks.SECRETS, apk_checks.NETWORK):
        assert report.checks[check]["complete"] is True


def _lz4(data: bytes) -> bytes:
    """``data`` as one LZ4 block: its first four bytes as literals, a match
    that repeats them (overlapping what it writes), then the rest as
    literals — the two kinds of sequence a block is made of."""

    def literals(run: bytes, match: int = 0) -> bytes:
        n = len(run)
        token = bytes([(min(n, 15) << 4) | match])
        if n >= 15:
            n -= 15
            token += b"\xff" * (n // 255) + bytes([n % 255])
        return token + run

    head = data[:4]
    assert data[4:12] == head * 2, "the test data starts with one word, three times"
    return literals(head, match=4) + b"\x04\x00" + literals(data[12:])


def _xalz(assembly: bytes, index: int = 0) -> bytes:
    return b"XALZ" + struct.pack("<II", index, len(assembly)) + _lz4(assembly)


ASSEMBLY = b"MZ..MZ..MZ.." + bytes(300) + BLOB.decode().encode("utf-16-le") + bytes(40)


@pytest.mark.parametrize(
    ("files", "source"),
    [
        ({"assemblies/App.dll": _xalz(ASSEMBLY)}, "assemblies/App.dll!/assembly 1"),
        (
            {
                "assemblies/assemblies.blob": b"XABA"
                + bytes(64)
                + _xalz(b"MZ..MZ..MZ.." + bytes(90))
                + bytes(7)
                + _xalz(ASSEMBLY, 1)
            },
            "assemblies/assemblies.blob!/assembly 2",
        ),
    ],
)
def test_compressed_dotnet_assemblies_are_opened_and_searched(run, files, source):
    report = run(app(files=files))
    (aws,) = of_rule(report, "secret:aws_access_key")
    assert f"in {source}" in aws.evidence and len(of_rule(report, "secret:stripe_secret_key")) == 1
    assert report.metadata["hosts"] == ["api.backend-corp.io"]
    assert report.checks[apk_checks.SECRETS]["complete"] is True


def test_a_compressed_assembly_inflates_to_what_it_says_and_no_more(run):
    # It says sixteen bytes and holds matches for megabytes: refused, and said.
    bomb = (
        b"XALZ"
        + struct.pack("<II", 0, 16)
        + b"\x1f"
        + b"a"
        + b"\x01\x00"
        + b"\xff" * 4000
        + b"\x00"
    )
    with pytest.raises(ValueError):
        content._lz4_block(bomb, 12, 16, lambda: None)
    report = run(app(files={"assemblies/App.dll": bomb}))
    assert "could not be opened" in report.checks[apk_checks.SECRETS]["detail"]
    # What a whole block gives back is the assembly, byte for byte.
    assert content._lz4_block(_lz4(ASSEMBLY), 0, len(ASSEMBLY), lambda: None)[0] == ASSEMBLY


@pytest.mark.parametrize("utf8", [True, False])
def test_the_strings_of_a_compiled_xml_file_under_res_are_searched(run, utf8):
    config = b.axml(
        el("config", el("entry", key="aws", value=AWS_1), el("entry", key="base", value=BACKEND)),
        utf8=utf8,
    )
    report = run(app(files={"res/xml/app_config.xml": config}))
    (f,) = of_rule(report, "secret:aws_access_key")
    assert "in res/xml/app_config.xml" in f.evidence
    assert report.metadata["hosts"] == ["api.backend-corp.io"]


def test_a_library_built_for_two_processors_is_read_once(run):
    files = {"lib/arm64-v8a/libapp.so": BLOB, "lib/armeabi-v7a/libapp.so": BLOB}
    report = run(app(files=files))
    (f,) = of_rule(report, "secret:aws_access_key")
    assert f.evidence.count("libapp.so") == 1 and "lib/arm64-v8a/libapp.so" in f.evidence


@pytest.mark.parametrize(
    ("files", "why"),
    [
        ({"assets/app.js.br": b"\x1b\x00\x00"}, "assets/app.js.br is compressed (Brotli)"),
        (
            {"assemblies/App.dll": b"XALZ\x00\x00\x00\x00\x10\x00\x00\x00rest"},
            "assemblies/App.dll holds 1 compressed .NET assembly that could not be opened",
        ),
        (
            {"assets/outer.zip": _zip({"inner.zip": _zip({"a.txt": BLOB})})},
            "assets/outer.zip!/inner.zip is an archive inside an archive",
        ),
        ({"assets/broken.zip": b"PK\x03\x04 not an archive at all"}, "could not be opened"),
        ({"assets/bad.gz": b"\x1f\x8b\x08 not gzip"}, "assets/bad.gz could not be decompressed"),
    ],
)
def test_what_could_not_be_opened_is_said_and_the_checks_are_not_complete(run, files, why):
    report = run(app(files=files))
    assert of_rule(report, "secret:aws_access_key") == []
    for check in (apk_checks.SECRETS, apk_checks.NETWORK):
        assert report.checks[check]["complete"] is False
        assert why in report.checks[check]["detail"]


def test_files_beyond_the_budget_are_counted_and_the_least_likely_are_the_ones_left(
    run, monkeypatch
):
    monkeypatch.setattr(content, "MAX_FILES", 3)
    files = {f"res/layout/l{n}.xml": b"<x/>" for n in range(4)}
    files |= {"zz/last.bin": BLOB, "assets/a.txt": b"a", "res/raw/r.txt": b"r"}
    report = run(app(files=files))
    # The odd directory and the assets are read before the compiled layouts.
    assert len(of_rule(report, "secret:aws_access_key")) == 1
    secrets = report.checks[apk_checks.SECRETS]
    assert secrets["complete"] is False
    assert "4 file(s) beyond the first 3 were not searched" in secrets["detail"]


def test_an_archive_inside_the_apk_is_read_within_the_byte_budget(run, monkeypatch):
    inner = _zip({f"f{n}.txt": bytes(2000) for n in range(20)} | {"z.txt": bytes(3000) + BLOB})
    whole = run(app(files={"assets/data.zip": inner}))
    assert len(of_rule(whole, "secret:aws_access_key")) == 1
    # 40 kB inflated inside the archive: more than this budget has left.
    short = run(app(files={"assets/data.zip": inner}), limits=Limits(max_total_bytes=12_000))
    assert of_rule(short, "secret:aws_access_key") == []
    assert short.checks[apk_checks.SECRETS]["complete"] is False
    monkeypatch.setattr(content, "MAX_NESTED_FILES", 5)
    many = run(app(files={"assets/data.zip": inner}))
    assert "assets/data.zip lists more than 5 entries" in many.checks[apk_checks.SECRETS]["detail"]


# ── Where the device reads the app differently ───────────────────────────────


def _config(**kw) -> bytes:
    """A ResTable_config after its size field, with the qualifiers given."""
    c = bytearray(60)
    if "sdk" in kw:
        struct.pack_into("<H", c, 20, kw["sdk"])
    if "sw" in kw:
        struct.pack_into("<H", c, 26, kw["sw"])
    if "lang" in kw:
        c[4:6] = kw["lang"].encode()
    return bytes(c)


def _bool_table(variants: list[tuple[bytes, bool]]) -> bytes:
    """A resource table with one @bool (0x7F010000), given per configuration."""
    chunks = b""
    for cfg, value in variants:
        header_size = 20 + 64
        body = struct.pack("<HHI", 8, 0, 0) + struct.pack(
            "<HBBI", 8, 0, 0x12, 0xFFFFFFFF if value else 0
        )
        start = header_size + 4
        chunks += (
            struct.pack("<HHI", 0x0201, header_size, start + len(body))
            + struct.pack("<BBHII", 1, 0, 0, 1, start)
            + struct.pack("<I", 64)
            + cfg
            + struct.pack("<I", 0)
            + body
        )
    type_pool, key_pool = b.string_pool(["bool"]), b.string_pool(["flag"])
    package = (
        struct.pack("<HHI", 0x0200, 288, 0)
        + struct.pack("<I", 0x7F)
        + "com.example".encode("utf-16-le").ljust(256, b"\0")
        + struct.pack("<IIIII", 288, 0, 288 + len(type_pool), 0, 0)
        + type_pool
        + key_pool
        + chunks
    )
    package = package[:4] + struct.pack("<I", len(package)) + package[8:]
    body = b.string_pool(["x"]) + package
    return struct.pack("<HHII", 0x0002, 12, 12 + len(body), 1) + body


FLAG = b.Ref(0x7F010000)


@pytest.mark.parametrize(
    "variants",
    [
        [(_config(), False), (_config(lang="en"), True)],
        [(_config(), False), (_config(sw=1, sdk=13), True)],
        [(_config(), False), (_config(sdk=21), True)],
        [(_config(), True), (_config(sdk=31), False)],
    ],
)
def test_a_flag_that_differs_between_configurations_is_judged_by_its_worst_value(run, variants):
    report = run(
        b.apk(
            b.manifest(
                target_sdk=30,
                application={"debuggable": FLAG, "usesCleartextTraffic": FLAG},
                components=[_service(exported=FLAG)],
            ),
            resources=_bool_table(variants),
        )
    )
    assert {"debuggable", SYNC, "cleartext_allowed"} <= params(report)
    notes = report.checks[apk_checks.MANIFEST]["notes"]
    assert any(
        "android:debuggable" in n and "not the same in every configuration" in n for n in notes
    )
    assert any("android:exported" in n for n in notes)
    assert any("usesCleartextTraffic" in n for n in report.checks[apk_checks.NETWORK]["notes"])


def test_a_flag_that_is_the_same_in_every_configuration_is_just_its_value(run):
    def analysed(value: bool):
        table = _bool_table([(_config(), value), (_config(lang="en"), value)])
        return run(b.apk(b.manifest(application={"debuggable": FLAG}), resources=table))

    off, on = analysed(False), analysed(True)
    assert "debuggable" not in params(off) and "debuggable" in params(on)
    assert off.checks[apk_checks.MANIFEST]["notes"] == on.checks[apk_checks.MANIFEST]["notes"] == []


def test_auto_verify_that_differs_between_configurations_is_not_verified(run):
    link = el(
        "activity",
        el(
            "intent-filter",
            el("action", name="android.intent.action.VIEW"),
            el("category", name="android.intent.category.BROWSABLE"),
            el("data", scheme="https", host="shop.example.io"),
            autoVerify=FLAG,
        ),
        name=".Link",
        exported=True,
    )
    table = _bool_table([(_config(), True), (_config(lang="en"), False)])
    report = run(b.apk(b.manifest(components=[link]), resources=table))
    assert "unverified_app_links" in params(report)


def test_two_uses_sdk_elements_are_judged_by_the_lowest_and_the_checks_say_so(run):
    doubled = el(
        "manifest",
        el("uses-sdk", minSdkVersion=26, targetSdkVersion=35),
        el("uses-sdk", minSdkVersion=16, targetSdkVersion=22),
        el("application", allowBackup=False),
        package="com.example.app",
    )
    report = run(b.apk(doubled))
    assert (report.min_sdk, report.target_sdk) == (16, 22)
    assert {"target_sdk", "min_sdk", "cleartext_allowed", "user_ca_trusted"} <= params(report)
    for check in (apk_checks.MANIFEST, apk_checks.NETWORK):
        assert report.checks[check]["complete"] is False
        assert "more than one <uses-sdk>" in report.checks[check]["detail"]
    assert run(app()).checks[apk_checks.MANIFEST]["complete"] is True


def _nsc_app(value, target_sdk: int = 35) -> bytes:
    res = b.Resources()
    ref = res.add("xml", "nsc", "res/xml/nsc.xml")
    nsc = b.axml(el("network-security-config", el("base-config", cleartextTrafficPermitted=value)))
    return b.apk(
        b.manifest(target_sdk=target_sdk, application={"networkSecurityConfig": ref}),
        resources=res,
        files={"res/xml/nsc.xml": nsc},
    )


@pytest.mark.parametrize("text", ["false", "FALSE", "0", "true"])
def test_cleartext_permitted_stored_as_text_is_not_read_as_written(run, text):
    assert "cleartext_allowed" not in params(run(_nsc_app(False, 27)))
    assert "cleartext_allowed" in params(run(_nsc_app(True)))
    # As text the platform does not take it for a boolean: what it says is not
    # what applies, so it is neither "forbidden" nor "allowed" here.
    report = run(_nsc_app(text))
    assert report.metadata["network_security_config"]["cleartext_base"] is None
    assert "cleartext_allowed" not in params(report)
    network = report.checks[apk_checks.NETWORK]
    assert network["complete"] is False
    assert "stores cleartextTrafficPermitted as text" in network["detail"]
    # Below API 28 the default it falls back to is "allowed", and that is said.
    old = by_param(run(_nsc_app(text, 27)))["cleartext_allowed"]
    assert "does not set cleartextTrafficPermitted for all hosts" in old.evidence


# ── The code the review reads ────────────────────────────────────────────────

MAIN = """\
package com.acme.shop;
public class MainActivity extends Activity {
  void onCreate(){ setContentView(1); }
}
"""
TRUST = """\
package a2;
public final class b implements javax.net.ssl.X509TrustManager {
  public void checkServerTrusted(java.security.cert.X509Certificate[] c, String s) {
  }
  String u = "https://api.acme-shop.io/v2/login";
}
"""
QUERY = """\
package defpackage;
public class C0007g {
  void q(android.database.sqlite.SQLiteDatabase d, String id){
    d.rawQuery("select * from t where id=" + id, null);
  }
}
"""
MODULE = """\
package io.acme.core.net;
interface Api {
  @GET("users/{id}") Object user();
  void x(){ android.util.Log.d("t", "token=" + K); new java.util.Random(); }
}
"""
LIBRARY = """\
package okhttp3;
class OkHttpClient {
  String s = "http://javax.xml.XMLConstants/feature/secure-processing";
  Object o = new X509TrustManager(){};
}
"""


@pytest.fixture
def decompiled(tmp_path):
    sources = tmp_path / "sources"
    for rel, text in {
        "com/acme/shop/MainActivity.java": MAIN,
        "a2/b.java": TRUST,
        "defpackage/C0007g.java": QUERY,
        "io/acme/core/net/Api.java": MODULE,
        "okhttp3/OkHttpClient.java": LIBRARY,
    }.items():
        path = sources / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return decompile.Decompiled(root=str(tmp_path), sources=str(sources), resources=None)


def test_the_review_reads_the_apps_code_wherever_the_obfuscator_put_it(decompiled):
    main = "com.acme.shop.MainActivity"
    review = decompile.review(
        decompiled, package="com.acme.shop", components=[main], exported=[main]
    )
    chosen = {e["path"]: e for e in review.excerpts}
    # The renamed trust manager, the class jadx put under defpackage/, and the
    # second module's root — none of them under the manifest's package.
    assert set(chosen) == {
        "com/acme/shop/MainActivity.java",
        "a2/b.java",
        "defpackage/C0007g.java",
        "io/acme/core/net/Api.java",
    }
    assert "TLS trust decision" in chosen["a2/b.java"]["why"]
    assert "SQL built from text" in chosen["defpackage/C0007g.java"]["why"]
    assert review.stats["own_files"] == 4 and review.stats["files"] == 5
    # Ranked by what the code holds; a known library is still left out.
    assert [e["path"] for e in review.excerpts][0] != "okhttp3/OkHttpClient.java"
    hosts = [h["host"] for h in review.endpoints.as_dict()["hosts"]]
    assert hosts == ["api.acme-shop.io"]


def test_with_no_components_declared_there_is_still_code_to_review(decompiled):
    review = decompile.review(decompiled, package="com.acme.shop", components=[])
    assert {"a2/b.java", "defpackage/C0007g.java", "io/acme/core/net/Api.java"} <= {
        e["path"] for e in review.excerpts
    }


def test_the_manifests_package_is_a_bonus_in_the_ranking_not_a_condition(tmp_path):
    sources = tmp_path / "sources"
    same = 'class X { void f(android.webkit.WebView w){ w.addJavascriptInterface(this, "b"); } }\n'
    for rel in ("com/acme/shop/Bridge.java", "zz/Bridge.java"):
        (sources / rel).parent.mkdir(parents=True, exist_ok=True)
        (sources / rel).write_text(same)
    dec = decompile.Decompiled(root=str(tmp_path), sources=str(sources), resources=None)
    first, second = decompile.review(dec, package="com.acme.shop").excerpts
    assert (first["path"], second["path"]) == ("com/acme/shop/Bridge.java", "zz/Bridge.java")
    assert first["score"] - second["score"] == decompile._OWN_PACKAGE_BONUS


# ── Weak ciphers ─────────────────────────────────────────────────────────────


def _calls(*transformations: str) -> bytes:
    methods = {f"m{n}": b.cipher_call(t) for n, t in enumerate(transformations)}
    return b.dex([b.DexClass("Lcom/example/app/Crypto;", methods=methods)])


@pytest.mark.parametrize(
    "transformation",
    [
        "AES",  # no mode named: ECB
        "aes/ecb/pkcs5padding",
        "AES/ECB/PKCS5Padding",
        "RSA/NONE/NoPadding",
        "PBEWithMD5AndDES",
        "DES",
        "RC4",
        "DESede/CBC/PKCS5Padding",
    ],
)
def test_a_weak_transformation_passed_to_cipher_get_instance_is_reported(run, transformation):
    f = by_param(run(app(dex_files=[_calls(transformation)])))["weak_cipher"]
    assert f"{transformation}  (in classes.dex: passed to Cipher.getInstance)" in f.evidence
    assert f.confidence == Confidence.MEDIUM


@pytest.mark.parametrize(
    "transformation",
    [
        "AES/GCM/NoPadding",
        "AES/CBC/PKCS7Padding",
        "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
        "ChaCha20-Poly1305",
    ],
)
def test_a_sound_transformation_is_not_reported(run, transformation):
    assert "weak_cipher" not in params(run(app(dex_files=[_calls(transformation)])))


def test_a_string_that_is_only_des_or_rc4_is_not_a_cipher_because_the_file_has_one(run):
    # An enum constant, a column name: the file calls Cipher.getInstance
    # somewhere, with something sound.
    code = b.dex(
        [b.DexClass("Lcom/example/app/Crypto;", methods={"m": b.cipher_call("AES/GCM/NoPadding")})],
        strings=["DES", "RC4", "AES", "Blowfish"],
    )
    assert "weak_cipher" not in params(run(app(dex_files=[code])))


def test_a_transformation_among_the_strings_is_reported_with_what_was_matched(run):
    code = b.dex(
        strings=["aes/ecb/pkcs5padding", "RSA/NONE/NoPadding", "PBEWithMD5AndDES"],
        method_refs=CIPHER,
    )
    f = by_param(run(app(dex_files=[code])))["weak_cipher"]
    for name in ("aes/ecb/pkcs5padding", "RSA/NONE/NoPadding", "PBEWithMD5AndDES"):
        assert (
            f"{name}  (in classes.dex: a string of the file; the call that uses it was not found)"
            in f.evidence
        )
    # Not tied to the call: said, and held with less confidence.
    assert f.confidence == Confidence.LOW
    assert "weak_cipher" not in params(run(app(dex_files=[b.dex(strings=["RSA/NONE/NoPadding"])])))


# ── Janus ────────────────────────────────────────────────────────────────────


def test_a_v1_signature_is_what_android_5_and_6_verify_whatever_else_signs_the_file(run):
    f = by_param(run(app(min_sdk=21, sign=("v1", "v2"))))["janus"]
    assert f.severity == Severity.LOW and f.cve == "CVE-2017-13156"
    assert "Android 5.0 to 6.0 (API 21 to 23)" in f.description
    assert "Android 7.0 and later" in f.description
    assert "Signature schemes present: v1, v2" in f.evidence
    # From API 24 every device it installs on verifies the newer signature.
    assert not {"janus", "v1_only"} & params(run(app(min_sdk=24, sign=("v1", "v2"))))
    assert not {"janus", "v1_only"} & params(run(app(min_sdk=21, sign=("v2", "v3"))))
    # v1 alone is the wider case, and rated above it.
    only = by_param(run(app(min_sdk=21, sign=("v1",))))
    assert only["v1_only"].severity == Severity.MEDIUM and "janus" not in only
    assert by_param(run(app(min_sdk=28, sign=("v1",))))["v1_only"].severity == Severity.LOW


# ── Severity and CVSS say the same thing ─────────────────────────────────────


def _band(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW if score > 0 else Severity.INFO


def _call(owner: str, method: str) -> tuple:
    return (0x106E, ("invoke", owner, method), 0x0000, 0x000E)


def test_every_rule_rates_each_of_its_findings_inside_the_band_of_its_own_vector(run, monkeypatch):
    res = b.Resources()
    nsc_ref = res.add("xml", "nsc", "res/xml/nsc.xml")
    paths_ref = res.add("xml", "paths", "res/xml/paths.xml")
    domain = el("domain", text="legacy.example.io")
    configs = {
        "domains": el("domain-config", domain, cleartextTrafficPermitted=True),
        "user_ca": el("base-config", el("trust-anchors", el("certificates", src="user"))),
        "pins": el(
            "domain-config",
            domain,
            el("pin-set", el("pin", text="abc"), expiration="2020-01-01"),
        ),
    }
    components = [
        el(
            kind,
            name=f".{kind.title()}X",
            exported=True,
            **({"authorities": "a.b"} if kind == "provider" else {}),
        )
        for kind in ("activity", "service", "receiver", "provider")
    ]
    components += [
        el("service", name=".Weak", exported=True, permission="android.permission.INTERNET"),
        el("service", name=".Nobody", exported=True, permission="com.other.permission.X"),
        el(
            "activity",
            el(
                "intent-filter",
                el("action", name="android.intent.action.VIEW"),
                el("category", name="android.intent.category.BROWSABLE"),
                el("data", scheme="https", host="shop.example.io"),
                el("data", scheme="shop"),
            ),
            name=".Link",
            exported=True,
        ),
    ]

    def file_provider(root: str):
        return el(
            "provider",
            el("meta-data", name="android.support.FILE_PROVIDER_PATHS", resource=paths_ref),
            name=f".{root.title().replace('-', '')}Files",
            authorities="com.example.app.fp",
            exported=False,
        )

    code = b.dex(
        [
            b.DexClass(
                "Lcom/example/app/T;",
                interfaces=("Ljavax/net/ssl/X509TrustManager;",),
                methods={"checkServerTrusted": b.RETURN_VOID},
            ),
            b.DexClass(
                "Lcom/example/app/H;",
                interfaces=("Ljavax/net/ssl/HostnameVerifier;",),
                methods={"verify": b.RETURN_TRUE},
            ),
            b.DexClass(
                "Lcom/example/app/W;",
                superclass="Landroid/webkit/WebViewClient;",
                methods={
                    "onReceivedSslError": (
                        0x106E,
                        ("invoke", "Landroid/webkit/SslErrorHandler;", "proceed"),
                        0x0002,
                        0x000E,
                    )
                },
            ),
            b.DexClass("Lcom/example/app/C;", methods={"m": b.cipher_call("AES")}),
            b.DexClass(
                "Lcom/example/app/Own;",
                methods={
                    "key": (0x001A, ("string", "a passphrase of 24 chars"), 0x000E),
                    "spec": _call("Ljavax/crypto/spec/SecretKeySpec;", "<init>"),
                    "js": _call("Landroid/webkit/WebSettings;", "setJavaScriptEnabled"),
                    "sd": _call("Landroid/os/Environment;", "getExternalStorageDirectory"),
                    "log": _call("Landroid/util/Log;", "d"),
                },
            ),
        ],
        strings=["http://cdn.example.io/x", "http://other.vendor.io/x"],
        method_refs=[
            ("Landroid/webkit/WebView;", "addJavascriptInterface"),
            ("Landroid/webkit/WebSettings;", "setAllowFileAccessFromFileURLs"),
        ],
    )
    builds: list[tuple[bytes, dict]] = []
    for target, minimum, sign in (
        (22, 16, ("v1",)),
        (27, 21, ("v1", "v2")),
        (30, 24, ("v1",)),
        (34, 28, ("v1",)),
        (35, 28, ("v1", "v2")),
    ):
        for extra, nsc, root, hosts in (
            ({"allowBackup": True}, None, "root-path", ("cdn.example.io",)),
            (
                {"allowBackup": True, "debuggable": True, "testOnly": True},
                "domains",
                "files-path",
                (),
            ),
            ({"allowBackup": True, "fullBackupContent": True}, "user_ca", "root-path", ()),
            ({"usesCleartextTraffic": True}, "pins", "files-path", ()),
        ):
            files = {"res/xml/paths.xml": b.axml(el("paths", el(root, name="all", path=".")))}
            if nsc:
                files["res/xml/nsc.xml"] = b.axml(el("network-security-config", configs[nsc]))
                extra = {**extra, "networkSecurityConfig": nsc_ref}
            manifest = b.manifest(
                target_sdk=target,
                min_sdk=minimum,
                application=extra,
                components=[*components, file_provider(root)],
            )
            manifest.attrs["sharedUserId"] = "com.example.shared"
            builds.append(
                (
                    b.apk(manifest, dex_files=[code], resources=res, files=files, sign=sign),
                    {"target_hosts": hosts},
                )
            )
    cert, key = b.certificate("Android Debug", 1024)
    builds.append((b.apk(b.manifest(), dex_files=[code], cert=cert, key=key), {}))
    # (Not every cryptography backend still signs with SHA-1: the certificate
    # is read as one that was.)
    read_signing = signing.read

    def sha1_signed(apk):
        info = read_signing(apk)
        info.certificates = [
            dataclasses.replace(c, signature_hash="sha1") if c.key_bits == 1024 else c
            for c in info.certificates
        ]
        return info

    monkeypatch.setattr(signing, "read", sha1_signed)
    builds.append((app(files={"assets/store.jks": b"x"}), {}))
    builds.append((app(dex_files=[code], min_sdk=29), {}))  # shared storage is scoped

    seen: set[tuple[str, Severity]] = set()
    wrong: list[str] = []
    for data, kw in builds:
        for f in run(data, **kw).findings:
            rule = rules.rule_id(f.param)
            if rule == "exported":
                rule = ":".join(f.param.split(":")[:2])
            seen.add((rule, f.severity))
            if not f.cvss_vector:
                assert f.severity == Severity.INFO, f.title
            elif _band(cvss_base_score(f.cvss_vector)) != f.severity:
                wrong.append(f"{f.param}: {f.severity.value} with {f.cvss_vector}")
    assert wrong == []
    low, medium, high = Severity.LOW, Severity.MEDIUM, Severity.HIGH
    # Every rule that rates, in every severity it can come out with.
    assert seen >= {
        ("debuggable", high),
        ("allow_backup", medium),
        ("allow_backup", low),
        ("test_only", low),
        ("exported:activity", low),
        ("exported:service", medium),
        ("exported:receiver", medium),
        ("exported:provider", high),
        ("target_sdk", medium),
        ("target_sdk", low),
        ("min_sdk", low),
        ("custom_schemes", low),
        ("unverified_app_links", low),
        ("file_provider_paths", medium),
        ("file_provider_paths", low),
        ("shared_user_id", low),
        ("cleartext_allowed", medium),
        ("cleartext_domains", low),
        ("user_ca_trusted", medium),
        ("user_ca_trusted", low),
        ("pin_set_expired", low),
        ("cleartext_urls", medium),
        ("cleartext_urls", low),
        ("v1_only", medium),
        ("v1_only", low),
        ("janus", low),
        ("known_key", high),
        ("weak_cert_hash", low),
        ("weak_cert_key", medium),
        ("bundled_keystore", medium),
        ("trust_all_certificates", high),
        ("hostname_verification_disabled", high),
        ("webview_ssl_error_ignored", high),
        ("webview_javascript_interface", high),
        ("webview_javascript_interface", low),
        ("webview_file_access", medium),
        ("weak_cipher", medium),
        ("hardcoded_crypto_key", medium),
        ("webview_javascript_enabled", low),
        ("shared_storage", medium),
        ("shared_storage", low),
        ("logging", low),
    }
    # Nothing that rates is missing from the walk: the rest give no vector
    # (information), take theirs from the credential catalogue, or from a CVE.
    unrated = {"unsigned", "sensitive_permissions", "privileged_components", "firebase_database"}
    walked = {rule.split(":")[0] for rule, _ in seen}
    for rule in rules.DEFAULT_RULES:
        if rule.id.startswith("secret:") or rule.id in unrated | {"vulnerable_component"}:
            continue
        assert rule.id in walked, rule.id


# ── Endpoints ────────────────────────────────────────────────────────────────

KEPT = [
    "wss://rt.backend-corp.io/socket",
    "ws://rt.backend-corp.io:8080/ws",
    "https://api.bank.swiss/v1/accounts",
    "https://api.shop.berlin/cart",
    "https://svc.corp.goog/x",
    "https://pay.acme.tokyo/v2/charge",
    "https://api.acme.ai/v1",
    "http://10.20.30.40:8443/admin",
    "https://API.Backend-Corp.IO/V1/Users",
    "https://staging.backend-corp.internal/api",
]
DROPPED = [
    "http://javax.xml.XMLConstants/feature/secure-processing",
    "http://javax.xml.transform.dom.DOMSource/feature",
    "http://java.lang.String/x",
    "http://xml.org/sax/features/namespaces",
    "http://www.w3.org/2000/svg",
    "http://schemas.android.com/apk/res/android",
    "https://www.apache.org/licenses/LICENSE-2.0",
    "https://example.org/a",
    "http://www.example.net/x",
    "https://creativecommons.org/licenses/by/4.0/",
    "http://java.sun.com/xml/ns/x",
    "http://purl.org/dc/elements/1.1/",
    "https://github.com/square/okhttp/issues/1",
    "http://index.html",
    "http://config.json/x",
    "http://10.0.2.2:8080/dev",
    "http://localhost/x",
    "http://com.example.app/provider",
]


def test_both_extractors_keep_and_drop_the_same_hosts():
    corpus = content.Corpus()
    content._scan_urls(corpus, "classes.dex", "\0".join(KEPT + DROPPED).encode())
    assert sorted(corpus.urls) == sorted(KEPT)
    found = endpoints.EndpointSet()
    assert [u for u in KEPT + DROPPED if found.add_url(u)] == KEPT
    # ws:// is cleartext like http://; wss:// is not.
    assert sorted(corpus.http_hosts) == ["10.20.30.40", "rt.backend-corp.io"]
    assert corpus.ws_only_hosts == {"rt.backend-corp.io"}
    assert "api.bank.swiss" in corpus.https_hosts and "api.shop.berlin" in corpus.https_hosts
    by_host = {h["host"]: h for h in found.as_dict()["hosts"]}
    assert by_host["rt.backend-corp.io"]["schemes"] == ["wss"]
    assert by_host["rt.backend-corp.io:8080"]["schemes"] == ["ws"]
    # A target of the project is kept whatever its name looks like.
    own = endpoints.EndpointSet(own_hosts=["example.org"])
    assert own.add_url("https://example.org/a") is True


def test_a_cleartext_websocket_to_a_new_top_level_domain_is_reported(run):
    report = run(
        app(dex_files=[b.dex(strings=["ws://rt.bank.swiss/feed", "http://api.shop.berlin/x"])])
    )
    f = by_param(report)["cleartext_urls"]
    assert "ws://rt.bank.swiss  (in classes.dex)" in f.evidence
    assert "http://api.shop.berlin  (in classes.dex)" in f.evidence
    assert report.metadata["cleartext_hosts"] == ["api.shop.berlin", "rt.bank.swiss"]


def test_an_api_clients_paths_keep_the_path_of_its_one_base_url():
    found = endpoints.EndpointSet(own_hosts=["api.backend-corp.io"])
    found.add_url("https://api.backend-corp.io/mobile/v2/", "BuildConfig.java")
    found.add_relative("users/{id}", "GET", "Api.java")
    found.add_relative("/absolute/path", "POST", "Api.java")
    stored = found.as_dict({"api.backend-corp.io": "T1"})
    # Kept through storage: a later stage merges what an earlier one found.
    again = endpoints.EndpointSet()
    again.merge_dict(stored)
    for data in (stored, again.as_dict()):
        base = endpoints.base_path(data["hosts"])
        assert base == "/mobile/v2/"
        paths = [p["path"] for p in endpoints.under_base(data["relative"], base)]
        # Appended to the base — but a path written with a slash replaces it.
        assert paths == ["/absolute/path", "/mobile/v2/users/{id}"]
    # Two candidates, or none: as written, since there is no telling which.
    found.add_url("https://api.backend-corp.io/legacy/")
    assert endpoints.base_path(found.as_dict()["hosts"]) == ""
    assert endpoints.base_path([{"paths": [{"path": "/"}, {"path": "/v1/login"}]}]) == ""


def test_importing_an_api_clients_paths_puts_them_under_its_base_url(
    make_user, login, make_target, db
):
    from app.models import CatalogFunction

    lead = login(make_user(Role.LEAD))
    backend = make_target(ready=True)  # https://api.example.test
    data = app(dex_files=[b.dex(strings=["https://api.example.test/mobile/v2/"])])
    r = lead.post(
        f"/api/projects/{backend.project_id}/apk",
        files={"file": ("a.apk", io.BytesIO(data), "application/vnd.android.package-archive")},
    )
    assert r.status_code == 201, r.text
    analysis = db.get(ApkAnalysis, r.json()["id"])
    found = endpoints.EndpointSet(own_hosts=["api.example.test"])
    found.merge_dict(analysis.endpoints)
    found.add_relative("users/{id}", "GET", "Api.java")
    analysis.endpoints = found.as_dict({"api.example.test": str(backend.id)})
    db.commit()

    r = lead.post(
        f"/api/apk/{analysis.id}/endpoints/import",
        json={"target_id": str(backend.id), "include_relative": True},
    )
    assert r.status_code == 201, r.text
    functions = db.scalars(select(CatalogFunction).where(CatalogFunction.target_id == backend.id))
    assert sorted(f.path for f in functions) == ["/mobile/v2/", "/mobile/v2/users/{id}"]


def test_a_host_is_marked_as_a_target_only_when_it_is_that_targets_host():
    found = endpoints.EndpointSet(own_hosts=["backend-corp.io"])
    for url in ("https://api.backend-corp.io/v1/a", "https://backend-corp.io/v1/c"):
        found.add_url(url)
    marked = {h["host"]: h["target_id"] for h in found.as_dict({"backend-corp.io": "T1"})["hosts"]}
    # A subdomain is another server: scans go to a target's own host only.
    assert marked == {"backend-corp.io": "T1", "api.backend-corp.io": None}


# ── Thresholds and lists ─────────────────────────────────────────────────────


def test_sensitive_permissions_are_the_platforms_by_their_full_names(run):
    requested = [
        "com.vendor.sdk.permission.CAMERA",  # a vendor's own, not the camera
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.READ_LOGS",
        "android.permission.BLUETOOTH_SCAN",
        "android.permission.ANSWER_PHONE_CALLS",
        "android.permission.RECEIVE_MMS",
        "android.permission.ACTIVITY_RECOGNITION",
        "android.permission.POST_NOTIFICATIONS",
    ]
    f = by_param(run(app(permissions=requested)))["sensitive_permissions"]
    assert "8 sensitive permission(s)" in f.title
    listed = [line.split(" — ")[0] for line in f.evidence.splitlines()]
    assert listed == requested[1:9]


def test_components_the_system_binds_to_are_named_not_listed_as_requested(run):
    report = run(
        app(
            permissions=["android.permission.BIND_ACCESSIBILITY_SERVICE"],
            components=[
                el(
                    "service",
                    name=".A11y",
                    exported=True,
                    permission="android.permission.BIND_ACCESSIBILITY_SERVICE",
                ),
                el(
                    "service",
                    name=".Notes",
                    exported=True,
                    permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
                ),
                el(
                    "receiver",
                    name=".Admin",
                    exported=True,
                    permission="android.permission.BIND_DEVICE_ADMIN",
                ),
                el("service", name=".Job", permission="android.permission.BIND_JOB_SERVICE"),
            ],
        )
    )
    found = by_param(report)
    assert "sensitive_permissions" not in found
    f = found["privileged_components"]
    assert f.severity == Severity.INFO and "3 component(s)" in f.title
    assert '<service android:name="com.example.app.A11y"> — an accessibility service' in f.evidence
    assert "a notification listener" in f.evidence and "a device administrator" in f.evidence
    assert "Job" not in f.evidence
    # Guarded by a signature permission: not reported as open to other apps.
    assert of_rule(report, "exported") == []
    assert rules.DEFAULT_BY_ID["privileged_components"].check == apk_checks.MANIFEST


# ── An approved review finding, from one build to the next ───────────────────

EMPTY_TRUST = "    public void checkServerTrusted(X509Certificate[] {a}, String {b}) {{}}"


def _proposed(file: str, line: int, code: str, title: str = "Certificate validation is overridden"):
    return {
        "title": title,
        "severity": "high",
        "confidence": "medium",
        "cwe": "CWE-295",
        "file": file,
        "line": line,
        "description": "",
        "evidence": f"{line - 1}: class {file[-6]} {{\n{line}: {code}\n{line + 1}: }}",
        "remediation": "",
    }


def test_a_review_finding_is_the_same_finding_after_the_obfuscator_renames_its_file():
    before = _proposed("a2/b.java", 3, EMPTY_TRUST.format(a="a", b="b"))
    after = _proposed("a2/c.java", 41, "  " + EMPTY_TRUST.format(a="x", b="y2"))
    assert apk_review.finding_key(before) == apk_review.finding_key(after)
    assert apk_review.finding_key(before).startswith("ai-review:CWE-295:")
    # Not the same finding: other code, or another weakness in the same code.
    other = _proposed(
        "a2/b.java", 3, "    public boolean verify(String a, SSLSession b) { return true; }"
    )
    assert apk_review.finding_key(other) != apk_review.finding_key(before)
    assert apk_review.finding_key({**before, "cwe": "CWE-297"}) != apk_review.finding_key(before)


def test_two_places_in_one_file_with_one_title_are_two_findings():
    title = "A SQL statement is built from text"
    one = _proposed(
        "com/acme/Db.java", 40, 'db.rawQuery("select * from users where id=" + id, null);', title
    )
    two = _proposed(
        "com/acme/Db.java", 90, 'db.execSQL("delete from orders where id=" + orderId);', title
    )
    assert apk_review.finding_key(one) != apk_review.finding_key(two)
    # One that could not be placed on a line has its title to go by.
    unplaced = {**one, "line": None}
    assert apk_review.finding_key(unplaced) == apk_review.finding_key({**two, "line": None})


def test_approving_the_review_of_the_next_build_refreshes_the_finding_it_filed(
    make_user, login, db, make_app
):
    lead = login(make_user(Role.LEAD))
    target = make_app()

    def reviewed(path: str, first_line: int, a: str, b_: str) -> ApkAnalysis:
        body = "\n".join(
            f"{first_line + n:>5}: {row}"
            for n, row in enumerate(
                [
                    "public class T implements X509TrustManager {",
                    f"    public void checkServerTrusted(X509Certificate[] {a}, String {b_}) {{",
                    "    }",
                    "}",
                ]
            )
        )
        row = ApkAnalysis(
            project_id=target.project_id,
            target_id=target.id,
            filename="a.apk",
            size=1,
            sha256="0" * 64,
            package="com.example.app",
            report={"components": [], "permissions": []},
            checks={},
            code_excerpts=[{"path": path, "tool": "jadx", "why": [], "text": body}],
            uploaded_by=db.scalar(select(ApkAnalysis.uploaded_by).limit(1)) or _someone(db),
        )
        db.add(row)
        db.commit()
        r = lead.post("/api/ai/proposals", json={"agent": "apk_review", "subject_id": str(row.id)})
        assert r.status_code == 201, r.text
        assert lead.post(f"/api/ai/proposals/{r.json()['id']}/approve").status_code == 200
        return row

    reviewed("a2/b.java", 1, "a", "b")
    reviewed("a2/c.java", 30, "c", "d")  # the next build: renamed, moved
    db.expire_all()
    (finding,) = db.scalars(select(Finding).where(Finding.target_id == target.id)).all()
    assert finding.times_seen == 2 and finding.endpoint == "apk://com.example.app/code"
    # Where it is now heads the evidence; what it is did not change.
    assert finding.evidence.startswith("a2/c.java:31\n")
    assert "a2/b.java" not in finding.evidence + finding.description


def _someone(db):
    from app.models import User

    return db.scalar(select(User.id).limit(1))


# ── MobSF beside the built-in checks ─────────────────────────────────────────


def test_what_mobsf_and_a_built_in_rule_both_report_is_one_finding():
    from tests.test_apk_deep import REPORT

    alone = mobsf.parse_report(REPORT, "com.example.app")
    assert len(alone.findings) == 8 and alone.corroborated == {}
    reported = {"debuggable", "exported", "cleartext_allowed", "weak_cipher"}
    result = mobsf.parse_report(REPORT, "com.example.app", reported)
    keys = {f.param for f in result.findings}
    assert len(result.findings) == 5
    assert (
        not {
            "mobsf:manifest:app_is_debuggable",
            "mobsf:manifest:explicitly_exported",
        }
        & keys
    )
    assert not any(k.startswith("mobsf:network:base-config") for k in keys)
    assert sorted(result.corroborated) == ["cleartext_allowed", "debuggable", "exported"]
    assert result.corroborated["exported"] == [
        "Activity com.example.app.A",
        "Activity com.example.app.B",
    ]
    assert result.summary["corroborated"] == ["cleartext_allowed", "debuggable", "exported"]
    # What only MobSF reports is filed as before.
    assert "mobsf:code:android_insecure_random" in keys


def test_the_built_in_finding_says_that_mobsf_reports_it_too(
    make_user, login, make_app, db, tmp_path, monkeypatch
):
    from tests.test_apk_deep import REPORT

    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path / "offline"))
    monkeypatch.setattr(get_settings(), "mobsf_url", "http://mobsf.test:8000")
    monkeypatch.setattr(pipeline, "dispatch", lambda sm, owner: [])
    monkeypatch.setattr(
        mobsf, "run", lambda p, f, pkg, reported=(): mobsf.parse_report(REPORT, pkg, reported)
    )
    tester = login(make_user(Role.TESTER))
    target = make_app()
    data = app(
        application={"debuggable": True},
        components=[
            b.launcher_activity(),
            el("activity", name=".A", exported=True),
            el("activity", name=".Other", exported=True),
        ],
    )
    body = _upload(tester, target, data).json()
    row = db.get(ApkAnalysis, body["id"])
    row.job_status, row.job_owner = "running", "api"
    db.commit()
    from app.db import get_sessionmaker

    pipeline.run_job(get_sessionmaker(), row.id, "api")
    db.expire_all()
    found = {f.param: f for f in db.scalars(select(Finding).where(Finding.target_id == target.id))}
    assert "mobsf:manifest:app_is_debuggable" not in found
    assert "mobsf:manifest:explicitly_exported" not in found
    agrees = "Also reported by MobSF."
    assert found["debuggable"].evidence.endswith(agrees)
    assert found["exported:activity:com.example.app.A"].evidence.endswith(agrees)
    # MobSF named A and B: it said nothing about this one.
    assert agrees not in found["exported:activity:com.example.app.Other"].evidence
    notes = db.get(ApkAnalysis, row.id).checks["apk_mobsf"]["notes"]
    assert notes[-1].endswith("is not filed twice: debuggable, exported")


def test_a_scan_mobsf_already_held_is_not_deleted_by_this_run(tmp_path, monkeypatch):
    from tests.test_apk_deep import KEY, FakeMobsf

    s = get_settings()
    monkeypatch.setattr(s, "mobsf_url", "http://mobsf.test:8000")
    monkeypatch.setattr(s, "mobsf_api_key", KEY)
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK\x03\x04")

    shared = FakeMobsf()
    shared.scanned.add("0" * 32)  # someone else scanned this very file there
    result = mobsf.run(str(apk), "a.apk", "com.example.app", transport=httpx.MockTransport(shared))
    assert shared.deleted == [] and "deleted_from_mobsf" not in result.summary
    assert "already held a scan of this file" in result.summary["left_in_mobsf"]
    assert len(result.findings) == 8

    # MobSF does not say either way: nothing is deleted on a guess.
    class Unsure(FakeMobsf):
        def __call__(self, request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/v1/report_json" and not self.scanned:
                self.calls.append("POST /api/v1/report_json")
                return httpx.Response(500, json={"error": "busy"})
            return super().__call__(request)

    unsure = Unsure()
    result = mobsf.run(str(apk), "a.apk", "com.example.app", transport=httpx.MockTransport(unsure))
    assert unsure.deleted == [] and "did not say" in result.summary["left_in_mobsf"]

    # Its own scan is removed, as before.
    own = FakeMobsf()
    result = mobsf.run(str(apk), "a.apk", "com.example.app", transport=httpx.MockTransport(own))
    assert own.deleted == ["0" * 32] and result.summary["deleted_from_mobsf"] is True


# ── Memory ───────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("utf8", [True, False])
def test_a_string_pool_is_handed_out_in_pieces_that_cut_no_string_in_two(utf8):
    strings = [f"value-{n}-" + "é☃" * (n % 7) for n in range(400)] + [AWS_1, BACKEND]
    pool = axml.StringPool(b.string_pool(strings, utf8), 0)
    windows = list(pool.text_windows(window=256))
    assert len(windows) > 10 and max(map(len, windows)) < 2048
    text = b"".join(windows).decode("utf-8", "replace")
    assert all(s in text for s in strings)
    # Each string is whole in one piece: found by a scan of the pieces.
    assert sum(AWS_1.encode() in w for w in windows) == 1
    assert sum(BACKEND.encode() in w for w in windows) == 1
    # One string longer than a piece is cut, and overlaps into the next.
    long = axml.StringPool(b.string_pool(["x" * 5000 + AWS_1 + "y" * 5000], utf8), 0)
    assert any(AWS_1.encode() in w for w in long.text_windows(window=1024))


@pytest.mark.parametrize("utf8", [True, False])
def test_a_credential_in_a_large_resource_table_is_found(run, utf8, monkeypatch):
    monkeypatch.setattr(axml, "TEXT_WINDOW", 512)
    res = b.Resources()
    for n in range(300):
        res.add("string", f"s{n}", f"filler text number {n}")
    res.add("string", "aws", AWS_1)
    res.add("string", "base", BACKEND)
    report = run(b.apk(b.manifest(), resources=res.build(utf8=utf8)))
    (f,) = of_rule(report, "secret:aws_access_key")
    assert "in resources.arsc" in f.evidence and report.metadata["hosts"] == ["api.backend-corp.io"]


def test_the_limit_on_the_resource_table_is_one_that_can_apply():
    limits = Limits()
    assert limits.max_resources_bytes <= limits.max_entry_bytes


# ── A decompiler does not outlive its executor ───────────────────────────────


def _alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def test_stopping_the_executor_ends_the_decompiler_it_started(tmp_path):
    pidfile = tmp_path / "pid"
    tool = tmp_path / "jadx"
    tool.write_text(f"#!/bin/sh\necho $$ > {pidfile}\nexec sleep 300\n")
    tool.chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    ended: list = []

    def job() -> None:
        ended.append(decompile._run([str(tool)], timeout=300, home=str(home), heap_mb=64))

    thread = threading.Thread(target=job, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not pidfile.exists() or not pidfile.read_text().strip():
            assert time.monotonic() < deadline, "the stand-in decompiler did not start"
            time.sleep(0.05)
        pid = int(pidfile.read_text())
        assert _alive(pid)
        assert pipeline.shutdown(timeout=1.0) is True  # no job thread of the pipeline's own
        thread.join(10)
        assert not thread.is_alive() and not _alive(pid)
        assert ended and ended[0][0] == -9
        # And nothing more is started while it is stopping.
        assert pipeline.dispatch(None, "api") == []
        with pytest.raises(decompile.DecompileError, match="shutting down"):
            decompile._run([str(tool)], timeout=5, home=str(home), heap_mb=64)
    finally:
        decompile.resume()
        if pidfile.exists() and pidfile.read_text().strip():
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(pidfile.read_text()), 9)


def test_a_job_cut_short_by_a_shutdown_is_left_to_be_started_again(
    make_user, login, make_app, db, tmp_path, monkeypatch
):
    from app.db import get_sessionmaker

    settings = get_settings()
    monkeypatch.setattr(settings, "offline_data_dir", str(tmp_path / "offline"))
    slow = tmp_path / "jadx"
    slow.write_text("#!/bin/sh\nexec sleep 300\n")
    slow.chmod(0o755)
    monkeypatch.setattr(settings, "jadx_path", str(slow))
    monkeypatch.setattr(pipeline, "dispatch", lambda sm, owner: [])
    tester = login(make_user(Role.TESTER))
    body = _upload(tester, make_app(), app()).json()
    assert body["stages"]["decompile"]["status"] == "queued"
    row = db.get(ApkAnalysis, body["id"])
    row.job_status, row.job_owner, row.job_attempts = "running", "api", 1
    db.commit()
    kept = tmp_path / "offline" / "apk-jobs" / f"{row.id}.apk"
    assert kept.exists()

    thread = threading.Thread(
        target=pipeline.run_job, args=(get_sessionmaker(), row.id, "api"), daemon=True
    )
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not decompile._RUNNING:
            assert time.monotonic() < deadline, "the stand-in decompiler did not start"
            time.sleep(0.05)
        decompile.stop()
        thread.join(15)
        assert not thread.is_alive()
    finally:
        decompile.resume()
    db.expire_all()
    row = db.get(ApkAnalysis, row.id)
    # Not failed and not done: claimed, its stage running, its file kept.
    assert row.job_status == "running" and row.stages["decompile"]["status"] == "running"
    assert kept.exists()
    assert pipeline.recover(db, "api") == 1
    assert row.job_status == "queued" and row.stages["decompile"]["status"] == "queued"


# ── Smaller ──────────────────────────────────────────────────────────────────


def test_tens_of_thousands_of_schemes_are_read_in_time(run):
    datas = [el("data", scheme=f"s{n:x}") for n in range(40_000)] + [el("data", scheme="s0")]
    activity = el(
        "activity",
        el("intent-filter", el("action", name="android.intent.action.VIEW"), *datas),
        name=".A",
        exported=True,
    )
    root = axml.parse(b.axml(b.manifest(components=[activity])), manifest=True)
    started = time.monotonic()
    model = manifest_model.read(root)
    # A list was searched for every scheme: 38,000 of them took 4.8 seconds.
    assert time.monotonic() - started < 2.0
    assert model.components[0].schemes == [f"s{n:x}" for n in range(20)]


def test_allow_backup_that_could_not_be_read_is_not_called_absent(run):
    report = run(app(application={"allowBackup": b.Ref(0x7F050001)}))
    assert "allow_backup" not in params(report)
    check = report.checks[apk_checks.MANIFEST]
    assert check["complete"] is False
    assert "android:allowBackup points at a resource that could not be read" in check["detail"]
    # Absent is still absent, and says so.
    absent = el(
        "manifest",
        el("uses-sdk", minSdkVersion=26, targetSdkVersion=30),
        el("application", label="x"),
        package="com.example.app",
    )
    f = by_param(run(b.apk(absent)))["allow_backup"]
    assert "has no android:allowBackup attribute (default: true)" in f.evidence


def test_a_manifest_that_cannot_be_read_says_so_once(run):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        z.writestr("AndroidManifest.xml", b.axml(b.manifest()))
    data = bytearray(buf.getvalue())
    for magic, at in ((b"PK\x03\x04", 8), (b"PK\x01\x02", 10)):
        struct.pack_into("<H", data, data.find(magic) + at, 0x1234)  # no such compression
    with pytest.raises(ApkError) as refused:
        run(bytes(data))
    assert str(refused.value) == "AndroidManifest.xml could not be read (NotImplementedError)"
