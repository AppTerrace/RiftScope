"""The deep analysis of an APK: MobSF, decompiling, the AI review of the code,
the endpoints the app names — and the job that runs them after the upload."""

from __future__ import annotations

import json
import os
import stat
import textwrap
import uuid

import httpx
import pytest
from sqlalchemy import select

from app.ai.agents.apk_review import ApkReviewAgent
from app.apk import decompile, mobsf, pipeline
from app.apk.endpoints import EndpointSet, clean_path, openapi_document
from app.config import get_settings
from app.db import get_sessionmaker
from app.enums import Confidence, ProjectStatus, ScanEngine, Severity
from app.models import AiProposal, ApkAnalysis, AuditLog, CatalogFunction, Finding
from app.rbac import Role
from tests import apk_builder as b
from tests.test_apk_api import _file

KEY = "test-mobsf-key"


# ── Endpoints ────────────────────────────────────────────────────────────────


def test_paths_are_cleaned_and_static_files_and_noise_are_left_out() -> None:
    assert clean_path('users/{id}?expand=a&page=2");') == ("/users/{id}", ["expand", "page"])
    assert clean_path("/channel/{channelId") == ("/channel/{channelId}", [])
    assert clean_path("/img/logo.png") is None  # a file, not a function
    assert clean_path("/a b") is None

    found = EndpointSet(own_hosts=["api.example.com"])
    assert found.add_url("https://api.example.com/v1/users?limit=5", "Api.java", "get")
    assert found.add_url("https://api.example.com/v1/users", "classes.dex", "POST")
    assert found.add_url("https://cdn.vendor.io:8443/v2/config", "X.java")
    assert not found.add_url("http://schemas.android.com/apk/res/android")
    assert not found.add_url("ftp://files.vendor.io/x")
    assert not found.add_url("https://www.example.com/docs")  # not ours, and not a backend
    assert found.add_relative("users/{id}/orders", "GET", "Api.java")
    assert not found.add_relative("/", "GET")

    out = found.as_dict({"api.example.com": "T1"})
    assert [h["host"] for h in out["hosts"]] == ["api.example.com", "cdn.vendor.io:8443"]
    ours, theirs = out["hosts"]
    assert ours["target_id"] == "T1" and theirs["target_id"] is None
    assert ours["paths"] == [
        {
            "path": "/v1/users",
            "methods": ["GET", "POST"],
            "params": ["limit"],
            "sources": ["Api.java", "classes.dex"],
        }
    ]
    assert out["relative"][0]["path"] == "/users/{id}/orders" and out["path_count"] == 3

    # What a stage stored is taken in again by the next one, unchanged.
    again = EndpointSet(own_hosts=["api.example.com"])
    again.merge_dict(out)
    assert again.as_dict({"api.example.com": "T1"}) == out


def test_an_app_cannot_fill_the_endpoint_list() -> None:
    from app.apk import endpoints

    found = EndpointSet()
    for n in range(endpoints.MAX_PATHS_PER_HOST + 25):
        found.add_url(f"https://api.vendor.io/v1/item{n}")
    out = found.as_dict()
    assert len(out["hosts"][0]["paths"]) == endpoints.MAX_PATHS_PER_HOST
    assert out["dropped"] == 25


def test_endpoints_become_an_openapi_document_the_catalog_reads() -> None:
    from app.specs.parsers import detect_and_parse

    doc = openapi_document(
        "Shop",
        "2.3.0",
        [
            {"path": "/v1/users", "methods": ["GET", "POST"], "params": ["limit"], "sources": []},
            {"path": "/v1/orders/{id}", "methods": [], "params": [], "sources": ["Api.java"]},
            {"path": "relative-without-slash", "methods": ["GET"]},
        ],
        server="https://api.example.test",
    )
    _fmt, functions = detect_and_parse("shop.openapi.json", "application/json", doc)
    assert sorted((f.method, f.path) for f in functions) == [
        ("GET", "/v1/orders/{id}"),  # no method named by the app: GET
        ("GET", "/v1/users"),
        ("POST", "/v1/users"),
    ]
    assert json.loads(doc)["servers"] == [{"url": "https://api.example.test"}]


# ── MobSF ────────────────────────────────────────────────────────────────────

# The shape of a MobSF 4.6 report, as a real one came back.
REPORT = {
    "version": "v4.6.4",
    "package_name": "com.example.app",
    "manifest_analysis": {
        "manifest_findings": [
            {
                "rule": "explicitly_exported",
                "title": "<strong>Activity</strong> (com.example.app.A) is not Protected.",
                "severity": "warning",
                "description": "An Activity is found to be shared with other apps.",
                "name": "Activity com.example.app.A is not Protected.",
                "component": ["Activity", "com.example.app.A"],
            },
            {
                "rule": "explicitly_exported",
                "title": "<strong>Activity</strong> (com.example.app.B) is not Protected.",
                "severity": "warning",
                "description": "An Activity is found to be shared with other apps.",
                "name": "Activity com.example.app.B is not Protected.",
                "component": ["Activity", "com.example.app.B"],
            },
            {
                "rule": "app_is_debuggable",
                "title": "Debug Enabled For App [android:debuggable=true]",
                "severity": "high",
                "description": "Debugging was enabled on the app.",
                "name": "Debug Enabled For App",
                "component": [],
            },
            {"rule": "fine", "title": "Fine", "severity": "secure", "description": ""},
        ],
        "manifest_summary": {"high": 1, "warning": 2, "info": 0, "suppressed": 0},
    },
    "code_analysis": {
        "findings": {
            "android_insecure_random": {
                "files": {"com/example/app/Token.java": "12,40", "okio/Buffer.java": "7"},
                "metadata": {
                    "cvss": 7.5,
                    "cwe": "CWE-330: Use of Insufficiently Random Values",
                    "owasp-mobile": "M5: Insufficient Cryptography",
                    "masvs": "MSTG-CRYPTO-6",
                    "ref": "https://github.com/MobSF/owasp-mstg/",
                    "description": "The App uses an insecure Random Number Generator.",
                    "severity": "warning",
                },
            },
            "android_good": {
                "files": {"a/B.java": "1"},
                "metadata": {"description": "Uses SSL pinning", "severity": "good"},
            },
        },
        "summary": {"high": 0, "warning": 1},
    },
    "certificate_analysis": {
        "certificate_info": "Binary is signed",
        "certificate_findings": [
            ["info", "Application is signed with a code signing certificate", "Signed Application"],
            ["high", "Signed with a debug certificate.", "Application signed with debug cert"],
        ],
        "certificate_summary": {"high": 1, "warning": 0, "info": 1},
    },
    "network_security": {
        "network_findings": [
            {
                "scope": ["*"],
                "description": "Base config is insecurely configured to permit clear text "
                "traffic to all domains.",
                "severity": "high",
            },
            {"scope": ["*"], "description": "Certificate pinning is on.", "severity": "secure"},
        ],
        "network_summary": {},
    },
    "binary_analysis": [
        {
            "name": "lib/arm64-v8a/libnative.so",
            "nx": {"is_nx": True, "severity": "info", "description": "NX is set."},
            "stack_canary": {
                "has_canary": False,
                "severity": "high",
                "description": "This binary does not have a stack canary value.",
            },
        },
        {
            "name": "lib/arm64-v8a/libother.so",
            "stack_canary": {
                "has_canary": False,
                "severity": "high",
                "description": "This binary does not have a stack canary value.",
            },
        },
    ],
    "firebase_urls": [
        {"title": "Firebase DB is open", "severity": "high", "description": "Anyone can read it."}
    ],
    "secrets": ['"api_key" : "AIzaSyDyT5W0Jh49F30Pqqtyfdf7pDLFKLJoAnw"', "08b926448d86528e"],
    "urls": [
        {"urls": ["https://api.example.test/v1/login", "http://www.w3.org/x"], "path": "a/Api.java"}
    ],
    "trackers": {"detected_trackers": 2, "total_trackers": 432, "trackers": []},
    "appsec": {"high": [{}, {}], "warning": [{}], "info": [], "secure": [{}], "security_score": 39},
}


def test_a_mobsf_report_becomes_findings_grouped_and_without_what_is_not_a_weakness() -> None:
    result = mobsf.parse_report(REPORT, "com.example.app")
    by_key = {f.param: f for f in result.findings}
    assert result.unread == []
    assert sorted(by_key) == [
        "mobsf:binary:stack_canary",
        "mobsf:certificate:application-signed-with-debug-cert",
        "mobsf:code:android_insecure_random",
        "mobsf:firebase:firebase-db-is-open",
        "mobsf:manifest:app_is_debuggable",
        "mobsf:manifest:explicitly_exported",
        "mobsf:network:base-config-is-insecurely-configured-to-permit-clear-text-traffic-to-all-domains",
        "mobsf:secrets:possible-hardcoded-secrets",
    ]
    # Forty exported activities are one thing to fix: one finding, naming them.
    exported = by_key["mobsf:manifest:explicitly_exported"]
    assert exported.title == "Activity is not Protected. (2 components)"
    assert "com.example.app.A" in exported.evidence and "<strong>" not in exported.title
    assert exported.severity == Severity.MEDIUM  # MobSF's "warning"
    code = by_key["mobsf:code:android_insecure_random"]
    assert (code.cwe, code.test_class) == ("CWE-330", "apk_mobsf")
    assert "com/example/app/Token.java: line 12,40" in code.evidence
    assert code.references == ["https://github.com/MobSF/owasp-mstg/"]
    assert code.endpoint == "apk://com.example.app/classes.dex"
    canary = by_key["mobsf:binary:stack_canary"]
    assert "(2)" in canary.title and "libother.so" in canary.evidence
    # A possible secret is named and measured, never quoted.
    secret = by_key["mobsf:secrets:possible-hardcoded-secrets"]
    assert "AIzaSyDyT5W0Jh49F30Pqqtyfdf7pDLFKLJoAnw" not in secret.evidence
    assert "api_key: AIza…nw (39 chars)" in secret.evidence
    assert result.urls == [
        ("https://api.example.test/v1/login", "a/Api.java"),
        ("http://www.w3.org/x", "a/Api.java"),
    ]
    assert result.summary["security_score"] == 39 and result.summary["trackers"] == 2
    assert result.summary["by_level"] == {"high": 2, "warning": 1, "info": 0, "secure": 1}


def test_what_mobsf_found_wrong_with_a_library_is_said_the_right_way_round() -> None:
    # Not every check is a protection that is missing: a library "without rpath"
    # is the good case.
    libs = [
        {
            "name": f"lib/arm64-v8a/lib{n}.so",
            "rpath": {"rpath": "/build/out", "severity": "high", "description": "Has RPATH."},
            "symbol": {"is_stripped": False, "severity": "warning", "description": "Symbols."},
            "pie": {"is_pie": "no", "severity": "high", "description": "No PIE."},
            "made_up": {"severity": "warning", "description": "Something new."},
        }
        for n in ("a", "b")
    ]
    result = mobsf.parse_report({"binary_analysis": libs}, "com.example.app")
    titles = {f.param: f.title for f in result.findings}
    assert titles == {
        "mobsf:binary:rpath": "Native libraries with a run-time search path (RPATH) (2)",
        "mobsf:binary:symbol": "Native libraries with their symbols not stripped (2)",
        "mobsf:binary:pie": "Native libraries not built as position-independent code (PIE) (2)",
        "mobsf:binary:made_up": "Native libraries flagged by MobSF's made up check (2)",
    }


def test_the_domains_of_every_domain_config_are_kept_with_the_one_finding() -> None:
    said = "Domain config is insecurely configured to permit clear text traffic to these domains."
    findings = [
        {"scope": ["legacy.example.test"], "description": said, "severity": "high"},
        {
            "scope": ["cdn.example.test", "img.example.test"],
            "description": said,
            "severity": "high",
        },
    ]
    result = mobsf.parse_report(
        {"network_security": {"network_findings": findings}}, "com.example.app"
    )
    assert len(result.findings) == 1
    evidence = result.findings[0].evidence
    assert evidence == "Applies to: legacy.example.test, cdn.example.test, img.example.test"


@pytest.mark.parametrize(
    "report",
    [
        {},
        {"manifest_analysis": [], "code_analysis": "x", "urls": {"a": 1}, "secrets": [1, None]},
        {"manifest_analysis": {"manifest_findings": "no"}, "binary_analysis": [1, "x", {}]},
        {"code_analysis": {"findings": {"r": "x", "s": {"metadata": 5, "files": []}}}},
        {"certificate_analysis": {"certificate_findings": [["high"], 5, None]}},
    ],
)
def test_a_report_of_another_shape_is_read_without_raising(report) -> None:
    result = mobsf.parse_report(report, "com.example.app")
    assert result.findings == []


class FakeMobsf:
    """MobSF's REST API, as far as an analysis uses it."""

    def __init__(self, *, queued: int = 0, key: str = KEY, report: dict | None = None) -> None:
        self.calls: list[str] = []
        self.uploaded: dict[str, bytes] = {}
        self.deleted: list[str] = []
        self.queued = queued  # report_json answers "not yet" this many times
        self.key = key
        self.report = REPORT if report is None else report
        # Hashes MobSF holds a report for: none, until it is asked to scan.
        self.scanned: set[str] = set()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append(f"{request.method} {path}")
        if request.headers.get("x-mobsf-api-key") != self.key:
            return httpx.Response(401, json={"error": "You are unauthorized to make this request."})
        if path == "/api/v1/scans":
            return httpx.Response(200, json={"content": [], "count": 0, "num_pages": 1})
        if path == "/api/v1/upload":
            body = request.read()
            assert b'filename="' in body and b".apk" in body
            self.uploaded["0" * 32] = body
            return httpx.Response(
                200,
                json={
                    "analyzer": "static_analyzer",
                    "status": "success",
                    "hash": "0" * 32,
                    "scan_type": "apk",
                    "file_name": "x.apk",
                },
            )
        form = dict(pair.split("=") for pair in request.read().decode().split("&"))
        if path == "/api/v1/scan":
            self.scanned.add(form["hash"])
            if self.queued:
                return httpx.Response(200, json={"task_id": "t1", "message": "Scan queued"})
            return httpx.Response(200, json=self.report)
        if path == "/api/v1/report_json":
            if form["hash"] not in self.scanned:
                return httpx.Response(404, json={"report": "Report not Found"})
            if self.queued > 0:
                self.queued -= 1
                return httpx.Response(404, json={"report": "Report not Found"})
            return httpx.Response(200, json=self.report)
        if path == "/api/v1/delete_scan":
            self.deleted.append(form["hash"])
            return httpx.Response(200, json={"deleted": "yes"})
        return httpx.Response(404, json={"error": "no such route"})


@pytest.fixture
def mobsf_settings(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "mobsf_url", "http://mobsf.test:8000")
    monkeypatch.setattr(s, "mobsf_api_key", KEY)
    return s


def test_the_apk_is_uploaded_scanned_read_and_removed_from_mobsf(tmp_path, mobsf_settings) -> None:
    apk = tmp_path / "upload.bin"
    apk.write_bytes(b"PK\x03\x04 the app")
    fake = FakeMobsf()
    result = mobsf.run(
        str(apk), "shop release.apk", "com.example.app", transport=httpx.MockTransport(fake)
    )
    assert fake.calls == [
        "POST /api/v1/upload",
        "POST /api/v1/report_json",  # was it there before? No: the scan is this run's
        "POST /api/v1/scan",
        "POST /api/v1/delete_scan",
    ]
    # The file went as an APK by name, whatever it is called on disk here.
    assert b'filename="shop_release.apk"' in fake.uploaded["0" * 32]
    assert b"PK\x03\x04 the app" in fake.uploaded["0" * 32]
    assert fake.deleted == ["0" * 32] and result.summary["deleted_from_mobsf"] is True
    assert len(result.findings) == 8


def test_a_queued_scan_is_waited_for_and_kept_when_asked(
    tmp_path, mobsf_settings, monkeypatch
) -> None:
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK\x03\x04")
    monkeypatch.setattr(mobsf_settings, "mobsf_keep_scans", True)
    monkeypatch.setattr(mobsf, "POLL_SECONDS", 0.0)
    fake = FakeMobsf(queued=2)
    result = mobsf.run(str(apk), "a.apk", "com.example.app", transport=httpx.MockTransport(fake))
    assert fake.calls.count("POST /api/v1/report_json") == 3  # not yet, not yet, there
    assert fake.calls[1] == "POST /api/v1/scan"  # kept anyway: nothing is asked first
    assert fake.deleted == [] and "deleted_from_mobsf" not in result.summary
    assert len(result.findings) == 8


def test_mobsf_that_refuses_or_is_not_there_says_so(tmp_path, mobsf_settings, monkeypatch) -> None:
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK\x03\x04")
    with pytest.raises(mobsf.MobsfError, match="refused the API key"):
        mobsf.run(str(apk), "a.apk", "p", transport=httpx.MockTransport(FakeMobsf(key="other")))

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    with pytest.raises(mobsf.MobsfError, match="could not be reached"):
        mobsf.run(str(apk), "a.apk", "p", transport=httpx.MockTransport(down))

    def broken(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/upload":
            return httpx.Response(200, json={"hash": "0" * 32})
        return httpx.Response(500, json={"error": "The file is not uploaded/available"})

    with pytest.raises(mobsf.MobsfError, match="500 to the scan: The file is not uploaded"):
        mobsf.run(str(apk), "a.apk", "p", transport=httpx.MockTransport(broken))

    monkeypatch.setattr(mobsf_settings, "mobsf_url", "")
    with pytest.raises(mobsf.MobsfError, match="not configured"):
        mobsf.run(str(apk), "a.apk", "p")
    monkeypatch.setattr(mobsf_settings, "mobsf_url", "mobsf:8000")
    with pytest.raises(mobsf.MobsfError, match="http://"):
        mobsf.run(str(apk), "a.apk", "p")


# ── Decompiling ──────────────────────────────────────────────────────────────

LOGIN_JAVA = textwrap.dedent(
    """\
    package com.example.app.net;

    import javax.net.ssl.X509TrustManager;
    import android.webkit.WebView;

    public class Login {
        static final String KEY = "sk_live_4eC39HqLyjWDarjtT1zdp7dc";

        public void open(WebView view) {
            view.addJavascriptInterface(this, "bridge");
            view.loadUrl("http://api.example.test/v1/login?next=home");
        }

        class Trust implements X509TrustManager {
            public void checkServerTrusted(X509Certificate[] chain, String type) {}
        }
    }
    """
)
API_JAVA = textwrap.dedent(
    """\
    package com.example.app.net;

    public interface Api {
        @GET("v1/users/{id}")
        Call<User> user(@Path("id") String id);

        @POST(value = "v1/orders")
        Call<Order> order(@Body Order order);

        @HTTP(method = "DELETE", path = "v1/orders/{id}", hasBody = true)
        Call<Void> cancel(@Path("id") String id);
    }
    """
)


def _script(path, body: str) -> str:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


@pytest.fixture
def fake_tools(tmp_path, monkeypatch):
    """jadx and apktool as scripts that write what the real ones would."""
    src = tmp_path / "decompiled"
    (src / "com/example/app/net").mkdir(parents=True)
    (src / "com/example/app/net/Login.java").write_text(LOGIN_JAVA)
    (src / "com/example/app/net/Api.java").write_text(API_JAVA)
    (src / "com/example/app").joinpath("R.java").write_text("class R { int password = 1; }")
    (src / "okhttp3").mkdir()
    (src / "okhttp3/OkHttpClient.java").write_text(
        'class X { String u = "https://lib.vendor.io/x"; }'
    )
    jadx = _script(
        tmp_path / "jadx",
        # -d <out> is the second-last pair of arguments; the APK is last.
        'while [ "$1" != "-d" ]; do shift; done\n'
        f'mkdir -p "$2/sources" && cp -r {src}/. "$2/sources/"\nexit 1\n',  # "some classes failed"
    )
    apktool = _script(
        tmp_path / "apktool",
        'while [ "$1" != "-o" ]; do shift; done\n'
        'mkdir -p "$2/res/xml" && echo "<manifest/>" > "$2/AndroidManifest.xml"\n'
        'echo "<network-security-config/>" > "$2/res/xml/network_security_config.xml"\n'
        'echo "<x/>" > "$2/res/xml/strings.xml"\n',
    )
    s = get_settings()
    monkeypatch.setattr(s, "jadx_path", jadx)
    monkeypatch.setattr(s, "apktool_path", apktool)
    return s


def test_the_apps_own_code_is_chosen_numbered_and_masked(tmp_path, fake_tools) -> None:
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK")
    with decompile.decompile(str(apk)) as dec:
        root = dec.root
        assert dec.sources and dec.resources and dec.notes == []
        out = decompile.review(
            dec,
            package="com.example.app",
            components=["com.example.app.net.Login"],
            exported=["com.example.app.net.Login"],
        )
    assert not os.path.exists(root)  # what the decompilers wrote is not kept
    assert out.stats["files"] == 4 and out.stats["own_files"] == 3
    by_path = {e["path"]: e for e in out.excerpts}
    # The library and the generated R class are not review material.
    assert sorted(by_path) == [
        "AndroidManifest.xml",
        "com/example/app/net/Login.java",
        "res/xml/network_security_config.xml",
    ]
    login = by_path["com/example/app/net/Login.java"]
    assert login["why"][0] == "exported component" and "TLS trust decision" in login["why"]
    assert '   10:         view.addJavascriptInterface(this, "bridge");' in login["text"]
    assert "sk_live_4eC39HqLyjWDarjtT1zdp7dc" not in login["text"]
    assert out.stats["secrets_masked"] >= 1

    found = out.endpoints.as_dict()
    assert [(p["path"], p["methods"]) for p in found["relative"]] == [
        ("/v1/orders", ["POST"]),
        ("/v1/orders/{id}", ["DELETE"]),
        ("/v1/users/{id}", ["GET"]),
    ]
    assert [h["host"] for h in found["hosts"]] == ["api.example.test"]  # not the library's
    assert found["hosts"][0]["paths"][0]["params"] == ["next"]


def test_a_decompiler_that_is_missing_or_too_slow_is_reported(
    tmp_path, fake_tools, monkeypatch
) -> None:
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK")
    slow = _script(tmp_path / "slow", "sleep 30\n")
    monkeypatch.setattr(fake_tools, "jadx_path", slow)
    with decompile.decompile(str(apk), seconds=12.5) as dec:  # jadx gets 10 s of it
        assert dec.sources is None and "time limit" in dec.notes[0]
    monkeypatch.setattr(fake_tools, "jadx_path", "no-such-jadx")
    assert not decompile.available()
    with (
        pytest.raises(decompile.DecompileError, match="not installed"),
        decompile.decompile(str(apk)),
    ):
        pass


def test_the_decompilers_get_a_home_inside_the_private_directory(
    tmp_path, fake_tools, monkeypatch
) -> None:
    """A JVM's home is the account's passwd entry, not $HOME, and both tools
    keep files under it (jadx stops when it cannot): each is told where."""
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK")
    seen = tmp_path / "seen"
    record = (
        f'name=$(basename "$0"); env > "{seen}.$name"\n'
        # What the real ones do first: jadx its configuration and cache,
        # apktool its framework store. None of these is made for them here.
        'for d in "$JADX_CONFIG_DIR" "$JADX_CACHE_DIR" "$JADX_TMP_DIR" "$XDG_DATA_HOME"; do\n'
        '  [ -d "$d" ] && [ -w "$d" ] || exit 3\ndone\n'
    )
    for name in ("jadx", "apktool"):
        path = tmp_path / name
        path.write_text(path.read_text().replace("#!/bin/sh\n", "#!/bin/sh\n" + record, 1))
    with decompile.decompile(str(apk)) as dec:
        root = dec.root
        assert dec.sources and dec.resources and dec.notes == []
    for name in ("jadx", "apktool"):
        env = dict(
            line.split("=", 1) for line in (tmp_path / f"seen.{name}").read_text().splitlines()
        )
        assert env["HOME"] == root
        for var in ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "JADX_CONFIG_DIR",
                    "JADX_CACHE_DIR", "JADX_TMP_DIR", "TMPDIR"):  # fmt: skip
            assert env[var].startswith(root + os.sep), var
        assert f"-Duser.home={root} " in env["_JAVA_OPTIONS"]
        assert f"-Djava.io.tmpdir={root}{os.sep}tmp" in env["_JAVA_OPTIONS"]
        assert "-Xmx" in env["_JAVA_OPTIONS"] and "-Xmx" in env["JAVA_OPTS"]
    # _JAVA_OPTIONS cannot quote: a path with a space is left to the variables.
    spaced = tmp_path / "with space"
    dirs, options = decompile._jvm_home(str(spaced))
    assert options == "" and os.path.isdir(dirs["JADX_CONFIG_DIR"])


JADX_TRACE = """\
Picked up _JAVA_OPTIONS: -Xmx2048m
ERROR - Process error:
jadx.core.utils.exceptions.JadxRuntimeException: Failed to init common directories
\tat jadx.commons.app.JadxCommonFiles$DirsLoader.init(JadxCommonFiles.java:45)
\tat jadx.cli.JadxCLI.main(JadxCLI.java:29)
Caused by: java.nio.file.AccessDeniedException: /home/riftscope
\tat java.base/sun.nio.fs.UnixException.translateToIOException(UnixException.java:90)
\t... 12 common frames omitted
"""
APKTOOL_TRACE = """\
Picked up _JAVA_OPTIONS: -Xmx2048m
I: Using Apktool 2.11.1 on a.apk with 4 threads
Exception in thread "main" brut.androlib.exceptions.AndrolibException: Could not create framework directory: /home/riftscope/.local/share/apktool/framework
\tat brut.androlib.res.Framework.getDirectory(SourceFile:66)
\tat brut.apktool.Main.cmdDecode(SourceFile:381)
\tat brut.apktool.Main.main(SourceFile:244)
"""  # noqa: E501


def test_a_decompiler_that_stops_says_why_not_where(tmp_path, fake_tools, monkeypatch) -> None:
    """Both end on a Java stack trace; its last line is a frame, not the reason."""
    assert decompile._reason(JADX_TRACE) == "java.nio.file.AccessDeniedException: /home/riftscope"
    assert decompile._reason(APKTOOL_TRACE).startswith(
        'Exception in thread "main" brut.androlib.exceptions.AndrolibException: '
        "Could not create framework directory: /home/riftscope/"
    )
    assert decompile._reason("") == decompile._reason(" \n") == "no output"
    assert decompile._reason("Incorrect arguments: x\n") == "Incorrect arguments: x"
    # A trace cut off above its first line still gives something.
    assert decompile._reason("\tat a.B.c(D.java:1)\n\t... 3 more\n") == "... 3 more"

    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK")
    for name, trace in (("jadx", JADX_TRACE), ("apktool", APKTOOL_TRACE)):
        (tmp_path / f"{name}.out").write_text(trace)
        failing = _script(
            tmp_path / f"failing-{name}", f'cat "{tmp_path}/{name}.out" >&2\nexit 1\n'
        )
        monkeypatch.setattr(fake_tools, f"{name}_path", failing)
    with decompile.decompile(str(apk)) as dec:
        assert dec.sources is None and dec.resources is None
        assert dec.notes == [
            "jadx wrote no source (exit code 1): "
            "java.nio.file.AccessDeniedException: /home/riftscope",
            'apktool decoded nothing (exit code 1): Exception in thread "main" '
            "brut.androlib.exceptions.AndrolibException: Could not create framework directory: "
            "/home/riftscope/.local/share/apktool/framework",
        ]


# ── The AI review ────────────────────────────────────────────────────────────


def _excerpts() -> list[dict]:
    numbered = "\n".join(f"{n:>5}: {line}" for n, line in enumerate(LOGIN_JAVA.splitlines(), 1))
    return [{"path": "com/example/app/net/Login.java", "tool": "jadx", "why": [], "text": numbered}]


@pytest.fixture
def analysis(db, make_app, make_user):
    target = make_app()
    row = ApkAnalysis(
        project_id=target.project_id,
        target_id=target.id,
        filename="a.apk",
        size=1,
        sha256="0" * 64,
        package="com.example.app",
        version_name="1.0",
        version_code="1",
        report={"components": [], "permissions": []},
        checks={},
        code_excerpts=_excerpts(),
        uploaded_by=make_user(Role.TESTER, email="uploader@example.test").id,
    )
    db.add(row)
    db.commit()
    return row


def test_the_builtin_review_proposes_what_the_code_shows(db, analysis) -> None:
    agent = ApkReviewAgent()
    inp = agent.gather(db, analysis.id)
    payload = agent.finalize(agent.validate(agent.heuristic(inp)), inp)
    by_title = {f["title"]: f for f in payload["findings"]}
    assert set(by_title) == {
        "Certificate validation is overridden",
        "A JavaScript bridge is exposed to WebView content",
        "A cleartext HTTP URL is used",
    }
    trust = by_title["Certificate validation is overridden"]
    assert (trust["severity"], trust["cwe"], trust["line"]) == ("high", "CWE-295", 15)
    # The evidence is the line as we hold it, with its neighbours.
    assert "15:         public void checkServerTrusted" in trust["evidence"]
    assert payload["files_reviewed"] == 1


JADX_JAVA = textwrap.dedent(
    """\
    package com.example.app.net;

    /* loaded from: classes.dex */
    public class TrustAll implements X509TrustManager {
        @Override // javax.net.ssl.X509TrustManager
        public void checkServerTrusted(X509Certificate[] x509CertificateArr, String str) {
        }

        public static final HostnameVerifier LAX = new HostnameVerifier() {
            @Override // javax.net.ssl.HostnameVerifier
            public boolean verify(String str, SSLSession sSLSession) {
                return true;
            }
        };
    }
    """
)


def test_the_builtin_review_reads_code_laid_out_as_jadx_writes_it(db, analysis) -> None:
    # jadx puts the braces of an empty method on two lines, and each line of an
    # excerpt starts with its number: a rule has to see through both.
    numbered, cut = decompile._excerpt(JADX_JAVA, [], 6000)
    assert not cut
    analysis.code_excerpts = [
        {"path": "com/example/app/net/TrustAll.java", "tool": "jadx", "why": [], "text": numbered}
    ]
    db.commit()
    agent = ApkReviewAgent()
    inp = agent.gather(db, analysis.id)
    payload = agent.finalize(agent.validate(agent.heuristic(inp)), inp)
    found = {f["title"]: (f["line"], f["evidence"]) for f in payload["findings"]}
    assert set(found) == {
        "Certificate validation is overridden",
        "Host name verification is switched off",
    }
    line, evidence = found["Certificate validation is overridden"]
    assert line == 6 and "6:     public void checkServerTrusted" in evidence
    assert found["Host name verification is switched off"][0] == 11

    # Lines left out of an excerpt are not joined up into code that is not there.
    gapped = "    6:     void checkServerTrusted(X509Certificate[] c, String s) {\n     …\n   40: }"
    analysis.code_excerpts = [{"path": "a/B.java", "tool": "jadx", "why": [], "text": gapped}]
    db.commit()
    inp = agent.gather(db, analysis.id)
    assert agent.heuristic(inp)["findings"] == []


def test_a_models_answer_is_checked_against_what_it_was_shown(db, analysis) -> None:
    agent = ApkReviewAgent()
    inp = agent.gather(db, analysis.id)
    answer = {
        "findings": [
            {
                "title": "Bridge",
                "severity": "high",
                "cwe": "cwe-749",
                "file": "/com/example/app/net/Login.java",
                "line": 10,
                "evidence": "eval(everything)  // what the model says the code is",
            },
            {"title": "Made up", "severity": "critical", "file": "com/example/Other.java"},
            {
                "title": "Bad line",
                "severity": "low",
                "file": "com/example/app/net/Login.java",
                "line": 999,
            },
        ],
        "rationale": "…",
    }
    payload = agent.finalize(agent.validate(answer), inp)
    assert [f["title"] for f in payload["findings"]] == ["Bridge", "Bad line"]
    assert payload["dropped"] == 1  # about a file that was not shown
    bridge, bad = payload["findings"]
    assert bridge["cwe"] == "CWE-749" and "eval(" not in bridge["evidence"]
    assert "addJavascriptInterface" in bridge["evidence"]
    assert bad["line"] is None and bad["confidence"] == "low"  # it could not be placed


def test_code_goes_to_a_model_in_batches_and_a_stopped_review_says_so(
    db, analysis, monkeypatch
) -> None:
    from app.ai.agents import apk_review

    monkeypatch.setattr(apk_review, "BATCH_CHARS", 10)
    analysis.code_excerpts = [{"path": f"a/F{n}.java", "text": "    1: code"} for n in range(3)]
    db.commit()
    agent = ApkReviewAgent()
    inp = agent.gather(db, analysis.id)
    batches = agent.batches(inp)
    assert [len(batch.data_blocks) for batch in batches] == [1, 1, 1]
    merged = agent.merge([{"findings": [], "rationale": "a"}], inp, total=3, stopped="time ran out")
    assert merged["partial"] == "1 of 3 parts of the code were reviewed: time ran out"


def test_approving_a_review_files_its_findings_with_the_app(
    client, make_user, login, db, analysis
) -> None:
    lead = login(make_user(Role.LEAD))
    r = lead.post("/api/ai/proposals", json={"agent": "apk_review", "subject_id": str(analysis.id)})
    assert r.status_code == 201, r.text
    proposal = r.json()
    assert proposal["status"] == "pending" and "3 findings proposed" in proposal["title"]
    assert db.scalars(select(Finding)).all() == []  # a proposal files nothing

    r = lead.post(f"/api/ai/proposals/{proposal['id']}/approve")
    assert r.status_code == 200, r.text
    assert "3 findings, 3 new" in r.json()["apply_ref"]
    db.expire_all()
    findings = db.scalars(select(Finding).where(Finding.target_id == analysis.target_id)).all()
    assert {f.test_class for f in findings} == {"apk_ai_review"}
    assert {f.engine.value for f in findings} == {"apk"}
    trust = next(f for f in findings if f.cwe == "CWE-295")
    # Where it is — the file, the line — is in the evidence and the text, not
    # in what identifies the finding: both change with every build.
    assert trust.endpoint == "apk://com.example.app/code"
    assert trust.evidence.startswith("com/example/app/net/Login.java:")
    assert "approved by" in trust.description and "checkServerTrusted" in trust.evidence
    fresh = db.get(ApkAnalysis, analysis.id)
    assert fresh.findings_total == 3 and len(fresh.finding_ids) == 3
    # A review reads a choice of the code: its silence never means "fixed".
    assert fresh.checks["apk_ai_review"]["sampled"] is True and fresh.partial_reason == ""
    assert db.scalar(select(AuditLog).where(AuditLog.action == "apk.review.apply")) is not None


def test_an_analysis_without_decompiled_code_cannot_be_reviewed(
    make_user, login, db, analysis
) -> None:
    analysis.code_excerpts = []
    db.commit()
    lead = login(make_user(Role.LEAD))
    r = lead.post("/api/ai/proposals", json={"agent": "apk_review", "subject_id": str(analysis.id)})
    assert r.status_code == 422 and "no decompiled code" in r.json()["detail"]


# ── The job ──────────────────────────────────────────────────────────────────


@pytest.fixture
def jobs(tmp_path, monkeypatch):
    """The APKs kept for jobs live under the test's own directory, and a job
    runs when the test says so."""
    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path / "offline"))
    started: list[uuid.UUID] = []
    real = pipeline.dispatch

    def claim_only(sm, owner):
        # Claim like the executor does; the test then runs the job itself.
        with sm() as db:
            rows = list(db.scalars(select(ApkAnalysis).where(ApkAnalysis.job_status == "queued")))
            for row in rows:
                row.job_status, row.job_owner = "running", owner
                row.job_attempts += 1
                started.append(row.id)
            db.commit()
        return [r for r in started]

    monkeypatch.setattr(pipeline, "dispatch", claim_only)
    return {"dir": tmp_path / "offline" / "apk-jobs", "started": started, "dispatch": real}


def _app(**kw) -> bytes:
    """An app whose code names a backend of the project and one that is not."""
    return b.apk(
        b.manifest(application={"debuggable": True}, components=[b.launcher_activity()], **kw),
        dex_files=[
            b.dex(
                strings=[
                    "https://api.example.test/v1/login?next=x",
                    "https://api.example.test/v1/users/",
                    "https://tracker.vendor.io/collect",
                    "http://schemas.android.com/apk/res/android",
                ]
            )
        ],
    )


def test_the_builtin_pass_lists_the_endpoints_an_app_names(
    make_user, login, make_target, db
) -> None:
    lead = login(make_user(Role.LEAD))
    backend = make_target(ready=True)  # https://api.example.test
    r = lead.post(f"/api/projects/{backend.project_id}/apk", files=_file(_app()))
    assert r.status_code == 201, r.text
    body = r.json()
    hosts = {h["host"]: h for h in body["endpoints"]["hosts"]}
    assert sorted(hosts) == ["api.example.test", "tracker.vendor.io"]
    # The project's own backend is told apart from what the app merely names.
    assert hosts["api.example.test"]["target_id"] == str(backend.id)
    assert hosts["tracker.vendor.io"]["target_id"] is None
    assert [p["path"] for p in hosts["api.example.test"]["paths"]] == ["/v1/login", "/v1/users/"]
    assert hosts["api.example.test"]["paths"][0]["params"] == ["next"]
    # Nothing is installed to run more: every stage says why, and no file is kept.
    assert body["job_status"] == "none"
    assert {name: s["status"] for name, s in body["stages"].items()} == {
        "mobsf": "unavailable",
        "decompile": "unavailable",
        "ai_review": "unavailable",
    }
    assert "RS_MOBSF_URL" in body["stages"]["mobsf"]["detail"]


def test_a_job_runs_every_stage_and_the_apk_is_gone_after_it(
    make_user, login, make_target, db, jobs, fake_tools, mobsf_settings, monkeypatch
) -> None:
    lead = login(make_user(Role.LEAD))
    backend = make_target(ready=True)
    seen: dict = {}

    def fake_run(path, filename, package, reported=()):
        seen.update(path=path, bytes=open(path, "rb").read()[:2], filename=filename)  # noqa: SIM115
        return mobsf.parse_report(REPORT, package, reported)

    monkeypatch.setattr(mobsf, "run", fake_run)
    data = _app()
    r = lead.post(f"/api/projects/{backend.project_id}/apk", files=_file(data, "shop.apk"))
    assert r.status_code == 201, r.text
    body = r.json()
    # The request answered with the built-in result; the rest is queued.
    assert body["findings_total"] >= 1 and body["job_status"] == "queued"
    assert {s["status"] for s in body["stages"].values()} == {"queued"}
    analysis_id = uuid.UUID(body["id"])
    kept = jobs["dir"] / f"{analysis_id}.apk"
    assert kept.read_bytes() == data and [p.name for p in jobs["dir"].iterdir()] == [kept.name]
    builtin = body["findings_total"]

    assert jobs["started"] == [analysis_id]
    pipeline.run_job(get_sessionmaker(), analysis_id, "api")

    assert seen["bytes"] == b"PK" and seen["filename"] == "shop.apk"
    assert list(jobs["dir"].iterdir()) == []  # the file is not kept
    detail = lead.get(f"/api/apk/{analysis_id}").json()
    assert detail["job_status"] == "done"
    stages = detail["stages"]
    assert {name: s["status"] for name, s in stages.items()} == {
        "mobsf": "done",
        "decompile": "done",
        "ai_review": "done",
    }
    assert stages["mobsf"]["info"]["security_score"] == 39
    assert "3 chosen for review" in stages["decompile"]["detail"]
    assert "waiting for a person to approve" in stages["ai_review"]["detail"]
    # MobSF's findings joined the built-in ones; the review's wait for approval.
    # (All but the one the built-in check had reported already: debuggable.)
    assert detail["findings_total"] == builtin + 7
    assert detail["checks"]["apk_mobsf"] == {
        "findings": 7,
        "complete": True,
        "detail": "",
        "notes": [
            "MobSF v4.6.4, security score 39/100",
            "What MobSF reports that a built-in check reports too is not filed twice: debuggable",
        ],
    }
    assert "apk_ai_review" not in detail["checks"]
    proposal = db.scalar(select(AiProposal).where(AiProposal.subject_id == analysis_id))
    assert proposal.status.value == "pending" and proposal.mode == "heuristic"
    assert str(proposal.id) == stages["ai_review"]["info"]["proposal_id"]
    # Every stage added to the endpoints: MobSF's URLs, the API client's paths.
    hosts = {h["host"]: h for h in detail["endpoints"]["hosts"]}
    assert "/v1/login" in [p["path"] for p in hosts["api.example.test"]["paths"]]
    assert [p["path"] for p in detail["endpoints"]["relative"]] == [
        "/v1/orders",
        "/v1/orders/{id}",
        "/v1/users/{id}",
    ]
    assert len(lead.get(f"/api/apk/{analysis_id}/findings").json()) == builtin + 7
    filed = db.scalars(select(Finding.test_class).where(Finding.target_id == detail["target_id"]))
    assert set(filed) >= {"apk_mobsf", "apk_manifest"}
    audit = db.scalar(select(AuditLog).where(AuditLog.action == "apk.deep_analysis"))
    assert audit.details["stages"] == {"mobsf": "done", "decompile": "done", "ai_review": "done"}
    # The code chosen for review is not part of what the page is sent.
    assert "code_excerpts" not in detail and "sk_live" not in json.dumps(detail)


def test_a_stage_that_fails_is_recorded_and_the_others_still_run(
    make_user, login, make_app, db, jobs, fake_tools, mobsf_settings, monkeypatch
) -> None:
    tester = login(make_user(Role.TESTER))
    target = make_app()

    def down(path, filename, package, reported=()):
        raise mobsf.MobsfError("MobSF could not be reached (ConnectError)")

    monkeypatch.setattr(mobsf, "run", down)
    body = tester.post(f"/api/targets/{target.id}/apk", files=_file(_app())).json()
    pipeline.run_job(get_sessionmaker(), uuid.UUID(body["id"]), "api")
    detail = tester.get(f"/api/apk/{body['id']}").json()
    assert detail["stages"]["mobsf"]["status"] == "failed"
    assert "could not be reached" in detail["stages"]["mobsf"]["detail"]
    assert detail["stages"]["decompile"]["status"] == "done"
    assert detail["stages"]["ai_review"]["status"] == "done"
    # What MobSF reported for an earlier build was not looked for: not "fixed".
    assert detail["checks"]["apk_mobsf"]["complete"] is False
    assert "apk_mobsf: MobSF could not be reached" in detail["partial_reason"]
    assert list(jobs["dir"].iterdir()) == []


def test_what_mobsf_no_longer_reports_is_listed_only_when_it_looked(
    make_user, login, make_app, db, jobs, mobsf_settings, monkeypatch
) -> None:
    tester = login(make_user(Role.TESTER))
    target = make_app()
    sm = get_sessionmaker()
    monkeypatch.setattr(
        mobsf, "run", lambda p, f, pkg, reported=(): mobsf.parse_report(REPORT, pkg, reported)
    )
    first = tester.post(f"/api/targets/{target.id}/apk", files=_file(_app(version_code=1))).json()
    pipeline.run_job(sm, uuid.UUID(first["id"]), "api")

    # The next build: MobSF looked, and reports one thing fewer.
    fixed = {**REPORT, "firebase_urls": []}
    monkeypatch.setattr(
        mobsf, "run", lambda p, f, pkg, reported=(): mobsf.parse_report(fixed, pkg, reported)
    )
    second = tester.post(f"/api/targets/{target.id}/apk", files=_file(_app(version_code=2))).json()
    # Until its job has run, what MobSF found before is "not checked", not gone.
    assert second["summary"]["counts"]["not_checked"] == 7
    assert second["summary"]["counts"]["no_longer_observed"] == 0
    pipeline.run_job(sm, uuid.UUID(second["id"]), "api")
    summary = tester.get(f"/api/apk/{second['id']}").json()["summary"]
    assert (summary["counts"]["no_longer_observed"], summary["counts"]["not_checked"]) == (1, 0)
    assert summary["no_longer_observed"][0]["title"] == "Firebase DB is open"

    # The build after: MobSF is down. Its six findings stay "not checked".
    def down(path, filename, package, reported=()):
        raise mobsf.MobsfError("down")

    monkeypatch.setattr(mobsf, "run", down)
    third = tester.post(f"/api/targets/{target.id}/apk", files=_file(_app(version_code=3))).json()
    pipeline.run_job(sm, uuid.UUID(third["id"]), "api")
    counts = tester.get(f"/api/apk/{third['id']}").json()["summary"]["counts"]
    assert (counts["no_longer_observed"], counts["not_checked"]) == (0, 6)


def test_code_is_not_sent_to_a_hosted_model_unasked(jobs, fake_tools, monkeypatch) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "ai_mode", "anthropic")
    monkeypatch.setattr(s, "ai_api_key", "k")
    stages = pipeline.plan()
    assert stages["decompile"]["status"] == "queued"
    assert stages["ai_review"]["status"] == "skipped"
    assert "RS_APK_REVIEW_HOSTED" in stages["ai_review"]["detail"]
    monkeypatch.setattr(s, "apk_review_hosted", True)
    assert pipeline.plan()["ai_review"]["status"] == "queued"
    monkeypatch.setattr(s, "ai_enabled", False)
    assert pipeline.plan()["ai_review"]["status"] == "unavailable"
    monkeypatch.setattr(s, "apk_decompile", False)
    assert pipeline.plan()["decompile"]["status"] == "unavailable" and not pipeline.wanted()


def test_an_upload_that_is_refused_leaves_no_copy_behind(
    make_user, login, make_app, jobs, fake_tools
) -> None:
    tester = login(make_user(Role.TESTER))
    target = make_app(package="com.other.app")  # the APK is com.example.app
    r = tester.post(f"/api/targets/{target.id}/apk", files=_file(_app()))
    assert r.status_code == 422 and "not com.other.app" in r.json()["detail"]
    assert list(jobs["dir"].iterdir()) == []


def test_a_job_cut_off_by_a_restart_is_started_once_more_then_given_up(
    make_user, login, make_app, db, jobs, fake_tools
) -> None:
    tester = login(make_user(Role.TESTER))
    body = tester.post(f"/api/targets/{make_app().id}/apk", files=_file(_app())).json()
    row = db.get(ApkAnalysis, uuid.UUID(body["id"]))
    row.stages = {**row.stages, "decompile": {**row.stages["decompile"], "status": "running"}}
    db.commit()
    assert pipeline.recover(db, "worker-2") == 0  # another executor's job
    assert pipeline.recover(db, "api") == 1
    db.commit()
    db.refresh(row)
    assert row.job_status == "queued" and row.stages["decompile"]["status"] == "queued"

    row.job_status, row.job_owner, row.job_attempts = "running", "api", pipeline.MAX_ATTEMPTS
    row.stages = {**row.stages, "decompile": {**row.stages["decompile"], "status": "running"}}
    db.commit()
    assert pipeline.recover(db, "api") == 0
    db.commit()
    db.refresh(row)
    assert row.job_status == "done"
    assert row.stages["decompile"]["status"] == row.stages["ai_review"]["status"] == "failed"
    assert row.stages["mobsf"]["status"] == "unavailable"  # as it was: never part of the job
    assert list(jobs["dir"].iterdir()) == []  # and its file is removed


def test_what_can_run_here_is_reported(
    make_user, login, fake_tools, mobsf_settings, monkeypatch
) -> None:
    monkeypatch.setattr(mobsf.MobsfClient, "ping", lambda self, timeout=4.0: None)
    tester = login(make_user(Role.TESTER))
    info = tester.get("/api/system/apk-engines").json()
    assert info["jadx"] is True and info["apktool"] is True
    assert info["mobsf"] == {"configured": True, "reachable": True, "detail": ""}
    assert {s["status"] for s in info["stages"].values()} == {"queued"}
    tester.post("/api/auth/logout")
    assert login(make_user(Role.DEVELOPER)).get("/api/system/apk-engines").status_code == 403


# ── From the app's endpoints to the scans of its backend ─────────────────────


def test_an_apps_paths_go_to_its_backends_catalog_for_approval(
    make_user, login, make_target, make_project, db
) -> None:
    lead = login(make_user(Role.LEAD))
    backend = make_target(ready=True)
    body = lead.post(f"/api/projects/{backend.project_id}/apk", files=_file(_app())).json()
    url = f"/api/apk/{body['id']}/endpoints/import"

    r = lead.post(url, json={"target_id": str(backend.id)})
    assert r.status_code == 201, r.text
    spec = r.json()
    assert spec["filename"] == "com.example.app-1.0.0-endpoints.openapi.json"
    functions = db.scalars(select(CatalogFunction).where(CatalogFunction.target_id == backend.id))
    # Pending: a person approves the ones to test, as for any spec.
    assert sorted((f.method, f.path, f.status.value) for f in functions) == [
        ("GET", "/v1/login", "pending"),
        ("GET", "/v1/users/", "pending"),
    ]
    # Another host's paths can be tested on the verified target too — the
    # requests still go to the target's own address.
    r = lead.post(url, json={"target_id": str(backend.id), "host": "tracker.vendor.io"})
    assert r.status_code == 201 and [f["path"] for f in r.json()["functions"]] == ["/collect"]

    assert lead.post(url, json={"target_id": str(backend.id), "host": "nope.io"}).status_code == 404
    # Not into the app's own target (it is never scanned), nor another project's.
    r = lead.post(url, json={"target_id": body["target_id"], "host": "tracker.vendor.io"})
    assert r.status_code == 409
    other = make_target(project=make_project(status=ProjectStatus.ACTIVE))
    r = lead.post(url, json={"target_id": str(other.id), "host": "tracker.vendor.io"})
    assert r.status_code == 409 and "another project" in r.json()["detail"]


def test_approved_function_paths_are_handed_to_the_engines() -> None:
    from app.scanning.engines import NucleiEngine
    from app.scanning.runner import MAX_ENGINE_URLS, engine_urls

    scoped = [
        {"path": "/v1/login"},
        {"path": "v1/users/{id}/orders"},  # up to the placeholder
        {"path": "/v1/users/{id}"},  # the same address again
        {"path": "/"},
        {"path": "/{tenant}/x"},  # nothing is left of it
    ]
    assert engine_urls("https://api.example.test/", scoped) == [
        "https://api.example.test/v1/login",
        "https://api.example.test/v1/users",
    ]
    many = [{"path": f"/p{n}"} for n in range(MAX_ENGINE_URLS + 20)]
    assert len(engine_urls("https://a.test", many)) == MAX_ENGINE_URLS

    one = NucleiEngine().command("http://t/", "http://127.0.0.1:9", "/tpl")
    assert one[1:3] == ["-u", "http://t/"]
    listed = NucleiEngine().command(
        "http://t/", "http://127.0.0.1:9", "/tpl", targets_file="/x/t.txt"
    )
    assert listed[1:3] == ["-l", "/x/t.txt"] and "-u" not in listed


def test_nuclei_is_given_the_scoped_addresses_in_a_file(monkeypatch, tmp_path) -> None:
    from app.scanning import engines
    from app.scanning.engines import NucleiEngine

    seen: dict = {}
    # The engine screens its template library before it starts Nuclei, so the
    # library has to hold a template that may run.
    (tmp_path / "example.yaml").write_text(
        "id: example\ninfo:\n  name: Example\n  author: someone\n  severity: info\n"
        "http:\n  - method: GET\n"
    )

    class Proc:
        returncode = 0
        stdout: list = []
        stderr: list = []

        def poll(self):
            return 0

    def popen(argv, **kw):
        seen["argv"] = argv
        seen["targets"] = open(argv[argv.index("-l") + 1]).read()  # noqa: SIM115
        return Proc()

    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    monkeypatch.setattr(engines.subprocess, "Popen", popen)
    NucleiEngine().run(
        "https://a.test",
        "http://127.0.0.1:9",
        templates_dir=str(tmp_path),
        urls=["https://a.test/v1/login", "https://a.test", "https://a.test/v1/login"],
    )
    assert seen["targets"] == "https://a.test\nhttps://a.test/v1/login\n"


def test_the_comparison_with_the_previous_build_counts_past_what_it_lists(
    make_user, login, make_app, db
) -> None:
    from app.apk import service as apk_service
    from app.scanning.normalize import RawFinding

    tester = login(make_user(Role.TESTER))
    target = make_app()
    first = tester.post(f"/api/targets/{target.id}/apk", files=_file(_app(version_code=1)))
    assert first.status_code == 201, first.text
    # The next build exports sixty components more than the first: sixty new
    # findings, of which the summary lists fifty.
    many = [
        b.el(kind, name=f".{kind.title()}{i:02d}", exported=True)
        for kind in ("activity", "service", "receiver")
        for i in range(20)
    ]
    body = b.apk(b.manifest(version_code=2, components=[b.launcher_activity(), *many]))
    second = tester.post(f"/api/targets/{target.id}/apk", files=_file(body)).json()
    assert second["summary"]["counts"]["new"] == 60
    assert len(second["summary"]["new"]) == apk_service.MAX_LISTED

    # A later stage adds one finding; the sixty are still sixty.
    analysis = db.get(ApkAnalysis, uuid.UUID(second["id"]))
    extra = RawFinding(
        title="Reported by a later stage",
        description="",
        severity=Severity.LOW,
        confidence=Confidence.MEDIUM,
        cwe="CWE-0",
        owasp_category="",
        cvss_vector="",
        endpoint="apk://com.example.app/classes.dex",
        param="mobsf:code:later",
        engine=ScanEngine.APK,
        test_class=mobsf.TEST_CLASS,
    )
    apk_service.extend(db, analysis, mobsf.TEST_CLASS, [extra], complete=True)
    db.commit()
    counts = tester.get(f"/api/apk/{second['id']}").json()["summary"]["counts"]
    assert (counts["new"], counts["unchanged"]) == (61, 0)


# ── The latest build ─────────────────────────────────────────────────────────


def test_the_latest_build_shows_what_it_reported_not_an_earlier_builds_review(
    make_user, login, make_app, db
) -> None:
    """The target's "Latest build" follows the newest build: what it reported,
    as many findings as its own count. The review of an earlier build approved
    after the newer build arrived is that earlier build's news: the newer one
    was not reviewed — and a review only reads chosen code — so its findings
    are *not checked* by it: not counted as its findings, and not taken as
    fixed by a report either."""
    from app.models import Project, User
    from app.reporting.dataset import build_dataset
    from tests.test_apk_api import build, upload

    lead = login(make_user(Role.LEAD))
    target = make_app()
    first = upload(lead, target, build(version="1.0.0")).json()
    db.get(ApkAnalysis, uuid.UUID(first["id"])).code_excerpts = _excerpts()  # decompiled
    db.commit()
    second = upload(lead, target, build(version="1.0.1", code=2)).json()
    assert second["findings_total"] == 2

    # The first build's review is approved only now.
    r = lead.post("/api/ai/proposals", json={"agent": "apk_review", "subject_id": first["id"]})
    assert r.status_code == 201, r.text
    assert lead.post(f"/api/ai/proposals/{r.json()['id']}/approve").status_code == 200
    assert lead.get(f"/api/apk/{first['id']}").json()["findings_total"] == 5

    rows = lead.get(f"/api/targets/{target.id}/findings").json()
    runs = {r["param"]: r["latest_run"] for r in rows}
    reported = sorted(p for p, run in runs.items() if run == "reported")
    assert reported == ["debuggable", "exported:service:com.example.app.Sync"]
    assert len(reported) == lead.get(f"/api/apk/{second['id']}").json()["findings_total"]
    reviewed = [r for r in rows if r["param"].startswith("ai-review:")]
    assert len(reviewed) == 3
    assert {r["latest_run"] for r in reviewed} == {"not_checked"}
    assert all(r["in_latest_scan"] for r in reviewed)  # current: not taken as fixed

    db.expire_all()
    author = db.scalar(select(User).where(User.email == "lead@example.test"))
    data = build_dataset(db, db.get(Project, target.project_id), "en", author)
    # All five are what the newest build stands for — as findings, or as leads.
    assert len(data["findings"]) + len(data["leads"]) == 5 and data["not_observed"] == []

    # Once the newest build's own review is approved, they are its findings too.
    db.get(ApkAnalysis, uuid.UUID(second["id"])).code_excerpts = _excerpts()
    db.commit()
    r = lead.post("/api/ai/proposals", json={"agent": "apk_review", "subject_id": second["id"]})
    assert lead.post(f"/api/ai/proposals/{r.json()['id']}/approve").status_code == 200
    rows = lead.get(f"/api/targets/{target.id}/findings").json()
    assert {r["latest_run"] for r in rows} == {"reported"}
    assert len(rows) == lead.get(f"/api/apk/{second['id']}").json()["findings_total"] == 5


def test_a_build_reports_what_it_names_and_news_of_an_earlier_build_is_not_its_own(
    db, make_app, make_user
) -> None:
    """Which builds a finding is "reported" by is the build's own list. An
    earlier build's stage that ran after the newer build arrived says nothing
    about the newer one: where the newer build's check looked, the finding is
    no longer observed; where it did not, it is not checked."""
    from datetime import UTC, datetime, timedelta

    from app.apk.scope import ApkScope
    from app.enums import LatestRun

    target = make_app()
    who = make_user(Role.TESTER, email="builds@example.test")
    now = datetime.now(UTC)
    finding = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint="e" * 64,
        title="Firebase DB is open",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        engine=ScanEngine.APK,
        test_class=mobsf.TEST_CLASS,
        param="mobsf:firebase",
        last_seen_at=now,  # seen after the newer build arrived
    )
    db.add(finding)
    db.flush()

    def analysis(created_at, ids, checks):
        return ApkAnalysis(
            project_id=target.project_id,
            target_id=target.id,
            filename="a.apk",
            size=1,
            sha256="0" * 64,
            package="com.example.app",
            finding_ids=ids,
            checks=checks,
            uploaded_by=who.id,
            created_at=created_at,
        )

    earlier = analysis(now - timedelta(hours=3), [str(finding.id)], {})
    latest = analysis(now - timedelta(minutes=8), [], {})
    db.add_all([earlier, latest])
    db.commit()

    def run() -> LatestRun:
        db.expire_all()
        return ApkScope(db, {target.id}).latest_run(db.get(Finding, finding.id))

    assert run() == LatestRun.NOT_CHECKED  # the newer build's MobSF has not run
    latest.checks = {mobsf.TEST_CLASS: {"findings": 0, "complete": True}}
    db.commit()
    assert run() == LatestRun.NO_LONGER_OBSERVED  # it ran, and did not find it
    latest.checks = {mobsf.TEST_CLASS: {"findings": 0, "complete": False}}
    db.commit()
    assert run() == LatestRun.NOT_CHECKED  # it ran, but not in full
    latest.finding_ids = [str(finding.id)]
    db.commit()
    assert run() == LatestRun.REPORTED


# ── What the November 2026 review found in the deep analysis ─────────────────


def test_a_bare_secret_from_mobsf_is_masked_whole() -> None:
    """A Base64 value holds "=" (and a URL holds ":"): read as key = value, all
    of the secret before that character was shown as the "key"."""
    report = {
        **REPORT,
        "secrets": [
            "c2VjcmV0LWFlcy1rZXktMTIzNDU2Nzg5MGFiY2RlZg==",
            "https://user:hunter2-password@db.internal.example/x",
            '"api_key" : "AIzaSyDyT5W0Jh49F30Pqqtyfdf7pDLFKLJoAnw"',
        ],
    }
    result = mobsf.parse_report(report, "com.example.app")
    secret = {f.param: f for f in result.findings}["mobsf:secrets:possible-hardcoded-secrets"]
    for leaked in ("c2VjcmV0LWFlcy1rZXkt", "hunter2-password", "AIzaSyDyT5W0Jh49F30"):
        assert leaked not in secret.evidence, secret.evidence
    assert "c2Vj…== (44 chars)" in secret.evidence
    assert "api_key: AIza…nw (39 chars)" in secret.evidence  # the quoted form, as before


def test_a_decompiler_is_stopped_when_it_writes_more_than_it_may(tmp_path) -> None:
    """The APK is hostile input and the decompilers read it without our limits:
    a few megabytes of archive can ask for hundreds of gigabytes of files. And
    what a tool prints is kept only at its end, not held whole."""
    import time

    home = tmp_path / "work"
    home.mkdir()
    writer = _script(
        tmp_path / "writer",
        'i=0; while [ $i -lt 20000 ]; do echo "line $i of a very long log"; i=$((i+1)); done\n'
        f'dd if=/dev/zero of="{home}/big.bin" bs=1M count=64 2>/dev/null\n'
        "sleep 30\n",
    )
    decompile._MEASURE_EVERY, before = 0.3, decompile._MEASURE_EVERY
    try:
        started = time.monotonic()
        code, tail, timed_out = decompile._run(
            [writer], timeout=60, home=str(home), heap_mb=256, disk_mb=16
        )
    finally:
        decompile._MEASURE_EVERY = before
    assert time.monotonic() - started < 15
    assert timed_out is False and code != 0
    assert tail.rstrip().endswith("(RS_APK_DECOMPILE_DISK_MB)")
    assert "stopped by RiftScope: it had written more than 16 MB" in tail
    assert len(tail) <= 8000 and "line 19999" in tail and "line 5 of" not in tail

    # A tool that behaves is left to finish, and its exit code is its own.
    quiet = _script(tmp_path / "quiet", "echo done; exit 3\n")
    assert decompile._run([quiet], timeout=20, home=str(home), heap_mb=256, disk_mb=1024) == (
        3,
        "done\n",
        False,
    )


def test_the_job_file_has_a_path_the_decompilers_can_find(tmp_path, monkeypatch) -> None:
    """They run in a directory of their own: handed a relative path (the
    default data directory outside the images), they found no file."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(get_settings(), "offline_data_dir", "offline-data")
    path = pipeline.job_path(uuid.uuid4())
    assert os.path.isabs(path) and path.startswith(str(tmp_path))
