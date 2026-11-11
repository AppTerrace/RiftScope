"""The APK analyser, on real APK files built for the purpose (tests/apk_builder.py).

Each test switches on one thing in an otherwise clean app and expects exactly
the finding for it — or, for the safe variants, no finding at all.
"""

from __future__ import annotations

import io
import random
import zipfile

import pytest

from app.apk import ApkError, Limits, analyze
from app.apk import checks as apk_checks
from app.enums import Confidence, ScanEngine, Severity
from tests import apk_builder as b

X509_TM = "Ljavax/net/ssl/X509TrustManager;"
HOST_VERIFIER = "Ljavax/net/ssl/HostnameVerifier;"


@pytest.fixture
def run(tmp_path):
    """Analyse an APK given as bytes."""

    def _run(data: bytes, **kw):
        path = tmp_path / "app.apk"
        path.write_bytes(data)
        return analyze(str(path), **kw)

    return _run


def clean_app(**kw) -> bytes:
    kw.setdefault("components", [b.launcher_activity()])
    apk_kw = {
        k: kw.pop(k)
        for k in list(kw)
        if k in ("dex_files", "resources", "files", "sign", "cert", "key")
    }
    return b.apk(b.manifest(**kw), **apk_kw)


def by_key(report) -> dict:
    return {f.param: f for f in report.findings}


def keys(report) -> set[str]:
    return set(by_key(report))


# ── A clean app ──────────────────────────────────────────────────────────────


def test_a_clean_app_has_no_findings_and_every_check_is_complete(run):
    report = run(clean_app())
    assert report.findings == []
    assert set(report.checks) == set(apk_checks.CHECKS)
    assert all(c["complete"] for c in report.checks.values())
    assert report.partial_reason == ""
    assert (report.package, report.version_name, report.version_code) == (
        "com.example.app",
        "1.0.0",
        "1",
    )
    assert (report.min_sdk, report.target_sdk) == (26, 34)
    assert report.metadata["signing"]["schemes"] == ["v1", "v2"]
    assert report.metadata["components"][0]["launcher"] is True


def test_findings_carry_the_engine_check_location_and_advice(run):
    f = by_key(run(clean_app(application={"debuggable": True})))["debuggable"]
    assert f.engine == ScanEngine.APK
    assert f.test_class == apk_checks.MANIFEST
    assert f.endpoint == "apk://com.example.app/AndroidManifest.xml"
    assert (f.severity, f.confidence, f.cwe) == (Severity.HIGH, Confidence.HIGH, "CWE-489")
    assert f.owasp_category == "M8:2024"
    assert "debuggable" in f.remediation
    assert all(r.startswith("https://") for r in f.references)


# ── Manifest ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("utf8", [True, False])
@pytest.mark.parametrize("strip", [True, False])
def test_debuggable_is_found_in_either_string_encoding_and_without_attribute_names(
    run, utf8, strip
):
    data = b.apk(
        b.manifest(application={"debuggable": True}, components=[b.launcher_activity()]),
        utf8=utf8,
        strip_attr_names=strip,
    )
    assert keys(run(data)) == {"debuggable"}


def test_a_flag_written_as_a_resource_reference_is_resolved(run):
    res = b.Resources()
    flag = res.add("bool", "is_debug", True)
    off = res.add("bool", "backup", False)
    label = res.add("string", "app_name", "Referenced")
    report = run(
        clean_app(
            application={"debuggable": flag, "allowBackup": off, "label": label}, resources=res
        )
    )
    assert keys(report) == {"debuggable"}
    assert report.label == "Referenced"


def test_a_reference_that_cannot_be_resolved_leaves_the_check_incomplete(run):
    report = run(clean_app(application={"debuggable": b.Ref(0x7F010000)}))
    assert "debuggable" not in keys(report)
    assert report.checks[apk_checks.MANIFEST]["complete"] is False
    assert "debuggable" in report.checks[apk_checks.MANIFEST]["detail"]
    assert "apk_manifest" in report.partial_reason


def test_backup_is_reported_when_on_or_left_to_its_default(run):
    explicit = by_key(run(clean_app(application={"allowBackup": True})))["allow_backup"]
    assert explicit.severity == Severity.LOW  # target 34: adb backup no longer includes it

    absent = b.manifest(components=[b.launcher_activity()])
    del absent.children[-1].attrs["allowBackup"]
    assert "default" in by_key(run(b.apk(absent)))["allow_backup"].evidence

    old = by_key(run(clean_app(application={"allowBackup": True}, target_sdk=30)))
    assert old["allow_backup"].severity == Severity.MEDIUM


def test_exported_components_are_judged_by_who_can_reach_them(run):
    report = run(
        clean_app(
            declared={"com.example.app.WEAK": "normal", "com.example.app.SIG": "signature"},
            components=[
                b.launcher_activity(),
                b.el("service", name=".Open", exported=True),
                b.el("service", name=".Signature", exported=True, permission="com.example.app.SIG"),
                b.el(
                    "service",
                    name=".Platform",
                    exported=True,
                    permission="android.permission.BIND_JOB_SERVICE",
                ),
                b.el("receiver", name=".Weak", exported=True, permission="com.example.app.WEAK"),
                b.el("service", name=".Private", exported=False),
                b.el("service", name=".Disabled", exported=True, enabled=False),
                b.el("provider", name=".Files", exported=True, authorities="com.example.app.files"),
                b.el(
                    "provider",
                    name=".ReadOnly",
                    exported=True,
                    authorities="com.example.app.ro",
                    readPermission="com.example.app.SIG",
                ),
                b.el(
                    "activity",
                    b.el("intent-filter", b.el("action", name="android.intent.action.VIEW")),
                    name="com.other.Implicit",
                ),
            ],
        )
    )
    found = by_key(report)
    assert set(found) == {
        "exported:service:com.example.app.Open",
        "exported:receiver:com.example.app.Weak",
        "exported:provider:com.example.app.Files",
        "exported:provider:com.example.app.ReadOnly",
        "exported:activity:com.other.Implicit",
    }
    assert found["exported:provider:com.example.app.Files"].severity == Severity.HIGH
    assert found["exported:service:com.example.app.Open"].severity == Severity.MEDIUM
    assert found["exported:activity:com.other.Implicit"].severity == Severity.LOW
    assert "any app can hold" in found["exported:receiver:com.example.app.Weak"].title
    assert "writing is open" in found["exported:provider:com.example.app.ReadOnly"].evidence
    assert "exported by default" in found["exported:activity:com.other.Implicit"].evidence
    assert all(f.cwe == "CWE-926" for f in found.values())


def test_a_permission_on_the_application_guards_its_components(run):
    report = run(
        clean_app(
            declared={"com.example.app.SIG": "signature"},
            application={"permission": "com.example.app.SIG"},
            components=[b.el("service", name=".Sync", exported=True)],
        )
    )
    assert report.findings == []


def test_a_provider_is_exported_by_default_only_below_api_17(run):
    provider = [b.el("provider", name=".P", authorities="com.example.app.p")]
    assert not keys(run(clean_app(components=provider, target_sdk=34)))
    old = keys(run(clean_app(components=provider, min_sdk=14, target_sdk=16)))
    assert "exported:provider:com.example.app.P" in old


def test_many_exported_components_are_capped_and_the_rest_counted(run):
    services = [b.el("service", name=f".S{i:03d}", exported=True) for i in range(40)]
    report = run(clean_app(components=services))
    reported = [k for k in keys(report) if k.startswith("exported:service:")]
    assert len(reported) == apk_checks.MAX_COMPONENT_FINDINGS
    notes = report.checks[apk_checks.MANIFEST]["notes"]
    assert notes and "15 more exported service" in notes[0]
    assert report.metadata["component_count"] == 40


def test_old_sdk_levels_are_reported(run):
    found = by_key(run(clean_app(min_sdk=19, target_sdk=27)))
    assert found["target_sdk"].severity == Severity.MEDIUM
    assert "cleartext HTTP is allowed" in found["target_sdk"].description
    assert "minSdkVersion 19" in found["min_sdk"].title
    assert {"target_sdk", "min_sdk"} <= set(found)
    assert not {"target_sdk", "min_sdk"} & keys(run(clean_app(min_sdk=24, target_sdk=31)))


def test_sensitive_permissions_and_custom_schemes(run):
    report = run(
        clean_app(
            permissions=[
                "android.permission.INTERNET",
                "android.permission.READ_SMS",
                "android.permission.CAMERA",
            ],
            components=[
                b.launcher_activity(),
                b.el(
                    "activity",
                    b.el(
                        "intent-filter",
                        b.el("action", name="android.intent.action.VIEW"),
                        b.el("data", scheme="myapp"),
                        b.el("data", scheme="https"),
                    ),
                    name=".Link",
                    exported=True,
                ),
            ],
        )
    )
    found = by_key(report)
    perms = found["sensitive_permissions"]
    assert perms.severity == Severity.INFO and "2 sensitive" in perms.title
    assert "INTERNET" not in perms.evidence and "READ_SMS" in perms.evidence
    assert "myapp://" in found["custom_schemes"].evidence
    assert "https://" not in found["custom_schemes"].evidence
    assert report.metadata["permissions"][0] == "android.permission.INTERNET"


def test_test_only_build(run):
    assert "test_only" in keys(run(clean_app(application={"testOnly": True})))


# ── Network ──────────────────────────────────────────────────────────────────


def _nsc(*children) -> bytes:
    return b.axml(b.el("network-security-config", *children))


def _with_nsc(xml: bytes, **kw) -> bytes:
    res = b.Resources()
    ref = res.add("xml", "network_security_config", "res/xml/nsc.xml")
    app = {"networkSecurityConfig": ref, **kw.pop("application", {})}
    return clean_app(application=app, resources=res, files={"res/xml/nsc.xml": xml}, **kw)


def test_cleartext_allowed_by_the_manifest_or_by_an_old_target(run):
    explicit = by_key(run(clean_app(application={"usesCleartextTraffic": True})))
    assert explicit["cleartext_allowed"].cwe == "CWE-319"
    default = by_key(run(clean_app(target_sdk=27)))
    assert "below 28" in default["cleartext_allowed"].evidence
    assert "cleartext_allowed" not in keys(run(clean_app(target_sdk=28)))
    off = keys(run(clean_app(target_sdk=27, application={"usesCleartextTraffic": False})))
    assert "cleartext_allowed" not in off


def test_the_network_security_config_overrides_the_manifest(run):
    forbids = _nsc(b.el("base-config", cleartextTrafficPermitted=False))
    report = run(_with_nsc(forbids, application={"usesCleartextTraffic": True}))
    assert "cleartext_allowed" not in keys(report)
    assert report.metadata["network_security_config"]["path"] == "res/xml/nsc.xml"

    permits = _nsc(b.el("base-config", cleartextTrafficPermitted=True))
    f = by_key(run(_with_nsc(permits)))["cleartext_allowed"]
    assert f.endpoint == "apk://com.example.app/res/xml/nsc.xml"


def test_cleartext_for_named_domains_only(run):
    xml = _nsc(
        b.el("base-config", cleartextTrafficPermitted=False),
        b.el(
            "domain-config",
            b.el("domain", text="legacy.example.com", includeSubdomains=True),
            cleartextTrafficPermitted=True,
        ),
    )
    found = by_key(run(_with_nsc(xml)))
    assert set(found) == {"cleartext_domains"}
    assert found["cleartext_domains"].severity == Severity.LOW
    assert "legacy.example.com" in found["cleartext_domains"].evidence


def test_user_ca_trust_counts_outside_debug_overrides_only(run):
    def anchors(src):
        return b.el(
            "trust-anchors", b.el("certificates", src="system"), b.el("certificates", src=src)
        )

    trusted = _nsc(b.el("base-config", anchors("user")))
    assert keys(run(_with_nsc(trusted))) == {"user_ca_trusted"}
    debug_only = _nsc(b.el("debug-overrides", anchors("user")))
    assert not keys(run(_with_nsc(debug_only)))


def test_old_target_without_a_config_trusts_user_cas(run):
    found = by_key(
        run(clean_app(min_sdk=21, target_sdk=23, application={"usesCleartextTraffic": False}))
    )
    assert found["user_ca_trusted"].severity == Severity.LOW


def test_a_config_that_cannot_be_found_leaves_the_check_incomplete(run):
    res = b.Resources()
    ref = res.add("xml", "network_security_config", "res/xml/missing.xml")
    report = run(clean_app(application={"networkSecurityConfig": ref}, resources=res))
    assert report.checks[apk_checks.NETWORK]["complete"] is False
    assert "could not be found" in report.checks[apk_checks.NETWORK]["detail"]


def test_cleartext_urls_are_listed_and_the_targets_own_host_raises_it(run):
    code = b.dex(
        strings=[
            "http://tracker.adnetwork.com/ping",
            "http://api.example.test/v1/login",
            "https://cdn.acme.io/app.js",
            "http://schemas.android.com/apk/res/android",
            "http://www.w3.org/2000/svg",
            "http://javax.xml.transform.dom.DOMSource/feature",
            "http://localhost:8080/debug",
        ]
    )
    other = by_key(run(clean_app(dex_files=[code])))["cleartext_urls"]
    assert (other.severity, other.confidence) == (Severity.LOW, Confidence.LOW)
    assert "http://tracker.adnetwork.com" in other.evidence
    assert "http://api.example.test" in other.evidence
    for never in ("schemas.android.com", "w3.org", "javax", "localhost", "cdn.acme.io"):
        assert never not in other.evidence

    report = run(clean_app(dex_files=[code]), target_host="example.test")
    own = by_key(report)["cleartext_urls"]
    assert (own.severity, own.confidence) == (Severity.MEDIUM, Confidence.MEDIUM)
    assert own.evidence.startswith("http://api.example.test")
    assert "cdn.acme.io" in report.metadata["hosts"]
    assert report.metadata["cleartext_hosts"] == ["api.example.test", "tracker.adnetwork.com"]


def test_urls_in_licence_files_are_not_endpoints(run):
    report = run(clean_app(files={"assets/LICENSE.txt": b"See http://www.somelib.com/license"}))
    assert report.findings == []


def test_firebase_database_is_pointed_out(run):
    res = b.Resources()
    res.add("string", "firebase_database_url", "https://my-app-1234.firebaseio.com")
    f = by_key(run(clean_app(resources=res)))["firebase_database"]
    assert f.severity == Severity.INFO
    assert "my-app-1234.firebaseio.com" in f.evidence and "resources.arsc" in f.evidence


# ── Signing ──────────────────────────────────────────────────────────────────


def test_unsigned_apk(run):
    found = by_key(run(clean_app(sign=())))
    assert set(found) == {"unsigned"}
    assert found["unsigned"].severity == Severity.INFO


def test_v1_only_signature_is_janus(run):
    old = by_key(run(clean_app(sign=("v1",), min_sdk=24)))["v1_only"]
    assert (old.severity, old.cve) == (Severity.MEDIUM, "CVE-2017-13156")
    new = by_key(run(clean_app(sign=("v1",), min_sdk=28)))["v1_only"]
    assert new.severity == Severity.LOW
    assert "v1_only" not in keys(run(clean_app(sign=("v1", "v2"))))


@pytest.mark.parametrize("schemes", [("v2",), ("v3",), ("v1", "v2", "v3")])
def test_signature_schemes_are_detected_and_the_certificate_read(run, schemes):
    cert, key = b.certificate("Example Release")
    report = run(clean_app(sign=schemes, cert=cert, key=key))
    assert report.findings == []
    signing = report.metadata["signing"]
    assert signing["schemes"] == list(schemes)
    assert len(signing["certificates"]) == 1
    assert "CN=Example Release" in signing["certificates"][0]["subject"]
    assert signing["certificates"][0]["key_bits"] == 2048


def test_debug_certificate(run):
    cert, key = b.certificate("Android Debug")
    found = by_key(run(clean_app(cert=cert, key=key)))
    (key_name,) = found
    assert key_name.startswith("known_key:")
    assert found[key_name].severity == Severity.HIGH
    assert "debug certificate" in found[key_name].title


def test_short_signing_key(run):
    cert, key = b.certificate("Small Key", bits=1024)
    found = by_key(run(clean_app(cert=cert, key=key)))
    (f,) = found.values()
    assert "1024-bit RSA" in f.title and f.cwe == "CWE-326"


def test_sha1_signed_certificate(run):
    try:
        cert, key = b.certificate("Old Hash", digest="sha1")
    except Exception:  # noqa: BLE001 — a crypto backend that refuses SHA-1 signing
        pytest.skip("this cryptography backend cannot sign with SHA-1")
    found = by_key(run(clean_app(cert=cert, key=key)))
    (f,) = found.values()
    assert "SHA1" in f.title and f.cwe == "CWE-328"


# ── Secrets ──────────────────────────────────────────────────────────────────

AWS = "AKIA" + "QWERTYUIOPASDFGH"
GOOGLE = "AIza" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"
STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
GITHUB = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
SLACK = "xoxb-" + "123456789012-abcdefghijklmnopqrstuvwx"
PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAxPSbCQY5mBKFDIn1kggvWb4ChjrctqD4nFnJOJk4mpuZ"
)


def test_secrets_are_found_in_code_resources_and_assets_and_never_copied(run):
    res = b.Resources()
    res.add("string", "google_maps_key", GOOGLE)
    report = run(
        clean_app(
            dex_files=[b.dex(strings=[AWS, PEM, "unrelated"])],
            resources=res,
            files={
                "assets/config.json": f'{{"stripe": "{STRIPE}"}}'.encode(),
                "assets/index.android.bundle": f"var t='{GITHUB}';var s='{SLACK}'".encode(),
            },
        )
    )
    found = by_key(report)
    assert set(found) == {
        "secret:aws_access_key",
        "secret:private_key",
        "secret:google_api_key",
        "secret:stripe_secret_key",
        "secret:github_token",
        "secret:slack_token",
    }
    assert found["secret:stripe_secret_key"].severity == Severity.CRITICAL
    assert found["secret:google_api_key"].severity == Severity.LOW
    assert "assets/config.json" in found["secret:stripe_secret_key"].evidence
    assert "resources.arsc" in found["secret:google_api_key"].evidence
    assert "classes.dex" in found["secret:aws_access_key"].evidence
    everything = " ".join(f.evidence + f.description + f.title for f in report.findings)
    for secret in (AWS, GOOGLE, STRIPE, GITHUB, SLACK, "MIIEowIBAAKCAQEA"):
        assert secret not in everything
    assert all(f.cwe == "CWE-798" and f.test_class == apk_checks.SECRETS for f in found.values())


def test_what_only_looks_like_a_secret_is_left_alone(run):
    code = b.dex(
        strings=[
            "AKIAIOSFODNN7EXAMPLE",  # the sample key in AWS's own documentation
            "-----BEGIN PRIVATE KEY-----",  # a parser's constant, with no key after it
            "https://user:password@host.example.com/path",
            "AIzaTooShort",
            "sk_test_4eC39HqLyjWDarjtT1zdp7dc",
        ]
    )
    assert run(clean_app(dex_files=[code])).findings == []


def test_credentials_in_a_url_are_masked(run):
    code = b.dex(strings=["https://deploy:Sup3rS3cret@files.acme.io/upload"])
    f = by_key(run(clean_app(dex_files=[code])))["secret:url_credentials"]
    assert "Sup3rS3cret" not in f.evidence
    assert "https://deploy:••••@files.acme.io" in f.evidence
    assert f.confidence == Confidence.LOW


def test_bundled_keystore(run):
    f = by_key(
        run(clean_app(files={"assets/release.jks": b"\xfe\xed\xfe\xed", "res/raw/c.bks": b"x"}))
    )
    assert "assets/release.jks" in f["bundled_keystore"].evidence
    assert "res/raw/c.bks" in f["bundled_keystore"].evidence


def test_secrets_in_a_native_library_are_found(run):
    lib = b"\x7fELF" + b"\x00" * 64 + STRIPE.encode() + b"\x00" * 16
    report = run(clean_app(files={"lib/arm64-v8a/libnative.so": lib, "lib/x86/libnative.so": lib}))
    assert keys(report) == {"secret:stripe_secret_key"}
    assert "lib/arm64-v8a/libnative.so" in report.findings[0].evidence
    assert report.metadata["native_abis"] == ["arm64-v8a", "x86"]


# ── Code ─────────────────────────────────────────────────────────────────────


def test_empty_trust_manager(run):
    code = b.dex(
        [
            b.DexClass(
                "Lcom/example/net/TrustAll;",
                interfaces=(X509_TM,),
                methods={"checkServerTrusted": b.RETURN_VOID, "checkClientTrusted": b.RETURN_VOID},
            ),
            b.DexClass(
                "Lcom/example/net/Pinned;",
                interfaces=(X509_TM,),
                # Does something: calls on to the platform's verification.
                methods={
                    "checkServerTrusted": (
                        0x2070,
                        ("invoke", X509_TM, "checkServerTrusted"),
                        0x0010,
                        0x000E,
                    )
                },
            ),
        ]
    )
    found = by_key(run(clean_app(dex_files=[code])))
    assert set(found) == {"trust_all_certificates"}
    f = found["trust_all_certificates"]
    assert "com.example.net.TrustAll" in f.evidence and "Pinned" not in f.evidence
    assert (f.severity, f.cwe, f.test_class) == (Severity.HIGH, "CWE-295", apk_checks.CODE)


def test_hostname_verifier_that_accepts_everything(run):
    code = b.dex(
        [
            b.DexClass(
                "Lcom/example/AnyHost;",
                interfaces=(HOST_VERIFIER,),
                methods={"verify": b.RETURN_TRUE},
            ),
            b.DexClass(
                "Lcom/example/NoHost;",
                interfaces=(HOST_VERIFIER,),
                methods={"verify": b.RETURN_FALSE},
            ),
            # Not a hostname verifier: a verify() that returns true means nothing.
            b.DexClass("Lcom/example/Checksum;", methods={"verify": b.RETURN_TRUE}),
        ]
    )
    f = by_key(run(clean_app(dex_files=[code])))["hostname_verification_disabled"]
    assert "com.example.AnyHost" in f.evidence
    assert "NoHost" not in f.evidence and "Checksum" not in f.evidence
    assert f.cwe == "CWE-297"


def test_hostname_verifier_written_as_a_lambda(run):
    forward = (0x2071, ("invoke", "Lcom/example/Api;", "lambda$client$0"), 0x0021, 0x000A, 0x000F)
    code = b.dex(
        [
            b.DexClass(
                "Lcom/example/Api$$Lambda0;",
                interfaces=(HOST_VERIFIER,),
                methods={"verify": forward},
            ),
            b.DexClass("Lcom/example/Api;", methods={"lambda$client$0": b.RETURN_TRUE}),
        ]
    )
    f = by_key(run(clean_app(dex_files=[code])))["hostname_verification_disabled"]
    assert "com.example.Api$$Lambda0" in f.evidence

    strict = b.dex(
        [
            b.DexClass(
                "Lcom/example/Api$$Lambda0;",
                interfaces=(HOST_VERIFIER,),
                methods={"verify": forward},
            ),
            b.DexClass("Lcom/example/Api;", methods={"lambda$client$0": b.RETURN_FALSE}),
        ]
    )
    assert run(clean_app(dex_files=[strict])).findings == []


def test_allow_all_hostname_verifier_reference(run):
    code = b.dex(
        field_refs=[("Lorg/apache/http/conn/ssl/SSLSocketFactory;", "ALLOW_ALL_HOSTNAME_VERIFIER")]
    )
    f = by_key(run(clean_app(dex_files=[code])))["hostname_verification_disabled"]
    assert f.confidence == Confidence.LOW and "ALLOW_ALL_HOSTNAME_VERIFIER" in f.evidence


def test_webview_that_proceeds_past_tls_errors(run):
    proceed = ("invoke", "Landroid/webkit/SslErrorHandler;", "proceed")
    cancel = ("invoke", "Landroid/webkit/SslErrorHandler;", "cancel")
    code = b.dex(
        [
            b.DexClass(
                "Lcom/example/web/Lax;",
                superclass="Landroid/webkit/WebViewClient;",
                methods={"onReceivedSslError": (0x106E, proceed, 0x0002, 0x000E)},
            ),
            b.DexClass(
                "Lcom/example/web/Strict;",
                superclass="Landroid/webkit/WebViewClient;",
                methods={"onReceivedSslError": (0x106E, cancel, 0x0002, 0x000E)},
            ),
        ]
    )
    f = by_key(run(clean_app(dex_files=[code])))["webview_ssl_error_ignored"]
    assert "com.example.web.Lax" in f.evidence and "Strict" not in f.evidence


def test_javascript_interface_is_severe_only_on_old_android(run):
    code = b.dex(method_refs=[("Lcom/example/MyWebView;", "addJavascriptInterface")])
    modern = by_key(run(clean_app(dex_files=[code])))["webview_javascript_interface"]
    assert (modern.severity, modern.confidence) == (Severity.LOW, Confidence.LOW)
    old = by_key(run(clean_app(dex_files=[code], min_sdk=16, target_sdk=34)))
    assert old["webview_javascript_interface"].severity == Severity.HIGH
    assert "CVE-2012-6636" in old["webview_javascript_interface"].description


def test_webview_file_access_settings(run):
    code = b.dex(
        method_refs=[("Landroid/webkit/WebSettings;", "setAllowUniversalAccessFromFileURLs")]
    )
    f = by_key(run(clean_app(dex_files=[code])))["webview_file_access"]
    assert f.confidence == Confidence.LOW


def test_weak_ciphers_need_a_cipher_call_and_a_whole_string(run):
    names = [
        "DES/CBC/PKCS5Padding",
        "AES/ECB/PKCS5Padding",
        "AES/GCM/NoPadding",
        "RC4",
        "DESCRIPTION",
    ]
    cipher = [("Ljavax/crypto/Cipher;", "getInstance")]
    f = by_key(run(clean_app(dex_files=[b.dex(strings=names, method_refs=cipher)])))["weak_cipher"]
    assert "DES/CBC/PKCS5Padding" in f.evidence and "AES/ECB/PKCS5Padding" in f.evidence
    assert "RC4" in f.evidence
    assert "GCM" not in f.evidence and "DESCRIPTION" not in f.evidence
    # The same strings in code that never asks for a cipher are just strings.
    assert run(clean_app(dex_files=[b.dex(strings=names)])).findings == []


def test_several_dex_files_are_all_read(run):
    first = b.dex(strings=["nothing here"])
    second = b.dex(
        [
            b.DexClass(
                "Lcom/example/T;",
                interfaces=(X509_TM,),
                methods={"checkServerTrusted": b.RETURN_VOID},
            )
        ]
    )
    report = run(clean_app(dex_files=[first, second]))
    assert keys(report) == {"trust_all_certificates"}
    assert report.metadata["dex_files"] == 2


# ── Stable identity across builds ────────────────────────────────────────────


def test_the_same_issue_in_the_next_build_is_the_same_finding(run):
    def identity(report):
        return {(f.endpoint, f.param, f.cwe) for f in report.findings}

    v1 = run(clean_app(application={"debuggable": True}, version_name="1.0.0", version_code=1))
    v2 = run(clean_app(application={"debuggable": True}, version_name="1.1.0", version_code=7))
    assert identity(v1) == identity(v2) != set()


# ── Hostile and broken input ─────────────────────────────────────────────────


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


@pytest.mark.parametrize(
    ("data", "says"),
    [
        (b"this is not a zip", "not a ZIP"),
        (_zip({"hello.txt": b"hi"}), "no AndroidManifest.xml"),
        (_zip({"base/manifest/AndroidManifest.xml": b"x", "BundleConfig.pb": b"x"}), "App Bundle"),
        (_zip({"base.apk": b"x", "split_config.en.apk": b"x"}), "contains APK files"),
        (_zip({"AndroidManifest.xml": b'<?xml version="1.0"?><manifest/>'}), "binary"),
        (
            _zip({"AndroidManifest.xml": b"\x03\x00\x08\x00\xff\xff\xff\xff garbage"}),
            "could not be parsed",
        ),
        (_zip({"AndroidManifest.xml": b.axml(b.el("application"))}), "<manifest>"),
        (_zip({"AndroidManifest.xml": b.axml(b.el("manifest"))}), "no package"),
    ],
)
def test_a_file_that_is_not_an_apk_is_refused_with_a_reason(run, data, says):
    with pytest.raises(ApkError, match=says):
        run(data)


def test_too_many_entries_are_refused(run):
    with pytest.raises(ApkError, match="entries"):
        run(
            clean_app(files={f"assets/{i}.txt": b"x" for i in range(30)}),
            limits=Limits(max_entries=20),
        )


def test_an_oversized_entry_makes_its_checks_incomplete_not_clean(run):
    big = b.dex(strings=[STRIPE, "x" * 300_000])
    report = run(clean_app(dex_files=[big]), limits=Limits(max_entry_bytes=100_000))
    assert "secret:stripe_secret_key" not in keys(report)
    for name in (apk_checks.SECRETS, apk_checks.CODE, apk_checks.NETWORK):
        assert report.checks[name]["complete"] is False
        assert "larger than" in report.checks[name]["detail"]
    assert report.checks[apk_checks.MANIFEST]["complete"] is True
    assert report.partial_reason


def test_a_zip_bomb_stops_at_the_read_budget(run):
    files = {f"assets/blob{i}.txt": b"A" * 2_000_000 for i in range(8)}
    data = clean_app(files=files)
    assert len(data) < 200_000  # it compresses to almost nothing
    report = run(data, limits=Limits(max_total_bytes=5_000_000))
    assert report.checks[apk_checks.SECRETS]["complete"] is False
    assert "MB of the archive was read" in report.checks[apk_checks.SECRETS]["detail"]


def test_running_out_of_time_leaves_content_checks_incomplete(run, monkeypatch):
    from app.apk import analyzer, container

    clock = [0.0]
    monkeypatch.setattr(container.time, "monotonic", lambda: clock[0])
    scan = analyzer.content.scan

    def slow_scan(*args, **kw):
        clock[0] += 10_000  # the budget runs out as the content pass begins
        return scan(*args, **kw)

    monkeypatch.setattr(analyzer.content, "scan", slow_scan)
    report = run(clean_app(application={"debuggable": True}, dex_files=[b.dex(strings=[STRIPE])]))
    assert keys(report) == {"debuggable"}  # what was read in time is kept
    assert report.checks[apk_checks.MANIFEST]["complete"] is True
    assert report.checks[apk_checks.SECRETS]["complete"] is False
    assert report.checks[apk_checks.CODE]["complete"] is False
    assert "time limit" in report.partial_reason


def test_no_time_at_all_is_a_refusal_not_an_empty_report(run):
    with pytest.raises(ApkError, match="time limit"):
        run(clean_app(), limits=Limits(seconds=0.0))


def test_a_corrupt_dex_file_is_reported_and_the_rest_still_runs(run):
    report = run(
        clean_app(application={"debuggable": True}, dex_files=[b"dex\n035\x00" + b"\xff" * 200])
    )
    assert "debuggable" in keys(report)
    assert report.checks[apk_checks.MANIFEST]["complete"] is True


def test_a_corrupt_resource_table_does_not_stop_the_analysis(run):
    report = run(clean_app(application={"debuggable": True}, resources=b"\x02\x00\x0c\x00garbage!"))
    assert "debuggable" in keys(report)


def test_damaged_files_never_crash_the_analyser(run, tmp_path):
    """Flip bytes all over a valid APK's parts: the answer is a report or a
    refusal, never an unhandled exception."""
    res = b.Resources()
    ref = res.add("xml", "nsc", "res/xml/nsc.xml")
    label = res.add("string", "app_name", "Fuzz")
    parts = {
        "AndroidManifest.xml": b.axml(
            b.manifest(
                application={"networkSecurityConfig": ref, "label": label, "debuggable": True},
                components=[b.launcher_activity(), b.el("service", name=".S", exported=True)],
            )
        ),
        "resources.arsc": res.build(),
        "res/xml/nsc.xml": _nsc(b.el("base-config", cleartextTrafficPermitted=True)),
        "classes.dex": b.dex(
            [
                b.DexClass(
                    "Lcom/x/T;",
                    interfaces=(X509_TM,),
                    methods={"checkServerTrusted": b.RETURN_VOID},
                )
            ],
            strings=["http://api.example.com", AWS],
            method_refs=[("Ljavax/crypto/Cipher;", "getInstance")],
        ),
    }
    rng = random.Random(20261111)  # noqa: S311 — a fixed seed, not a secret
    path = tmp_path / "fuzz.apk"
    for _ in range(300):
        name = rng.choice(list(parts))
        damaged = bytearray(parts[name])
        for _ in range(rng.randint(1, 12)):
            damaged[rng.randrange(len(damaged))] = rng.randrange(256)
        if rng.random() < 0.2:
            del damaged[rng.randrange(len(damaged)) :]
        path.write_bytes(_zip({**parts, name: bytes(damaged)}))
        try:
            report = analyze(str(path))
        except ApkError:
            continue
        assert set(report.checks) == set(apk_checks.CHECKS)


def test_control_characters_in_the_apps_own_strings_are_dropped(run):
    """A NUL in a name would otherwise reach the database, which refuses it."""
    data = b.apk(
        b.manifest(
            package="com.example\x00.app",
            application={"debuggable": True, "label": "Evil\x00\x07 App"},
            components=[b.el("service", name=".S\x00ync", exported=True)],
        ),
        utf8=False,
    )
    report = run(data)
    assert report.package == "com.example.app" and report.label == "Evil App"
    text = repr([(f.title, f.endpoint, f.param, f.evidence) for f in report.findings])
    assert "\\x00" not in text and "\\x07" not in text
    assert "exported:service:com.example.app.Sync" in keys(report)


def test_a_dex_file_cannot_claim_more_rows_than_the_format_allows():
    from app.apk.dex import MAX_TABLE_ROWS, DexFile

    blob = bytearray(b.dex(method_refs=[("Lcom/x/A;", "m")]) + b"\x00" * 2_000_000)
    blob[0x58:0x5C] = (0xFFFFFFFF).to_bytes(4, "little")  # method_ids_size
    assert DexFile(bytes(blob))._method_count == MAX_TABLE_ROWS


def test_a_sparse_resource_type_is_searched_not_walked():
    """Sparse entries are found by bisection, whatever their number."""
    import struct

    from app.apk.arsc import ResourceTable

    count = 5_000
    pool = b.string_pool(["res/xml/found.xml"])
    pairs = b"".join(struct.pack("<HH", i * 2, 0) for i in range(count))
    entry = struct.pack("<HHI", 8, 0, 0) + struct.pack("<HBBI", 8, 0, 0x03, 0)
    header = 20 + 64
    chunk = (
        struct.pack("<HHI", 0x0201, header, header + len(pairs) + len(entry))
        + struct.pack("<BBHII", 1, 0x01, 0, count, header + len(pairs))
        + struct.pack("<I", 64)
        + b"\x00" * 60
        + pairs
        + entry
    )
    package = struct.pack("<HHI", 0x0200, 288, 288 + len(chunk)) + struct.pack("<I", 0x7F)
    package += b"\x00" * 256 + struct.pack("<IIIII", 0, 0, 0, 0, 0) + chunk
    body = pool + package
    table = ResourceTable(struct.pack("<HHII", 0x0002, 12, 12 + len(body), 1) + body)
    assert table.resolve(0x7F010000 | 4_998) == "res/xml/found.xml"
    assert table.resolve(0x7F010000 | 4_999) is None  # odd indices have no entry


# ── Rules: classification is data ────────────────────────────────────────────


def _everything_wrong() -> bytes:
    """One app that trips a rule of every check."""
    code = b.dex(
        [
            b.DexClass(
                "Lcom/x/T;", interfaces=(X509_TM,), methods={"checkServerTrusted": b.RETURN_VOID}
            ),
            b.DexClass("Lcom/x/H;", interfaces=(HOST_VERIFIER,), methods={"verify": b.RETURN_TRUE}),
        ],
        strings=[
            "http://tracker.adnetwork.com/p",
            AWS,
            STRIPE,
            "DES/CBC/PKCS5Padding",
            "okhttp/3.12.0",
        ],
        method_refs=[
            ("Landroid/webkit/WebView;", "addJavascriptInterface"),
            ("Ljavax/crypto/Cipher;", "getInstance"),
        ],
    )
    cert, key = b.certificate("Android Debug")
    return b.apk(
        b.manifest(
            min_sdk=19,
            target_sdk=27,
            application={"debuggable": True, "allowBackup": True, "testOnly": True},
            permissions=["android.permission.READ_SMS"],
            components=[
                b.el("service", name=".Sync", exported=True),
                b.el(
                    "activity",
                    b.el(
                        "intent-filter", b.el("action", name="a.VIEW"), b.el("data", scheme="myapp")
                    ),
                    name=".Link",
                    exported=True,
                ),
            ],
        ),
        dex_files=[code],
        files={"assets/release.jks": b"\xfe\xed"},
        sign=("v1",),
        cert=cert,
        key=key,
    )


def test_every_finding_belongs_to_a_rule_and_carries_its_classification(run):
    from app.apk import rules
    from app.scanning.cve_feed import CveFeed

    feed = CveFeed([{"product": "okhttp", "cve": "CVE-2099-1", "version_end_excluding": "9.0.0"}])
    report = run(_everything_wrong(), cve_feed=feed)
    assert len(report.findings) >= 16
    seen = set()
    for f in report.findings:
        rule = rules.DEFAULT_BY_ID[rules.rule_id(f.param)]  # KeyError = a finding with no rule
        assert (f.cwe, f.owasp_category, f.test_class) == (rule.cwe, rule.owasp, rule.check), (
            f.param
        )
        seen.add(rule.id)
    assert {"exported", "secret:aws_access_key", "secret:stripe_secret_key", "known_key"} <= seen
    assert {f.test_class for f in report.findings} == set(apk_checks.CHECKS)


def test_rule_ids_are_unique_and_resolve_from_a_findings_param():
    from app.apk import rules

    assert len(rules.DEFAULT_BY_ID) == len(rules.DEFAULT_RULES)
    assert {r.check for r in rules.DEFAULT_RULES} == set(rules.CHECKS)
    assert rules.rule_id("debuggable") == "debuggable"
    assert rules.rule_id("exported:service:com.example.app.Sync") == "exported"
    assert rules.rule_id("known_key:9c01e21ddab27658") == "known_key"
    assert rules.rule_id("secret:aws_access_key") == "secret:aws_access_key"


def test_an_override_changes_a_rules_cwe_and_owasp_category(run):
    from app.apk.rules import ApkRuleOverride

    overrides = {
        "debuggable": ApkRuleOverride(cwe="cwe-215", owasp="M7:2024"),
        "exported": ApkRuleOverride(cwe="CWE-927"),
    }
    data = clean_app(
        application={"debuggable": True}, components=[b.el("service", name=".Sync", exported=True)]
    )
    found = by_key(run(data, rule_overrides=overrides))
    assert (found["debuggable"].cwe, found["debuggable"].owasp_category) == ("CWE-215", "M7:2024")
    exported = found["exported:service:com.example.app.Sync"]
    assert (exported.cwe, exported.owasp_category) == ("CWE-927", "M8:2024")  # OWASP left alone
    # Nothing else about the finding moves: it is still the same rule's finding.
    assert found["debuggable"].endpoint == "apk://com.example.app/AndroidManifest.xml"


def test_a_rule_switched_off_reports_nothing(run):
    from app.apk.rules import ApkRuleOverride

    data = clean_app(
        application={"debuggable": True}, components=[b.el("service", name=".Sync", exported=True)]
    )
    report = run(data, rule_overrides={"exported": ApkRuleOverride(enabled=False)})
    assert keys(report) == {"debuggable"}
    assert report.checks[apk_checks.MANIFEST] == {
        "findings": 1,
        "complete": True,
        "detail": "",
        "notes": [],
    }


def test_overrides_are_validated_and_kept_only_where_they_differ():
    from pydantic import ValidationError

    from app.apk.rules import ApkRuleOverride, canonical

    for bad in ({"cwe": "489"}, {"cwe": "CWE-"}, {"owasp": "<script>"}, {"severity": "low"}):
        with pytest.raises(ValidationError):
            ApkRuleOverride(**bad)
    kept = canonical(
        {
            "debuggable": ApkRuleOverride(cwe="CWE-489", owasp="M8:2024"),  # the defaults: a no-op
            "weak_cipher": ApkRuleOverride(cwe="CWE-326"),
            "min_sdk": ApkRuleOverride(enabled=False),
        }
    )
    assert set(kept) == {"min_sdk", "weak_cipher"}
    assert kept["weak_cipher"] == ApkRuleOverride(cwe="CWE-326", owasp=None, enabled=True)
    with pytest.raises(ValueError, match="Unknown APK rule"):
        canonical({"no_such_rule": ApkRuleOverride(cwe="CWE-1")})


# ── Bundled libraries and known CVEs ─────────────────────────────────────────


def _feed(*entries):
    from app.scanning.cve_feed import CveFeed

    return CveFeed(list(entries))


def _cve(name: str, cve: str = "CVE-2099-0001", **over) -> dict:
    entry = {
        "match_tokens": [name],
        "cve": cve,
        "severity": "high",
        "version_end_excluding": "2.0.0",
    }
    entry.update(over)
    return entry


def test_libraries_are_identified_from_the_markers_a_build_leaves(run):
    native = (
        b"\x7fELF"
        + b"\x00" * 32
        + b"OpenSSL 1.1.1k  25 Mar 2021\x00"
        + b"deflate 1.2.11 Copyright 1995\x00"
    )
    report = run(
        clean_app(
            dex_files=[b.dex(strings=["okhttp/4.9.0", "BouncyCastle Security Provider v1.68"])],
            files={
                "META-INF/androidx.core_core.version": b"1.9.0\n",
                "META-INF/kotlinx_coroutines_core.version": b"1.8.1",
                "META-INF/maven/com.google.code.gson/gson/pom.properties": (
                    b"#Generated\nversion=2.8.5\ngroupId=com.google.code.gson\nartifactId=gson\n"
                ),
                "play-services-basement.properties": (
                    b"version=18.1.0\nclient=play-services-basement\n"
                ),
                "lib/arm64-v8a/libcrypto.so": native,
                # Not versions: ignored rather than guessed at.
                "META-INF/androidx.broken_broken.version": b"task ':broken' property 'version'",
                "META-INF/empty_empty.version": b"",
            },
        )
    )
    found = {(lib["name"], lib["version"]) for lib in report.metadata["libraries"]}
    assert found == {
        ("androidx.core:core", "1.9.0"),
        ("org.jetbrains.kotlinx:kotlinx-coroutines-core", "1.8.1"),
        ("com.google.code.gson:gson", "2.8.5"),
        ("com.google.android.gms:play-services-basement", "18.1.0"),
        ("OkHttp", "4.9.0"),
        ("Bouncy Castle", "1.68"),
        ("OpenSSL", "1.1.1k"),
        ("zlib", "1.2.11"),
    }
    assert report.metadata["library_count"] == 8
    sources = {lib["name"]: lib["source"] for lib in report.metadata["libraries"]}
    assert sources["OpenSSL"] == "lib/arm64-v8a/libcrypto.so"
    assert sources["androidx.core:core"] == "META-INF/androidx.core_core.version"


def test_a_library_is_matched_by_coordinate_or_by_a_distinctive_name(run):
    files = {
        "META-INF/androidx.core_core.version": b"1.9.0",
        "META-INF/maven/com.google.code.gson/gson/pom.properties": b"version=2.8.5\n",
    }
    data = clean_app(files=files)
    by_coordinate = by_key(run(data, cve_feed=_feed(_cve("androidx.core:core"))))
    assert set(by_coordinate) == {"vulnerable_component:androidx.core:core:CVE-2099-0001"}
    by_name = by_key(run(data, cve_feed=_feed(_cve("gson", version_end_excluding="2.8.9"))))
    assert set(by_name) == {"vulnerable_component:com.google.code.gson:gson:CVE-2099-0001"}
    # "core" names half the libraries there are: an entry for some product called
    # core does not hit androidx.core:core.
    assert (
        run(
            data,
            cve_feed=_feed(
                _cve("core"),
                {"product": "core server", "cve": "CVE-2099-2", "version_end_excluding": "9"},
            ),
        ).findings
        == []
    )


def test_only_affected_versions_are_reported(run):
    data = clean_app(dex_files=[b.dex(strings=["okhttp/4.9.2"])])
    feed = _feed(
        {"product": "okhttp", "cve": "CVE-2099-0001", "version_end_excluding": "4.9.2"},
        {
            "product": "okhttp",
            "cve": "CVE-2099-0002",
            "version_start_including": "4.0.0",
            "version_end_including": "4.9.2",
        },
        {"product": "okhttp", "cve": "CVE-2099-0003", "affected": ["3.12.0"]},
        {"product": "okhttp", "cve": "CVE-2099-0004"},  # no versions: never matched on name alone
    )
    assert keys(run(data, cve_feed=feed)) == {"vulnerable_component:OkHttp:CVE-2099-0002"}


def test_a_letter_at_the_end_of_a_version_counts(run):
    def openssl(version: str) -> bytes:
        lib = b"\x00" * 16 + f"OpenSSL {version}  25 Mar 2021".encode() + b"\x00"
        return clean_app(files={"lib/arm64-v8a/libssl.so": lib})

    feed = _feed(
        {
            "product": "openssl",
            "cve": "CVE-2099-0711",
            "version_start_including": "1.1.1",
            "version_end_excluding": "1.1.1l",
        }
    )
    assert keys(run(openssl("1.1.1k"), cve_feed=feed)) == {
        "vulnerable_component:OpenSSL:CVE-2099-0711"
    }
    assert run(openssl("1.1.1l"), cve_feed=feed).findings == []
    assert run(openssl("1.1.1w"), cve_feed=feed).findings == []
    assert keys(run(openssl("1.1.1"), cve_feed=feed)) == {
        "vulnerable_component:OpenSSL:CVE-2099-0711"
    }


def test_a_cve_finding_carries_the_feeds_rating_and_the_rules_classification(run):
    from app.apk.rules import ApkRuleOverride

    data = clean_app(dex_files=[b.dex(strings=["okhttp/3.12.0"])])
    entry = {
        "product": "okhttp",
        "cve": "cve-2099-0001",
        "severity": "critical",
        "cwe": "CWE-295",
        "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "summary": "Hostname verification can be bypassed.",
        "version_end_excluding": "4.9.2",
    }
    (f,) = run(data, cve_feed=_feed(entry)).findings
    assert f.title == "Known-vulnerable library: OkHttp 3.12.0 (cve-2099-0001)"
    assert (f.severity, f.confidence, f.cwe, f.owasp_category) == (
        Severity.CRITICAL,
        Confidence.MEDIUM,
        "CWE-295",  # the CVE's own weakness
        "M2:2024",
    )
    assert f.cve == "cve-2099-0001" and f.test_class == apk_checks.COMPONENTS
    assert "Hostname verification can be bypassed." in f.description
    assert "identified from classes.dex" in f.evidence
    assert "4.9.2 is the first that is not affected" in f.remediation

    # A feed entry without a CWE falls back to the rule's; an operator's CWE wins over both.
    (plain,) = run(data, cve_feed=_feed({**entry, "cwe": ""})).findings
    assert plain.cwe == "CWE-1395"
    overrides = {"vulnerable_component": ApkRuleOverride(cwe="CWE-1104")}
    (forced,) = run(data, cve_feed=_feed(entry), rule_overrides=overrides).findings
    assert forced.cwe == "CWE-1104"
    off = {"vulnerable_component": ApkRuleOverride(enabled=False)}
    assert run(data, cve_feed=_feed(entry), rule_overrides=off).findings == []


def test_without_a_feed_the_component_check_is_skipped_not_clean(run):
    report = run(clean_app(files={"META-INF/androidx.core_core.version": b"1.9.0"}))
    check = report.checks[apk_checks.COMPONENTS]
    assert check["skipped"] is True and check["complete"] is True and check["findings"] == 0
    assert "the 1 libraries identified were not checked" in check["notes"][0]
    assert report.partial_reason == ""

    with_feed = run(clean_app(), cve_feed=_feed())
    assert "skipped" not in with_feed.checks[apk_checks.COMPONENTS]
    assert "No library with a version marker" in with_feed.checks[apk_checks.COMPONENTS]["notes"][0]


def test_many_cves_are_capped_and_the_rest_counted(run):
    feed = _feed(
        *[
            {"product": "okhttp", "cve": f"CVE-2099-{i:04d}", "version_end_excluding": "9"}
            for i in range(75)
        ]
    )
    report = run(clean_app(dex_files=[b.dex(strings=["okhttp/3.12.0"])]), cve_feed=feed)
    assert len(report.findings) == apk_checks.MAX_CVE_FINDINGS
    assert "15 more known CVE(s)" in report.checks[apk_checks.COMPONENTS]["notes"][0]
