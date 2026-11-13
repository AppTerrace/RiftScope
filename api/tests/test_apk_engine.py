"""The APK analyser, on real APK files built for the purpose (tests/apk_builder.py).

Each test switches on one thing in an otherwise clean app and expects exactly
the finding for it — or, for the safe variants, no finding at all.
"""

from __future__ import annotations

import io
import random
import zipfile

import pytest

from app.apk import ApkError, Limits, analyze, rules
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


def _key(param: str) -> str:
    # A credential is one finding per value (secret:<kind>:<hash of it>). The
    # tests that ask which kinds were found go by the kind.
    return rules.rule_id(param) if param.startswith("secret:") else param


def by_key(report) -> dict:
    return {_key(f.param): f for f in report.findings}


def keys(report) -> set[str]:
    return set(by_key(report))


def secrets_of(report, kind: str) -> list:
    """The findings for credentials of one kind: one per distinct value."""
    return [f for f in report.findings if rules.rule_id(f.param) == f"secret:{kind}"]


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
    assert (report.min_sdk, report.target_sdk) == (26, 35)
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
    assert not keys(run(clean_app(components=provider, target_sdk=35)))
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
    current = apk_checks.TARGET_SDK_REQUIRED
    assert not {"target_sdk", "min_sdk"} & keys(run(clean_app(min_sdk=24, target_sdk=current)))
    # Behind the store's requirement, and not so old that the network defaults
    # are gone: reported, lower.
    behind = by_key(run(clean_app(min_sdk=24, target_sdk=current - 1)))["target_sdk"]
    assert behind.severity == Severity.LOW
    assert f"API {current}" in behind.description
    assert by_key(run(clean_app(min_sdk=24, target_sdk=31)))["target_sdk"].severity == Severity.LOW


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
    # A bare "RC4" is a word, not a transformation: it is reported only where
    # it is what Cipher.getInstance is called with (the tests further down).
    assert "RC4" not in f.evidence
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
        # Said, so that what the rule reported for an earlier build is not
        # taken as gone: it was not asked about (app/apk/scope.py).
        "disabled_rules": ["exported"],
    }
    from app.apk.scope import looked

    manifest = report.checks[apk_checks.MANIFEST]
    assert looked(manifest, "debuggable") is True
    assert looked(manifest, "exported:service:com.example.app.Sync") is False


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

    entry = {"product": "okhttp", "cve": "CVE-2099-0001", "version_end_excluding": "9"}
    with_feed = run(clean_app(), cve_feed=_feed(entry))
    assert "skipped" not in with_feed.checks[apk_checks.COMPONENTS]
    assert "No library with a version marker" in with_feed.checks[apk_checks.COMPONENTS]["notes"][0]

    # A feed with nothing in it (an import that went wrong) checks nothing either.
    empty = run(
        clean_app(files={"META-INF/androidx.core_core.version": b"1.9.0"}), cve_feed=_feed()
    )
    check = empty.checks[apk_checks.COMPONENTS]
    assert check["skipped"] is True and "has no entries" in check["notes"][0]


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


# ── What a second review found ───────────────────────────────────────────────
#
# Each of these was a case the analysis got wrong: a secret it walked past, a
# verdict that did not follow the platform, a check that called itself
# complete without having looked.

SENDGRID = "SG." + "aB3_" * 5 + "xy" + "." + "Zz9-" * 10 + "abc"  # 69 characters, always
STRIPE = "sk_live_51H" + "a1B2c3D4" * 12  # 107 characters, as issued today


def _secret_kinds(report) -> set[str]:
    return {k.split(":", 1)[1] for k in keys(report) if k.startswith("secret:")}


@pytest.mark.parametrize("utf8", [True, False])
def test_a_key_is_found_whatever_its_length_reads_as(run, utf8):
    # A string table writes a string's length in front of it. 69 is "E" and 107
    # is "k": a letter before the key, which is not the middle of a word.
    assert len(SENDGRID) == 69 and len(STRIPE) == 107
    in_code = run(clean_app(dex_files=[b.dex(strings=[SENDGRID, STRIPE])]))
    assert _secret_kinds(in_code) == {"sendgrid_key", "stripe_secret_key"}

    res = b.Resources()
    res.add("string", "mail_key", SENDGRID)
    res.add("string", "pay_key", STRIPE)
    in_resources = run(clean_app(resources=res.build(utf8=utf8)))
    assert _secret_kinds(in_resources) == {"sendgrid_key", "stripe_secret_key"}

    # In the middle of a longer word it still is not a key.
    inside = run(clean_app(files={"assets/notes.txt": b"task_live_" + b"a1B2c3D4" * 4}))
    assert _secret_kinds(inside) == set()


def test_a_credential_in_a_url_is_masked_on_both_sides_and_samples_are_told_apart(run):
    token = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"
    report = run(
        clean_app(
            dex_files=[
                b.dex(
                    strings=[
                        f"https://{token}:X@acme.freshdesk.com/api/v2/tickets",
                        "https://deploy:S3cr3tPw@registry.myexampleshop.com/v2/",
                        "http://admin:hunter22@10.1.2.3/",
                        "https://user:password@api.acme-corp.com/",  # a sample
                        "https://bob:hunter2pw@docs.example.com/",  # a sample host
                    ]
                )
            ]
        )
    )
    # Three logins: three findings, each with its own masked value.
    found = secrets_of(report, "url_credentials")
    assert len(found) == 3 and len({f.param for f in found}) == 3
    evidence = "\n".join(f.evidence for f in found)
    assert token not in evidence and "S3cr3tPw" not in evidence and "hunter22" not in evidence
    assert "https://9f8e…(32 characters):••••@acme.freshdesk.com" in evidence
    assert "deploy:••••@registry.myexampleshop.com" in evidence
    assert "admin:••••@10.1.2.3" in evidence
    assert "api.acme-corp.com" not in evidence and "docs.example.com" not in evidence
    # Nor does a URL keep its user and password where the endpoints are listed.
    assert all("@" not in url for url, _ in report.urls)


def test_a_url_whose_path_is_the_secret_is_listed_by_its_host_only(run):
    hook = "https://hooks.slack.com/services/T01ABCDEF/B01ABCDEF/aB3dE6gH9jK2mN5pQ8sT1vW4"
    report = run(clean_app(dex_files=[b.dex(strings=[hook])]))
    assert "secret:slack_webhook" in keys(report)
    assert [url for url, _ in report.urls] == ["https://hooks.slack.com"]


def test_the_projects_own_backend_is_recognised_behind_a_login_and_by_address(run):
    report = run(
        clean_app(
            dex_files=[
                b.dex(
                    strings=[
                        "http://svc:Sup3rS3cret@api.acme.com/v1/login",
                        "http://10.0.2.25/api",  # not the emulator's 10.0.2.2
                        "http://devbox/api",
                    ]
                )
            ]
        ),
        target_hosts=["api.acme.com", "10.0.2.25", "devbox"],
    )
    f = by_key(report)["cleartext_urls"]
    assert f.severity == Severity.MEDIUM
    assert report.metadata["cleartext_hosts"] == ["10.0.2.25", "api.acme.com", "devbox"]


def test_with_a_network_security_config_the_manifest_switch_is_not_what_counts(run):
    # Declared, and silent about cleartext: the platform ignores
    # usesCleartextTraffic and applies the default of the targeted API level.
    silent = _nsc(b.el("base-config"))
    modern = run(_with_nsc(silent, application={"usesCleartextTraffic": True}))
    assert "cleartext_allowed" not in keys(modern)

    old = run(_with_nsc(silent, application={"usesCleartextTraffic": False}, target_sdk=27))
    f = by_key(old)["cleartext_allowed"]
    assert "targetSdkVersion is 27" in f.evidence

    # Below Android 7.0 the configuration is not read at all.
    legacy = run(
        _with_nsc(
            _nsc(b.el("base-config", cleartextTrafficPermitted=False)),
            application={"usesCleartextTraffic": True},
            min_sdk=21,
        )
    )
    assert "Android below 7.0" in by_key(legacy)["cleartext_allowed"].evidence


def test_a_config_without_trust_anchors_trusts_user_cas_below_api_24(run):
    report = run(_with_nsc(_nsc(b.el("base-config")), min_sdk=21, target_sdk=23))
    f = by_key(report)["user_ca_trusted"]
    assert f.severity == Severity.LOW and "no <trust-anchors>" in f.evidence
    system_only = _nsc(
        b.el("base-config", b.el("trust-anchors", b.el("certificates", src="system")))
    )
    assert "user_ca_trusted" not in keys(run(_with_nsc(system_only, min_sdk=21, target_sdk=23)))
    assert "user_ca_trusted" not in keys(run(_with_nsc(_nsc(b.el("base-config")))))


def test_an_attribute_is_what_its_id_says_whatever_it_is_called(run, monkeypatch):
    # The platform reads an attribute by its resource id. A manifest that
    # writes another name over android:debuggable is still debuggable.
    monkeypatch.setitem(b.ATTR_IDS, "zz1", 0x0101000F)  # debuggable
    monkeypatch.setitem(b.ATTR_IDS, "zz2", 0x01010010)  # exported
    report = run(
        clean_app(application={"zz1": True}, components=[b.el("service", name=".S", zz2=True)])
    )
    assert {"debuggable", "exported:service:com.example.app.S"} <= keys(report)
    assert report.metadata["flags"]["debuggable"] is True


def test_resource_strings_that_could_not_be_read_leave_two_checks_open(run):
    res = b.Resources()
    res.add("string", "maps_key", "AIzaSy" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q")
    table = bytearray(res.build())
    table[0:2] = b"\x00\x00"  # not a resource table any more
    report = run(clean_app(resources=bytes(table)))
    assert report.findings == []
    for name in (apk_checks.SECRETS, apk_checks.NETWORK):
        assert report.checks[name]["complete"] is False
        assert "resource strings were not searched" in report.checks[name]["detail"]


def test_a_manifest_value_that_could_not_be_read_is_not_guessed(run):
    missing = b.Ref(0x7F050099)  # no such resource
    cleartext = run(clean_app(application={"usesCleartextTraffic": missing}))
    assert cleartext.checks[apk_checks.NETWORK]["complete"] is False

    sdk = run(b.apk(b.manifest(min_sdk=missing, target_sdk=missing)))
    assert sdk.findings == []  # not "targets API 1"
    assert sdk.checks[apk_checks.MANIFEST]["complete"] is False
    assert sdk.checks[apk_checks.NETWORK]["complete"] is False

    level = run(
        clean_app(
            declared={"com.example.app.SYNC": missing},
            components=[
                b.launcher_activity(),
                b.el("service", name=".Sync", exported=True, permission="com.example.app.SYNC"),
            ],
        )
    )
    assert not any(k.startswith("exported:") for k in keys(level))
    assert level.checks[apk_checks.MANIFEST]["complete"] is False


def test_a_damaged_signature_block_is_not_a_clean_signature(run):
    cert, key = b.certificate("Android Debug")
    good = b.apk(b.manifest(), sign=("v2",), cert=cert, key=key)
    assert any(k.startswith("known_key:") for k in keys(run(good)))

    bad = bytearray(good)
    at = good.find((0x7109871A).to_bytes(4, "little"))
    bad[at + 4 : at + 8] = (0xFFFFFF).to_bytes(4, "little")  # a length that runs off the end
    report = run(bytes(bad))
    assert report.metadata["signing"]["certificates"] == []
    assert report.checks[apk_checks.SIGNING]["complete"] is False


def test_a_cap_leaves_what_is_beyond_it_unjudged(run):
    from app.apk.scope import looked

    def build(names):
        return b.apk(
            b.manifest(components=[b.el("activity", name=f".{n}", exported=True) for n in names])
        )

    first = [f"B{i:02d}" for i in range(apk_checks.MAX_COMPONENT_FINDINGS)]
    before = run(build(first))
    after = run(build(["A00", *first]))  # one more, and it sorts first
    dropped = keys(before) - keys(after)
    assert dropped == {"exported:activity:com.example.app.B24"}
    entry = after.checks[apk_checks.MANIFEST]
    assert entry["complete"] is True and entry["capped"] == ["exported:activity:"]
    # Still exported, only not reported one by one: not gone. Anything else is.
    assert looked(entry, "exported:activity:com.example.app.B24") is False
    assert looked(entry, "debuggable") is True
    assert "capped" not in before.checks[apk_checks.MANIFEST]


def test_a_disabled_application_exports_nothing_and_a_launcher_is_one_filter(run):
    service = b.el("service", name=".Sync", exported=True)
    off = run(clean_app(application={"enabled": False}, components=[service]))
    assert not any(k.startswith("exported:") for k in keys(off))

    # MAIN in one filter and LAUNCHER in another is a deep-link target, not the launcher.
    split = b.el(
        "activity",
        b.el("intent-filter", b.el("action", name="android.intent.action.MAIN")),
        b.el(
            "intent-filter",
            b.el("action", name="android.intent.action.VIEW"),
            b.el("category", name="android.intent.category.LAUNCHER"),
            b.el("data", scheme="myapp"),
        ),
        name=".Deep",
        exported=True,
    )
    assert "exported:activity:com.example.app.Deep" in keys(run(clean_app(components=[split])))


def test_a_library_named_by_two_markers_is_one_library(run):
    pom = b"groupId=com.squareup.okhttp3\nartifactId=okhttp\nversion=4.9.0\n"
    feed = _feed(
        {
            "cve": "CVE-2021-0341",
            "match_tokens": ["okhttp", "com.squareup.okhttp3:okhttp"],
            "version_end_excluding": "4.9.2",
        }
    )
    report = run(
        clean_app(
            dex_files=[b.dex(strings=["okhttp/4.9.0"])],
            files={"META-INF/maven/com.squareup.okhttp3/okhttp/pom.properties": pom},
        ),
        cve_feed=feed,
    )
    assert [k for k in keys(report) if k.startswith("vulnerable_component:")] == [
        "vulnerable_component:com.squareup.okhttp3:okhttp:CVE-2021-0341"
    ]


def test_openssl_patch_letters_past_z_are_read_and_ordered(run):
    feed = _feed(
        {
            "cve": "CVE-2022-0778",
            "product": "openssl",
            "version_start_including": "1.0.2",
            "version_end_excluding": "1.0.2zd",
        },
        {
            "cve": "CVE-2023-0286",
            "product": "openssl",
            "version_start_including": "1.0.2",
            "version_end_excluding": "1.0.2zg",
        },
    )

    def cves(banner: bytes) -> set[str]:
        lib = {"lib/arm64-v8a/libcrypto.so": b"\x7fELF\x00" + banner + b"\x00"}
        return {f.cve for f in run(clean_app(files=lib), cve_feed=feed).findings}

    assert cves(b"OpenSSL 1.0.2u  20 Dec 2019") == {"CVE-2022-0778", "CVE-2023-0286"}
    assert cves(b"OpenSSL 1.0.2zf  21 Jun 2022") == {"CVE-2023-0286"}
    assert cves(b"OpenSSL 1.0.2zg  7 Feb 2023") == set()


@pytest.mark.parametrize(
    ("version", "bounds", "affected"),
    [
        ("4.9", {"version_end_excluding": "4.9.0"}, False),  # the same version
        ("4.0", {"version_start_including": "4.0.0", "version_end_excluding": "4.9.2"}, True),
        ("4.9.0-RC1", {"version_end_excluding": "4.9.0"}, True),  # not yet the fix
        ("1.4.0-alpha01", {"version_end_excluding": "1.4.0"}, True),
        ("1.1.1k-fips", {"version_end_excluding": "1.1.1k"}, False),
        ("32.0.0-android", {"version_end_excluding": "32.0.0"}, False),
        ("31.1-android", {"version_end_excluding": "32.0.0-android"}, True),
        ("1.1.1k", {"version_end_excluding": "1.1.1l"}, True),
        ("1.2", {"affected": "1.2.1"}, False),  # a bare string is one version, not text to search
    ],
)
def test_library_versions_are_compared_as_versions(version, bounds, affected):
    feed = _feed({"cve": "CVE-2099-0001", "product": "lib", **bounds})
    assert bool(feed.match_component(("lib",), version, "lib")) is affected


def test_a_path_keeps_its_brackets_and_loses_what_looks_like_a_key():
    from app.apk.endpoints import EndpointSet

    found = EndpointSet()
    for url in (
        "https://api.acme.com/items(1)",
        'https://api.acme.com/login").',
        "https://api.acme.com/search?tags[]=a&q=1",
        "https://api.telegram.org/bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/sendMessage",
    ):
        assert found.add_url(url)
    hosts = {h["host"]: h for h in found.as_dict()["hosts"]}
    acme = {p["path"]: p for p in hosts["api.acme.com"]["paths"]}
    assert {"/items(1)", "/login", "/search"} <= set(acme)
    assert acme["/search"]["params"] == ["tags[]", "q"]
    assert [p["path"] for p in hosts["api.telegram.org"]["paths"]] == ["/{token}/sendMessage"]


# ── A file made to be misread, or to cost more than it should ────────────────


def _uleb(n: int) -> bytes:
    out = b""
    while True:
        byte, n = n & 0x7F, n >> 7
        if not n:
            return out + bytes([byte])
        out += bytes([byte | 0x80])


def _shared_members_dex(classes: int, members: int = 20_000) -> bytes:
    """``classes`` classes that each "define" verify(), all pointing at one
    member list of ``members`` methods: a few kilobytes that ask for
    classes × members steps."""
    import struct

    names = [b"L%05x;" % i for i in range(classes)] + [b"verify"]
    string_ids = 0x70
    type_ids = string_ids + 4 * len(names)
    method_ids = type_ids + 4 * classes
    class_defs = method_ids + 8 * classes
    data_off = class_defs + 32 * classes
    data, offsets = b"", []
    for name in names:
        offsets.append(data_off + len(data))
        data += _uleb(len(name)) + name + b"\x00"
    class_data = data_off + len(data)
    data += _uleb(0) * 3 + _uleb(members) + b"\x00\x01\x00" * members
    tables = b"".join(struct.pack("<I", o) for o in offsets)
    tables += b"".join(struct.pack("<I", i) for i in range(classes))
    tables += b"".join(struct.pack("<HHI", i, 0, classes) for i in range(classes))
    tables += b"".join(
        struct.pack("<8I", i, 1, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, class_data, 0)
        for i in range(classes)
    )
    size = data_off + len(data)
    head = b"dex\n035\x00" + b"\x00" * 24 + struct.pack("<III", size, 0x70, 0x12345678)
    head += struct.pack("<III", 0, 0, 0)
    head += struct.pack(
        "<12I", len(names), string_ids, classes, type_ids, 0, 0, 0, 0, classes, method_ids,
        classes, class_defs,
    )  # fmt: skip
    return head + struct.pack("<II", len(data), data_off) + tables + data


def test_code_that_claims_more_than_it_holds_is_not_walked_for_ever(run):
    import time

    started = time.monotonic()
    report = run(clean_app(dex_files=[_shared_members_dex(4_000)]))
    # Without a budget this is 4,000 × 20,000 steps: minutes, whatever the
    # analysis time limit says.
    assert time.monotonic() - started < 20
    check = report.checks[apk_checks.CODE]
    assert check["complete"] is False and "more members than the file defines" in check["detail"]


def test_one_long_string_named_many_times_is_held_once(run):
    import struct
    import tracemalloc

    none = 0xFFFFFFFF
    attrs = 4_000
    small = ["manifest", "package", "com.example.app", "a"]
    body, offsets = b"", []
    for text in small:
        offsets.append(len(body))
        body += struct.pack("<H", len(text)) + text.encode("utf-16-le") + b"\x00\x00"
    big, chars = len(body), 128 * 1024
    body += struct.pack("<HH", 0x8000 | (chars >> 16), chars & 0xFFFF)
    body += ("一" * chars).encode("utf-16-le") + b"\x00\x00"
    count = len(small) + attrs
    start = 28 + 4 * count
    pool = struct.pack("<HHIIIIII", 1, 28, start + len(body), count, 0, 0, start, 0)
    pool += b"".join(struct.pack("<I", o) for o in offsets) + struct.pack("<I", big) * attrs + body

    def open_tag(tag: int, items: list[tuple[int, int, int, int]]) -> bytes:
        packed = b"".join(
            struct.pack("<IIIHBBI", none, n, raw, 8, 0, t, d) for n, raw, t, d in items
        )
        return (
            struct.pack("<HHI", 0x0102, 16, 36 + len(packed))
            + struct.pack("<II", 1, none)
            + struct.pack("<IIHHHHHH", none, tag, 20, 20, len(items), 0, 0, 0)
            + packed
        )

    def close_tag(tag: int) -> bytes:
        return struct.pack("<HHI", 0x0103, 16, 24) + struct.pack("<IIII", 1, none, none, tag)

    chunks = open_tag(0, [(1, 2, 3, 2)])  # <manifest package="com.example.app">
    chunks += open_tag(3, [(3, len(small) + i, 0x10, 0) for i in range(attrs)]) + close_tag(3)
    chunks += close_tag(0)
    document = pool + chunks
    manifest = struct.pack("<HHI", 3, 8, 8 + len(document)) + document
    assert len(manifest) < 400_000

    tracemalloc.start()
    try:
        report = run(b.apk(manifest))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert report.package == "com.example.app"
    # 4,000 copies of the string would be a gigabyte.
    assert peak < 64 * 1024 * 1024


def test_an_archive_of_nothing_but_entries_is_refused_before_it_is_read(tmp_path):
    import struct

    from app.apk.container import ApkArchive

    record = struct.pack(
        "<4s6H3L5H2L", b"PK\x01\x02", 20, 20, 0, 0, 0, 0x21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    )
    directory = record * 3_000
    end = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 3_000, 3_000, len(directory), 0, 0)
    path = tmp_path / "entries.apk"
    path.write_bytes(directory + end)
    with pytest.raises(ApkError, match="more than 2000 entries"):
        ApkArchive(str(path), Limits(max_entries=2_000))


def test_a_zip_this_reader_does_not_know_is_refused_not_crashed_on(run):
    data = bytearray(clean_app(sign=()))
    at = data.rfind(b"PK\x01\x02")
    data[at + 6 : at + 8] = (99).to_bytes(2, "little")  # "version needed": 9.9
    with pytest.raises(ApkError):
        run(bytes(data))


def test_parts_cut_short_are_not_read_as_clean(run):
    trust_all = b.DexClass(
        "Lcom/example/app/TrustAll;",
        interfaces=(X509_TM,),
        methods={"checkServerTrusted": (0x0E,)},
    )
    code = b.dex([trust_all])
    assert "trust_all_certificates" in keys(run(clean_app(dex_files=[code])))
    cut = run(clean_app(dex_files=[code[:-1]]))
    assert cut.checks[apk_checks.CODE]["complete"] is False
    assert "header says" in cut.checks[apk_checks.CODE]["detail"]

    service = b.el("service", name=".Sync", exported=True)
    manifest = b.axml(b.manifest(components=[b.launcher_activity(), service]))
    whole = run(b.apk(manifest))
    assert "exported:service:com.example.app.Sync" in keys(whole)
    shorter = run(b.apk(manifest[: len(manifest) - 150]))
    assert shorter.checks[apk_checks.MANIFEST]["complete"] is False
    assert "stops before its end" in shorter.checks[apk_checks.MANIFEST]["detail"]

    nsc = _nsc(b.el("base-config", cleartextTrafficPermitted=True))
    assert "cleartext_allowed" in keys(run(_with_nsc(nsc)))
    half = run(_with_nsc(nsc[: len(nsc) - 60]))
    assert half.checks[apk_checks.NETWORK]["complete"] is False


def test_a_decoy_attribute_does_not_hide_the_real_one(run, monkeypatch):
    # The platform reads android:exported by its id. An attribute that only
    # has the name — here with another attribute's id — is not it.
    monkeypatch.setitem(b.ATTR_IDS, "exported", 0x01010002)  # android:icon's id
    monkeypatch.setitem(b.ATTR_IDS, "zz", 0x01010010)  # the real android:exported
    service = b.el("service", name=".Sync", exported=False, zz=True)
    assert "exported:service:com.example.app.Sync" in keys(run(clean_app(components=[service])))

    # Nor one with the name and no id at all, standing in front of the real one.
    monkeypatch.delitem(b.ATTR_IDS, "debuggable")
    monkeypatch.setitem(b.ATTR_IDS, "zy", 0x0101000F)  # the real android:debuggable
    assert "debuggable" in keys(run(clean_app(application={"debuggable": False, "zy": True})))


def test_a_flag_is_true_in_every_form_the_platform_takes_for_true(run):
    assert "debuggable" in keys(run(clean_app(application={"debuggable": "1"})))
    assert "debuggable" in keys(run(clean_app(application={"debuggable": 1})))  # an integer
    assert "debuggable" not in keys(run(clean_app(application={"debuggable": "0"})))


def test_more_components_than_are_read_leaves_the_check_open(run, monkeypatch):
    from app.apk import manifest as manifest_model

    monkeypatch.setattr(manifest_model, "MAX_COMPONENTS", 5)
    plain = [b.el("activity", name=f".A{i}") for i in range(5)]
    provider = b.el("provider", name=".Files", authorities="com.example.app.files", exported=True)
    report = run(clean_app(components=[*plain, provider]))
    assert report.checks[apk_checks.MANIFEST]["complete"] is False
    assert "more than 5 components" in report.checks[apk_checks.MANIFEST]["detail"]


def test_a_signing_block_that_cannot_be_read_is_not_an_unsigned_app(run):
    cert, key = b.certificate("Android Debug")
    good = b.apk(b.manifest(), sign=("v2",), cert=cert, key=key)
    bad = bytearray(good)
    magic = good.rfind(b"APK Sig Block 42")
    bad[magic - 8 : magic] = (10).to_bytes(8, "little")  # a size no block has
    report = run(bytes(bad))
    assert "unsigned" not in keys(report)
    check = report.checks[apk_checks.SIGNING]
    assert check["complete"] is False and "APK Signing Block could not be read" in check["detail"]


def test_a_value_given_again_for_newer_android_is_the_one_in_force():
    from app.apk.arsc import _sdk_only

    def config(sdk: int = 0, density: int = 0) -> bytes:
        import struct

        # After the size field: imsi, locale, screen type (… density), input,
        # screen size, then sdkVersion and minorVersion.
        return struct.pack("<IIHHIIHH", 0, 0, 0, density, 0, 0, sdk, 0)

    assert _sdk_only(config()) == 0  # the default
    assert _sdk_only(config(sdk=23)) == 23  # values-v23
    assert _sdk_only(config(sdk=23, density=480)) == 0  # values-xxhdpi-v23: not for every device


# ── What the November 2026 review found: time, memory, and "not looked" ──────


def _dex_time_bomb(n_classes: int = 65_536) -> bytes:
    """A DEX whose 65,536 type names each point into 64 kB of invalid UTF-8,
    and whose classes share one list of 256 interfaces: every class costs a
    great deal to read once the string cache is full."""
    import struct

    n_types = 65_536
    n_strings = n_types + 1
    string_ids = 0x70
    type_ids = string_ids + n_strings * 4
    method_ids = type_ids + n_types * 4
    class_defs = method_ids + 8
    type_list = class_defs + n_classes * 32
    tlist = struct.pack("<I", 256) + b"".join(struct.pack("<H", 60_000 + i) for i in range(256))
    verify_at = type_list + len(tlist)
    verify = b"\x06verify\x00"
    blob_at = verify_at + len(verify)
    blob = b"\x80" * (n_types + 5 + 65_536 + 16)
    total = blob_at + len(blob)
    header = bytearray(0x70)
    header[:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 0x20, total)
    struct.pack_into(
        "<12I", header, 0x38, n_strings, string_ids, n_types, type_ids, 0, 0, 0, 0, 1, method_ids,
        n_classes, class_defs,
    )  # fmt: skip
    sids = b"".join(struct.pack("<I", blob_at + i) for i in range(n_types))
    sids += struct.pack("<I", verify_at)
    tids = b"".join(struct.pack("<I", i) for i in range(n_types))
    mids = struct.pack("<HHI", 0, 0, n_types)
    cdefs = b"".join(
        struct.pack(
            "<8I",
            i % n_types,
            0,
            (i * 7 + 3000) % n_types,
            type_list if i >= 600 else 0,
            0,
            0,
            0,
            0,
        )
        for i in range(n_classes)
    )
    data = bytes(header) + sids + tids + mids + cdefs + tlist + verify + blob
    assert len(data) == total
    return data


def test_a_dex_made_to_cost_minutes_is_read_in_seconds_and_said_to_be_unread() -> None:
    """Under three megabytes (half a megabyte in the archive) held one analysis
    slot for 464 seconds against a limit of 120."""
    import time

    from app.apk import content

    data = _dex_time_bomb()
    asked = 0

    def deadline() -> None:
        nonlocal asked
        asked += 1

    started = time.monotonic()
    problems = content._scan_dex(content.Corpus(), "classes.dex", data, deadline)
    assert time.monotonic() - started < 30
    assert "it holds more text than can be read" in problems
    assert asked > 100  # the time limit is asked throughout the class walk


def test_the_entries_of_a_zip64_archive_are_counted_before_they_are_read(tmp_path) -> None:
    """A ZIP64 end record is what an archive with a million entries has; not
    following it left the limit to zipfile, after it had built them all."""
    import struct

    from app.apk.container import ApkArchive, ApkError, _count_entries

    n = 150_000
    entry = struct.pack(
        "<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    )
    path = tmp_path / "many.apk"
    with open(path, "wb") as fh:
        fh.write(entry * n)
        fh.write(struct.pack("<4sQHHIIQQQQ", b"PK\x06\x06", 44, 45, 45, 0, 0, n, n, 46 * n, 0))
        fh.write(struct.pack("<4sIQI", b"PK\x06\x07", 0, 46 * n, 1))
        fh.write(
            struct.pack(
                "<4sHHHHIIH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0
            )
        )
    assert _count_entries(str(path), 100_000) == 100_001
    with pytest.raises(ApkError, match="lists more than 100000 entries"):
        ApkArchive(str(path))
    # An ordinary archive is counted as before.
    small = tmp_path / "app.apk"
    small.write_bytes(clean_app())
    assert 0 < _count_entries(str(small), 100_000) < 50


def test_a_cleartext_flag_given_as_a_resource_is_not_read_as_absent(run):
    """``cleartextTrafficPermitted="@bool/allow"``: the value is somewhere else.
    It was taken as not set and the check called itself complete."""
    res = b.Resources()
    flag = res.add("bool", "allow_cleartext", True)
    ref = res.add("xml", "network_security_config", "res/xml/nsc.xml")
    xml = _nsc(b.el("base-config", cleartextTrafficPermitted=flag))
    report = run(
        clean_app(
            application={"networkSecurityConfig": ref},
            resources=res,
            files={"res/xml/nsc.xml": xml},
        )
    )
    network = report.checks[apk_checks.NETWORK]
    assert network["complete"] is False
    assert "sets cleartextTrafficPermitted from a resource (base-config)" in network["detail"]
    # A literal value is read as before, and the check is complete.
    literal = run(_with_nsc(_nsc(b.el("base-config", cleartextTrafficPermitted=True))))
    assert literal.checks[apk_checks.NETWORK]["complete"] is True


def test_a_very_long_url_costs_nothing_to_look_at() -> None:
    import time

    from app.apk.endpoints import MAX_URL_CHARS, EndpointSet, _strip

    started = time.monotonic()
    assert _strip("https://api.example.test/x" + ")" * 400_000) == "https://api.example.test/x"
    assert _strip("https://api.example.test/items(1)") == "https://api.example.test/items(1)"
    assert _strip("https://api.example.test/u/{id") == "https://api.example.test/u/{id}"
    assert _strip('https://api.example.test/a",') == "https://api.example.test/a"
    found = EndpointSet(("api.example.test",))
    assert found.add_url("https://api.example.test/" + "a" * MAX_URL_CHARS) is False
    assert found.add_url("https://api.example.test/v1/login") is True
    assert time.monotonic() - started < 2
