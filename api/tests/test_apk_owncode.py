"""What the app's own code does, and what MobSF says a second time.

Run against InsecureBankv2 (a deliberately vulnerable app), the analysis
reported its manifest and missed its code: the key written into its crypto
class, the WebView that runs script from shared storage, the password in the
log. And MobSF's "Janus" and "old minSdkVersion" were filed beside the
built-in findings that say the same, at another severity, as "CWE-0".
"""

from __future__ import annotations

import pytest

from app.apk import decompile, dex, mobsf, owncode
from app.apk.analyzer import analyze
from app.enums import Confidence, Severity
from tests import apk_builder as b

KEY = "This is the super secret key 123"  # InsecureBankv2's, 32 characters
OWN = "Lcom/example/app/"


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


def by_param(report) -> dict:
    return {f.param: f for f in report.findings}


def call(owner: str, method: str, *, static: bool = False) -> tuple:
    """One call with one argument, then return."""
    return (0x1071 if static else 0x106E, ("invoke", owner, method), 0x0000, 0x000E)


def string(value: str) -> tuple:
    return (0x001A, ("string", value))


NEW_KEY = (*string("AES"), *call("Ljavax/crypto/spec/SecretKeySpec;", "<init>"))


# ── Whose code ───────────────────────────────────────────────────────────────


def test_an_app_whose_package_looks_like_a_librarys_still_has_code_of_its_own():
    assert owncode.own_prefixes("com.android.insecurebankv2", []) == (
        "com/android/insecurebankv2/",
    )
    # Taken whole, so that it does not bring Play Services with it.
    assert owncode.own_prefixes("com.google.android.apps.maps", []) == (
        "com/google/android/apps/maps/",
    )
    # A library's activity declared in the manifest is still the library's.
    assert owncode.own_prefixes(
        "com.acme.shop", ["com.acme.shop.ui.Main", "com.google.android.gms.ads.AdActivity"]
    ) == ("com/acme/shop/",)
    assert owncode.own_prefixes("com.android", []) == ()


def test_the_review_reads_an_app_named_like_a_library(tmp_path):
    sources = tmp_path / "sources"
    for rel, text in {
        "com/android/insecurebankv2/CryptoClass.java": (
            "package com.android.insecurebankv2;\n"
            'class CryptoClass { Object k = new SecretKeySpec(b, "AES"); }\n'
        ),
        "com/android/volley/Request.java": "package com.android.volley;\nclass Request {}\n",
    }.items():
        path = sources / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    review = decompile.review(
        decompile.Decompiled(root=str(tmp_path), sources=str(sources), resources=None),
        package="com.android.insecurebankv2",
        components=["com.android.insecurebankv2.LoginActivity"],
    )
    assert review.stats["own_files"] == 1 and review.stats["files"] == 2
    assert [e["path"] for e in review.excerpts] == ["com/android/insecurebankv2/CryptoClass.java"]


# ── The DEX reader ───────────────────────────────────────────────────────────


def test_string_constants_are_read_by_stepping_through_the_instructions():
    code = b.dex(
        [
            b.DexClass(
                f"{OWN}C;",
                methods={
                    "m": (
                        0x0013,  # const/16 v0, #0x1a — an operand that looks like const-string
                        0x001A,
                        *string("first"),
                        0x0018,  # const-wide v0, … (five units)
                        0x001A,
                        0x001A,
                        0x001A,
                        0x001A,
                        *string("second"),
                        0x000E,
                    )
                },
            )
        ],
        strings=["zero"],
    )
    d = dex.DexFile(code)
    ((start, end, cls, _index),) = d.code_spans()
    assert cls == f"{OWN}C;"
    assert d.const_strings(start, end) == ["first", "second"]


# ── A key written into the code ──────────────────────────────────────────────


def test_a_string_as_long_as_a_key_in_a_class_that_builds_one_is_reported(run):
    code = b.dex(
        [
            b.DexClass(f"{OWN}CryptoClass;", methods={"<init>": string(KEY), "enc": NEW_KEY}),
            # The same string where no key is built is a string.
            b.DexClass(f"{OWN}Texts;", methods={"m": string("another 32 characters of prose!!")}),
        ]
    )
    report = run(app(dex_files=[code]))
    (f,) = [f for f in report.findings if f.param.startswith("hardcoded_crypto_key:")]
    # Not followed to the call (the builder's methods share nothing): a place to look.
    assert f.title == "Possible encryption key written into the code"
    assert (f.severity, f.confidence, f.cwe) == (Severity.MEDIUM, Confidence.LOW, "CWE-321")
    assert "com.example.app.CryptoClass" in f.evidence and "Texts" not in f.evidence
    # Masked like every other secret: the evidence is not a second copy of it.
    assert KEY not in f.evidence + f.description and "(32 characters)" in f.evidence
    assert report.checks["apk_code"]["complete"]


SPEC = "Ljavax/crypto/spec/SecretKeySpec;"
GET_BYTES = (0x106E, ("invoke", "Ljava/lang/String;", "getBytes"), 0x0000, 0x000C)  # → v0
NEW_SPEC = (0x2070, ("invoke", SPEC, "<init>"), 0x0000, 0x000E)  # new SecretKeySpec(v0, …)


def _keys(report) -> list:
    return [f for f in report.findings if f.param.startswith("hardcoded_crypto_key:")]


def test_a_constant_followed_to_the_key_is_a_key_whatever_its_length(run):
    # "s3cret".getBytes() made a key: six characters, and a key all the same.
    code = b.dex(
        [b.DexClass(f"{OWN}Crypto;", methods={"m": (*string("s3cret"), *GET_BYTES, *NEW_SPEC)})]
    )
    (f,) = _keys(run(app(dex_files=[code])))
    assert f.title == "Encryption key is written into the code"
    assert (f.severity, f.confidence) == (Severity.MEDIUM, Confidence.HIGH)
    assert "Passed to SecretKeySpec" in f.evidence and "s3cret" not in f.evidence


def test_a_key_is_followed_through_a_field_and_into_another_method(run):
    # As InsecureBankv2 writes it: the key in a field, its bytes taken in one
    # method and handed to the next, which makes the key.
    field = ("field", f"{OWN}CryptoClass;", "key")
    cls = b.DexClass(
        f"{OWN}CryptoClass;",
        methods={
            "<init>": (*string(KEY), 0x0069, field, 0x000E),  # sput-object v0, key
            "aesEncryptedString": (
                0x0062,  # sget-object v0, key
                field,
                *GET_BYTES,
                0x1071,  # invoke-static {v0}, aes256encrypt
                ("invoke", f"{OWN}CryptoClass;", "aes256encrypt"),
                0x0000,
                0x000E,
            ),
            "aes256encrypt": NEW_SPEC,
            # A message of a key's length in the same class is not reported
            # beside the key that was found.
            "fail": (*string("Invalid key size"), 0x000E),
        },
    )
    (f,) = _keys(run(app(dex_files=[b.dex([cls])])))
    assert f.confidence == Confidence.HIGH and "(32 characters)" in f.evidence


def test_a_register_written_again_no_longer_holds_the_constant(run):
    code = b.dex(
        [
            b.DexClass(
                f"{OWN}Crypto;",
                methods={
                    # v0 = "a message"; v0 = (something else); new SecretKeySpec(v0, …)
                    "m": (*string("only a message"), 0x0022, 0x0000, *NEW_SPEC),
                },
            )
        ],
        types=["Ljava/lang/Object;"],
    )
    assert _keys(run(app(dex_files=[code]))) == []


def test_a_password_a_key_is_derived_from_is_reported_as_one(run):
    pbe = (0x2070, ("invoke", "Ljavax/crypto/spec/PBEKeySpec;", "<init>"), 0x0000, 0x000E)
    to_chars = (0x106E, ("invoke", "Ljava/lang/String;", "toCharArray"), 0x0000, 0x000C)
    code = b.dex([b.DexClass(f"{OWN}Kdf;", methods={"m": (*string("hunter2"), *to_chars, *pbe)})])
    (f,) = _keys(run(app(dex_files=[code])))
    assert f.title.startswith("Password an encryption key is derived from")
    assert "PBEKeySpec as the password" in f.evidence and f.confidence == Confidence.HIGH


def test_a_byte_array_written_out_in_the_code_is_a_key(run):
    # new-array is not modelled by the builder: fill-array-data v0, +3 and its
    # table of sixteen bytes, then new SecretKeySpec(v0, …).
    table = (0x0300, 0x0001, 16, 0, *([0x9F01] * 8))
    code = b.dex(
        [
            b.DexClass(
                f"{OWN}Crypto;",
                methods={"m": (0x0026, 0x0007, 0x0000, *NEW_SPEC[:3], 0x000E, *table)},
            )
        ]
    )
    (f,) = _keys(run(app(dex_files=[code])))
    assert "a byte array of 16 bytes" in f.evidence and f.confidence == Confidence.HIGH


@pytest.mark.parametrize(
    "value",
    [
        "AES/CBC/PKCS5Padding",  # 20: not a key's length
        "application/json",  # 16, and a media type
        "PBEWithMD5AndDES",  # 16, and an algorithm's name
        "HmacSha256Digest",  # 16, and a camel-case name
        "com.example.keys",  # 16, and a dotted name
        "aaaaaaaaaaaaaaaa",  # 16 of one letter
    ],
)
def test_a_string_that_is_plainly_not_a_key_is_left_out(run, value):
    code = b.dex([b.DexClass(f"{OWN}Crypto;", methods={"a": string(value), "b": NEW_KEY})])
    assert not [f for f in run(app(dex_files=[code])).findings if "crypto_key" in f.param]


def test_a_key_in_hexadecimal_and_a_key_in_a_renamed_class_are_reported(run):
    code = b.dex(
        [
            b.DexClass("La2/b;", methods={"a": string("00112233445566778899aabbccddeeff" * 2)}),
            b.DexClass("La2/b;".replace("b", "c"), methods={"a": string("0123456789abcdef")}),
        ]
    )
    assert not [f for f in run(app(dex_files=[code])).findings if "crypto_key" in f.param]
    code = b.dex(
        [
            b.DexClass(
                "La2/b;",
                methods={"a": string("00112233445566778899aabbccddeeff" * 2), "b": NEW_KEY},
            ),
            # A library that builds its own keys from its own constants is not the app.
            b.DexClass(
                "Lcom/google/crypto/tink/X;",
                methods={"a": string("0123456789abcdef"), "b": NEW_KEY},
            ),
        ]
    )
    (f,) = [f for f in run(app(dex_files=[code])).findings if "crypto_key" in f.param]
    assert "a2.b" in f.evidence and "tink" not in f.evidence


# ── The app's own WebView, storage and log ───────────────────────────────────


def _doing(owner_class: str) -> bytes:
    return b.dex(
        [
            b.DexClass(
                owner_class,
                methods={
                    "log": call("Landroid/util/Log;", "d", static=True),
                    "js": call("Landroid/webkit/WebSettings;", "setJavaScriptEnabled"),
                    "sd": call("Landroid/os/Environment;", "getExternalStorageDirectory"),
                },
            )
        ]
    )


def test_what_the_apps_own_classes_do_is_reported_with_the_classes(run):
    found = by_param(
        run(
            app(
                dex_files=[_doing(f"{OWN}ViewStatement;")],
                min_sdk=15,
                target_sdk=22,
                permissions=["android.permission.WRITE_EXTERNAL_STORAGE"],
            )
        )
    )
    for rule, cwe in (
        ("webview_javascript_enabled", "CWE-79"),
        ("shared_storage", "CWE-922"),
        ("logging", "CWE-532"),
    ):
        assert found[rule].cwe == cwe and found[rule].confidence == Confidence.LOW
        assert "com.example.app.ViewStatement" in found[rule].evidence
    # Before Android 10 every app with the permission reads shared storage.
    assert found["shared_storage"].severity == Severity.MEDIUM
    assert "WRITE_EXTERNAL_STORAGE" in found["shared_storage"].evidence
    assert by_param(run(app(dex_files=[_doing(f"{OWN}V;")], min_sdk=29)))[
        "shared_storage"
    ].severity == (Severity.LOW)


def _js(value: int) -> tuple:
    # const/4 v0, #value; invoke-virtual {v0, v0}, setJavaScriptEnabled
    return (
        0x0012 | value << 12,
        0x206E,
        ("invoke", "Landroid/webkit/WebSettings;", "setJavaScriptEnabled"),
        0x0000,
        0x000E,
    )


def test_javascript_switched_off_is_not_reported_and_switched_on_is_said(run):
    off = b.dex([b.DexClass(f"{OWN}Web;", methods={"m": _js(0)})])
    assert "webview_javascript_enabled" not in by_param(run(app(dex_files=[off])))
    on = b.dex([b.DexClass(f"{OWN}Web;", methods={"m": _js(1)})])
    f = by_param(run(app(dex_files=[on])))["webview_javascript_enabled"]
    assert f.confidence == Confidence.MEDIUM
    assert "com.example.app.Web: setJavaScriptEnabled(true)" in f.evidence


def test_a_method_that_logs_and_names_a_password_is_said_to(run):
    log = call("Landroid/util/Log;", "d", static=True)
    code = b.dex(
        [
            b.DexClass(
                f"{OWN}Login;",
                methods={
                    "ok": (*string(", account="), *log),
                    # Named where nothing is logged: not what is written.
                    "other": (*string("password"), 0x000E),
                },
            )
        ]
    )
    f = by_param(run(app(dex_files=[code])))["logging"]
    assert f.title == "The app's own code logs what looks like sensitive data"
    assert f.confidence == Confidence.MEDIUM
    assert "com.example.app.Login: ', account='" in f.evidence
    assert "'password'" not in f.evidence
    plain = b.dex([b.DexClass(f"{OWN}Login;", methods={"ok": (*string("starting"), *log)})])
    f = by_param(run(app(dex_files=[plain])))["logging"]
    assert f.confidence == Confidence.LOW and "sensitive" not in f.title


def test_what_a_library_does_is_not_the_apps(run):
    # Every app ships a support library that logs.
    found = by_param(run(app(dex_files=[_doing("Landroidx/core/app/Thing;")])))
    assert not {"webview_javascript_enabled", "shared_storage", "logging"} & set(found)


def test_bytes_that_look_like_a_call_outside_any_method_are_not_one(run):
    # The method is referred to and never called: no instruction, no caller.
    code = b.dex(
        [b.DexClass(f"{OWN}Quiet;", methods={"m": b.RETURN_VOID})],
        method_refs=[("Landroid/util/Log;", "d")],
    )
    assert "logging" not in by_param(run(app(dex_files=[code])))


def test_a_javascript_bridge_says_who_calls_it(run):
    library = b.dex(
        [
            b.DexClass(
                "Lcom/google/android/gms/internal/zzig;",
                methods={
                    "m": call("Lcom/google/android/gms/internal/zzig;", "addJavascriptInterface")
                },
            )
        ]
    )
    f = by_param(run(app(dex_files=[library])))["webview_javascript_interface"]
    assert "Called from: com.google.android.gms.internal.zzig" in f.evidence
    assert "may belong to a bundled library" in f.evidence
    own = b.dex(
        [
            b.DexClass(
                f"{OWN}Web;",
                methods={"m": call("Landroid/webkit/WebView;", "addJavascriptInterface")},
            )
        ]
    )
    f = by_param(run(app(dex_files=[own])))["webview_javascript_interface"]
    assert "Called from: com.example.app.Web" in f.evidence and "bundled library" not in f.evidence


# ── MobSF, said once ─────────────────────────────────────────────────────────

# As MobSF 4.x words them (android_manifest_desc.py, cert_analysis.py).
MOBSF = {
    "manifest_analysis": {
        "manifest_findings": [
            {
                "rule": "vulnerable_os_version",
                "title": "App can be installed on a vulnerable unpatched Android version "
                "4.0.3-4.0.4, [minSdk=15]",
                "severity": "high",
                "description": "This application can be installed on an older version of android.",
            },
            {
                "rule": "task_hijacking2",
                "title": "Activity (com.example.app.A) is vulnerable to StrandHogg 2.0",
                "severity": "high",
                "description": "Activity is found to be vulnerable to StrandHogg 2.0.",
                "component": ["Activity", "com.example.app.A"],
            },
            {
                "rule": "high_intent_priority_found",
                "title": "High Intent Priority (999) - {1} Hit(s)",
                "severity": "warning",
                "description": "By setting an intent priority higher than another intent.",
            },
        ]
    },
    "certificate_analysis": {
        "certificate_findings": [
            ["info", "Application is signed with a code signing certificate", "Signed Application"],
            [
                "high",
                "Application is signed with v1 signature scheme, making it vulnerable to Janus.",
                "Application vulnerable to Janus Vulnerability",
            ],
            [
                "high",
                "Application is signed with MD5.",
                "Certificate algorithm vulnerable to hash collision",
            ],
        ]
    },
}


def test_mobsf_findings_carry_the_weakness_they_are():
    result = mobsf.parse_report(MOBSF, "com.example.app")
    cwe = {f.param: f.cwe for f in result.findings}
    assert cwe == {
        "mobsf:manifest:vulnerable_os_version": "CWE-1104",
        "mobsf:manifest:task_hijacking2": "CWE-1021",
        # MobSF names no weakness and none is known here: unclassified, said so.
        "mobsf:manifest:high_intent_priority_found": "CWE-0",
        "mobsf:certificate:application-vulnerable-to-janus-vulnerability": "CWE-347",
        "mobsf:certificate:certificate-algorithm-vulnerable-to-hash-collision": "CWE-328",
    }


@pytest.mark.parametrize("builtin", ["v1_only", "janus"])
def test_janus_and_an_old_min_sdk_are_not_filed_beside_the_built_in_findings(builtin):
    result = mobsf.parse_report(MOBSF, "com.example.app", {builtin, "min_sdk", "weak_cert_hash"})
    assert {f.param for f in result.findings} == {
        "mobsf:manifest:task_hijacking2",
        "mobsf:manifest:high_intent_priority_found",
    }
    assert sorted(result.corroborated) == sorted({builtin, "min_sdk", "weak_cert_hash"})
    assert result.corroborated[builtin] == ["Application vulnerable to Janus Vulnerability"]
