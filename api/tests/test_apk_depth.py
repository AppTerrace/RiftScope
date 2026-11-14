"""What the APK analysis learned to see in its third pass: more kinds of
credential (and the places they hide), TLS callbacks emptied the way Kotlin
compiles them, links and file sharing declared too broadly, pins that ran out.

As in test_apk_engine.py: one thing switched on in an otherwise clean app, the
finding for it expected — and, beside each, the safe twin that must stay quiet.
"""

from __future__ import annotations

import base64
import io
import json
import zipfile
from datetime import date

import pytest

from app import secret_patterns
from app.apk import analyze, rules
from app.apk import checks as apk_checks
from app.enums import Severity
from tests import apk_builder as b

X509_TM = "Ljavax/net/ssl/X509TrustManager;"
HOST_VERIFIER = "Ljavax/net/ssl/HostnameVerifier;"
INTRINSICS = "Lkotlin/jvm/internal/Intrinsics;"


@pytest.fixture
def run(tmp_path):
    def _run(data: bytes, **kw):
        path = tmp_path / "app.apk"
        path.write_bytes(data)
        return analyze(str(path), **kw)

    return _run


def clean_app(**kw) -> bytes:
    kw.setdefault("components", [b.launcher_activity()])
    apk_kw = {k: kw.pop(k) for k in list(kw) if k in ("dex_files", "resources", "files", "sign")}
    return b.apk(b.manifest(**kw), **apk_kw)


def _key(param: str) -> str:
    # A credential is one finding per value (secret:<kind>:<hash of it>). The
    # tests that ask which kinds were found go by the kind.
    return rules.rule_id(param) if param.startswith("secret:") else param


def by_key(report) -> dict:
    return {_key(f.param): f for f in report.findings}


def keys(report) -> set[str]:
    return set(by_key(report))


# ── Credentials ──────────────────────────────────────────────────────────────


def _jwt(claims: dict) -> str:
    def part(obj) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(claims)}.{'s' * 43}"


# Built at run time, in pieces: none of these is a credential of anything, and
# none should read as one to a scanner looking at this repository. Each has at
# least six different characters in its made-up part: fewer, and it is taken
# for a placeholder ("xxxxxxxx") and not reported.
HEX = "0123456789abcdef"
SAMPLES = {
    "gitlab_token": "glpat-" + "Ab3dE7" * 3 + "xY",
    "openai_api_key": "sk-" + "proj-" + "aB3_xY7q" * 6,
    "anthropic_api_key": "sk-" + "ant-" + "api03-" + "Zq7-" * 22 + "Xw2k" + "AA",
    "telegram_bot_token": "123456789" + ":AA" + "Hk9" * 9 + "xQ2mZ7",
    "google_oauth_secret": "GOCSPX" + "-" + "aB3d" * 5 + "xY7qZ2mK",
    "azure_storage_key": "AccountKey" + "=" + "Ab1+" * 21 + "Zz==",
    "square_secret": "sq0" + "csp-" + "aB3_" * 10 + "xyz",
    "shopify_token": "shp" + "at_" + HEX * 2,
    "braintree_access_token": "access_token" + "$production$" + "abcd1234efgh5678" + "$" + HEX * 2,
    "digitalocean_token": "dop" + "_v1_" + HEX * 4,
    "npm_token": "npm" + "_" + "aB3d" * 7 + "xY7qZ2mK",
    "mapbox_secret_token": "sk" + ".eyJ" + "aB3d" * 12 + "." + "Zq7x" * 6,
    "supabase_service_key": _jwt({"iss": "supabase", "role": "service_role", "exp": 1999999999}),
}


def test_every_kind_has_a_pattern_a_rating_and_a_rule() -> None:
    kinds = {p.kind for p in secret_patterns.SECRET_PATTERNS}
    assert kinds == set(secret_patterns.RULES)
    assert {f"secret:{k}" for k in kinds} <= set(rules.DEFAULT_BY_ID)
    for kind, value in SAMPLES.items():
        found = list(secret_patterns.find(b'key = "' + value.encode() + b'"\n'))
        assert [k for k, _ in found] == [kind], kind
        # What is shown of it is a few characters, never the value.
        assert value not in secret_patterns.mask(found[0][1])


def test_the_new_kinds_are_found_in_an_app_and_rated(run) -> None:
    code = b.dex(strings=list(SAMPLES.values())[:6])
    files = {
        f"assets/cfg{i}.json": json.dumps({"k": v}).encode()
        for i, v in enumerate(list(SAMPLES.values())[6:])
    }
    found = by_key(run(clean_app(dex_files=[code], files=files)))
    assert {f"secret:{k}" for k in SAMPLES} == set(found)
    assert found["secret:supabase_service_key"].severity == Severity.CRITICAL
    assert found["secret:braintree_access_token"].severity == Severity.CRITICAL
    assert found["secret:gitlab_token"].severity == Severity.HIGH
    for kind, value in SAMPLES.items():
        f = found[f"secret:{kind}"]
        assert value not in f.evidence and f.cwe == "CWE-798"


def test_a_supabase_anon_key_is_not_a_secret(run) -> None:
    # The same shape, issued for clients: only the claims tell the two apart.
    anon = _jwt({"iss": "supabase", "role": "anon", "exp": 1999999999})
    session = _jwt({"sub": "1234567890", "name": "A user", "iat": 1516239022})
    report = run(clean_app(dex_files=[b.dex(strings=[anon, session])]))
    assert keys(report) == set()


def test_lookalikes_of_the_new_kinds_are_left_alone() -> None:
    quiet = [
        b"task-proj-" + b"a" * 60,  # "sk-proj-" in the middle of a word
        b"var telegram = 12:AAxx",  # too short to be a bot token
        b"shpat_" + b"z" * 32,  # not hexadecimal
        b"GOCSPX-short",
        b"AccountKey=<your-key>",
        b"pk.eyJ" + b"aB3d" * 12 + b"." + b"Zq7x" * 6,  # Mapbox's public token
        b"glpat-EXAMPLEEXAMPLEEXAMPLE",  # a documentation sample
    ]
    for text in quiet:
        assert list(secret_patterns.find(text)) == [], text


def test_encrypted_and_pgp_private_keys_are_keys(run) -> None:
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" + "A" * 24
    legacy = (
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"
        f"DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n{body}\n"
    )
    pkcs8 = f"-----BEGIN ENCRYPTED PRIVATE KEY-----\n{body}\n"
    pgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\nlQOYBF" + "x" * 60 + "\n"
    files = {
        "assets/legacy.pem": legacy.encode(),
        "assets/pkcs8.pem": pkcs8.encode(),
        "assets/secring.asc": pgp.encode(),
    }
    # Three keys: a finding each, naming its file.
    found = [
        f for f in run(clean_app(files=files)).findings if _key(f.param) == "secret:private_key"
    ]
    assert len(found) == 3
    evidence = "\n".join(f.evidence for f in found)
    for name in files:
        assert name in evidence
    assert "ENCRYPTED PRIVATE KEY" in evidence and "PGP PRIVATE KEY BLOCK" in evidence
    assert "MIIEvQ" not in evidence  # the header line only
    # The header alone is how parsing code names the format, not a key.
    assert (
        keys(run(clean_app(files={"assets/a.txt": b"-----BEGIN PGP PRIVATE KEY BLOCK-----"})))
        == set()
    )


def test_newer_slack_token_forms(run) -> None:
    app_level = "xapp" + "-1-A0123456789-1234567890123-" + HEX * 4
    rotating = "xoxe" + ".xoxp-1-" + "Mi0yLTEyMzQ1Njc4OTAx" * 5
    report = run(clean_app(dex_files=[b.dex(strings=[app_level, rotating])]))
    found = [f for f in report.findings if _key(f.param) == "secret:slack_token"]
    assert len(found) == 2 and all("classes.dex" in f.evidence for f in found)


def test_a_key_written_in_the_manifest_itself_is_found(run) -> None:
    # <meta-data android:value="…">: not a resource, and in a file that is
    # UTF-16 — which no byte pattern reads.
    key = "AIza" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"
    meta = b.el("meta-data", name="com.google.android.geo.API_KEY", value=key)
    manifest = b.manifest(components=[b.launcher_activity(), meta])
    for utf8 in (True, False):
        report = run(b.apk(manifest, utf8=utf8))
        f = by_key(report)["secret:google_api_key"]
        assert "AndroidManifest.xml" in f.evidence and key not in f.evidence


# ── TLS callbacks emptied the Kotlin way ─────────────────────────────────────


def _null_check(register: int = 1) -> tuple:
    """const-string v0, "…"; invoke-static {pN, v0}, Intrinsics.checkNotNullParameter"""
    return (0x001A, 0x0000, 0x2071, ("invoke", INTRINSICS, "checkNotNullParameter"), register)


def test_a_kotlin_trust_manager_that_only_checks_for_null_is_empty(run) -> None:
    # override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
    stub = (*_null_check(1), *_null_check(2), 0x000E)
    code = b.dex(
        [
            b.DexClass(
                "Lcom/x/KtTrustAll;", interfaces=(X509_TM,), methods={"checkServerTrusted": stub}
            )
        ]
    )
    f = by_key(run(clean_app(dex_files=[code])))["trust_all_certificates"]
    assert "com.x.KtTrustAll" in f.evidence and f.severity == Severity.HIGH


def test_a_kotlin_hostname_verifier_that_returns_true(run) -> None:
    stub = (*_null_check(1), *_null_check(2), *b.RETURN_TRUE)
    code = b.dex(
        [b.DexClass("Lcom/x/KtAnyHost;", interfaces=(HOST_VERIFIER,), methods={"verify": stub})]
    )
    assert "hostname_verification_disabled" in keys(run(clean_app(dex_files=[code])))


def test_null_checks_in_front_of_real_validation_are_not_a_stub(run) -> None:
    # The checks, then a call into the platform's own trust manager.
    real = (
        *_null_check(1),
        0x206E,  # invoke-virtual
        ("invoke", "Ljavax/net/ssl/X509TrustManager;", "checkServerTrusted"),
        0x0021,
        0x000E,
    )
    # And a method that calls something that is not Kotlin's null check.
    other = (0x001A, 0x0000, 0x2071, ("invoke", "Lcom/x/Log;", "d"), 1, 0x000E)
    for body in (real, other):
        code = b.dex(
            [b.DexClass("Lcom/x/T;", interfaces=(X509_TM,), methods={"checkServerTrusted": body})]
        )
        assert "trust_all_certificates" not in keys(run(clean_app(dex_files=[code])))


# ── Web links the app claims ─────────────────────────────────────────────────


def _link_activity(*, auto_verify: bool | None, scheme: str = "https", host: str = "app.acme.io"):
    attrs = {} if auto_verify is None else {"autoVerify": auto_verify}
    return b.el(
        "activity",
        b.el(
            "intent-filter",
            b.el("action", name="android.intent.action.VIEW"),
            b.el("category", name="android.intent.category.DEFAULT"),
            b.el("category", name="android.intent.category.BROWSABLE"),
            b.el("data", scheme=scheme, host=host),
            **attrs,
        ),
        name=".LinkActivity",
        exported=True,
    )


def test_web_links_without_verification_are_reported(run) -> None:
    for strip in (False, True):
        manifest = b.manifest(components=[b.launcher_activity(), _link_activity(auto_verify=None)])
        report = run(b.apk(manifest, strip_attr_names=strip))
        f = by_key(report)["unverified_app_links"]
        assert "app.acme.io" in f.evidence and "LinkActivity" in f.evidence
        assert (f.severity, f.cwe) == (Severity.LOW, "CWE-939")
    explicit_off = clean_app(components=[b.launcher_activity(), _link_activity(auto_verify=False)])
    assert "unverified_app_links" in keys(run(explicit_off))


def test_a_verification_flag_that_could_not_be_read_is_unknown_not_missing(run) -> None:
    # android:autoVerify="@bool/verify", in an app whose resource table is gone.
    activity = _link_activity(auto_verify=None)
    activity.children[0].attrs["autoVerify"] = b.Ref(0x7F050001)
    report = run(b.apk(b.manifest(components=[b.launcher_activity(), activity])))
    assert "unverified_app_links" not in keys(report)
    manifest = report.checks[apk_checks.MANIFEST]
    assert manifest["complete"] is False and "autoVerify" in manifest["detail"]


def test_verified_links_and_custom_schemes_are_not_unverified_web_links(run) -> None:
    for strip in (False, True):
        manifest = b.manifest(components=[b.launcher_activity(), _link_activity(auto_verify=True)])
        assert "unverified_app_links" not in keys(run(b.apk(manifest, strip_attr_names=strip)))
    custom = clean_app(
        components=[b.launcher_activity(), _link_activity(auto_verify=None, scheme="acme")]
    )
    found = keys(run(custom))
    assert "unverified_app_links" not in found and "custom_schemes" in found


# ── FileProvider paths ───────────────────────────────────────────────────────


def _provider_app(paths: bytes | None, *, name: str = "res/xml/file_paths.xml", **kw) -> bytes:
    res = b.Resources()
    ref = res.add("xml", "file_paths", name)
    provider = b.el(
        "provider",
        b.el("meta-data", name="android.support.FILE_PROVIDER_PATHS", resource=ref),
        name="androidx.core.content.FileProvider",
        authorities="com.example.app.files",
        exported=False,
        grantUriPermissions=True,
    )
    files = {name: paths} if paths is not None else {}
    return clean_app(components=[b.launcher_activity(), provider], resources=res, files=files, **kw)


def _paths(*children) -> bytes:
    return b.axml(b.el("paths", *children))


def test_a_file_provider_that_serves_everything_is_reported(run) -> None:
    whole_device = _paths(b.el("root-path", name="all", path="."))
    f = by_key(run(_provider_app(whole_device)))["file_provider_paths"]
    assert f.severity == Severity.MEDIUM and "root-path" in f.evidence
    assert f.endpoint.endswith("/AndroidManifest.xml")  # not the resource's path, which moves

    private_dir = _paths(b.el("files-path", name="f", path="/"))
    f = by_key(run(_provider_app(private_dir)))["file_provider_paths"]
    assert f.severity == Severity.LOW and "private files directory" in f.evidence


def test_a_file_provider_that_names_its_directories_is_fine(run) -> None:
    narrow = _paths(
        b.el("files-path", name="shared", path="shared/"),
        b.el("cache-path", name="images", path="."),
        b.el("external-path", name="downloads", path="."),
    )
    report = run(_provider_app(narrow))
    assert "file_provider_paths" not in keys(report)
    assert report.checks[apk_checks.MANIFEST]["complete"] is True


def test_a_paths_file_that_cannot_be_read_leaves_the_check_open(run) -> None:
    report = run(_provider_app(None))
    assert "file_provider_paths" not in keys(report)
    manifest = report.checks[apk_checks.MANIFEST]
    assert manifest["complete"] is False and "FileProvider" in manifest["detail"]


# ── Shared user ID ───────────────────────────────────────────────────────────


def test_a_shared_user_id_is_reported(run) -> None:
    manifest = b.manifest(components=[b.launcher_activity()])
    manifest.attrs["sharedUserId"] = "com.example.shared"
    f = by_key(run(b.apk(manifest)))["shared_user_id"]
    assert "com.example.shared" in f.evidence and f.severity == Severity.LOW
    assert "shared_user_id" not in keys(run(clean_app()))


# ── Certificate pins that ran out ────────────────────────────────────────────


def _pinned(expiration: str | None) -> bytes:
    attrs = {} if expiration is None else {"expiration": expiration}
    return b.axml(
        b.el(
            "network-security-config",
            b.el(
                "domain-config",
                b.el("domain", text="api.acme.io", includeSubdomains=True),
                b.el(
                    "pin-set",
                    b.el(
                        "pin", text="7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=", digest="SHA-256"
                    ),
                    **attrs,
                ),
            ),
        )
    )


def test_pin_expiry_is_judged_against_the_day() -> None:
    read = apk_checks.read_network_config
    assert read(_pinned("2024-01-01"), "x.xml", today=date(2026, 6, 1)).expired_pins == [
        "api.acme.io (expired 2024-01-01)"
    ]
    # The day itself is already past it; the day before is not.
    assert read(_pinned("2026-06-01"), "x.xml", today=date(2026, 6, 1)).expired_pins
    assert not read(_pinned("2026-06-02"), "x.xml", today=date(2026, 6, 1)).expired_pins
    # No date: the pins do not expire. Not a date: the platform ignores it.
    assert not read(_pinned(None), "x.xml", today=date(2026, 6, 1)).expired_pins
    assert not read(_pinned("2024-13-45"), "x.xml", today=date(2026, 6, 1)).expired_pins


def test_expired_pins_are_a_finding(run) -> None:
    def app(xml: bytes) -> bytes:
        res = b.Resources()
        ref = res.add("xml", "nsc", "res/xml/nsc.xml")
        return clean_app(
            application={"networkSecurityConfig": ref},
            resources=res,
            files={"res/xml/nsc.xml": xml},
        )

    f = by_key(run(app(_pinned("2020-01-01"))))["pin_set_expired"]
    assert "api.acme.io" in f.evidence and "2020-01-01" in f.evidence
    assert (f.severity, f.cwe) == (Severity.LOW, "CWE-295")
    assert "pin_set_expired" not in keys(run(app(_pinned("2999-01-01"))))


# ── One name, two files ──────────────────────────────────────────────────────


def test_an_archive_with_two_manifests_is_not_vouched_for(run) -> None:
    good = b.apk(b.manifest(components=[b.launcher_activity()]), sign=())
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(good)) as src, zipfile.ZipFile(buf, "w") as dst:
        decoy = b.axml(b.manifest(application={"debuggable": True}))
        with pytest.warns(UserWarning):
            dst.writestr("AndroidManifest.xml", decoy)
            for info in src.infolist():
                dst.writestr(info.filename, src.read(info))
            dst.writestr("classes.dex", b.dex())
            dst.writestr("classes.dex", b.dex())
    report = run(buf.getvalue())
    manifest, code = (report.checks[c] for c in (apk_checks.MANIFEST, apk_checks.CODE))
    assert manifest["complete"] is False and "more than once" in manifest["detail"]
    assert code["complete"] is False and "classes.dex" in code["detail"]
    assert "more than once" in report.partial_reason


def test_the_new_rules_can_be_switched_off(run) -> None:
    manifest = b.manifest(components=[b.launcher_activity(), _link_activity(auto_verify=None)])
    manifest.attrs["sharedUserId"] = "com.example.shared"
    data = b.apk(manifest)
    assert {"unverified_app_links", "shared_user_id"} <= keys(run(data))
    off = {"shared_user_id": rules.ApkRuleOverride(enabled=False)}
    assert "shared_user_id" not in keys(run(data, rule_overrides=off))


# ── What a second reader of this code found ──────────────────────────────────


def test_a_host_one_filter_verifies_is_verified_in_every_filter(run) -> None:
    # The https:// filter asks for verification; its http:// twin does not, and
    # another activity opens the same host without asking either.
    twin = _link_activity(auto_verify=None, scheme="http")
    twin.attrs["name"] = ".LegacyLinkActivity"
    app = clean_app(components=[b.launcher_activity(), _link_activity(auto_verify=True), twin])
    assert "unverified_app_links" not in keys(run(app))
    # A different host in the unverified filter is still unverified.
    other = _link_activity(auto_verify=None, host="pay.acme.io")
    other.attrs["name"] = ".PayLinkActivity"
    app = clean_app(components=[b.launcher_activity(), _link_activity(auto_verify=True), other])
    f = by_key(run(app))["unverified_app_links"]
    assert "pay.acme.io" in f.evidence and "app.acme.io" not in f.evidence


def test_a_manifest_with_tens_of_thousands_of_link_hosts_costs_no_more(run) -> None:
    import time

    hosts = [b.el("data", scheme="https", host=f"h{i}.acme.io") for i in range(20000)]
    activity = b.el(
        "activity",
        b.el(
            "intent-filter",
            b.el("action", name="android.intent.action.VIEW"),
            b.el("category", name="android.intent.category.BROWSABLE"),
            *hosts,
        ),
        name=".LinkActivity",
        exported=True,
    )
    data = b.apk(b.manifest(components=[b.launcher_activity(), activity]))
    started = time.monotonic()
    report = run(data)
    assert time.monotonic() - started < 10  # measured: about a second, most of it parsing
    assert "unverified_app_links" in keys(report)


def test_a_credentials_vector_says_what_its_severity_says() -> None:
    from app.scanning.normalize import cvss_base_score

    bands = {Severity.CRITICAL: (9.0, 10.0), Severity.HIGH: (7.0, 8.9), Severity.MEDIUM: (4.0, 6.9)}
    for kind, rule in secret_patterns.RULES.items():
        low, high = bands.get(rule.severity, (0.1, 3.9))
        assert low <= cvss_base_score(rule.cvss) <= high, kind
