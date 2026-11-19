"""The APK rules: what each check can report, and how it is classified.

Every finding the APK analysis produces comes from one rule here. A rule's
weakness (CWE) and OWASP Mobile category are data, not code, so an operator can
change them — or switch a rule off — under System → Scan configuration, as
with the security-header rules. What is stored is only what differs from the
defaults below (``ScanSettings.apk_rules``).

A finding's ``param`` starts with its rule's id (``exported:service:com.x.Sync``
is rule ``exported``; ``secret:aws_access_key:3f9a…``, one AWS key told from
another by a short hash, is rule ``secret:aws_access_key``).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace

from pydantic import BaseModel, ConfigDict, Field, field_validator

MANIFEST = "apk_manifest"
NETWORK = "apk_network"
SIGNING = "apk_signing"
SECRETS = "apk_secrets"
CODE = "apk_code"
COMPONENTS = "apk_components"
CHECKS = (MANIFEST, NETWORK, SIGNING, SECRETS, CODE, COMPONENTS)

_CWE_RE = re.compile(r"^CWE-[0-9]{1,6}$")
_OWASP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._ -]{0,31}$")


@dataclass(frozen=True)
class ApkRule:
    id: str
    check: str  # the check (a finding's test_class) the rule belongs to
    title: str  # what it reports, for the configuration page
    cwe: str
    owasp: str
    enabled: bool = True


def _secret(kind: str, label: str) -> ApkRule:
    return ApkRule(f"secret:{kind}", SECRETS, f"Hardcoded {label}", "CWE-798", "M1:2024")


# The built-in rules, in the order the checks report them.
DEFAULT_RULES: tuple[ApkRule, ...] = (
    ApkRule("debuggable", MANIFEST, "App is debuggable", "CWE-489", "M8:2024"),
    ApkRule("allow_backup", MANIFEST, "App data can be copied out by backup", "CWE-530", "M9:2024"),
    ApkRule("test_only", MANIFEST, "App is marked testOnly", "CWE-489", "M8:2024"),
    ApkRule("exported", MANIFEST, "Exported component other apps can reach", "CWE-926", "M8:2024"),
    ApkRule("target_sdk", MANIFEST, "Old targetSdkVersion", "CWE-1104", "M8:2024"),
    ApkRule("min_sdk", MANIFEST, "Old minSdkVersion", "CWE-1104", "M8:2024"),
    ApkRule(
        "sensitive_permissions", MANIFEST, "Sensitive permissions requested", "CWE-250", "M6:2024"
    ),
    ApkRule(
        "privileged_components",
        MANIFEST,
        "Accessibility, notification-listener or device-admin components",
        "CWE-250",
        "M6:2024",
    ),
    ApkRule(
        "custom_schemes", MANIFEST, "Custom URL scheme another app can claim", "CWE-939", "M4:2024"
    ),
    ApkRule(
        "unverified_app_links",
        MANIFEST,
        "Web links the app opens are not verified",
        "CWE-939",
        "M4:2024",
    ),
    ApkRule(
        "file_provider_paths",
        MANIFEST,
        "FileProvider shares a whole directory tree",
        "CWE-552",
        "M8:2024",
    ),
    ApkRule("shared_user_id", MANIFEST, "App shares its user ID", "CWE-668", "M8:2024"),
    ApkRule(
        "cleartext_allowed", NETWORK, "Cleartext (HTTP) traffic permitted", "CWE-319", "M5:2024"
    ),
    ApkRule(
        "cleartext_domains",
        NETWORK,
        "Cleartext traffic permitted to specific domains",
        "CWE-319",
        "M5:2024",
    ),
    ApkRule(
        "user_ca_trusted", NETWORK, "User-installed CA certificates trusted", "CWE-295", "M5:2024"
    ),
    ApkRule("pin_set_expired", NETWORK, "Certificate pinning has expired", "CWE-295", "M5:2024"),
    ApkRule("cleartext_urls", NETWORK, "Cleartext http:// URLs in the app", "CWE-319", "M5:2024"),
    ApkRule(
        "firebase_database", NETWORK, "Firebase Realtime Database to check", "CWE-284", "M8:2024"
    ),
    ApkRule("unsigned", SIGNING, "APK is not signed", "CWE-347", "M7:2024"),
    ApkRule("v1_only", SIGNING, "Signed with the v1 (JAR) scheme only", "CWE-347", "M7:2024"),
    ApkRule(
        "janus",
        SIGNING,
        "v1 signature alone is verified on Android 5.0–6.0 (Janus)",
        "CWE-347",
        "M7:2024",
    ),
    ApkRule(
        "known_key", SIGNING, "Signed with a debug or published test key", "CWE-321", "M7:2024"
    ),
    ApkRule(
        "weak_cert_hash", SIGNING, "Signing certificate uses SHA-1 or MD5", "CWE-328", "M10:2024"
    ),
    ApkRule("weak_cert_key", SIGNING, "Signing key is too short", "CWE-326", "M10:2024"),
    _secret("private_key", "private key"),
    _secret("aws_access_key", "AWS access key ID"),
    _secret("google_api_key", "Google API key"),
    _secret("fcm_server_key", "Firebase Cloud Messaging server key"),
    _secret("slack_token", "Slack token"),
    _secret("slack_webhook", "Slack incoming-webhook URL"),
    _secret("stripe_secret_key", "Stripe live secret key"),
    _secret("github_token", "GitHub token"),
    _secret("gitlab_token", "GitLab access token"),
    _secret("sendgrid_key", "SendGrid API key"),
    _secret("openai_api_key", "OpenAI API key"),
    _secret("anthropic_api_key", "Anthropic API key"),
    _secret("telegram_bot_token", "Telegram bot token"),
    _secret("google_oauth_secret", "Google OAuth client secret"),
    _secret("azure_storage_key", "Azure Storage account key"),
    _secret("square_secret", "Square secret or access token"),
    _secret("shopify_token", "Shopify access token"),
    _secret("braintree_access_token", "Braintree production access token"),
    _secret("digitalocean_token", "DigitalOcean token"),
    _secret("npm_token", "npm access token"),
    _secret("mapbox_secret_token", "Mapbox secret token"),
    _secret("supabase_service_key", "Supabase service-role key"),
    _secret("url_credentials", "credentials in a URL"),
    ApkRule("bundled_keystore", SECRETS, "Keystore file bundled in the APK", "CWE-321", "M1:2024"),
    ApkRule(
        "trust_all_certificates",
        CODE,
        "Any TLS certificate accepted (empty X509TrustManager)",
        "CWE-295",
        "M5:2024",
    ),
    ApkRule(
        "hostname_verification_disabled",
        CODE,
        "TLS certificate accepted for any host name",
        "CWE-297",
        "M5:2024",
    ),
    ApkRule(
        "webview_ssl_error_ignored",
        CODE,
        "WebView continues after a TLS certificate error",
        "CWE-295",
        "M5:2024",
    ),
    ApkRule(
        "webview_javascript_interface",
        CODE,
        "WebView exposes a JavaScript interface",
        "CWE-749",
        "M4:2024",
    ),
    ApkRule(
        "webview_file_access",
        CODE,
        "WebView file-URL access settings changed",
        "CWE-200",
        "M4:2024",
    ),
    ApkRule("weak_cipher", CODE, "Weak cipher or cipher mode", "CWE-327", "M10:2024"),
    ApkRule(
        "hardcoded_crypto_key",
        CODE,
        "Possible encryption key written into the code",
        "CWE-321",
        "M10:2024",
    ),
    ApkRule(
        "webview_javascript_enabled",
        CODE,
        "The app's own WebView runs JavaScript",
        "CWE-79",
        "M4:2024",
    ),
    ApkRule("shared_storage", CODE, "The app's own code uses shared storage", "CWE-922", "M9:2024"),
    ApkRule("logging", CODE, "The app's own code writes to the system log", "CWE-532", "M9:2024"),
    # Its findings carry the CVE's own CWE from the feed; this one is used when
    # the feed gives none (or when an operator sets another here).
    ApkRule(
        "vulnerable_component",
        COMPONENTS,
        "Bundled library with a known CVE",
        "CWE-1395",
        "M2:2024",
    ),
)

DEFAULT_BY_ID: dict[str, ApkRule] = {r.id: r for r in DEFAULT_RULES}


def rule_id(param: str) -> str:
    """The id of the rule a finding's ``param`` belongs to: the param itself,
    or the longest rule id it starts with (``exported:service:…`` → ``exported``)."""
    if param in DEFAULT_BY_ID:
        return param
    parts = param.split(":")
    for n in range(len(parts) - 1, 0, -1):
        candidate = ":".join(parts[:n])
        if candidate in DEFAULT_BY_ID:
            return candidate
    return param


class ApkRuleOverride(BaseModel):
    """What an operator changed about one rule. A field left out keeps the
    built-in value."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    cwe: str | None = Field(default=None, max_length=32)
    owasp: str | None = Field(default=None, max_length=32)
    enabled: bool = True

    @field_validator("cwe")
    @classmethod
    def _cwe(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.strip().upper()
        if not _CWE_RE.match(v):
            raise ValueError("CWE must look like 'CWE-489'")
        return v

    @field_validator("owasp")
    @classmethod
    def _owasp(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.strip()
        if not _OWASP_RE.match(v):
            raise ValueError("OWASP category must be short plain text, like 'M8:2024'")
        return v


def base_rules(vendor: Mapping[str, object] | None = None) -> dict[str, ApkRule]:
    """The rules under the operator's layer: the built-in ones, with the
    vendor's title, CWE and OWASP category where the installed ``apk-rules``
    package classifies a rule (app/offline/defs.VendorApkRule). A rule is the
    check that reports it, so the package cannot add one: an id this engine
    does not have is left out, and a rule the package does not name keeps its
    built-in classification."""
    rules = dict(DEFAULT_BY_ID)
    for rid, v in (vendor or {}).items():
        built_in = rules.get(rid)
        if built_in is not None:
            rules[rid] = replace(
                built_in,
                title=getattr(v, "title", "") or built_in.title,
                cwe=getattr(v, "cwe", "") or built_in.cwe,
                owasp=getattr(v, "owasp", "") or built_in.owasp,
            )
    return rules


def canonical(
    overrides: Mapping[str, ApkRuleOverride],
    base: Mapping[str, ApkRule] | None = None,
    *,
    stored: bool = False,
) -> dict[str, ApkRuleOverride]:
    """``overrides`` with unknown rules refused and no-op entries dropped, so
    what is kept is exactly what differs from ``base`` (the built-in rules,
    unless the vendor's classification is given).

    ``stored`` is for overrides read back from storage, where the base they
    were reduced against is not known: a value is then kept as it is. It may
    equal the built-in one and still be a change, over a vendor package that
    says otherwise."""
    base = base if base is not None else DEFAULT_BY_ID
    out: dict[str, ApkRuleOverride] = {}
    for rid in DEFAULT_BY_ID:  # the built-in order, whatever order they came in
        if rid not in overrides:
            continue
        o, under = overrides[rid], base[rid]
        cwe = o.cwe if o.cwe and (stored or o.cwe != under.cwe) else None
        owasp = o.owasp if o.owasp and (stored or o.owasp != under.owasp) else None
        if cwe is None and owasp is None and o.enabled:
            continue
        out[rid] = ApkRuleOverride(cwe=cwe, owasp=owasp, enabled=o.enabled)
    unknown = sorted(set(overrides) - set(DEFAULT_BY_ID))
    if unknown:
        raise ValueError(f"Unknown APK rule(s): {', '.join(unknown[:5])}")
    return out


def effective(
    overrides: Mapping[str, ApkRuleOverride] | None = None,
    vendor: Mapping[str, object] | None = None,
) -> dict[str, ApkRule]:
    """Every rule as it applies: the built-in, the vendor's classification over
    it, and the operator's changes on top."""
    rules = base_rules(vendor)
    for rid, o in (overrides or {}).items():
        under = rules.get(rid)
        if under is not None:
            rules[rid] = replace(
                under, cwe=o.cwe or under.cwe, owasp=o.owasp or under.owasp, enabled=o.enabled
            )
    return rules


def vendor_rules(db) -> tuple[dict[str, object] | None, object]:
    """(the vendor's classification, the release it comes from) when an
    ``apk-rules`` release that carries one is installed, else (None, None)."""
    from app.offline import packages

    layer = packages.layer(db, packages.APK_RULES)
    if layer is None or layer.definitions.apk_rules is None:
        return None, None
    return dict(layer.definitions.apk_rules), layer.source
