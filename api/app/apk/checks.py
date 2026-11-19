"""The APK checks: what the manifest, the signature and the shipped code say
about the app, as findings.

Six checks, each a ``Finding.test_class``:

  ``apk_manifest``  application flags, SDK levels, exported components,
                    permissions, deep-link schemes;
  ``apk_network``   cleartext traffic, the network security configuration,
                    cleartext URLs in the app, Firebase databases;
  ``apk_signing``   signature schemes and the signing certificate;
  ``apk_secrets``   credentials and key files shipped inside the app;
  ``apk_code``      TLS validation that was switched off, WebView bridges,
                    weak ciphers, a key written into the code, and what the
                    app's own classes do with a WebView, shared storage and
                    the log;
  ``apk_components`` bundled libraries with a known CVE, by the imported
                    CVE feed.

Everything is read from the uploaded file. Nothing here installs or runs the
app, and nothing sends traffic. Like the web checks, these flag and a person
confirms: a finding from the code check names a class to read, not a proven
exploit.

A finding's ``endpoint`` is ``apk://<package>/<where>`` and its ``param`` the
rule (and component) it is about, so the same issue in the next build of the
same app is the same finding.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime

from app import secret_patterns
from app.apk import axml, permissions
from app.apk import rules as apk_rules
from app.apk.container import ApkArchive, Incomplete
from app.apk.content import Corpus
from app.apk.manifest import Component, Manifest, custom_schemes
from app.apk.signing import SigningInfo
from app.enums import Confidence, ScanEngine, Severity
from app.scanning.cve_feed import CveFeed
from app.scanning.normalize import RawFinding

MANIFEST, NETWORK, SIGNING, SECRETS, CODE, COMPONENTS = apk_rules.CHECKS
CHECKS = apk_rules.CHECKS

# Exported components reported one by one, per kind; the rest are counted.
MAX_COMPONENT_FINDINGS = 25
# Known CVEs in bundled libraries reported one by one; the rest are counted.
MAX_CVE_FINDINGS = 60
MAX_NSC_BYTES = 1024 * 1024
# Distinct credentials of one kind reported one by one; the rest are counted
# in one finding.
MAX_SECRET_FINDINGS = 20
# Strings that may be an encryption key reported one by one.
MAX_KEY_FINDINGS = 10

# The API level a new release must target to be accepted by Google Play (its
# "target API level requirement", which moves up by one level every year). An
# app that targets a lower level is reported: it opts out of the protections
# Android switches on only for apps that target a recent level. Update this
# when the policy moves: https://developer.android.com/google/play/requirements/target-sdk
TARGET_SDK_REQUIRED = 35
# Below this the app opts out of protections that matter on every network it
# joins (cleartext allowed by default, below 24 user-installed CAs trusted):
# rated higher than merely being behind the store's requirement.
TARGET_SDK_OLD = 28

_DOCS = "https://developer.android.com"
_MANIFEST_APP = f"{_DOCS}/guide/topics/manifest/application-element"
_NSC_DOC = f"{_DOCS}/privacy-and-security/security-config"
_SECURITY_TIPS = f"{_DOCS}/privacy-and-security/security-tips"
_RISKS = f"{_DOCS}/privacy-and-security/risks"
_MASVS = "https://mas.owasp.org/MASVS/"
_MOBILE_TOP10 = "https://owasp.org/www-project-mobile-top-10/"


def _cwe(n: int) -> str:
    return f"https://cwe.mitre.org/data/definitions/{n}.html"


@dataclass
class NetworkConfig:
    """What the network security configuration says, outside debug-overrides."""

    path: str = ""
    truncated: bool = False  # the file stops before its end
    cleartext_base: bool | None = None  # base-config cleartextTrafficPermitted
    cleartext_domains: list[str] = field(default_factory=list)
    user_ca: bool = False
    user_ca_where: list[str] = field(default_factory=list)
    # Does a <base-config> name its own trust anchors? Without them the
    # platform's default applies, which below API 24 includes user CAs.
    base_anchors: bool = False
    # Where cleartextTrafficPermitted is given as a reference to a resource
    # (@bool/…) rather than a value: what it says was not read.
    unread_flags: list[str] = field(default_factory=list)
    # Where it is stored as text ("false" as a string, not as a boolean). The
    # platform reads only a typed value there and falls back to its default
    # for anything else, so what the text says is not what applies.
    untyped_flags: list[str] = field(default_factory=list)
    # Pin sets whose expiration date has passed, as "domains (expired DATE)".
    # Past that date the platform stops enforcing the pins, silently.
    expired_pins: list[str] = field(default_factory=list)


@dataclass
class Context:
    apk: ApkArchive
    manifest: Manifest
    signing: SigningInfo
    corpus: Corpus
    # Host names of the backends the app belongs to (the project's targets).
    target_hosts: tuple[str, ...] = ()
    # Every rule as it applies now: built-in, with the operator's changes.
    rules: dict[str, apk_rules.ApkRule] = field(default_factory=apk_rules.effective)
    # The rules before the operator's changes: built-in, as the vendor's
    # installed package classifies them.
    base_rules: dict[str, apk_rules.ApkRule] = field(default_factory=apk_rules.base_rules)
    network_config: NetworkConfig | None = None
    # Per check: why it could not look at everything ("" entries are dropped).
    incomplete: dict[str, list[str]] = field(default_factory=dict)
    # Per check: things it deliberately left out of the findings.
    notes: dict[str, list[str]] = field(default_factory=dict)
    # The imported CVE feed, or None when none is imported.
    cve_feed: CveFeed | None = None
    # Checks that had nothing to check against, with why: not a clean result,
    # and not a failure either.
    skipped: dict[str, str] = field(default_factory=dict)
    # Per check: the findings it stopped reporting one by one at a cap, by the
    # start of their key ("exported:activity:"). Which ones fall inside the
    # cap changes from build to build, so one of these that is not reported is
    # not thereby gone (app/apk/scope.py).
    capped: dict[str, list[str]] = field(default_factory=dict)

    def unfinished(self, check: str, why: str) -> None:
        bucket = self.incomplete.setdefault(check, [])
        if why and why not in bucket:
            bucket.append(why)

    def note(self, check: str, text: str) -> None:
        self.notes.setdefault(check, []).append(text)


def _finding(
    ctx: Context,
    check: str,
    key: str,
    *,
    title: str,
    description: str,
    severity: Severity,
    confidence: Confidence,
    cvss: str,
    remediation: str,
    evidence: str = "",
    where: str = "AndroidManifest.xml",
    references: list[str] | None = None,
    cve: str = "",
    cwe: str = "",
) -> RawFinding:
    """A finding of the rule ``key`` belongs to. Its CWE and OWASP category are
    the rule's (app/apk/rules.py), as the operator may have set them. ``cwe``
    is a more specific weakness the source names (a CVE's own); it is used
    unless the operator changed the rule's."""
    rule = ctx.rules[apk_rules.rule_id(key)]
    if cwe and rule.cwe == ctx.base_rules[rule.id].cwe:
        rule = replace(rule, cwe=cwe)
    return RawFinding(
        title=title[:300],
        description=description,
        severity=severity,
        confidence=confidence,
        cwe=rule.cwe,
        owasp_category=rule.owasp,
        cvss_vector=cvss,
        endpoint=f"apk://{ctx.manifest.package or 'unknown'}/{where}"[:2048],
        param=key[:200],
        evidence=evidence,
        engine=ScanEngine.APK,
        test_class=check,
        cve=cve,
        remediation=remediation,
        references=references or [],
    )


def _listed(items: list[str], limit: int = 12) -> str:
    shown = ", ".join(items[:limit])
    return shown + (f" and {len(items) - limit} more" if len(items) > limit else "")


def _short(class_name: str) -> str:
    return class_name.rsplit(".", 1)[-1] or class_name


# ── apk_manifest ─────────────────────────────────────────────────────────────

_COMPONENT_SEVERITY = {
    "provider": Severity.HIGH,
    "service": Severity.MEDIUM,
    "receiver": Severity.MEDIUM,
    "activity": Severity.LOW,
}
_COMPONENT_CVSS = {
    "provider": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "service": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:L",
    "receiver": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "activity": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
}
_COMPONENT_RISK = {
    "provider": "read or change the data it serves",
    "service": "start or bind to it and call what it offers",
    "receiver": "send it broadcasts it will act on as if they came from the app or the system",
    "activity": "open it directly, skipping the screens that normally lead to it",
}


def _guard(permission: str, m: Manifest) -> tuple[str, str]:
    """How well ``permission`` keeps other apps out, and why:

    "none"        there is no permission;
    "weak"        any app can be granted it (protection level normal or
                  dangerous — this app's own, or the platform's);
    "undeclared"  no app is known to declare it: it is not this app's, and
                  not the platform's. Until some app declares it nobody
                  holds it; the first app that does chooses its protection
                  level, and can make it one every app is granted;
    "unjudged"    the platform's, with a protection level not known here;
    "ok"          signature level, or one that could not be read (the check
                  is then incomplete; nobody is accused on a guess)."""
    if not permission:
        return "none", ""
    level = m.declared_permissions.get(permission)
    if level is not None:
        if level.startswith(("signature", "internal", "unknown")):
            return "ok", level
        return "weak", f"this app declares it with protection level “{level}”"
    if permissions.is_platform(permission):
        verdict, name = permissions.platform_level(permission)
        if verdict == permissions.OPEN:
            return "weak", f"a platform permission of protection level “{name}”"
        return ("ok", name) if verdict == permissions.RESTRICTED else ("unjudged", "")
    return "undeclared", "neither this app nor the platform declares it"


# From the most open to the least: what an exported component is reported as.
_GUARD_ORDER = ("none", "weak", "undeclared")


def _exposure(c: Component, m: Manifest) -> tuple[str, str, list[str]] | None:
    """(what is wrong, the evidence line, permissions that were not judged)
    for an exported component — what is wrong being "" when nothing is known
    to be — or None when it is guarded."""
    sides = [("", c.permission)]
    if c.kind == "provider":
        sides = [
            ("reading", c.read_permission or c.permission),
            ("writing", c.write_permission or c.permission),
        ]
    guards = [(side, name, *_guard(name, m)) for side, name in sides]
    unjudged = sorted({name for _side, name, guard, _why in guards if guard == "unjudged"})
    open_sides = [g for g in guards if g[2] in _GUARD_ORDER]
    if not open_sides:
        return ("", "", unjudged) if unjudged else None
    problem = min((g[2] for g in open_sides), key=_GUARD_ORDER.index)
    if c.kind == "provider":
        if all(g[2] == "none" for g in guards):
            return "none", "no permission, readPermission or writePermission", unjudged
        detail = (
            f"{' and '.join(g[0] for g in open_sides)} is open to other apps "
            f"(read: {c.read_permission or c.permission or 'none'}, "
            f"write: {c.write_permission or c.permission or 'none'})"
        )
        reasons = sorted({f"{g[1]}: {g[3]}" for g in open_sides if g[3]})
        return problem, detail + ("; " + "; ".join(reasons) if reasons else ""), unjudged
    _side, name, guard, why = guards[0]
    if guard == "none":
        return "none", "no permission", unjudged
    return problem, f"permission {name} — {why}", unjudged


def _exported(ctx: Context) -> Iterator[RawFinding]:
    m = ctx.manifest
    reported: dict[str, int] = {}
    left_out: dict[str, int] = {}
    not_judged: dict[str, int] = {}
    for c in sorted(m.components, key=lambda c: (c.kind, c.name)):
        if not (c.exported and c.enabled) or c.launcher:
            continue
        exposure = _exposure(c, m)
        if exposure is None:
            continue
        problem, detail, unjudged = exposure
        for name in unjudged:
            not_judged[name] = not_judged.get(name, 0) + 1
        if not problem:
            continue
        if reported.get(c.kind, 0) >= MAX_COMPONENT_FINDINGS:
            left_out[c.kind] = left_out.get(c.kind, 0) + 1
            continue
        reported[c.kind] = reported.get(c.kind, 0) + 1
        how = (
            'android:exported="true"'
            if c.exported_explicit
            else "exported by default (it has an intent filter and no android:exported)"
            if c.kind != "provider"
            else "exported by default (the app targets an API level below 17)"
        )
        lines = [f'<{c.kind} android:name="{c.name}"> — {how}; {detail}']
        if c.actions:
            lines.append("Intent actions: " + _listed(c.actions, 8))
        if c.schemes:
            lines.append("URL schemes: " + _listed(c.schemes, 8))
        if c.authorities:
            lines.append("Authorities: " + c.authorities)
        if c.grant_uri_permissions:
            lines.append('android:grantUriPermissions="true"')
        guarded = {
            "weak": "guarded only by a permission any app can hold",
            "undeclared": "guarded by a permission no app is known to declare",
            "none": "without a permission",
        }[problem]
        yield _finding(
            ctx,
            MANIFEST,
            f"exported:{c.kind}:{c.name}",
            title=f"Exported {c.kind} {guarded}: {_short(c.name)}",
            description=(
                f"The {c.kind} {c.name} is exported, so any other app on the device can "
                f"{_COMPONENT_RISK[c.kind]}. "
                + {
                    "weak": "The permission that guards it has a protection level every app "
                    "can be granted — by asking for it, or by the user tapping “allow” — so it "
                    "keeps nobody out. ",
                    "undeclared": "The permission that guards it is declared neither by this "
                    "app nor by the platform. If another app the user has installed declares "
                    "it, that app decided who may hold it; if none does, the first app to "
                    "declare it — with a protection level of its choosing — holds it, and "
                    "reaches the component. Find out which app is meant to declare it, and "
                    "with what protection level. ",
                    "none": "Nothing restricts who the caller is. ",
                }[problem]
                + "Whether that matters depends on what the component does with its input: "
                "read its code before rating this."
            ),
            severity=_COMPONENT_SEVERITY[c.kind],
            # A permission declared elsewhere may well be a signature one: less
            # is known than when this app's own manifest gives the level.
            confidence=Confidence.LOW if problem == "undeclared" else Confidence.MEDIUM,
            cvss=_COMPONENT_CVSS[c.kind],
            evidence="\n".join(lines),
            remediation=(
                f'If no other app needs this {c.kind}, set android:exported="false". If your own '
                "apps need it, guard it with a permission you declare with "
                'android:protectionLevel="signature". If it must stay open (a deep-link or share '
                "target), treat every Intent, extra and URI it receives as untrusted input and "
                "never return or act on private data without checking the caller."
            ),
            references=[
                f"{_DOCS}/guide/topics/manifest/{c.kind}-element#exported",
                _SECURITY_TIPS,
                _cwe(926),
            ],
        )
    if not_judged:
        ctx.note(
            MANIFEST,
            "exported components guarded by a platform permission whose protection level is "
            "not known here were not judged: "
            + _listed([f"{name} ({n})" for name, n in sorted(not_judged.items())], 6),
        )
    for kind, count in left_out.items():
        ctx.capped.setdefault(MANIFEST, []).append(f"exported:{kind}:")
        ctx.note(
            MANIFEST,
            f"{count} more exported {kind} component(s) are not reported one by one "
            f"(the first {MAX_COMPONENT_FINDINGS} are); see the component list",
        )


# Manifest attributes a verdict of this check rests on. One that is a reference
# to a resource that could not be read leaves that verdict open.
_MANIFEST_VERDICT_ATTRS = frozenset(
    {
        "debuggable",
        "allowBackup",
        "testOnly",
        "exported",
        "enabled",
        "permission",
        "readPermission",
        "writePermission",
        "protectionLevel",
        "minSdkVersion",
        "targetSdkVersion",
        # A component or a deep-link scheme that cannot be named is one the
        # check did not judge.
        "name",
        "scheme",
        # A web link whose verification could not be read is not unverified.
        "autoVerify",
    }
)


_SDK_AMBIGUOUS = (
    "the manifest has more than one <uses-sdk>, and Android versions differ in which one "
    "they read: the lowest levels named were judged"
)


def check_manifest(ctx: Context) -> Iterator[RawFinding]:
    m = ctx.manifest
    target = m.effective_target_sdk()
    minimum = m.effective_min_sdk()
    for name in m.unresolved:
        if name in _MANIFEST_VERDICT_ATTRS:
            ctx.unfinished(MANIFEST, f"android:{name} points at a resource that could not be read")
    for why in m.unread:
        ctx.unfinished(MANIFEST, why)
    for name in m.varying:
        if name in _MANIFEST_VERDICT_ATTRS:
            ctx.note(
                MANIFEST,
                f"android:{name} is taken from a resource whose value is not the same in "
                "every configuration (a locale, a screen size): the value that exposes the "
                "app is the one judged",
            )
    if m.sdk_ambiguous:
        ctx.unfinished(MANIFEST, _SDK_AMBIGUOUS)
    # An SDK level that could not be read is not API 1: nothing is said of it.
    sdk_known = not ({"minSdkVersion", "targetSdkVersion"} & set(m.unresolved))

    if m.debuggable:
        yield _finding(
            ctx,
            MANIFEST,
            "debuggable",
            title="Android app is debuggable",
            description=(
                'The manifest sets android:debuggable="true". Anyone with the device in hand and '
                "USB debugging on can attach a debugger to the running app, run code as it, and "
                "read its private files and databases with run-as — the app's sandbox no longer "
                "protects its data. A release build must not ship like this."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            cvss="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            evidence='<application android:debuggable="true">',
            remediation=(
                "Publish the release build type, which sets debuggable to false, and remove any "
                'android:debuggable attribute or "debuggable true" from the release configuration '
                "in build.gradle. Then check the published APK, not the project: "
                "aapt dump badging app.apk must not print application-debuggable."
            ),
            references=[f"{_MANIFEST_APP}#debug", _SECURITY_TIPS, _cwe(489)],
        )

    # Given as a resource that could not be read, it is neither "true" nor
    # absent: nothing is said of it, and the check is incomplete (above).
    if m.has_application and m.allow_backup is not False and "allowBackup" not in m.unresolved:
        explicit = m.allow_backup is True
        exposed = target < 31 and not m.backup_rules
        yield _finding(
            ctx,
            MANIFEST,
            "allow_backup",
            title="Android app data can be copied out by backup",
            description=(
                "The app allows backup"
                + ("" if explicit else " (android:allowBackup is absent, and its default is true)")
                + ". Its private data — tokens, databases, preferences — is included in device "
                "backups and device-to-device transfers"
                + (
                    ", and with this target API level in adb backup, which anyone holding the "
                    "unlocked device can run."
                    if target < 31
                    else "; adb backup no longer includes it at this target API level."
                )
                + (
                    " A backup rules file is set; check that it excludes everything sensitive."
                    if m.backup_rules
                    else ""
                )
            ),
            severity=Severity.MEDIUM if exposed else Severity.LOW,
            confidence=Confidence.HIGH,
            # With adb backup closed, or rules that say what is left out, less
            # of the app's data is within reach of whoever holds the device.
            cvss=(
                "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                if exposed
                else "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            ),
            evidence=(
                '<application android:allowBackup="true">'
                if explicit
                else "<application> has no android:allowBackup attribute (default: true)"
            )
            + f"\ntargetSdkVersion: {target}",
            remediation=(
                'Set android:allowBackup="false" if the app does not need backup. If it does, '
                "keep credentials and session tokens out of it with android:dataExtractionRules "
                "(Android 12+) and android:fullBackupContent (older), and store secrets in the "
                "Android Keystore, which is never backed up."
            ),
            references=[
                f"{_MANIFEST_APP}#allowbackup",
                f"{_DOCS}/guide/topics/data/autobackup",
                _cwe(530),
            ],
        )

    if m.test_only:
        yield _finding(
            ctx,
            MANIFEST,
            "test_only",
            title="Android app is marked testOnly",
            description=(
                'The manifest sets android:testOnly="true": this is a build Android Studio made '
                "for running from the IDE. It installs only with adb install -t, and it is not "
                "the build users get — findings here may not hold for the release."
            ),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            cvss="CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
            evidence='<application android:testOnly="true">',
            remediation=(
                "Build the release APK with Gradle (assembleRelease / bundleRelease) rather than "
                "taking the file the IDE's Run button produced, and analyse that one."
            ),
            references=[f"{_MANIFEST_APP}#testOnly", _cwe(489)],
        )

    yield from _exported(ctx)

    if sdk_known and target < TARGET_SDK_REQUIRED:
        missing = [
            text
            for level, text in (
                (24, "user-installed CA certificates are trusted for the app's TLS connections"),
                (28, "cleartext HTTP is allowed unless the app says otherwise"),
                (29, "the app can use the whole of shared storage (no scoped storage)"),
                (31, "components with an intent filter are exported without saying so"),
                (33, "the app reads all shared media with one storage permission"),
                (
                    34,
                    "receivers registered at run time need not say whether other apps may "
                    "reach them, and implicit intents still reach its internal components",
                ),
                (35, "TLS 1.0 and 1.1 are still accepted for its connections"),
            )
            if target < level
        ]
        old = target < TARGET_SDK_OLD
        yield _finding(
            ctx,
            MANIFEST,
            "target_sdk",
            title=f"App targets an old Android API level (targetSdkVersion {target})",
            description=(
                "Android switches on its newer security defaults only for apps that target a "
                "recent API level. By targeting "
                f"API {target} this app opts out of them on every device: "
                + "; ".join(missing)
                + f". Google Play's target API level requirement for new releases was API "
                f"{TARGET_SDK_REQUIRED} when this check was last updated."
            ),
            severity=Severity.MEDIUM if old else Severity.LOW,
            confidence=Confidence.HIGH,
            # Below 28 the defaults given up are the network ones: whoever
            # shares a network with the device gains by them.
            cvss=(
                "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"
                if old
                else "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
            ),
            evidence=(
                f"targetSdkVersion: {m.target_sdk if m.target_sdk is not None else 'not set'}"
                f"\nminSdkVersion: {m.min_sdk if m.min_sdk is not None else 'not set'}"
            ),
            remediation=(
                "Raise targetSdkVersion to the current API level and work through the behaviour "
                "changes for each level you cross. Google Play requires new releases to target a "
                "recent level in any case."
            ),
            references=[f"{_DOCS}/google/play/requirements/target-sdk", _cwe(1104)],
        )

    if sdk_known and minimum < 24:
        yield _finding(
            ctx,
            MANIFEST,
            "min_sdk",
            title=f"App installs on Android versions without current protections "
            f"(minSdkVersion {minimum})",
            description=(
                f"The app installs on Android versions down to API {minimum}. Devices that old "
                "no longer get security patches, and below API 24 they trust user-installed CA "
                "certificates for every app and do not honour a network security configuration. "
                "The app's data is only as safe as the oldest device it runs on."
            ),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            cvss="CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
            evidence=f"minSdkVersion: {m.min_sdk if m.min_sdk is not None else 'not set (1)'}",
            remediation=(
                "Raise minSdkVersion to at least 24 (Android 7.0), higher if your users' devices "
                "allow it. If old versions must stay supported, do not rely on platform defaults "
                "there: pin certificates in code and keep sensitive features off those devices."
            ),
            references=[f"{_DOCS}/guide/topics/manifest/uses-sdk-element", _cwe(1104)],
        )

    sensitive = [p for p in m.uses_permissions if p in permissions.SENSITIVE]
    if sensitive:
        yield _finding(
            ctx,
            MANIFEST,
            "sensitive_permissions",
            title=f"App requests {len(sensitive)} sensitive permission(s)",
            description=(
                "The app asks for permissions that reach personal data or powerful device "
                "features. Each one is a way for a flaw in the app to become a privacy incident, "
                "and each needs a reason a user and a store reviewer would accept. This is a "
                "list to check against what the app actually does, not a defect in itself."
            ),
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            cvss="",
            evidence="\n".join(f"{p} — {permissions.SENSITIVE[p]}" for p in sensitive[:40]),
            remediation=(
                "Remove every permission the app does not need (libraries add them too: check "
                "the merged manifest). For those it needs, request them at the moment of use and "
                "keep working when the user says no."
            ),
            references=[f"{_DOCS}/guide/topics/permissions/overview", _cwe(250)],
        )

    # What a service or receiver is by the permission it names for the system
    # to bind it with: nothing an app requests, so not in the list above.
    privileged = [
        f'<{c.kind} android:name="{c.name}"> — {permissions.PRIVILEGED_BINDINGS[c.permission]}'
        for c in sorted(m.components, key=lambda c: (c.kind, c.name))
        if c.enabled
        and c.kind in ("service", "receiver")
        and c.permission in permissions.PRIVILEGED_BINDINGS
    ]
    if privileged:
        yield _finding(
            ctx,
            MANIFEST,
            "privileged_components",
            title=f"App declares {len(privileged)} component(s) with far-reaching access",
            description=(
                "The app declares components the system binds to once the user switches them "
                "on in Settings: an accessibility service, a notification listener, a device "
                "administrator. Each then sees or controls far more than an app's own "
                "permissions allow — the content of other apps' screens, every notification, "
                "the device's lock. That is how some apps must work and how most mobile "
                "malware works: check each against what the app is for. This is a list to "
                "review, not a defect in itself."
            ),
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            cvss="",
            evidence="\n".join(privileged[:20])
            + (f"\n… and {len(privileged) - 20} more" if len(privileged) > 20 else ""),
            remediation=(
                "Remove the components the app does not need. For those it needs, do in them "
                "only what the feature requires, say in the app what they are for before "
                "sending the user to Settings, and keep what they read on the device."
            ),
            references=[
                f"{_DOCS}/guide/topics/ui/accessibility/service",
                f"{_DOCS}/privacy-and-security/risks",
                _cwe(250),
            ],
        )

    schemes = custom_schemes(m)
    if schemes:
        yield _finding(
            ctx,
            MANIFEST,
            "custom_schemes",
            title="Custom URL scheme can be claimed by another app",
            description=(
                "The app opens links with a URL scheme of its own. Android does not reserve "
                "custom schemes: any other app can register the same one and receive the links "
                "meant for this app, including whatever they carry — a sign-in code, a reset "
                "token. And every app or web page can send this app a link of its own making."
            ),
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            cvss="CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
            evidence="\n".join(
                f"{scheme}:// → {_listed(sorted(set(names)), 4)}"
                for scheme, names in sorted(schemes.items())[:20]
            ),
            remediation=(
                "For links that carry secrets (OAuth redirects, magic links) use verified "
                'https App Links (android:autoVerify="true" with a Digital Asset Links file on '
                "your domain), which only your app can claim. Keep custom schemes for links that "
                "would be harmless in another app's hands, and validate every parameter of an "
                "incoming link before acting on it."
            ),
            references=[f"{_DOCS}/training/app-links", _cwe(939)],
        )

    # A host one filter asks to have verified is verified for the app: another
    # filter for it (the http:// twin, an older activity) is covered by that.
    verified = {h for c in m.components for h in c.verified_web_hosts}
    unverified: dict[str, list[str]] = {}
    for c in m.components:
        if c.exported and c.enabled:
            for host in c.unverified_web_hosts:
                if host not in verified:
                    unverified.setdefault(host, []).append(c.name)
    if unverified:
        yield _finding(
            ctx,
            MANIFEST,
            "unverified_app_links",
            title="Web links the app opens are not verified (no autoVerify)",
            description=(
                f"The app registers itself for web links to {len(unverified)} host(s) "
                "without asking Android to verify that it owns them. Up to Android 11 any "
                "other app can register the same links and be offered to the user in their "
                "place — and receive what they carry: a sign-in code, a password-reset or "
                "invitation token. From Android 12 unverified links open in the browser "
                "instead, so the app's own links stop reaching it."
            ),
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            cvss="CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
            evidence="\n".join(
                f"{host} → {_listed(sorted(set(names)), 4)} (intent filter without "
                'android:autoVerify="true")'
                for host, names in sorted(unverified.items())[:20]
            ),
            remediation=(
                'Add android:autoVerify="true" to each intent filter for your https:// links and '
                "publish a Digital Asset Links file at "
                "https://<host>/.well-known/assetlinks.json naming this app's package and "
                "signing certificate. Check the result with: adb shell pm get-app-links <package>"
            ),
            references=[f"{_DOCS}/training/app-links/verify-android-applinks", _cwe(939)],
        )

    yield from _provider_paths(ctx)

    if m.shared_user_id:
        yield _finding(
            ctx,
            MANIFEST,
            "shared_user_id",
            title="App shares its user ID with other apps (android:sharedUserId)",
            description=(
                f'The manifest sets android:sharedUserId="{m.shared_user_id}". Every app signed '
                "with the same key that names the same ID runs as one Linux user: they read "
                "each other's private files and databases and hold each other's permissions. "
                "The sandbox between them is gone, so a flaw in the weakest of those apps is a "
                "flaw in all of them. The attribute is deprecated since Android 10."
            ),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            cvss="CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N",
            evidence=f'<manifest android:sharedUserId="{m.shared_user_id}">',
            remediation=(
                "Stop sharing the user ID: share data between your apps through a content "
                "provider or a bound service guarded by a signature-level permission instead. "
                'An app already installed can migrate with android:sharedUserMaxSdkVersion="32", '
                "which drops the shared ID for new installs."
            ),
            references=[f"{_DOCS}/guide/topics/manifest/manifest-element#uid", _cwe(668)],
        )


# The elements of a FileProvider paths file, with what each one's root is.
_PROVIDER_ROOTS = {
    "root-path": "the device's whole file system",
    "files-path": "the app's private files directory",
    "cache-path": "the app's private cache directory",
    "external-path": "shared storage",
    "external-files-path": "the app's directory on shared storage",
    "external-cache-path": "the app's cache directory on shared storage",
    "external-media-path": "the app's media directory on shared storage",
}
# Shared storage and the cache directories are not private to begin with.
_PRIVATE_ROOTS = frozenset({"root-path", "files-path"})


def _provider_paths(ctx: Context) -> Iterator[RawFinding]:
    """FileProviders whose paths file hands out a whole directory tree.

    A FileProvider turns a file into a content:// URI the app can grant to
    another app. Its paths file says which directories it may serve; one that
    names a root (``<root-path>``, or ``path="."`` under the private files
    directory) lets any URI the app can be brought to grant — through an
    Intent it forwards, a path it takes from outside — reach every file
    there, databases and tokens included."""
    broad: list[str] = []
    worst = Severity.LOW
    for c in ctx.manifest.components:
        if c.kind != "provider" or not c.enabled or c.provider_paths == "":
            continue
        name = c.provider_paths
        if name is None or not ctx.apk.has(name):
            ctx.unfinished(
                MANIFEST,
                f"the paths file of the FileProvider {_short(c.name)} could not be found",
            )
            continue
        try:
            root = axml.parse(ctx.apk.read(name, MAX_NSC_BYTES))
        except (Incomplete, axml.AxmlError) as e:
            ctx.unfinished(MANIFEST, f"{name} could not be read ({e})")
            continue
        if root.truncated:
            ctx.unfinished(MANIFEST, f"{name} stops before its end: what follows was not read")
        for el in root.walk():
            if el.tag not in _PROVIDER_ROOTS:
                continue
            path = _text(el, "path").strip()
            whole = path.strip("/") in ("", ".")
            if el.tag != "root-path" and not (whole and el.tag in _PRIVATE_ROOTS):
                continue
            if el.tag == "root-path" and whole:
                worst = Severity.MEDIUM
            line = (
                f'{_short(c.name)}: <{el.tag} name="{_text(el, "name")[:60]}" '
                f'path="{path[:120]}"/> — '
                + (f"all of {_PROVIDER_ROOTS[el.tag]}" if whole else f"{path[:120]} under the root")
            )
            if line not in broad and len(broad) < 20:
                broad.append(line)
    if not broad:
        return
    yield _finding(
        ctx,
        MANIFEST,
        "file_provider_paths",
        title="FileProvider can share a whole directory tree",
        description=(
            "A FileProvider's paths file lets it serve "
            + (
                "any file on the device the app can read"
                if worst == Severity.MEDIUM
                else "every file under a root of the app's storage"
            )
            + ". The provider is not open to other apps by itself: a file leaves only when "
            "the app grants a URI for it. But whatever makes the app grant one for a path "
            "it did not choose — an Intent it passes on, a file name taken from a link or a "
            "message — then reaches the app's private databases, preferences and tokens, "
            "not only the files meant for sharing."
        ),
        severity=worst,
        confidence=Confidence.MEDIUM,
        cvss=(
            "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N"
            if worst == Severity.MEDIUM
            else "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
        ),
        evidence="\n".join(broad),
        remediation=(
            "List only the directories that hold files meant for sharing (for example "
            '<files-path name="shared" path="shared/"/>), keep everything else outside them, '
            "and never use <root-path>. Grant URIs for files the app itself chose, with "
            "FLAG_GRANT_READ_URI_PERMISSION only, and revoke them when done."
        ),
        references=[f"{_DOCS}/reference/androidx/core/content/FileProvider", _RISKS, _cwe(552)],
    )


# ── apk_network ──────────────────────────────────────────────────────────────


def _text(el: axml.Element, name: str) -> str:
    attr = el.attrs.get(name)
    value = attr.plain() if attr is not None else None
    return str(value) if isinstance(value, str) else ""


def _user_anchors(el: axml.Element) -> bool:
    anchors = el.first("trust-anchors")
    return anchors is not None and any(
        _text(c, "src").lower() == "user" for c in anchors.all("certificates")
    )


_PIN_DATE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")


def read_network_config(data: bytes, path: str, today: date | None = None) -> NetworkConfig:
    """The parts of a network security configuration the checks need.
    ``debug-overrides`` is ignored: it applies only to a debuggable build.
    ``today`` is the day pin expiry is judged against (now, unless given)."""
    root = axml.parse(data)
    cfg = NetworkConfig(path=path, truncated=root.truncated)
    today = today or datetime.now(UTC).date()

    def cleartext(el: axml.Element, where: str) -> bool | None:
        attr = el.attrs.get("cleartextTrafficPermitted")
        if attr is None:
            return None
        if attr.is_reference:
            # Present, and not a value: neither "true" nor absent.
            if where not in cfg.unread_flags:
                cfg.unread_flags.append(where)
            return None
        if not 0x10 <= attr.type <= 0x1F:
            # Text, where the platform takes a boolean or a number and nothing
            # else: "false" written as a string does not forbid anything.
            if where not in cfg.untyped_flags:
                cfg.untyped_flags.append(where)
            return None
        return attr.data != 0

    base = root.first("base-config")
    if base is not None:
        cfg.cleartext_base = cleartext(base, "base-config")
        cfg.base_anchors = base.first("trust-anchors") is not None
        if _user_anchors(base):
            cfg.user_ca = True
            cfg.user_ca_where.append("base-config")

    def domains(el: axml.Element, inherited: bool | None) -> None:
        own = cleartext(el, "a domain-config")
        allowed = inherited if own is None else own
        names = [d.text.strip()[:253] for d in el.all("domain") if d.text.strip()] or [
            "(a domain-config)"
        ]
        if own is True:
            for n in names:
                if n not in cfg.cleartext_domains and len(cfg.cleartext_domains) < 50:
                    cfg.cleartext_domains.append(n)
        if _user_anchors(el):
            cfg.user_ca = True
            cfg.user_ca_where.append("domain-config")
        pins = el.first("pin-set")
        if pins is not None and pins.all("pin"):
            when = _PIN_DATE.match(_text(pins, "expiration").strip())
            try:
                expired = when is not None and date(*map(int, when.groups())) <= today
            except ValueError:  # not a day of the calendar: the platform ignores it too
                expired = False
            if expired and when is not None and len(cfg.expired_pins) < 20:
                real = [n for n in names if not n.startswith("(")]
                cfg.expired_pins.append(
                    f"{_listed(real, 4) or 'a domain-config'} (expired {when.group(0)})"
                )
        for child in el.all("domain-config"):
            domains(child, allowed)

    for dc in root.all("domain-config"):
        domains(dc, cfg.cleartext_base)
    return cfg


def load_network_config(ctx: Context) -> None:
    """Find and read the network security configuration the manifest names."""
    path = ctx.manifest.network_security_config
    if path == "":
        return
    candidates = [path] if path else []
    if not path:
        # The resource id did not resolve: try where the file conventionally is.
        candidates = [
            n for n in ctx.apk.names if n.startswith("res/xml") and "network" in n.lower()
        ]
    for name in candidates[:3]:
        if not ctx.apk.has(name):
            continue
        try:
            ctx.network_config = read_network_config(ctx.apk.read(name, MAX_NSC_BYTES), name)
            if ctx.network_config.truncated:
                ctx.unfinished(NETWORK, f"{name} stops before its end: what follows was not read")
            if ctx.network_config.unread_flags:
                # Whether cleartext traffic is allowed is then unknown — which
                # is not the same as "not allowed".
                where = ", ".join(ctx.network_config.unread_flags)
                ctx.unfinished(
                    NETWORK,
                    f"{name} sets cleartextTrafficPermitted from a resource ({where}): "
                    "its value was not read",
                )
            if ctx.network_config.untyped_flags:
                where = ", ".join(ctx.network_config.untyped_flags)
                ctx.unfinished(
                    NETWORK,
                    f"{name} stores cleartextTrafficPermitted as text, not as a boolean "
                    f"({where}): Android does not read such a value as written, and the "
                    "platform's default applies instead",
                )
            return
        except (Incomplete, axml.AxmlError) as e:
            ctx.unfinished(NETWORK, f"the network security configuration could not be read ({e})")
            return
    ctx.unfinished(
        NETWORK, "the manifest names a network security configuration that could not be found"
    )


def _related(host: str, targets: tuple[str, ...]) -> bool:
    return any(host == t or host.endswith("." + t) for t in targets)


_USER_CA_BY_DEFAULT = "CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"


def check_network(ctx: Context) -> Iterator[RawFinding]:
    m = ctx.manifest
    target = m.effective_target_sdk()
    cfg = ctx.network_config
    declares_config = m.network_security_config != ""
    for why in ctx.corpus.skipped_code + ctx.corpus.skipped_content + ctx.corpus.skipped_urls:
        ctx.unfinished(NETWORK, why)
    if m.sdk_ambiguous:
        ctx.unfinished(NETWORK, _SDK_AMBIGUOUS)
    if "usesCleartextTraffic" in m.varying:
        ctx.note(
            NETWORK,
            "android:usesCleartextTraffic is taken from a resource whose value is not the "
            "same in every configuration: the value that exposes the app is the one judged",
        )

    # What a check here says about a default rests on the SDK levels, and what
    # it says about the manifest's own switch rests on reading it.
    unread = set(m.unresolved)
    sdk_known = not ({"minSdkVersion", "targetSdkVersion"} & unread)
    for name in ("usesCleartextTraffic", "minSdkVersion", "targetSdkVersion"):
        if name in unread:
            ctx.unfinished(NETWORK, f"android:{name} points at a resource that could not be read")

    # Cleartext for every host. Where a network security configuration is
    # declared, the platform (API 24+) takes the answer from it alone and
    # ignores android:usesCleartextTraffic; what its <base-config> does not
    # say is the default of the API level the app targets.
    reason = ""
    if cfg is not None:
        if cfg.cleartext_base:
            reason = f'{cfg.path}: <base-config cleartextTrafficPermitted="true">'
        elif cfg.cleartext_base is None and sdk_known and target < 28:
            reason = (
                f"{cfg.path} does not set cleartextTrafficPermitted for all hosts and "
                f"targetSdkVersion is {target}; below 28 the default is to allow cleartext"
            )
        elif m.uses_cleartext is True and sdk_known and m.effective_min_sdk() < 24:
            reason = (
                '<application android:usesCleartextTraffic="true">, which Android below 7.0 '
                "follows: there the network security configuration is not read, and the app "
                f"installs from API {m.effective_min_sdk()}"
            )
    elif m.uses_cleartext is True:
        reason = '<application android:usesCleartextTraffic="true">'
    elif (
        m.uses_cleartext is None
        and "usesCleartextTraffic" not in unread
        and sdk_known
        and target < 28
        and not declares_config
    ):
        reason = (
            f"android:usesCleartextTraffic is not set and targetSdkVersion is {target}; "
            "below 28 the default is to allow cleartext"
        )
    if reason:
        yield _finding(
            ctx,
            NETWORK,
            "cleartext_allowed",
            title="App permits cleartext (HTTP) traffic",
            description=(
                "The app is allowed to talk to any host without TLS. Anything it sends or "
                "receives over http:// can be read and changed by whoever shares the network — "
                "a café Wi-Fi, a rogue access point, a compromised router. One forgotten http:// "
                "URL or one redirect is enough; the platform will not stop it."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            cvss="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
            evidence=reason,
            # Where it was filed before this distinction was made: under the
            # configuration only when its base-config says so in as many words.
            where=cfg.path if cfg is not None and cfg.cleartext_base else "AndroidManifest.xml",
            remediation=(
                'Serve everything over HTTPS and set android:usesCleartextTraffic="false", or in '
                "the network security configuration "
                '<base-config cleartextTrafficPermitted="false">. '
                "If one legacy host truly cannot do TLS, allow cleartext for that domain alone in "
                "a <domain-config> and send nothing sensitive to it."
            ),
            references=[_NSC_DOC, f"{_MANIFEST_APP}#usesCleartextTraffic", _cwe(319)],
        )
    elif cfg is not None and cfg.cleartext_domains:
        yield _finding(
            ctx,
            NETWORK,
            "cleartext_domains",
            title="App permits cleartext (HTTP) traffic to specific domains",
            description=(
                "The network security configuration allows connections without TLS to the "
                "domains listed. Traffic to them can be read and changed on the network. That "
                "is a deliberate exception; check that each one is still needed and that "
                "nothing sensitive goes to it."
            ),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            # Only what the app sends to the hosts listed, when it does.
            cvss="CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
            evidence=f'{cfg.path}: cleartextTrafficPermitted="true" for '
            + _listed(cfg.cleartext_domains),
            where=cfg.path,
            remediation=(
                "Move each listed host to HTTPS and remove its <domain-config>, or set "
                'cleartextTrafficPermitted="false" on it.'
            ),
            references=[_NSC_DOC, _cwe(319)],
        )

    # With a configuration whose <base-config> names no trust anchors, the
    # platform's default anchors apply: below API 24 they include user CAs.
    user_ca_by_default = (
        cfg is not None and not cfg.user_ca and not cfg.base_anchors and sdk_known and target < 24
    )
    if cfg is not None and user_ca_by_default:
        yield _finding(
            ctx,
            NETWORK,
            "user_ca_trusted",
            title="App trusts user-installed CA certificates",
            description=(
                f"The app targets API {target}, and its network security configuration names no "
                "trust anchors for all hosts. Below API 24 the default is then to trust CA "
                "certificates the user installed, so any CA added to the device can issue "
                "certificates the app accepts."
            ),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            # A default the app did not ask for, on the devices old enough to
            # have it: rated below a configuration that asks for user CAs.
            cvss=_USER_CA_BY_DEFAULT,
            evidence=(
                f"targetSdkVersion: {target}; {cfg.path} has no <trust-anchors> in a <base-config>"
            ),
            where=cfg.path,
            remediation=(
                "Target API 24 or later, where only system CAs are trusted by default, or give "
                'the <base-config> the trust anchors <certificates src="system"/>.'
            ),
            references=[_NSC_DOC, _cwe(295)],
        )
    elif cfg is not None and cfg.user_ca:
        yield _finding(
            ctx,
            NETWORK,
            "user_ca_trusted",
            title="App trusts user-installed CA certificates",
            description=(
                "The network security configuration adds the user certificate store to the "
                "app's trust anchors. Any CA installed on the device — by its owner, by a "
                "device-management profile, or by someone who had the unlocked phone for a "
                "minute — can then issue certificates the app accepts, and read its TLS traffic."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            cvss="CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
            evidence=f'{cfg.path}: <certificates src="user"/> in '
            + _listed(sorted(set(cfg.user_ca_where))),
            where=cfg.path,
            remediation=(
                'Remove <certificates src="user"/> from <base-config> and <domain-config>; keep '
                "it only inside <debug-overrides>, which applies to debuggable builds and lets "
                "testers use an intercepting proxy."
            ),
            references=[_NSC_DOC, _cwe(295)],
        )
    elif cfg is None and not declares_config and sdk_known and target < 24:
        yield _finding(
            ctx,
            NETWORK,
            "user_ca_trusted",
            title="App trusts user-installed CA certificates",
            description=(
                f"The app targets API {target} and has no network security configuration. Below "
                "API 24 the default is to trust CA certificates the user installed, so any CA "
                "added to the device can issue certificates the app accepts."
            ),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            # A default the app did not ask for, on the devices old enough to
            # have it: rated below a configuration that asks for user CAs.
            cvss=_USER_CA_BY_DEFAULT,
            evidence=f"targetSdkVersion: {target}; no android:networkSecurityConfig",
            remediation=(
                "Target API 24 or later, where only system CAs are trusted by default, or add a "
                "network security configuration whose trust anchors are "
                '<certificates src="system"/>.'
            ),
            references=[_NSC_DOC, _cwe(295)],
        )

    if cfg is not None and cfg.expired_pins:
        yield _finding(
            ctx,
            NETWORK,
            "pin_set_expired",
            title="Certificate pinning has expired and is no longer enforced",
            description=(
                "The network security configuration pins the certificates of some domains, "
                "with an expiration date that has passed. After that date Android stops "
                "checking the pins — by design, so that an app nobody updates keeps working — "
                "and the connections fall back to trusting any certificate authority the "
                "device trusts. The protection the pins were added for is gone, without any "
                "sign of it in the app."
            ),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            cvss="CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
            evidence=f"{cfg.path}: <pin-set> for " + "; ".join(cfg.expired_pins[:10]),
            remediation=(
                "Ship a release whose <pin-set> has a later expiration and the current pins — "
                "with a backup pin for the key you would rotate to — and set a reminder well "
                "before the new date. If pinning is no longer wanted, remove the <pin-set> so "
                "the configuration says what is enforced."
            ),
            references=[f"{_NSC_DOC}#CertificatePinning", _cwe(295)],
        )

    hosts = ctx.corpus.http_hosts
    if hosts:
        own = sorted(h for h in hosts if _related(h, ctx.target_hosts))
        ordered = own + sorted(h for h in hosts if h not in own)
        yield _finding(
            ctx,
            NETWORK,
            "cleartext_urls",
            title="Cleartext http:// URLs embedded in the app",
            description=(
                (
                    "The app contains cleartext (http:// or ws://) URLs for this project's "
                    "own targets "
                    f"({_listed(own, 4)}). If the app requests them, that traffic — and any "
                    "session it carries — crosses the network unencrypted. "
                    if own
                    else ""
                )
                + f"{len(hosts)} host(s) appear in the app with an http:// or ws:// URL. Some "
                "are never fetched (a library's documentation link, an XML namespace); the "
                "ones the app does request are sent in the clear. Check each against what the "
                "app does."
            ),
            severity=Severity.MEDIUM if own else Severity.LOW,
            confidence=Confidence.MEDIUM if own else Confidence.LOW,
            # For the project's own servers the traffic is the app's own; for
            # the rest, whether the app ever requests the URL is not known.
            cvss=(
                "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"
                if own
                else "CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
            ),
            evidence="\n".join(
                f"{'ws' if h in ctx.corpus.ws_only_hosts else 'http'}://{h}  (in {hosts[h]})"
                for h in ordered[:20]
            )
            + (f"\n… and {len(ordered) - 20} more" if len(ordered) > 20 else ""),
            where="code",
            remediation=(
                "Change the URLs the app really requests to https://, and block the rest by "
                "disallowing cleartext traffic (see the network security configuration), so a "
                "URL that slips through fails instead of leaking."
            ),
            references=[_NSC_DOC, _cwe(319)],
        )

    if ctx.corpus.firebase_databases:
        urls = ctx.corpus.firebase_databases
        yield _finding(
            ctx,
            NETWORK,
            "firebase_database",
            title="App uses a Firebase Realtime Database — check its rules",
            description=(
                "The app points at a Firebase Realtime Database. Such a database is only as "
                "private as its security rules: one left in test mode answers anyone who "
                "requests <database-url>/.json, no credentials needed. RiftScope did not request "
                "it — the database is hosted by Google, outside this target's scope."
            ),
            severity=Severity.INFO,
            confidence=Confidence.MEDIUM,
            cvss="",
            evidence="\n".join(f"{u}  (in {src})" for u, src in sorted(urls.items())[:10]),
            where="code",
            remediation=(
                "In the Firebase console, make sure the database rules require authentication "
                "and limit each user to their own data; nothing should be readable or writable "
                'with ".read": true or ".write": true at the root. With the owner\'s agreement, '
                "confirm by requesting <database-url>/.json without credentials: it must be denied."
            ),
            references=["https://firebase.google.com/docs/database/security", _cwe(284)],
        )


# ── apk_signing ──────────────────────────────────────────────────────────────

_SIGNING_DOC = "https://source.android.com/docs/security/features/apksigning"
_WEAK_HASHES = ("md5", "sha1")


def check_signing(ctx: Context) -> Iterator[RawFinding]:
    s = ctx.signing
    minimum = ctx.manifest.effective_min_sdk()
    if s.detail:
        ctx.unfinished(SIGNING, s.detail)

    if not s.signed and not s.block_unreadable:
        yield _finding(
            ctx,
            SIGNING,
            "unsigned",
            title="APK is not signed",
            description=(
                "The file carries no v1, v2 or v3 signature. Android will not install it, so "
                "this is a build artefact rather than what users receive: the release is signed "
                "afterwards, and its signature and certificate were not checked here."
            ),
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            cvss="",
            evidence="No META-INF signature block and no APK Signing Block",
            where="signature",
            remediation="Upload the signed release APK, exactly as it is distributed.",
            references=[_SIGNING_DOC],
        )
        return

    if s.v1 and not (s.v2 or s.v3) and not s.block_unreadable:
        exposed = minimum < 27
        yield _finding(
            ctx,
            SIGNING,
            "v1_only",
            title="APK is signed with the v1 (JAR) scheme only",
            description=(
                "v1 signing covers the files inside the archive, not the archive itself. On "
                "Android 5.0 to 8.0 without the December 2017 patch, that lets an attacker "
                "prepend code to the APK without breaking its signature (the Janus flaw, "
                "CVE-2017-13156), so a tampered update still installs over the real app. "
                "Schemes v2 and later sign the whole file."
                + (
                    f" With minSdkVersion {minimum} the app installs on affected versions."
                    if exposed
                    else f" With minSdkVersion {minimum} the app does not install on the "
                    "affected versions; what is left is a signature that does not cover the "
                    "whole file."
                )
            ),
            severity=Severity.MEDIUM if exposed else Severity.LOW,
            confidence=Confidence.HIGH,
            cvss=(
                "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N"
                if exposed
                else "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"
            ),
            evidence=f"Signature schemes present: v1 only\nminSdkVersion: {minimum}",
            where="signature",
            cve="CVE-2017-13156",
            remediation=(
                "Sign with APK Signature Scheme v2 and v3 as well. The Android Gradle plugin and "
                "apksigner do this by default; check that v2 signing was not switched off "
                "(v2SigningEnabled false) and that no later step re-signs or re-zips the APK. "
                "Verify with: apksigner verify --verbose app.apk"
            ),
            references=[
                f"{_SIGNING_DOC}/v2",
                "https://nvd.nist.gov/vuln/detail/CVE-2017-13156",
                _cwe(347),
            ],
        )
    elif (
        s.v1
        and minimum < 24
        and not s.block_unreadable
        # A level that could not be read is not API 1.
        and "minSdkVersion" not in ctx.manifest.unresolved
    ):
        # A v2 or v3 signature covers the whole file — on the Android versions
        # that know it. Android 5.0 to 6.0 check the v1 signature alone.
        newer = " and ".join(name for name in s.schemes if name != "v1")
        yield _finding(
            ctx,
            SIGNING,
            "janus",
            title="APK can be altered without breaking its signature on Android 5.0–6.0 (Janus)",
            description=(
                f"The APK carries a v1 (JAR) signature beside {newer}, "
                f"and with minSdkVersion {minimum} it installs on Android 5.0 to 6.0 (API 21 "
                "to 23). Those versions do not know the newer schemes and verify the v1 "
                "signature alone, which covers the files inside the archive and not the "
                "archive itself: an attacker can prepend code to the APK without breaking it "
                "(the Janus flaw, CVE-2017-13156), so a tampered update installs over the "
                "real app there. Android 7.0 and later verify the v2 or v3 signature, which "
                "covers the whole file, and are not affected."
            ),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            cvss="CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
            evidence=f"Signature schemes present: {', '.join(s.schemes)}\n"
            f"minSdkVersion: {minimum} — Android 5.0–6.0 (API 21–23) verify v1 only",
            where="signature",
            cve="CVE-2017-13156",
            remediation=(
                "Raise minSdkVersion to 24 or later, so that every device the app installs on "
                "verifies the v2 or v3 signature. While older versions must stay supported, "
                "distribute only through a store that checks uploads, and tell users of those "
                "devices to update Android: the flaw was patched in December 2017."
            ),
            references=[
                f"{_SIGNING_DOC}/v2",
                "https://nvd.nist.gov/vuln/detail/CVE-2017-13156",
                _cwe(347),
            ],
        )

    for cert in s.certificates:
        subject = cert.subject
        known = (
            "a debug certificate"
            if cert.debug
            else "the Android Open Source Project test key"
            if "android@android.com" in subject and "CN=Android," in subject + ","
            else ""
        )
        if known:
            yield _finding(
                ctx,
                SIGNING,
                f"known_key:{cert.sha256[:16]}",
                title=f"APK is signed with {known}",
                description=(
                    (
                        "The signing certificate is the one the Android build tools generate for "
                        "debug builds. Its key lives unprotected on a developer machine with a "
                        "password everyone knows, "
                        if cert.debug
                        else "The signing certificate is the test key published in the Android "
                        "source tree. Its private key is public, "
                    )
                    + "so the signature proves nothing about who built this file: someone else "
                    "can sign a modified copy that Android accepts as an update to this app. "
                    "App stores reject such builds; if this one reaches users another way, that "
                    "is the risk."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                cvss="CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
                evidence=f"Subject: {subject}\nSHA-256: {cert.sha256}\n"
                f"Schemes: {', '.join(s.schemes)}",
                where="signature",
                remediation=(
                    "Sign the release with your own release key, kept in a keystore only the "
                    "release process can use (or use Play App Signing), and distribute only "
                    "that build."
                ),
                references=[f"{_DOCS}/studio/publish/app-signing", _cwe(321)],
            )
        if cert.signature_hash in _WEAK_HASHES:
            yield _finding(
                ctx,
                SIGNING,
                f"weak_cert_hash:{cert.sha256[:16]}",
                title=f"Signing certificate is signed with {cert.signature_hash.upper()}",
                description=(
                    f"The signing certificate's own signature uses {cert.signature_hash.upper()}, "
                    "a hash for which collisions can be produced. Android pins the certificate "
                    "itself rather than a chain, so this does not let someone forge the app "
                    "today, but it is a sign of an old key that is due for replacement."
                ),
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                cvss="CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
                evidence=f"Subject: {subject}\nSignature algorithm hash: {cert.signature_hash}\n"
                f"Valid: {cert.not_before} to {cert.not_after}",
                where="signature",
                remediation=(
                    "Rotate to a new signing key with a SHA-256 certificate. APK Signature "
                    "Scheme v3 key rotation (or Play App Signing's key upgrade) lets existing "
                    "installs accept updates signed with the new key."
                ),
                references=[f"{_SIGNING_DOC}/v3", _cwe(328)],
            )
        if (cert.key_type in ("RSA", "DSA") and 0 < cert.key_bits < 2048) or (
            cert.key_type == "EC" and 0 < cert.key_bits < 224
        ):
            yield _finding(
                ctx,
                SIGNING,
                f"weak_cert_key:{cert.sha256[:16]}",
                title=f"Signing key is too short ({cert.key_bits}-bit {cert.key_type})",
                description=(
                    f"The app is signed with a {cert.key_bits}-bit {cert.key_type} key. Keys of "
                    "that size are within reach of a well-resourced attacker, and whoever "
                    "recovers the key can sign updates Android accepts as this app."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                cvss="CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
                evidence=f"Subject: {subject}\nKey: {cert.key_type} {cert.key_bits} bits",
                where="signature",
                remediation=(
                    "Rotate to an RSA key of at least 2048 bits (or an EC P-256 key) using APK "
                    "Signature Scheme v3 key rotation or Play App Signing's key upgrade."
                ),
                references=[f"{_SIGNING_DOC}/v3", _cwe(326)],
            )


# ── apk_secrets ──────────────────────────────────────────────────────────────


_C_MED = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"


def check_secrets(ctx: Context) -> Iterator[RawFinding]:
    corpus = ctx.corpus
    for why in corpus.skipped_code + corpus.skipped_content + corpus.skipped_secrets:
        ctx.unfinished(SECRETS, why)

    for kind, values in sorted(corpus.secrets.items()):
        rule = secret_patterns.RULES.get(kind)
        if rule is None or not values:
            continue
        # One finding per credential, not per kind: a decision about one key
        # ("the vendor SDK's sample") must not cover another key of the same
        # kind, in this build or the next. By digest, so the same keys are the
        # ones reported whatever order the files were read in.
        hits = sorted(values.values(), key=lambda h: h.digest)
        for hit in hits[:MAX_SECRET_FINDINGS]:
            yield _finding(
                ctx,
                SECRETS,
                f"secret:{kind}:{hit.digest}",
                title=f"Hardcoded {rule.label} in the app",
                description=(
                    f"A {rule.label} is stored in the app's files. An APK is a public archive: "
                    "everything in it can be read by anyone who downloads the app, however the "
                    f"code was obfuscated. {rule.risk}"
                ),
                severity=rule.severity,
                confidence=rule.confidence,
                cvss=rule.cvss,
                # The value is masked: the evidence says where to look, it is
                # not another copy of the credential.
                evidence=f"{hit.masked}\n"
                + "\n".join(f"in {source}" for source in hit.sources)
                + (f"\n{hit.count} occurrence(s) in all" if hit.count > len(hit.sources) else ""),
                where="files",
                remediation=(
                    f"{rule.fix} Removing it from the next build is not enough on its own: the "
                    "builds already published still contain it."
                ),
                references=[_RISKS, _MASVS, _cwe(798)],
            )
        rest = hits[MAX_SECRET_FINDINGS:]
        untracked = corpus.secret_untracked.get(kind, 0)
        if rest or untracked:
            # Which ones fall inside the cap can change with the build.
            ctx.capped.setdefault(SECRETS, []).append(f"secret:{kind}:")
            yield _finding(
                ctx,
                SECRETS,
                f"secret:{kind}:more",
                title=f"More values shaped like a {rule.label} in the app",
                description=(
                    f"The app's files hold more distinct values shaped like a {rule.label} "
                    f"than are reported one by one (the first {MAX_SECRET_FINDINGS} are). "
                    "That many usually means test data or a list shipped with a library "
                    "rather than the app's own credentials — but each is a value to look "
                    f"at. {rule.risk}"
                ),
                severity=rule.severity,
                confidence=Confidence.LOW,
                cvss=rule.cvss,
                evidence="\n".join(f"{h.masked}  (in {_listed(h.sources, 2)})" for h in rest[:15])
                + (f"\n… and {len(rest) - 15} more" if len(rest) > 15 else "")
                + (
                    f"\n{untracked} further occurrence(s) of values that were not told apart"
                    if untracked
                    else ""
                ),
                where="files",
                remediation=(
                    f"{rule.fix} Removing it from the next build is not enough on its own: the "
                    "builds already published still contain it."
                ),
                references=[_RISKS, _MASVS, _cwe(798)],
            )

    if corpus.keystore_files:
        files = corpus.keystore_files
        yield _finding(
            ctx,
            SECRETS,
            "bundled_keystore",
            title="Keystore file bundled in the APK",
            description=(
                "The APK ships a keystore file. A keystore holds private keys or the "
                "certificates the app pins; its password, if the app opens it, is in the code "
                "next to it. If it holds a private key — a client certificate, or worse the "
                "signing key — that key is now public. A keystore holding only public "
                "certificates (a trust store) is harmless: open it to tell which this is."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            cvss=_C_MED,
            evidence="\n".join(files[:20]),
            where="files",
            remediation=(
                "Do not ship private keys in the app. Generate per-device keys in the Android "
                "Keystore, or enrol the device with your server to obtain a client certificate. "
                "Replace any private key that was shipped."
            ),
            references=[f"{_DOCS}/privacy-and-security/keystore", _cwe(321)],
        )


# ── apk_code ─────────────────────────────────────────────────────────────────

_TLS_FIX = (
    "Delete the override and let the platform validate the connection. For a server with a "
    "private CA or a self-signed certificate, add that certificate as a trust anchor for its "
    "domain in the network security configuration; for testing, put it under <debug-overrides>. "
    "If the class belongs to a library, update the library or configure it to validate."
)


def check_code(ctx: Context) -> Iterator[RawFinding]:
    corpus = ctx.corpus
    minimum = ctx.manifest.effective_min_sdk()
    for why in corpus.skipped_code:
        ctx.unfinished(CODE, why)
    if not corpus.dex_files and not corpus.skipped_code:
        ctx.note(CODE, "the APK has no classes.dex (a resource-only or split APK)")

    if corpus.trust_all_classes:
        classes = corpus.trust_all_classes
        yield _finding(
            ctx,
            CODE,
            "trust_all_certificates",
            title="App accepts any TLS certificate (empty X509TrustManager)",
            description=(
                "The app contains a trust manager whose checkServerTrusted() does nothing. A "
                "connection that uses it accepts whatever certificate the other side presents, "
                "so anyone on the network path can impersonate the server and read or change "
                "the traffic, credentials and session tokens included. Whether the app's own "
                "connections use this class is what to confirm: find where it is installed "
                "(SSLContext.init, an OkHttp or HttpsURLConnection socket factory)."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            cvss="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            evidence="checkServerTrusted() returns without checking in:\n"
            + "\n".join(classes[:20]),
            where="code",
            remediation=_TLS_FIX,
            references=[_NSC_DOC, _SECURITY_TIPS, _cwe(295)],
        )

    if corpus.hostname_all_classes or corpus.allow_all_references:
        lines: list[str] = []
        if corpus.hostname_all_classes:
            lines.append("HostnameVerifier.verify() always returns true in:")
            lines.extend(corpus.hostname_all_classes[:20])
        if corpus.allow_all_references:
            lines.append("The code refers to: " + _listed(corpus.allow_all_references, 6))
        yield _finding(
            ctx,
            CODE,
            "hostname_verification_disabled",
            title="App accepts a TLS certificate for any host name",
            description=(
                "The app contains a hostname verifier that accepts every name. A connection "
                "that uses it checks that the certificate is valid but not that it belongs to "
                "the server being called, so a valid certificate for any other site is enough "
                "to impersonate the server."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM if corpus.hostname_all_classes else Confidence.LOW,
            cvss="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            evidence="\n".join(lines),
            where="code",
            remediation=_TLS_FIX,
            references=[_NSC_DOC, _SECURITY_TIPS, _cwe(297)],
        )

    if corpus.ssl_proceed_classes:
        yield _finding(
            ctx,
            CODE,
            "webview_ssl_error_ignored",
            title="WebView continues loading after a TLS certificate error",
            description=(
                "A WebViewClient in the app answers onReceivedSslError() by calling "
                "handler.proceed(). The page then loads although its certificate failed "
                "validation, so an attacker on the network can serve the WebView any content — "
                "including script that runs with whatever the page and its JavaScript bridges "
                "can reach. Google Play rejects apps that do this unconditionally; check whether "
                "the call is behind a condition."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            cvss="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            evidence="onReceivedSslError() calls SslErrorHandler.proceed() in:\n"
            + "\n".join(corpus.ssl_proceed_classes[:20]),
            where="code",
            remediation=(
                "Call handler.cancel() in onReceivedSslError(), or do not override it (cancel is "
                "the default). Fix the certificate on the server rather than accepting the error "
                "in the app."
            ),
            references=[f"{_DOCS}/reference/android/webkit/WebViewClient", _cwe(295)],
        )

    if corpus.js_interface_receivers:
        old = minimum < 17
        yield _finding(
            ctx,
            CODE,
            "webview_javascript_interface",
            title="WebView exposes a JavaScript interface",
            description=(
                "The app calls addJavascriptInterface(), which hands a Java object to the "
                "JavaScript of whatever page the WebView shows. "
                + (
                    f"With minSdkVersion {minimum} the app runs on Android versions below 4.2, "
                    "where page script can use reflection through that object to run arbitrary "
                    "code as the app (CVE-2012-6636). "
                    if old
                    else "Every method annotated @JavascriptInterface becomes callable by that "
                    "script. "
                )
                + "If the WebView can ever show content the app does not control — a third-party "
                "page, an http:// page, a link the user followed — that content gets the bridge."
            ),
            severity=Severity.HIGH if old else Severity.LOW,
            confidence=Confidence.MEDIUM if old else Confidence.LOW,
            cvss=(
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H"
                if old
                # A bridge is there; what a page can do through it is not known.
                else "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
            ),
            evidence="addJavascriptInterface() is called on: "
            + _listed(corpus.js_interface_receivers, 10)
            + _js_interface_callers(corpus),
            where="code",
            remediation=(
                "Load only your own HTTPS content in a WebView that has a bridge, and check the "
                "page's origin before acting on a bridge call. Keep the bridge's methods few and "
                "harmless, validate their arguments, and prefer WebMessageListener "
                "(androidx.webkit), which is bound to the origins you list."
                + (" Raise minSdkVersion to 17 or later." if old else "")
            ),
            references=[f"{_DOCS}/reference/android/webkit/WebView", _RISKS, _cwe(749)],
        )

    if corpus.file_access_methods:
        yield _finding(
            ctx,
            CODE,
            "webview_file_access",
            title="WebView file-URL access settings are changed by the app",
            description=(
                "The app calls " + " and ".join(f"{m}()" for m in corpus.file_access_methods) + ". "
                "Set to true, these let script in a file:// page read other local files, and "
                "with universal access send them to any origin — so a single HTML file an "
                "attacker gets the WebView to open can take the app's private files. The call "
                "may also be setting them to false, which is the safe value: read the call "
                "sites to see which."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.LOW,
            cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
            evidence="Referenced: " + ", ".join(corpus.file_access_methods),
            where="code",
            remediation=(
                "Leave both settings false (the default since Android 4.1) and do not load "
                "file:// URLs; serve bundled pages through WebViewAssetLoader "
                "(androidx.webkit) under an https://appassets.androidplatform.net origin."
            ),
            references=[f"{_DOCS}/reference/android/webkit/WebSettings", _cwe(200)],
        )

    if corpus.weak_ciphers:
        ciphers = corpus.weak_ciphers
        at_call = corpus.cipher_calls
        yield _finding(
            ctx,
            CODE,
            "weak_cipher",
            title="App uses a weak cipher or cipher mode",
            description=(
                "The code names cipher transformations that do not protect data well: "
                + _listed(sorted(ciphers), 8)
                + ". DES, RC2 and RC4 are broken, and Triple DES is deprecated. ECB mode — "
                "which is what a bare “AES” means, since it is the default when no mode is "
                "named — encrypts equal blocks to equal output, which leaks the structure of "
                "the data and lets blocks be reordered. RSA without padding is malleable, and "
                "password-based encryption on MD5 and DES is weak twice over. What each is "
                "used for decides how much this matters: a library's legacy fallback is not "
                "the app's token storage."
            ),
            severity=Severity.MEDIUM,
            # Read at the call that asks for the cipher, or only found among
            # the strings of a file that makes such a call somewhere.
            confidence=Confidence.MEDIUM if at_call else Confidence.LOW,
            cvss="CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
            evidence="\n".join(
                f"{c}  (in {src}: "
                + (
                    "passed to Cipher.getInstance)"
                    if c in at_call
                    else "a string of the file; the call that uses it was not found)"
                )
                for c, src in sorted(ciphers.items())[:20]
            ),
            where="code",
            remediation=(
                "Encrypt with AES-256 in GCM mode (AES/GCM/NoPadding) with a fresh random nonce "
                "per message and a key held in the Android Keystore. Jetpack Security or Tink "
                "does this correctly so the app does not have to."
            ),
            references=[f"{_DOCS}/privacy-and-security/cryptography", _cwe(327)],
        )

    # The ones followed to the key first: they are what the cap must not cut.
    keys = sorted(corpus.hardcoded_keys.values(), key=lambda h: (not h.followed, h.digest))
    for hit in keys[:MAX_KEY_FINDINGS]:
        if hit.followed == "password":
            title = "Password an encryption key is derived from is written into the code"
            what = (
                "A constant in the code is passed to PBEKeySpec as the password an encryption "
                "key is derived from. The key is therefore the same in every copy of the app, "
                "and anyone who downloads the APK can derive it"
            )
        elif hit.followed:
            title = "Encryption key is written into the code"
            what = (
                "A constant in the code is what the app makes its encryption key from: it "
                "reaches new SecretKeySpec() as the key. The key is therefore the same in "
                "every copy of the app and can be read out of the APK by anyone who downloads "
                "it"
            )
        else:
            title = "Possible encryption key written into the code"
            what = (
                "A class that builds an encryption key (new SecretKeySpec) holds a string "
                "constant as long as a key, and no constant could be followed to the call that "
                "makes the key. If that string is the key, it is the same in every copy of the "
                "app and can be read out of the APK by anyone who downloads it"
            )
        yield _finding(
            ctx,
            CODE,
            f"hardcoded_crypto_key:{hit.digest}",
            title=title,
            description=(
                f"{what}: whatever the app encrypts with it — stored passwords, tokens, files "
                "— is readable by whoever has the data and the app. "
                + (
                    "The constant was followed through the class to that call (its fields, "
                    "its own methods, and conversions such as getBytes or a Base64 decoder). "
                    "What the key protects is what to establish next."
                    if hit.followed
                    else "This was judged by the string's length and where it is: read the "
                    "class to see what the constant is used for."
                )
            ),
            severity=Severity.MEDIUM,
            # Followed to the key, or only a place to look.
            confidence=Confidence.HIGH if hit.followed else Confidence.LOW,
            cvss="CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            # Masked, like every other secret: the evidence says where to look.
            evidence=f"{hit.masked}\nin {hit.source}, class "
            + _listed(hit.classes, 6)
            + (
                "\nPassed to "
                + ("PBEKeySpec as the password" if hit.followed == "password" else "SecretKeySpec")
                if hit.followed
                else ""
            ),
            where="code",
            remediation=(
                "Do not ship the key. Generate it on the device in the Android Keystore "
                "(KeyGenParameterSpec), where it cannot be exported, or derive it from "
                "something only the user knows; Jetpack Security or Tink does this for stored "
                "data. Data already encrypted with the shipped key has to be re-encrypted: the "
                "builds already published still contain it."
            ),
            references=[
                f"{_DOCS}/privacy-and-security/keystore",
                f"{_DOCS}/privacy-and-security/cryptography",
                _cwe(321),
            ],
        )
    if len(corpus.hardcoded_keys) > MAX_KEY_FINDINGS:
        ctx.capped.setdefault(CODE, []).append("hardcoded_crypto_key:")
        ctx.note(
            CODE,
            f"{len(corpus.hardcoded_keys)} constants that are or may be a key were found in "
            f"classes that build one; the first {MAX_KEY_FINDINGS} are reported",
        )

    if corpus.js_enabled_classes:
        on = corpus.js_on_classes
        yield _finding(
            ctx,
            CODE,
            "webview_javascript_enabled",
            title="The app's own WebView runs JavaScript",
            description=(
                "Code under the app's own packages "
                + (
                    "switches JavaScript on in a WebView (setJavaScriptEnabled(true)). "
                    if on
                    else "calls WebSettings.setJavaScriptEnabled() with a value that was not "
                    "read here; if it is true, JavaScript is on. "
                )
                + "Script in whatever the WebView shows then runs inside the app. That is "
                "safe for the app's own HTTPS pages and nothing else: a page fetched over "
                "http://, a link the user followed, or a file another app can write (shared "
                "storage) lets an attacker run script there, with the page's cookies and any "
                "JavaScript bridge. What each WebView loads is what to check: read the "
                "classes named."
            ),
            severity=Severity.LOW,
            # Switched on, as read at the call; what the WebView loads is not known.
            confidence=Confidence.MEDIUM if on else Confidence.LOW,
            cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
            evidence="\n".join(
                f"{c}: setJavaScriptEnabled("
                + ("true)" if c in on else "…) — the value was not read")
                for c in corpus.js_enabled_classes[:20]
            )
            + (
                "\nOf these, shared external storage is used in: "
                + _listed([c for c in corpus.js_enabled_classes if c in storage_users], 6)
                if (storage_users := set(corpus.shared_storage_classes))
                & set(corpus.js_enabled_classes)
                else ""
            ),
            where="code",
            remediation=(
                "Leave JavaScript off in a WebView that does not need it. Where it is needed, "
                "load only your own HTTPS content, refuse other URLs in "
                "shouldOverrideUrlLoading(), and never load a file from shared storage."
            ),
            references=[f"{_DOCS}/reference/android/webkit/WebSettings", _RISKS, _cwe(79)],
        )

    if corpus.shared_storage_classes:
        scoped = minimum >= 29
        yield _finding(
            ctx,
            CODE,
            "shared_storage",
            title="The app's own code uses shared external storage",
            description=(
                "Code under the app's own packages asks for the shared storage directory "
                "(Environment.getExternalStorageDirectory or "
                "getExternalStoragePublicDirectory). "
                + (
                    f"With minSdkVersion {minimum} the app also runs on Android 9 and "
                    "earlier, where every app holding the storage permission can read and "
                    "change what is put there. "
                    if not scoped
                    else "What is put there outlives the app and can be read by apps the user "
                    "lets into shared storage. "
                )
                + "A statement, an export or a log written there is not private, and a file "
                "read back from there may have been changed by another app. Read the classes "
                "named to see what is written and what is read."
            ),
            severity=Severity.LOW if scoped else Severity.MEDIUM,
            confidence=Confidence.LOW,
            cvss=(
                "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
                if scoped
                else "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"
            ),
            evidence="Shared storage is asked for in:\n"
            + "\n".join(corpus.shared_storage_classes[:20])
            + (
                "\nThe manifest requests "
                + ", ".join(
                    p.rsplit(".", 1)[-1]
                    for p in ctx.manifest.uses_permissions
                    if p.endswith(("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE"))
                )
                if any(
                    p.endswith(("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE"))
                    for p in ctx.manifest.uses_permissions
                )
                else ""
            ),
            where="code",
            remediation=(
                "Keep the app's files in its private directory (Context.getFilesDir()), "
                "encrypted where they are sensitive. Hand a file to another app through a "
                "FileProvider, and treat anything read from shared storage as untrusted input."
            ),
            references=[f"{_DOCS}/training/data-storage", _RISKS, _cwe(922)],
        )

    if corpus.log_classes:
        named = corpus.log_sensitive
        yield _finding(
            ctx,
            CODE,
            "logging",
            title=(
                "The app's own code logs what looks like sensitive data"
                if named
                else "The app's own code writes to the system log"
            ),
            description=(
                "Code under the app's own packages calls android.util.Log"
                + (
                    ", and the methods that do carry strings that name what they write: a "
                    "password, a token, an account, a login. "
                    if named
                    else ". "
                )
                + "What is logged can be read with adb from a computer the device trusts, by "
                "apps holding READ_LOGS (on Android before 4.1, by any app), and it ends up in "
                "bug reports. A user name, a password, a session token or a server's answer "
                "written there has left the app. "
                + (
                    "The strings are in the same methods as the log calls; that they are what "
                    "is logged was not followed. Read those methods."
                    if named
                    else "Nothing in those methods names anything sensitive; whether anything "
                    "sensitive is logged is what to check."
                )
                + (
                    " The app is debuggable, so its log is the first place an attacker with "
                    "the device looks."
                    if ctx.manifest.debuggable
                    else ""
                )
            ),
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM if named else Confidence.LOW,
            cvss="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
            evidence=("In the methods that log:\n" + "\n".join(named) + "\n" if named else "")
            + "android.util.Log is called in:\n"
            + "\n".join(corpus.log_classes[:20])
            + (
                f"\n… and {len(corpus.log_classes) - 20} more"
                if len(corpus.log_classes) > 20
                else ""
            ),
            where="code",
            remediation=(
                "Log nothing a user or an attacker should not read: no credentials, tokens, "
                "personal data or full server responses. Remove debug logging from release "
                "builds (a logging wrapper that is a no-op outside debug builds, or R8's "
                "-assumenosideeffects for android.util.Log)."
            ),
            references=[_RISKS, _MASVS, _cwe(532)],
        )


def _js_interface_callers(corpus: Corpus) -> str:
    """Who calls addJavascriptInterface, for the evidence: a bridge in a
    bundled library's WebView is not the app's own WebView."""
    callers = corpus.js_interface_callers
    if not callers:
        return ""
    text = "\nCalled from: " + _listed(callers, 10)
    prefixes = corpus.own_prefixes
    if prefixes and not any(c.replace(".", "/").startswith(prefixes) for c in callers):
        text += (
            "\nNone of these is under the app's own packages ("
            + ", ".join(p.rstrip("/").replace("/", ".") for p in prefixes[:3])
            + "): the bridge may belong to a bundled library."
        )
    return text


# ── apk_components ───────────────────────────────────────────────────────────

_CWE_ID = re.compile(r"^CWE-[0-9]{1,6}$")


def check_components(ctx: Context) -> Iterator[RawFinding]:
    """Bundled libraries with a known CVE, by the imported CVE feed. New CVEs
    reach this check by importing a newer feed, not by changing code."""
    libraries = ctx.corpus.libraries
    for why in libraries.skipped + ctx.corpus.skipped_code + ctx.corpus.skipped_content:
        ctx.unfinished(COMPONENTS, why)
    found = libraries.all()
    if ctx.cve_feed is None or len(ctx.cve_feed) == 0:
        ctx.skipped[COMPONENTS] = (
            (
                "No CVE feed is imported"
                if ctx.cve_feed is None
                else "The imported CVE feed has no entries"
            )
            + f", so the {len(found)} libraries identified were not checked for known CVEs. "
            "Import one under Licensing & Offline."
        )
        return
    if not found:
        ctx.note(
            COMPONENTS,
            "No library with a version marker was identified in this APK, so there was "
            "nothing to check against the CVE feed.",
        )
        return

    reported = left_out = 0
    for lib in found:
        for hit in ctx.cve_feed.match_component(lib.names, lib.version, lib.name):
            if reported >= MAX_CVE_FINDINGS:
                left_out += 1
                continue
            reported += 1
            fixed = (
                f" Version {hit.fixed_in} is the first that is not affected."
                if hit.fixed_in
                else ""
            )
            yield _finding(
                ctx,
                COMPONENTS,
                f"vulnerable_component:{lib.name}:{hit.cve}",
                title=f"Known-vulnerable library: {lib.name} {lib.version} ({hit.cve})",
                description=(
                    f"The app bundles {lib.name} {lib.version}, which {hit.cve} affects. "
                    f"{hit.summary.strip()} "
                    "Whether the app can be attacked through it depends on whether it uses the "
                    "affected part of the library: the version says the flaw is present, not "
                    "that it is reachable."
                ),
                severity=hit.severity,
                confidence=Confidence.MEDIUM,
                cvss=hit.cvss[:100],
                cve=hit.cve,
                cwe=hit.cwe if _CWE_ID.match(hit.cwe) else "",
                evidence=f"{lib.name} {lib.version}  (identified from {lib.source})",
                where="libraries",
                remediation=(
                    f"Upgrade {lib.name} to a version {hit.cve} does not affect.{fixed} If the "
                    "library comes in through another dependency, raise that dependency or "
                    "force the fixed version in Gradle, then upload the new build to confirm "
                    "the marker is gone."
                ),
                references=[f"https://nvd.nist.gov/vuln/detail/{hit.cve}", _cwe(1395)],
            )
    if left_out:
        ctx.capped.setdefault(COMPONENTS, []).append("vulnerable_component:")
        ctx.note(
            COMPONENTS,
            f"{left_out} more known CVE(s) in bundled libraries are not reported one by one "
            f"(the first {MAX_CVE_FINDINGS} are)",
        )


RUNNERS = {
    MANIFEST: check_manifest,
    NETWORK: check_network,
    SIGNING: check_signing,
    SECRETS: check_secrets,
    CODE: check_code,
    COMPONENTS: check_components,
}
