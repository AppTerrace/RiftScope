"""Static analysis of one IPA file: read it, run the checks, report.

``analyze`` takes a path to an uploaded file and returns what the app is
(bundle id, version, the iOS it runs on, how it was signed, its frameworks),
what the checks found and — per check — whether it got to look at
everything. It runs nothing, sends nothing and touches no database: the
caller stores the result as it stores an APK's (app/apk/service.py), which is
why the report has an APK report's shape.

An IPA is a zip with the app's bundle under ``Payload/<Name>.app/``. What is
read of it:

  ``Info.plist``                 what the app declares: its id and versions,
                                 its transport-security exceptions, its URL
                                 schemes, what it asks permission for
  ``embedded.mobileprovision``   how the build was signed and for whom: a
                                 development, ad-hoc or enterprise profile —
                                 an App Store build has none
  the executable (Mach-O)        its header: position-independent or not,
                                 encrypted or not, its entitlements
  every other file               for credentials and addresses, with the
                                 scanners the APK analysis uses
  ``Frameworks/*.framework``     which libraries are bundled, and their
                                 versions

The file is hostile input: every read is bounded (the APK analysis's own
archive reader), a part that cannot be read makes the checks that needed it
*incomplete* rather than clean, and only a file that is not an IPA at all is
an error.

Not done, and said in each analysis where it matters: an executable that is
still encrypted — an App Store download — is not readable, so its strings,
its symbols and its protections are not judged; nothing is decompiled; and
the rules here cannot yet be switched off or reclassified in Scan
configuration, as the APK's can.
"""

from __future__ import annotations

import contextlib
import logging
import plistlib
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app import secret_patterns
from app.apk import content
from app.apk.analyzer import ApkReport
from app.apk.container import ApkArchive, ApkError, Incomplete, Limits
from app.enums import Confidence, ScanEngine, Severity
from app.ipa import excerpts, macho
from app.scanning.normalize import RawFinding

log = logging.getLogger("riftscope.ipa")

MB = 1024 * 1024
# The checks: a finding's ``test_class``.
BUNDLE = "ipa_bundle"
TRANSPORT = "ipa_transport"
SIGNING = "ipa_signing"
BINARY = "ipa_binary"
SECRETS = "ipa_secrets"
COMPONENTS = "ipa_components"
CHECKS = (BUNDLE, TRANSPORT, SIGNING, BINARY, SECRETS, COMPONENTS)

MAX_PLIST_BYTES = 2 * MB
MAX_PROFILE_BYTES = 4 * MB
# Of the executable: its header, its load commands and its signature are read
# from this much of it, and its strings searched in it.
MAX_BINARY_BYTES = 96 * MB
MAX_FILES = 6_000
MAX_FILE_BYTES = 48 * MB
MAX_SECRET_FINDINGS = 20
MAX_LISTED = 200
MAX_EXCEPTION_FINDINGS = 25
# An iOS below this no longer receives security updates. (iOS 15's last was
# in 2025; this is raised as versions age.)
MIN_OS_SUPPORTED = 16

# Each rule: its weakness, its OWASP Mobile Top 10 (2024) category and the
# MASVS control it bears on.
RULES: dict[str, tuple[str, str, str]] = {
    "ats_arbitrary_loads": ("CWE-319", "M5:2024", "MASVS-NETWORK-1"),
    "ats_web_content": ("CWE-319", "M5:2024", "MASVS-NETWORK-1"),
    "ats_exception": ("CWE-319", "M5:2024", "MASVS-NETWORK-1"),
    "ats_min_tls": ("CWE-326", "M5:2024", "MASVS-NETWORK-1"),
    "url_scheme": ("CWE-939", "M4:2024", "MASVS-PLATFORM-1"),
    "file_sharing": ("CWE-552", "M9:2024", "MASVS-STORAGE-2"),
    "min_os": ("CWE-1104", "M8:2024", "MASVS-CODE-3"),
    "get_task_allow": ("CWE-489", "M8:2024", "MASVS-RESILIENCE-4"),
    "development_profile": ("CWE-489", "M8:2024", "MASVS-RESILIENCE-4"),
    "not_pie": ("CWE-693", "M7:2024", "MASVS-CODE-4"),
    "stack_execution": ("CWE-693", "M7:2024", "MASVS-CODE-4"),
    "no_stack_canary": ("CWE-693", "M7:2024", "MASVS-CODE-4"),
    "secret": ("CWE-798", "M1:2024", "MASVS-STORAGE-1"),
}

_APPLE = "https://developer.apple.com/documentation"
_ATS = f"{_APPLE}/bundleresources/information-property-list/nsapptransportsecurity"
_MASVS = "https://mas.owasp.org/MASVS/"
_C_NET = "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N"
_C_LOW = "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
_C_LOCAL = "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"
_C_PHYSICAL = "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"

_BUNDLE_DIR = re.compile(r"^Payload/([^/]+\.app)/")
_BUNDLE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,199}$")
_PLIST_IN_CMS = re.compile(rb"<\?xml.*?</plist>", re.DOTALL)
_APPLE_DTD = re.compile(r"^http://www\.apple\.com/DTDs/[A-Za-z0-9.\-]+\.dtd$")
_SKIP_EXT = frozenset(
    {"png", "jpg", "jpeg", "gif", "heic", "webp", "car", "ttf", "otf", "mp3", "mp4", "mov", "m4a"}
    | {"wav", "caf", "aiff", "pdf", "nib", "storyboardc", "mom", "omo", "metallib", "scnassets"}
)


@dataclass
class _App:
    """What was read of the bundle, and what could not be."""

    archive: ApkArchive
    root: str  # "Payload/Name.app/"
    info: dict[str, Any]
    target_hosts: tuple[str, ...]
    profile: dict[str, Any] | None = None
    binary_name: str = ""
    binary: bytes = b""
    binary_cut: bool = False
    macho: macho.MachO | None = None
    entitlements: dict[str, Any] = field(default_factory=dict)
    corpus: content.Corpus = field(default_factory=content.Corpus)
    # Configuration files at the top of the bundle, kept for the review.
    configs: list[tuple[str, bytes]] = field(default_factory=list)
    frameworks: list[dict[str, str]] = field(default_factory=list)
    incomplete: dict[str, list[str]] = field(default_factory=dict)
    notes: dict[str, list[str]] = field(default_factory=dict)
    capped: dict[str, list[str]] = field(default_factory=dict)

    @property
    def bundle_id(self) -> str:
        return str(self.info.get("CFBundleIdentifier") or "")

    def unfinished(self, check: str, why: str) -> None:
        bucket = self.incomplete.setdefault(check, [])
        if why and why not in bucket:
            bucket.append(why)

    def note(self, check: str, text: str) -> None:
        self.notes.setdefault(check, []).append(text)


def is_ipa(path: str) -> bool:
    """Whether the file at ``path`` is an IPA rather than an APK: a zip with
    an app bundle's Info.plist under Payload/. Anything else is the APK
    analysis's to accept or refuse."""
    try:
        with ApkArchive(path) as archive:
            return _root(archive) is not None
    except ApkError:
        return False


def _root(archive: ApkArchive) -> str | None:
    for name in archive.names:
        m = _BUNDLE_DIR.match(name)
        if m and archive.has(f"Payload/{m.group(1)}/Info.plist"):
            return f"Payload/{m.group(1)}/"
    return None


def _plist(data: bytes) -> dict[str, Any]:
    """A property list, XML or binary. Raises ``ValueError`` for one that is
    neither, or is not a dictionary."""
    try:
        doc = plistlib.loads(data)
    except Exception as e:  # noqa: BLE001 — an untrusted parser's every error
        raise ValueError(f"not a property list ({type(e).__name__})") from e
    if not isinstance(doc, dict):
        raise ValueError("not a dictionary")
    return doc


def _finding(
    app: _App,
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
    where: str = "Info.plist",
    references: list[str] | None = None,
) -> RawFinding:
    cwe, owasp, masvs = RULES[key.split(":", 1)[0]]
    return RawFinding(
        title=title[:300],
        description=description,
        severity=severity,
        confidence=confidence,
        cwe=cwe,
        owasp_category=owasp,
        cvss_vector=cvss,
        endpoint=f"ipa://{app.bundle_id or 'unknown'}/{where}"[:2048],
        param=key[:200],
        evidence=evidence,
        engine=ScanEngine.APK,
        test_class=check,
        remediation=remediation,
        references=[*(references or []), f"{_MASVS}controls/{masvs}/"],
        check="ipa.rule",
    )


# ── Reading the bundle ───────────────────────────────────────────────────────


def _read_profile(app: _App) -> None:
    name = app.root + "embedded.mobileprovision"
    if not app.archive.has(name):
        return
    try:
        raw = app.archive.read(name, MAX_PROFILE_BYTES)
    except Incomplete as e:
        app.unfinished(SIGNING, f"the provisioning profile could not be read ({e})")
        return
    # A signed (CMS) envelope around a property list: the list is in it as
    # written, and that is what is read. The signature is not verified.
    m = _PLIST_IN_CMS.search(raw)
    try:
        app.profile = _plist(m.group(0)) if m else None
    except ValueError:
        app.profile = None
    if app.profile is None:
        app.unfinished(SIGNING, "the provisioning profile holds no property list that can be read")


def _read_binary(app: _App) -> None:
    executable = str(app.info.get("CFBundleExecutable") or "")
    name = app.root + executable
    if not executable or "/" in executable or not app.archive.has(name):
        app.unfinished(BINARY, "the bundle's executable (CFBundleExecutable) is not in the archive")
        return
    app.binary_name = name
    declared = app.archive.declared_size(name)
    try:
        app.binary = app.archive.read(name, MAX_BINARY_BYTES)
    except Incomplete as e:
        app.unfinished(BINARY, f"the executable could not be read ({e})")
        app.unfinished(SECRETS, f"the executable was not searched ({e})")
        return
    app.binary_cut = declared > len(app.binary)
    try:
        app.macho = macho.read(app.binary)
    except macho.NotMachO as e:
        app.unfinished(BINARY, f"the executable is not a Mach-O file that can be read ({e})")
        return
    if app.macho.entitlements:
        try:
            app.entitlements = _plist(app.macho.entitlements)
        except ValueError:
            app.unfinished(SIGNING, "the entitlements in the signature could not be read")
    if app.macho.encrypted:
        why = (
            "the executable is encrypted — this is a build downloaded from the App Store: its "
            "strings, its symbols and the code's own protections cannot be read from it. "
            "Upload the build your team made, or a decrypted copy"
        )
        app.unfinished(BINARY, why)
        app.unfinished(SECRETS, why)


def _scan_files(app: _App) -> None:
    """Every file of the bundle, searched for credentials and addresses."""
    corpus = app.corpus
    corpus.target_hosts = app.target_hosts
    names = [n for n in app.archive.names if n.startswith(app.root)]
    if len(names) > MAX_FILES:
        app.unfinished(
            SECRETS, f"the bundle holds {len(names):,} files; the first {MAX_FILES:,} were searched"
        )
    for name in sorted(names)[:MAX_FILES]:
        ext = name.rsplit(".", 1)[-1].lower() if "." in name.rsplit("/", 1)[-1] else ""
        if ext in _SKIP_EXT or "/_CodeSignature/" in name or name.endswith("/CodeResources"):
            continue
        if name == app.binary_name:
            data = b"" if app.macho is not None and app.macho.encrypted else app.binary
        else:
            try:
                data = app.archive.read(name, MAX_FILE_BYTES)
            except Incomplete as e:
                app.unfinished(SECRETS, f"{name[len(app.root) :]} was not searched ({e})")
                if "time limit" in str(e) or "MB of the archive" in str(e):
                    break
                continue
            except KeyError:
                continue
        if not data:
            continue
        rel = name[len(app.root) :]
        if "/" not in rel and name != app.binary_name and len(data) <= excerpts.MAX_CONFIG_BYTES:
            app.configs.append((rel, data))
        if data[:6] == b"bplist":
            # A binary property list holds its strings in a form no byte
            # pattern reads: searched as the text it says.
            # (One that cannot be read as such is searched as it is.)
            with contextlib.suppress(Exception):
                data = plistlib.dumps(plistlib.loads(data), fmt=plistlib.FMT_XML)
        try:
            content._scan_bytes(corpus, app.archive, name[len(app.root) :], data)
        except Incomplete as e:
            app.unfinished(SECRETS, str(e))
            break
        corpus.files_scanned += 1
    for why in corpus.skipped_content + corpus.skipped_secrets:
        app.unfinished(SECRETS, why)
    # Every property list written as XML names Apple's DTD by a cleartext
    # address. Nothing calls it: it is not an address of the app's.
    dtd = [url for url in corpus.urls if _APPLE_DTD.match(url)]
    for url in dtd:
        del corpus.urls[url]
    if dtd and not any(url.startswith("http://www.apple.com/") for url in corpus.urls):
        corpus.http_hosts.pop("www.apple.com", None)


def _read_frameworks(app: _App) -> None:
    prefix = app.root + "Frameworks/"
    seen: set[str] = set()
    for name in sorted(app.archive.names):
        if not name.startswith(prefix):
            continue
        part = name[len(prefix) :].split("/", 1)[0]
        if part in seen:
            continue
        seen.add(part)
        if len(app.frameworks) >= MAX_LISTED:
            app.note(
                COMPONENTS, f"more than {MAX_LISTED} bundled libraries: the rest are not listed"
            )
            break
        entry = {"name": part.rsplit(".", 1)[0], "version": "", "id": ""}
        plist_name = f"{prefix}{part}/Info.plist"
        if part.endswith(".framework") and app.archive.has(plist_name):
            try:
                info = _plist(app.archive.read(plist_name, MAX_PLIST_BYTES))
                entry["version"] = str(info.get("CFBundleShortVersionString") or "")[:60]
                entry["id"] = str(info.get("CFBundleIdentifier") or "")[:200]
            except (Incomplete, ValueError):
                app.unfinished(COMPONENTS, f"{part}'s Info.plist could not be read")
        app.frameworks.append(entry)


# ── The checks ───────────────────────────────────────────────────────────────


def _is_backend(app: _App, host: str) -> bool:
    host = host.lower().strip(".")
    return any(host == t or host.endswith("." + t) for t in app.target_hosts)


def check_transport(app: _App) -> Iterator[RawFinding]:
    """What the app excepts from App Transport Security, which by default
    refuses cleartext HTTP and old TLS for every connection the system's
    networking makes."""
    ats = app.info.get("NSAppTransportSecurity")
    if not isinstance(ats, dict):
        return
    domains = ats.get("NSExceptionDomains")
    domains = domains if isinstance(domains, dict) else {}
    if ats.get("NSAllowsArbitraryLoads") is True:
        own = sorted(h for h in app.corpus.http_hosts if _is_backend(app, h))
        yield _finding(
            app,
            TRANSPORT,
            "ats_arbitrary_loads",
            title="App Transport Security is switched off for every connection",
            description=(
                "Info.plist sets NSAllowsArbitraryLoads: the app may talk cleartext HTTP, and "
                "TLS of any version with any certificate strength, to any host. Whoever is on "
                "the network between the phone and a server the app reaches that way reads "
                "and changes what is sent."
                + (
                    " The app's files name its own backend with a cleartext URL: "
                    + ", ".join(own[:8])
                    + "."
                    if own
                    else ""
                )
                + (
                    " Exception domains are listed beside it; from iOS 10 the per-domain "
                    "settings win for those domains, and every other host is still open."
                    if domains
                    else ""
                )
            ),
            severity=Severity.HIGH if own else Severity.MEDIUM,
            confidence=Confidence.HIGH,
            cvss=_C_NET,
            evidence="NSAppTransportSecurity → NSAllowsArbitraryLoads = true",
            remediation=(
                "Remove NSAllowsArbitraryLoads. Serve every backend over HTTPS with TLS 1.2 or "
                "later; where one host truly cannot, except that host alone under "
                "NSExceptionDomains and plan its end."
            ),
            references=[_ATS],
        )
    if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
        yield _finding(
            app,
            TRANSPORT,
            "ats_web_content",
            title="Web views may load anything, over cleartext too",
            description=(
                "Info.plist sets NSAllowsArbitraryLoadsInWebContent: pages the app shows in a "
                "web view are exempt from App Transport Security. A page loaded over HTTP can "
                "be replaced on the way by whoever is on the network — inside the app's own "
                "window, where a user trusts what they see."
            ),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            cvss=_C_NET,
            evidence="NSAppTransportSecurity → NSAllowsArbitraryLoadsInWebContent = true",
            remediation=(
                "Remove it unless the app is a browser. Load the app's own pages over HTTPS, "
                "and open what is not the app's in the system browser."
            ),
            references=[_ATS],
        )
    reported = 0
    for domain in sorted(d for d in domains if isinstance(d, str)):
        rules = domains[domain] if isinstance(domains[domain], dict) else {}
        insecure = any(
            rules.get(key) is True
            for key in (
                "NSExceptionAllowsInsecureHTTPLoads",
                "NSTemporaryExceptionAllowsInsecureHTTPLoads",
                "NSThirdPartyExceptionAllowsInsecureHTTPLoads",
            )
        )
        version = str(
            rules.get("NSExceptionMinimumTLSVersion")
            or rules.get("NSTemporaryExceptionMinimumTLSVersion")
            or ""
        )
        if not insecure and version not in ("TLSv1.0", "TLSv1.1"):
            continue
        if reported >= MAX_EXCEPTION_FINDINGS:
            app.capped.setdefault(TRANSPORT, []).extend(["ats_exception:", "ats_min_tls:"])
            app.note(
                TRANSPORT,
                f"more than {MAX_EXCEPTION_FINDINGS} exception domains weaken transport "
                "security: the rest are not reported one by one",
            )
            break
        reported += 1
        ours = _is_backend(app, domain)
        subdomains = " and its subdomains" if rules.get("NSIncludesSubdomains") is True else ""
        if insecure:
            yield _finding(
                app,
                TRANSPORT,
                f"ats_exception:{domain[:120]}",
                title=f"Cleartext HTTP is allowed to {domain[:120]}",
                description=(
                    f"Info.plist excepts {domain}{subdomains} from App Transport Security: the "
                    "app may reach it over HTTP. What is sent there — a session, a form, an "
                    "answer the app acts on — can be read and changed on the network."
                    + (" This is one of the project's own targets." if ours else "")
                ),
                severity=Severity.MEDIUM if ours else Severity.LOW,
                confidence=Confidence.HIGH,
                cvss=_C_NET,
                evidence=(
                    f"NSExceptionDomains → {domain} → NSExceptionAllowsInsecureHTTPLoads = true"
                ),
                remediation=(
                    f"Serve {domain} over HTTPS and remove the exception. If it is a third "
                    "party's, ask them for HTTPS or stop sending anything of value there."
                ),
                references=[_ATS],
            )
        else:
            yield _finding(
                app,
                TRANSPORT,
                f"ats_min_tls:{domain[:120]}",
                title=f"TLS older than 1.2 is allowed to {domain[:120]}",
                description=(
                    f"Info.plist lowers the minimum TLS version for {domain}{subdomains} to "
                    f"{version}. TLS 1.0 and 1.1 are deprecated: their weaknesses let an "
                    "attacker on the network recover parts of what is sent."
                    + (" This is one of the project's own targets." if ours else "")
                ),
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                cvss=_C_NET,
                evidence=(
                    f"NSExceptionDomains → {domain} → NSExceptionMinimumTLSVersion = {version}"
                ),
                remediation=(f"Enable TLS 1.2 or later on {domain} and remove the exception."),
                references=[_ATS],
            )


def check_bundle(app: _App) -> Iterator[RawFinding]:
    """What the app declares of itself: the URL schemes it answers to, the
    files it opens to other apps, the iOS it still runs on."""
    schemes: list[str] = []
    for entry in app.info.get("CFBundleURLTypes") or []:
        if isinstance(entry, dict):
            schemes += [s for s in entry.get("CFBundleURLSchemes") or [] if isinstance(s, str)]
    schemes = sorted(set(schemes))
    if schemes:
        yield _finding(
            app,
            BUNDLE,
            "url_scheme",
            title="Custom URL schemes any other app can claim",
            description=(
                "The app registers the URL scheme"
                + ("s " if len(schemes) != 1 else " ")
                + ", ".join(schemes[:20])
                + (f" and {len(schemes) - 20} more" if len(schemes) > 20 else "")
                + ". iOS does not reserve a custom scheme: another app can register the same "
                "one and be handed the links meant for this app — a sign-in callback with its "
                "code, a payment's return. And whatever opens such a link is not known to the "
                "app: what a link carries is input from a stranger."
            ),
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            cvss=_C_LOCAL,
            evidence="CFBundleURLTypes → CFBundleURLSchemes: " + ", ".join(schemes[:40]),
            remediation=(
                "Use universal links (an HTTPS address of your own domain, which iOS verifies) "
                "for anything that carries a credential or starts an action, above all a "
                "sign-in's return. Where a custom scheme stays, validate everything a link "
                "carries and never let one act without the user confirming."
            ),
            references=[f"{_APPLE}/xcode/allowing-apps-and-websites-to-link-to-your-content"],
        )
    shared = [
        key
        for key in ("UIFileSharingEnabled", "LSSupportsOpeningDocumentsInPlace")
        if app.info.get(key) is True
    ]
    if shared:
        yield _finding(
            app,
            BUNDLE,
            "file_sharing",
            title="The app's Documents folder is open to the Files app and a connected computer",
            description=(
                f"Info.plist sets {' and '.join(shared)}: what the app keeps in its Documents "
                "folder can be read, replaced and removed in the Files app and from a computer "
                "the phone is connected to — without the app, and without its checks. Whether "
                "that matters depends on what the app keeps there."
            ),
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            cvss=_C_PHYSICAL,
            evidence="\n".join(f"{key} = true" for key in shared),
            remediation=(
                "Keep only what the user is meant to take out in Documents. Keep everything "
                "else — a database, a cache, a token — under Library/Application Support, with "
                "a data-protection class, and credentials in the Keychain."
            ),
            references=[f"{_APPLE}/bundleresources/information-property-list/uifilesharingenabled"],
        )
    minimum = str(app.info.get("MinimumOSVersion") or "")
    major = re.match(r"(\d+)", minimum)
    if major and int(major.group(1)) < MIN_OS_SUPPORTED:
        yield _finding(
            app,
            BUNDLE,
            "min_os",
            title=f"The app still runs on iOS {minimum}",
            description=(
                f"MinimumOSVersion is {minimum}. iOS below {MIN_OS_SUPPORTED} no longer "
                "receives security updates: a phone still on it has known, published holes in "
                "its browser engine and its kernel, and the app's protections rest on that "
                "system."
            ),
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            cvss=_C_LOW,
            evidence=f"MinimumOSVersion = {minimum}",
            remediation=(
                f"Raise the deployment target to iOS {MIN_OS_SUPPORTED} or later once the "
                "share of users below it allows; until then, treat a device on an old iOS as "
                "less trusted for what the app lets it do."
            ),
        )


def _profile_kind(app: _App) -> str:
    profile = app.profile
    if profile is None:
        return "none"
    if profile.get("ProvisionsAllDevices") is True:
        return "enterprise"
    entitlements = profile.get("Entitlements")
    debuggable = isinstance(entitlements, dict) and entitlements.get("get-task-allow") is True
    if profile.get("ProvisionedDevices"):
        return "development" if debuggable else "ad_hoc"
    return "development" if debuggable else "app_store"


def check_signing(app: _App) -> Iterator[RawFinding]:
    """How the build was signed, and for whom: a build that can be debugged
    or that only runs on listed devices is not the one users get."""
    profile_grants = (app.profile or {}).get("Entitlements")
    profile_grants = profile_grants if isinstance(profile_grants, dict) else {}
    debuggable = app.entitlements.get("get-task-allow", profile_grants.get("get-task-allow"))
    if debuggable is True:
        yield _finding(
            app,
            SIGNING,
            "get_task_allow",
            title="The build can be debugged (get-task-allow)",
            description=(
                "The build's entitlements carry get-task-allow: a debugger may attach to the "
                "running app, read its memory and change what it does. That is what a "
                "development build is for — and what a build handed to testers or users must "
                "not allow. If this is the build that is distributed, anyone with the phone "
                "in hand and a computer reads what the app holds."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            cvss=_C_PHYSICAL,
            evidence="get-task-allow = true",
            where="entitlements",
            remediation=(
                "Distribute a build signed for distribution (App Store, ad hoc or enterprise): "
                "Xcode leaves get-task-allow out of those. Test the build that will be shipped."
            ),
            references=[f"{_APPLE}/bundleresources/entitlements"],
        )
    kind = _profile_kind(app)
    if kind == "development" and debuggable is not True:
        yield _finding(
            app,
            SIGNING,
            "development_profile",
            title="The build is signed with a development profile",
            description=(
                "The provisioning profile in the bundle is a development one. Such a build "
                "runs only on the devices the profile lists, and is not what users are given: "
                "what was analysed here may differ from the build that is shipped."
            ),
            severity=Severity.INFO,
            confidence=Confidence.MEDIUM,
            cvss=_C_LOW,
            evidence="embedded.mobileprovision: "
            + str((app.profile or {}).get("Name") or "")[:120],
            where="embedded.mobileprovision",
            remediation="Analyse the build signed for distribution.",
        )
    expires = (app.profile or {}).get("ExpirationDate")
    if isinstance(expires, datetime):
        when = expires if expires.tzinfo else expires.replace(tzinfo=UTC)
        if when < datetime.now(UTC):
            app.note(SIGNING, f"the provisioning profile expired on {when.date().isoformat()}")
    if kind == "enterprise":
        app.note(
            SIGNING,
            "signed with an enterprise (in-house) profile: it installs on any device, outside "
            "the App Store's review",
        )
    if kind == "none" and app.macho is not None and not app.macho.signed:
        app.note(SIGNING, "the executable carries no code signature and the bundle no profile")


def check_binary(app: _App) -> Iterator[RawFinding]:
    """What the executable's header says of how it was built."""
    binary = app.macho
    if binary is None:
        return
    name = app.binary_name[len(app.root) :]
    if binary.filetype == macho.MH_EXECUTE and not binary.pie:
        yield _finding(
            app,
            BINARY,
            "not_pie",
            title="The executable is not position-independent",
            description=(
                f"{name} is built without the PIE flag: it is loaded at the same address "
                "every time, so address-space layout randomization does not cover it. A "
                "memory-corruption bug in the app or a library is then far easier to turn "
                "into running code."
            ),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            cvss=_C_LOW,
            evidence=f"{name} ({binary.arch}): Mach-O flags without MH_PIE",
            where=name,
            remediation=(
                "Build with position-independent code (Xcode's default: “Generate Position-"
                "Dependent Code” = No) and remove -no_pie from the linker flags."
            ),
        )
    if binary.stack_execution:
        yield _finding(
            app,
            BINARY,
            "stack_execution",
            title="The executable asks for an executable stack",
            description=(
                f"{name} sets the flag that allows code to run from the stack. Data an "
                "attacker gets onto the stack through a memory-corruption bug can then be run "
                "as code."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            cvss=_C_LOW,
            evidence=f"{name} ({binary.arch}): MH_ALLOW_STACK_EXECUTION",
            where=name,
            remediation="Remove -allow_stack_execute from the linker flags.",
        )
    if binary.encrypted or app.binary_cut:
        if app.binary_cut:
            app.unfinished(
                BINARY,
                f"only the first {MAX_BINARY_BYTES // MB} MB of the executable were read: its "
                "symbols were not judged",
            )
        return
    start, end = binary.offset, binary.offset + binary.size
    code = app.binary[start:end] if end <= len(app.binary) else app.binary[start:]
    if not macho.has_symbol(code, b"___stack_chk_guard", b"___stack_chk_fail"):
        yield _finding(
            app,
            BINARY,
            "no_stack_canary",
            title="The executable shows no stack protection",
            description=(
                f"{name} names neither of the symbols the compiler's stack protector uses. A "
                "function that overruns a buffer on its stack is then not caught before it "
                "returns. A build made only of Swift, which checks its own bounds, may "
                "legitimately show none: this is a lead for the code's owner, not a verdict."
            ),
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            cvss=_C_LOW,
            evidence=f"{name} ({binary.arch}): no ___stack_chk_guard, no ___stack_chk_fail",
            where=name,
            remediation=(
                "Build C, C++ and Objective-C sources with -fstack-protector-all (Xcode's "
                "default protects most functions; check that it was not switched off)."
            ),
        )


def check_secrets(app: _App) -> Iterator[RawFinding]:
    corpus = app.corpus
    for kind, values in sorted(corpus.secrets.items()):
        rule = secret_patterns.RULES.get(kind)
        if rule is None or not values:
            continue
        hits = sorted(values.values(), key=lambda h: h.digest)
        for hit in hits[:MAX_SECRET_FINDINGS]:
            yield _finding(
                app,
                SECRETS,
                f"secret:{kind}:{hit.digest}",
                title=f"Hardcoded {rule.label} in the app",
                description=(
                    f"A {rule.label} is stored in the app's files. An IPA is an archive anyone "
                    "who has the app can open: everything in it can be read, whatever the App "
                    f"Store's encryption covers while it is in transit. {rule.risk}"
                ),
                severity=rule.severity,
                confidence=rule.confidence,
                cvss=rule.cvss,
                evidence=f"{hit.masked}\n"
                + "\n".join(f"in {source}" for source in hit.sources)
                + (f"\n{hit.count} occurrence(s) in all" if hit.count > len(hit.sources) else ""),
                where="files",
                remediation=(
                    f"{rule.fix} Removing it from the next build is not enough on its own: the "
                    "builds already published still contain it."
                ),
            )
        if len(hits) > MAX_SECRET_FINDINGS or corpus.secret_untracked.get(kind, 0):
            app.capped.setdefault(SECRETS, []).append(f"secret:{kind}:")
            app.note(
                SECRETS,
                f"more values shaped like a {rule.label} than are reported one by one "
                f"({len(hits) - MAX_SECRET_FINDINGS} beyond the first {MAX_SECRET_FINDINGS})",
            )


def check_components(app: _App) -> Iterator[RawFinding]:
    """The libraries the bundle carries are listed with the analysis. They
    are not matched against the CVE feed: a framework's Info.plist names a
    version, but not which published library it is."""
    if app.frameworks:
        app.note(
            COMPONENTS,
            f"{len(app.frameworks)} bundled libraries are listed with their versions; they are "
            "not matched against known vulnerabilities",
        )
    return
    yield  # pragma: no cover — a generator with nothing to report


RUNNERS = {
    BUNDLE: check_bundle,
    TRANSPORT: check_transport,
    SIGNING: check_signing,
    BINARY: check_binary,
    SECRETS: check_secrets,
    COMPONENTS: check_components,
}


# ── The analysis ─────────────────────────────────────────────────────────────


def _metadata(app: _App) -> dict[str, Any]:
    info, binary, profile = app.info, app.macho, app.profile or {}
    hosts = sorted({*app.corpus.https_hosts, *app.corpus.http_hosts})
    return {
        "platform": "ios",
        "bundle_id": app.bundle_id,
        "executable": str(info.get("CFBundleExecutable") or ""),
        "minimum_os": str(info.get("MinimumOSVersion") or ""),
        "built_with_sdk": str(info.get("DTSDKName") or ""),
        "device_families": [
            {1: "iPhone", 2: "iPad"}.get(f, str(f)) for f in info.get("UIDeviceFamily") or []
        ],
        "url_schemes": sorted(
            {
                s
                for entry in info.get("CFBundleURLTypes") or []
                if isinstance(entry, dict)
                for s in entry.get("CFBundleURLSchemes") or []
                if isinstance(s, str)
            }
        )[:MAX_LISTED],
        # What the app asks the user's permission for, by the key it asks under.
        "asks_permission_for": sorted(
            k for k in info if k.startswith("NS") and k.endswith("UsageDescription")
        )[:MAX_LISTED],
        "queried_schemes": [
            s for s in info.get("LSApplicationQueriesSchemes") or [] if isinstance(s, str)
        ][:MAX_LISTED],
        "signing": {
            "profile": _profile_kind(app),
            "profile_name": str(profile.get("Name") or "")[:200],
            "team": str(profile.get("TeamName") or "")[:200],
            "expires": profile["ExpirationDate"].isoformat()
            if isinstance(profile.get("ExpirationDate"), datetime)
            else "",
            "devices": len(profile.get("ProvisionedDevices") or []),
            "signed": bool(binary and binary.signed),
        },
        "entitlements": sorted(str(k) for k in app.entitlements)[:MAX_LISTED],
        "binary": {
            "architectures": binary.architectures if binary else [],
            "position_independent": bool(binary and binary.pie),
            "encrypted": bool(binary and binary.encrypted),
            "libraries": (binary.libraries if binary else [])[:MAX_LISTED],
        },
        "frameworks": app.frameworks,
        "hosts": hosts[:MAX_LISTED],
        "cleartext_hosts": sorted(app.corpus.http_hosts)[:MAX_LISTED],
        "files_scanned": app.corpus.files_scanned,
    }


def analyze(
    path: str,
    *,
    target_hosts: tuple[str, ...] = (),
    limits: Limits | None = None,
) -> ApkReport:
    """Analyse the IPA at ``path``. Raises :class:`ApkError` for a file that
    is not one."""
    with ApkArchive(path, limits) as archive:
        root = _root(archive)
        if root is None:
            raise ApkError("This archive has no Payload/<Name>.app/Info.plist, so it is not an IPA")
        try:
            info = _plist(archive.read(root + "Info.plist", MAX_PLIST_BYTES))
        except (Incomplete, ValueError) as e:
            raise ApkError(f"The app's Info.plist could not be read: {e}") from e
        app = _App(archive, root, info, tuple(h.lower() for h in target_hosts))
        if not _BUNDLE_ID.match(app.bundle_id):
            raise ApkError("The app's Info.plist names no valid bundle identifier")
        _read_profile(app)
        _read_binary(app)
        try:
            _scan_files(app)
        except Incomplete as e:
            app.unfinished(SECRETS, str(e))
        _read_frameworks(app)

        findings: list[RawFinding] = []
        coverage: dict[str, dict[str, Any]] = {}
        for name in CHECKS:
            found: list[RawFinding] = []
            try:
                found = list(RUNNERS[name](app))
            except Incomplete as e:
                app.unfinished(name, str(e))
            except Exception as e:  # noqa: BLE001 — one check's failure is not the analysis's
                log.exception("IPA check %s failed", name)
                app.unfinished(name, f"the check failed ({type(e).__name__})")
            findings += found
            why = app.incomplete.get(name, [])
            coverage[name] = {
                "findings": len(found),
                "complete": not why,
                "detail": "; ".join(why)[:2000],
                "notes": app.notes.get(name, [])[:20],
                **({"capped": app.capped[name]} if name in app.capped else {}),
            }
        incomplete = [n for n in CHECKS if not coverage[n]["complete"]]
        readable = app.macho is not None and not app.macho.encrypted
        review, review_stats = excerpts.build(
            info=info,
            entitlements=app.entitlements,
            executable=str(info.get("CFBundleExecutable") or "")[:80].replace("/", "_"),
            binary=app.binary if readable else b"",
            configs=app.configs,
        )
        metadata = _metadata(app)
        metadata["review"] = {**review_stats, "executable_read": readable}
        return ApkReport(
            package=app.bundle_id,
            version_name=str(info.get("CFBundleShortVersionString") or "")[:100],
            version_code=str(info.get("CFBundleVersion") or "")[:32],
            min_sdk=None,
            target_sdk=None,
            label=str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or "")[:200],
            metadata=metadata,
            findings=findings,
            checks=coverage,
            partial_reason=(
                "not everything could be looked at: " + ", ".join(incomplete) if incomplete else ""
            ),
            limits=archive.limits,
            urls=sorted(app.corpus.urls.items()),
            excerpts=review,
        )
