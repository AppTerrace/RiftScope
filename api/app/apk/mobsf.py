"""MobSF as an engine: upload the APK, scan it, read the JSON report.

MobSF (Mobile Security Framework) runs beside RiftScope as its own container
and is driven over its REST API — the way the Nuclei engine is driven as a
subprocess. It is optional: with no ``RS_MOBSF_URL`` the stage reports itself
unavailable and the rest of the analysis is unaffected.

What is sent is the APK itself, to the one address the operator configured.
MobSF keeps what it is given, so unless ``RS_MOBSF_KEEP_SCANS`` is set the scan
is deleted from it as soon as the report has been read.

The API, as read from MobSF's source (4.x): the key goes in ``X-Mobsf-Api-Key``;
``POST /api/v1/upload`` (multipart ``file``) answers with the file's MD5 as
``hash``; ``POST /api/v1/scan`` with that hash runs the static analysis and
answers with the report — or, when MobSF is set to scan asynchronously, with a
``task_id``, and the report is then asked for at ``/api/v1/report_json`` until
it exists; ``POST /api/v1/delete_scan`` removes it.

An iOS app (an IPA) goes the same way and comes back as a report of another
shape, read from MobSF's source as well (its ``views/ios``): what Android's
calls ``manifest_analysis`` is ``ats_analysis`` there, ``binary_analysis`` is
a table of what the executable's strings and entitlements say rather than a
list of libraries, the executable's protections are ``macho_analysis``, and
the bundled libraries' are ``dylib_analysis`` and ``framework_analysis``.
MobSF analyses no code of an IPA: its ``code_analysis`` is empty.

The report is another program's output about a hostile file. Nothing in it is
trusted to have a shape: every section is read defensively, and a section that
is not what was expected is skipped and counted, never raised.
"""

from __future__ import annotations

import html
import logging
import os
import re
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.config import get_settings
from app.enums import Confidence, ScanEngine, Severity
from app.scanning.normalize import RawFinding

log = logging.getLogger("riftscope.apk.mobsf")

TEST_CLASS = "apk_mobsf"
# Between two requests for a report that is still being made.
POLL_SECONDS = 10.0
MAX_EVIDENCE_FILES = 25
MAX_GROUPED = 40
MAX_URLS = 5000

# MobSF's levels. "secure"/"good" are things the app does right and "hotspot"
# is a place to look, not a weakness: neither is a finding.
_SEVERITY = {"high": Severity.HIGH, "warning": Severity.MEDIUM, "info": Severity.INFO}
_TAG = re.compile(r"<[^>]{0,300}>")
_SPACE = re.compile(r"\s+")
_CWE = re.compile(r"cwe-(\d{1,5})", re.IGNORECASE)
_PARENS = re.compile(r"\s*\([^)]{0,300}\)")
# "key" : "value" as MobSF lists a possible hard-coded secret — with the
# quotes. A bare string is a value on its own and is masked whole: read as
# key = value wherever it holds a ":" or "=", a Base64 secret ("c2Vj…ZGVm==")
# was shown in full as the "key" of an empty value.
_SECRET = re.compile(r"^\s*\"(?P<key>[^\"]{1,200})\"\s*[:=]\s*\"(?P<value>.*)\"\s*$")


# What MobSF's check of a native library found wrong, by the check's name in
# its report. Not every one is a protection that is missing: an RPATH or a
# symbol table is something the library has and should not.
_BINARY_PROBLEM = {
    "nx": "without a non-executable stack (NX)",
    "pie": "not built as position-independent code (PIE)",
    "stack_canary": "without stack canaries",
    "relocation_readonly": "without full RELRO",
    "rpath": "with a run-time search path (RPATH)",
    "runpath": "with a run-time search path (RUNPATH)",
    "fortify": "without fortified functions (FORTIFY_SOURCE)",
    "symbol": "with their symbols not stripped",
}


# What MobSF reports that a built-in check reports as well, by MobSF's rule id
# in its manifest analysis: the built-in rule it is the same finding as
# (app/apk/rules.py). Filed twice, the same fact was two findings to triage,
# with nothing to say they were one.
_MANIFEST_TWINS = {
    "app_is_debuggable": "debuggable",
    "app_allowbackup": "allow_backup",
    "allowbackup_not_set": "allow_backup",
    "app_allowbackup_not_set": "allow_backup",
    "app_in_test_mode": "test_only",
    "clear_text_traffic": "cleartext_allowed",
    "explicitly_exported": "exported",
    "exported_intent_filter_exists": "exported",
    "exported_provider": "exported",
}


# An iOS report's transport-security section, by how each issue starts:
# (start, key, title for several of them, the built-in rule that says the
# same — app/ipa/analyzer.py). The issues that name a domain end with it.
_ATS_ISSUES: tuple[tuple[str, str, str, str], ...] = (
    (
        "App Transport Security AllowsArbitraryLoads",
        "arbitrary-loads",
        "App Transport Security is switched off",
        "ats_arbitrary_loads",
    ),
    ("Insecure media load", "media", "Insecure media loads are allowed", ""),
    (
        "Insecure WebView load",
        "web-content",
        "Insecure loads are allowed in web views",
        "ats_web_content",
    ),
    ("Insecure local networking", "local-networking", "Insecure local networking is allowed", ""),
    (
        "Insecure communication to",
        "insecure-http",
        "Cleartext HTTP is allowed to named domains",
        "ats_exception",
    ),
    (
        "NSExceptionMinimumTLSVersion set to",
        "min-tls",
        "An old TLS version is accepted for named domains",
        "ats_min_tls",
    ),
    (
        "NSExceptionRequiresForwardSecrecy set to NO",
        "forward-secrecy",
        "Forward secrecy is not required for named domains",
        "",
    ),
    (
        "NSRequiresCertificateTransparency set to NO",
        "certificate-transparency",
        "Certificate Transparency is not required for named domains",
        "",
    ),
    ("iTunes / Finder File Sharing", "file-sharing", "File sharing is enabled", "file_sharing"),
    (
        "Opening documents in place",
        "open-in-place",
        "Opening documents in place is enabled",
        "file_sharing",
    ),
)

# What an iOS report says of the executable and its entitlements that a
# built-in rule says too, by how MobSF's line starts.
_IOS_BINARY_TWINS = (("Application is debuggable", "get_task_allow"),)

# MobSF's checks of a Mach-O file, by their name in its report: what is wrong
# when the check is not passed, and the built-in rule that says the same of
# the app's own executable.
_MACHO_PROBLEM = {
    "nx": ("without a non-executable stack and heap (NX)", "stack_execution"),
    "pie": ("not built as position-independent code (PIE)", "not_pie"),
    "stack_canary": ("without stack canaries", "no_stack_canary"),
    "arc": ("built without Automatic Reference Counting (ARC)", ""),
    "rpath": ("with a run-time search path (@rpath)", ""),
    "code_signature": ("without a code signature", ""),
    "encrypted": ("not encrypted", ""),
    "symbol": ("not stripped of debug symbols", ""),
}


def _network_twin(description: str) -> str:
    """The built-in rule a finding of MobSF's network-security section is the
    same as, by its wording ("" when none)."""
    text = description.lower()
    if "clear text traffic" not in text:
        return ""
    if "base config" in text:
        return "cleartext_allowed"
    return "cleartext_domains" if "domain config" in text else ""


class MobsfError(Exception):
    """MobSF could not be reached, refused the request, or did not answer in
    the shape its API documents. The message is shown on the stage."""


@dataclass
class MobsfResult:
    findings: list[RawFinding] = field(default_factory=list)
    # (url, the file MobSF found it in)
    urls: list[tuple[str, str]] = field(default_factory=list)
    # For the analysis page: MobSF's version, its score, what it counted.
    summary: dict[str, Any] = field(default_factory=dict)
    # Sections of the report that were not in the expected shape.
    unread: list[str] = field(default_factory=list)
    # What MobSF reported that a built-in check had already reported for this
    # build, and so was not filed again: built-in rule id -> what MobSF said
    # (and, for a component, which one).
    corroborated: dict[str, list[str]] = field(default_factory=dict)


def configured() -> bool:
    return bool(get_settings().mobsf_url.strip())


def _text(value: Any, limit: int = 4000) -> str:
    """Plain text of a string MobSF wrote for an HTML page."""
    if not isinstance(value, str):
        return ""
    return _SPACE.sub(" ", html.unescape(_TAG.sub(" ", value))).strip()[:limit]


def _cwe(value: Any) -> str:
    m = _CWE.search(value) if isinstance(value, str) else None
    return f"CWE-{int(m.group(1))}" if m else "CWE-0"


def _mask(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return "••••"
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


class MobsfClient:
    """The four calls an analysis makes. ``transport`` is for tests."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        base = base_url.strip().rstrip("/")
        if not base.startswith(("http://", "https://")):
            raise MobsfError("RS_MOBSF_URL must start with http:// or https://")
        self._sleep = sleep
        self._http = httpx.Client(
            base_url=base,
            headers={"X-Mobsf-Api-Key": api_key.strip()},
            transport=transport,
            follow_redirects=False,
            # Never through an HTTP(S)_PROXY from the environment: MobSF is a
            # neighbour on the internal network, and the APK goes nowhere else.
            trust_env=False,
        )

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> MobsfClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _post(self, path: str, timeout: float, **kw: Any) -> httpx.Response:
        try:
            return self._http.post(path, timeout=httpx.Timeout(timeout, connect=10.0), **kw)
        except httpx.TimeoutException as e:
            raise MobsfError(f"MobSF did not answer {path} in {timeout:.0f} s") from e
        except httpx.HTTPError as e:
            raise MobsfError(f"MobSF could not be reached ({type(e).__name__})") from e

    @staticmethod
    def _json(r: httpx.Response, what: str) -> dict[str, Any]:
        try:
            body = r.json()
        except ValueError:
            body = None
        if r.status_code == 401:
            raise MobsfError("MobSF refused the API key (RS_MOBSF_API_KEY)")
        if r.status_code >= 400 or not isinstance(body, dict):
            error = body.get("error") if isinstance(body, dict) else None
            said = _text(error if isinstance(error, str) else str(error or ""), 300)
            raise MobsfError(
                f"MobSF answered {r.status_code} to {what}" + (f": {said}" if said else "")
            )
        return body

    def ping(self, timeout: float = 4.0) -> None:
        """Is MobSF there, and is the key right? Raises MobsfError if not."""
        try:
            r = self._http.get("/api/v1/scans", params={"page_size": 1}, timeout=timeout)
        except httpx.HTTPError as e:
            raise MobsfError(f"MobSF could not be reached ({type(e).__name__})") from e
        if r.status_code == 401:
            raise MobsfError("MobSF refused the API key (RS_MOBSF_API_KEY)")
        if r.status_code >= 500:
            raise MobsfError(f"MobSF answered {r.status_code}")

    def known(self, scan_hash: str) -> bool | None:
        """Does MobSF hold a report for this file already? Asked after the
        upload and before the scan, so a yes means a scan this run did not
        make: someone else's, on a MobSF that is shared. None when MobSF's
        answer does not say."""
        try:
            r = self._post("/api/v1/report_json", 30.0, data={"hash": scan_hash})
        except MobsfError:
            return None
        if r.status_code == 200:
            return True
        return False if r.status_code == 404 else None

    def upload(self, path: str, filename: str, timeout: float, platform: str = "android") -> str:
        """Send the APK or IPA. Returns the hash MobSF knows it by."""
        # MobSF takes a file by its name and content type as well as its bytes.
        suffix, kind = (
            (".ipa", "application/octet-stream")
            if platform == "ios"
            else (".apk", "application/vnd.android.package-archive")
        )
        name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(filename))[:120] or "app"
        if not name.lower().endswith(suffix):
            name += suffix
        with open(path, "rb") as fh:
            r = self._post("/api/v1/upload", timeout, files={"file": (name, fh, kind)})
        scan_hash = self._json(r, "the upload").get("hash")
        if not isinstance(scan_hash, str) or not re.fullmatch(r"[0-9a-f]{32}", scan_hash):
            raise MobsfError("MobSF accepted the upload but named no scan hash")
        return scan_hash

    def scan(self, scan_hash: str, deadline: float) -> dict[str, Any]:
        """Run the static analysis and return the report. ``deadline`` is a
        ``time.monotonic()`` value."""
        left = deadline - time.monotonic()
        if left <= 0:
            raise MobsfError("no time was left for the MobSF scan")
        body = self._json(self._post("/api/v1/scan", left, data={"hash": scan_hash}), "the scan")
        if "task_id" not in body or "package_name" in body or "bundle_id" in body:
            return body
        # MobSF queued the scan (MOBSF_ASYNC_ANALYSIS): the report exists when
        # it is done.
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise MobsfError("MobSF had not finished the scan when its time limit was reached")
            r = self._post("/api/v1/report_json", min(left, 60.0), data={"hash": scan_hash})
            if r.status_code == 200:
                return self._json(r, "the report")
            if r.status_code == 401:
                self._json(r, "the report")
            self._sleep(min(POLL_SECONDS, max(0.0, left)))

    def delete(self, scan_hash: str) -> bool:
        """Remove the scan and the file from MobSF. Best effort."""
        try:
            r = self._post("/api/v1/delete_scan", 30.0, data={"hash": scan_hash})
            return r.status_code == 200 and r.json().get("deleted") == "yes"
        except (MobsfError, ValueError, AttributeError):
            return False


# ── Reading the report ───────────────────────────────────────────────────────


class _Reader:
    def __init__(
        self,
        report: dict[str, Any],
        package: str,
        reported: Collection[str] = (),
        platform: str = "android",
    ) -> None:
        self.report = report
        self.package = package or "unknown"
        self.ios = platform == "ios"
        # The built-in rules that reported something for this build.
        self.reported = frozenset(reported)
        self.result = MobsfResult()

    def _same_as_builtin(self, twin: str, said: list[str]) -> bool:
        """Is this what the built-in rule ``twin`` already reported for this
        build? Then it is noted as agreeing, and not filed a second time."""
        if not twin or twin not in self.reported:
            return False
        kept = self.result.corroborated.setdefault(twin, [])
        for line in said:
            if line and line not in kept and len(kept) < MAX_GROUPED:
                kept.append(line)
        return True

    def _add(
        self,
        section: str,
        key: str,
        *,
        title: str,
        description: str,
        severity: Severity,
        where: str,
        evidence: str = "",
        cwe: str = "CWE-0",
        confidence: Confidence = Confidence.MEDIUM,
        references: list[str] | None = None,
    ) -> None:
        title = title or description[:120] or f"MobSF {section} finding"
        self.result.findings.append(
            RawFinding(
                title=title[:300],
                description=(description or title)
                + "\n\nReported by MobSF (Mobile Security Framework).",
                severity=severity,
                confidence=confidence,
                cwe=cwe,
                owasp_category="",
                cvss_vector="",
                endpoint=f"{'ipa' if self.ios else 'apk'}://{self.package}/{where}"[:2048],
                # What tells two MobSF findings of one app apart, build to build.
                param=f"mobsf:{section}:{key}"[:200],
                evidence=evidence[:4000],
                engine=ScanEngine.APK,
                test_class=TEST_CLASS,
                references=references or [],
                check="apk.mobsf_result",
            )
        )

    def _section(self, name: str, kind: type) -> Any:
        value = self.report.get(name)
        if value is None or value == "" or value == {} or value == []:
            return None
        if not isinstance(value, kind):
            self.result.unread.append(name)
            return None
        return value

    def manifest(self) -> None:
        section = self._section("manifest_analysis", dict)
        items = section.get("manifest_findings") if section else None
        if section is not None and not isinstance(items, list):
            self.result.unread.append("manifest_analysis")
            return
        # One finding per rule: an app with forty exported activities has one
        # thing to fix, forty times — not forty findings.
        grouped: dict[str, list[dict[str, Any]]] = {}
        for item in items or []:
            if isinstance(item, dict) and _SEVERITY.get(str(item.get("severity", "")).lower()):
                grouped.setdefault(
                    str(item.get("rule") or _text(item.get("title"), 80)), []
                ).append(item)
        for rule, group in grouped.items():
            first = group[0]
            title = _text(first.get("title"), 300)
            if len(group) > 1:
                title = f"{_PARENS.sub('', title).strip()} ({len(group)} components)"
            # What each one is about: the component, where MobSF names one.
            names = []
            for item in group:
                comp = item.get("component")
                if isinstance(comp, list) and comp:
                    names.append(" ".join(_text(str(c), 300) for c in comp[:2]))
                elif len(group) > 1:
                    names.append(_text(item.get("name"), 300) or _text(item.get("title"), 300))
            if self._same_as_builtin(
                _MANIFEST_TWINS.get(rule, ""), names or [_text(first.get("title"), 300)]
            ):
                continue
            self._add(
                "manifest",
                rule,
                title=title,
                description=_text(first.get("description")),
                severity=_SEVERITY[str(first.get("severity", "")).lower()],
                where="AndroidManifest.xml",
                evidence="\n".join(names[:MAX_GROUPED])
                + (f"\n… and {len(names) - MAX_GROUPED} more" if len(names) > MAX_GROUPED else ""),
                cwe="CWE-0",
            )

    def code(self) -> None:
        section = self._section("code_analysis", dict)
        if section is None:
            return
        findings = section.get("findings", section)
        if not isinstance(findings, dict):
            self.result.unread.append("code_analysis")
            return
        for rule, item in findings.items():
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata")
            meta = meta if isinstance(meta, dict) else {}
            severity = _SEVERITY.get(str(meta.get("severity", "")).lower())
            if severity is None:
                continue
            files = item.get("files")
            lines = [
                f"{path}: line {where}" if where else str(path)
                for path, where in (files.items() if isinstance(files, dict) else [])
            ]
            description = _text(meta.get("description"))
            extra = [
                f"{label}: {_text(str(meta.get(key)), 200)}"
                for key, label in (("owasp-mobile", "OWASP Mobile"), ("masvs", "MASVS"))
                if meta.get(key)
            ]
            ref = meta.get("ref")
            self._add(
                "code",
                str(rule),
                title=description[:300] or str(rule),
                description=description + ("\n\n" + "; ".join(extra) if extra else ""),
                severity=severity,
                where="code" if self.ios else "classes.dex",
                evidence="\n".join(sorted(lines)[:MAX_EVIDENCE_FILES])
                + (
                    f"\n… and {len(lines) - MAX_EVIDENCE_FILES} more file(s)"
                    if len(lines) > MAX_EVIDENCE_FILES
                    else ""
                ),
                cwe=_cwe(meta.get("cwe")),
                # A pattern matched in decompiled code: a place to look.
                confidence=Confidence.LOW,
                references=[ref] if isinstance(ref, str) and ref.startswith("http") else None,
            )

    def certificate(self) -> None:
        section = self._section("certificate_analysis", dict)
        items = section.get("certificate_findings") if section else None
        for n, item in enumerate(items if isinstance(items, list) else []):
            # (severity, description, title)
            if not isinstance(item, list | tuple) or len(item) < 3:
                continue
            severity = _SEVERITY.get(str(item[0]).lower())
            if severity in (None, Severity.INFO):
                continue  # "Signed Application" is not a finding
            title = _text(item[2], 300)
            self._add(
                "certificate",
                re.sub(r"[^a-z0-9]+", "-", title.lower())[:80] or str(n),
                title=title,
                description=_text(item[1]),
                severity=severity,
                where="META-INF",
                cwe="CWE-0",
            )

    def network(self) -> None:
        section = self._section("network_security", dict)
        items = section.get("network_findings") if section else None
        # MobSF reports each <domain-config> on its own, in the same words:
        # they are one finding, about all the domains together.
        merged: dict[tuple[str, str], dict[str, Any]] = {}
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            level = str(item.get("severity", "")).lower()
            if _SEVERITY.get(level) in (None, Severity.INFO):
                continue
            kept = merged.setdefault(
                (_text(item.get("description")), level),
                {"description": item.get("description"), "severity": level, "scope": []},
            )
            scope = item.get("scope")
            for name in scope if isinstance(scope, list) else []:
                if str(name) not in kept["scope"]:
                    kept["scope"].append(str(name))
        for item in merged.values():
            severity = _SEVERITY[item["severity"]]
            description = _text(item.get("description"))
            scope = item["scope"]
            scope_text = ", ".join(_text(s, 253) for s in scope[:20]) + (
                f" … and {len(scope) - 20} more" if len(scope) > 20 else ""
            )
            if self._same_as_builtin(_network_twin(description), [description[:300]]):
                continue
            self._add(
                "network",
                re.sub(r"[^a-z0-9]+", "-", description.lower())[:80],
                title=description[:200],
                description=description,
                severity=severity,
                where="res/xml/network_security_config.xml",
                evidence=f"Applies to: {scope_text}" if scope_text else "",
                cwe="CWE-319" if "clear text" in description.lower() else "CWE-295",
            )

    def firebase(self) -> None:
        for item in self._section("firebase_urls", list) or []:
            if not isinstance(item, dict):
                continue
            severity = _SEVERITY.get(str(item.get("severity", "")).lower())
            if severity in (None, Severity.INFO):
                continue
            title = _text(item.get("title"), 300)
            self._add(
                "firebase",
                re.sub(r"[^a-z0-9]+", "-", title.lower())[:80],
                title=title,
                description=_text(item.get("description")),
                severity=severity,
                where="files" if self.ios else "resources.arsc",
                cwe="CWE-200",
            )

    # ── An iOS report ────────────────────────────────────────────────────────

    def transport(self) -> None:
        """App Transport Security, as MobSF read it from Info.plist: one
        finding per kind of exception, naming the domains, not one per domain."""
        section = self._section("ats_analysis", dict)
        items = section.get("ats_findings") if section else None
        if section is not None and not isinstance(items, list):
            self.result.unread.append("ats_analysis")
            return
        grouped: dict[str, list[dict[str, Any]]] = {}
        known = {key: (title, twin) for _start, key, title, twin in _ATS_ISSUES}
        for item in items or []:
            if not isinstance(item, dict):
                continue
            if _SEVERITY.get(str(item.get("severity", "")).lower()) in (None, Severity.INFO):
                continue  # "secure" is what the app does right
            issue = _text(item.get("issue"), 300)
            key = next(
                (key for start, key, _t, _w in _ATS_ISSUES if issue.startswith(start)),
                re.sub(r"[^a-z0-9]+", "-", issue.lower())[:80],
            )
            grouped.setdefault(key, []).append(item)
        for key, group in grouped.items():
            first = group[0]
            issues = [_text(item.get("issue"), 300) for item in group]
            title, twin = known.get(key, (issues[0], ""))
            if self._same_as_builtin(twin, issues):
                continue
            self._add(
                "ats",
                key,
                title=issues[0] if len(group) == 1 else f"{title} ({len(group)})",
                description=_text(first.get("description")),
                severity=_SEVERITY[str(first.get("severity", "")).lower()],
                where="Info.plist",
                evidence="\n".join(issues[:MAX_GROUPED])
                + (
                    f"\n… and {len(issues) - MAX_GROUPED} more" if len(issues) > MAX_GROUPED else ""
                ),
                cwe="CWE-552" if twin == "file_sharing" else "CWE-319",
            )

    def ios_binary(self) -> None:
        """What MobSF says of the executable from its strings and its
        entitlements: a table keyed by the finding's own wording."""
        section = self._section("binary_analysis", dict)
        if section is None:
            return
        # MobSF 4.6 puts the table under "findings", beside a "summary" of
        # counts (seen in a report of v4.6.6); a table that is the section
        # itself is read as well.
        table = section.get("findings") if isinstance(section.get("findings"), dict) else section
        for said, item in table.items():
            if not isinstance(item, dict):
                continue
            severity = _SEVERITY.get(str(item.get("severity", "")).lower())
            if severity in (None, Severity.INFO):
                continue  # "makes use of the following API(s)" is a list, not a weakness
            title = _text(str(said), 300)
            twin = next((t for start, t in _IOS_BINARY_TWINS if title.startswith(start)), "")
            if self._same_as_builtin(twin, [title]):
                continue
            detail = _text(item.get("detailed_desc"))
            extra = [
                f"{label}: {_text(str(item.get(key)), 200)}"
                for key, label in (("owasp-mobile", "OWASP Mobile"), ("masvs", "MASVS"))
                if item.get(key)
            ]
            self._add(
                "binary",
                re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:80],
                title=title,
                description=(detail or title) + ("\n\n" + "; ".join(extra) if extra else ""),
                severity=severity,
                where="executable",
                evidence=detail[:4000],
                cwe=_cwe(item.get("cwe")),
                # A name among the executable's strings: a place to look.
                confidence=Confidence.MEDIUM if twin or "Application" in title else Confidence.LOW,
            )

    def macho(self) -> None:
        """The protections of the app's own executable."""
        section = self._section("macho_analysis", dict)
        if section is None:
            return
        name = _text(str(section.get("name", "")), 200)
        for check, value in section.items():
            if not isinstance(value, dict):
                continue
            severity = _SEVERITY.get(str(value.get("severity", "")).lower())
            if severity in (None, Severity.INFO):
                continue
            what, twin = _MACHO_PROBLEM.get(
                check, (f"flagged by MobSF's {check.replace('_', ' ')} check", "")
            )
            description = _text(value.get("description"))
            if self._same_as_builtin(twin, [description[:300] or what]):
                continue
            self._add(
                "macho",
                str(check),
                title=f"The executable is {what}"[:300],
                description=description,
                severity=severity,
                where="executable",
                evidence=name,
                cwe="CWE-693",
            )

    def ios_libraries(self) -> None:
        """The protections of the libraries the app bundles."""
        libs: list[Any] = []
        for name in ("dylib_analysis", "framework_analysis"):
            libs.extend(self._section(name, list) or [])
        self._hardening(libs, _MACHO_PROBLEM, "Bundled libraries", "Frameworks")

    def binaries(self) -> None:
        """Hardening of the native libraries: one finding per missing
        protection, listing the libraries, not one per library."""
        self._hardening(
            self._section("binary_analysis", list) or [],
            {check: (what, "") for check, what in _BINARY_PROBLEM.items()},
            "Native libraries",
            "lib",
        )

    def _hardening(
        self, libs: list[Any], problems: dict[str, tuple[str, str]], whose: str, where: str
    ) -> None:
        missing: dict[str, tuple[Severity, str, list[str]]] = {}
        for lib in libs:
            if not isinstance(lib, dict):
                continue
            name = _text(str(lib.get("name", "")), 200)
            for check, value in lib.items():
                if not isinstance(value, dict):
                    continue
                severity = _SEVERITY.get(str(value.get("severity", "")).lower())
                if severity in (None, Severity.INFO):
                    continue
                kept = missing.setdefault(
                    str(check), (severity, _text(value.get("description")), [])
                )
                kept[2].append(name)
        for check, (severity, description, names) in missing.items():
            what = problems.get(check, ("", ""))[0] or (
                f"flagged by MobSF's {check.replace('_', ' ')} check"
            )
            self._add(
                "libraries" if self.ios else "binary",
                check,
                title=f"{whose} {what} ({len(names)})",
                description=description,
                severity=severity,
                where=where,
                evidence="\n".join(sorted(names)[:MAX_GROUPED])
                + (f"\n… and {len(names) - MAX_GROUPED} more" if len(names) > MAX_GROUPED else ""),
                cwe="CWE-693",
                confidence=Confidence.MEDIUM,
            )

    def secrets(self) -> None:
        items = [s for s in (self._section("secrets", list) or []) if isinstance(s, str)]
        if not items:
            return
        shown = []
        for s in items[:15]:
            m = _SECRET.match(s)
            # The name, and how long the value is: never the value.
            shown.append(f"{m.group('key').strip()}: {_mask(m.group('value'))}" if m else _mask(s))
        more = f"\n… and {len(items) - 15} more" if len(items) > 15 else ""
        self._add(
            "secrets",
            "possible-hardcoded-secrets",
            title=f"Possible hard-coded secrets ({len(items)})",
            description=(
                "MobSF found strings that look like keys, tokens or passwords in the app's "
                "resources and code. Each needs a look: many are identifiers that are meant "
                "to be public."
            ),
            severity=Severity.LOW,
            where="files" if self.ios else "resources.arsc",
            evidence="\n".join(shown) + more,
            cwe="CWE-798",
            confidence=Confidence.LOW,
        )

    def urls(self) -> None:
        for item in self._section("urls", list) or []:
            if not isinstance(item, dict) or not isinstance(item.get("urls"), list):
                continue
            source = _text(str(item.get("path", "")), 200)
            for url in item["urls"]:
                if isinstance(url, str) and len(self.result.urls) < MAX_URLS:
                    self.result.urls.append((url, source))

    def summary(self) -> None:
        appsec = self.report.get("appsec")
        appsec = appsec if isinstance(appsec, dict) else {}
        score = appsec.get("security_score")
        trackers = self.report.get("trackers")
        detected = trackers.get("detected_trackers") if isinstance(trackers, dict) else None
        by_level = {
            level: len(appsec[level])
            for level in ("high", "warning", "info", "secure", "hotspot")
            if isinstance(appsec.get(level), list)
        }
        self.result.summary = {
            "version": _text(str(self.report.get("version", "")), 40),
            "security_score": score if isinstance(score, int | float) else None,
            "by_level": by_level,
            "trackers": detected if isinstance(detected, int) else None,
            "findings": len(self.result.findings),
            "urls": len(self.result.urls),
            # Reported by MobSF and by a built-in rule: filed once, under the rule.
            "corroborated": sorted(self.result.corroborated),
        }


def parse_report(
    report: dict[str, Any],
    package: str,
    reported: Collection[str] = (),
    platform: str = "android",
) -> MobsfResult:
    """What a MobSF report says, as findings and URLs. Never raises on a
    report of an unexpected shape: the sections it could not read are listed in
    ``unread``.

    ``reported`` are the ids of the built-in rules that reported something for
    this build. What MobSF says that one of them already said is not made a
    second finding: it is listed in ``corroborated``. ``platform`` says which
    of MobSF's two report shapes this is: an APK's or an IPA's."""
    reader = _Reader(report, package, reported, platform)
    sections: tuple[Callable[[], None], ...] = (
        (
            reader.transport,
            reader.ios_binary,
            reader.macho,
            reader.ios_libraries,
            reader.code,
            reader.firebase,
            reader.secrets,
            reader.urls,
        )
        if platform == "ios"
        else (
            reader.manifest,
            reader.code,
            reader.certificate,
            reader.network,
            reader.firebase,
            reader.binaries,
            reader.secrets,
            reader.urls,
        )
    )
    for read in sections:
        try:
            read()
        except Exception:  # noqa: BLE001 — another program's output; skip the section
            log.exception("could not read the %s section of a MobSF report", read.__name__)
            reader.result.unread.append(read.__name__)
    reader.summary()
    return reader.result


def run(
    path: str,
    filename: str,
    package: str,
    *,
    transport: httpx.BaseTransport | None = None,
    reported: Collection[str] = (),
    platform: str = "android",
) -> MobsfResult:
    """Send the APK or IPA at ``path`` through MobSF and return what it reported.
    Raises :class:`MobsfError` when MobSF is not configured, not reachable, or
    did not finish within ``RS_MOBSF_TIMEOUT_SECONDS``. ``reported`` is passed
    to :func:`parse_report`."""
    settings = get_settings()
    if not configured():
        raise MobsfError("MobSF is not configured (RS_MOBSF_URL)")
    deadline = time.monotonic() + settings.mobsf_timeout_seconds
    deleted: bool | None = None
    with MobsfClient(settings.mobsf_url, settings.mobsf_api_key, transport=transport) as client:
        scan_hash = client.upload(
            path, filename, min(600.0, settings.mobsf_timeout_seconds), platform
        )
        # MobSF knows a scan by the MD5 of its file, so deleting "ours" deletes
        # whoever else's scan of the same file is there. Only a scan this run
        # made is removed: one MobSF already held is left where it was.
        existed = None if settings.mobsf_keep_scans else client.known(scan_hash)
        try:
            report = client.scan(scan_hash, deadline)
        finally:
            if not settings.mobsf_keep_scans and existed is False:
                # Whatever came of the scan, the APK does not stay there.
                deleted = client.delete(scan_hash)
    result = parse_report(report, package, reported, platform)
    if deleted is not None:
        result.summary["deleted_from_mobsf"] = deleted
    elif not settings.mobsf_keep_scans:
        result.summary["left_in_mobsf"] = (
            "MobSF already held a scan of this file, which was not made by this analysis: "
            "it was left there"
            if existed
            else "MobSF did not say whether it already held a scan of this file: "
            "nothing was deleted from it"
        )
    named = report.get("bundle_id" if platform == "ios" else "package_name")
    if named and package and named != package:
        result.summary["package_mismatch"] = _text(str(named), 200)
    return result
