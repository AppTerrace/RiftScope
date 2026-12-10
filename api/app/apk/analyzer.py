"""Static analysis of one APK file: read it, run the checks, report.

``analyze`` is the whole engine. It takes a path to an uploaded file and
returns what the app is (package, version, SDK levels, components,
permissions, signing), what the checks found, and — per check — whether it got
to look at everything. It touches no database and sends no traffic; the caller
(app/apk/service.py) stores the result.

The file is hostile input. Every read goes through :class:`ApkArchive`, which
bounds it; a part that cannot be read makes the checks that needed it
*incomplete* rather than clean; and only a file that is not an APK at all is an
error (:class:`ApkError`).
"""

from __future__ import annotations

import logging
import struct
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Any

from app.apk import arsc, axml, checks, content, manifest, signing
from app.apk import rules as apk_rules
from app.apk.container import ApkArchive, ApkError, Incomplete, Limits
from app.scanning.cve_feed import CveFeed
from app.scanning.normalize import RawFinding

log = logging.getLogger("riftscope.apk")

MAX_LISTED_COMPONENTS = 500
MAX_LISTED_PERMISSIONS = 300
MAX_LISTED_HOSTS = 200
MAX_LISTED_LIBRARIES = 500


@dataclass
class ApkReport:
    package: str
    version_name: str
    version_code: str
    min_sdk: int | None
    target_sdk: int | None
    label: str
    # What the app is, for the analysis page (JSON-safe).
    metadata: dict[str, Any]
    findings: list[RawFinding]
    # Per check: {"findings", "complete", "detail", "notes"}.
    checks: dict[str, dict[str, Any]]
    partial_reason: str = ""
    limits: Limits = field(default_factory=Limits)
    # (url, the file it is in) for every URL the app's files carry.
    urls: list[tuple[str, str]] = field(default_factory=list)
    # What a review is given to read, where the analysis itself makes it: an
    # IPA's (app/ipa/excerpts.py). An APK's are made by its decompile stage.
    excerpts: list[dict[str, Any]] = field(default_factory=list)


def _not_an_apk(apk: ApkArchive) -> ApkError:
    names = apk.names
    if (
        any(n.endswith("/manifest/AndroidManifest.xml") for n in names)
        or "BundleConfig.pb" in names
    ):
        return ApkError(
            "This is an Android App Bundle (.aab), not an APK. Upload the APK built from it "
            "(for example the universal APK from bundletool)."
        )
    if any(n.lower().endswith(".apk") for n in names):
        return ApkError(
            "This archive contains APK files (an .xapk or .apks set), and one APK is analysed "
            "at a time. Unpack it and upload the base APK: its analysis will say that the split "
            "APKs beside it — native libraries, feature modules, resources — were not seen. To "
            "cover the whole app, upload a universal APK (bundletool build-apks "
            "--mode=universal)."
        )
    return ApkError("This archive has no AndroidManifest.xml, so it is not an APK")


_SPLITS_NOT_SEEN = (
    "this is the base APK of an app that is installed together with split APKs "
    "(android:isSplitRequired), and the splits were not uploaded: the code, native libraries "
    "and resources in them were not seen"
)

# The manifest's own string values, searched for credentials: up to this much.
MAX_MANIFEST_TEXT = 1024 * 1024


def _manifest_text(root: axml.Element) -> bytes:
    """Every value written out in the manifest, one per line. An SDK's key is
    often given right there (``<meta-data android:value="AIza…">``) rather
    than as a resource; the file itself is UTF-16, which no byte pattern
    reads."""
    out: list[str] = []
    size = 0
    for el in root.walk():
        for attr in el.attrs.values():
            if attr.type == axml.TYPE_STRING and attr.text:
                out.append(attr.text)
                size += len(attr.text) + 1
        if size > MAX_MANIFEST_TEXT:
            break
    return "\n".join(out).encode("utf-8", "replace")[:MAX_MANIFEST_TEXT]


def _read_manifest(
    apk: ApkArchive,
) -> tuple[manifest.Manifest, arsc.ResourceTable | None, str, bytes]:
    """(manifest, resource table or None, why the table is missing, the
    manifest's own string values)."""
    if not apk.has("AndroidManifest.xml"):
        raise _not_an_apk(apk)
    try:
        raw = apk.read("AndroidManifest.xml", apk.limits.max_manifest_bytes)
    except Incomplete as e:
        # A refusal that names the file says it all; one that does not (the
        # time limit) is given its subject.
        why = str(e)
        raise ApkError(
            why if "AndroidManifest.xml" in why else f"AndroidManifest.xml could not be read: {why}"
        ) from e
    if not axml.is_binary_xml(raw):
        raise ApkError(
            "AndroidManifest.xml is not in compiled (binary) form. Upload the built APK, "
            "not a source or decoded archive."
        )
    table: arsc.ResourceTable | None = None
    table_detail = ""
    if apk.has("resources.arsc"):
        try:
            table = arsc.ResourceTable(apk.read("resources.arsc", apk.limits.max_resources_bytes))
        except Incomplete as e:
            table_detail = str(e)
        except (arsc.ArscError, struct.error, IndexError, ValueError) as e:
            table_detail = f"resources.arsc could not be parsed ({type(e).__name__})"
    try:
        root = axml.parse(raw, manifest=True)
        if root.tag != "manifest":
            raise ApkError("AndroidManifest.xml does not start with a <manifest> element")
        model = manifest.read(
            root,
            table.resolve if table is not None else None,
            table.variants if table is not None else None,
        )
    except ApkError:
        raise
    except (axml.AxmlError, struct.error, IndexError, ValueError) as e:
        raise ApkError(f"AndroidManifest.xml could not be parsed ({e})") from e
    if not model.package:
        raise ApkError("AndroidManifest.xml names no package")
    if model.split:
        # One part of an app that is installed as several files. Analysed as
        # if it were the app it would read as a build with no code and API
        # level 1, and — stored as the package's next build — make everything
        # the real build reported "no longer observed".
        raise ApkError(
            f"This is a split APK (“{model.split}” of {model.package}): one part of an app "
            "that is installed as several files, not the app itself. Upload the base APK "
            "(the one whose manifest names no split), or a universal APK built from the "
            "bundle."
        )
    return model, table, table_detail, _manifest_text(root)


def _metadata(ctx: checks.Context, apk: ApkArchive) -> dict[str, Any]:
    m, s, c = ctx.manifest, ctx.signing, ctx.corpus
    components = sorted(m.components, key=lambda x: (x.kind, x.name))
    hosts = sorted(c.https_hosts | set(c.http_hosts))
    cfg = ctx.network_config
    return {
        "shared_user_id": m.shared_user_id,
        "splits_required": m.splits_required,
        "flags": {
            "debuggable": m.debuggable,
            "allow_backup": m.allow_backup,
            "test_only": m.test_only,
            "uses_cleartext_traffic": m.uses_cleartext,
        },
        "network_security_config": (
            {
                "path": cfg.path,
                "cleartext_base": cfg.cleartext_base,
                "cleartext_domains": cfg.cleartext_domains[:50],
                "user_ca": cfg.user_ca,
            }
            if cfg is not None
            else None
        ),
        "permissions": m.uses_permissions[:MAX_LISTED_PERMISSIONS],
        "declared_permissions": [
            {"name": name, "protection_level": level}
            for name, level in list(m.declared_permissions.items())[:MAX_LISTED_PERMISSIONS]
        ],
        "components": [
            {
                "kind": x.kind,
                "name": x.name,
                "exported": x.exported,
                "enabled": x.enabled,
                "permission": x.permission or x.read_permission or x.write_permission,
                "launcher": x.launcher,
                "schemes": x.schemes,
            }
            for x in components[:MAX_LISTED_COMPONENTS]
        ],
        "component_count": len(components),
        "signing": {
            "schemes": s.schemes,
            "certificates": [cert.as_dict() for cert in s.certificates],
        },
        "files": len(apk.names),
        "files_scanned": c.files_scanned,
        "dex_files": len(c.dex_files),
        "native_abis": c.native_abis,
        # Third-party libraries identified, for the tester and the CVE check.
        "libraries": [
            # ``names``: what a CVE feed may know it by, kept so that a newer
            # feed can be held against this build without the file
            # (app/scanning/rematch.py).
            {
                "name": lib.name,
                "version": lib.version,
                "source": lib.source,
                "names": list(lib.names),
            }
            for lib in c.libraries.all()[:MAX_LISTED_LIBRARIES]
        ],
        "library_count": len(c.libraries),
        # Every host the app's files name, for the tester: the app's backends.
        "hosts": hosts[:MAX_LISTED_HOSTS],
        "host_count": len(hosts),
        "cleartext_hosts": sorted(c.http_hosts)[:MAX_LISTED_HOSTS],
    }


def analyze(
    path: str,
    *,
    target_host: str = "",
    target_hosts: Collection[str] = (),
    limits: Limits | None = None,
    rule_overrides: Mapping[str, apk_rules.ApkRuleOverride] | None = None,
    vendor_rules: Mapping[str, object] | None = None,
    cve_feed: CveFeed | None = None,
) -> ApkReport:
    """Analyse the APK at ``path``. ``target_hosts`` (or the single
    ``target_host``) are the host names of the backends the app belongs to —
    the project's other targets — so its own servers are recognised among the
    URLs the app carries. ``rule_overrides`` is what the operator changed about
    the rules (their CWE, OWASP category, or off), over ``vendor_rules``, the
    classification of the installed ``apk-rules`` package, if any. ``cve_feed`` is the imported
    CVE feed the bundled libraries are matched against; without one that check
    is skipped. Raises :class:`ApkError` when the file is not an APK."""
    effective_rules = apk_rules.effective(rule_overrides, vendor_rules)
    hosts = tuple(
        dict.fromkeys(
            h.strip().lower().rstrip(".") for h in (target_host, *target_hosts) if h and h.strip()
        )
    )
    with ApkArchive(path, limits) as apk:
        model, table, table_detail, manifest_text = _read_manifest(apk)
        ctx = checks.Context(
            apk=apk,
            manifest=model,
            signing=signing.SigningInfo(),
            corpus=content.Corpus(),
            target_hosts=hosts,
            rules=effective_rules,
            base_rules=apk_rules.base_rules(vendor_rules),
            cve_feed=cve_feed,
        )
        # A name listed twice is how a file is made to show one thing to an
        # analyser and another to the device: say so, rather than vouch for
        # the copy that happened to be read.
        for name, check in (
            ("AndroidManifest.xml", checks.MANIFEST),
            ("resources.arsc", checks.MANIFEST),
            *((n, checks.CODE) for n in sorted(apk.duplicated) if content.is_dex_name(n)),
        ):
            if name in apk.duplicated:
                ctx.unfinished(
                    check,
                    f"the archive lists {name} more than once: the last copy was read, and a "
                    "device may load another",
                )
        if model.splits_required:
            # The base of a split install: native libraries, feature modules
            # and per-device resources are in files that were not uploaded.
            for name in (checks.NETWORK, checks.SECRETS, checks.CODE, checks.COMPONENTS):
                ctx.unfinished(name, _SPLITS_NOT_SEEN)
            ctx.note(checks.MANIFEST, _SPLITS_NOT_SEEN)
        if table_detail and (model.unresolved or model.network_security_config is None):
            ctx.unfinished(checks.MANIFEST, table_detail)
        cut = table is not None and table.truncated
        if cut and (model.unresolved or model.network_security_config is None):
            ctx.unfinished(checks.MANIFEST, "resources.arsc stops before its end")
        if table_detail or cut or (table is not None and table.strings is None):
            # The resource strings are where an app keeps its API keys and
            # base URLs: unread, neither check below has looked at them.
            unread = (
                table_detail
                or (cut and "resources.arsc stops before its end")
                or "resources.arsc has no string table that could be read"
            )
            for name in (checks.SECRETS, checks.NETWORK):
                ctx.unfinished(name, f"the resource strings were not searched: {unread}")

        try:
            ctx.signing = signing.read(apk)
        except Exception as e:  # noqa: BLE001 — hostile input; the check reports it
            log.exception("could not read the signature of %s", model.package)
            ctx.unfinished(checks.SIGNING, f"the signature could not be read ({type(e).__name__})")
        checks.load_network_config(ctx)
        try:
            ctx.corpus = content.scan(apk, table, ctx.target_hosts, manifest_text)
        except Exception as e:  # noqa: BLE001
            log.exception("could not scan the contents of %s", model.package)
            for name in (checks.NETWORK, checks.SECRETS, checks.CODE, checks.COMPONENTS):
                ctx.unfinished(name, f"the app's files could not be scanned ({type(e).__name__})")

        findings: list[RawFinding] = []
        coverage: dict[str, dict[str, Any]] = {}
        failed: list[str] = []
        disabled = sorted(rid for rid, rule in effective_rules.items() if not rule.enabled)
        for name in checks.CHECKS:
            found: list[RawFinding] = []
            try:
                for raw in checks.RUNNERS[name](ctx):
                    # A rule switched off reports nothing.
                    if effective_rules[apk_rules.rule_id(raw.param)].enabled:
                        found.append(raw)
            except Exception as e:  # noqa: BLE001 — one broken check must not sink the rest
                log.exception("APK check %s failed for %s", name, model.package)
                ctx.unfinished(name, f"the check did not finish ({type(e).__name__})")
                failed.append(name)
            findings.extend(found)
            why = ctx.incomplete.get(name, [])
            coverage[name] = {
                "findings": len(found),
                # False when the check could not look at everything, so "not
                # reported by this build" is never read as "fixed".
                "complete": not why,
                "detail": "; ".join(why[:4]) + (f" (+{len(why) - 4} more)" if len(why) > 4 else ""),
                "notes": ctx.notes.get(name, [])[:10],
            }
            if name in failed:
                coverage[name]["failed"] = True
            if ctx.capped.get(name):
                # Reported up to a cap: which ones, the next build may choose
                # differently (app/apk/scope.py).
                coverage[name]["capped"] = sorted(set(ctx.capped[name]))
            if disabled:
                # Rules switched off report nothing: what one of them reported
                # for an earlier build was not looked for in this one.
                coverage[name]["disabled_rules"] = disabled
            if name in ctx.skipped and not why:
                # It had nothing to check against: what it did not report was
                # not looked for, though nothing went wrong.
                coverage[name]["skipped"] = True
                coverage[name]["notes"] = [ctx.skipped[name], *coverage[name]["notes"]][:10]

        incomplete = [n for n in checks.CHECKS if not coverage[n]["complete"]]
        return ApkReport(
            package=model.package[:255],
            version_name=model.version_name,
            version_code=model.version_code,
            min_sdk=model.min_sdk,
            target_sdk=model.target_sdk,
            label=model.label,
            metadata=_metadata(ctx, apk),
            findings=findings,
            checks=coverage,
            partial_reason=(
                "; ".join(f"{n}: {coverage[n]['detail']}" for n in incomplete) if incomplete else ""
            ),
            limits=apk.limits,
            urls=list(ctx.corpus.urls.items()),
        )
