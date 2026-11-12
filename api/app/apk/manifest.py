"""AndroidManifest.xml as the checks read it: the application's flags, its SDK
levels, the permissions it asks for and declares, and its components with
whether — and to whom — each one is exposed.

Values written as resource references (``android:debuggable="@bool/debug"``)
are resolved through the resource table when there is one.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from app.apk.axml import Attr, Element

Resolver = Callable[[int], "str | bool | int | None"]

COMPONENT_TAGS = {
    "activity": "activity",
    "activity-alias": "activity",
    "service": "service",
    "receiver": "receiver",
    "provider": "provider",
}
_LAUNCHER_CATEGORIES = {
    "android.intent.category.LAUNCHER",
    "android.intent.category.LEANBACK_LAUNCHER",
}
_WEB_SCHEMES = {"http", "https"}
# The <meta-data> names under which a FileProvider is given its paths file
# (the support library's, which AndroidX kept).
_PROVIDER_PATHS_META = "android.support.FILE_PROVIDER_PATHS"
# Schemes the platform or every app handles; a filter for one says nothing
# about this app's own deep links.
_COMMON_SCHEMES = {"file", "content", "package", "tel", "mailto", "sms", "smsto", "geo", "market"}
MAX_COMPONENTS = 5_000
# Hosts read from one component's link filters (a real app names a handful).
MAX_LINK_HOSTS = 200
MAX_PERMISSIONS = 2_000


@dataclass
class Component:
    kind: str  # activity | service | receiver | provider
    name: str
    enabled: bool
    exported: bool
    exported_explicit: bool  # the attribute was written, not defaulted
    permission: str  # the permission a caller must hold ("" = none)
    read_permission: str  # providers only
    write_permission: str  # providers only
    launcher: bool
    actions: list[str] = field(default_factory=list)
    schemes: list[str] = field(default_factory=list)
    authorities: str = ""
    grant_uri_permissions: bool = False
    # Hosts of the https:// (or http://) links this component opens whose
    # intent filter does not ask the platform to verify them (autoVerify).
    unverified_web_hosts: list[str] = field(default_factory=list)
    # …and the hosts of those that do. Verification is about the host, for the
    # whole app: one filter that asks for it covers the host in every filter.
    verified_web_hosts: list[str] = field(default_factory=list)
    # A FileProvider's paths file, as the manifest names it: its path in the
    # archive, "" when there is none, None when it is named by a resource that
    # could not be resolved.
    provider_paths: str | None = ""


@dataclass
class Manifest:
    package: str = ""
    version_name: str = ""
    version_code: str = ""
    min_sdk: int | None = None
    target_sdk: int | None = None
    label: str = ""
    has_application: bool = False
    debuggable: bool = False
    # None = the attribute is absent and the platform default applies.
    allow_backup: bool | None = None
    backup_rules: bool = False  # fullBackupContent / dataExtractionRules is set
    test_only: bool = False
    uses_cleartext: bool | None = None
    # The file path of the network security configuration, "" when none is
    # declared, None when one is declared but its resource could not be resolved.
    network_security_config: str | None = ""
    shared_user_id: str = ""
    application_permission: str = ""
    application_enabled: bool = True  # <application android:enabled>
    uses_permissions: list[str] = field(default_factory=list)
    # Permissions this app declares: name -> protection level, lower-cased
    # ("normal", "dangerous", "signature", "signature|privileged", …).
    declared_permissions: dict[str, str] = field(default_factory=dict)
    components: list[Component] = field(default_factory=list)
    # Resource references that could not be resolved, by attribute name.
    unresolved: list[str] = field(default_factory=list)
    # Why not all of the manifest was read, as sentences: it stops before its
    # end, or holds more of something than is read.
    unread: list[str] = field(default_factory=list)

    def effective_target_sdk(self) -> int:
        """The platform treats a missing targetSdkVersion as minSdkVersion, and
        a missing minSdkVersion as 1."""
        if self.target_sdk is not None:
            return self.target_sdk
        return self.min_sdk if self.min_sdk is not None else 1

    def effective_min_sdk(self) -> int:
        return self.min_sdk if self.min_sdk is not None else 1


_PROTECTION = {
    0: "normal",
    1: "dangerous",
    2: "signature",
    3: "signature|privileged",
    4: "internal",  # granted by the system to a role, never on request
}


def _protection_level(value: str | bool | int | None) -> str:
    if isinstance(value, bool) or value is None:
        return "normal"
    if isinstance(value, int):
        base = _PROTECTION.get(value & 0xF, "normal")
        # Flag bits above the base level (privileged, development, appop, …)
        # only widen who the *system* may grant it to; the base decides.
        return base
    return str(value).strip().lower() or "normal"


class _Reader:
    def __init__(self, resolve: Resolver | None, unresolved: list[str]) -> None:
        self._resolve = resolve
        self._unresolved = unresolved

    def value(self, el: Element, name: str) -> str | bool | int | None:
        attr: Attr | None = el.attrs.get(name)
        if attr is None:
            return None
        if not attr.is_reference:
            return attr.plain()
        resolved = self._resolve(attr.data) if self._resolve is not None else None
        if resolved is None and name not in self._unresolved:
            self._unresolved.append(name)
        return resolved

    def text(self, el: Element, name: str) -> str:
        v = self.value(el, name)
        if v is None or isinstance(v, bool):
            return ""
        return str(v).strip()

    def flag(self, el: Element, name: str) -> bool | None:
        v = self.value(el, name)
        if v is None:
            return None
        if isinstance(v, str):
            # As the platform reads a boolean given as text.
            return v.strip().lower() in ("true", "1")
        return bool(v)

    def number(self, el: Element, name: str) -> int | None:
        v = self.value(el, name)
        if isinstance(v, bool) or v is None:
            return None
        if isinstance(v, int):
            return v
        try:
            return int(str(v).strip())
        except ValueError:
            return None  # a preview codename ("S", "Tiramisu")


def _class_name(package: str, name: str) -> str:
    if name.startswith("."):
        return package + name
    if "." not in name and package:
        return f"{package}.{name}"
    return name


def read(root: Element, resolve: Resolver | None = None) -> Manifest:
    """Build the model from the manifest's root element. ``resolve`` turns a
    resource id into its value (see app/apk/arsc.py)."""
    m = Manifest()
    if root.truncated:
        m.unread.append("AndroidManifest.xml stops before its end: what follows was not read")
    r = _Reader(resolve, m.unresolved)
    m.package = r.text(root, "package")
    m.version_name = r.text(root, "versionName")[:100]
    m.version_code = r.text(root, "versionCode")[:32]
    m.shared_user_id = r.text(root, "sharedUserId")

    sdk = root.first("uses-sdk")
    if sdk is not None:
        m.min_sdk = r.number(sdk, "minSdkVersion")
        m.target_sdk = r.number(sdk, "targetSdkVersion")

    requested: set[str] = set()
    for el in root.children:
        if el.tag in ("uses-permission", "uses-permission-sdk-23"):
            name = r.text(el, "name")
            if name and name not in requested:
                if len(requested) >= MAX_PERMISSIONS:
                    _note(m, f"more than {MAX_PERMISSIONS:,} permissions are requested")
                    continue
                requested.add(name)
                m.uses_permissions.append(name)
        elif el.tag == "permission":
            name = r.text(el, "name")
            if name and len(m.declared_permissions) >= MAX_PERMISSIONS:
                _note(m, f"more than {MAX_PERMISSIONS:,} permissions are declared")
            elif name:
                level = r.value(el, "protectionLevel")
                # A level that could not be read is not "normal": it is unknown.
                unread = level is None and "protectionLevel" in el.attrs
                m.declared_permissions[name] = "unknown" if unread else _protection_level(level)

    app = root.first("application")
    if app is None:
        return m
    m.has_application = True
    m.label = r.text(app, "label")[:200]
    m.debuggable = bool(r.flag(app, "debuggable"))
    m.allow_backup = r.flag(app, "allowBackup")
    m.backup_rules = "fullBackupContent" in app.attrs or "dataExtractionRules" in app.attrs
    m.test_only = bool(r.flag(app, "testOnly"))
    m.uses_cleartext = r.flag(app, "usesCleartextTraffic")
    m.application_permission = r.text(app, "permission")
    m.application_enabled = r.flag(app, "enabled") is not False
    if "networkSecurityConfig" in app.attrs:
        path = r.text(app, "networkSecurityConfig")
        m.network_security_config = path or None

    for el in app.children:
        kind = COMPONENT_TAGS.get(el.tag)
        if kind is None:
            continue
        if len(m.components) >= MAX_COMPONENTS:
            _note(m, f"more than {MAX_COMPONENTS:,} components are declared")
            break
        m.components.append(_component(el, kind, m, r))
    return m


def _note(m: Manifest, why: str) -> None:
    why = f"{why}: the rest were not read"
    if why not in m.unread:
        m.unread.append(why)


def _component(el: Element, kind: str, m: Manifest, r: _Reader) -> Component:
    filters = el.all("intent-filter")
    actions: list[str] = []
    seen_actions: set[str] = set()
    schemes: list[str] = []
    launcher = False
    # Insertion-ordered sets: a manifest can list tens of thousands of hosts.
    unverified: dict[str, None] = {}
    verified_hosts: dict[str, None] = {}
    for f in filters:
        own_actions: set[str] = set()
        own_categories: set[str] = set()
        own_schemes: set[str] = set()
        own_hosts: dict[str, None] = {}
        for child in f.children:
            if child.tag == "action":
                name = r.text(child, "name")
                own_actions.add(name)
                if name and name not in seen_actions:
                    seen_actions.add(name)
                    actions.append(name)
            elif child.tag == "category":
                own_categories.add(r.text(child, "name"))
            elif child.tag == "data":
                scheme = r.text(child, "scheme").lower()
                if scheme:
                    own_schemes.add(scheme)
                    if scheme not in schemes:
                        schemes.append(scheme)
                host = r.text(child, "host").lower()
                if host and len(own_hosts) < MAX_LINK_HOSTS:
                    own_hosts[host[:253]] = None
        # The launcher entry is one filter with both: MAIN in one filter and
        # LAUNCHER in another is not it.
        if "android.intent.action.MAIN" in own_actions and own_categories & _LAUNCHER_CATEGORIES:
            launcher = True
        # A web link the app opens: VIEW + BROWSABLE on http(s) with a host.
        # The <data> elements of one filter combine, so the hosts belong to
        # every scheme named in it.
        if (
            "android.intent.action.VIEW" in own_actions
            and "android.intent.category.BROWSABLE" in own_categories
            and own_schemes & _WEB_SCHEMES
            and own_hosts
        ):
            verified = r.flag(f, "autoVerify")
            # Given as a resource that could not be read: unknown, which is
            # not "no" (the check is left incomplete for it).
            unknown = verified is None and "autoVerify" in f.attrs
            if verified is True:
                verified_hosts.update(own_hosts)
            elif not unknown:
                unverified.update(own_hosts)

    provider_paths: str | None = ""
    if kind == "provider":
        for meta in el.all("meta-data"):
            if r.text(meta, "name") == _PROVIDER_PATHS_META:
                # Named by a resource; None when that could not be resolved.
                provider_paths = r.text(meta, "resource") or None
                break

    explicit = r.flag(el, "exported")
    if explicit is not None:
        exported = explicit
    elif kind == "provider":
        # Providers were exported by default until API 17.
        exported = m.effective_target_sdk() < 17
    else:
        # Before Android 12 a component with an intent filter was exported
        # unless it said otherwise; from 12 on the attribute is mandatory.
        exported = bool(filters)

    enabled = r.flag(el, "enabled")
    own_permission = r.text(el, "permission")
    return Component(
        kind=kind,
        name=_class_name(m.package, r.text(el, "name"))[:300],
        # A disabled application has no component that can be started.
        enabled=(True if enabled is None else enabled) and m.application_enabled,
        exported=exported,
        exported_explicit=explicit is not None,
        permission=own_permission or m.application_permission,
        read_permission=r.text(el, "readPermission") if kind == "provider" else "",
        write_permission=r.text(el, "writePermission") if kind == "provider" else "",
        launcher=launcher,
        actions=actions[:20],
        schemes=schemes[:20],
        authorities=r.text(el, "authorities")[:300] if kind == "provider" else "",
        grant_uri_permissions=bool(r.flag(el, "grantUriPermissions"))
        if kind == "provider"
        else False,
        unverified_web_hosts=list(unverified)[:MAX_LINK_HOSTS],
        verified_web_hosts=list(verified_hosts)[:MAX_LINK_HOSTS],
        provider_paths=provider_paths,
    )


def custom_schemes(m: Manifest) -> dict[str, list[str]]:
    """Deep-link schemes of this app's own: scheme -> the exported components
    that claim it."""
    out: dict[str, list[str]] = {}
    for c in m.components:
        if not (c.exported and c.enabled):
            continue
        for scheme in c.schemes:
            if scheme in _WEB_SCHEMES or scheme in _COMMON_SCHEMES:
                continue
            out.setdefault(scheme, []).append(c.name)
    return out
