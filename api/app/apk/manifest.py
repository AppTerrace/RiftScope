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
# Schemes the platform or every app handles; a filter for one says nothing
# about this app's own deep links.
_COMMON_SCHEMES = {"file", "content", "package", "tel", "mailto", "sms", "smsto", "geo", "market"}
MAX_COMPONENTS = 5_000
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
    uses_permissions: list[str] = field(default_factory=list)
    # Permissions this app declares: name -> protection level, lower-cased
    # ("normal", "dangerous", "signature", "signature|privileged", …).
    declared_permissions: dict[str, str] = field(default_factory=dict)
    components: list[Component] = field(default_factory=list)
    # Resource references that could not be resolved, by attribute name.
    unresolved: list[str] = field(default_factory=list)

    def effective_target_sdk(self) -> int:
        """The platform treats a missing targetSdkVersion as minSdkVersion, and
        a missing minSdkVersion as 1."""
        if self.target_sdk is not None:
            return self.target_sdk
        return self.min_sdk if self.min_sdk is not None else 1

    def effective_min_sdk(self) -> int:
        return self.min_sdk if self.min_sdk is not None else 1


_PROTECTION = {0: "normal", 1: "dangerous", 2: "signature", 3: "signature|privileged"}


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
            return v.strip().lower() == "true"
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
    r = _Reader(resolve, m.unresolved)
    m.package = r.text(root, "package")
    m.version_name = r.text(root, "versionName")[:100]
    m.version_code = r.text(root, "versionCode")[:32]
    m.shared_user_id = r.text(root, "sharedUserId")

    sdk = root.first("uses-sdk")
    if sdk is not None:
        m.min_sdk = r.number(sdk, "minSdkVersion")
        m.target_sdk = r.number(sdk, "targetSdkVersion")

    for el in root.children:
        if el.tag in ("uses-permission", "uses-permission-sdk-23"):
            name = r.text(el, "name")
            if (
                name
                and name not in m.uses_permissions
                and len(m.uses_permissions) < MAX_PERMISSIONS
            ):
                m.uses_permissions.append(name)
        elif el.tag == "permission":
            name = r.text(el, "name")
            if name and len(m.declared_permissions) < MAX_PERMISSIONS:
                m.declared_permissions[name] = _protection_level(r.value(el, "protectionLevel"))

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
    if "networkSecurityConfig" in app.attrs:
        path = r.text(app, "networkSecurityConfig")
        m.network_security_config = path or None

    for el in app.children:
        kind = COMPONENT_TAGS.get(el.tag)
        if kind is None or len(m.components) >= MAX_COMPONENTS:
            continue
        m.components.append(_component(el, kind, m, r))
    return m


def _component(el: Element, kind: str, m: Manifest, r: _Reader) -> Component:
    filters = el.all("intent-filter")
    actions: list[str] = []
    categories: set[str] = set()
    schemes: list[str] = []
    for f in filters:
        for child in f.children:
            if child.tag == "action":
                name = r.text(child, "name")
                if name and name not in actions:
                    actions.append(name)
            elif child.tag == "category":
                categories.add(r.text(child, "name"))
            elif child.tag == "data":
                scheme = r.text(child, "scheme").lower()
                if scheme and scheme not in schemes:
                    schemes.append(scheme)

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
        enabled=True if enabled is None else enabled,
        exported=exported,
        exported_explicit=explicit is not None,
        permission=own_permission or m.application_permission,
        read_permission=r.text(el, "readPermission") if kind == "provider" else "",
        write_permission=r.text(el, "writePermission") if kind == "provider" else "",
        launcher="android.intent.action.MAIN" in actions
        and bool(categories & _LAUNCHER_CATEGORIES),
        actions=actions[:20],
        schemes=schemes[:20],
        authorities=r.text(el, "authorities")[:300] if kind == "provider" else "",
        grant_uri_permissions=bool(r.flag(el, "grantUriPermissions"))
        if kind == "provider"
        else False,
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
