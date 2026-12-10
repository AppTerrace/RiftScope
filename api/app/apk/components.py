"""Which third-party libraries an APK bundles, and at what version.

A CVE is nearly always "library X before version Y". To match an app against
a CVE feed the analysis first has to say what the app is built from. Builds
leave markers behind, and these are read here:

  - ``META-INF/<group>_<artifact>.version`` — written by AndroidX and Google
    libraries, one small file each holding the version;
  - ``META-INF/maven/<group>/<artifact>/pom.properties`` — Java libraries;
  - ``<name>.properties`` at the archive root — Play services and Firebase;
  - version strings the code or a native library carries, for a few libraries
    worth knowing about (OkHttp, OpenSSL, libcurl, zlib, libpng, Bouncy Castle).

What is found is what the markers say. A build that strips them, or shades a
library into its own package, shows fewer libraries; a marker left behind by a
library that was later removed shows one too many. So a hit on a CVE is a lead
with a confidence, and the list is shown with each analysis.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.apk.container import ApkArchive, Incomplete

MAX_LIBRARIES = 2_000
MAX_MARKER_FILES = 3_000
MAX_MARKER_BYTES = 4_096

_VERSION = re.compile(r"^\d+(?:\.\d+){0,4}[a-z]{0,2}(?:[-.+][A-Za-z0-9]+){0,4}$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")
_VERSION_FILE = re.compile(r"^META-INF/([A-Za-z0-9._-]+)\.version$")
_POM = re.compile(r"^META-INF/maven/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)/pom\.properties$")
_ROOT_PROPERTIES = re.compile(r"^([A-Za-z0-9._-]+)\.properties$")

# Artifact ids too ordinary to stand for one product on their own: such a
# library is matched by its full group:artifact coordinate only.
_GENERIC = frozenset(
    {
        "core", "runtime", "common", "client", "api", "base", "util", "utils", "android",
        "annotation", "annotations", "library", "model", "data", "service", "services",
        "json", "http", "test", "tools", "compiler", "plugin", "extensions", "support",
        "basement", "tasks", "viewmodel", "livedata", "fragment", "activity", "loader",
    }
)  # fmt: skip


@dataclass(frozen=True)
class Library:
    name: str  # as shown: "com.squareup.okhttp3:okhttp", "OpenSSL"
    version: str
    source: str  # the file that says so
    # The names a CVE feed entry may know it by, lower-case.
    names: tuple[str, ...]


@dataclass(frozen=True)
class _Marker:
    name: str
    names: tuple[str, ...]
    anchor: bytes
    regex: re.Pattern[bytes]


# Version strings compiled into code or native libraries.
_MARKERS: tuple[_Marker, ...] = (
    _Marker(
        "OkHttp",
        ("okhttp", "com.squareup.okhttp3:okhttp"),
        b"okhttp/",
        re.compile(rb"(?<![A-Za-z0-9])okhttp/(\d+\.\d+(?:\.\d+){0,2})(?![0-9.])"),
    ),
    _Marker(
        "OpenSSL",
        ("openssl",),
        b"OpenSSL ",
        re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})\s{1,3}\d{1,2} [A-Z][a-z]{2} \d{4}"),
    ),
    _Marker(
        "libcurl",
        ("curl", "libcurl"),
        b"libcurl/",
        re.compile(rb"libcurl/(\d+\.\d+\.\d+)(?![0-9.])"),
    ),
    _Marker(
        "zlib",
        ("zlib",),
        b" Copyright",
        re.compile(rb"(?:deflate|inflate) (\d+\.\d+(?:\.\d+){1,2}) Copyright"),
    ),
    _Marker(
        "libpng",
        ("libpng",),
        b"libpng version ",
        re.compile(rb"libpng version (\d+\.\d+\.\d+)(?![0-9.])"),
    ),
    _Marker(
        "Bouncy Castle",
        ("bouncycastle", "bouncy castle", "org.bouncycastle:bcprov-jdk15on"),
        b"BouncyCastle Security Provider v",
        re.compile(rb"BouncyCastle Security Provider v(\d+\.\d+(?:\.\d+)?)(?![0-9.])"),
    ),
)


def _coordinate_names(group: str, artifact: str) -> tuple[str, ...]:
    names = [f"{group}:{artifact}".lower()] if group else []
    bare = artifact.lower()
    if len(bare) >= 4 and bare not in _GENERIC:
        names.append(bare)
    return tuple(names) or (bare,)


def names_of(name: str, source: str) -> tuple[str, ...] | None:
    """The names a CVE feed may know a library by, worked out again from how
    it is listed with an analysis (its name and the file that named it) — for
    an analysis stored before the names were kept with the list. None where
    the two do not say for certain, and nothing is to be matched by a guess."""
    in_marker_file = bool(
        _VERSION_FILE.match(source)
        or _POM.match(source)
        or ("/" not in source and _ROOT_PROPERTIES.match(source))
    )
    if in_marker_file:
        if name.count(":") > 1:
            return None  # which part is the group cannot be told
        group, sep, artifact = name.partition(":")
        return _coordinate_names(group, artifact) if sep else _coordinate_names("", name)
    for marker in _MARKERS:
        if marker.name == name:
            return tuple(n.lower() for n in marker.names)
    return None


def _clean_version(raw: str) -> str:
    version = raw.strip().splitlines()[0].strip() if raw.strip() else ""
    return version if len(version) <= 40 and _VERSION.match(version) else ""


def _properties(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines()[:50]:
        key, sep, value = line.partition("=")
        if sep and not key.lstrip().startswith("#"):
            out[key.strip()] = value.strip()
    return out


class Libraries:
    """The libraries identified so far, one entry per name and version."""

    def __init__(self) -> None:
        self._found: dict[tuple[str, str], Library] = {}
        # Marker files a limit kept from being read, as "why" sentences.
        self.skipped: list[str] = []

    def add(self, name: str, version: str, source: str, names: tuple[str, ...]) -> None:
        version = _clean_version(version)
        if not version or not _NAME.match(name.replace(":", ".").replace(" ", "-")):
            return
        key = (name.lower(), version)
        if key not in self._found and len(self._found) < MAX_LIBRARIES:
            self._found[key] = Library(name, version, source, tuple(n.lower() for n in names))

    def __len__(self) -> int:
        return len(self._found)

    def all(self) -> list[Library]:
        return sorted(self._found.values(), key=lambda lib: (lib.name.lower(), lib.version))

    # ── From the archive's own marker files ──────────────────────────────────

    def read_markers(self, apk: ApkArchive) -> None:
        read = 0
        for name in sorted(apk.names):
            version_file = _VERSION_FILE.match(name)
            pom = _POM.match(name)
            root = _ROOT_PROPERTIES.match(name) if "/" not in name else None
            if not (version_file or pom or root):
                continue
            read += 1
            if read > MAX_MARKER_FILES:
                self.skipped.append(f"more than {MAX_MARKER_FILES} library marker files")
                break
            try:
                text = apk.read(name, MAX_MARKER_BYTES).decode("utf-8", "replace")
            except Incomplete as e:
                if str(e) not in self.skipped and len(self.skipped) < 5:
                    self.skipped.append(str(e))
                continue
            if version_file:
                self._from_version_file(version_file.group(1), text, name)
            elif pom:
                props = _properties(text)
                group = props.get("groupId") or pom.group(1)
                artifact = props.get("artifactId") or pom.group(2)
                self.add(
                    f"{group}:{artifact}",
                    props.get("version", ""),
                    name,
                    _coordinate_names(group, artifact),
                )
            elif root:
                # Play services and Firebase: "version=18.1.0" and "client=play-services-base".
                props = _properties(text)
                client = props.get("client") or root.group(1)
                if "version" in props and client:
                    group = (
                        "com.google.firebase"
                        if client.startswith("firebase")
                        else "com.google.android.gms"
                        if client.startswith("play-services")
                        else ""
                    )
                    shown = f"{group}:{client}" if group else client
                    self.add(shown, props["version"], name, _coordinate_names(group, client))

    def _from_version_file(self, stem: str, text: str, source: str) -> None:
        group, sep, artifact = stem.partition("_")
        if sep and "." in group:
            # androidx.core_core.version -> androidx.core:core
            self.add(f"{group}:{artifact}", text, source, _coordinate_names(group, artifact))
            return
        # kotlinx_coroutines_core.version -> kotlinx-coroutines-core
        artifact = stem.replace("_", "-")
        group = "org.jetbrains.kotlinx" if artifact.startswith("kotlinx-") else ""
        shown = f"{group}:{artifact}" if group else artifact
        self.add(shown, text, source, _coordinate_names(group, artifact))

    # ── From version strings in code and native libraries ────────────────────

    def scan(self, source: str, data: bytes) -> None:
        for marker in _MARKERS:
            if marker.anchor not in data:
                continue
            for n, m in enumerate(marker.regex.finditer(data)):
                version = m.group(1).decode("ascii", "replace")
                # A library its marker file already named (pom.properties for
                # okhttp, say) is that library, not a second one: listed twice
                # it would be reported twice for each CVE.
                if not self._known(marker, version):
                    self.add(marker.name, version, source, marker.names)
                if n >= 20:
                    break

    def _known(self, marker: _Marker, version: str) -> bool:
        wanted = {n.lower() for n in marker.names}
        return any(
            lib.version == version and lib.name != marker.name and wanted & set(lib.names)
            for lib in self._found.values()
        )
