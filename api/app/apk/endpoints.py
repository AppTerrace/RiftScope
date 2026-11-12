"""The URLs and API paths an app names — its backends, as the app sees them.

An APK carries the addresses it talks to: full URLs in its code and resources,
and (once decompiled) the relative paths of its API client. They are collected
here from every stage that finds any — the built-in pass over the DEX strings,
MobSF's report, the decompiled source — and kept with the analysis, grouped by
host.

Nothing here sends a request, and nothing here is a scan target. A host is only
ever *named*; whether it may be tested is decided where it always is, by a
target of the project that a person verified. What this gives a tester is the
path list: imported into the Function Catalog of one of the project's own
targets (as an OpenAPI document, like any other spec), the paths wait there for
approval, and the approved ones scope a Focus scan and are handed to Nuclei and
ZAP.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

MAX_HOSTS = 200
MAX_PATHS_PER_HOST = 400
MAX_RELATIVE = 600
MAX_PATH_CHARS = 300
MAX_PARAMS = 20
MAX_SOURCES = 3

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")

# A path that is a file to download, not a function of an API.
_STATIC_EXT = frozenset(
    [
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "svg",
        "ico",
        "bmp",
        "css",
        "js",
        "map",
        "woff",
        "woff2",
        "ttf",
        "otf",
        "eot",
        "mp3",
        "mp4",
        "webm",
        "ogg",
        "wav",
        "avi",
        "mov",
        "pdf",
        "zip",
        "apk",
        "jar",
        "aar",
        "so",
        "dex",
        "xsd",
        "dtd",
        "txt",
        "md",
    ]
)
# Hosts every Android app names without talking to them as a backend: XML
# namespaces, documentation, licences.
_NOT_BACKENDS = (
    "schemas.android.com",
    "www.w3.org",
    "ns.adobe.com",
    "xmlpull.org",
    "www.apache.org",
    "apache.org",
    "schemas.xmlsoap.org",
    "schemas.microsoft.com",
    "xml.org",
    "www.slf4j.org",
    "json-schema.org",
    "developer.android.com",
    "github.com",
    "www.github.com",
    "goo.gl",
    "example.com",
    "www.example.com",
    "localhost",
)
_HOST = re.compile(r"^[a-z0-9](?:[a-z0-9.\-]{0,251}[a-z0-9])?$")
_PATH_OK = re.compile(r"^/[A-Za-z0-9_\-./%{}~+=:@,$!*'()]*$")
_PARAM = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-.\[\]]{0,63}$")
# What a string in code ends a URL with, without being part of it.
# Longer than any real endpoint; what a report or a string table hands over
# beyond this is not read as one.
MAX_URL_CHARS = 4096
_TRAILING = " \t\r\n\"'`<>;,.\\"
# A closing bracket ends it too — unless the path opened one.
_CLOSERS = {")": "(", "]": "[", "}": "{"}
# One segment of a path that is a credential rather than a name: a Slack
# webhook's last part, a Telegram bot token, a key some APIs take in the path.
# Long, one unbroken word, letters and digits mixed.
_TOKEN_SEGMENT = re.compile(r"^[A-Za-z0-9_\-:~=+]{24,}$")
_REDACTED_SEGMENT = "{token}"


def _strip(raw: str) -> str:
    """Without what followed it in the code — but a ``{name}`` placeholder at
    the end keeps its brace, and ``/items(1)`` its bracket."""
    raw = raw.strip()
    # Counted once and kept up to date as characters come off the end: counting
    # again for each one made a long run of closing brackets quadratic (a
    # 200 kB URL from a report took eleven seconds).
    counts = {ch: raw.count(ch) for pair in _CLOSERS.items() for ch in pair}
    end = len(raw)
    while end:
        last = raw[end - 1]
        if last in _TRAILING or (last in _CLOSERS and counts[last] > counts[_CLOSERS[last]]):
            if last in counts:
                counts[last] -= 1
            end -= 1
        else:
            break
    raw = raw[:end]
    return raw + "}" * max(0, raw.count("{") - raw.count("}"))


def _without_tokens(path: str) -> str:
    """The path with any segment that looks like a credential replaced by a
    placeholder: the inventory is stored and shown, and says where an API is,
    not what the app's key for it is."""

    def looks_like_token(segment: str) -> bool:
        if not _TOKEN_SEGMENT.match(segment):
            return False
        digits = sum(ch.isdigit() for ch in segment)
        letters = sum(ch.isalpha() for ch in segment)
        return digits >= 3 and letters >= 3

    return "/".join(_REDACTED_SEGMENT if looks_like_token(seg) else seg for seg in path.split("/"))


@dataclass
class _Path:
    methods: set[str] = field(default_factory=set)
    params: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    def note(self, method: str, params: Iterable[str], source: str) -> None:
        if method in METHODS:
            self.methods.add(method)
        for p in params:
            if p not in self.params and len(self.params) < MAX_PARAMS:
                self.params.append(p)
        if source and source not in self.sources and len(self.sources) < MAX_SOURCES:
            self.sources.append(source)

    def as_dict(self, path: str) -> dict[str, Any]:
        return {
            "path": path,
            "methods": [m for m in METHODS if m in self.methods],
            "params": list(self.params),
            "sources": list(self.sources),
        }


def clean_path(raw: str) -> tuple[str, list[str]] | None:
    """(path, query parameter names) of the path part of a URL as it stood in
    code, or None when it is not something to request: a static file, or text
    that only looked like a path."""
    raw = _strip(raw)
    raw = raw.split("#", 1)[0]
    path, _, query = raw.partition("?")
    if not path.startswith("/"):
        path = "/" + path
    path = re.sub(r"/{2,}", "/", path)
    if len(path) > MAX_PATH_CHARS or not _PATH_OK.match(path):
        return None
    path = _without_tokens(path)
    last = path.rsplit("/", 1)[-1]
    if "." in last and last.rsplit(".", 1)[-1].lower() in _STATIC_EXT:
        return None
    params: list[str] = []
    for pair in query.split("&"):
        name = pair.split("=", 1)[0]
        if _PARAM.match(name) and name not in params and len(params) < MAX_PARAMS:
            params.append(name)
    return path, params


def is_backend(host: str) -> bool:
    """Could this host be a server the app talks to — not a namespace URI or a
    link in a licence text?"""
    if not _HOST.match(host) or "." not in host:
        return False
    return not any(host == n or host.endswith("." + n) for n in _NOT_BACKENDS)


class EndpointSet:
    """Endpoints by host, plus the paths whose host the code does not say (an
    API client's relative paths). Bounded: an app cannot fill the database."""

    def __init__(self, own_hosts: Iterable[str] = ()) -> None:
        # The project's own targets: always kept, whatever their name looks like.
        self._own = {h.lower().rstrip(".") for h in own_hosts if h}
        self._hosts: dict[str, dict[str, _Path]] = {}
        self._schemes: dict[str, set[str]] = {}
        self._relative: dict[str, _Path] = {}
        self.dropped = 0  # beyond the caps

    def __bool__(self) -> bool:
        return bool(self._hosts or self._relative)

    def add_url(self, url: str, source: str = "", method: str = "") -> bool:
        """Note one absolute http(s) URL. Returns whether it was kept."""
        if len(url) > MAX_URL_CHARS:
            return False  # not an address anyone calls: a blob that starts like one
        url = _strip(url)
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower().rstrip(".")
            port = parts.port
        except ValueError:
            return False
        if parts.scheme not in ("http", "https") or not host:
            return False
        if host not in self._own and not is_backend(host):
            return False
        cleaned = clean_path(parts.path + ("?" + parts.query if parts.query else ""))
        if cleaned is None:
            return False
        path, params = cleaned
        name = host if port in (None, 80, 443) else f"{host}:{port}"
        paths = self._hosts.get(name)
        if paths is None:
            if len(self._hosts) >= MAX_HOSTS:
                self.dropped += 1
                return False
            paths = self._hosts[name] = {}
        self._schemes.setdefault(name, set()).add(parts.scheme)
        entry = paths.get(path)
        if entry is None:
            if len(paths) >= MAX_PATHS_PER_HOST:
                self.dropped += 1
                return False
            entry = paths[path] = _Path()
        entry.note(method.upper(), params, source)
        return True

    def add_relative(self, path: str, method: str = "", source: str = "") -> bool:
        """Note a path with no host: what an API client appends to its base URL."""
        if "://" in path:
            return self.add_url(path, source, method)
        cleaned = clean_path(path)
        if cleaned is None or cleaned[0] == "/":
            return False
        path, params = cleaned
        entry = self._relative.get(path)
        if entry is None:
            if len(self._relative) >= MAX_RELATIVE:
                self.dropped += 1
                return False
            entry = self._relative[path] = _Path()
        entry.note(method.upper(), params, source)
        return True

    def merge_dict(self, stored: Mapping[str, Any] | None) -> None:
        """Take in what an earlier stage stored (the result of :meth:`as_dict`)."""
        if not stored:
            return
        for host in stored.get("hosts") or []:
            name = str(host.get("host", ""))
            schemes = host.get("schemes") or ["https"]
            for p in host.get("paths") or []:
                for method in p.get("methods") or [""]:
                    query = "&".join(p.get("params") or [])
                    url = f"{schemes[0]}://{name}{p.get('path', '/')}" + (
                        f"?{query}" if query else ""
                    )
                    for source in p.get("sources") or [""]:
                        self.add_url(url, source, method)
            for scheme in schemes:
                if name in self._schemes:
                    self._schemes[name].add(str(scheme))
        for p in stored.get("relative") or []:
            for method in p.get("methods") or [""]:
                query = "&".join(p.get("params") or [])
                rel = str(p.get("path", "")) + (f"?{query}" if query else "")
                for source in p.get("sources") or [""]:
                    self.add_relative(rel, method, source)

    def as_dict(self, targets: Mapping[str, str] | None = None) -> dict[str, Any]:
        """JSON for the analysis. ``targets`` maps the host name of each of the
        project's network targets to its id, so the app's own backends are told
        apart from everything else it names."""
        targets = {k.lower(): v for k, v in (targets or {}).items()}
        hosts: list[dict[str, Any]] = []
        for name in sorted(self._hosts):
            paths = self._hosts[name]
            bare = name.split(":", 1)[0]
            target_id = targets.get(name) or targets.get(bare)
            hosts.append(
                {
                    "host": name,
                    "schemes": sorted(self._schemes.get(name, {"https"})),
                    # A target of this project: its paths can go to that
                    # target's Function Catalog. None = named, not ours to test.
                    "target_id": target_id,
                    "paths": [paths[p].as_dict(p) for p in sorted(paths)],
                }
            )
        # The project's own backends first, then the busiest hosts.
        hosts.sort(key=lambda h: (h["target_id"] is None, -len(h["paths"]), h["host"]))
        relative = [self._relative[p].as_dict(p) for p in sorted(self._relative)]
        return {
            "hosts": hosts,
            "relative": relative,
            "host_count": len(hosts),
            "path_count": sum(len(h["paths"]) for h in hosts) + len(relative),
            "dropped": self.dropped,
        }


def openapi_document(
    title: str, version: str, paths: list[dict[str, Any]], server: str = ""
) -> bytes:
    """``paths`` (entries of :meth:`EndpointSet.as_dict`) as an OpenAPI 3
    document, the form the Function Catalog already reads. A path whose method
    the app did not say is listed as GET — the one method a non-destructive
    scan sends anyway."""
    doc_paths: dict[str, dict[str, Any]] = {}
    for p in paths:
        path = str(p.get("path", ""))
        if not path.startswith("/"):
            continue
        methods = [m.lower() for m in (p.get("methods") or []) if m in METHODS] or ["get"]
        sources = ", ".join(p.get("sources") or [])
        entry = doc_paths.setdefault(path, {})
        for method in methods:
            entry[method] = {
                "summary": f"{method.upper()} {path}",
                "description": "Named by the app" + (f" ({sources})" if sources else "") + ".",
                "parameters": [
                    {"name": name, "in": "query", "schema": {"type": "string"}}
                    for name in (p.get("params") or [])
                ],
                "responses": {"default": {"description": ""}},
            }
    doc: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": title[:200], "version": version[:50] or "0"},
        "paths": doc_paths,
    }
    if server:
        doc["servers"] = [{"url": server}]
    return json.dumps(doc, indent=1, sort_keys=True).encode("utf-8")
