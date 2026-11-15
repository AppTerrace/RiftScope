"""Which Nuclei templates may run: those that speak HTTP only, to the target
only, and with the methods this scan may send.

The scope proxy is an HTTP proxy. Nuclei's other protocols (tcp, dns, ssl,
javascript, websocket, whois, headless, code, file) open their own sockets and
never pass through it, and ``-pt http`` does not keep them out: Nuclei classes a
template by its first protocol block, so one with an ``http:`` block *and* a
``tcp:`` block counts as HTTP and runs both. A template is therefore screened
here, before Nuclei sees it, and only the ones that pass are handed over.

A template passes in two steps. First, every top-level key of its YAML must be
one this module knows and none of them a non-HTTP protocol. This is read as
lines, not parsed: the question is only which keys start in column zero, and
whatever the scan cannot be sure of is left out — a merge key (``<<``), a
complex key (``?``), an escaped or unknown key, a second document, a
flow-style or indented top level — because Nuclei would read it its own way.

Then the template is parsed, for what its requests do. Over HTTPS the scope
proxy sees a host and a port and nothing of the request inside, so nothing
below Nuclei can hold it to GET, HEAD and OPTIONS: a template that states
another method, or writes a raw request with one, is held back here unless the
scan carries the destructive authorization. So is one that is not about the
target at all (``self-contained``), one marked intrusive, dos or fuzz, and one
that reads a payload or helper file, which is not handed over with it.

A template that writes a port after the target's host (``{{Host}}:43800``) is
about a service on that port. Where the port is not one the scan may reach,
the scope proxy would refuse the request, so the template is left out — as
one the scan did not ask for, like a template below its severity: no request,
no refusal, and nothing held against the run.

Last, what Nuclei itself would not run. It does not load a template without a
name, an author, a severity it knows or an id of the form it takes, and of two
templates with one id it loads one — in both cases without a word when it runs
silent. Such templates are left out here, and said, so that the templates
handed over are the ones Nuclei loads and their number can be held against the
number it reports.

What is handed to Nuclei is a copy of the bytes that were screened, under a
name made here (:func:`screen`, ``copy_to``): a file changed after it was read,
or one whose own name says something to whatever reads a list of names, is not
what Nuclei gets.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from typing import Any

import yaml

from app.scanning.policy import normalize_host

TEMPLATE_SUFFIXES = (".yaml", ".yml")
# A template is a few kilobytes; one much larger is not read to the end.
MAX_TEMPLATE_BYTES = 1024 * 1024

HTTP_KEYS = frozenset({"http", "requests"})
# Top-level keys that open no connection of their own.
PLAIN_KEYS = frozenset(
    {
        "id",
        "info",
        "variables",
        "constants",
        "flow",
        "self-contained",
        "stop-at-first-match",
        "signature",
    }
)
ALLOWED_KEYS = HTTP_KEYS | PLAIN_KEYS
# Nuclei's other protocol blocks, and workflows, which run other templates.
OTHER_PROTOCOL_KEYS = frozenset(
    {
        "dns",
        "file",
        "tcp",
        "network",
        "headless",
        "ssl",
        "websocket",
        "whois",
        "code",
        "javascript",
        "workflows",
    }
)
# What a scan may send without the destructive authorization.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# Tags a template's author gives one that does more than look. Nuclei is told
# to leave them out as well (``-etags``); left out here, the number of
# templates handed over is the number Nuclei should say it loaded.
EXCLUDED_TAGS = ("intrusive", "dos", "fuzz")
# The severities a template can name; anything else counts as unknown.
SEVERITIES = ("info", "low", "medium", "high", "critical")

MIXED = "also use another protocol"
UNKNOWN = "use a key this version does not know"
UNSURE = "could not be read with certainty"
NOT_HTTP = "are not HTTP templates"
UNSAFE_METHOD = (
    "send a request other than GET, HEAD or OPTIONS (this scan is not authorized for those)"
)
SELF_CONTAINED = "are self-contained (they do not test the target)"
HELPER_FILE = "read a payload or helper file (it is not handed to Nuclei)"
MARKED = "are marked intrusive, dos or fuzz"
NOT_LOADABLE = (
    "lack what Nuclei requires of a template (a name, an author, a severity it knows, a plain id)"
)
DUPLICATE = "have the id of another template that runs (Nuclei runs one template for an id)"
BELOW_FLOOR = "are below the severity this scan reports"
OTHER_PORT = "address a port of the host that is not in this scan's scope"
OTHER_HOST = "address a host that is not in this scan's scope"
# Left out, and no news: the scan never asked for what these would report.
_NOT_ASKED_FOR = frozenset({NOT_HTTP, BELOW_FLOOR, OTHER_PORT, OTHER_HOST})

# An id as Nuclei takes one: letters and digits, joined by single hyphens or
# underscores. It does not load a template with any other (3.11.1), and says
# nothing about it when it runs silent.
_NUCLEI_ID = re.compile(r"(?:[A-Za-z0-9]+[-_])*[A-Za-z0-9]+")

_KEY = re.compile(
    r"""^(?:([A-Za-z][A-Za-z0-9_-]*)|"([A-Za-z][A-Za-z0-9_-]*)"|'([A-Za-z][A-Za-z0-9_-]*)')\s*:(?:\s|$)"""
)
# A template's own name for itself, as its results carry it (``template-id``).
_ID = re.compile(r"""^id\s*:\s*["']?([A-Za-z0-9][A-Za-z0-9_.-]*)["']?\s*(?:#.*)?$""", re.MULTILINE)
# A helper that reads a file into a request, wherever in the template it is.
_FILE_HELPER = re.compile(r"\{\{\s*file\b", re.IGNORECASE)
# A port written out after the target's host or URL: ``{{Host}}:43800``.
# (``{{Host}}:{{Port}}`` is the target's own and is not matched.)
_OWN_PORT = re.compile(r"\{\{\s*(?:Host|Hostname|RootURL|BaseURL)\s*\}\}:(\d{1,5})(?!\d)")
# A path that is a URL of its own, up to the end of its authority:
# ``https://host``, ``{{Scheme}}://host``, and ``//host``, which Nuclei asks
# for over HTTPS. A path that starts with ``{{BaseURL}}`` or ``{{RootURL}}``
# is the target's and is not matched; neither is a URL further into a path
# (``{{BaseURL}}/?next=https://…``), which is a value sent to the target.
_URL_START = re.compile(r"(?:https?:|\{\{\s*Scheme\s*\}\}:)?//([^/?#]*)")
# The target's host, as a template writes it into such a URL.
_TARGET_HOST = re.compile(r"\{\{\s*(?:Host|Hostname)\s*\}\}")


@dataclass
class Screened:
    """What a template directory holds: the paths that may run, and why the
    others may not (reason → how many)."""

    allowed: list[str] = field(default_factory=list)
    refused: dict[str, int] = field(default_factory=dict)
    # The ids of the HTTP templates held back, where one could be read: what
    # they would have reported was not looked for, which is not the same as
    # not found (findings_scope.could_reobserve).
    held_ids: set[str] = field(default_factory=set)
    # The ids of the templates that may run, in the order of ``allowed``.
    allowed_ids: list[str] = field(default_factory=list)
    # When the allowed templates were copied: the name each was given → the
    # file in the library it is a copy of, to name it by in a message.
    copies: dict[str, str] = field(default_factory=dict)

    @property
    def held_back(self) -> int:
        """Templates with HTTP requests that were left out all the same. Ones
        the scan never asked for are no news: those that never were HTTP
        templates, and those below the severity it reports."""
        return sum(n for reason, n in self.refused.items() if reason not in _NOT_ASKED_FOR)

    def note(self) -> str:
        """One sentence for the scan's coverage, or "" when nothing was held back."""
        if not self.held_back:
            return ""
        why = "; ".join(
            f"{n} {reason}"
            for reason, n in sorted(self.refused.items())
            if reason not in _NOT_ASKED_FOR
        )
        return f"{self.held_back} HTTP template(s) were not run: {why}"


class _Loader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):  # type: ignore[misc]
    """``safe_load`` that gives up where two YAML readers may differ: a key
    given twice in one mapping (which of the two counts?), a merge key, a key
    that is not a plain scalar. Nuclei's reader is not this one."""

    def construct_mapping(self, node: Any, deep: bool = False) -> Any:
        if isinstance(node, yaml.MappingNode):
            seen: set[str] = set()
            for key, _value in node.value:
                if (
                    not isinstance(key, yaml.ScalarNode)
                    or key.tag == "tag:yaml.org,2002:merge"
                    or key.value in seen
                ):
                    raise yaml.constructor.ConstructorError(
                        None, None, "a key this screen does not follow", key.start_mark
                    )
                seen.add(key.value)
        return super().construct_mapping(node, deep)


def _top_level(text: str) -> tuple[str | None, set[str]]:
    """The first step: (why this template may not run going by its top-level
    keys alone, or None; those keys)."""
    keys: list[str] = []
    documents = 0
    for line in text.splitlines():
        if not line or line[0] in " \t#":
            continue
        if line.startswith("---"):
            documents += 1
            if documents > 1 or keys:
                return UNSURE, set(keys)  # a second document
            continue
        if line.startswith("..."):
            continue
        m = _KEY.match(line)
        if m is None:
            return UNSURE, set(keys)
        keys.append(m.group(1) or m.group(2) or m.group(3))
    found = set(keys)
    if "id" not in found or not HTTP_KEYS & found:
        return NOT_HTTP, found
    if found & OTHER_PROTOCOL_KEYS:
        return MIXED, found
    if found - ALLOWED_KEYS:
        return UNKNOWN, found
    return None, found


def _raw_method(raw: str) -> str:
    """The method of a raw request as it is written, "" when there is none.
    Lines that start with ``@`` are Nuclei's own annotations, not the request."""
    for line in raw.splitlines():
        line = line.strip()
        if line and not line.startswith("@"):
            return line.split(None, 1)[0]
    return ""


def _block_refusal(block: Any, allow_unsafe_methods: bool) -> str | None:
    """Why one request block of a template may not run, or None."""
    if not isinstance(block, dict):
        return UNSURE
    if block.get("fuzzing") is not None:
        return MARKED  # it rewrites the target's own parameters
    payloads = block.get("payloads")
    if payloads is not None:
        if not isinstance(payloads, dict):
            return UNSURE
        # A list is the values themselves; anything else names a file.
        if any(not isinstance(values, list) for values in payloads.values()):
            return HELPER_FILE
    if allow_unsafe_methods:
        return None
    methods: list[str] = []
    raw = block.get("raw")
    if raw is not None:
        if not isinstance(raw, list) or not raw or not all(isinstance(r, str) for r in raw):
            return UNSURE
        if block.get("unsafe") not in (None, False):
            # Written out byte by byte: what follows its first line need not
            # be the rest of one request.
            return UNSAFE_METHOD
        methods += [_raw_method(r) for r in raw]
    if raw is None or "method" in block:
        method = block.get("method")
        if not isinstance(method, str):
            return UNSURE  # none stated: not known to be a GET
        methods.append(method.strip().upper())
    if any(m not in SAFE_METHODS for m in methods):
        return UNSAFE_METHOD
    return None


def _host_of(path: str, own: str) -> str | None:
    """The host a path names where it is a URL of its own; None where it is
    not one, or where the host is not known before the template runs (a
    variable, a payload). ``own`` is the target's host, which ``{{Host}}``
    stands for: ``https://{{Host}}.s3.amazonaws.com`` names another host."""
    m = _URL_START.match(path)
    if m is None:
        return None
    authority = _TARGET_HOST.sub(own, m.group(1)).rsplit("@", 1)[-1]
    if "{{" in authority or "}}" in authority or "§" in authority:
        return None
    if authority.startswith("["):
        host = authority[1:].partition("]")[0]
    else:
        host = authority.partition(":")[0]
    return normalize_host(host) or None


def _names_another_host(doc: dict, own: str) -> bool:
    """Whether a request of this template is written to a host other than the
    target's. (Its request blocks are lists of mappings: ``judge`` has been
    through them.)"""
    for key in HTTP_KEYS & set(doc):
        for block in doc[key]:
            paths = block.get("path")
            for path in paths if isinstance(paths, list) else ():
                if isinstance(path, str) and _host_of(path, own) not in (None, own):
                    return True
    return False


def _severity(info: Any) -> str:
    value = info.get("severity") if isinstance(info, dict) else None
    name = str(value or "").strip().lower()
    return name if name in SEVERITIES else "unknown"


def _loadable(template: str, info: Any) -> bool:
    """Whether Nuclei will load a template with this id and ``info``. One it
    will not load is left out here and said: handed over, it would silently
    not run, and the run would look as if it had loaded less than it was given.
    (Checked against Nuclei 3.11.1: each of these keeps a template from
    loading; a severity may be left out altogether.)"""
    if not _NUCLEI_ID.fullmatch(template) or not isinstance(info, dict):
        return False
    name, author, severity = info.get("name"), info.get("author"), info.get("severity")
    authors = author if isinstance(author, list) else [author]
    if not isinstance(name, str) or not name.strip():
        return False
    if not authors or not all(isinstance(a, str) and a.strip() for a in authors):
        return False
    return severity is None or (
        isinstance(severity, str) and severity.strip().lower() in (*SEVERITIES, "unknown")
    )


def _tags(info: Any) -> set[str]:
    value = info.get("tags") if isinstance(info, dict) else None
    items = value if isinstance(value, list) else str(value or "").split(",")
    return {str(item).strip().lower() for item in items}


def judge(
    text: str,
    *,
    allow_unsafe_methods: bool = False,
    severities: frozenset[str] | None = None,
    ports: frozenset[int] | None = None,
    host: str | None = None,
) -> tuple[str | None, str]:
    """(why this template may not run — None when it may —, its id or "").

    ``allow_unsafe_methods`` is the scan's destructive authorization: with it
    a template may state any method. ``severities`` are the ones the scan
    reports (None = all of them); a template of another is left out.
    ``ports`` are the ports of the target's host in scope (None = not
    checked); a template that names another one is left out. ``host`` is the
    target's host, the one host in scope (None = not checked); a template
    that would otherwise run and writes a request to another is left out."""
    why, keys = _top_level(text)
    if why is not None:
        return why, template_id(text)
    if len(text) > MAX_TEMPLATE_BYTES:
        return UNSURE, template_id(text)
    try:
        doc = yaml.load(text, Loader=_Loader)  # noqa: S506  (a SafeLoader)
    except Exception:  # whatever it is, the template was not read with certainty
        return UNSURE, template_id(text)
    # The parser must have seen the top level the line scan saw, and an id.
    if not isinstance(doc, dict) or set(doc) != keys:
        return UNSURE, template_id(text)
    if not isinstance(doc.get("id"), str) or not doc["id"].strip():
        return UNSURE, template_id(text)
    found = doc["id"].strip()
    info = doc.get("info")
    if not _loadable(found, info):
        return NOT_LOADABLE, found
    if severities is not None and _severity(info) not in severities:
        return BELOW_FLOOR, found
    if ports is not None and any(int(p) not in ports for p in _OWN_PORT.findall(text)):
        return OTHER_PORT, found
    if doc.get("self-contained") not in (None, False):
        return SELF_CONTAINED, found
    if _tags(info) & set(EXCLUDED_TAGS):
        return MARKED, found
    if _FILE_HELPER.search(text):
        return HELPER_FILE, found
    for key in sorted(HTTP_KEYS & set(doc)):
        blocks = doc[key]
        if not isinstance(blocks, list):
            return UNSURE, found
        for block in blocks:
            why = _block_refusal(block, allow_unsafe_methods)
            if why is not None:
                return why, found
    own = normalize_host(host or "")
    if own and _names_another_host(doc, own):
        return OTHER_HOST, found
    return None, found


def refusal(text: str, *, allow_unsafe_methods: bool = False) -> str | None:
    """Why this template may not run, or None when it may."""
    return judge(text, allow_unsafe_methods=allow_unsafe_methods)[0]


def template_id(text: str) -> str:
    """The id a template gives itself, or "" when none can be read."""
    m = _ID.search(text)
    return m.group(1) if m else ""


def _read(path: str) -> bytes | None:
    """A template file's bytes, or None when it is not a plain file of a
    template's size. A link is not followed: it could lead anywhere."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            return None
        data = fh.read(MAX_TEMPLATE_BYTES + 1)
    return data if len(data) <= MAX_TEMPLATE_BYTES else None


def screen(
    templates_dir: str,
    *,
    allow_unsafe_methods: bool = False,
    severities: frozenset[str] | None = None,
    copy_to: str | None = None,
    ports: frozenset[int] | None = None,
    host: str | None = None,
) -> Screened:
    """Walk a template directory and sort its templates.

    With ``copy_to`` (an empty directory) each template that may run is
    written there as it was read, under a generated name: that directory is
    then what Nuclei is given, not the library."""
    out = Screened()
    taken: set[str] = set()  # the ids of the templates that may run
    for root, dirs, files in os.walk(templates_dir):
        dirs.sort()
        for name in sorted(files):
            if not name.endswith(TEMPLATE_SUFFIXES):
                continue
            path = os.path.join(root, name)
            found = ""
            data: bytes | None = None
            why: str | None = UNSURE
            try:
                data = _read(path)
                if data is not None:
                    why, found = judge(
                        data.decode("utf-8"),
                        allow_unsafe_methods=allow_unsafe_methods,
                        severities=severities,
                        ports=ports,
                        host=host,
                    )
            except (OSError, UnicodeDecodeError):
                why = UNSURE
            if why is None and found in taken:
                # Nuclei loads one template for an id and does not say which.
                # The first in the library's order is the one handed over;
                # the id itself runs, so it is not among those held back.
                why, found = DUPLICATE, ""
            if why is not None or data is None:
                why = why or UNSURE
                out.refused[why] = out.refused.get(why, 0) + 1
                if why not in _NOT_ASKED_FOR and found:
                    out.held_ids.add(found)
                continue
            if copy_to is not None:
                copy = f"t{len(out.allowed) + 1:06d}.yaml"
                with open(os.path.join(copy_to, copy), "xb") as fh:
                    fh.write(data)
                out.copies[copy] = path
            out.allowed.append(path)
            out.allowed_ids.append(found)
            taken.add(found)
    return out
