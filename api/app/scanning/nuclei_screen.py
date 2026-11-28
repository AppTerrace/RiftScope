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
scan carries the destructive authorization. So is one its author marked
``intrusive``: it does more than look (it writes a file, makes an account,
runs a command), and that is what the destructive authorization is for.
One that is not about the target at all (``self-contained``), one marked dos
or fuzz, and one that reads a payload or helper file, which is not handed
over with it, is held back on every scan.

What Nuclei is told to do is read here as Nuclei reads it, not more
generously. A raw request is cut into lines at line feeds only, as Nuclei
cuts it: a carriage return or another character that only some readers take
for a line break could show this screen one request and Nuclei another, so a
raw request with one is held back. A request block may carry only the keys
listed here (``BLOCK_KEYS``); ``pipeline`` is not among them, because Nuclei
sends pipelined requests on connections it opens itself, past the scope proxy,
and neither is a template that asks for a DNS lookup of its own (``resolve``)
or pulls in another file (``!include``). A header that asks the server to
treat a GET as another method is a state-changing request like any other.

A path the target's settings exclude is not asked for by an engine either.
Over HTTPS the scope proxy cannot see paths, so a template whose request is
written to an excluded path is held back here.

A template that writes a port after the target's host (``{{Host}}:43800``) is
about a service on that port. Where the port is not one the scan may reach,
the scope proxy would refuse the request, so the template is left out — as
one the scan did not ask for, like a template below its severity: no request,
no refusal, and nothing held against the run. The same goes for one written to
another host. Both are read from where a request is sent (its path, and for
the port a raw request's ``Host`` header), not from a comment
or from a value sent to the target (``?next=http://{{Host}}:1337/``), and both
are the last reasons looked for: a template held back for what it does is
said to be held back, whatever port it names.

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
#
# ``intrusive`` is the one a scan can be authorized for: with the two-key
# destructive authorization such a template runs, as a state-changing method
# does. ``dos`` and ``fuzz`` run on no scan: a target is not made to fall
# over, and fuzzing rewrites the target's own parameters with payloads that
# are not in the template to be read here.
INTRUSIVE_TAG = "intrusive"
NEVER_TAGS = ("dos", "fuzz")
EXCLUDED_TAGS = (INTRUSIVE_TAG, *NEVER_TAGS)


def excluded_tags(allow_intrusive: bool = False) -> tuple[str, ...]:
    """The tags a scan leaves out — what Nuclei is told with ``-etags`` and
    what :func:`judge` holds back. ``allow_intrusive`` is the scan's
    destructive authorization."""
    return NEVER_TAGS if allow_intrusive else EXCLUDED_TAGS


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
MARKED = "are marked dos or fuzz"
INTRUSIVE = "are marked intrusive (this scan is not authorized for those)"
NOT_LOADABLE = (
    "lack what Nuclei requires of a template (a name, an author, a severity it knows, a plain id)"
)
DUPLICATE = "have the id of another template that runs (Nuclei runs one template for an id)"
BELOW_FLOOR = "are below the severity this scan reports"
OFF_PROXY = "would reach the network past the scope proxy (pipelined requests, a DNS lookup)"
EXCLUDED_PATH = "request a path this target excludes"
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
# A request written from the target's own address: ``{{BaseURL}}…``.
_OWN_URL = re.compile(r"\{\{\s*(BaseURL|RootURL)\s*\}\}")
# A path that is a URL of its own, up to the end of its authority:
# ``https://host``, ``{{Scheme}}://host``, and ``//host``, which Nuclei asks
# for over HTTPS. A path that starts with ``{{BaseURL}}`` or ``{{RootURL}}``
# is the target's and is not matched; neither is a URL further into a path
# (``{{BaseURL}}/?next=https://…``), which is a value sent to the target.
_URL_START = re.compile(r"(?:https?:|\{\{\s*Scheme\s*\}\}:)?//([^/?#]*)", re.IGNORECASE)
# The target's host, as a template writes it into such a URL. ``{{Hostname}}``
# is the host with the target's own port, where it has one.
_TARGET_HOST = re.compile(r"\{\{\s*(?:Host|Hostname|FQDN)\s*\}\}")
# The target's own port, written as a variable.
_TARGET_PORT = re.compile(r"\{\{\s*Port\s*\}\}")
# A character that ends a line for some readers and not for Nuclei, which
# reads a raw request up to each line feed: a carriage return that is not
# part of CRLF, and the other breaks ``str.splitlines`` knows.
_STRAY_BREAK = re.compile("\r(?!\n)|[\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")
# The ``Host`` header of a raw request.
_HOST_HEADER = re.compile(r"^Host:[ \t]*(\S+)", re.IGNORECASE | re.MULTILINE)
# Names a Host header may carry that are the machine itself.
_ITSELF = frozenset({"localhost", "127.0.0.1", "::1"})
# Headers many frameworks take for the request's real method.
METHOD_OVERRIDE_HEADERS = frozenset(
    {"x-http-method-override", "x-http-method", "x-method-override"}
)
_OVERRIDE_LINE = re.compile(
    r"^[ \t]*(?:" + "|".join(sorted(METHOD_OVERRIDE_HEADERS)) + r")[ \t]*:[ \t]*(\S*)",
    re.IGNORECASE | re.MULTILINE,
)
# A DNS lookup the Nuclei process would make itself, wherever it is written.
_RESOLVE = re.compile(r"(?<![\w.])resolve\s*\(")
# Nuclei's preprocessor splices another file in where a comment asks for it.
_INCLUDE = re.compile(r"#\s*!include\b", re.IGNORECASE)
# The keys of a request block this screen has an answer for. One it does not
# know may be an option of a later Nuclei that changes what is sent or how.
BLOCK_KEYS = frozenset(
    {
        "id",
        "name",
        "path",
        "raw",
        "method",
        "body",
        "headers",
        "attack",
        "payloads",
        "threads",
        "matchers",
        "matchers-condition",
        "extractors",
        "global-matchers",
        "redirects",
        "host-redirects",
        "max-redirects",
        "max-size",
        "read-all",
        "cookie-reuse",
        "disable-cookie",
        "req-condition",
        "stop-at-first-match",
        "skip-variables-check",
        "iterate-all",
        "disable-path-automerge",
        "digest-username",
        "digest-password",
        "race",
        "race_count",
        "pre-condition",
        # Read below: each is refused unless it is off.
        "unsafe",
        "fuzzing",
        "analyzer",
        "self-contained",
        "pipeline",
        "pipeline-concurrent-connections",
        "pipeline-requests-per-connection",
    }
)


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


def _raw_lines(raw: str) -> list[str]:
    """A raw request's lines as Nuclei cuts them: at line feeds, and nowhere
    else."""
    return [line.rstrip("\r") for line in raw.split("\n")]


def _request_line(raw: str) -> list[str]:
    """The words of a raw request's first line, [] when it has none. Lines
    that start with ``@`` are Nuclei's own annotations, not the request."""
    for line in _raw_lines(raw):
        if line.startswith("@") or not line.strip():
            continue
        return line.split()
    return []


def _raw_method(raw: str) -> str:
    """The method of a raw request as it is written, "" when there is none."""
    return (_request_line(raw) or [""])[0]


def _off(value: Any) -> bool:
    return value is None or value is False


def _block_refusal(block: Any, allow_unsafe_methods: bool) -> str | None:
    """Why one request block of a template may not run, or None."""
    if not isinstance(block, dict):
        return UNSURE
    if not all(isinstance(key, str) for key in block):
        return UNSURE
    if set(block) - BLOCK_KEYS:
        return UNKNOWN
    if not _off(block.get("pipeline")):
        # Nuclei sends these on connections it opens itself, not through the
        # proxy it was given: no scope, no window, no kill switch.
        return OFF_PROXY
    if not _off(block.get("self-contained")):
        return SELF_CONTAINED
    if block.get("fuzzing") is not None or block.get("analyzer") is not None:
        return MARKED  # it rewrites the target's own parameters
    payloads = block.get("payloads")
    if payloads is not None:
        if not isinstance(payloads, dict):
            return UNSURE
        # A list is the values themselves; anything else names a file.
        if any(not isinstance(values, list) for values in payloads.values()):
            return HELPER_FILE
    raw = block.get("raw")
    if raw is not None:
        if not isinstance(raw, list) or not raw or not all(isinstance(r, str) for r in raw):
            return UNSURE
        if any(_STRAY_BREAK.search(r) for r in raw):
            # Where this request's lines end depends on who reads it.
            return UNSURE
    headers = block.get("headers")
    if headers is not None and not isinstance(headers, dict):
        return UNSURE
    if allow_unsafe_methods:
        return None
    methods: list[str] = []
    if raw is not None:
        if not _off(block.get("unsafe")):
            # Written out byte by byte: what follows its first line need not
            # be the rest of one request.
            return UNSAFE_METHOD
        methods += [_raw_method(r) for r in raw]
        if any(v.upper() not in SAFE_METHODS for r in raw for v in _OVERRIDE_LINE.findall(r)):
            return UNSAFE_METHOD
    if raw is None or "method" in block:
        method = block.get("method")
        if not isinstance(method, str):
            return UNSURE  # none stated: not known to be a GET
        methods.append(method.strip().upper())
    if any(m not in SAFE_METHODS for m in methods):
        return UNSAFE_METHOD
    for name, value in (headers or {}).items():
        if (
            str(name).strip().lower() in METHOD_OVERRIDE_HEADERS
            and str(value).strip().upper() not in SAFE_METHODS
        ):
            return UNSAFE_METHOD  # the server is asked to take this GET for a DELETE
    return None


def _authority(path: str, own_has_path: bool) -> str | None:
    """The authority a path names where it is not simply the target's own
    address; None where it is. Each form is what Nuclei 3.11.1 was seen to do
    with it, behind a proxy that logs what it is asked:

    - ``https://host…``, ``{{Scheme}}://host…``, ``//host…``: that host;
    - ``{{Host}}:8443/…``: that port of the target's host, over HTTPS;
    - ``{{BaseURL}}:8443/…``, ``{{RootURL}}:8443/…``: that port;
    - ``{{RootURL}}@other.example/…``: the other host, the target's address
      having become the user name — and so with ``{{BaseURL}}`` when the
      target's address has no path of its own for the rest to continue."""
    path = path.strip()
    m = _OWN_URL.match(path)
    if m is not None:
        rest = re.split(r"[/?#]", path[m.end() :], maxsplit=1)[0]
        if re.fullmatch(r":\d+", rest):
            return "{{Host}}" + rest
        if "@" in rest and not (m.group(1) == "BaseURL" and own_has_path):
            return rest.rsplit("@", 1)[-1]
        return None
    if _TARGET_HOST.match(path):
        return re.split(r"[/?#]", path, maxsplit=1)[0]
    m = _URL_START.match(path)
    return m.group(1) if m is not None else None


def _host_and_port(authority: str, own: str) -> tuple[str | None, int | None]:
    """(the host, the port) an authority names; None for what it does not
    name or what is not known before the template runs (a variable, a
    payload). ``own`` is the target's host, which ``{{Host}}`` stands for:
    ``https://{{Host}}.s3.amazonaws.com`` names another host."""
    literal = f"[{own}]" if ":" in own else own  # an IPv6 address, as a URL writes it
    authority = _TARGET_HOST.sub(literal, authority).rsplit("@", 1)[-1]
    if authority.startswith("["):
        host, _, rest = authority[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    else:
        host, _, port = authority.partition(":")
    # ``{{Hostname}}:22``: the target's own port, then another one.
    port = port.rsplit(":", 1)[-1]
    unknown = ("{{", "}}", "§")
    named_host = None if any(u in host for u in unknown) else normalize_host(host) or None
    named_port = int(port) if port.isascii() and port.isdigit() and len(port) <= 5 else None
    return named_host, named_port


def _blocks(doc: dict) -> list[dict]:
    """A template's request blocks. They are lists of mappings: ``judge`` has
    been through them."""
    return [block for key in sorted(HTTP_KEYS & set(doc)) for block in doc[key]]


def _paths(doc: dict) -> list[str]:
    out: list[str] = []
    for block in _blocks(doc):
        paths = block.get("path")
        out += [p for p in (paths if isinstance(paths, list) else ()) if isinstance(p, str)]
    return out


def _names(doc: dict, own: str, own_has_path: bool) -> tuple[set[str], set[int]]:
    """(the hosts other than the target's, the ports) a template's requests
    are written to: by a path that is an address of its own, and by the
    ``Host`` header of a raw request, which names the service the template
    is about — and, where it is not the target's, another site of the same
    address. The first line of a raw request names neither:
    whatever address is written there, Nuclei asks the target for its path
    (3.11.1, as above), and ``@Host`` changes nothing behind a proxy."""
    hosts: set[str] = set()
    ports: set[int] = set()
    for path in _paths(doc):
        authority = _authority(path, own_has_path)
        if authority is None:
            continue
        host, port = _host_and_port(authority, own)
        if host is not None and own and host != own:
            hosts.add(host)
        if port is not None:
            ports.add(port)
    for block in _blocks(doc):
        for raw in block.get("raw") or ():
            for authority in _HOST_HEADER.findall(raw):
                host, port = _host_and_port(authority, own)
                # Over HTTPS the scope proxy sees the name a connection is
                # opened for and nothing inside it: a request sent down the
                # target's connection under another name is asked of whatever
                # other site the target's address serves. A template that
                # writes another host into ``Host`` is held back for it.
                # ("localhost" is the target's own machine under its other
                # name — the usual way to ask a server for what it keeps for
                # itself — and no other site's.)
                if host is not None and own and host != own and host not in _ITSELF:
                    hosts.add(host)
                if port is not None:
                    ports.add(port)
    return hosts, ports


def _excluded(doc: dict, base_path: str, excluded_paths: tuple[str, ...]) -> bool:
    """Whether a request of this template is written to a path the target's
    settings exclude. A path is read from the target's root and from the
    target's own path, since Nuclei joins a request to either; what a
    variable stands for is not known here, and what precedes it is compared
    as it is written."""
    if not excluded_paths:
        return False
    from app.scanning.transport import path_is_excluded  # it pulls in the HTTP stack

    base = "/" + base_path.strip("/") if base_path.strip("/") else ""

    def excluded(*paths: str) -> bool:
        return any(path_is_excluded(f"http://target{p or '/'}", excluded_paths) for p in paths)

    for target in _paths(doc):
        target = target.strip()
        own_url, other_url = _OWN_URL.match(target), _URL_START.match(target)
        if own_url is not None:
            rest = target[own_url.end() :]
            if rest and not rest.startswith(("/", "?", "#")):
                continue  # an authority of its own: the host check's
            if excluded((base if own_url.group(1) == "BaseURL" else "") + rest):
                return True
        elif other_url is not None:
            if excluded("/" + target[other_url.end() :].lstrip("/")):
                return True
        else:
            path = target if target.startswith("/") else "/" + target
            if excluded(path, base + path):
                return True
    for block in _blocks(doc):
        for raw in block.get("raw") or ():
            words = _request_line(raw)
            if len(words) < 2:
                continue
            # Whatever address the line carries, its path is what is asked for.
            m = re.match(r"https?://[^/?#]*", words[1], re.IGNORECASE)
            path = words[1][m.end() :] if m else words[1]
            path = path if path.startswith("/") else "/" + path
            if excluded(path, base + path):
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
    base_path: str = "",
    excluded_paths: tuple[str, ...] = (),
) -> tuple[str | None, str]:
    """(why this template may not run — None when it may —, its id or "").

    ``allow_unsafe_methods`` is the scan's destructive authorization: with it
    a template may state any method, and one marked intrusive runs.
    ``severities`` are the ones the scan
    reports (None = all of them); a template of another is left out.
    ``ports`` are the ports of the target's host in scope (None = not
    checked); a template that names another one is left out. ``host`` is the
    target's host, the one host in scope (None = not checked); a template
    that would otherwise run and writes a request to another is left out.
    ``base_path`` is the path of the target's own address and
    ``excluded_paths`` the prefixes its settings exclude: a template written
    to one of them is held back."""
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
    if _INCLUDE.search(text):
        return UNSURE, found  # what Nuclei reads is this file and another
    if doc.get("self-contained") not in (None, False):
        return SELF_CONTAINED, found
    tags = _tags(info)
    if tags & set(NEVER_TAGS):
        return MARKED, found
    if INTRUSIVE_TAG in tags and not allow_unsafe_methods:
        return INTRUSIVE, found
    if _FILE_HELPER.search(text):
        return HELPER_FILE, found
    if _RESOLVE.search(text):
        return OFF_PROXY, found
    for key in sorted(HTTP_KEYS & set(doc)):
        blocks = doc[key]
        if not isinstance(blocks, list):
            return UNSURE, found
        for block in blocks:
            why = _block_refusal(block, allow_unsafe_methods)
            if why is not None:
                return why, found
    if _excluded(doc, base_path, excluded_paths):
        return EXCLUDED_PATH, found
    # Last, where it is sent. A template held back for what it does has been
    # said by now; one that only looks elsewhere is not news.
    own = normalize_host(host or "")
    hosts, named_ports = _names(doc, own, bool(base_path.strip("/")))
    if ports is not None and named_ports - ports:
        return OTHER_PORT, found
    if own and hosts:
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
    base_path: str = "",
    excluded_paths: tuple[str, ...] = (),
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
                        base_path=base_path,
                        excluded_paths=excluded_paths,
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


def find(templates_dir: str, wanted: str, **options: Any) -> tuple[bytes | None, str]:
    """The one template with the id ``wanted``, as a run would be handed it.

    Returns (its bytes, "") for the first file in the library's order that has
    the id and may run — the one :func:`screen` hands over — or (None, why):
    the reason the screen holds it back, or "" when no file in the library has
    the id at all. ``options`` are :func:`judge`'s."""
    needle = wanted.encode("utf-8", "replace")
    why_not = ""
    if not wanted:
        return None, ""
    for root, dirs, files in os.walk(templates_dir):
        dirs.sort()
        for name in sorted(files):
            if not name.endswith(TEMPLATE_SUFFIXES):
                continue
            try:
                data = _read(os.path.join(root, name))
                if data is None or needle not in data:
                    continue
                text = data.decode("utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            if template_id(text) != wanted:
                continue
            why, _found = judge(text, **options)
            if why is None:
                return data, ""
            why_not = why_not or why
    return None, why_not
