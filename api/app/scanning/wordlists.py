"""Editable probe wordlists.

The directory, sensitive-file, API-documentation, redirect-parameter,
reflection-parameter, parameter-name and error-signature lists a scan uses are
built-in defaults
that an operator can extend (add their own entries) or trim (disable a noisy
default) without a code change. ``load`` merges the admin-managed
``ScanWordlistEntry`` rows on top of the defaults; everything here stays
non-destructive — these are URL paths and parameter names to GET, not payloads.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from app.enums import Severity

# Categories an operator can edit. Kept in sync with ScanWordlistEntry.category.
DIR = "dir"
SENSITIVE_FILE = "sensitive_file"
REDIRECT_PARAM = "redirect_param"
REFLECTION_PARAM = "reflection_param"
ERROR_SIGNATURE = "error_signature"
API_DOC = "api_doc"
PARAM_NAME = "param_name"
CATEGORIES = (
    DIR,
    SENSITIVE_FILE,
    API_DOC,
    REDIRECT_PARAM,
    REFLECTION_PARAM,
    PARAM_NAME,
    ERROR_SIGNATURE,
)
# Categories whose entries are URL paths, and those that may carry a body signature.
_PATH_CATEGORIES = (DIR, SENSITIVE_FILE, API_DOC)
_SIGNATURE_CATEGORIES = (SENSITIVE_FILE, API_DOC)

# Directories whose auto-index we probe for (CWE-548).
DEFAULT_DIRS: tuple[str, ...] = (
    "/",
    "/images/",
    "/static/",
    "/assets/",
    "/uploads/",
    "/files/",
    "/backup/",
    "/backups/",
    "/admin/",
    "/.git/",
    "/.svn/",
    "/config/",
    "/conf/",
    "/tmp/",  # noqa: S108 — a URL path to probe, not a filesystem temp dir
    "/old/",
    "/api/",
    "/download/",
    "/downloads/",
    "/logs/",
    "/log/",
    "/data/",
    "/db/",
    "/private/",
    "/vendor/",
    "/storage/",
    "/.well-known/",
)

# Static paths that should never be publicly served. Each entry is
# (path, signature | None): with a signature we require it in the body; with None
# the body must look like such a file (a KEY=value line for .env, user:hash for
# .htpasswd, JSON for a .json …; anything that is not HTML for a name the check
# knows nothing about). Either way the answer must differ from what the server
# gives for a made-up name of the same shape.
DEFAULT_SENSITIVE_FILES: tuple[tuple[str, str | None], ...] = (
    ("/.env", None),
    ("/.env.local", None),
    ("/.env.production", None),
    ("/.git/HEAD", "ref: refs/"),
    ("/.git/config", "[core]"),
    ("/.git/logs/HEAD", None),
    ("/.htaccess", "RewriteEngine"),
    ("/.htpasswd", None),
    ("/.aws/credentials", "aws_access_key_id"),
    ("/.ssh/id_rsa", "PRIVATE KEY"),
    ("/.npmrc", None),
    ("/server-status", "Apache Server Status"),
    # The metrics a monitoring system scrapes (Prometheus's text format):
    # request counts by route, versions, queue and memory figures.
    ("/metrics", "# TYPE "),
    ("/config.php.bak", "<?php"),
    ("/wp-config.php.bak", "<?php"),
    ("/.DS_Store", None),
    ("/backup.sql", "INSERT INTO"),
    ("/database.sql", "INSERT INTO"),
    ("/dump.sql", "INSERT INTO"),
    ("/phpinfo.php", "phpinfo()"),
    ("/.vscode/settings.json", None),
    ("/docker-compose.yml", "services:"),
    ("/WEB-INF/web.xml", "<web-app"),
    ("/credentials.json", None),
    ("/secrets.yml", None),
    ("/database.yml", None),
)

# How serious it is that one of them is served, where that is less than High:
# a file that tells of the site's layout or configuration, not one that holds
# credentials or source. (By path, lower-cased; anything not listed is High,
# an operator's own entries included.)
SENSITIVE_FILE_SEVERITY: dict[str, Severity] = {
    "/.ds_store": Severity.LOW,  # the names of the files in one directory
    "/.vscode/settings.json": Severity.LOW,  # an editor's preferences
    "/.htaccess": Severity.MEDIUM,  # rewrite rules and access rules
    "/server-status": Severity.MEDIUM,  # the requests being served
    "/metrics": Severity.MEDIUM,  # what the application counts about itself
    "/phpinfo.php": Severity.MEDIUM,  # the runtime's configuration
    "/web-inf/web.xml": Severity.MEDIUM,  # the application's servlet map
}

# Where API descriptions and their interactive consoles are commonly served.
# Each entry is (path, signature | None): with a signature the body must contain
# it; with None it must contain one of API_DOC_MARKERS. Either way a page the
# server returns for every path (a catch-all) is not reported.
DEFAULT_API_DOCS: tuple[tuple[str, str | None], ...] = (
    ("/swagger.json", '"paths"'),
    ("/openapi.json", '"paths"'),
    ("/v2/api-docs", '"paths"'),
    ("/v3/api-docs", '"paths"'),
    ("/api-docs", None),
    ("/api/swagger.json", '"paths"'),
    ("/api/openapi.json", '"paths"'),
    ("/swagger/v1/swagger.json", '"paths"'),
    ("/openapi.yaml", "paths:"),
    ("/swagger.yaml", "paths:"),
    ("/swagger-ui/", "swagger-ui"),
    ("/swagger-ui.html", "swagger-ui"),
    ("/swagger/index.html", "swagger-ui"),
    ("/api/docs", None),
    ("/docs", "swagger-ui"),
    ("/redoc", "redoc"),
)
# What an API description or its console contains, for entries without their
# own signature.
API_DOC_MARKERS: tuple[str, ...] = (
    '"openapi"',
    '"swagger"',
    "openapi:",
    "swagger:",
    "swagger-ui",
    "SwaggerUIBundle",
    "redoc",
)

# Parameter names commonly used to carry a redirect destination (CWE-601).
DEFAULT_REDIRECT_PARAMS: tuple[str, ...] = (
    "next",
    "url",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "return",
    "return_to",
    "returnurl",
    "dest",
    "destination",
    "continue",
    "goto",
    "target",
    "forward",
    "callback",
    "out",
)

# Parameter names probed for unescaped reflection (CWE-79, flag only).
DEFAULT_REFLECTION_PARAMS: tuple[str, ...] = (
    "q",
    "search",
    "name",
    "id",
    "query",
    "s",
    "keyword",
    "message",
    "email",
    "comment",
    "title",
    "text",
    "description",
    "lang",
    "page",
    "ref",
    "term",
    "filter",
)

_PARAM_OK = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.[]")


def _names_file(filename: str) -> tuple[str, ...]:
    """The names a data file beside this module lists, one a line, in its
    order and once each; a line that starts with ``#`` is a comment."""
    path = os.path.join(os.path.dirname(__file__), filename)
    names: list[str] = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                name = line.strip()
                if (
                    name
                    and not name.startswith("#")
                    and len(name) <= 100
                    and set(name) <= _PARAM_OK
                ):
                    names.append(name)
    except OSError:
        return ()
    return tuple(dict.fromkeys(names))


# Parameter names a page may read though nothing on it says so: a Thorough
# scan's content discovery asks the pages that take parameters about them,
# many names a request, each with a marker of its own
# (app/scanning/content_discovery.py). A name a page is seen to read becomes
# a parameter the checks probe there. Shipped as data: a few hundred names.
DEFAULT_PARAM_NAMES: tuple[str, ...] = _names_file("param_names.txt")

# Body substrings that mark a verbose error page (CWE-209): stack traces and
# framework/database error output. Matched case-sensitively against the response
# to a request for a path that does not exist, and against the answers to the
# parameter probes. Deliberately specific — a bare server name or the word
# "Warning" appears on ordinary pages too.
DEFAULT_ERROR_SIGNATURES: tuple[str, ...] = (
    "Traceback (most recent call last)",
    "Exception in thread",
    "java.lang.",
    "org.springframework",
    "System.Web",
    "ASP.NET Version:",
    ".php on line",
    "<b>Warning</b>:",
    "PHP Warning:",
    "Fatal error:",
    "Notice: Undefined",
    "ORA-0",
    "SQLSTATE[",
    "SQL syntax",
    "You have an error in your SQL",
    "psycopg2.",
    "MongoError",
    "StackTrace",
    "NullPointerException",
    "undefined method",
    "Uncaught Error",
    "Whitelabel Error Page",
    "DEBUG = True",
    # Node and what runs on it: a stack printed into the answer, a database
    # driver's error passed on as it came.
    "SQLITE_ERROR",
    "SequelizeDatabaseError",
    "at Layer.handle [as handle_request]",
    "node:internal/",
    "node_modules/express/lib/router",
    "UnhandledPromiseRejection",
    # Go, Ruby on Rails, Django, Laravel, PostgreSQL and SQL Server drivers.
    "goroutine 1 [running]",
    "panic: runtime error",
    "ActionController::",
    "ActiveRecord::",
    "Request Method:</th>",
    "Illuminate\\Foundation",
    "PG::SyntaxError",
    "Unclosed quotation mark after the character string",
    "Microsoft OLE DB Provider",
)


@dataclass(frozen=True)
class Wordlists:
    """A resolved set of probe lists for one scan."""

    dirs: tuple[str, ...] = DEFAULT_DIRS
    sensitive_files: tuple[tuple[str, str | None], ...] = DEFAULT_SENSITIVE_FILES
    api_docs: tuple[tuple[str, str | None], ...] = DEFAULT_API_DOCS
    redirect_params: tuple[str, ...] = DEFAULT_REDIRECT_PARAMS
    reflection_params: tuple[str, ...] = DEFAULT_REFLECTION_PARAMS
    error_signatures: tuple[str, ...] = DEFAULT_ERROR_SIGNATURES
    param_names: tuple[str, ...] = DEFAULT_PARAM_NAMES


DEFAULTS = Wordlists()

LABELS: dict[str, str] = {
    DIR: "Directories",
    SENSITIVE_FILE: "Sensitive files",
    API_DOC: "API documentation paths",
    REDIRECT_PARAM: "Redirect parameters",
    REFLECTION_PARAM: "Reflection parameters",
    PARAM_NAME: "Parameter names to discover",
    ERROR_SIGNATURE: "Error signatures",
}

# One line per category for the configuration page: what the list drives.
HINTS: dict[str, str] = {
    DIR: "Directories probed for an automatic file index (Thorough scans).",
    SENSITIVE_FILE: (
        "Paths that should never be served. With a body signature the response must "
        "contain it; without one it must look like the file it is named for and differ "
        "from what the server gives for a made-up name of the same kind (Thorough scans)."
    ),
    API_DOC: (
        "Paths probed for an exposed API description or console (Swagger / OpenAPI). With "
        "a body signature the response must contain it; without one it must look like an "
        "API description. A page served for every path is not reported (Active scans and up)."
    ),
    REDIRECT_PARAM: "Parameter names tested for an open redirect (Active scans and up).",
    REFLECTION_PARAM: "Parameter names tested for unescaped reflection (Active scans and up).",
    PARAM_NAME: (
        "Parameter names a page may read without saying so. The pages a crawl found to take "
        "parameters are asked about them, many names a request; a name a page writes back "
        "or that changes its answer is then probed like the page's own (Thorough scans "
        "that crawl)."
    ),
    ERROR_SIGNATURE: (
        "Text that marks a stack trace or framework error in the response to a "
        "non-existent path or to a probed parameter (Active scans and up). Case-sensitive."
    ),
}


@dataclass(frozen=True)
class Base:
    """The lists under the operator's layer: the vendor's, from the installed
    ``probe-lists`` package, for each category it carries, and the built-in
    ones for the rest."""

    lists: Wordlists = DEFAULTS
    # The categories that come from the vendor's package.
    vendor: frozenset[str] = frozenset()
    # The release they come from (app/offline/packages.Source); None = built in.
    source: Any = None


BUILT_IN = Base()


def base(db) -> Base:
    """The vendor's probe lists where a ``probe-lists`` release is installed,
    else the built-in ones."""
    from app.offline import packages

    layer = packages.layer(db, packages.PROBE_LISTS)
    if layer is None or not layer.definitions.probes:
        return BUILT_IN
    probes = layer.definitions.probes

    def plain(category: str, built_in: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(v for v, _ in probes[category]) if category in probes else built_in

    def signed(category: str, built_in: tuple) -> tuple:
        return tuple(probes[category]) if category in probes else built_in

    return Base(
        lists=Wordlists(
            dirs=plain(DIR, DEFAULT_DIRS),
            sensitive_files=signed(SENSITIVE_FILE, DEFAULT_SENSITIVE_FILES),
            api_docs=signed(API_DOC, DEFAULT_API_DOCS),
            redirect_params=plain(REDIRECT_PARAM, DEFAULT_REDIRECT_PARAMS),
            reflection_params=plain(REFLECTION_PARAM, DEFAULT_REFLECTION_PARAMS),
            error_signatures=plain(ERROR_SIGNATURE, DEFAULT_ERROR_SIGNATURES),
            param_names=plain(PARAM_NAME, DEFAULT_PARAM_NAMES),
        ),
        vendor=frozenset(probes),
        source=layer.source,
    )


def default_values(category: str, lists: Wordlists = DEFAULTS) -> list[str]:
    """The base entries for a category, as plain strings (for display): the
    built-in ones, or those of ``lists``."""
    return effective_values(lists, category)


def effective_values(wl: Wordlists, category: str) -> list[str]:
    """The resolved entries for a category after merging operator edits."""
    return {
        DIR: list(wl.dirs),
        SENSITIVE_FILE: [p for p, _ in wl.sensitive_files],
        API_DOC: [p for p, _ in wl.api_docs],
        REDIRECT_PARAM: list(wl.redirect_params),
        REFLECTION_PARAM: list(wl.reflection_params),
        PARAM_NAME: list(wl.param_names),
        ERROR_SIGNATURE: list(wl.error_signatures),
    }.get(category, [])


def _merge(defaults: tuple, enabled_add: list, disabled: set, key=lambda x: x) -> tuple:
    """Defaults minus the operator-disabled entries, plus enabled custom ones
    (deduped by key, order preserved: defaults first, then additions)."""
    out: list = [d for d in defaults if key(d) not in disabled]
    seen = {key(d) for d in out}
    for item in enabled_add:
        if key(item) not in seen:
            out.append(item)
            seen.add(key(item))
    return tuple(out)


def load(db, current: Base | None = None) -> Wordlists:
    """Merge enabled ScanWordlistEntry rows over the base lists (the vendor's,
    or the built-in ones). A disabled row whose value matches a base entry
    removes it; an enabled custom row adds to the list. No DB rows => the base,
    unchanged."""
    from sqlalchemy import select

    from app.models import ScanWordlistEntry

    lists = (current or base(db)).lists
    rows = list(db.scalars(select(ScanWordlistEntry)))
    by_cat: dict[str, list[ScanWordlistEntry]] = {c: [] for c in CATEGORIES}
    disabled: dict[str, set[str]] = {c: set() for c in CATEGORIES}
    for r in rows:
        if r.category not in by_cat:
            continue
        if r.enabled:
            by_cat[r.category].append(r)
        else:
            disabled[r.category].add(r.value)

    return Wordlists(
        dirs=_merge(lists.dirs, [r.value for r in by_cat[DIR]], disabled[DIR]),
        sensitive_files=_merge(
            lists.sensitive_files,
            [(r.value, r.signature or None) for r in by_cat[SENSITIVE_FILE]],
            disabled[SENSITIVE_FILE],
            key=lambda x: x[0],
        ),
        api_docs=_merge(
            lists.api_docs,
            [(r.value, r.signature or None) for r in by_cat[API_DOC]],
            disabled[API_DOC],
            key=lambda x: x[0],
        ),
        redirect_params=_merge(
            lists.redirect_params,
            [r.value for r in by_cat[REDIRECT_PARAM]],
            disabled[REDIRECT_PARAM],
        ),
        reflection_params=_merge(
            lists.reflection_params,
            [r.value for r in by_cat[REFLECTION_PARAM]],
            disabled[REFLECTION_PARAM],
        ),
        error_signatures=_merge(
            lists.error_signatures,
            [r.value for r in by_cat[ERROR_SIGNATURE]],
            disabled[ERROR_SIGNATURE],
        ),
        param_names=_merge(
            lists.param_names,
            [r.value for r in by_cat[PARAM_NAME]],
            disabled[PARAM_NAME],
        ),
    )


# ── Validation ───────────────────────────────────────────────────────────────

MAX_VALUE = 2048  # ScanWordlistEntry.value column width
MAX_SIGNATURE = 256  # ScanWordlistEntry.signature column width


def clean_value(category: str, value: str) -> str:
    """Normalise and validate one entry; raises ``ValueError`` with the reason.

    Paths are origin-relative (a full URL would point the probe off the target's
    path space), parameters are plain names, and nothing may carry control
    characters — these values end up in request lines."""
    if category not in CATEGORIES:
        raise ValueError("Unknown wordlist category")
    # A signature is matched verbatim, so its inner spacing is kept.
    v = value.strip()
    if not v:
        raise ValueError("Value must not be empty")
    if len(v) > MAX_VALUE:
        raise ValueError(f"Value is longer than {MAX_VALUE} characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError("Value must not contain control characters")
    if category in _PATH_CATEGORIES:
        if not v.startswith("/") or v.startswith("//"):
            raise ValueError("Paths must start with a single '/' (e.g. /backup/)")
        if any(c in v for c in " ?#\\"):
            raise ValueError("Paths must not contain spaces, '?', '#' or backslashes")
        if category == DIR and not v.endswith("/"):
            v += "/"
    elif category in (REDIRECT_PARAM, REFLECTION_PARAM, PARAM_NAME):
        if len(v) > 100 or not set(v) <= _PARAM_OK:
            raise ValueError(
                "Parameter names may use letters, digits and _ - . [ ] (max 100 characters)"
            )
    return v


def clean_signature(category: str, signature: str | None) -> str | None:
    """A body signature for a sensitive file or an API-documentation path, or
    None. Other categories have none."""
    if category not in _SIGNATURE_CATEGORIES or signature is None:
        return None
    sig = signature.strip()
    if not sig:
        return None
    if len(sig) > MAX_SIGNATURE:
        raise ValueError(f"Signature is longer than {MAX_SIGNATURE} characters")
    return sig
