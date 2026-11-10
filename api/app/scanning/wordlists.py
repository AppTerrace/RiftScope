"""Editable probe wordlists.

The directory, sensitive-file, redirect-parameter, reflection-parameter and
error-signature lists a scan uses are built-in defaults that an operator can extend (add their own
entries) or trim (disable a noisy default) without a code change. ``load`` merges
the admin-managed ``ScanWordlistEntry`` rows on top of the defaults; everything
here stays non-destructive — these are URL paths and parameter names to GET, not
payloads.
"""

from __future__ import annotations

from dataclasses import dataclass

# Categories an operator can edit. Kept in sync with ScanWordlistEntry.category.
DIR = "dir"
SENSITIVE_FILE = "sensitive_file"
REDIRECT_PARAM = "redirect_param"
REFLECTION_PARAM = "reflection_param"
ERROR_SIGNATURE = "error_signature"
CATEGORIES = (DIR, SENSITIVE_FILE, REDIRECT_PARAM, REFLECTION_PARAM, ERROR_SIGNATURE)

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
# we accept any non-HTML 200, so an app's catch-all HTML page doesn't false-positive.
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

# Body substrings that mark a verbose error page (CWE-209): stack traces and
# framework/database error output. Matched case-sensitively against the response
# to a request for a path that does not exist. Deliberately specific — a bare
# server name or the word "Warning" appears on ordinary pages too.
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
)


@dataclass(frozen=True)
class Wordlists:
    """A resolved set of probe lists for one scan."""

    dirs: tuple[str, ...] = DEFAULT_DIRS
    sensitive_files: tuple[tuple[str, str | None], ...] = DEFAULT_SENSITIVE_FILES
    redirect_params: tuple[str, ...] = DEFAULT_REDIRECT_PARAMS
    reflection_params: tuple[str, ...] = DEFAULT_REFLECTION_PARAMS
    error_signatures: tuple[str, ...] = DEFAULT_ERROR_SIGNATURES


DEFAULTS = Wordlists()

LABELS: dict[str, str] = {
    DIR: "Directories",
    SENSITIVE_FILE: "Sensitive files",
    REDIRECT_PARAM: "Redirect parameters",
    REFLECTION_PARAM: "Reflection parameters",
    ERROR_SIGNATURE: "Error signatures",
}

# One line per category for the configuration page: what the list drives.
HINTS: dict[str, str] = {
    DIR: "Directories probed for an automatic file index (Thorough scans).",
    SENSITIVE_FILE: (
        "Paths that should never be served. With a body signature the response must "
        "contain it; without one any non-HTML 200 is flagged (Thorough scans)."
    ),
    REDIRECT_PARAM: "Parameter names tested for an open redirect (Active scans and up).",
    REFLECTION_PARAM: "Parameter names tested for unescaped reflection (Active scans and up).",
    ERROR_SIGNATURE: (
        "Text that marks a stack trace or framework error in the response to a "
        "non-existent path (Active scans and up). Case-sensitive."
    ),
}


def default_values(category: str) -> list[str]:
    """The built-in entries for a category, as plain strings (for display)."""
    return {
        DIR: list(DEFAULT_DIRS),
        SENSITIVE_FILE: [p for p, _ in DEFAULT_SENSITIVE_FILES],
        REDIRECT_PARAM: list(DEFAULT_REDIRECT_PARAMS),
        REFLECTION_PARAM: list(DEFAULT_REFLECTION_PARAMS),
        ERROR_SIGNATURE: list(DEFAULT_ERROR_SIGNATURES),
    }.get(category, [])


def effective_values(wl: Wordlists, category: str) -> list[str]:
    """The resolved entries for a category after merging operator edits."""
    return {
        DIR: list(wl.dirs),
        SENSITIVE_FILE: [p for p, _ in wl.sensitive_files],
        REDIRECT_PARAM: list(wl.redirect_params),
        REFLECTION_PARAM: list(wl.reflection_params),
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


def load(db) -> Wordlists:
    """Merge enabled ScanWordlistEntry rows over the built-in defaults. A disabled
    row whose value matches a default removes that default; an enabled custom row
    adds to the list. No DB rows => the defaults, unchanged."""
    from sqlalchemy import select

    from app.models import ScanWordlistEntry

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
        dirs=_merge(DEFAULT_DIRS, [r.value for r in by_cat[DIR]], disabled[DIR]),
        sensitive_files=_merge(
            DEFAULT_SENSITIVE_FILES,
            [(r.value, r.signature or None) for r in by_cat[SENSITIVE_FILE]],
            disabled[SENSITIVE_FILE],
            key=lambda x: x[0],
        ),
        redirect_params=_merge(
            DEFAULT_REDIRECT_PARAMS,
            [r.value for r in by_cat[REDIRECT_PARAM]],
            disabled[REDIRECT_PARAM],
        ),
        reflection_params=_merge(
            DEFAULT_REFLECTION_PARAMS,
            [r.value for r in by_cat[REFLECTION_PARAM]],
            disabled[REFLECTION_PARAM],
        ),
        error_signatures=_merge(
            DEFAULT_ERROR_SIGNATURES,
            [r.value for r in by_cat[ERROR_SIGNATURE]],
            disabled[ERROR_SIGNATURE],
        ),
    )


# ── Validation ───────────────────────────────────────────────────────────────

MAX_VALUE = 2048  # ScanWordlistEntry.value column width
MAX_SIGNATURE = 256  # ScanWordlistEntry.signature column width
_PARAM_OK = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.[]")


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
    if category in (DIR, SENSITIVE_FILE):
        if not v.startswith("/") or v.startswith("//"):
            raise ValueError("Paths must start with a single '/' (e.g. /backup/)")
        if any(c in v for c in " ?#\\"):
            raise ValueError("Paths must not contain spaces, '?', '#' or backslashes")
        if category == DIR and not v.endswith("/"):
            v += "/"
    elif category in (REDIRECT_PARAM, REFLECTION_PARAM):
        if len(v) > 100 or not set(v) <= _PARAM_OK:
            raise ValueError(
                "Parameter names may use letters, digits and _ - . [ ] (max 100 characters)"
            )
    return v


def clean_signature(category: str, signature: str | None) -> str | None:
    """A sensitive-file body signature, or None. Other categories have none."""
    if category != SENSITIVE_FILE or signature is None:
        return None
    sig = signature.strip()
    if not sig:
        return None
    if len(sig) > MAX_SIGNATURE:
        raise ValueError(f"Signature is longer than {MAX_SIGNATURE} characters")
    return sig
