"""Editable probe wordlists.

The directory, sensitive-file, redirect-parameter and reflection-parameter lists
a scan probes are built-in defaults that an operator can extend (add their own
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
CATEGORIES = (DIR, SENSITIVE_FILE, REDIRECT_PARAM, REFLECTION_PARAM)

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


@dataclass(frozen=True)
class Wordlists:
    """A resolved set of probe lists for one scan."""

    dirs: tuple[str, ...] = DEFAULT_DIRS
    sensitive_files: tuple[tuple[str, str | None], ...] = DEFAULT_SENSITIVE_FILES
    redirect_params: tuple[str, ...] = DEFAULT_REDIRECT_PARAMS
    reflection_params: tuple[str, ...] = DEFAULT_REFLECTION_PARAMS


DEFAULTS = Wordlists()

LABELS: dict[str, str] = {
    DIR: "Directories",
    SENSITIVE_FILE: "Sensitive files",
    REDIRECT_PARAM: "Redirect parameters",
    REFLECTION_PARAM: "Reflection parameters",
}


def default_values(category: str) -> list[str]:
    """The built-in entries for a category, as plain strings (for display)."""
    return {
        DIR: list(DEFAULT_DIRS),
        SENSITIVE_FILE: [p for p, _ in DEFAULT_SENSITIVE_FILES],
        REDIRECT_PARAM: list(DEFAULT_REDIRECT_PARAMS),
        REFLECTION_PARAM: list(DEFAULT_REFLECTION_PARAMS),
    }.get(category, [])


def effective_values(wl: Wordlists, category: str) -> list[str]:
    """The resolved entries for a category after merging operator edits."""
    return {
        DIR: list(wl.dirs),
        SENSITIVE_FILE: [p for p, _ in wl.sensitive_files],
        REDIRECT_PARAM: list(wl.redirect_params),
        REFLECTION_PARAM: list(wl.reflection_params),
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
    )
