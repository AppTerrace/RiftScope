"""Which Nuclei templates may run: those that can only speak HTTP.

The scope proxy is an HTTP proxy. Nuclei's other protocols (tcp, dns, ssl,
javascript, websocket, whois, headless, code, file) open their own sockets and
never pass through it, and ``-pt http`` does not keep them out: Nuclei classes a
template by its first protocol block, so one with an ``http:`` block *and* a
``tcp:`` block counts as HTTP and runs both. A template is therefore screened
here, before Nuclei sees it, and only the ones that pass are handed over.

A template passes when every top-level key of its YAML is one this module
knows and none of them is a non-HTTP protocol. The file is read as lines, not
parsed: a library can hold ten thousand templates, and the question is only
which keys start in column zero. Whatever the scan cannot be sure of is left
out — a merge key (``<<``), a complex key (``?``), an escaped or unknown key, a
second document, a flow-style or indented top level — because Nuclei would
read it its own way.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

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

MIXED = "also use another protocol"
UNKNOWN = "use a key this version does not know"
UNSURE = "could not be read with certainty"
NOT_HTTP = "are not HTTP templates"

_KEY = re.compile(
    r"""^(?:([A-Za-z][A-Za-z0-9_-]*)|"([A-Za-z][A-Za-z0-9_-]*)"|'([A-Za-z][A-Za-z0-9_-]*)')\s*:(?:\s|$)"""
)
# A template's own name for itself, as its results carry it (``template-id``).
_ID = re.compile(r"""^id\s*:\s*["']?([A-Za-z0-9][A-Za-z0-9_.-]*)["']?\s*(?:#.*)?$""", re.MULTILINE)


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

    @property
    def held_back(self) -> int:
        """Templates with HTTP requests that were left out all the same. Ones
        that never were HTTP templates are no news: ``-pt http`` skipped them."""
        return sum(n for reason, n in self.refused.items() if reason != NOT_HTTP)

    def note(self) -> str:
        """One sentence for the scan's coverage, or "" when nothing was held back."""
        if not self.held_back:
            return ""
        why = "; ".join(
            f"{n} {reason}" for reason, n in sorted(self.refused.items()) if reason != NOT_HTTP
        )
        return (
            f"{self.held_back} HTTP template(s) were not run, because the scope proxy could "
            f"not hold everything they do to the target: {why}"
        )


def refusal(text: str) -> str | None:
    """Why this template may not run, or None when it speaks HTTP only."""
    keys: list[str] = []
    documents = 0
    for line in text.splitlines():
        if not line or line[0] in " \t#":
            continue
        if line.startswith("---"):
            documents += 1
            if documents > 1 or keys:
                return UNSURE  # a second document
            continue
        if line.startswith("..."):
            continue
        m = _KEY.match(line)
        if m is None:
            return UNSURE
        keys.append(m.group(1) or m.group(2) or m.group(3))
    found = set(keys)
    if "id" not in found or not HTTP_KEYS & found:
        return NOT_HTTP
    if found & OTHER_PROTOCOL_KEYS:
        return MIXED
    if found - ALLOWED_KEYS:
        return UNKNOWN
    return None


def template_id(text: str) -> str:
    """The id a template gives itself, or "" when none can be read."""
    m = _ID.search(text)
    return m.group(1) if m else ""


def screen(templates_dir: str) -> Screened:
    """Walk a template directory and sort its templates."""
    out = Screened()
    for root, dirs, files in os.walk(templates_dir):
        dirs.sort()
        for name in sorted(files):
            if not name.endswith(TEMPLATE_SUFFIXES):
                continue
            path = os.path.join(root, name)
            text = ""
            try:
                if os.path.islink(path) or os.path.getsize(path) > MAX_TEMPLATE_BYTES:
                    why: str | None = UNSURE
                else:
                    with open(path, encoding="utf-8") as fh:
                        text = fh.read()
                    why = refusal(text)
            except (OSError, UnicodeDecodeError):
                why = UNSURE
            if why is None:
                out.allowed.append(path)
                continue
            out.refused[why] = out.refused.get(why, 0) + 1
            if why != NOT_HTTP and (held := template_id(text)):
                out.held_ids.add(held)
    return out
