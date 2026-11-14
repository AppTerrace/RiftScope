"""Links that do something when they are merely asked for.

A scan asks with GET and treats GET as reading. Some applications do not: a
link such as ``/cart/add?item=5``, ``/users/5/delete`` or ``/unsubscribe``
changes something each time it is requested. The crawl would request it once;
the parameter probes would request it some forty times more, each time with
the page's own parameters still on it.

Without the destructive opt-in such a link is left alone: not crawled, not
probed. The words are matched as whole segments of the path and as whole
parameter names (``/address`` is not ``add``), and the logout markers stay
where they are (``auth.py``): those apply to every authenticated scan.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, unquote, urlsplit

# Words that name a change. Left out on purpose: words that usually name a
# page with a form on it, which is read by GET and changes nothing until the
# form is posted (create, edit, new, reset, confirm, checkout, subscribe).
ACTION_WORDS: frozenset[str] = frozenset(
    {
        "add",
        "approve",
        "archive",
        "ban",
        "cancel",
        "deactivate",
        "delete",
        "destroy",
        "disable",
        "drop",
        "empty",
        "purchase",
        "purge",
        "reject",
        "remove",
        "revoke",
        "unsubscribe",
        "vote",
    }
)

# A document is read, whatever it is called: /docs/delete-account.html.
_DOCUMENT = re.compile(r"\.(?:html?|md|txt|pdf|xml|json|js|css|map|png|jpe?g|gif|svg|ico)$", re.I)
# An action word that is part of an ordinary noun.
_NOT_ACTIONS = frozenset({"add-on", "add-ons", "addon", "addons"})

_SPLIT = re.compile(r"[^a-z0-9]+")


def _words(text: str) -> set[str]:
    return {w for w in _SPLIT.split(unquote(text).lower()) if w}


def action_word(url: str) -> str | None:
    """The word that marks ``url`` as a state-changing link, or None.

    Looked for in the last two segments of the path (``/cart/add``,
    ``/users/5/delete``, ``/remove-item``) and in the names — not the values —
    of its query parameters (``?delete=1``, ``?action=…`` is judged by its
    value, the one parameter whose value names what is done)."""
    parts = urlsplit(url)
    segments = [s for s in parts.path.split("/") if s][-2:]
    for segment in segments:
        if _DOCUMENT.search(segment) or segment.lower() in _NOT_ACTIONS:
            continue
        hit = _words(segment) & ACTION_WORDS
        if hit:
            return sorted(hit)[0]
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        hit = _words(name) & ACTION_WORDS
        if not hit and name.lower() in {"action", "do", "op", "cmd"}:
            hit = _words(value) & ACTION_WORDS
        if hit:
            return sorted(hit)[0]
    return None


def looks_like_action(url: str) -> bool:
    return action_word(url) is not None
