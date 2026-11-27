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

The list is the built-in one, in English and in a few other languages an
application's addresses are written in, and the words a target's own scan
settings add to it (``TargetScanSettings.action_words``): a list of words is
a guess about how somebody else named things, and whoever knows the
application can say what it missed.

A form sent by GET is asked like a link, and probed like one — some forty
requests a parameter. One that takes an e-mail address or a message would
send that many mails: :func:`sends_a_message` says which forms those are,
and they are neither crawled nor probed.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import parse_qsl, unquote, urlsplit

# Words that name a change. Left out on purpose: words that usually name a
# page with a form on it, which is read by GET and changes nothing until the
# form is posted (create, edit, new, reset, confirm, checkout, subscribe — and
# pay, buy, send, transfer, invite, install, withdraw: a page left unread is
# a form never tested — and exec, which names the page a command is typed
# into: with it on the list no test for command injection was ever sent at
# the one page named for it; "execute", which a link to run a job is called,
# stays). Where an application does change something at such an address when
# it is merely asked for, its target's settings say so.
ACTION_WORDS: frozenset[str] = frozenset(
    {
        "activate",
        "add",
        "approve",
        "archive",
        "ban",
        "block",
        "cancel",
        "clear",
        "deactivate",
        "decline",
        "delete",
        "destroy",
        "disable",
        "dismiss",
        "drop",
        "empty",
        "enable",
        "erase",
        "execute",
        "flush",
        "follow",
        "grant",
        "kick",
        "kill",
        "like",
        "lock",
        "mute",
        "publish",
        "purchase",
        "purge",
        "reboot",
        "reject",
        "remove",
        "resend",
        "restart",
        "restore",
        "revoke",
        "shutdown",
        "suspend",
        "terminate",
        "trigger",
        "unban",
        "unblock",
        "unfollow",
        "uninstall",
        "unlike",
        "unlink",
        "unlock",
        "unmute",
        "unpublish",
        "unsubscribe",
        "vote",
        "wipe",
        # The same in other languages addresses are written in. Indonesian
        # and Malay:
        "aktifkan",
        "batal",
        "batalkan",
        "blokir",
        "cabut",
        "hapus",
        "kosongkan",
        "nonaktifkan",
        "setujui",
        "tambah",
        "tolak",
        # Spanish and Portuguese:
        "anular",
        "apagar",
        "borrar",
        "cancelar",
        "eliminar",
        "excluir",
        "remover",
        # French:
        "annuler",
        "supprimer",
        # German:
        "abbrechen",
        "entfernen",
        "loeschen",
    }
)

# A field of a form that says the form sends something to somebody: by what
# it takes (an e-mail address, a telephone number, a text of several lines)…
_MESSAGE_KINDS = frozenset({"email", "tel", "textarea"})
# …or by what it is called.
_MESSAGE_NAMES = frozenset(
    {
        "body",
        "comment",
        "comments",
        "email",
        "feedback",
        "mail",
        "message",
        "msg",
        "newsletter",
        "phone",
        "recipient",
        "recipients",
        "sms",
        "subject",
        "to",
    }
)

# A document is read, whatever it is called: /docs/delete-account.html.
_DOCUMENT = re.compile(r"\.(?:html?|md|txt|pdf|xml|json|js|css|map|png|jpe?g|gif|svg|ico)$", re.I)
# An action word that is part of an ordinary noun.
_NOT_ACTIONS = frozenset({"add-on", "add-ons", "addon", "addons"})

_SPLIT = re.compile(r"[^a-z0-9]+")


def _words(text: str) -> set[str]:
    return {w for w in _SPLIT.split(unquote(text).lower()) if w}


def action_word(url: str, extra: Iterable[str] = ()) -> str | None:
    """The word that marks ``url`` as a state-changing link, or None.

    Looked for in the last two segments of the path (``/cart/add``,
    ``/users/5/delete``, ``/remove-item``) and in the names — not the values —
    of its query parameters (``?delete=1``, ``?action=…`` is judged by its
    value, the one parameter whose value names what is done). ``extra``: the
    words a target's own settings add to the built-in list."""
    words = ACTION_WORDS | frozenset(extra) if extra else ACTION_WORDS
    parts = urlsplit(url)
    segments = [s for s in parts.path.split("/") if s][-2:]
    for segment in segments:
        if _DOCUMENT.search(segment) or segment.lower() in _NOT_ACTIONS:
            continue
        hit = _words(segment) & words
        if hit:
            return sorted(hit)[0]
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        hit = _words(name) & words
        if not hit and name.lower() in {"action", "do", "op", "cmd"}:
            hit = _words(value) & words
        if hit:
            return sorted(hit)[0]
    return None


def sends_a_message(inputs: Iterable[tuple[str, str]]) -> str | None:
    """Why a form with these controls — ``(name, kind)`` of each, the kind an
    input's type or the tag of another control — looks like one that sends
    something to somebody when it is submitted, or None: the field that says
    so, in words. A form that takes an e-mail address, a telephone number or
    a text of several lines, or has a field named for one.

    Asked of forms sent by GET, which a scan would otherwise ask like a link
    and probe some forty times a parameter."""
    for name, kind in inputs:
        kind = (kind or "").lower()
        if kind in _MESSAGE_KINDS:
            what = "a text of several lines" if kind == "textarea" else f"a field of type {kind}"
            return f"{what} ('{name}')" if name else what
        hit = _words(name) & _MESSAGE_NAMES
        if hit:
            return f"a field named '{name}'"
    return None


def looks_like_action(url: str) -> bool:
    return action_word(url) is not None


# The host of the addresses a field is filled with where it asks for an e-mail
# address or a URL and the value does not matter. A form that mails or fetches
# what it is handed must reach nobody for it: ``.invalid`` never resolves
# (RFC 2606), where example.com is a real host of somebody else's that a
# target was made to contact.
NOWHERE = "riftscope.invalid"
