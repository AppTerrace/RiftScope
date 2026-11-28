"""A form sent by GET, submitted once while the site is being discovered.

A crawl reads addresses. A search box, a filter over a list, a list's paging
are forms: what lies behind them has no address until somebody types
something in and sends the form. The crawl (app/scanning/crawl.py) does that
once for each such form it finds — with a value of the kind each field asks
for, made by the same code that makes the valid values of the input tests
(app/scanning/input_tests.py, app/scanning/forms.py) — and reads what comes
back like any page: its links are queued, and it counts against the page cap.

What is said here is which form, and with what:

  - **Sent by GET only.** A form sent by POST changes something; it is never
    submitted in discovery. With both keys of the destructive authorization
    it is the input tests that send it, and the page it leads to is read
    where they do (``input_tests.check_input_validation``, ``led``).
  - **Not a login.** A form that asks for a password is the sign-in's and
    the brute-force class's.
  - **Not a form that sends a message** (app/scanning/actions.py,
    ``sends_a_message``): asked once it would send one mail.
  - **Not a form named for what it does**: its address, a field or its
    button says delete, cancel, purchase (``actions.action_word``) — with or
    without the destructive authorization. Reading is all a discovery does.
  - **Not a form that sends a file**, and not one whose every field is the
    page's own (hidden): there is nothing a visitor types into it.
  - **Once.** One submission a form (its address and the names of its
    fields), and :data:`MAX_FORMS_SUBMITTED` forms a crawl — a constant the
    plan freezes (``crawl_forms``).

Nothing here sends anything: :func:`submission` makes the address a browser
would ask for, and the crawl asks for it through the scan's client, where
scope, rate, budget, excluded paths and logout links are held.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.scanning import forms, markup
from app.scanning.actions import action_word, sends_a_message

# Forms one crawl submits, one submission each.
MAX_FORMS_SUBMITTED = 10

# Why a form is not submitted, as the crawl counts it among what it skipped.
LOGIN = "form not submitted: it asks for a password"
ACTION = "form not submitted: named for what it does"
UPLOAD = "form not submitted: it sends a file"
SIGNS_OUT = "form not submitted: it signs the visitor out"
NOTHING_TYPED = "form not submitted: nothing in it is a visitor's to fill in"
NOT_READ = "form not submitted: its page was not read to its end"
OVER = "form not submitted: the crawl's allowance of forms is used up"

_TYPED_INTO = frozenset({"hidden", "submit", "button", "reset", "image", "file", "password"})


def _button_acts(value: str, words: Iterable[str] = ()) -> bool:
    """Whether the button a form is sent with is named for what it does: its
    value is read as the one parameter whose value names an action."""
    if not value:
        return False
    try:
        url = "http://form.invalid/?" + urlencode({"action": value})
        return action_word(url, words) is not None
    except ValueError:
        return False


def submission(
    form: markup.Form,
    target: str,
    page: str,
    *,
    charset: str = "utf-8",
    skip: Callable[[str], str | None] | None = None,
    words: Iterable[str] = (),
) -> tuple[str | None, str]:
    """The address a browser asks for when a visitor fills ``form`` in and
    sends it to ``target`` (where its action leads, absolute), or None and
    why it is left alone ("" for a form that is simply not sent by GET).

    Each field holds what its page wrote into it; one the page leaves empty
    holds a value of the kind it asks for. ``skip`` is the scan's own say on
    an address (``ScopedHttpClient.would_skip``); ``words``, the words the
    target's own settings add to those that name what is done — held here
    with or without the destructive authorization."""
    if form.method != "GET":
        return None, ""
    if form.cut:
        return None, NOT_READ
    kinds = [(c.name, c.kind) for c in form.controls]
    if form.password or any(kind == "password" for _name, kind in kinds):
        return None, LOGIN
    if any(kind == "file" for _name, kind in kinds):
        return None, UPLOAD
    if sends_a_message((name, kind) for name, kind, _value in form.inputs):
        return None, ""  # the crawl has said so itself
    typed = [c for c in form.controls if c.name and not c.disabled and c.kind not in _TYPED_INTO]
    if not typed:
        return None, NOTHING_TYPED
    # The engine's own filling of a form, as the input tests send it valid.
    from app.scanning import input_tests

    fields = input_tests.filled_as_a_visitor(form, page, target)
    if not fields:
        return None, NOTHING_TYPED
    try:
        parts = urlsplit(target)
    except ValueError:
        return None, ""
    # A form sent by GET replaces what its address carries after the "?".
    url = urlunsplit((parts.scheme, parts.netloc, parts.path, forms.encoded(fields, charset), ""))
    try:
        named = action_word(url, words)
    except ValueError:
        return None, ""
    button = form.submitter[1] if form.submitter else ""
    if named is not None or _button_acts(button, words):
        return None, ACTION
    # A form that signs its visitor out is never sent, session or none.
    from app.scanning.crawl import _LOGOUT_MARKERS

    if any(marker in parts.path.lower() for marker in _LOGOUT_MARKERS):
        return None, SIGNS_OUT
    # What the scan leaves alone — an excluded path, a value named for what
    # it does — is left alone filled in too.
    reason = skip(url) if skip is not None else None
    if reason is not None:
        return None, f"form not submitted: {reason}"
    return url, ""


def identity(url: str) -> tuple[str, tuple[str, ...]]:
    """What one form is known by, so that it is submitted once: where it is
    sent and the names of its fields."""
    parts = urlsplit(url)
    names = sorted({name for name, _value in parse_qsl(parts.query, keep_blank_values=True)})
    return parts.path or "/", tuple(names)


def rendered_forms(controls: list[dict[str, Any]]) -> list[tuple[str, markup.Form]]:
    """The forms sent by GET that only a browser showed, as (where each is
    sent, the form): made from the controls the browser read
    (render_page.cjs, ``collect``). A browser reads no value, so a form with
    a field whose value its page wrote and a visitor does not see — a hidden
    one — is not among them: sent without it, it would not be the form.
    Neither is one a script of its page listens to: that script sends it, if
    anything does."""
    from app.scanning import inputs

    grouped: dict[str, list[dict[str, Any]]] = {}
    left: set[str] = set()
    for raw in controls:
        form = raw.get("form") if isinstance(raw, dict) else None
        if not isinstance(form, dict) or not isinstance(form.get("action"), str):
            continue
        action = form["action"]
        if str(form.get("method") or "GET").upper() != "GET" or form.get("handled") is True:
            left.add(action)
            continue
        fields = inputs._from_rendered(raw)
        if fields is None:
            continue
        if fields["kind"] == "hidden" and fields["name"]:
            left.add(action)
        grouped.setdefault(action, []).append(fields)
    out: list[tuple[str, markup.Form]] = []
    for action, members in grouped.items():
        if action in left:
            continue
        made = markup.Form(action=action, method="GET", closed=True)
        for fields in members:
            if fields["kind"] in ("checkbox", "radio"):
                continue  # whether the page ticks it was not read
            control = markup.Control(
                **{
                    k: v for k, v in fields.items() if k not in ("visible", "value_shape", "handle")
                },
                concealed=fields.get("visible") is False,
            )
            made.controls.append(control)
            if control.name:
                made.fields.append(control.name)
                made.inputs.append((control.name, control.kind, ""))
                made.password = made.password or control.kind == "password"
        out.append((action, made))
    return out
