"""A recorded login: the steps of a Chrome DevTools Recorder export, checked
and reduced to what the scan's browser repeats.

Some logins cannot be found by looking at a page — a button that is not a
form's, a tenant to choose first, a consent screen. A person records signing
in once (Chrome DevTools → Recorder → export as JSON) and the scan's browser
repeats it (render_page.cjs, ``signInByRecording``).

A recording is a program somebody else wrote, so only its plain steps are
taken: going to an address, clicking, typing into a field, pressing a key,
waiting for an element. A step that runs script (``waitForExpression``,
``customStep``) is refused, and with it the recording — a login that needs
one is not one this browser repeats. Steps that only describe the browser
(its window's size, scrolling, hovering) are left out.

What was typed is not kept. A value typed into a field named for a password
or a one-time code — or equal to the password or the user name the login is
set up with — is replaced by a placeholder (``{{password}}``, ``{{otp}}``,
``{{username}}``), which the browser fills in from the login's own settings
when it repeats the step. The password a person typed while recording is so
never stored with the steps.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

MAX_RECORDING_CHARS = 200_000
MAX_STEPS = 60
MAX_SELECTOR = 300
MAX_VALUE = 200

USERNAME, PASSWORD, CODE = "{{username}}", "{{password}}", "{{otp}}"
REPEATED = frozenset({"navigate", "click", "change", "keyDown", "keyUp", "waitForElement"})
# About the browser, not about signing in: left out.
LEFT_OUT = frozenset({"setViewport", "scroll", "hover", "emulateNetworkConditions", "close"})
# Keys a login is finished or moved along with. A letter is typed by a
# "change" step; a key step that types one is left out.
KEYS = frozenset({"Enter", "Tab", "Escape", "ArrowDown", "ArrowUp", "Space", " "})
# Not CSS: an accessibility name, an XPath, a path through shadow roots, a text.
_NOT_CSS = ("aria/", "xpath/", "pierce/", "text/")
_PASSWORD = re.compile(r"pass(?:word|wd|phrase)?|\bpwd\b|kata[\s_-]?sandi", re.I)
_CODE = re.compile(
    r"\botp\b|totp|one[\s_-]?time|verification[\s_-]?code|\bcode\b|\bmfa\b|2fa", re.I
)
_USER = re.compile(r"user|e-?mail|login|\baccount\b|identifier|pengguna", re.I)


class RecordingRefused(ValueError):
    """The recording is not one the scan's browser repeats, and why."""


def _selectors(raw: Any) -> list[str]:
    """Every way a step names its element, as text."""
    out: list[str] = []
    for entry in raw if isinstance(raw, list) else []:
        if isinstance(entry, str):
            out.append(entry)
        elif isinstance(entry, list) and len(entry) == 1 and isinstance(entry[0], str):
            out.append(entry[0])
    return out


def _css(selectors: list[str]) -> str:
    for selector in selectors:
        if not selector.startswith(_NOT_CSS) and 0 < len(selector) <= MAX_SELECTOR:
            return selector
    return ""


def _typed(value: str, named: str, username: str, password: str) -> str:
    """What a "change" step types when it is repeated: a placeholder for the
    password, the one-time code and the user name, the value itself for
    anything else (the name of a tenant, say)."""
    if (password and value == password) or _PASSWORD.search(named):
        return PASSWORD
    if _CODE.search(named):
        return CODE
    if (username and value == username) or _USER.search(named):
        return USERNAME
    return value[:MAX_VALUE]


def from_recording(
    text: str,
    allowed_hosts: frozenset[str],
    username: str = "",
    password: str = "",
) -> list[dict[str, str]]:
    """The steps of a recording as they are stored and repeated. Raises
    :class:`RecordingRefused` for a recording that cannot be: not a Recorder
    export, a step that runs script, an address that is neither the target's
    nor a sign-in host's, an element named in no way a browser can look up."""
    steps = plain_steps(
        text,
        allowed_hosts,
        lambda value, named: _typed(value, named, username, password),
        elsewhere="neither the target nor one of the login's sign-in hosts",
    )
    if not any(s.get("value") == PASSWORD for s in steps):
        raise RecordingRefused(
            "no step of the recording types a password: record the whole sign-in, from the "
            "login page to the page after it"
        )
    return steps


def plain_steps(
    text: str,
    allowed_hosts: frozenset[str],
    typed: Callable[[str, str], str],
    *,
    elsewhere: str,
    max_steps: int = MAX_STEPS,
) -> list[dict[str, str]]:
    """The plain steps of a Recorder export — the rules a recorded login and
    a recorded flow (app/scanning/flow_steps.py) share. ``typed(value,
    named)`` says what a "change" step types when it is repeated."""
    if len(text) > MAX_RECORDING_CHARS:
        raise RecordingRefused("the recording is too large")
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError) as e:
        raise RecordingRefused("the recording is not JSON (export it from the Recorder)") from e
    raw_steps = doc.get("steps") if isinstance(doc, dict) else None
    if not isinstance(raw_steps, list) or not raw_steps:
        raise RecordingRefused("the recording has no steps (export it from the Recorder as JSON)")
    steps: list[dict[str, str]] = []
    for number, raw in enumerate(raw_steps, 1):
        kind = raw.get("type") if isinstance(raw, dict) else None
        if not isinstance(kind, str) or kind in LEFT_OUT:
            continue
        if kind not in REPEATED:
            raise RecordingRefused(
                f"step {number} is a '{kind[:40]}' step: only plain steps are repeated — "
                "navigate, click, change, key presses and waitForElement — and never one "
                "that runs script"
            )
        step: dict[str, str] = {"type": kind}
        if kind == "navigate":
            url = raw.get("url")
            try:
                parts = urlsplit(url) if isinstance(url, str) else None
                host = (parts.hostname or "").lower() if parts is not None else ""
            except ValueError:
                parts, host = None, ""
            if parts is None or parts.scheme not in ("http", "https") or host not in allowed_hosts:
                raise RecordingRefused(
                    f"step {number} goes to {host or 'an address'} which is {elsewhere}"
                )
            step["url"] = str(url)[:2048]
        elif kind in ("keyDown", "keyUp"):
            key = raw.get("key")
            if key not in KEYS:
                continue  # a letter: its field's "change" step types it
            step["key"] = str(key)
        else:
            named = _selectors(raw.get("selectors"))
            selector = _css(named)
            if not selector:
                raise RecordingRefused(
                    f"step {number} ({kind}) names its element in no way a browser can look "
                    "up by a CSS selector"
                )
            step["selector"] = selector
            if kind == "change":
                value = raw.get("value")
                step["value"] = typed(value if isinstance(value, str) else "", " ".join(named))
        steps.append(step)
        if len(steps) > max_steps:
            raise RecordingRefused(f"the recording has more than {max_steps} steps")
    return steps


def stored(config: Any) -> list[dict[str, str]]:
    """The steps a login's settings hold, read again: a setting is a document."""
    raw = config.get("steps") if isinstance(config, dict) else None
    out: list[dict[str, str]] = []
    for step in raw if isinstance(raw, list) else []:
        if not isinstance(step, dict) or step.get("type") not in REPEATED:
            continue
        kept = {
            k: str(v)[:2048]
            for k, v in step.items()
            if k in ("type", "url", "key", "selector", "value")
        }
        out.append(kept)
    return out[:MAX_STEPS]
