"""A recorded flow: the steps of a Chrome DevTools Recorder export, checked
and reduced to what the scan's browser repeats.

A flow is what a person does in an application from start to finish — a
purchase, a transfer, an approval. They record it once (Chrome DevTools →
Recorder → export as JSON), and the scan's browser walks it once, signed in,
to learn which requests it is made of (app/scanning/flows.py).

The rules are a recorded login's (app/scanning/login_steps.py): only plain
steps are taken — going to an address, clicking, typing, pressing a key,
waiting for an element — a step that runs script refuses the recording, and
every address is the target's own.

Unlike a login's, what was typed is kept: it is the test's data (a quantity,
an amount, an address to ship to). A value typed into a field named for a
password or a one-time code is not kept: it becomes a placeholder, and the
browser fills it from the target's own login when it repeats the step.
"""

from __future__ import annotations

import re
from typing import Any

from app.scanning import login_steps
from app.scanning.login_steps import CODE, PASSWORD, RecordingRefused

# A flow is a person's few steps, not a session: this many of them.
MAX_STEPS = 80
MAX_NAME = 80

__all__ = ["MAX_STEPS", "RecordingRefused", "from_recording", "stored", "summary"]


# A field for a one-time code, named so that it is nothing else: a flow has
# fields called "code" that are a coupon's or a country's.
_ONE_TIME = re.compile(r"\botp\b|totp|one[-_ ]?time|2fa|\bmfa\b|authenticator", re.I)


def _typed(value: str, named: str) -> str:
    if login_steps._PASSWORD.search(named):
        return PASSWORD
    if _ONE_TIME.search(named):
        return CODE
    return value[: login_steps.MAX_VALUE]


def from_recording(text: str, allowed_hosts: frozenset[str]) -> list[dict[str, str]]:
    """The steps of a recording as they are stored and walked. Raises
    :class:`RecordingRefused` for a recording that cannot be."""
    steps = login_steps.plain_steps(
        text, allowed_hosts, _typed, elsewhere="not the target", max_steps=MAX_STEPS
    )
    if not any(s["type"] == "navigate" for s in steps[:3]):
        raise RecordingRefused(
            "the recording does not begin by going to a page of the target: record the flow "
            "from the page it starts on"
        )
    if not any(s["type"] in ("click", "keyDown") for s in steps):
        raise RecordingRefused("the recording does nothing: no step clicks or sends anything")
    return steps


def stored(raw: Any) -> list[dict[str, str]]:
    """The steps a flow holds, read again: a stored flow is a document."""
    return login_steps.stored({"steps": raw})[:MAX_STEPS]


def summary(steps: list[dict[str, str]]) -> dict[str, Any]:
    """What a person is shown of a recording: how many steps of each kind,
    where it starts, and which fields it types into — not what it types."""
    start = next((s.get("url", "") for s in steps if s["type"] == "navigate"), "")
    return {
        "steps": len(steps),
        "starts_at": start,
        "clicks": sum(1 for s in steps if s["type"] == "click"),
        "typed_into": [s.get("selector", "") for s in steps if s["type"] == "change"][:40],
        "fills_from_login": sorted(
            {s["value"] for s in steps if s.get("value") in (PASSWORD, CODE)}
        ),
    }
