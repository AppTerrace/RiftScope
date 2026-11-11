"""The small interface every issue-tracker client implements.

A client turns three operations — file an issue, read its state, add a comment
— into HTTP requests, and sends them through an injectable sender
(``app.outbound.HttpSender``). Production passes the SSRF-guarded
``outbound.send``; tests pass a fake, so no test talks to a real tracker.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Protocol

from app import outbound

OPEN = "open"
CLOSED = "closed"
UNKNOWN = "unknown"


class TrackerError(Exception):
    """The tracker refused or could not be reached. The message is safe to show
    and to store: it never contains the credential."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class IssueDraft:
    title: str
    body: str


@dataclass(frozen=True)
class IssueRef:
    key: str  # "SEC-123" for Jira, "42" for GitHub
    url: str  # where a person opens it
    state: str  # OPEN | CLOSED | UNKNOWN
    state_detail: str = ""  # the tracker's own wording, e.g. "In Review"


class TrackerClient(Protocol):
    provider: str
    # "markdown" or "jira": how the issue body should be marked up.
    markup: str

    def create_issue(self, draft: IssueDraft) -> IssueRef: ...

    def get_issue(self, key: str) -> IssueRef: ...

    def add_comment(self, key: str, text: str) -> None: ...


def call(
    sender: outbound.HttpSender,
    provider: str,
    method: str,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any] | None,
    timeout: float,
    *,
    expect: tuple[int, ...],
) -> dict[str, Any]:
    """Send one JSON request and return the decoded JSON reply ({} for none).

    Every failure becomes a :class:`TrackerError` naming the provider and the
    HTTP status, with the tracker's own (short) explanation when it gave one."""
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    try:
        status, _headers, text = sender(method, url, headers, body, timeout)
    except outbound.OutboundBlocked as e:
        raise TrackerError(f"{provider}: request blocked: {e}") from e
    except Exception as e:  # network errors of any shape
        raise TrackerError(f"{provider}: {type(e).__name__}: {e}"[:300]) from e
    data: Any = None
    if text.strip():
        try:
            data = json.loads(text)
        except ValueError:
            data = None
    if status not in expect:
        raise TrackerError(
            f"{provider} answered HTTP {status}{_explain(data)}"[:400], status=status
        )
    if data is None and status != 204:
        raise TrackerError(f"{provider} answered HTTP {status} without a JSON body")
    return data if isinstance(data, dict) else {}


def _explain(data: Any) -> str:
    """The tracker's own error text, if the reply carried one."""
    if not isinstance(data, dict):
        return ""
    parts: list[str] = []
    if isinstance(data.get("message"), str):  # GitHub
        parts.append(data["message"])
    if isinstance(data.get("errorMessages"), list):  # Jira
        parts += [str(m) for m in data["errorMessages"]]
    if isinstance(data.get("errors"), dict):  # Jira field errors
        parts += [f"{k}: {v}" for k, v in data["errors"].items()]
    text = "; ".join(p for p in parts if p)
    return f": {text}" if text else ""
