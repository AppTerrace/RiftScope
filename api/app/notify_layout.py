"""A notification laid out for a chat tool: Slack and Microsoft Teams.

A webhook channel's body is RiftScope's own JSON document unless the channel
says another **format** (app/notify.py). The two here are what the incoming
webhooks of those services display:

  - **Slack**: ``{"text": …, "blocks": […]}``. ``text`` is the line a
    notification shows; the blocks are a header, the facts as fields, the
    findings as links, a link back and one line of context.
  - **Teams**: ``{"type": "message", "attachments": [an Adaptive Card]}``, the
    body a Teams workflow's "when a webhook request is received" step and the
    older incoming-webhook connector both post.

Both are made from the same :class:`Layout`, which is read from the payload
the plain format sends whole: nothing is in a chat message that is not in the
plain document, and less is. A run's outcome is its state and its counts
here, never the text a run recorded about itself (``partial_reason``).

Titles come from findings, and a finding's title may quote what a target
wrote. So every text is written the way each service says keeps it text: in
Slack ``&``, ``<`` and ``>`` are escaped (no mention, no link of the target's
making); in a card, a ``](`` is parted so that no link forms.

Neither body was posted to the real service from where this was written: the
shapes are held to the services' published formats by tests.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

PLAIN = "plain"
SLACK = "slack"
TEAMS = "teams"
FORMATS = (PLAIN, SLACK, TEAMS)
# The formats a chat service displays. Such a service checks no signature of
# ours, so a channel in one of them carries no signing secret.
CHAT_FORMATS = (SLACK, TEAMS)
FORMAT_LABELS = {PLAIN: "Plain JSON", SLACK: "Slack", TEAMS: "Microsoft Teams"}

_SEVERITIES = ("critical", "high", "medium", "low", "info")
# What the services take: a header of 150 characters, a field of 2,000, a
# section of 3,000, ten fields to a section (Slack's Block Kit reference).
_SLACK_HEADER = 150
_SLACK_FIELD = 2000
_SLACK_SECTION = 3000
_SLACK_FIELDS = 10
_LINE = 300


@dataclass(frozen=True)
class Item:
    """One finding (or host, or open port) named in a message."""

    text: str
    note: str = ""
    url: str = ""


@dataclass(frozen=True)
class Layout:
    title: str
    facts: list[tuple[str, str]] = field(default_factory=list)
    items: list[Item] = field(default_factory=list)
    # Rows (findings, or hosts and ports) the payload counts and does not name.
    more: int = 0
    url: str = ""
    footer: str = ""


def _one_line(value: object, limit: int = _LINE) -> str:
    return " ".join(str(value if value is not None else "").split())[:limit]


def _part(data: dict[str, Any], key: str) -> dict[str, Any]:
    """A part of the payload that is a document; an empty one otherwise."""
    value = data.get(key)
    return value if isinstance(value, dict) else {}


def _number(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _names(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _by_severity(counts: object) -> str:
    if not isinstance(counts, dict):
        return ""
    parts = [f"{counts[s]} {s}" for s in _SEVERITIES if _number(counts.get(s))]
    return " · ".join(parts)


def _items(rows: object) -> list[Item]:
    out: list[Item] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or not row.get("title"):
            continue
        note = _one_line(row.get("severity"), 20)
        if row.get("lead") is True:
            note = f"{note}, a lead" if note else "a lead"
        if row.get("known_exploited") is True:
            note = f"{note}, known exploited" if note else "known exploited"
        out.append(Item(_one_line(row["title"]), note, _one_line(row.get("url"), 2000)))
    return out


def layout(event: str, subject: str, payload: dict[str, Any], delivery_id: str) -> Layout:
    """What a chat message says of one delivery: its title, a few facts, the
    findings it names and the link back."""
    data = payload if isinstance(payload, dict) else {}
    facts: list[tuple[str, str]] = []

    def fact(name: str, value: object) -> None:
        text = _one_line(value)
        if text:
            facts.append((name, text))

    target = _part(data, "target")
    host, label = _one_line(target.get("hostname")), _one_line(target.get("label"))
    fact("Target", f"{label} ({host})" if label and host and label != host else label or host)
    fact("Project", _part(data, "project").get("name"))
    scan = _part(data, "scan")
    if scan:
        fact("Scan", " · ".join(_one_line(scan.get(k), 40) for k in ("profile", "intensity")))

    counts, changes = _part(data, "counts"), _part(data, "changes")
    rows: object = None
    more = 0
    if event == "scan.finished":
        fact(
            "Findings",
            " · ".join(
                f"{n} {word}"
                for key, word in (
                    ("findings_new", "new"),
                    ("findings_reopened", "reopened"),
                    ("findings_total", "in all"),
                )
                if (n := _number(counts.get(key))) is not None
            ),
        )
        fact("New by severity", _by_severity(changes.get("new_by_severity")))
        if _number(changes.get("new_leads")):
            fact("Leads among the new", changes["new_leads"])
        if data.get("partial") is True:
            fact("Result", "partial")
        rows = changes.get("new_findings")
        more = _number(changes.get("new_findings_not_listed")) or 0
    elif event == "scan.awaiting_approval":
        if _number(data.get("estimated_requests")) is not None:
            fact("Estimated requests", f"{data['estimated_requests']:,}")
        if data.get("second_approver_required") is True:
            fact("Approval", "needs a second person")
    elif event == "cve_feed.matched":
        fact("New matches", counts.get("new"))
        fact("By severity", _by_severity(counts.get("by_severity")))
        if _number(counts.get("known_exploited")):
            fact("Known exploited", counts["known_exploited"])
        fact("Feed", data.get("feed"))
        fact("Requests sent", "none")
        rows = data.get("findings")
        more = max(0, (_number(counts.get("new")) or 0) - len(_items(rows)))
    elif event == "assets.appeared":
        for key, name in (
            ("hosts", "New hosts"),
            ("ports", "New open ports"),
            ("functions", "New API functions"),
        ):
            if _number(counts.get(key)):
                fact(name, counts[key])
        if _number(data.get("compared_scans")):
            fact("Compared with", f"the target's last {data['compared_scans']} completed scan(s)")
        named = _part(data, "appeared")
        rows = [
            {"title": name, "severity": word}
            for key, word in (("hosts", "host"), ("ports", "open port"))
            for name in _names(named.get(key))
        ]
        listed = sum(_number(counts.get(k)) or 0 for k in ("hosts", "ports"))
        more = max(0, listed - len(_items(rows)))
    elif event == "test":
        fact("Message", data.get("message"))
        fact("Channel", data.get("channel"))
        fact("Sent by", data.get("sent_by"))
    else:
        # A finding reopened, a risk acceptance ending or ended.
        if _number(data.get("count")) is not None:
            fact("Findings", data["count"])
        fact("Seen by", data.get("source"))
        fact("Accepted until", data.get("accepted_until"))
        rows = data.get("findings") or ([data["finding"]] if data.get("finding") else None)
        more = max(0, (_number(data.get("count")) or 0) - len(_items(rows)))

    return Layout(
        title=_one_line(subject, 200),
        facts=facts,
        items=_items(rows),
        more=more,
        url=_one_line(data.get("url"), 2000),
        footer=f"RiftScope · {event} · delivery {delivery_id}",
    )


# ── Slack ────────────────────────────────────────────────────────────────────


def _slack_text(text: str) -> str:
    """Text as Slack shows it and does not read: the three characters its
    markup is made of, escaped as its documentation says."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _slack_link(url: str, text: str) -> str:
    # A "|" or ">" would end the address early; ours has neither.
    if not url or "|" in url or ">" in url:
        return _slack_text(text)
    return f"<{url}|{_slack_text(text)}>"


def slack(view: Layout) -> dict[str, Any]:
    """The body of a Slack incoming webhook."""
    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": view.title[:_SLACK_HEADER], "emoji": False},
        }
    ]
    fields = [
        {"type": "mrkdwn", "text": f"*{_slack_text(name)}*\n{_slack_text(value)}"[:_SLACK_FIELD]}
        for name, value in view.facts
    ]
    for start in range(0, len(fields), _SLACK_FIELDS):
        blocks.append({"type": "section", "fields": fields[start : start + _SLACK_FIELDS]})
    lines = [
        "• " + _slack_link(i.url, i.text) + (f" ({_slack_text(i.note)})" if i.note else "")
        for i in view.items
    ]
    if view.more:
        lines.append(f"… and {view.more} more")
    kept: list[str] = []
    for line in lines:
        if len("\n".join([*kept, line])) > _SLACK_SECTION:
            break
        kept.append(line)
    if kept:
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(kept)}})
    if view.url:
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": _slack_link(view.url, "Open in RiftScope")},
            }
        )
    blocks.append(
        {"type": "context", "elements": [{"type": "mrkdwn", "text": _slack_text(view.footer)}]}
    )
    return {
        # What a notification and a client without blocks show.
        "text": view.title + (f" — {view.url}" if view.url else ""),
        "blocks": blocks,
    }


# ── Microsoft Teams ──────────────────────────────────────────────────────────


def _card_text(text: str) -> str:
    """Text for a card's text block, which reads Markdown: a ``](`` is parted,
    so nothing a target wrote becomes a link."""
    return text.replace("](", "] (")


def teams(view: Layout) -> dict[str, Any]:
    """The body of a Teams webhook: one Adaptive Card."""
    body: list[dict[str, Any]] = [
        {
            "type": "TextBlock",
            "text": _card_text(view.title),
            "weight": "Bolder",
            "size": "Medium",
            "wrap": True,
        }
    ]
    if view.facts:
        body.append(
            {
                "type": "FactSet",
                "facts": [
                    {"title": _card_text(name), "value": _card_text(value)}
                    for name, value in view.facts
                ],
            }
        )
    lines = []
    for item in view.items:
        text = _card_text(item.text).replace("[", "(").replace("]", ")")
        named = f"[{text}]({item.url})" if item.url and ")" not in item.url else text
        lines.append(f"- {named}" + (f" ({_card_text(item.note)})" if item.note else ""))
    if view.more:
        lines.append(f"- … and {view.more} more")
    if lines:
        body.append({"type": "TextBlock", "text": "\n".join(lines), "wrap": True})
    body.append(
        {
            "type": "TextBlock",
            "text": _card_text(view.footer),
            "isSubtle": True,
            "size": "Small",
            "wrap": True,
        }
    )
    card: dict[str, Any] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": body,
    }
    if view.url:
        card["actions"] = [
            {"type": "Action.OpenUrl", "title": "Open in RiftScope", "url": view.url}
        ]
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": card,
            }
        ],
    }
