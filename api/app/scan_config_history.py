"""Scan configuration history: every change leaves a version you can go back to.

A version is the whole configuration document — exactly what
``GET /system/scan-config/export`` returns — stored with who changed it, when,
by which action, and a short summary of what differs from the version before.
It is written in the same transaction as the change itself, so a version exists
if and only if the change was committed.

How a change is noticed: every configuration change is audited, so
``audit.record`` calls :func:`note_audit`, which flags the session when the
entry is a scan-configuration action. When that session commits, the export is
taken and — if it differs from the latest version — stored. Nothing in
``routers/system.py`` has to call this module, and the document is treated as
opaque JSON: a key added to the export later (presets, new settings) is carried,
compared, summarised and restored without a change here. A new *kind* of change
is picked up as long as its audit action starts with one of
:data:`ACTION_PREFIXES` (or :func:`record_version` is called directly).

Reverting applies a stored document through the import endpoint's own
validation path and is itself a new version.
"""

from __future__ import annotations

import json
import logging
import uuid
from typing import Any, cast

from sqlalchemy import delete, event, select
from sqlalchemy.orm import Session, undefer

from app.models import AuditLog, ScanConfigVersion

log = logging.getLogger("riftscope.config_history")

KEEP_VERSIONS = 200
# Audit actions that change the scan configuration.
# ``definitions.``: a rule package was installed or withdrawn. The operator's
# layer is untouched, but what it sits on moved, so it gets a version of its own.
ACTION_PREFIXES = (
    "wordlist.",
    "header_rule.",
    "scan_settings.",
    "scan_config.",
    "scan_preset.",
    "definitions.",
)
ENTITY_TYPES = frozenset({"scan_wordlist_entry", "security_header_rule", "scan_preset"})

_PENDING = "scan_config_history.pending"
_OVERRIDE = "scan_config_history.override"

ACTION_LABELS = {
    "baseline": "History started",
    "wordlist.add": "Probe-list entry added",
    "wordlist.bulk_add": "Probe-list entries added",
    "wordlist.default_toggle": "Built-in probe entry switched",
    "wordlist.toggle": "Probe-list entry switched",
    "wordlist.delete": "Probe-list entry removed",
    "header_rule.add": "Header rule added",
    "header_rule.update": "Header rule changed",
    "header_rule.reset": "Header rule reset",
    "header_rule.delete": "Header rule removed",
    "scan_settings.update": "Engine settings changed",
    "scan_settings.apk_rule": "APK rule changed",
    "scan_settings.apk_rule_reset": "APK rule reset",
    "scan_config.import": "Configuration imported",
    "definitions.install": "Definitions updated",
    "definitions.revoked": "Definitions withdrawn by the vendor",
    "scan_config.revert": "Reverted to an earlier version",
}

_SECTION_LABELS = {
    "settings": "Engine settings",
    "wordlists": "Probe lists",
    "header_rules": "Header rules",
    "based_on": "Definition packages",
}
# Fields that identify one entry of a list section, tried in order.
_IDENTITY_FIELDS = (("category", "value"), ("header",), ("name",), ("id",), ("key",))
_MAX_LINES = 12
_NAMED = 3


def action_label(action: str) -> str:
    return ACTION_LABELS.get(action, action.replace("_", " ").replace(".", ": "))


# ── What changed ─────────────────────────────────────────────────────────────


def _section(key: str) -> str:
    return _SECTION_LABELS.get(key, key.replace("_", " ").capitalize())


def _show(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    return text if len(text) <= 60 else text[:57] + "…"


def _identity(item: Any) -> str:
    if isinstance(item, dict):
        for fields in _IDENTITY_FIELDS:
            if all(f in item for f in fields):
                return " ".join(str(item[f]) for f in fields)
    return json.dumps(item, sort_keys=True, default=str)


def _names(keys: list[str]) -> str:
    shown = ", ".join(_show(k) for k in keys[:_NAMED])
    return shown if len(keys) <= _NAMED else f"{shown} and {len(keys) - _NAMED} more"


def _diff_mapping(label: str, old: dict, new: dict, lines: list[str]) -> None:
    for key in new:
        if key not in old:
            lines.append(f"{label}: {key} set to {_show(new[key])}")
        elif old[key] != new[key]:
            lines.append(f"{label}: {key} {_show(old[key])} → {_show(new[key])}")
    for key in old:
        if key not in new:
            # The export holds only values an admin changed, so absent = default.
            lines.append(f"{label}: {key} back to its default (was {_show(old[key])})")


def _diff_list(label: str, old: list, new: list, lines: list[str]) -> None:
    before = {_identity(i): i for i in old}
    after = {_identity(i): i for i in new}
    added = [k for k in after if k not in before]
    removed = [k for k in before if k not in after]
    if added:
        lines.append(f"{label}: added {_names(added)}")
    if removed:
        lines.append(f"{label}: removed {_names(removed)}")
    changed = 0
    for key, item in after.items():
        prior = before.get(key)
        if prior is None or prior == item:
            continue
        changed += 1
        if changed > _NAMED:
            continue
        if isinstance(item, dict) and isinstance(prior, dict):
            fields = [
                f"{f} {_show(prior.get(f))} → {_show(item.get(f))}"
                for f in {**prior, **item}
                if prior.get(f) != item.get(f)
            ]
            lines.append(f"{label}: changed {_show(key)} ({'; '.join(fields[:4])})")
        else:
            lines.append(f"{label}: changed {_show(key)}")
    if changed > _NAMED:
        lines.append(f"{label}: changed {changed - _NAMED} more")
    if not added and not removed and not changed and old != new:
        lines.append(f"{label}: reordered")


def summarize(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """Short sentences for what differs between two configuration documents.
    Works on any JSON shape: mappings by key, lists by each entry's identity."""
    lines: list[str] = []
    for key in list(new) + [k for k in old if k not in new]:
        a, b = old.get(key), new.get(key)
        if a == b:
            continue
        label = _section(key)
        if isinstance(a, dict | None) and isinstance(b, dict | None):
            _diff_mapping(label, a or {}, b or {}, lines)
        elif isinstance(a, list | None) and isinstance(b, list | None):
            _diff_list(label, a or [], b or [], lines)
        else:
            lines.append(f"{label}: {_show(a)} → {_show(b)}")
    if len(lines) > _MAX_LINES:
        extra = len(lines) - _MAX_LINES
        lines = lines[:_MAX_LINES] + [f"… and {extra} more change{'s' if extra != 1 else ''}"]
    return [line[:300] for line in lines]


# ── Recording ────────────────────────────────────────────────────────────────


def current_document(db: Session) -> dict[str, Any]:
    """The configuration as the export endpoint returns it, as plain JSON."""
    from app.routers import system

    # The route's first parameter is only its permission guard.
    exported = system.export_scan_config(cast(Any, None), db)
    return json.loads(json.dumps(exported.model_dump(mode="json"), default=str))


def latest(db: Session) -> ScanConfigVersion | None:
    return db.scalar(
        select(ScanConfigVersion)
        .options(undefer(ScanConfigVersion.document))
        .order_by(ScanConfigVersion.id.desc())
        .limit(1)
    )


def record_version(
    db: Session,
    *,
    action: str,
    actor_id: uuid.UUID | None = None,
    actor_email: str = "",
    details: dict[str, Any] | None = None,
) -> ScanConfigVersion | None:
    """Store the current configuration as a new version, unless it is identical
    to the latest one. Joins the caller's transaction; the caller commits."""
    document = current_document(db)
    previous = latest(db)
    if previous is not None and previous.document == document:
        return None
    version = ScanConfigVersion(
        actor_id=actor_id,
        actor_email=actor_email,
        action=action[:100],
        summary=summarize(previous.document if previous is not None else {}, document),
        details=details or {},
        document=document,
    )
    db.add(version)
    db.flush()
    # Keep the most recent KEEP_VERSIONS.
    cutoff = db.scalar(
        select(ScanConfigVersion.id)
        .order_by(ScanConfigVersion.id.desc())
        .offset(KEEP_VERSIONS)
        .limit(1)
    )
    if cutoff is not None:
        db.execute(delete(ScanConfigVersion).where(ScanConfigVersion.id <= cutoff))
    return version


def ensure_baseline(db: Session) -> bool:
    """Record the configuration as it stands when history has nothing yet, so
    the first change can say what it changed. Called at startup; the caller commits."""
    if db.scalar(select(ScanConfigVersion.id).limit(1)) is not None:
        return False
    version = record_version(db, action="baseline")
    if version is not None:
        version.summary = ["The configuration when history began"]
    return version is not None


def is_config_change(action: str, entity_type: str) -> bool:
    return action.startswith(ACTION_PREFIXES) or entity_type in ENTITY_TYPES


def note_audit(db: Session, entry: AuditLog) -> None:
    """Called by ``audit.record`` for every entry: remember that this
    transaction changed the scan configuration, and who did it."""
    if is_config_change(entry.action, entry.entity_type):
        db.info[_PENDING] = {
            "action": entry.action,
            "actor_id": entry.actor_id,
            "actor_email": entry.actor_email,
        }


def label_next_version(db: Session, action: str, details: dict[str, Any]) -> None:
    """Name the version this transaction will produce (used by revert, which
    applies its document through the import path)."""
    db.info[_OVERRIDE] = {"action": action, "details": details}


@event.listens_for(Session, "before_commit")
def _version_on_commit(session: Session) -> None:
    pending = session.info.pop(_PENDING, None)
    override = session.info.pop(_OVERRIDE, None)
    if pending is None:
        return
    try:
        # A savepoint: if taking the version fails, the configuration change it
        # belongs to still commits (and the failure is logged, not hidden).
        with session.begin_nested():
            record_version(
                session,
                action=(override or pending)["action"],
                actor_id=pending["actor_id"],
                actor_email=pending["actor_email"],
                details=(override or {}).get("details"),
            )
    except Exception:
        log.exception("could not record a scan configuration version")


@event.listens_for(Session, "after_rollback")
def _forget_on_rollback(session: Session) -> None:
    session.info.pop(_PENDING, None)
    session.info.pop(_OVERRIDE, None)
