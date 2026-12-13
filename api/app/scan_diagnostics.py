"""Role-aware presentation of diagnostics. Never change the saved record."""

from typing import Any

from app import redaction, round_quality
from app.models import User
from app.rbac import Permission, has_permission
from app.schemas import ScanOut


def can_read(viewer: User) -> bool:
    return has_permission(viewer.role, Permission.SYSTEM_MANAGE)


def _text(value: object) -> str:
    return redaction.redact(value).text if isinstance(value, str) and value else ""


def reason(value: str | None, *, details: bool) -> str:
    if not value or not value.strip():
        return ""
    return _text(value) if details else "Incomplete results"


def _diagnostics(raw: dict, details: bool) -> dict[str, Any]:
    entry = raw.copy()
    if details:
        for key in ("detail", "refused_example", "said", "held_back", "error"):
            if key in entry:
                entry[key] = _text(entry[key])
        if "noted" in entry:
            notes = entry["noted"]
            entry["noted"] = [_text(note) for note in notes] if isinstance(notes, list) else []
    else:
        for key in (
            "detail",
            "refused_example",
            "refused",
            "confined",
            "said",
            "held_back",
            "noted",
            "error",
        ):
            entry.pop(key, None)
    return entry


def _entry(raw: object, details: bool) -> dict[str, Any]:
    if not isinstance(raw, dict):
        # Keep a malformed entry present so it is still counted as unknown.
        return {}
    entry = _diagnostics(raw, details)
    if not details:
        # Older records encode two outcomes in the first words of the detail.
        # Emit a fixed label, never a substring of the diagnostic.
        entry["detail"] = {"not_run": "Not run", "stopped": "Stopped"}.get(
            round_quality.check_state(raw), ""
        )
    return entry


def _stages(rows: list, details: bool) -> list[dict]:
    return [{"detail": "", **_diagnostics(row, details)} for row in rows if isinstance(row, dict)]


def present(out: ScanOut, viewer: User) -> ScanOut:
    """Apply the same policy to the detail, lists, comparisons and nested records."""
    details = can_read(viewer)
    out.partial_reason = reason(out.partial_reason, details=details)
    if out.error:
        out.error = (
            _text(out.error) if details else "Run ended early. Ask an administrator for details."
        )
    out.engines = {key: _entry(entry, details) for key, entry in out.engines.items()}
    out.timeline = _stages(out.timeline, details)
    if out.progress:
        # Progress may still be shared with the live view. Replace every edited
        # collection, including its nested stages, instead of mutating in place.
        progress = _diagnostics(out.progress, details)
        if "stages" in progress:
            stages = progress["stages"]
            progress["stages"] = _stages(stages, details) if isinstance(stages, list) else []
        out.progress = progress
    return out
