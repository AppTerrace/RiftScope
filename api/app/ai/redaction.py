"""Redaction — strip secrets and PII from evidence BEFORE any model call.

This runs regardless of provider (self-hosted, hosted, or the built-in proposer):
nothing sensitive should ever leave the deterministic core, and a hosted model is
an external service.

Two layers, both applied to everything an agent gathers:

1. Pattern redaction (``redact``) — the rules in :mod:`app.redaction`, shared
   with the scan engine's evidence redaction, so a secret shape is masked the
   same way wherever it is captured. Each match becomes a typed placeholder
   like ``[REDACTED:bearer_token]`` and the audit record keeps a by-kind count.
2. Credential scrubbing (``scrub_input`` / ``scrub_text``) — the exact secrets
   RiftScope itself holds for the project's targets (a header value, a cookie,
   an API key, a login password), using the scan engine's ``Scrubber``. Patterns
   recognise the *shape* of a secret; this recognises the secrets we know, in
   whatever shape a tester pasted them. The service applies it to the gathered
   data and again to the finished prompt.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Target, TargetIdentity
from app.redaction import RedactionResult, redact, redact_mapping
from app.scanning.auth import AuthSession, Scrubber

__all__ = [
    "RedactionResult",
    "credential_scrubber",
    "redact",
    "redact_mapping",
    "scrub_input",
    "scrub_text",
]

_CREDENTIAL_MARK = "[REDACTED:credential]"
# The shortest fragment of a stored secret worth masking on its own.
_MIN_FRAGMENT = 8


def _fragments(secret: str) -> list[str]:
    """The parts of a stored secret that are secrets by themselves: the token
    in ``Bearer <token>``, each value in ``a=<v1>; b=<v2>``. A tester pasting
    evidence rarely pastes the stored string whole."""
    parts: list[str] = []
    for chunk in secret.replace(";", " ").split():
        parts.append(chunk)
        if "=" in chunk:
            parts.append(chunk.split("=", 1)[1])
    return [p for p in parts if len(p) >= _MIN_FRAGMENT and p != secret]


def credential_scrubber(db: Session, project_id: uuid.UUID | None) -> Scrubber:
    """A scrubber for every credential stored on the project's targets."""
    # Imported here: target_auth pulls in the API schemas.
    from app.target_auth import spec_from_target

    secrets: list[str] = []
    if project_id is not None:
        # The login of each target, and of each further account of one
        # (app/target_identities.py): kept the same way, masked the same way.
        holders: list[Any] = [
            *db.scalars(select(Target).where(Target.project_id == project_id)),
            *db.scalars(select(TargetIdentity).where(TargetIdentity.project_id == project_id)),
        ]
        for target in holders:
            try:
                spec = spec_from_target(target)
            except Exception:  # noqa: BLE001, S112 — unreadable credentials: nothing to scrub
                continue
            # The login username is configuration, not a secret: it is shown in
            # the UI, and masking a name like "admin" everywhere would gut the
            # text without protecting anything.
            username = (target.auth_config or {}).get("username")
            for value in AuthSession(spec).secret_values():
                if value == username:
                    continue
                secrets.append(value)
                secrets.extend(_fragments(value))
    return Scrubber(tuple(secrets))


def scrub_text(text: str, scrubber: Scrubber) -> tuple[str, int]:
    """(scrubbed text, how many credentials were masked)."""
    out = scrubber(text)
    return out, max(0, out.count(_CREDENTIAL_MARK) - text.count(_CREDENTIAL_MARK))


def scrub_input(inp: Any, scrubber: Scrubber) -> int:
    """Mask stored target credentials out of an AgentInput's data blocks, in
    place, and return how many were masked. (The structured context is left as
    gathered — agents compute from it — and is scrubbed as part of the prompt,
    which is the only form in which a model sees it.)"""
    total = 0
    blocks: list[tuple[str, str]] = []
    for label, text in inp.data_blocks:
        clean, hits = scrub_text(text, scrubber)
        blocks.append((label, clean))
        total += hits
    inp.data_blocks = blocks
    return total
