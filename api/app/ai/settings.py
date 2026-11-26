"""What an administrator set for the AI layer on the Admin screen.

The environment (RS_AI_MODE, RS_AI_MODEL, RS_AI_API_KEY) says how the AI layer
runs on a fresh installation. One row (``AiSettingsRow``, id=1) holds what an
administrator chose instead: a mode, a model, the hosted model's API key. A
column left NULL follows the environment, and so does an installation without
the row. The API process and the worker both read it when a proposal is asked
for, so a change needs no restart.

Three things stay the operator's, in the environment only:

- ``RS_AI_ENABLED=false`` switches the layer off whatever is saved here;
- ``RS_AIR_GAPPED=true`` refuses the hosted model whatever is saved here;
- ``RS_AI_BASE_URL``, the address of a self-hosted model. An address inside the
  network that this server will call is not taken from a web form — the reason
  a webhook's address is guarded (app/outbound.py), and a guard that refuses
  private addresses would refuse every self-hosted model.

The saved key is the hosted model's and is sent nowhere else: with a
self-hosted model the key, where the endpoint asks for one, is the
environment's. It is encrypted at rest (app/crypto.py), never returned by the
API and never written to the audit log.
"""

from __future__ import annotations

import copy
import os
import re
from typing import Any

from sqlalchemy.orm import Session

from app import audit, crypto
from app.ai.providers import (
    MODEL_MODES,
    AiConfigError,
    AiMode,
    ProviderError,
    current_mode,
    model_provider,
)
from app.config import Settings, get_settings
from app.models import AiSettingsRow, User

# The current hosted models, offered as suggestions. Any model id can be typed:
# a newer one needs no release of this product, and the connection test says
# whether the key can use it.
HOSTED_MODELS = (
    "claude-opus-5-5",
    "claude-sonnet-5-5",
    "claude-haiku-5-5",
    "claude-fable-5-2",
)

MAX_KEY_LENGTH = 512
MIN_KEY_LENGTH = 8
_MODEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,119}$")
# A hosted model's id is looked up by name in the provider's API, where it is
# part of an address: no slash. (A self-hosted name often has one, and is only
# ever sent in a request's body.)
_HOSTED_MODEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,119}$")
# One call to see whether the model is there; nobody waits on a page longer.
CHECK_TIMEOUT_S = 15


class Refused(ValueError):
    """A change that would leave the AI layer unable to answer, with the reason."""


def _row(db: Session) -> AiSettingsRow | None:
    return db.get(AiSettingsRow, 1)


def _saved_key(row: AiSettingsRow | None) -> tuple[str | None, bool]:
    """(the saved key, whether one is stored that can no longer be read). A key
    encrypted under an RS_SECRET_KEY that has since changed is not readable; it
    is treated as no key, and the screen says to enter it again."""
    if row is None or not row.api_key_enc:
        return None, False
    try:
        key = crypto.decrypt_json(bytes(row.api_key_enc)).get("api_key")
    except crypto.SecretDecryptError:
        return None, True
    return (key, False) if isinstance(key, str) and key else (None, True)


def effective(db: Session, base: Settings | None = None) -> Settings:
    """The settings the AI layer runs on: the environment's, with what an
    administrator saved on top."""
    base = base or get_settings()
    row = _row(db)
    if row is None:
        return base
    update: dict[str, Any] = {}
    if row.mode:
        update["ai_mode"] = row.mode
        if row.model:
            update["ai_model"] = row.model
    if update.get("ai_mode", base.ai_mode) == AiMode.ANTHROPIC.value:
        key, _ = _saved_key(row)
        if key:
            update["ai_api_key"] = key
    if not update:
        return base
    if isinstance(base, Settings):
        return base.model_copy(update=update)
    # A stand-in for the settings (a test's): the same overlay, on a copy.
    overlaid = copy.copy(base)
    for name, value in update.items():
        setattr(overlaid, name, value)
    return overlaid


def _environment_has_key(base: Settings) -> bool:
    return bool(base.ai_api_key or os.environ.get("ANTHROPIC_API_KEY"))


def _why_not(mode: str, base: Settings, *, has_key: bool) -> str:
    """Why ``mode`` cannot be chosen on this installation ('' when it can)."""
    if mode == AiMode.ANTHROPIC.value:
        if base.air_gapped:
            return "This installation is air-gapped: a hosted model would need the internet"
        if not has_key:
            return "A Claude API key is needed"
    if mode == AiMode.SELF_HOSTED.value and not base.ai_base_url:
        return "The model's address is set on the server (RS_AI_BASE_URL), and none is set"
    return ""


def describe(db: Session, *, models_licensed: bool) -> dict[str, Any]:
    """Everything the settings screen shows. Never the key."""
    # Imported here: the service imports this module.
    from app.ai import service

    base = get_settings()
    row = _row(db)
    key, unreadable = _saved_key(row)
    eff = effective(db, base)
    saved_mode = bool(row and row.mode)
    has_key = bool(key) or _environment_has_key(base)
    updater = db.get(User, row.updated_by) if row and row.updated_by else None
    return {
        "mode": eff.ai_mode,
        "mode_source": "saved" if saved_mode else "environment",
        "model": eff.ai_model,
        "model_source": "saved" if saved_mode and row and row.model else "environment",
        "has_saved_key": bool(key),
        "key_hint": row.api_key_hint if row and key else "",
        "key_unreadable": unreadable,
        "key_source": "saved" if key else ("environment" if _environment_has_key(base) else "none"),
        "environment": {
            "mode": base.ai_mode,
            "model": base.ai_model,
            "has_key": _environment_has_key(base),
            "base_url_set": bool(base.ai_base_url),
        },
        "enabled": base.ai_enabled,
        "air_gapped": base.air_gapped,
        "models_licensed": models_licensed,
        "modes": [
            {"value": m.value, "unavailable": _why_not(m.value, base, has_key=has_key)}
            for m in (AiMode.HEURISTIC, AiMode.ANTHROPIC, AiMode.SELF_HOSTED, AiMode.DISABLED)
        ],
        "hosted_models": list(HOSTED_MODELS),
        "status": service.status(eff, models_licensed=models_licensed),
        "updated_at": row.updated_at if row else None,
        "updated_by_name": updater.name if updater else None,
    }


def _clean_key(raw: str) -> str:
    key = raw.strip()
    if not MIN_KEY_LENGTH <= len(key) <= MAX_KEY_LENGTH:
        raise Refused(f"An API key is between {MIN_KEY_LENGTH} and {MAX_KEY_LENGTH} characters")
    if not key.isascii() or not key.isprintable() or " " in key:
        raise Refused("An API key has no spaces, line breaks or characters outside ASCII")
    return key


def save(
    db: Session,
    actor: User,
    *,
    mode: str | None,
    model: str | None,
    api_key: str | None = None,
    clear_api_key: bool = False,
    ip: str = "",
) -> None:
    """Store a change and audit it. ``mode`` None gives the mode and the model
    back to the environment. ``api_key`` None leaves the saved key as it is.
    Flushes; the caller commits. Raises ``Refused``, before anything is
    changed, for a change that would leave the layer unable to answer."""
    base = get_settings()
    if mode is not None:
        try:
            AiMode(mode)
        except ValueError as e:
            raise Refused(f"There is no AI mode named {mode!r}") from e
    model = (model or "").strip() or None
    if mode in {m.value for m in MODEL_MODES}:
        if not model:
            raise Refused("A model is needed for this mode")
        hosted = mode == AiMode.ANTHROPIC.value
        if not (_HOSTED_MODEL_NAME if hosted else _MODEL_NAME).match(model):
            raise Refused(
                "A model's name is letters, digits and . _ : @ -"
                + ("" if hosted else " / +")
                + " (120 at most)"
            )
    else:
        model = None  # the built-in proposer, off, or the environment's own pair

    row = _row(db)
    current_key, _ = _saved_key(row)
    new_key = _clean_key(api_key) if api_key is not None and api_key.strip() else None
    remove_key = new_key is None and clear_api_key and bool(row and row.api_key_enc)
    if mode is not None:
        # The environment's own pair is the operator's to get right; a pair
        # chosen here has to be one that can answer.
        keeps_key = bool(new_key) or (bool(current_key) and not remove_key)
        why = _why_not(mode, base, has_key=keeps_key or _environment_has_key(base))
        if why:
            raise Refused(why)

    if row is None:
        row = AiSettingsRow(id=1)
        db.add(row)
    key_change = "unchanged"
    if new_key:
        row.api_key_enc = crypto.encrypt_json({"api_key": new_key})
        row.api_key_hint = new_key[-4:]
        key_change = "set"
    elif remove_key:
        row.api_key_enc = None
        row.api_key_hint = ""
        key_change = "removed"
    before = {"mode": row.mode, "model": row.model}
    row.mode, row.model = mode, model
    row.updated_by = actor.id
    db.flush()
    audit.record(
        db,
        action="ai_settings.update",
        entity_type="system",
        entity_id="ai-settings",
        actor=actor,
        ip=ip,
        # What changed, never the key: only that one was set or removed.
        details={
            "mode": {"from": before["mode"], "to": mode},
            "model": {"from": before["model"], "to": model},
            "api_key": key_change,
        },
    )


def check(db: Session) -> tuple[bool, str]:
    """Ask the configured model whether it is there: (it answered, a sentence).
    No proposal is made and no target data is sent."""
    eff = effective(db)
    try:
        mode = current_mode(eff)
    except AiConfigError as e:
        return False, _sentence(str(e))
    if mode == AiMode.DISABLED:
        return True, "The AI layer is off: there is no model to reach."
    if mode not in MODEL_MODES:
        return True, "The built-in proposer answers on this server: there is no model to reach."
    try:
        return True, _sentence(model_provider(eff).check(CHECK_TIMEOUT_S))
    except ProviderError as e:
        return False, _sentence(str(e))


def _sentence(text: str) -> str:
    text = text.strip()
    return (text[:1].upper() + text[1:]).rstrip(".") + "." if text else ""
