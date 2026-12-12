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
import re
from typing import Any

from sqlalchemy.orm import Session

from app import audit, crypto
from app.ai import catalog, levels, pricing, routing
from app.ai.providers import (
    MODEL_MODES,
    AiConfigError,
    AiMode,
    ProviderError,
    current_mode,
    hosted_key_in_environment,
    is_hosted,
    mode_name,
    model_provider,
)
from app.config import Settings, get_settings
from app.models import AiSettingsRow, User


def hosted_models() -> tuple[str, ...]:
    """The hosted models offered as suggestions (app/ai/catalog.yaml). Any
    model id can be typed: a newer one needs no release of this product, and
    the connection test says whether the key can use it."""
    return catalog.current().suggested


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
    # The level, the second model and the cap are each saved by themselves.
    if row.level:
        update["ai_level"] = row.level
    if row.bulk_model:
        update["ai_bulk_model"] = row.bulk_model
    if row.monthly_token_cap is not None:
        update["ai_monthly_token_cap"] = int(row.monthly_token_cap)
    # The seats, the roles an administrator moved, their prices and the cap
    # in money: each saved by itself too.
    if row.bulk_model:
        update["ai_reading_model"] = row.bulk_model
    if row.run_model:
        update["ai_run_model"] = row.run_model
    if isinstance(row.roles, dict):
        update["ai_roles"] = row.roles
    if isinstance(row.prices, dict):
        update["ai_prices"] = row.prices
    if row.monthly_cost_cap is not None:
        update["ai_monthly_cost_cap"] = float(row.monthly_cost_cap)
    if is_hosted(update.get("ai_mode", base.ai_mode)):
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
    return bool(base.ai_api_key or hosted_key_in_environment(base))


def _why_not(mode: str, base: Settings, *, has_key: bool) -> str:
    """Why ``mode`` cannot be chosen on this installation ('' when it can)."""
    if is_hosted(mode):
        if base.air_gapped:
            return "This installation is air-gapped: a hosted model would need the internet"
        if not has_key:
            return "An API key is needed for the hosted model"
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
        "mode": mode_name(eff.ai_mode),
        "mode_source": "saved" if saved_mode else "environment",
        "model": eff.ai_model,
        "model_source": "saved" if saved_mode and row and row.model else "environment",
        "has_saved_key": bool(key),
        "key_hint": row.api_key_hint if row and key else "",
        "key_unreadable": unreadable,
        "key_source": "saved" if key else ("environment" if _environment_has_key(base) else "none"),
        "environment": {
            "mode": mode_name(base.ai_mode),
            "model": base.ai_model,
            "has_key": _environment_has_key(base),
            "base_url_set": bool(base.ai_base_url),
        },
        "enabled": base.ai_enabled,
        "air_gapped": base.air_gapped,
        "models_licensed": models_licensed,
        "modes": [
            {"value": m.value, "unavailable": _why_not(m.value, base, has_key=has_key)}
            for m in (AiMode.HEURISTIC, AiMode.HOSTED, AiMode.SELF_HOSTED, AiMode.DISABLED)
        ],
        "hosted_models": list(hosted_models()),
        # Who the hosted mode asks, and where the names and prices of models
        # come from: the catalog this build ships, or the installation's own.
        "hosted_backend": (base.ai_hosted_backend or "").strip() or catalog.current().backend,
        "catalog_version": catalog.current().version,
        "catalog_own": not catalog.is_built_in(),
        # How much of the work a model does, and what it has spent this month.
        "level": levels.parse(eff.ai_level).value,
        "level_source": "saved" if row and row.level else "environment",
        "bulk_model": eff.ai_reading_model or eff.ai_bulk_model or "",
        "monthly_token_cap": int(eff.ai_monthly_token_cap or 0),
        # A model for each kind of work: the seats, the role table, what
        # each model costs, and the month's cap in money.
        **routing.describe(eff),
        "prices": pricing.table(eff, routing.models_in_use(eff)),
        "monthly_cost_cap": float(eff.ai_monthly_cost_cap or 0),
        "month": service.month_spend(db, eff),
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
            # An older name of a mode is stored as the mode is named today.
            mode = AiMode(mode).value
        except ValueError as e:
            raise Refused(f"There is no AI mode named {mode!r}") from e
    model = (model or "").strip() or None
    if mode in {m.value for m in MODEL_MODES}:
        if not model:
            raise Refused("A model is needed for this mode")
        hosted = is_hosted(mode)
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


MAX_TOKEN_CAP = 10**12


def save_level(
    db: Session,
    actor: User,
    *,
    level: str | None,
    bulk_model: str | None = None,
    monthly_token_cap: int | None = None,
    ip: str = "",
) -> None:
    """Store how much of the layer's work a model does, the second model for
    the roles that read findings, and the month's token cap. ``level`` None
    gives the level back to the environment (RS_AI_LEVEL); ``bulk_model``
    "" means the one model answers all; ``monthly_token_cap`` 0 is no cap,
    None gives it back to the environment. Flushes; the caller commits."""
    if level is not None:
        try:
            level = levels.AiLevel(level).value
        except ValueError as e:
            raise Refused(f"There is no AI level named {level!r}") from e
    model = (bulk_model or "").strip()
    if model and not _MODEL_NAME.match(model):
        raise Refused("A model's name is letters, digits and . _ : @ - / + (120 at most)")
    if monthly_token_cap is not None and not 0 <= monthly_token_cap <= MAX_TOKEN_CAP:
        raise Refused("A month's token cap is 0 (no cap) or a positive number")
    row = _row(db)
    if row is None:
        row = AiSettingsRow(id=1)
        db.add(row)
    before = {
        "level": row.level,
        "bulk_model": row.bulk_model,
        "monthly_token_cap": row.monthly_token_cap,
    }
    row.level = level
    row.bulk_model = (model or None) if bulk_model is not None else row.bulk_model
    row.monthly_token_cap = monthly_token_cap
    row.updated_by = actor.id
    db.flush()
    after = {
        "level": row.level,
        "bulk_model": row.bulk_model,
        "monthly_token_cap": row.monthly_token_cap,
    }
    audit.record(
        db,
        action="ai_settings.level",
        entity_type="system",
        entity_id="ai-settings",
        actor=actor,
        ip=ip,
        details={k: {"from": before[k], "to": after[k]} for k in after if before[k] != after[k]},
    )


MAX_COST_CAP = 10_000_000.0


def _seat_name(value: str | None, what: str) -> str | None:
    """A seat's model as it is stored: None where the planning seat's answers."""
    name = (value or "").strip()
    if name and not _MODEL_NAME.match(name):
        raise Refused(f"The {what} model's name is letters, digits and . _ : @ - / + (120 at most)")
    return name or None


def save_models(
    db: Session,
    actor: User,
    *,
    run_model: str | None = None,
    reading_model: str | None = None,
    roles: dict[str, Any] | None = None,
    prices: dict[str, Any] | None = None,
    monthly_cost_cap: float | None = None,
    clear_cost_cap: bool = False,
    ip: str = "",
) -> None:
    """Store a model for the run seat and for the reading seat, the roles an
    administrator moved, their prices and the month's cap in money. An
    argument left None keeps what is saved; a seat given "" is answered by
    the planning seat's model again; ``roles`` and ``prices`` given whole
    replace what was saved ({} = the table's and the built-in ones);
    ``monthly_cost_cap`` 0 is no cap, and ``clear_cost_cap`` gives it back to
    the environment. Flushes; the caller commits."""
    row = _row(db)
    if row is None:
        row = AiSettingsRow(id=1)
        db.add(row)
    before = {
        "run_model": row.run_model,
        "reading_model": row.bulk_model,
        "roles": row.roles,
        "prices": row.prices,
        "monthly_cost_cap": float(row.monthly_cost_cap)
        if row.monthly_cost_cap is not None
        else None,
    }
    if run_model is not None:
        row.run_model = _seat_name(run_model, "run")
    if reading_model is not None:
        row.bulk_model = _seat_name(reading_model, "reading")
    if roles is not None:
        try:
            row.roles = routing.clean_roles(roles) or None
        except routing.BadRoles as e:
            raise Refused(str(e)) from e
    if prices is not None:
        try:
            row.prices = pricing.clean(prices) or None
        except pricing.BadPrice as e:
            raise Refused(str(e)) from e
    if clear_cost_cap:
        row.monthly_cost_cap = None
    elif monthly_cost_cap is not None:
        if not 0 <= monthly_cost_cap <= MAX_COST_CAP:
            raise Refused("A month's cap in money is 0 (no cap) or a positive amount")
        row.monthly_cost_cap = round(float(monthly_cost_cap), 2)  # type: ignore[assignment]
    row.updated_by = actor.id
    db.flush()
    after = {
        "run_model": row.run_model,
        "reading_model": row.bulk_model,
        "roles": row.roles,
        "prices": row.prices,
        "monthly_cost_cap": float(row.monthly_cost_cap)
        if row.monthly_cost_cap is not None
        else None,
    }
    audit.record(
        db,
        action="ai_settings.models",
        entity_type="system",
        entity_id="ai-settings",
        actor=actor,
        ip=ip,
        details={k: {"from": before[k], "to": after[k]} for k in after if before[k] != after[k]},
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
