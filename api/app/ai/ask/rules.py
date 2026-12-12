"""Whether a question may be answered here and now, and by which model.

Ask has no built-in form: where no model may answer, nothing answers, and
the reason is said with the setting that would change it. The rules are the
ones the other agents keep, in this order:

1. the AI layer is on (``RS_AI_ENABLED``) and its configuration holds for
   this host: ``RS_AIR_GAPPED=true`` refuses the hosted model as it does for
   every agent (app/ai/providers);
2. a model is configured (the built-in proposer answers no question);
3. the licence includes model-backed work (``ai.models``);
4. the installation's AI level is Half or Full, and so is the project's own
   (app/ai/levels.py ``answers``; a project never has more than the
   installation);
5. the month's cap is not used up (app/ai/service.py ``month_spend``).

Which model answers is the role table's (app/ai/routing.py, the role
``ask``): an administrator may move Ask to another seat.

What a target's design document says is the customer's. It is read by a
model outside the installation only where the project says so
(``projects.allow_design_to_model``), the rule the design reader keeps
(app/design/reader.py). :attr:`Standing.design_withheld` says whether the
tools must hold it back from this model.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app import entitlements
from app.ai import levels, routing, service
from app.ai.providers import (
    MODEL_MODES,
    AiConfigError,
    AiMode,
    current_mode,
    public_address_of,
)
from app.models import Project

READY = "ready"
DISABLED = "disabled"
MISCONFIGURED = "misconfigured"
NO_MODEL = "no_model"
NOT_LICENSED = "not_licensed"
LEVEL = "level"
PROJECT_LEVEL = "project_level"
CAP = "cap"

# Where a person changes each of them, as the screens name the place.
_AI_SETTINGS = "Admin → AI settings"
_SETTING = {
    DISABLED: "RS_AI_ENABLED, on the server",
    MISCONFIGURED: _AI_SETTINGS,
    NO_MODEL: f"{_AI_SETTINGS}: choose a hosted or a self-hosted model",
    NOT_LICENSED: "Admin → License",
    LEVEL: f"{_AI_SETTINGS}: set the AI level to Half or Full",
    PROJECT_LEVEL: "The project's AI level (Edit project): Half or Full",
    CAP: f"{_AI_SETTINGS}: the month's cap",
}


@dataclass(frozen=True)
class Standing:
    """How Ask stands for one project now."""

    state: str
    # Why nothing answers, in words a screen shows ("" when ready).
    says: str = ""
    # The setting that would change it.
    setting: str = ""
    mode: str = ""
    model: str = ""
    seat: str = ""
    level: str = ""
    # The model is outside the installation: a hosted one, or a self-hosted
    # one at a public address.
    leaves_installation: bool = False
    # What the design document says is held back from this model.
    design_withheld: bool = False
    # The settings a provider is built from and the effort it is asked with
    # (None unless ready).
    route: routing.Route | None = None

    @property
    def ready(self) -> bool:
        return self.state == READY


def _no(state: str, says: str, **known: Any) -> Standing:
    return Standing(state, says, _SETTING[state], **known)


def _cap_says(month: dict) -> str:
    own = month.get("project") or {}
    if own.get("reached"):
        if own.get("cost_cap") and own.get("cost", 0) >= own["cost_cap"]:
            spent = f"this project's cap of US${own['cost_cap']:,.2f} a month is used up"
        else:
            spent = f"this project's token cap of {own.get('cap', 0):,} a month is used up"
        return (
            f"{spent}: no question about this project is answered until the month ends "
            "or the cap is raised"
        )
    cap, cost_cap = month.get("cap") or 0, month.get("cost_cap") or 0
    if cost_cap and month.get("cost", 0) >= cost_cap:
        spent = f"the month's cap of US${cost_cap:,.2f} is used up"
    else:
        spent = f"the month's token cap of {cap:,} is used up"
    return f"{spent}: no question is answered until the month ends or the cap is raised"


def stand(db: Session, project: Project) -> Standing:
    """Whether a question about ``project`` would be answered now, by which
    model, and — where not — why. Reads; asks no model."""
    settings = service.settings_for(db)
    try:
        if current_mode(settings) == AiMode.DISABLED:
            return _no(DISABLED, "the AI layer is switched off on this installation")
        at = routing.route(settings, routing.ASK)
        mode = current_mode(at.settings)
    except AiConfigError as e:
        return _no(MISCONFIGURED, str(e)[:400])
    if mode not in MODEL_MODES:
        return _no(
            NO_MODEL,
            "no model is configured: the built-in proposer answers no questions",
            mode=mode.value,
        )
    known: dict[str, Any] = {"mode": mode.value, "model": at.model, "seat": at.seat.value}
    ent = entitlements.current(db)
    if not ent.has(entitlements.Feature.AI_MODELS):
        block = entitlements.feature_block(ent, entitlements.Feature.AI_MODELS)
        return _no(NOT_LICENSED, str(getattr(block, "message", block)), **known)

    most = levels.parse(getattr(settings, "ai_level", None))
    answer = levels.answers(most)
    if not answer.model:
        return _no(LEVEL, f"this installation: {answer.why}", level=most.value, **known)
    level = service.level_for(db, settings, project.id)
    answer = levels.answers(level)
    if not answer.model:
        return _no(PROJECT_LEVEL, f"this project: {answer.why}", level=level.value, **known)

    month = service.month_spend(db, settings, project.id)
    if month["reached"]:
        return _no(CAP, _cap_says(month), level=level.value, **known)

    leaves = mode == AiMode.HOSTED or bool(public_address_of(at.settings.ai_base_url or ""))
    return Standing(
        READY,
        level=level.value,
        leaves_installation=leaves,
        design_withheld=leaves and not bool(project.allow_design_to_model),
        route=at,
        **known,
    )
