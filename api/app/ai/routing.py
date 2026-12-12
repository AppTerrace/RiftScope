"""Which model answers which kind of work.

One model used to answer every role, with a second for the three that read
findings. But the roles are not one kind of work:

- **planning** — the round designer, the scan planner, the design brief. A
  few calls a pentest, each steering a whole round. The highest model an
  installation has, asked to think.
- **run** — the director, the composer, a report's summary, the triage of
  what matters most, a question asked in words (Ask). Many calls, each
  small, each checked by code.
- **reading** — a design document section by section, a specification's
  functions, fix advice and control mapping for every finding. Bulk reading
  whose answers can be checked against what was read.

Those are the three **seats**. An administrator puts a model in each (Admin →
AI settings); an empty seat is answered by the planning seat's model, so an
installation with one model works as it always did. Each seat may also
have an address of its own (``RS_AI_PLANNING_BASE_URL``, ``RS_AI_RUN_BASE_URL``,
``RS_AI_READING_BASE_URL``, set on the server): a self-hosted model inside the
network for the work that must not leave it, beside whatever answers the
rest.

Every role has a seat and an effort by default (``ROLES``), and an
administrator may move a role (``ai_roles``). The table is data a person can
read: no model picks a model.

When a model declines a request (a provider's safety classifier, which
answers an ordinary HTTP 200), the next seat up is asked once, where it holds
another model. After that the caller's built-in form answers, as it does for
any model that does not answer. A run never waits on a model.

The level (app/ai/levels.py) still says *whether* a model answers a role.
This says *which*.
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from app.ai import catalog
from app.ai.boundary import Boundary
from app.ai.providers.base import Generation, ModelRefused, Provider
from app.ai.types import AgentKind


class Seat(StrEnum):
    PLANNING = "planning"
    RUN = "run"
    READING = "reading"


# From the lowest to the highest: where a declined request goes next.
ORDER: tuple[Seat, ...] = (Seat.READING, Seat.RUN, Seat.PLANNING)

SEAT_TITLE = {
    Seat.PLANNING: "Planning",
    Seat.RUN: "Run",
    Seat.READING: "Reading",
}
SEAT_DOES = {
    Seat.PLANNING: "Plans a round and defines the attack: a few calls a pentest.",
    Seat.RUN: "Works inside a scan: many small calls, each checked by code.",
    Seat.READING: "Reads documents and findings in bulk.",
}

EFFORTS = ("", "low", "medium", "high", "xhigh", "max")


@dataclass(frozen=True)
class Role:
    key: str
    title: str
    seat: Seat
    effort: str  # "" leaves it to the model
    often: str  # how often it asks, in words a screen can show


# Roles beside the agents' own kinds.
DIRECTOR = "director"
COMPOSER = "composer"
TRIAGE_URGENT = "triage_urgent"
DESIGN_READER = "design_reader"
# A case the run seat's model gave up on, tried once more higher (off unless
# RS_AI_SECOND_TRY is set: app/ai/composer.py).
COMPOSER_AGAIN = "composer_again"
# A question a person asks about a project in words (app/ai/ask): the model
# reads the stored records through tools, and code checks what it cites.
ASK = "ask"
DESIGN_BRIEF = AgentKind.DESIGN_BRIEF.value

ROLES: tuple[Role, ...] = (
    Role(DESIGN_BRIEF, "Design brief", Seat.PLANNING, "high", "once a set of documents"),
    Role(AgentKind.ROUND_DESIGNER.value, "Round designer", Seat.PLANNING, "high", "once a round"),
    Role(AgentKind.PLANNER.value, "Scan planner", Seat.PLANNING, "high", "once a scan"),
    Role(
        AgentKind.INPUT_TESTS.value, "Input-test designer", Seat.PLANNING, "medium", "once a round"
    ),
    Role(
        COMPOSER_AGAIN,
        "Requests a model writes: a second try",
        Seat.PLANNING,
        "medium",
        "a case the first try gave up on, where the second try is on",
    ),
    Role(DIRECTOR, "Director", Seat.RUN, "low", "4 to 12 a run"),
    Role(COMPOSER, "Requests a model writes", Seat.RUN, "medium", "up to 6 steps a case"),
    Role(AgentKind.REPORTER.value, "Report summary", Seat.RUN, "medium", "once a report"),
    Role(AgentKind.APK_REVIEW.value, "Mobile app review", Seat.RUN, "medium", "once an upload"),
    Role(
        TRIAGE_URGENT,
        "Triage of High, Critical and leads",
        Seat.RUN,
        "low",
        "once a finding",
    ),
    Role(ASK, "Ask", Seat.RUN, "medium", "up to 8 calls a question"),
    Role(DESIGN_READER, "Design reading", Seat.READING, "low", "once a section of a document"),
    Role(
        AgentKind.SPEC.value,
        "Specification review",
        Seat.READING,
        "low",
        "once for each 40 functions",
    ),
    Role(AgentKind.TRIAGE.value, "Triage of the rest", Seat.READING, "low", "once a finding"),
    Role(AgentKind.REMEDIATION.value, "Fix advice", Seat.READING, "low", "once a finding"),
    Role(AgentKind.COMPLIANCE.value, "Compliance mapping", Seat.READING, "low", "once a finding"),
)
BY_KEY: dict[str, Role] = {role.key: role for role in ROLES}

# The presets an administrator is offered: a model for each seat. "" in a
# seat means the planning seat's model answers it. What a preset is called
# is said here; which models it names is data (app/ai/catalog.yaml), and a
# preset the catalog has no models for is not offered.
_PRESET_WORDS: tuple[tuple[str, str, str], ...] = (
    ("one", "One model", "The planning model answers every role."),
    (
        "balanced",
        "Balanced",
        "A high model plans, a middle one works in the scan, a small one reads.",
    ),
    ("lowest", "Lowest cost", "A middle model plans; the small one does the rest."),
)


def presets() -> list[dict[str, str]]:
    named = catalog.current().presets
    out: list[dict[str, str]] = []
    for key, title, does in _PRESET_WORDS:
        if key == "one":
            seats = {"planning": "", "run": "", "reading": ""}
        elif key in named:
            seats = dict(named[key])
        else:
            continue
        out.append({"key": key, "title": title, "does": does, **seats})
    return out


class BadRoles(ValueError):
    """A role table that names a role, a seat or an effort there is none of."""


def clean_roles(raw: object) -> dict[str, dict[str, str]]:
    """An administrator's changes to the role table, checked: ``{role:
    {"seat": …, "effort": …}}``, each member optional. A role given back its
    defaults is left out. Raises BadRoles."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise BadRoles("The role table is given for each role by its name")
    out: dict[str, dict[str, str]] = {}
    for key, value in raw.items():
        role = BY_KEY.get(str(key))
        if role is None:
            raise BadRoles(f"There is no role named {str(key)[:60]!r}")
        if not isinstance(value, dict):
            raise BadRoles(f"The role {role.key} is given a seat, an effort, or both")
        entry: dict[str, str] = {}
        seat = value.get("seat")
        if seat is not None:
            try:
                chosen = Seat(str(seat))
            except ValueError as e:
                raise BadRoles(f"There is no seat named {str(seat)[:30]!r}") from e
            if chosen != role.seat:
                entry["seat"] = chosen.value
        effort = value.get("effort")
        if effort is not None:
            if effort not in EFFORTS:
                raise BadRoles(f"There is no effort named {str(effort)[:30]!r}")
            if effort != role.effort:
                entry["effort"] = effort
        if entry:
            out[role.key] = entry
    return out


def role_of(agent: AgentKind, *, urgent: bool = False) -> str:
    """The role a proposal of ``agent`` is: its own kind, but for triage of
    what matters most (a finding rated High or Critical, or a lead)."""
    if agent == AgentKind.TRIAGE and urgent:
        return TRIAGE_URGENT
    return agent.value


def _moved(settings: Any) -> dict[str, dict[str, str]]:
    own = getattr(settings, "ai_roles", None)
    if not isinstance(own, dict):
        return {}
    try:
        return clean_roles(own)
    except BadRoles:
        return {}


def placed(settings: Any, role: str) -> tuple[Seat, str]:
    """(the seat, the effort) of ``role`` as things stand: an administrator's
    choice where there is one, else the table's. A name that is no role is
    the planning seat's, with the model's own effort."""
    base = BY_KEY.get(role)
    if base is None:
        return Seat.PLANNING, ""
    own = _moved(settings).get(role, {})
    return Seat(own.get("seat", base.seat.value)), own.get("effort", base.effort)


def _text(settings: Any, name: str) -> str:
    value = getattr(settings, name, None)
    return value.strip() if isinstance(value, str) else ""


def seat_model(settings: Any, seat: Seat) -> str:
    """The model in ``seat``: its own, or the planning seat's where it is
    empty. (``ai_bulk_model`` is the reading seat's older name.)"""
    main = _text(settings, "ai_model")
    if seat == Seat.RUN:
        return _text(settings, "ai_run_model") or main
    if seat == Seat.READING:
        return _text(settings, "ai_reading_model") or _text(settings, "ai_bulk_model") or main
    return main


def seat_address(settings: Any, seat: Seat) -> str:
    """``seat``'s own address, where the server has one ("" = the
    installation's one address, or the hosted model, as the mode says)."""
    return _text(settings, f"ai_{seat.value}_base_url")


def reading_address(settings: Any) -> str:
    """The reading seat's own address, where the server has one."""
    return seat_address(settings, Seat.READING)


def with_(settings: Any, **update: Any) -> Any:
    """``settings`` with some members changed, on a copy."""
    copier = getattr(settings, "model_copy", None)
    if callable(copier):
        return copier(update=update)
    changed = copy.copy(settings)
    for name, value in update.items():
        setattr(changed, name, value)
    return changed


@dataclass(frozen=True)
class Route:
    """Where one call goes: the settings a provider is built from, with the
    seat's model in place of the one model there was."""

    role: str
    seat: Seat
    model: str
    effort: str
    settings: Any
    # The seat's own address ("" = the installation's one).
    address: str = ""


def _seat_route(settings: Any, role: str, seat: Seat, effort: str) -> Route:
    model = seat_model(settings, seat)
    update: dict[str, Any] = {"ai_model": model}
    address = seat_address(settings, seat)
    if address:
        # A model of its own, at an address of its own: asked as a
        # self-hosted one whatever answers the other seats.
        update.update(
            ai_mode="self_hosted",
            ai_base_url=address,
            ai_api_key=getattr(settings, f"ai_{seat.value}_api_key", None),
        )
    if seat == Seat.PLANNING:
        # A call that is asked to think takes longer than one that rates a
        # finding: its own bound, never shorter than the others'.
        own = int(getattr(settings, "ai_planning_timeout_s", 0) or 0)
        usual = int(getattr(settings, "ai_timeout_s", 60) or 60)
        if own > usual:
            update["ai_timeout_s"] = own
    return Route(role, seat, model, effort, with_(settings, **update), address)


def route(settings: Any, role: str) -> Route:
    """Where a call of ``role`` goes."""
    seat, effort = placed(settings, role)
    return _seat_route(settings, role, seat, effort)


def chain(settings: Any, role: str) -> list[Route]:
    """The routes a call of ``role`` may take, in order: its seat, then —
    for a request the first declines — the next seat up that holds another
    model. At most two."""
    first = route(settings, role)
    out = [first]
    for seat in ORDER[ORDER.index(first.seat) + 1 :]:
        nxt = _seat_route(settings, role, seat, first.effort)
        if (nxt.model, nxt.address) != (first.model, first.address):
            out.append(nxt)
            break
    return out


STAYED_INSIDE = (
    "It was not put to the model outside the installation: what this request carries stays inside."
)


@dataclass
class Asked:
    """One answered call: what the model gave, where it was asked, and which
    models declined before it."""

    gen: Generation
    route: Route
    refusals: list[dict[str, str]] = field(default_factory=list)
    # What the boundary masked on the way out, by kind (app/ai/boundary.py).
    masked: dict[str, int] = field(default_factory=dict)
    # (system, user) as the backend was sent them, after that masking.
    sent: tuple[str, str] = ("", "")

    def usage(self) -> dict[str, int]:
        """The call's token counts, with how many models declined first."""
        out = {
            k: v
            for k, v in (self.gen.usage or {}).items()
            if isinstance(v, int) and not isinstance(v, bool)
        }
        if self.refusals:
            out["refusals"] = len(self.refusals)
        return out


def ask(
    settings: Any,
    role: str,
    build: Callable[[Any], Provider],
    system: str,
    user: str,
    *,
    boundary: Boundary,
    max_tokens: int,
    timeout_s: int | None = None,
    **more: Any,
) -> Asked:
    """Ask the model of ``role``'s seat; where it declines, the next seat up,
    once. ``build`` makes a provider from a route's settings (the caller's
    own ``model_provider``, so a test's stand-in is the one asked).

    ``boundary`` (app/ai/boundary.py) is not optional: what is sent is
    cleaned by it inside the provider call (app/ai/providers/guard.py), and
    it says whether a request a model inside the installation declined may
    be put to one outside. Where it may not, the refusal stands
    (``.stayed_inside`` on the error) and the caller's built-in form answers.

    ``timeout_s`` bounds each attempt (the route's own bound where it is
    shorter). ``more`` is handed to ``generate`` where the provider takes it
    (``schema``, ``fixed``). Raises what the provider raises; a refusal by
    the last route is raised with every refusal on it (``.refusals``)."""
    from app.ai.providers import guarded, leaves

    refusals: list[dict[str, str]] = []
    routes = chain(settings, role)
    inside = not leaves(routes[0].settings)
    declined: ModelRefused | None = None
    for position, at in enumerate(routes):
        if declined is not None and inside and leaves(at.settings) and not boundary.may_leave:
            # The model inside the installation declined. What the call
            # carries was meant to stay inside, and does: the refusal stands,
            # and says why no other model was asked.
            kept = ModelRefused(f"{declined} {STAYED_INSIDE}")
            kept.refusals = refusals  # type: ignore[attr-defined]
            kept.stayed_inside = True  # type: ignore[attr-defined]
            raise kept from declined
        provider = guarded(build(at.settings), at.settings)
        bound = int(getattr(at.settings, "ai_timeout_s", 60) or 60)
        extras: dict[str, Any] = {}
        if at.effort and provider.takes_effort:
            extras["effort"] = at.effort
        for name, value in more.items():
            if not value or name not in getattr(provider, "takes", ()):
                continue
            if name == "fixed" and at.seat == Seat.PLANNING:
                # A call that comes once a round finds nothing kept from the
                # last one, and writing to a cache costs more than not.
                continue
            extras[name] = value
        try:
            gen = provider.generate(
                system,
                user,
                boundary=boundary,
                max_tokens=max_tokens,
                timeout_s=max(1, min(bound, timeout_s) if timeout_s else bound),
                **extras,
            )
        except ModelRefused as e:
            refusals.append(
                {
                    "role": role,
                    "seat": at.seat.value,
                    "model": str(provider.info.model)[:120],
                    "says": str(e)[:300],
                }
            )
            if position == len(routes) - 1:
                e.refusals = refusals  # type: ignore[attr-defined]
                raise
            declined = e
            continue
        sent = getattr(provider, "last_sent", None)
        return Asked(
            gen,
            at,
            refusals,
            dict(provider.last_hits),
            sent if isinstance(sent, tuple) and len(sent) == 2 else ("", ""),
        )
    raise AssertionError("a role has at least one route")  # pragma: no cover


def describe(settings: Any) -> dict[str, Any]:
    """The seats and the role table as the settings screen shows them."""
    main = seat_model(settings, Seat.PLANNING)
    seats = []
    for seat in (Seat.PLANNING, Seat.RUN, Seat.READING):
        model = seat_model(settings, seat)
        own = model if seat == Seat.PLANNING else ""
        if seat == Seat.RUN:
            own = _text(settings, "ai_run_model")
        elif seat == Seat.READING:
            own = _text(settings, "ai_reading_model") or _text(settings, "ai_bulk_model")
        seats.append(
            {
                "seat": seat.value,
                "title": SEAT_TITLE[seat],
                "does": SEAT_DOES[seat],
                # What an administrator put in it ("" = the planning seat's).
                "own": own,
                "model": model or main,
                "own_address": bool(seat_address(settings, seat)),
            }
        )
    roles = []
    for role in ROLES:
        seat, effort = placed(settings, role.key)
        roles.append(
            {
                "role": role.key,
                "title": role.title,
                "often": role.often,
                "seat": seat.value,
                "effort": effort,
                "default_seat": role.seat.value,
                "default_effort": role.effort,
                "moved": (seat, effort) != (role.seat, role.effort),
                "model": seat_model(settings, seat),
            }
        )
    return {"seats": seats, "roles": roles, "presets": presets()}


def models_in_use(settings: Any) -> list[str]:
    out: list[str] = []
    for seat in (Seat.PLANNING, Seat.RUN, Seat.READING):
        model = seat_model(settings, seat)
        if model and model not in out:
            out.append(model)
    return out
