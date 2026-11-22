"""The hard authorization gate.

This is the single chokepoint every downstream actor must pass before anything
touches a target. In Phase 1 there is no scan engine yet, but the gate exists
and is enforced now (see /api/targets/{id}/gate and the guarded preflight
action), so that when the engine arrives it cannot reach a target the gate
would refuse.

A mobile app target is never actionable: it has no address to send traffic to.
Any other target is actionable only when ALL hold:
  - the target is 'ready' and ownership is 'verified';
  - its project is 'active' with a signed RoE on file;
  - the current time is inside the project's authorization window.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime

from app.enums import ProjectStatus, TargetStatus, TargetType, VerificationStatus
from app.models import Target

# A mobile app target is a file that was analysed, not an address. Nothing that
# sends traffic may act on it, whatever state it is in, so the gate never opens.
MOBILE_APP_REASON = (
    "A mobile app is analysed from its APK or IPA; it is not scanned over the network"
)


# A network range has hosts, not an application: what is about one application
# (a function catalog, a login, a Focus plan) does not apply to it.
NETWORK_RANGE_REASON = (
    "A network range has no application: it is scanned for its hosts and their services only"
)


class TargetNotActionable(Exception):
    """Raised when something downstream tries to act on a non-actionable target."""

    def __init__(self, reasons: list[str]) -> None:
        self.reasons = reasons
        super().__init__("; ".join(reasons))


@dataclass(frozen=True)
class GateDecision:
    actionable: bool
    reasons: list[str] = field(default_factory=list)


def evaluate_target(target: Target, now: datetime | None = None) -> GateDecision:
    """Pure decision function. Requires target.project to be loaded."""
    if target.type == TargetType.MOBILE_APP:
        return GateDecision(actionable=False, reasons=[MOBILE_APP_REASON])
    now = now or datetime.now(UTC)
    reasons: list[str] = []
    eng = target.project

    if target.status != TargetStatus.READY:
        reasons.append("Target is not marked ready")
    if target.verification_status != VerificationStatus.VERIFIED:
        reasons.append("Target ownership is not verified")
    if eng is None:
        reasons.append("Target has no project")
    else:
        if eng.status != ProjectStatus.ACTIVE:
            reasons.append("Project is not active")
        if eng.roe_document_id is None:
            reasons.append("No signed Rules of Engagement on file")
        if now < eng.window_start:
            reasons.append("Before the authorization window opens")
        if now >= eng.window_end:
            reasons.append("After the authorization window has closed")

    return GateDecision(actionable=not reasons, reasons=reasons)


def assert_actionable(target: Target, now: datetime | None = None) -> None:
    decision = evaluate_target(target, now)
    if not decision.actionable:
        raise TargetNotActionable(decision.reasons)
