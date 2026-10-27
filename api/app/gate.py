"""The hard authorization gate.

This is the single chokepoint every downstream actor must pass before anything
touches a target. In Phase 1 there is no scan engine yet, but the gate exists
and is enforced now (see /api/targets/{id}/gate and the guarded preflight
action), so that when the engine arrives it cannot reach a target the gate
would refuse.

A target is actionable only when ALL hold:
  - the target is 'ready' and ownership is 'verified';
  - its engagement is 'active' with a signed RoE on file;
  - the current time is inside the engagement's authorization window.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime

from app.enums import EngagementStatus, TargetStatus, VerificationStatus
from app.models import Target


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
    """Pure decision function. Requires target.engagement to be loaded."""
    now = now or datetime.now(UTC)
    reasons: list[str] = []
    eng = target.engagement

    if target.status != TargetStatus.READY:
        reasons.append("Target is not marked ready")
    if target.verification_status != VerificationStatus.VERIFIED:
        reasons.append("Target ownership is not verified")
    if eng is None:
        reasons.append("Target has no engagement")
    else:
        if eng.status != EngagementStatus.ACTIVE:
            reasons.append("Engagement is not active")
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
