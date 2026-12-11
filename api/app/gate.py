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
  - the current time is inside the project's authorization window;
  - nobody has halted the project's testing (``POST /projects/{id}/halt``,
    lifted again by a Lead, an Admin or whoever set it);
  - the RoE, as the project records it, covers what testing this target takes
    at all: port scans for a network range, private addresses for a target at
    one, the cloud metadata address for that address (see ``roe_needs``).
  - the project's authorization record (app/authorization.py) says the same:
    there is a version in force, the project's window and switches are inside
    it, its signed document is the one on file, the target is in its scope at
    the address recorded and is not out of scope, and the time is inside its
    window and its hours of the day. The project's own row says what the team
    switched on; the record says what the signatory permitted in writing, and
    a row that goes beyond it, whatever wrote it, opens nothing.

One project goes without a signed RoE: the sample project (app/practice.py),
which the system makes around the practice target that comes with the
install. For it the gate asks, in the RoE's place, that the target be that
practice target at the address the install is configured with now; and a
target verified as the practice target is refused in any other project.
"""

import ipaddress
from dataclasses import dataclass, field
from datetime import UTC, datetime

from app import authorization, practice
from app.enums import ProjectStatus, TargetStatus, TargetType, VerificationStatus
from app.models import Target
from app.scanning.policy import ip_category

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


def halted_reason(project) -> str:
    """What the gate says while a project's testing is halted."""
    who = f" by {project.halted_by_name}" if project.halted_by_name else ""
    why = f": {project.halt_reason}" if project.halt_reason else ""
    return f"Testing of this project is halted{who}{why}"


class TargetNotActionable(Exception):
    """Raised when something downstream tries to act on a non-actionable target."""

    def __init__(self, reasons: list[str]) -> None:
        self.reasons = reasons
        super().__init__("; ".join(reasons))


@dataclass(frozen=True)
class GateDecision:
    actionable: bool
    reasons: list[str] = field(default_factory=list)


# What the Rules of Engagement must cover before a target can be tested at all.
# The project records what its signed RoE covers (allow_port_scan,
# allow_private_ips, allow_metadata_ip); without it every connection would be
# refused (the egress policy) or the scan refused outright (a network range,
# which is nothing but a port scan), so the gate says so up front.
PORT_SCANS = "port_scans"
PRIVATE_ADDRESSES = "private_addresses"
METADATA_ADDRESS = "metadata_address"

ROE_REASONS = {
    PORT_SCANS: "The Rules of Engagement do not cover port scans, and scanning a range is one",
    PRIVATE_ADDRESSES: (
        "The Rules of Engagement do not cover private addresses, and this target has one"
    ),
    METADATA_ADDRESS: (
        "The Rules of Engagement do not cover the cloud metadata address, and this target is it"
    ),
}

# The categories the egress policy refuses unless the RoE covers private addresses.
_PRIVATE_CATEGORIES = ("private", "loopback", "link-local", "reserved")


def _address_category(target: Target) -> str | None:
    """The egress policy's category of the address a target is written as (a
    range by its first address, as when it is added), or None for a public
    address or a name: what a name resolves to is only known at scan time."""
    host = target.hostname.strip().strip("[]")
    try:
        if target.type == TargetType.NETWORK_RANGE:
            host = str(ipaddress.ip_network(host, strict=False).network_address)
        else:
            ipaddress.ip_address(host)
    except ValueError:
        return None
    category = ip_category(host)
    return category if category in (*_PRIVATE_CATEGORIES, "metadata") else None


def roe_needs(target: Target) -> list[str]:
    """What the RoE must cover for this target to be tested at all, whether or
    not its project records that it does: PORT_SCANS for a network range,
    PRIVATE_ADDRESSES or METADATA_ADDRESS for a target written as such an
    address. A mobile app is never sent anything, so it needs nothing."""
    if target.type == TargetType.MOBILE_APP:
        return []
    needs = [PORT_SCANS] if target.type == TargetType.NETWORK_RANGE else []
    category = _address_category(target)
    if category == "metadata":
        needs.append(METADATA_ADDRESS)
    elif category is not None:
        needs.append(PRIVATE_ADDRESSES)
    return needs


def roe_gaps(target: Target) -> list[str]:
    """Of ``roe_needs``, what the project does not record its RoE as covering."""
    eng = target.project
    if eng is None:
        return []
    covered = {
        PORT_SCANS: eng.allow_port_scan,
        PRIVATE_ADDRESSES: eng.allow_private_ips,
        METADATA_ADDRESS: eng.allow_metadata_ip,
    }
    return [need for need in roe_needs(target) if not covered[need]]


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
        if eng.roe_document_id is None and not eng.is_sample:
            reasons.append("No signed Rules of Engagement on file")
        if now < eng.window_start:
            reasons.append("Before the authorization window opens")
        if now >= eng.window_end:
            reasons.append("After the authorization window has closed")
        if eng.halted_at is not None:
            reasons.append(halted_reason(eng))
        reasons.extend(ROE_REASONS[gap] for gap in roe_gaps(target))
        # What the signatory permitted, in writing (app/authorization.py): the
        # project's own fields are held inside it, and so is this target.
        if eng.status == ProjectStatus.ACTIVE:
            reasons.extend(authorization.gate_reasons(eng, target, now))
    # The sample project acts on the practice target only, and the practice
    # target is acted on in the sample project only.
    reasons.extend(practice.gate_reasons(target))

    return GateDecision(actionable=not reasons, reasons=reasons)


def assert_actionable(target: Target, now: datetime | None = None) -> None:
    decision = evaluate_target(target, now)
    if not decision.actionable:
        raise TargetNotActionable(decision.reasons)
