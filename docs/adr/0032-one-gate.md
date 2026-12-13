# 0032. One gate decides whether a target may be acted on, and it is asked at plan, at approval, at start and while a scan runs

- Status: accepted; written up on 12 December 2026 from `api/app/gate.py`, `README.md` (*Non-negotiable invariants*, *Build phases*, Phase 1) and `docs/scan-flow.md` section 1; the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

The first of the README's four invariants is "Authorized targets only — ownership is verified and a signed RoE is on file before any target can be acted on" (`README.md:28`). No plan document records how the rule came to be one module. The module's own opening comment gives the reason for building it before there was an engine: "the gate exists and is enforced now [...] so that when the engine arrives it cannot reach a target the gate would refuse" (`api/app/gate.py:4`).

## Decision

1. `api/app/gate.py` is the one place that says whether a target is actionable. `evaluate_target` returns the decision with its reasons (`api/app/gate.py:146`); `assert_actionable` raises with the same reasons (`api/app/gate.py:183`).
2. A target is actionable only when all of these hold: it is ready and its ownership is verified (record 0033); its project is active with a signed Rules of Engagement on file; the time is inside the project's authorization window; and the Rules of Engagement, as the project records them, cover what testing this target takes at all (port scans for a network range, private addresses for a target at one).
3. Everything that would send to a target asks the gate first, through the same function: planning a scan (`api/app/routers/scans.py:182`), approving it (`api/app/scanning/approval.py:90`), starting it from the queue (`api/app/scanning/dispatch.py:393`), every poll while it runs (`api/app/scanning/dispatch.py:413`), a retest (`api/app/scanning/retest.py:295`), a schedule that fires (`api/app/scanning/schedules.py:443`), a round of a pentest (`api/app/pentests.py:677`) and a plan an AI agent proposes (`api/app/ai/agents/planner.py:189`).
4. A mobile app target is never actionable: it is a file that was analysed, not an address (`api/app/gate.py:44`; record 0057).
5. The gate is not a licensed feature. It works the same in every edition and every licence state (`docs/licensing.md`, section 1, principle 1; record 0047).

## Consequences

- A scan approved yesterday does not start today if the window closed overnight, and a running scan ends at its next poll when the gate closes: the status is `cancelled` and what was found is kept (`docs/scan-flow.md`, sections 1 and 6).
- A new way to send to a target has one function to call, and is held to every condition the gate has and gains.
- Later records added conditions to the same gate and did not move it: the authorization record in versions (0005), a halt of one project (0006), and the sign-in hosts and the installation's own addresses (0008).
- The gate decides whether anything may be sent. Where each request may go is the scope check's (record 0034).
