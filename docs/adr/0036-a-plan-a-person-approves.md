# 0036. A scan is a plan first; a signed-in person approves it, and an API token never approves or grants anything

- Status: accepted; written up on 12 December 2026 from `api/app/scanning/approval.py`, `api/app/scanning/plan_basis.py`, `api/app/deps.py` and `docs/scan-flow.md` section 1; the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

The README states the product in its first paragraph: "A person decides each step: every round is a plan somebody approves before anything is sent" (`README.md:6`). The plans written later list it under what does not change: "A person authorizes before anything is sent" (`docs/plan-2026-11-26-flexible-attacker.md`, section 3) and "A person approves before anything is sent, and no API token can" (`docs/plan-2026-11-27-model-attacker.md`, section 3).

The code gives two reasons of its own. Of tokens: "so a pipeline can plan and read but never approve" (`api/app/deps.py:175`). Of the plan's fingerprint: "A reviewer who approved 26 requests without a session would otherwise find that 176 were sent with one, because the lists and the target changed while the scan waited" (`api/app/scanning/plan_basis.py:8`).

## Decision

1. Asking for a scan makes a plan and sends nothing. The plan says what would run, at what rate and under which limits. It waits in the state `awaiting_approval` (`docs/scan-flow.md`, section 1).
2. A plan becomes a run in one place, `approve` (`api/app/scanning/approval.py:77`). Every way of approving comes there and is held to the same checks in the same order: the kill switch, the gate, whether the plan still says what would run, the licence, the destructive grant, and a second person where the approval policy asks for one.
3. A plan freezes what it can: the rate, the request budget, the timeouts, the checks, the addresses it is scoped to. For what it cannot copy (the probe lists, the header rules, the target's settings and credentials, the templates) it carries a fingerprint taken when it is made (`api/app/scanning/plan_basis.py:340`). The fingerprint is taken again at approval and at start; where it differs the plan is refused as changed and has to be made again (`api/app/scanning/plan_basis.py:401`).
4. The approval policy is a setting of the installation: anyone who may run scans approves, or a second person must, for plans that hold both keys or for all (`api/app/scanning/settings.py:189`). Where it applies, the person who planned a scan is not the one who lets it run (`api/app/scanning/approval.py:58`).
5. Approving and granting are a signed-in person's. One dependency, `require_human`, refuses a request made with an API token (`api/app/deps.py:169`). It stands on approving and rejecting a plan (`api/app/routers/scans.py:521`), an ownership letter and an AI proposal; on accepting a risk, activating a project, granting the destructive authorization, resuming after the kill switch, managing users and creating tokens.
6. A token may plan and may read. What it plans waits for a person like any other plan.

## Consequences

- Automation can prepare everything and decide nothing: a pipeline's scan is in the approvals inbox until somebody presses the button.
- A change to the scan configuration or to a target's settings after a plan was made costs a new plan. A plan cannot be made today to run next month whatever happens in between.
- Whether one person may plan and approve alone is a choice of the installation; the default for scan plans is that one may (`api/app/scanning/settings.py:112`).
- Later records put more routes behind the same dependency: the sign-off of a finding (0013), the AI settings (0015), and with a fresh confirmation three actions that cannot be taken back (0018). An engagement (record 0053) is one approval given ahead of time for several rounds, by a person.
