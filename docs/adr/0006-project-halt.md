# 0006. The testing of one project can be halted, and resumed by a named person

- Status: accepted
- Date: 2026-12-11
- Matrix rows: A4

## Context

NIST SP 800-115 asks for both halves of a stop. Section 7.1 (Coordination), among what coordination must ensure:

> "Appropriate individuals are informed (e.g., assessors, incident response team, senior management) in the event of an incident. Should this occur, it is recommended that activities cease until the incident is addressed and the assessors are given approval to resume their activities in accordance with the assessment plan or ROE. The extent to which assessment activities should be suspended varies based on the organization and the type of incident, but in many cases the only activities suspended are those involving the systems directly involved in the incident."

Appendix B, the Rules of Engagement template, section 3.2 (Incident Handling and Response):

> "Criteria for halting the information security testing should be provided, as should details on the test team's course of action in the event that a test procedure negatively impacts the network or an adversary attacks the organization while testing is underway. […] A process for reinstating the test team and resuming testing should also be provided."

Source: NIST SP 800-115, *Technical Guide to Information Security Testing and Assessment*, September 2008, https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-115.pdf.

The audit found two stops (matrix row A4): the kill switch, which halts every scan of the installation, and Stop, which ends one scan. An installation that tests several systems for one company had nothing between them. A call from the owner of one system ("stop testing us") was answered either by stopping everybody's work or by ending scans one at a time while the queue and the schedules started new ones. Closing the project stops its scans too, and a closed project is not opened again.

## Decision

1. A project has a halt (`projects.halted_at`, `halted_by`, `halted_by_name`, `halt_reason`; migration 0079). While it is set, the gate (`api/app/gate.py:evaluate_target`) refuses every target of that project with the reason "Testing of this project is halted by NAME: REASON". The gate is the one place asked when a scan is planned, approved, started and every few seconds while it runs, so nothing else needed to learn about the halt: a running scan ends at its next request as *authorization withdrawn* and keeps what it found, a waiting one does not start, a schedule's plan is refused.
2. Halting: `POST /api/projects/{id}/halt` with a reason of 3 to 500 characters, on an active project, by anyone who may run a scan (`scans:run`). An API token may halt. Stopping only narrows what the platform does, and the person nearest the telephone is often a Tester.
3. Lifting: `DELETE /api/projects/{id}/halt`, by whoever may resume after the kill switch (`scans:resume`: a Lead or an Admin) or the person who set the halt, signed in. An API token cannot lift it. This is the "approval to resume" of section 7.1, given by a named person and written to the audit log with who had halted, when and why.
4. Both are audit events (`project.halt`, `project.resume`) in the hash chain.
5. Scans the halt ended stay ended. A person plans them again after the halt is lifted, and the plan is approved again: what was true when the first plan was approved may not be true after an incident.
6. The halt is separate from the authorization record (ADR 0005). The record is what the client permitted; the halt is the team's own brake. Lifting it never widens what may be tested.

## Consequences

- The project page says across its top that testing is halted, by whom, since when and why, to every reader, the client's viewer included.
- In a deployment with a separate worker, the worker learns of the halt at its next look at the gate, within a few seconds. The API process ends its own scans in the request that sets the halt.
- The criteria for halting and the call tree stay in the Rules of Engagement document; the product records the emergency contact (ADR 0005) and gives the control. It does not decide when to halt.
- Not done: a halt of one target alone. Stop ends a target's scan and disabling the target's schedule keeps a new one from starting; if a client's incident is narrower than the project, that is the way today.
