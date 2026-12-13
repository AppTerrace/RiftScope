# 0035. Nothing that changes a target is sent unless two keys are held: the project's destructive authorization and the scan's own opt-in

- Status: accepted; written up on 12 December 2026 from `api/app/scanning/destructive.py`, `api/app/models.py`, `README.md` (*Non-negotiable invariants*) and `docs/plan-2026-11-26-flexible-attacker.md` (sections 3 and 4); the rule itself was decided before 21 November 2026, and its two exceptions on 26 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

The third of the README's invariants is "Non-destructive by default — data-modifying and brute-force tests require an explicit, separately-authorized opt-in" (`README.md:36`). No plan document says why the opt-in is two keys and not one. The reason is not on record.

Every later plan kept the rule. The flexible-attacker plan lists it under what does not change: "Non-destructive by default. Anything that writes needs both keys" (section 3). That plan also put two questions to the owner, who decided both as recommended on 26 November 2026 (section 4, decisions 4 and 5).

## Decision

1. The first key is the project's: `allow_destructive` (`api/app/models.py:449`). The database refuses it on a project with no Rules of Engagement on file (`api/app/models.py:330`); the comment beside the constraint says why it is there as well as in code: "so no code path can set the flag without the paperwork". Granting it is a signed-in person's act, never an API token's (record 0036).
2. The second key is the scan's: the plan opts in (`destructive=True`), and the person who approves the plan sees that it does (`api/app/scanning/destructive.py:7`).
3. Holding both relaxes one thing: the method guard of the scan's client. Without them it sends GET, HEAD and OPTIONS; with them also POST, PUT, PATCH and DELETE (`api/app/scanning/transport.py:97`). Scope, the window, the address rules and the kill switch bind every request either way (`api/app/scanning/destructive.py:10`).
4. A key that is taken back is not one a run keeps. A scan in the queue does not start (`api/app/scanning/dispatch.py:396`) and a running scan is ended at its next poll (`api/app/scanning/dispatch.py:416`).
5. Decision 4 of the plan: a POST that only reads (a search, a GraphQL query) may be sent without both keys, to a function a person marked *Only reads* in the Function Catalog and to no other (`api/app/models.py:1861`, `api/app/scanning/transport.py:2097`). A person marks it, not a token.
6. Decision 5 of the plan: reading one harmless fact to show what a flaw gives (the database's version) needs both keys and a switch of the project, off unless set (`api/app/models.py:385`).

## Consequences

- A team can hold the authorization for a project and still run every scan read-only: each plan has to ask.
- The keys are held at two levels: one for the engagement, one for each run. A plan that asks for the second without the first is refused. Whether a second person must approve a plan that holds both is the approval policy's to say (record 0036).
- What a class of test does to a target (a form sent many times, wrong passwords, files left behind) is written in the plan the approver reads.
- Record 0010 replaced "decided by the HTTP method" with an impact class every check declares; the two keys remain the condition for the two highest classes. Record 0005 put the permitted techniques into the authorization record, and record 0018 asks for a fresh confirmation before the first key is granted.
- The retest at the press of a button never carries the destructive authorization. A finding of a two-key class is retested by a plan of that one class, aimed at the finding's place and approved like any plan (`api/app/scanning/retest_plans.py:1`). The flexible-attacker plan still lists such a retest as not built (section 9, item 3.3); the code has gone past it.
