# 0053. A person may approve the limits of a pentest once; inside them the system starts each round through the same approvals a click calls

- Status: accepted; written up on 12 December 2026 from `docs/plan-2026-11-26-flexible-attacker.md` (section 4, decision 3; item 4.2; section 9) and `api/app/engagements.py`; the decision itself was taken on 26 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

A pentest is a chain of rounds, each an ordinary scan, and a person approved each one, twice: the proposal for the round, then its plan (record 0036). The plan of 26 November 2026 put the question of what a person approves: "Each round, as today; or an engagement's limits once" (section 4, decision 3). The owner chose the engagement, with one approver.

The module's opening comment gives the reason: approving each round "is the right rule for a round that does something new, and a slow one for the tenth round of a pentest whose every round does what the first was approved to do" (`api/app/engagements.py:1`).

## Decision

1. An engagement states the limits of one pentest (`api/app/models.py:1995`): the most rounds and the most requests in all; whether a round may carry both keys; which families a round may hold; the most a model does; and when it stops by itself (a Critical finding proven, a last day).
2. A signed-in person approves it, once. An API token cannot (`api/app/routers/pentests.py:550`).
3. Inside the limits the system designs and starts the next round (`api/app/engagements.py:266`). The proposal and the plan are approved as the person who approved the engagement, "by the same two functions a person's click calls". Nothing is skipped: the gate, the license, the destructive grant, the approval policy, the queue and the kill switch are asked for every round.
4. A round that needs anything the engagement was not given pauses it, with the reason, and a person decides: a family not in it, both keys where it has none, a second approver the policy asks for, a gate that is shut.
5. Changing the limits clears the approval (`api/app/engagements.py:108`).
6. The target's addresses are kept at approval. Where the name later resolves to others, the engagement pauses before anything is sent (`api/app/engagements.py:182`).
7. The engagement does not replace the project's destructive authorization. Both keys of record 0035 are still needed for anything that changes the target.
8. With no model, the built-in round designer runs it (record 0049).

## Consequences

- A pentest of several rounds needs a person once, and again only when a round would go beyond what was approved.
- The record of who approved each round names the person who approved the engagement. The rounds were approved ahead of time, by that person, for those limits.
- An engagement is a wider grant than a plan: a person approves limits and not each request list. The pause rules of point 4 are what keeps a round inside them.
- The code is narrower than the plan's item 4.2, and the plan's progress table says so (section 9). Not built: budgets in hours, model tokens and money; stop rules for a rate of errors or for a target slowing down; accounts and kept-out paths stated in the engagement. Ownership is not proved again at approval; the gate is asked for every round instead.
- An engagement is also where a person allows a model to write requests for its rounds, where the project allows it at all (`api/app/engagements.py:81`; record 0054).
