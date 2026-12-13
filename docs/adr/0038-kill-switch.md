# 0038. One kill switch halts all scanning: a row in the database every executor reads, and an event checked before every request

- Status: accepted; written up on 12 December 2026 from `api/app/scanning/killswitch.py`, `api/app/scanning/dispatch.py` and `docs/scan-flow.md` sections 3, 5 and 6; the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

The kill switch came with the scan workflow (migration `0004_phase3_scan_workflow_and_kill_switch`). Every plan written since lists it among what does not change (`docs/plan-2026-11-26-flexible-attacker.md`, section 3; `docs/plan-2026-11-27-model-attacker.md`, section 3). No document gives a reason for its design. The reason is not on record. What follows describes what the code does.

## Decision

1. The state is one row, `system_state` (`api/app/models.py:2721`): halted or not, by whom, when and why. The row is the source of truth (`api/app/scanning/killswitch.py:5`).
2. Each process that sends holds an event in memory, which the scan's client checks before every request (`api/app/scanning/killswitch.py:40`). A running scan therefore ends within one request of the event being set.
3. The API sets the row and its own event in the request that engages the switch (`api/app/scanning/killswitch.py:75`). A separate worker reads the row on every poll and brings its event in line (`api/app/scanning/killswitch.py:51`). On start, every process reads the row first.
4. While the switch is engaged no plan is made or approved and nothing starts. Every scan that waits in the queue ends as `killed`, so nothing starts later without a fresh approval (`api/app/scanning/dispatch.py:180`).
5. A scan that was running ends as `killed` and keeps what it had found (`docs/scan-flow.md`, section 6).
6. The switch reaches a worker only through its poll of the database. A worker whose poll has not succeeded for 60 seconds (the default) ends its own scans (`docs/scan-flow.md`, section 5, *Dead-man's switch*).
7. Resuming is a signed-in person's act, never an API token's (`api/app/routers/system.py:167`; record 0036).
8. The switch is never a licensed feature (`docs/licensing.md`, section 1, principle 1).

## Consequences

- One action stops every project's scans at once, across processes, with no message to deliver: a worker that is briefly unreachable still stops at its next poll, or by itself.
- A halt is as fast as one request in the API's own process, and as fast as one poll (a few seconds) in a worker.
- After a halt each scan has to be planned or resumed and approved again; the switch does not pause and continue.
- It stops everything. Record 0006 later added a halt for one project, which goes through the gate and leaves the others running. *Stop* ends one scan.
- An external engine is another program and does not read the switch. The process that started it stops it (record 0040).
