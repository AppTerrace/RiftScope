# 0042. A scan keeps one line for every request; a whole request and its answer are kept only as proof of a finding, masked and cut to size

- Status: accepted; written up on 12 December 2026 from `docs/plan-2026-11-21.md` (item 2), `docs/plan-2026-12-10-next-features.md` (section 9, decision 6), `api/app/scanning/exchanges.py` and `api/app/models.py`; the request log was decided before 21 November 2026, the proof of a finding on 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

A scan sends requests to a system that belongs to someone else, and the answers can hold that system's data. Two needs pull apart: a record of everything that was sent, and as little of the client's data stored as possible.

The request log came first. The plan of 21 November 2026 describes it: "The request log keeps method, address and status: no headers, no body, no answer" (`docs/plan-2026-11-21.md`, item 2). The same item added the proof of a finding.

## Decision

1. Every request a scan sends, and every request the policy refuses, is one row: method, address, whether it was allowed, the reasons if not, status and time taken (`api/app/models.py:951`). No headers and no bodies. An external engine's requests are in the log as the scope proxy saw them (record 0040).
2. A whole request and its answer are stored only when a finding is, as its proof (`api/app/models.py:1511`). The scan's client keeps the last exchanges of a run in memory; "nothing of them is stored until a finding is" (`api/app/scanning/exchanges.py:1`).
3. Before an exchange is stored it is masked, then cut: headers that carry a session always, then the passes that evidence gets. The limits are those of the plan: three exchanges for a finding (`api/app/scanning/exchanges.py:50`), 8 KiB of request body (`api/app/scanning/exchanges.py:43`), 16 KiB of answer, 4 KiB of headers, and a ceiling for one scan.
4. A screenshot is kept only where the project has switched it on (`api/app/models.py:419`). The plan gives the reason: "A picture cannot be masked the way text is. Blanking known secrets and password fields is best effort; a page can show personal data" (`docs/plan-2026-11-21.md`, item 2, and section 4, decision 3).
5. No model is shown a stored exchange (`docs/plan-2026-11-21.md`, item 2).
6. Keeping every request and answer of a scan was put as a question on 10 December 2026 and recommended against: "It multiplies what is stored of a client's system and what must be masked" (`docs/plan-2026-12-10-next-features.md`, section 9, decision 6). The code keeps to that.

## Consequences

- The request log can answer what was sent, where and when, and what was refused. It cannot show what a request carried or what came back.
- A finding can be shown again and sent again from its proof. A request that led to no finding cannot.
- What is stored of a client's system grows with the number of findings, not with the number of requests.
- One sentence of the plan is no longer followed: "The newest scan's proof replaces the older." Record 0011 decided that the earlier proof is kept and marked as superseded, and nothing is deleted.
- A view of requests across scans (Part D of the plan of 10 December 2026) reads these lines; it has no bodies to show.
