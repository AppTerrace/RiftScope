# Design reviews

The record of who reviewed RiftScope's design, when, against what, and who signed that the result was dealt with. It answers NIST SP 800-218 (SSDF v1.1) task PW.2.1: "Have 1) a qualified person (or people) who were not involved with the design and/or 2) automated processes instantiated in the toolchain review the software design to confirm and enforce that it meets all of the security requirements and satisfactorily addresses the identified risk information."

The task asks for a reviewer "not involved with the design". The reviews below were done inside the project, with its own tools. None is by an outside party, and none has been signed off: the last two columns are the owner's.

## Register

| Date | What was reviewed | Against | Written up in | What came of it | Reviewer independent of the design? | Signed off by, on |
|---|---|---|---|---|---|---|
| November 2026 | The whole codebase: API, scan engine, reporting, AI layer, offline bundles, web app | The code's own intent | `docs/REVIEW.md` | Part 1 fixed, part 2 added, part 3 open | **[OWNER TO FILL]** | **[OWNER TO FILL]** |
| 12 November 2026 | RiftScope and the Update Server, and their licensing | The code's own intent | `docs/review-2026-11-12.md` | Findings listed there | **[OWNER TO FILL]** | **[OWNER TO FILL]** |
| 27 November 2026 | Every operation of the product | What the standards say a penetration test is | `docs/pentest-readiness-review-2026-11-27.md` | Findings listed there | **[OWNER TO FILL]** | **[OWNER TO FILL]** |
| 11 December 2026 | RiftScope and the Update Server, read-only | The standards baseline, row by row | `docs/standards-gap-matrix.md` | 200 rows with status, evidence and gap; the roadmap | **[OWNER TO FILL]** | **[OWNER TO FILL]** |
| 12 December 2026 | Assets, actors, boundaries and threats | STRIDE at each boundary | `docs/security/threat-model.md` | 26 threats, 9 risks left for the owner | No: written by the builders of the controls | **[OWNER TO FILL]** |

Each decision record in `docs/adr/` is a design review of one decision: it states the clause, what was chosen, what was not, and what the choice does not do. The automated half of PW.2.1 is the gate (`secure-development.md`, section 5): the tests that walk every route for a permission, hold every model call to the boundary and hold every release to its checks are design rules enforced on each change.

## When a review is due

- Before a release that adds a boundary, an actor or an asset to the threat model.
- Before the first release, and then once a year, of the whole design. **[OWNER TO FILL: by whom; whether by an outside party]**
- After a root-cause note that names a design fault.

## How to record one

Add a row above, and write the review up as a dated file under `docs/` with this shape:

```
# <What was reviewed> — <date>

- Commit reviewed:
- Reviewer(s), and whether they took part in the design:
- Against which requirements and risks (rows of the gap matrix, entries of the threat model):

## Findings
One per entry: what, where (file:line), which requirement or threat it touches, how bad.

## What was decided
Per finding: fixed in <commit>, scheduled as <roadmap package>, or accepted by <name> on <date> with the reason.

## Sign-off
<name>, <role>, <date>: the findings above are dealt with as stated.
```

A finding that is accepted and not fixed is added to section 6 of the threat model with the name of who accepted it.
