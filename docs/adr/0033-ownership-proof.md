# 0033. A target is ready only once its ownership is proved: by a DNS record, by a file on the site, or by a signed letter a second person approves

- Status: accepted; written up on 12 December 2026 from `api/app/verification.py`, `api/app/models.py` and `README.md` (*Build phases*, Phase 1); the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

The README's first invariant asks that ownership be verified before a target can be acted on (`README.md:28`). No plan document says why these three methods were chosen, or why the rule is also a constraint of the database. The reason is not on record. What follows describes what the code does.

## Decision

1. There are three ways to prove that a tester may assess a target (`api/app/verification.py:3`):
   - a TXT record at `_riftscope.<hostname>` that holds the target's token;
   - a file at `/.well-known/riftscope-challenge.txt` on the target's origin that holds the token;
   - a signed authorization letter, uploaded and then approved by somebody who may verify targets. The approval is four-eyes: neither the person who uploaded the letter nor the person who added a target it covers approves it (`api/app/routers/targets.py:1374`). One letter can cover several targets. An installation's approval policy can switch the second person off where there is nobody else to ask; the approval is then recorded as the person's own and never reads as reviewed.
2. The two automatic methods read a DNS record or one static file the owner placed. They send nothing to the application itself (`api/app/verification.py:11`).
3. The database holds the rule as well as the code. A target row cannot have the status `ready` unless its verification status is `verified` (`api/app/models.py:480`), and cannot be `verified` without a time and a method (`api/app/models.py:483`).
4. Proof by a record or a file is asked for again when a scan is approved (`api/app/verification.py:202`, called at `api/app/scanning/approval.py:144`). A letter stands: a person reviewed it.
5. One target is verified with no proof asked: the practice target that comes with an installation. The gate opens for it only in the sample project (`api/app/gate.py:28`).

## Consequences

- The gate (record 0032) reads the outcome and never the method. A fourth method would be a change to `api/app/verification.py` and to the enumeration of methods, and nothing downstream.
- A script that writes to the table directly cannot make a target ready without also writing that it was verified, when and how.
- A name that changed hands after it was verified is noticed at the next approval, not at the moment it changes. A target verified by letter is not asked again.
- An organization that cannot place a DNS record or a file (an internal host, a network range) uses the letter, which needs two people unless the approval policy says otherwise.
- Record 0005 later put the targets in scope into the project's authorization record. That record says what the signatory permitted; this one says how control of a target is shown.
