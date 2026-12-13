# 0043. The audit log is one table that can only be added to, each entry carrying the hash of the one before

- Status: accepted; written up on 12 December 2026 from `api/app/audit.py`, `api/app/models.py` and `api/alembic/versions/0002_phase1_engagement_authorization_core.py`; the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

RiftScope acts on other people's systems on the word of named people: who authorized a project, who approved a scan, who accepted a risk. The audit log is the record of those acts, and it came with the first migration that held any of them.

No plan document gives a reason for the form. The module's opening comment says what the form gives: "a tamper-evident chain", and that going round the database's refusal "requires superuser DDL, which /api/audit/verify would still detect as a broken chain" (`api/app/audit.py:1`).

## Decision

1. Audit entries are rows of one table, `audit_log` (`api/app/models.py:583`), in the same database as everything else (record 0031).
2. An entry is written by one function, `record`, inside the transaction of the act it records (`api/app/audit.py:101`). The act and its entry are committed together or not at all.
3. Each entry's hash is the SHA-256 of the previous entry's hash and its own content in a canonical form (`api/app/audit.py:97`). The first entry follows a fixed starting value.
4. Writers take one advisory lock for the length of the transaction, so the chain has one order (`api/app/audit.py:119`).
5. The database refuses UPDATE, DELETE and TRUNCATE on the table by triggers (`api/alembic/versions/0002_phase1_engagement_authorization_core.py:277`).
6. Verifying walks the chain and recomputes every hash; it reports the first entry that does not match (`api/app/audit.py:261`).
7. An act done through an API token says so in its entry, set in `record` itself, "so no route has to remember it" (`api/app/audit.py:114`).

## Consequences

- An entry cannot be changed or removed by an ordinary statement. A database account that may drop or disable the triggers can do it, and the chain then fails to verify from that entry on.
- The chain is one for the installation. The plan of 21 November 2026 says so as a limit: "A project's entries are a part of it and cannot be verified alone" (`docs/plan-2026-11-21.md`, item 8).
- Every audited act waits for one lock: audit writes across the whole installation happen one after another.
- A chain shows that entries were not altered after the fact. It does not show that the newest entries were not cut off, or that the whole log was not rebuilt. Record 0012 added signed checkpoints for that.
- Because nothing can be deleted, an entry may hold nothing that would later have to be erased. Record 0019 decided what an entry holds of a person (an id and a pseudonym, no address).
