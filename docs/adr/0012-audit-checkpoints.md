# 0012. The audit log is checkpointed with a signature, a released report has a signed manifest, and the application can have a database role that cannot rewrite the log

- Status: accepted (third and last part of roadmap package P0-6)
- Date: 2026-12-11
- Matrix rows: A7, D5b

## Context

The gap matrix cites ASVS 5.0.0 V16.4.2 for row A7 as "logs are protected from unauthorized access and cannot be modified".

The audit log was a SHA-256 hash chain with triggers that reject UPDATE, DELETE and TRUNCATE. Two things were open:

1. A hash chain holds against a change that leaves the later hashes alone. Whoever can write to the table can change an entry and recompute every later hash. The chain that is left is a valid chain, and the verify route passed it.
2. The application connects as the role that owns the tables (in the shipped compose files, a superuser). That role can switch the triggers off. So "whoever can write to the table" included anyone who got to run SQL as the application.

Nothing verified the chain unless a person pressed the button.

## Decision

### Signed checkpoints

1. A table, `audit_checkpoints` (migration 0083, within the approved M3). A checkpoint is a statement and a signature. The statement says: its number, the time, the id and hash of the newest audit entry, how many entries there were up to it, whether the chain verified and from where it was walked, the first bad entry if it did not, the link to the checkpoint before it, and the fingerprint of the key. It is stored as the exact text that was signed (compact JSON, sorted keys).
2. The signature is Ed25519, made with the installation's signing key (`app/installation_key.py`). The key's seed is derived from `RS_SECRET_KEY` with HKDF-SHA-256 under a label of its own. The private key exists in memory only; it is not in the database. Every statement signed with it names what it is (`what`), so a manifest cannot be passed off as a checkpoint.
3. The hourly sweep writes a checkpoint when the log has grown, and at least once in 24 hours when it has not. It walks the whole chain at least once in 24 hours, and otherwise only the entries since the newest checkpoint, after checking that the entry that checkpoint signed still has the signed hash. A chain found broken is signed as found, and is walked whole every time after.
4. Each checkpoint is also an entry of the audit log (`audit.checkpoint`, with the signature). It is exported and forwarded with the rest, so a copy of the signature leaves the database where the operator forwards the log.
5. The verify route (`GET /api/audit/verify`) now recomputes the chain and holds every checkpoint against it: the signature, the key, the link to the checkpoint before, and that the log still has, at the entry the checkpoint signed, the hash it signed and as many entries before it. `ok` is both; `chain_ok` is the chain alone.
6. A checkpoint is accepted only if it was signed with this installation's key, or with a key whose fingerprint the operator listed in `RS_AUDIT_CHECKPOINT_KEYS` (the keys of earlier secrets). A checkpoint validly signed with any other key is reported, not accepted.
7. The table is append-only by triggers, as the log is.
8. The system check has a row for the newest checkpoint: none yet, stale, not signed here, or not matching the log. `GET /api/audit/checkpoints` lists them with statement and signature, and `GET /api/audit/checkpoints/key` gives the public key and its fingerprint.

### The signed manifest of a released report

A report's digest (ADR 0011) shows that a file is the stored one, not who vouches for it.

- `GET /api/reports/{id}/manifest` returns a statement signed with the same key: the report's kind, format, language, version and file name, the SHA-256 and size of its file, who generated and who released it and when (names, not addresses: it is handed to the client), the version it replaces with that version's digest, and the ids and hashes of the audit entries of its generation and its release.
- Before it is signed, the report's row is held against the audit entry of its generation, and the stored file against the row. A file and its digest changed together pass the check at download; they do not pass this one, and the audit log gets `report.changed`.
- Only a released report has one. It is made when asked for and not stored; asking for it is written to the audit log (`report.manifest`).
- The audit pack carries the manifest beside each released report, or says why none was signed.
- `docs/guide/using.md` prints a check that needs the file, the manifest and the installation's key fingerprint, and nothing from the installation. A test runs it as printed.

A manifest says which file was released, by whom and when. It says nothing about whether the report is right. A report generated before digests were recorded has an audit entry without a digest; its manifest says so (`recorded_the_digest: false`).

### A database role for the application

9. `python -m app.dbroles grant <role>` gives a second role the application's rights: read and write rows, read and append only on `audit_log`, `audit_checkpoints` and `authorizations`, read only on `alembic_version`. The role owns nothing, so it cannot switch a trigger off, change the schema or drop a table.
10. `RS_MIGRATION_DATABASE_URL` is the owner's connection for the migrations where the application has such a role. It is meant for the step that runs the migrations only.
11. The system check says which kind of role the application connects as. Connecting as the owner or a superuser is a warning, with what that role can do.
12. This is optional and off by default. The shipped compose files still connect as the owner. `docs/guide/install.md` has the steps.

## What a checkpoint does and does not show

- An entry changed or removed at or before a checkpoint, with every later hash recomputed: caught. The hash at the checkpoint's entry is no longer the one that was signed. There is a test for a change and one for a removal.
- An entry changed after the newest checkpoint, with later hashes recomputed: not caught by a checkpoint. Entries wait at most about an hour for one while the sweep runs. There is a test that states this.
- Whoever holds both `RS_SECRET_KEY` and write access to the database can sign anything. The API and the worker hold that secret. Separating this key from the session secret, or keeping it in an HSM, belongs to roadmap package P0-10 (keys and secrets).
- Whoever can delete rows of `audit_checkpoints` can remove the newest checkpoints together with the changes they would show. What remains verifies. What then shows it: the stretch of time without a checkpoint, which the verify route reports; the `audit.checkpoint` entries, unless those are removed too; and a copy held elsewhere (the collector the log is forwarded to, an export). Only the copy held elsewhere settles it. With the application's own database role (decision 9) the application cannot delete those rows at all.
- The fingerprint of the signing key is the anchor. An operator who has written it down outside the installation can tell this installation's checkpoints from any others. One who has not is trusting the configuration.
- A checkpoint says the chain verified. It says nothing about whether the entries are true.

## What was not done

- No external timestamp (RFC 3161) and no public transparency log. An air-gapped installation has neither.
- The digests of stored proof (ADR 0011) are not anchored by a checkpoint: a proof record and its digest changed together are not caught. A report's digest is anchored, through the audit entry of its generation, and the manifest compares the two.
- The shipped compose files were not changed to use two roles, and the two-role setup was not run with them. It was run against PostgreSQL 16 directly: the tests connect as a role given the application's rights and check what it can and cannot do to the three tables, and that it can read, write and delete an ordinary row. The rest of the application was not exercised as that role.
- A manifest is not embedded in the report's file, and a PDF is not signed as a PDF (no PAdES signature): the manifest travels beside the file.

## Consequences

- Migration 0083 adds one table and changes nothing existing. Its downgrade drops the table and the checkpoints in it; their signatures remain in the audit log's `audit.checkpoint` entries.
- `GET /api/audit/verify` gains `chain_ok` and `checkpoints`; `ok` now also requires that every checkpoint holds.
- Changing `RS_SECRET_KEY` changes the signing key. Checkpoints signed before are then reported as signed with a key this installation does not hold, until the earlier fingerprint is listed in `RS_AUDIT_CHECKPOINT_KEYS`.
- The audit log gains about one entry an hour while it is in use, and one a day while it is not.
- The system check shows a warning on every installation that connects as the owner of the tables, which is every installation that has not set up the second role.
