# 0011. Stored evidence carries a digest and the time it was sent, and is kept when newer evidence arrives

- Status: accepted (first part of roadmap package P0-6; report digests and signed audit checkpoints follow)
- Date: 2026-12-11
- Matrix rows: A8

## Context

NIST SP 800-115 asks for a record of what assessors did, with its time, and for the results to be stored as an audit trail.

Section 7.4.1 (Data Collection):

> "Assessors should keep a log that includes assessment system information and a step-by-step record of their activities. This provides an audit trail, and allows the organization to distinguish between the actions of assessors and true adversaries."

> "If an activities log is used, it should include at a minimum the following information—date and time, assessor's name, assessment system identifier (i.e., IP or MAC), target system identifier (i.e., IP or MAC), tool used, command executed, and comments."

Section 7.4.2 (Data Storage):

> "At a minimum, assessors should store the following information to be used for identifying, analyzing, and reporting on the security posture of the organization, and provide an audit trail of testing activities:" (the list includes "Results from automated tools and other findings" and the "Assessment results report").

Source: NIST SP 800-115, September 2008, https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-115.pdf.

The guide does not ask for a hash in those words. That evidence be "stored with timestamps and hashes" is the owner's requirement (workstream A of the task brief).

The audit found (matrix row A8): the proof of a finding — the request a scan sent and the answer it got, and the picture its browser took — had no digest, and nothing was checked when it was read. Its only time was when the finding was stored, which can be minutes after the request was sent. A newer scan that reported the same finding deleted the proof the earlier scan had kept.

## Decision

1. Each stored exchange (`finding_exchanges`) and each screenshot (`finding_screenshots`) has a `digest`, the name of its algorithm and canonical form (`digest_alg`, now `sha-256/v1`), and where the digest was taken (`digest_origin`). `api/app/evidence_integrity.py` defines the form.
2. A digest is taken when the row is stored: by a scan, a retest and an import. Every writer goes through one function.
3. An exchange has `sent_at`: this installation's clock when the request was sent, worked out as the time the answer arrived less the time it took. `created_at` remains the time the row was stored.
4. The digest of an exchange covers every stored column a reader relies on (the request, the answer, their lengths and whether they were cut, the status, who it was sent as, the note, its role and position), the send time, and the finding it is proof of.
5. Evidence is checked against its digest whenever it is read: when a finding's proof is opened, when its screenshot is served, and when a report is built. A record that does not match is said to be changed where it is shown, in the report beside the record, and in the audit log (`evidence.changed`).
6. Nothing is deleted when newer proof arrives. The earlier rows get `superseded_at`. A finding's proof, its steps, its archive and reports use the current rows; the earlier ones are returned beside them and shown under "Earlier proof".
7. Rows that existed before this change were hashed by migration 0081 as it found them, and are marked `migration`. A report says so beside such a record.

## What a digest does and does not show

- It covers what is stored. A request and its answer are masked (the scan's own sessions and secrets) and cut to size before they are stored. The digest is of the masked, cut text together with the lengths the full texts had. It is not a digest of the bytes on the wire, which are not kept.
- It shows a change made to a row without changing its digest: an edit in the database, a fault in storage. It does not stop someone who can write to the database from changing a row and its digest together. Holding that needs the digests anchored outside the row: the signed audit checkpoints of the next part of this package, and a database role for the application that cannot alter these tables' history.
- A digest marked `migration` shows nothing about the time before the upgrade.
- `sent_at` is this installation's clock. It is empty for an engine's own requests (Nuclei, ZAP) and for imported findings, whose rows carry the time they were stored only.

## What was not done

- The request log (`scan_requests`: every request of a run, without bodies) has no digest per row. It is purged after its retention period, and its rows are not evidence of a finding.
- The archive download (`proof.har`) does not carry the digests.
- Retention of superseded proof is not bounded here. Storage grows with each scan that reports a finding again, until the retention rules of roadmap package P0-13 apply.

## Consequences

- Migration 0081 adds the columns and hashes existing rows. Its downgrade removes the columns and deletes the rows a newer scan superseded, because the earlier schema holds one set of proof for a finding.
- A report prints, under each request it shows, when it was sent and the digest of the stored record.
- A scan's ceiling on stored proof counts new rows as before; superseded rows are not counted against a later scan.
