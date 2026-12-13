# 0017. Evidence and backups encrypted by the application; the rest by the disk

- Status: accepted (roadmap package P0-11, migration M6)
- Date: 2026-12-11
- Matrix rows: E3, V14, V11

## Context

Row E3 of the gap matrix: only the small secrets (a target's sign-in, a channel's token) were encrypted. The proof of a finding, screenshots, attachments, the signed authorization document, stored reports and the backup of all of it were kept as they came. Whoever read the database's files, a dump of it or a backup read every client's evidence.

The standard the row is held against is OWASP ASVS 5.0.0 V14.2.4 and, for personal data in evidence, GDPR Art. 32(1)(a), which names "the pseudonymisation and encryption of personal data" among the measures to consider (Regulation (EU) 2016/679). The ASVS requirement is named here, not quoted: this decision maps the product's controls to it and does not restate its text.

The owner's decision (roadmap, decision 3): encrypt evidence blobs in the application with a data key separate from the session key, and encrypt the backup file. Finding text stays searchable in the database and relies on volume encryption, which the install guide then requires.

P0-10 (record 0016) gave the data key (`RS_DATA_KEY`), its identifier and `RS_DATA_KEY_PREVIOUS`. This builds on them.

## Decision

### What is encrypted (`app/atrest.py`, `app/models.py`)

1. Eleven columns are encrypted before they are stored: the authorization and other documents (`documents.data`); a finding's proof (`finding_exchanges.request_headers`, `request_body`, `response_headers`, `response_body`); screenshots and attachments (`finding_screenshots.data`, `finding_attachments.data`); a report's file and its draft (`reports.data`, `reports.draft_data`); and the uploaded API descriptions and design documents (`spec_documents.data`, `design_documents.data`).
2. The last two are not in decision 3's list. They are files a client hands over, stored whole as bytes, and nothing searches inside them in the database, so the reason that keeps finding text plain does not apply to them.
3. The cipher is AES-256-GCM. The key is derived from the data key with HKDF-SHA-256 under a label of its own (`riftscope.evidence.v1`), so evidence and the small secrets of `app/crypto.py` never share a key, and backups use a third (`riftscope.backup.v1`).
4. Every encrypted value names the data key it is under, by the twelve-character identifier of record 0016: `RSE1 | identifier | nonce | ciphertext and tag` for bytes, `rse1.<identifier>.<base64url>` for text. The header is authenticated with the value. A value is opened with the key it names, the current one or one listed in `RS_DATA_KEY_PREVIOUS`.
5. The column types do it (`EncryptedBytes`, `EncryptedText`, `EncryptedJSON`): code that reads or writes a model sees what it saw before. The database's column types are unchanged, so there is **no schema migration**. Headers, which were a JSON list, are stored as one JSON string holding the encrypted list.
6. A value without the header was stored before this and is read as it is. A value with the header that opens under no key held is returned as it is too, and counted as unreadable. The one exception is a list of headers: it reads as an empty list, since a string in its place would fail the page that shows the finding. The proof then no longer matches its digest and is marked as changed.
7. A scan's checkpoint holds the proof of findings not yet filed. That part of the checkpoint is encrypted the same way.

### Encrypting what is already stored, and the way back (`app/evidence_rotation.py`, `app/key_rotation.py`)

8. Nothing is encrypted at upgrade. An installation reads its earlier rows as before, new rows are encrypted, and the operator runs `python -m app.keys rotate` when a backup has been taken. That command now also writes every evidence value that is plain, or under an earlier key, again under the current key.
9. It goes through each column by primary key in batches (four rows for files, two hundred for text), locks the batch, writes it and commits. Stopped at any point it leaves every value readable, and run again it does what is left. Each run is an audit entry (`keys.rotate_evidence`: how many values, by column, under which key, how many unreadable).
10. `python -m app.keys status` counts evidence by key without loading it: the header is read in SQL.
11. `python -m app.keys decrypt-evidence --yes` writes every evidence value back as plain. It is the way back from M6, to be run with the API and the scanner stopped, before a version from before this one is started again. It is an audit entry (`keys.decrypt_evidence`).
12. A test reads the models and fails when a column of an encrypted type is not in the registry the two commands walk.

### What the system check says (`app/system_check.py`)

13. **Admin → System check → Encryption at rest**: a problem while values are under a key this installation does not hold; a warning while values wait to be encrypted, or while the operator has not stated that the volumes are on encrypted storage; otherwise how many values are encrypted and under which key.
14. `RS_STORAGE_ENCRYPTED=true` is that statement. The product cannot see what is under its volumes, and the line says so: "The operator states that the disk is encrypted (RS_STORAGE_ENCRYPTED); this is not checked."

### Backups (`deploy/backup.sh`, `deploy/restore.sh`)

15. `deploy/backup.sh` pipes the database dump and the content archive through `python -m app.atrest encrypt` inside the API's container and writes `database.dump.enc` and `content.tar.gz.enc`. `MANIFEST` records `encrypted=yes`, the data key's identifier and the SHA-256 of each file as written. The check that the dump can be listed runs on the decrypted stream.
16. The file is a sequence of pieces of at most a mebibyte, each AES-256-GCM with a nonce made of a random prefix, the piece's number and a mark on the last piece. A file that was cut short, changed, or had pieces moved does not open. Neither side holds the file in memory.
17. `deploy/restore.sh` checks the checksums, then decrypts both files to nowhere while the stack is still running. Only when both open does it stop the API and replace anything. A backup under a key the installation does not hold is refused with the key's identifier, and nothing is touched.
18. `deploy/backup.sh --plain` writes the files as before, for moving to an installation that has another key. An earlier plain backup still restores.
19. A dump step that fails is a failed backup: the left side of each pipe reports through a status file, since the script is plain `sh`.

### What stays plain, and what the disk is for

20. Finding text (title, description, the written evidence, remediation), an exchange's address, method, status and note, the request log, the audit log, the AI logs, project and target records and the content volume are not encrypted by the application. They are searched, filtered and joined in the database.
21. The install guide requires the database volume and the content volume to be on encrypted storage (LUKS, an encrypted cloud volume) and tells the operator to state it with `RS_STORAGE_ENCRYPTED=true`.

## Consequences

- A dump of the database, a copy of its files or a stolen backup holds no readable proof, screenshot, attachment, authorization document or report. A test dumps the database with `pg_dump` and searches the file.
- The data key now also decides whether evidence can be read. Losing it loses the evidence and every encrypted backup. The guide says to keep the key apart from the backups.
- Changing the data key is: set the new one, list the earlier one in `RS_DATA_KEY_PREVIOUS`, run `rotate`. Until `rotate` has finished, the earlier key must stay listed.
- An encrypted file is 44 bytes larger than the file (header, nonce and tag); encrypted text is about a third larger (base64).
- The authorization document's hash is now compared in the application, on the decrypted document, where it was one SQL expression.
- Backups made from now on have other file names. A script that copies `database.dump` by name must be changed.

## What this does not do

- **It does not check the disk.** `RS_STORAGE_ENCRYPTED` is the operator's word. Finding text, the request log and the logs are protected at rest only if that word is true.
- **It does not protect against whoever holds the running host.** The keys are in the environment of the API and the scanner. Encryption at rest answers a lost disk, a copied volume, a dump and a backup, not a compromised process. Nothing here puts keys in a KMS or an HSM.
- **Existing rows are not encrypted until the operator runs `rotate`.** The system check warns until then.
- The backup's key is derived from the data key. There is no separate backup key, so whoever holds the data key reads the backups.
- The proof inside a scan's checkpoint is not walked by `rotate`. A checkpoint lives for the length of a scan; one written under a key that is no longer held loses its unfiled proof records, and the scan goes on.
- An earlier plain value that begins exactly like an encrypted one (`rse1.` and twelve hexadecimal characters, or the bytes `RSE1` and twelve such characters) is counted as unreadable and left as it is. It still reads as it did.
- Migrations 0081 and 0082 computed digests from these columns when they ran, on plain rows. Taking the schema below them and up again with encrypted evidence needs `decrypt-evidence` first.
- The scripts were verified with a stand-in for `docker compose` that runs the same commands against a scratch database on one machine: a backup, a restore into an emptied database, a refused backup, a plain backup, a failed dump. They were not run against a stack in containers.
- The rehearsal of `rotate` on a copy was a lab database: the command run as a process, killed after its first batch and started again, with every value compared before, half way and after (`tests/test_atrest_columns.py`, the last test). At its largest it held 1,600 files, some 115 megabytes, and the whole test took 22 seconds. It was not run on a production-sized database, so how long it takes there is not known.
- AES-GCM with random 96-bit nonces under one derived key is sound for far more values than an installation stores, and it is not unbounded: NIST SP 800-38D (section 8.3) limits the number of encryptions under one key to 2^32 where nonces are random. A change of data key starts the count again.
