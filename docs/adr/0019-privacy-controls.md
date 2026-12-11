# 0019. Personal data: retention periods, erasing an account, an audit log that names by pseudonym, and the file a person is handed

- Status: accepted (roadmap package P0-13, migration M8)
- Date: 2026-12-11
- Matrix rows: E7a, E7b, E7c

## Context

Three rows of the gap matrix were open on personal data.

- **E7a.** Only the request log had a retention period. Findings, their proof, reports, AI logs and backups were kept for good.
- **E7b.** A project could be deleted; a client organization could not. A person who had done work could be disabled and not erased, and the audit log wrote the actor's e-mail address into every entry, for good.
- **E7c.** Nothing handed a person what is held about them. There was no record of processing, no breach procedure and no statement of where data is stored. A file attached by hand went in as it was sent.

The texts these are held against. The Indonesian law is read from the published text of Undang-Undang Nomor 27 Tahun 2022 tentang Pelindungan Data Pribadi (UU PDP):

- Pasal 44 ayat (1) huruf a: personal data is destroyed where it "telah habis masa retensinya dan berketerangan dimusnahkan berdasarkan jadwal retensi arsip".
- Pasal 43 ayat (1) huruf c and Pasal 44 ayat (1) huruf b: deletion and destruction where "terdapat permintaan dari Subjek Data Pribadi". Both articles end with a second paragraph that sends the manner to "ketentuan peraturan perundang-undangan".
- Pasal 45: "Pengendali Data Pribadi wajib memberitahukan penghapusan dan/atau pemusnahan Data Pribadi kepada Subjek Data Pribadi."
- Pasal 13 ayat (1): the right to one's data "dalam bentuk yang sesuai dengan struktur dan/atau format yang lazim digunakan atau dapat dibaca oleh sistem elektronik".
- Pasal 31: "Pengendali Data Pribadi wajib melakukan perekaman terhadap seluruh kegiatan pemrosesan Data Pribadi."
- Pasal 46 ayat (1): written notice of a failure of personal-data protection "paling lambat 3 x 24 (tiga kali dua puluh empat) jam" to the data subject and to the agency; ayat (2) lists what the notice holds at least.

GDPR is not the law of this product's market (it is not sold in the EU). Its articles are used as the shape of the controls, because other markets copy them: Art. 5(1)(e) (storage limitation), Art. 17 (erasure), Art. 20 (portability), Art. 30 (records of processing) and Art. 33 (notification "not later than 72 hours after having become aware of it").

**A text that was not read.** The implementing regulation of UU PDP, Peraturan Pemerintah Nomor 33 Tahun 2026, could not be fetched from any official source during this work (the government's regulation sites refused or failed every request). Nothing here quotes it or is built from it. Where it says more than the law does (the contents of a processing record, the form and addressee of a breach notice, the exceptions to erasure), the templates in `docs/privacy/` are to be corrected from its text.

The owner's decision on the audit log (roadmap decision 7): new audit entries name a person by account id and a keyed pseudonym, not by e-mail. Existing entries stay, because the chain cannot be rewritten without losing what it proves. Whether that may stand is a legal reading the owner takes.

## Decision

### Whose personal data this is about

The accounts of the installation: the testing firm's staff and the client's people who were given a sign-in. Personal data of a target's own users that a scan captured is evidence. It is masked when captured (`app/redaction.py`), encrypted when stored (ADR 0017), and removed by the retention periods below, with the finding it proves.

### Retention periods (`app/retention.py`, `PUT /system/retention`)

1. Four periods, in days, set by an administrator: **proof** (the requests and answers kept as a finding's proof, screenshots, attached files), **reports**, **findings** (with everything recorded under them) and **AI logs** (the AI layer's decisions and steps, and people's conversations with it).
2. Proof, reports and findings count from the day their project was **closed**. An open project loses nothing, and neither does one that was reopened. AI logs count from the day each was written.
3. 0 keeps a class for good, and every installation starts with four zeros. Nothing is removed until someone sets a period. The system check warns while none is set.
4. A period that was set or changed is not acted on for 24 hours, so a mistyped number can be put right. The screen shows what the numbers as typed would remove before they are saved.
5. An hourly sweep removes what is past its period and writes one audit entry per project and class (`retention.sweep`) with the class, the period and counts. No content is written.
6. Setting the periods takes `system:manage`, a signed-in person and a recent sign-in (ADR 0018). It is written to the audit log (`retention.set`) with the periods before and after.
7. Never removed by the sweep: a project, its targets and scans, its authorization record and the documents recorded with it (ADR 0005), and the audit log.
8. Two classes are set elsewhere. The request log keeps `RS_SCAN_REQUEST_LOG_DAYS`, as before. Backups are files outside the installation: `deploy/backup.sh` removes those it made more than `RS_BACKUP_KEEP_DAYS` ago (default 0, keep), after it has written which ones to the audit log, and removes nothing where that could not be written.

### The audit log names by id and pseudonym (`app/audit.py`, migration 0088)

1. A new entry stores the actor's account id and `actor_pseudonym`, and an empty `actor_email`. The pseudonym is the data key's identifier, a colon, and the first 24 hex digits of an HMAC-SHA-256 of the lower-cased address, under a key derived from the installation's data key for this purpose alone.
2. The pseudonym is part of what an entry's hash covers, when the entry has one. An entry written before migration 0088 has none, and its hash is computed over the fields it was written with. Both kinds verify in one chain.
3. No entry written from this version on holds an account's address in its details either. An account is named by its id (`entity_id`); the entry of a deleted account keeps the pseudonym of its address.
4. The screen, the audit pack and the exports resolve the id to the account as it is now. An erased account reads "Erased account"; a deleted one has no name left.
5. `python -m app.privacy pseudonym <address>` prints the pseudonym of an address under every data key the process holds. Whoever holds the key and the address can find a person's entries, or show there are none.
6. **Entries written before this version keep the address they were written with.** They are counted for the operator at every erasure.

### Erasing an account (`app/privacy.py`, `POST /users/{id}/erase`)

1. The row stays, because findings, scans, approvals and reports refer to it by id. It stops being about a person: the address becomes `erased-<id>@erased.invalid`, the name "Erased account", and the password, single sign-on links, second factor, lock and last sign-in are cleared. It is marked `erased_at` and can never sign in, be enabled or be changed again.
2. Removed with it: API tokens, recovery codes, the person's conversations with the AI layer, drafts they had not confirmed, and their entries as project member and named tester.
3. Rewritten: the name kept beside a halted project, the address kept in the scan configuration's history, and the assignment of findings.
4. After that every text and JSON column of every table except the audit log is searched for the address, and the answer lists where it can still be read (a notification channel's recipients, for one). The search has a time limit; columns it did not reach are named.
5. Refused for one's own account and for the last active administrator. It takes `users:manage`, a signed-in person, a recent sign-in and the account's address typed.
6. The audit entry (`user.erase`) holds the pseudonym, what was removed and rewritten as counts, and where the address was still found. It does not hold the address.

### The file a person is handed (`GET /auth/personal-data`, `GET /users/{id}/personal-data`)

1. One JSON document: the account, how it signs in (no secret), its API tokens by name, the projects it is named in, every record that refers to it counted by table and column, and the audit entries by it or about it.
2. A person takes their own file from the account menu. It also holds their conversations with the AI layer.
3. An administrator takes the file for someone. That file counts the conversations and does not hold them: a conversation is read by its owner alone, and this does not change that.
4. Taking either is written to the audit log.

### Deleting a client organization (`POST /organizations/{id}/delete`)

1. The organization goes with every project of it. Each project is removed as `DELETE /projects/{id}` removes it, with its own audit entry, and what that keeps is kept: the authorization records and the documents recorded with them (ADR 0005).
2. Refused while a scan or an app analysis of one of its projects is under way. Then nothing is removed.
3. Refused while an account that was not erased is pinned to it. What becomes of each person is decided one by one.
4. It takes `projects:delete` and `orgs:manage`, a signed-in person, a recent sign-in and the organization's name typed.

### Masking a file when it is attached (`app/attachments.py`)

1. A file attached by hand can be masked before it is stored, where the person asks for it: a plain-text file, or a HAR recording. Secrets, cookie values and e-mail addresses are replaced as stored evidence is masked. The file kept, its size and its SHA-256 are the masked one, and the audit entry counts what was masked by kind.
2. A picture or a PDF cannot be masked here. Asking for it is refused, so that nobody takes one for masked.
3. It is off unless asked for: evidence is kept as it was made.

### Documents for the operator (`docs/privacy/`)

A record-of-processing template filled in with what the product processes, a breach runbook that starts from Pasal 46's notice period, and a statement of where data is stored and what leaves the installation.

## Consequences

- Setting a retention period deletes data for good after one day. That is what it is for, and the screen says so before saving.
- Lines of the audit export and of the forward to a SIEM no longer carry `actor_email` for new entries, and carry `actor_pseudonym`. A verifier outside the product must hash `actor_pseudonym` when a line has it (the install guide's snippet does). Details no longer carry `email`.
- A pseudonym is still personal data while the key and the address exist: it is a keyed hash, and whoever holds both can make it again. Rotating the data key does not change entries already written; `pseudonyms()` gives one per held key.
- Going back below migration 0088 drops the pseudonym column. Entries written since then no longer verify, because their hash covers a field that is gone. Take the audit export first.
- An erased account still occupies a row and is still counted where rows are counted.

## What this does not do

- It does not decide whether an audit entry that names a person may be kept after that person asked to be erased. Pasal 43 and 44 name the cases and leave the manner to regulation. The product shows how many such entries there are and leaves the answer to the operator's counsel.
- It does not reach **authorization records**. They name who recorded each version, by value, and the database refuses any change to them (ADR 0005).
- It does not reach **stored reports and evidence**. They are encrypted, and a report that named a person as a tester still does until the retention period for reports removes it.
- It does not search **free text** people wrote (a note, a comment, a finding's text) for names.
- It does not remove **copies outside the installation**: a report that was sent, a backup kept elsewhere, an issue in a tracker, a message a notification channel delivered, lines a SIEM already received.
- It does not notify anyone. Pasal 45 puts telling the person on the controller; Pasal 46 puts the breach notice on the controller. The runbook says what to send; the product sends nothing.
- It does not set where data is stored. The installation stores it where it is deployed; the statement says what leaves it and when.
- It does not mask pictures, PDFs or a HAR's encoded (base64) bodies.
- PP 33/2026 was not read. See Context.
