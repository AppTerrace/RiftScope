# Record of processing: template

**Law.** UU PDP Pasal 31: "Pengendali Data Pribadi wajib melakukan perekaman
terhadap seluruh kegiatan pemrosesan Data Pribadi." The law does not say
what a record holds. The columns below are those GDPR Art. 30(1) lists for a
controller's record (purposes, categories of persons and of data, recipients,
transfers abroad, time limits for erasure, security measures), used here as
a shape. If PP 33/2026 sets a form, use that form (see `README.md` in this
folder).

**How to use it.** Copy this file out of the repository, fill in every
`[…]`, date it, and keep it with the firm's records. What is already filled
in is what the product does on any installation; check it against yours
(`Admin → System check`, `Admin → Data retention`, `GET /api/auth/personal-data`).
Review it when a setting in the last column of `data-locations.md` changes.

## The parties

| | |
|---|---|
| Who decides why and how the data is processed (the controller) | `[the testing firm: legal name, address]` |
| Contact for personal data | `[name or role, e-mail, telephone]` |
| Data protection officer, if one is appointed | `[name, contact — or "none appointed"]` |
| Who processes on the firm's behalf | `[hosting provider, if any; the hosted AI provider, if RS_AI_MODE names one; the SIEM's operator; the mail relay's operator]` |
| The software's vendor | AppTerrace. On an installation the firm hosts, the vendor receives no personal data: an online activation or update check sends the license, the installation's id and the version, and nothing about people (`api/app/offline/online.py`). |
| Date of this record, and of its last review | `[date]`, `[date]` |

## Activity 1: accounts of the firm's staff and the client's people

| | |
|---|---|
| Purpose | To let a named person sign in, to hold them to a role, and to show who did what |
| Persons | The firm's administrators, leads, testers and reviewers; people of client organizations who were given an account |
| Data | E-mail address, name, role, organization, password hash, second-factor secret (encrypted) and recovery-code hashes, API token hashes with their names and last use, time of the last sign-in, the identity provider's subject id where single sign-on is used |
| Legal basis | `[e.g. the employment or service contract; the contract with the client]` |
| Source | Typed by an administrator, or sent by the firm's identity provider at sign-in (OIDC, SAML) |
| Recipients | Other signed-in users see a person's name and address where their work is shown. `[The identity provider's operator]` |
| Transfer abroad | None by the product. `[If the installation is hosted abroad, say where; see data-locations.md]` |
| Kept for | Until an administrator erases the account (`Admin → Users → Erase personal data`). `[the firm's rule for leavers, e.g. within 30 days of the last day]` |
| Security | Roles and permissions on every route; a second factor by role; step-up before erasure; encryption of secrets at rest (docs/adr/0016, 0017, 0018) |

## Activity 2: the audit log

| | |
|---|---|
| Purpose | To prove who authorized, started, changed or released what, and that the record was not altered |
| Persons | Everyone with an account |
| Data | Account id and a keyed pseudonym of the address on entries written since version `[the version that carries migration 0088]`; the e-mail address as it stood on entries written before it; the IP address the request came from; what was done, to what |
| Legal basis | `[e.g. legitimate interest in an evidential record; a legal or contractual duty to keep one]` |
| Recipients | Administrators and readers of the audit log; `[the SIEM named in RS_AUDIT_FORWARD_URL, if set]`; whoever is handed an audit pack |
| Transfer abroad | `[where the SIEM is]` |
| Kept for | Not removed by the product: an entry cannot be taken out without breaking the chain that proves the others. `[the firm's period for the log as a whole and for copies in the SIEM]` |
| Note | Erasing an account rewrites nothing in the log. Entries written before the pseudonym keep the address. Whether those may stay after a person asks for erasure (Pasal 43(1), 44(1)) is a legal question the product does not answer; record the firm's reading here: `[…]` |

## Activity 3: the work of a test

| | |
|---|---|
| Purpose | To carry out an authorized security test and report its result to the client |
| Persons | (a) The people named in an authorization record: who authorized the test, the client's contacts, the emergency contact. (b) The testers named on a project and on a report. (c) **People whose data the target holds**: whatever a target sent back while it was being tested |
| Data | (a), (b): names, roles, addresses, telephone numbers as typed. (c): unknown in advance. Proof of a finding is a stored request and its answer, a screenshot or an attached file, and can hold any personal data the tested system returned, including data of a specific nature under Pasal 4(2) |
| Legal basis | `[the contract with the client; for (c), the client's instruction as controller of the tested system — the firm is then that client's processor for it]` |
| Source | Typed by the firm's staff; received from the target |
| Recipients | The project's people; the client, in the report; `[an issue tracker, if findings are sent to one]`; `[notification channels]`; the AI provider, if one outside the installation is configured (what is sent and what is masked first: docs/adr/0015) |
| Transfer abroad | `[where the AI provider, the tracker and the chat service are]` |
| Kept for | Proof `[n]` days, reports `[n]` days, findings `[n]` days after a project is closed; the request log `[RS_SCAN_REQUEST_LOG_DAYS]` days; backups `[RS_BACKUP_KEEP_DAYS]` days. As set in `Admin → Data retention` on `[date]`. The authorization record and its documents are kept after that (docs/adr/0005) for `[the firm's period]` |
| Security | Secrets, e-mail addresses and 16-digit card numbers are masked in proof before it is stored; identity numbers and telephone numbers are kept in stored proof, since a finding may be about such a value, and are masked before anything goes to a model (docs/adr/0015); evidence is encrypted by the application (docs/adr/0017); a project can be closed to all but its members (docs/adr/0018); a text file or HAR attached by hand can be masked at upload |

## Activity 4: questions put to the AI assistant

| | |
|---|---|
| Purpose | To answer a user's question about their work |
| Persons | The user who asked; anyone their question or the quoted material names |
| Data | The conversation's text; the record of each model call (what was asked for, how much, by whom) |
| Legal basis | `[…]` |
| Recipients | Only the user who asked sees a conversation. The model's operator: `[inside the installation / the hosted provider named in RS_AI_MODE]` |
| Transfer abroad | `[where the model runs]` |
| Kept for | `[n]` days from the day it was written (`Admin → Data retention`, *AI logs*), or until the user's account is erased |

## Activity 5: notifications

| | |
|---|---|
| Purpose | To tell the firm's people that a scan ended, a finding needs them, or a check failed |
| Persons | The recipients a channel names; the people a message names |
| Data | E-mail addresses of recipients; the message, which names a project, a finding's title and severity and the person who acted |
| Recipients | `[the mail relay in RS_SMTP_HOST]`; `[the chat service behind each webhook channel]` |
| Transfer abroad | `[where those are]` |
| Kept for | Delivery records are not removed by a retention period: `[the firm's period, and who clears them]`. A channel's recipients stay until an administrator edits the channel. Erasing an account does not edit a channel: the erasure's result lists the channels that still hold the address |

## What a person can ask for, and where it is done

| Right (UU PDP) | In the product |
|---|---|
| Access and a copy of their data (Pasal 7; in a usual or machine-readable format, Pasal 13(1)) | Their own: the account menu, *What is held about me*. For someone else: `Admin → Users → What is held about them` (the file leaves out the text of that person's AI conversations; only they can download those) |
| Completing and correcting (Pasal 6) | An administrator changes a name, address or role under `Admin → Users`. A person cannot change their own name or address |
| Deletion or destruction (Pasal 8, 43, 44) | `Admin → Users → Erase personal data`. The result says what was removed, what was rewritten, what was kept and why. Tell the person (Pasal 45: "Pengendali Data Pribadi wajib memberitahukan penghapusan dan/atau pemusnahan Data Pribadi kepada Subjek Data Pribadi."); the product does not send that notice |
| A client that ends the relationship | `Admin → Organizations`, open the organization, *Delete organization…*, once each of its people's accounts was erased or moved: it removes the organization's projects, findings, proof and reports and keeps the authorization records and the audit log |

A person whose data sits inside proof (Activity 3, group (c)) has no account
and cannot be found by name: the product does not index proof by person. A
request from such a person goes to the client whose system was tested;
record how the firm answers one: `[…]`.
