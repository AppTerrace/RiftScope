# Where data is kept, and what leaves the installation

For the firm that runs RiftScope, and for a client that asks where its data
is. The first table is the same on every installation. The second depends
on settings: each row says which setting, and is empty on an installation
that leaves the setting unset. Fill in the last column and date the copy:
`[date]`.

## What is kept, and where

| What | Where | Encrypted by |
|---|---|---|
| Accounts, projects, targets, findings, proof, reports, authorization records, AI logs, the request log, the audit log | The PostgreSQL database: the `db-data` volume of the stack, on the host that runs it | The disk (the operator's choice; installation guide, *Encryption at rest*). Proof and stored secrets also by the application, under `RS_DATA_KEY` (docs/adr/0017) |
| Content packages, the license, update files | The `offline-data` volume (`RS_OFFLINE_DATA_DIR`) | The disk. These hold the license, with the firm's name, and nothing about people |
| Backups | Where `deploy/backup.sh` is told to write: `[path or bucket]` | The application, before the file leaves the container, unless the script is run with `--plain` |
| Copies made by people | Downloaded reports, audit packs, personal-data files and exports sit where the person who downloaded them put them | Not the product's to protect |

The host: `[provider or the firm's own machine room]`, in `[city, country]`.

On an air-gapped installation (`RS_AIR_GAPPED=true`) the product refuses a
hosted model, refuses a self-hosted model at a public address, and never
calls the vendor. The other rows of the next table are not refused by that
setting: they stay empty because nobody configures them, and because the
network has no way out.

## What leaves, when a setting says so

| Goes to | What is sent | Only when | Where that is |
|---|---|---|---|
| **The targets of a scan** | The requests of the test. They carry what the tester gave the scan to sign in with | A scan runs: inside its scope, with an authorization on record, in its window | The client's systems: `[countries]` |
| **A model outside the installation** | The parts of requests, answers and findings a task needs, after masking: what the rules recognize as a secret, an e-mail address, a telephone number or an Indonesian identity or tax number is not sent (docs/adr/0015). Names and other personal data that the rules do not recognize can be in what is sent | `RS_AI_MODE=anthropic`. With `self_hosted` the model is at `RS_AI_BASE_URL`, which the operator runs; with `heuristic` or `disabled` nothing is sent | `[the provider, the country its service runs in, the agreement that covers it]` |
| **The mail relay** | Notification e-mails: recipients' addresses, a project's name, a finding's title and severity, who acted | `RS_SMTP_HOST` is set and a channel sends e-mail | `[relay, country]` |
| **A chat service or other webhook** | The same message as a JSON document | A webhook channel exists (`Admin → Notifications`) | `[service, country]` per channel |
| **An issue tracker** (GitHub, Jira) | A finding sent as an issue: its title, severity, description, a summary of the remediation and a link back; its raw evidence only if the person sending it asks for that; later comments | A project has a tracker connection and a person sends a finding | `[tracker, country]` |
| **The identity provider** | The sign-in exchange; the provider learns that the person signed in to RiftScope and when | OIDC or SAML is configured | `[provider, country]` |
| **A SIEM** | Every audit entry: account id, pseudonym, IP address, what was done to what. Entries written before the pseudonym carry the e-mail address as it stood | `RS_AUDIT_FORWARD_URL` is set | `[SIEM, country]` |
| **MobSF** | An uploaded mobile application package (APK or IPA). The scan is deleted from MobSF once its report is read, unless `RS_MOBSF_KEEP_SCANS` is set | `RS_MOBSF_URL` is set | A service the operator runs: `[where]` |
| **The out-of-band listener** | Nothing is sent to it by the firm; targets call it, and it records the caller's address and request | `RS_OAST_PUBLIC_URL` is set | Part of the installation, reachable from the internet |
| **The vendor's Update Server** | The license, the installation's id, the product version. Nothing about targets, scans, findings or people | Not air-gapped, `RS_UPDATE_SERVER_URL` is set, and an administrator activated online, checked for updates or switched automatic updates on | The vendor: `[country]` |
| **DNS** | The names of targets and of the services above are looked up | Always, through the host's resolver | `[resolver]` |

Nothing else is sent. The product has no telemetry and makes no call that an
administrator did not configure (`api/app/offline/online.py`).

## Transfers out of Indonesia

UU PDP Pasal 56(2): a controller that transfers personal data abroad "wajib
memastikan negara tempat kedudukan Pengendali Data Pribadi dan/ atau
Prosesor Data Pribadi yang menerima transfer Data Pribadi memiliki tingkat
Pelindungan Data Pribadi yang setara atau lebih tinggi dari yang diatur
dalam Undang-Undang ini." Pasal 56(3) and (4) say what is needed when that
does not hold: protection that is adequate and binding, and failing that the
person's consent. Pasal 56(5) leaves the detail to the regulation, which was
not read (`README.md` in this folder).

For every row of the second table whose last column names a place outside
Indonesia, record here which of the three grounds the firm relies on and
the document that shows it:

| Row | Country | Ground (56(2), 56(3) or 56(4)) | Document |
|---|---|---|---|
| `[…]` | `[…]` | `[…]` | `[…]` |

An installation that must keep personal data in the country can do so with
these settings: `RS_AI_MODE` set to `self_hosted`, `heuristic` or
`disabled`; channels, trackers, the identity provider and the SIEM chosen
inside the country or left unset; a host in the country. The scan's own
traffic goes where the client's systems are.

## What a deleted thing leaves behind

- A person's erased account: `Admin → Users` shows the result, which lists
  what was kept and why (docs/adr/0019).
- Data past its retention period is removed from the database. Backups
  taken before then still hold it until `RS_BACKUP_KEEP_DAYS` removes them,
  and so do copies people downloaded and anything already sent to a tracker,
  a chat service, a mailbox or a SIEM. Those are cleared where they are.
- A deleted row's space in the database is reused later, not overwritten at
  once. Where a client's contract asks for more than deletion, that is done
  at the disk: `[the firm's procedure]`.
