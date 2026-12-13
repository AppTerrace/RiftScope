# When personal data was exposed, lost or changed: runbook

For the firm that runs RiftScope. Read `README.md` in this folder first: the
law's implementing regulation was not read when this was written.

## The duty, in the law's words

UU PDP Pasal 46(1) requires a written notice "paling lambat 3 x 24 (tiga
kali dua puluh empat) jam" to "a. Subjek Data Pribadi; dan b. lembaga."

Pasal 46(2): the notice holds at least "a. Data Pribadi yang terungkap;
b. kapan dan bagaimana Data Pribadi terungkap; dan c. upaya penanganan dan
pemulihan atas terungkapnya Data Pribadi oleh Pengendali Data Pribadi."

Pasal 46(3): "Dalam hal tertentu, Pengendali Data Pribadi wajib
memberitahukan kepada masyarakat mengenai kegagalan Pelindungan Data
Pribadi."

What counts, from the law's explanation of Pasal 46(1): "kegagalan
melindungi Data Pribadi seseorang dalam hal kerahasiaan, integritas, dan
ketersediaan Data Pribadi, termasuk pelanggaran keamanan, baik yang
disengaja maupun tidak disengaja, yang mengarah pada perusakan, kehilangan,
perubahan, pengungkapan, atau akses yang tidak sah terhadap Data Pribadi
yang dikirim, disimpan, atau diproses". Loss and unwanted change count, not
only disclosure, and so does an accident.

Three things the article leaves open, which this runbook does not settle:

1. **From which moment the 72 hours count.** The article does not say.
   Until the regulation or the firm's counsel says otherwise, count from the
   moment anyone at the firm first knew, and write that moment down.
2. **Which cases need a notice to the public** ("dalam hal tertentu").
3. **How and where the authority ("lembaga") is told.**

Fill these in from the regulation and counsel's reading before the first
incident, not during it: `[starting moment]`, `[cases for public notice]`,
`[the authority's channel and form]`.

For other markets, GDPR Art. 33(1) is the same control in another shape:
notice to the supervisory authority "without undue delay and, where
feasible, not later than 72 hours after having become aware of it", unless
the breach is unlikely to result in a risk to people; Art. 34 adds notice to
the people themselves where the risk is high. Under UU PDP the notice to the
person is in the article itself, with no risk threshold in its text.

## Whose notice it is

| Whose data | Who is the controller | What the firm does |
|---|---|---|
| Accounts on the installation: the firm's staff, the client's people | The firm | The firm sends both notices |
| The people named in an authorization record | The firm | The firm sends both notices |
| Data the tested system sent back, held as proof of a finding | The client, for its own system. The firm holds it on the client's instruction (Pasal 51(1): a processor processes "berdasarkan perintah Pengendali Data Pribadi") | Tell the client at once, in writing, with everything in step 4 that is known, so that the client can meet its own 72 hours. `[the time the contract sets, if shorter]` |

## People

| Role | Who | Reach them |
|---|---|---|
| Leads the response, decides and signs the notices | `[name]` | `[telephone]` |
| Operates the installation | `[name]` | `[telephone]` |
| Counsel | `[name, firm]` | `[telephone]` |
| Speaks to clients | `[name]` | `[telephone]` |

## Step 1 (the first hour): write down the time, stop the loss

1. Write down: who noticed, when, what they saw. This is the start of the
   count and the first line of the incident record.
2. Stop what is still happening. Use the narrowest control that works:

   | If | Then | Where |
   |---|---|---|
   | An account is misused | Deactivate it: its sessions end at once | `Admin → Users` |
   | An API token leaked | Revoke it | `Admin → Users`, the account's menu, *API tokens*; the owner can do it on their own tokens page |
   | Scans are sending or collecting what they should not | The kill switch stops all scanning; *Halt testing* stops one project | Scans page; the project's page |
   | A key may be known to someone else | Rotate it | Installation guide, *Keys* |
   | A notification channel or tracker sent data to the wrong place | Disable the channel or the connection | `Admin → Notifications`; the project's settings, issue tracker |
   | The host itself is suspected | Take it off the network; keep the disk | Outside the product |

3. Stop the scheduled removal of data, so that nothing the investigation
   needs is swept away: set every period under `Admin → Data retention` to
   0 (any change holds the sweep for a day, and 0 keeps a class for good),
   and run backups with `RS_BACKUP_KEEP_DAYS=0` until the incident is
   closed. Pasal 44(1)(c) keeps data that relates to a legal proceeding out
   of destruction: data is destroyed when it is "tidak berkaitan dengan
   penyelesaian proses hukum suatu perkara".

## Step 2 (to hour 12): keep the evidence

1. Take a backup now (`deploy/backup.sh`) and store it away from the host.
2. Export the audit log (`GET /api/audit/export`, one entry a line with
   its hashes) and check its chain
   (`GET /api/audit/verify`; the signed checkpoints, installation guide,
   *Signed checkpoints of the audit log*). A chain that does not verify is
   itself a finding: integrity is one of the three properties in the law's
   explanation.
3. If the log is forwarded to a SIEM, take the SIEM's copy too: it is the
   copy an intruder on the host could not change.
4. Keep the host's own logs (reverse proxy, container runtime, operating
   system). The product does not collect them.

## Step 3 (to hour 36): find out what and whose

Answer the three questions of Pasal 46(2) with evidence, and write down
what is not yet known.

- **Which data.** By kind of person:
  - Accounts: `Admin → Users → What is held about them` gives one person's
    file. The audit log shows what a misused account opened and downloaded.
  - Authorization records and reports: the audit log names each download.
  - Proof of findings: which projects were opened or exported. The product
    cannot list the people inside proof; say which systems' answers were
    exposed and let the client name the people.
- **When and how.** The first and last entry of the misuse, the way in, and
  how it was found.
- **How many people**, at least as a range.

## Step 4 (to hour 60): write and send the notices

To each person affected, and to the authority, in writing. At least:

```
1. What happened, in two or three plain sentences.
2. Which personal data was exposed, lost or changed            (Pasal 46(2)a)
3. When it happened and how; when and how we found out          (Pasal 46(2)b)
4. What we have done to contain it and to put it right,
   and what we will still do                                    (Pasal 46(2)c)
5. What the person can do to protect themselves
6. Whom to contact, with a name, an address and a telephone number
```

Lines 1, 5 and 6 are not in the article; they are what a reader needs.
Send what is known by hour 60 and say what is still being looked into; a
second notice can follow. Do not wait for a complete picture past hour 72.

Then decide, with counsel, whether Pasal 46(3) asks for a notice to the
public in this case.

Keep a copy of every notice with the time it was sent and to whom.

## Step 5 (after): close and record

1. Record the incident: the facts, the effects, what was done and why, and
   the reasons for any decision not to notify. (GDPR Art. 33(5) asks a
   controller to document every breach in this way; it is a sound shape for
   the record whatever the market.)
2. Put the retention periods back, in `Admin → Data retention` and in
   `RS_BACKUP_KEEP_DAYS`, once counsel agrees that nothing more must be
   held.
3. Change what let it happen, and test the change.
4. Update `record-of-processing.md` and `data-locations.md` if the incident
   showed that either was wrong.

## What the product does not do

- It does not detect a breach. It records what accounts did and warns of
  some conditions (`Admin → System check`); noticing misuse is the firm's
  monitoring.
- It sends no notice to a person or to the authority.
- It cannot name the people whose data sits inside proof of a finding.
