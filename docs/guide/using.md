# Using RiftScope

For the people who test with it and read its results. It follows one
assessment from start to finish.

RiftScope does a tester's passes over an application as scans a person
approves, and keeps a record of what was tested as well as what was found.
Four things hold whatever you do:

1. **Authorized targets only.** Nothing is sent to a target until its
   ownership is verified and a signed Rules of Engagement is on file.
2. **A person approves.** Every scan is a plan somebody approves before
   anything is sent. The AI proposes; it never sends traffic itself. (Where
   a project allows it, a model may write requests the engine checks, sends
   and judges: see *A model that writes requests* below.)
3. **Non-destructive unless separately authorized.** Tests that change data or
   guess passwords need an explicit, second authorization.
4. **Scope is enforced below the scan.** A proxy the scanner cannot go around
   refuses everything outside the project's scope.

## Who does what

| Role | Can |
|---|---|
| **Admin** | Everything, including users, licensing and the installation. |
| **Lead** | Manage projects and targets, verify ownership, run and approve scans, triage findings, accept risk, remove a finding a person wrote, generate and release reports, resume after a halt. |
| **Tester** | Run and approve scans, triage findings, add findings by hand, edit and add to findings, attach files, import other tools' results, generate and release reports. |
| **Developer** | Read findings and reports; work on the findings assigned to them (start fixing, claim the fix). |
| **Client viewer** | Read the projects, findings and released reports of their own organization. Nothing else. |

Admin, Lead and Tester accounts are the tester seats a license counts.

### Signing in

With a password, or through the firm's identity provider. Anyone with a
password can add a second factor, a code from an authenticator app, from the
account menu (*Second factor*): keep the ten recovery codes it shows once.
With a lost phone, sign in with a recovery code, or ask an administrator to
reset the factor (**Admin → Users**); a new password alone does not. Where
the provider's groups give roles (**Admin → Sign-in**), your role is the one
your groups give at each sign-in.

## 1. Set up the work

- **Organization** — the client you assess for (**Admin → Organizations**).
- **Project** — one assessment for that client. It carries the **Rules of
  Engagement** document and the **authorization window**: the dates between
  which testing is allowed. Outside the window nothing runs.
- **Target** — what is tested: a web application, an API, a host, a network
  range, or a mobile app (analysed from its APK or IPA file; never scanned
  over the network).

A project's window is entered and shown on the clock of the **time zone** it
was agreed in, with the same moment in UTC beside it.

**A first look without the paperwork.** Where the install has a practice
target (see `deploy/README.md`, "The sample project"), a Lead or an Admin can
make a **sample project** from Home: it scans the practice target and nothing
else, needs no Rules of Engagement and no ownership proof, is marked *Sample*,
and is removed in one click. No report is made from it.

## 2. Verify ownership

A target is verified in one of three ways: a **DNS TXT** record, a file under
**`/.well-known/`** on the target, or a **signed letter** of authorization that
a second person reviews. A check that passes marks the target ready to scan
in the same act, unless that is turned off on the target's Verification.
Where only one person could approve letters, an Admin can turn off *Letters
need a second approver* (Admin → Scan configuration → Approval policy); the
uploader's approval is then recorded as their own.

A target can be scanned only when all of this holds, and its page says which
part is missing:

- the target is ready and its ownership is verified;
- its project is active, with a signed Rules of Engagement on file;
- today is inside the project's authorization window, and inside the hours
  of the day the document allows, where it names any;
- the Rules of Engagement cover what this target needs (port scans for a
  network range, private addresses for a target at one);
- the target is in the scope of the project's authorization on record, and
  not among the hosts it puts out of scope;
- nobody has halted the testing of the project.

### The authorization on record

Activating a project records what its Rules of Engagement permit as
**version 1 of its authorization**: who signed and when, the window, the
targets the project has at that moment, what is switched on (private
addresses, port scans, destructive testing and so on), and the document with
its fingerprint. The Activate dialog also takes, under *More of what the
document says*, the hosts that are out of scope, the hours of the day, the
signatory's title and how to reach them, the most requests a second the
document allows, an emergency contact, and how data is to be handled. Set up
a draft completely (targets, switches) before you activate it.

A login can sign in somewhere else than its target: at a single sign-on
service, or where a token is renewed. Those **sign-in hosts** are part of
the record. Activation records the ones the project's logins name; after
that, a login with a new sign-in host is saved only once an amendment has
named the host, and a host taken out of the record stops the targets whose
logins still use it.

Where the record names a rate, nothing sent to the project's targets goes
above it: a plan asked for more is lowered and says so, a target's own
ceiling (its *Scan settings*) can be lower and not higher, and a retest
during a scan takes turns with the scan.

From then on the project stays inside that record. Testing less is yours to
decide: close the window earlier, switch something off. Going beyond it
needs the signatory's permission in writing, recorded as an **amendment**
(the project's Settings → Rules of Engagement → **Amend…**): a sentence on
what changes and why, the amended document or signed letter as a file, and
the terms that change. That covers a longer window, a technique the record
does not permit, a target added after activation, a new document, and a
correction of who signed. An amendment is in force at once, and a scan it no
longer covers stops. Earlier versions are kept and listed under the one in
force, and all of them, with their documents, are kept when the project is
deleted.

A switch that the record does not cover opens the amendment instead of
switching. An API token can neither activate a project nor amend its
authorization.

## 3. Plan a scan

Start one from **Scans** or from the target's page.

| Choice | Meaning |
|---|---|
| **Profile** | *Quick* reports High and Critical findings only: those whose CVSS base score is 7.0 or more (a finding that carries no CVSS vector is kept by its label). *Full* reports every severity. *Focus* tests the API functions you approved from a specification. What each profile keeps, and which checks each intensity runs, ship as a data file (`api/app/scanning/profiles.yaml`). |
| **Intensity** | *Passive* reads the base page: a handful of requests. *Active* (the default) adds error and reflection probes. *Thorough* adds directory enumeration at a higher rate, crawls further, and looks for what no page links to: folders beneath the ones found, copies left beside the files read, and parameter names a page reads without showing them. |
| **Engines** | Nuclei and ZAP beside the built-in checks, where the license and the installation have them. |
| **Sign-in** | Set on the target: none, a header, a cookie, an API key, a form login, a sign-in in a browser, HTTP Digest, or a client certificate. Further accounts let the scan test what one user can see of another's. |
| **Idle session** | Set on the target, under *Scan settings*: after how many minutes a session nobody uses should have ended (60 at most; empty = not tested). The scan signs one account in once more when it begins, sends nothing with that session, and asks it when everything else is done. It never waits: a scan that ends sooner says that the idle session was not asked. |

A *Focus* scan needs a description of the API: on the target's page, open
the **Function catalog** and paste or upload one. OpenAPI, Postman, a
browser's recording (HAR), Markdown, Word, PDF, a SOAP service's WSDL, a
GraphQL schema and a gRPC `.proto` file are read; what a file is, is told by
what it holds. The catalog shows what was read, with any warning (a host that
is not the target's, a description cut at 1,000 functions) — approve the
functions a scan may ask. gRPC methods and the fields of a GraphQL schema are
listed as *Not sent*: the engine does not test them as functions.

A Focus scan stays on those functions. The checks that choose their own
addresses (fixed paths under the origin, the usual places of an API
description) are left out of its plan even when named, Nuclei and ZAP do not
run in it, the account check follows no links, and the scan's own client
refuses a request to any other path and logs the refusal. The exceptions are
a sign-in's requests, the signed-in page named in the target's sign-in
settings, and the one request that asks whether a target that went silent
answers again. What fills a `{placeholder}` of a function's path is that
function's input: an attack class in the plan may put its payload there. The plan says what
was left out. Starting the scan with *stay on the functions* switched off
(`focus_only: false`) lifts all of this, and the plan then says nothing of
staying.

A crawl reads up to a number of pages and links deep that Scan configuration
sets for each intensity (Thorough reads the most). In an Active or Thorough
scan it also fills in a search or a filter sent by GET once and reads what
it answers. It never submits a sign-in, a form that sends a message, one
named for what it does, or a form sent by POST.

RiftScope then shows the **plan**: the checks it will run, an estimate of the
requests it will send, and anything it will leave out and why. Nothing has
been sent at this point.

Under *What it sends* the plan names the **impact classes** it carries: what
its requests can do to the target. Every check declares one, and the run
refuses a request under a class its plan does not carry.

| Class | A request of it |
|---|---|
| **Reads** | What a visitor's browser could send: an address the site links or publishes. Nothing made to break anything. |
| **Signs in** | Signing the test accounts in and out. |
| **Probes with input** | A request that reads, carrying input made to provoke: an injection string, a forged header, a guessed path. |
| **Changes state** | The target's own functions that write: a form sent, an object changed. What it makes stays. |
| **Destructive** | Made to break in or break: attack payloads, guessed passwords, uploaded files. |

A scan without the destructive authorization carries the first three at
most. That is **safe mode**: it sends no request that changes state, except
signing the test accounts in and out. The last two are carried only by a
scan that holds both keys of the destructive authorization. Which check is
of which class is listed in `docs/impact-classes.md`.

Two limits. A link that changes something when it is merely requested, and
is not named for what it does (no *add*, *delete* or the like in its
address), is requested like any page: add such a word to the target's scan
settings, or exclude the path. And inside an HTTPS connection RiftScope does
not see what Nuclei or ZAP send; there their own settings hold them to their
class.

A sign-in can carry more than its method. Each is a switch under the
target's **Login**, and each says what it does behind its ⓘ.

| Setting | For |
|---|---|
| **Client certificate (mutual TLS)** | A target that takes no connection without a certificate. Choose the certificate and its key as PEM files. Nuclei and ZAP cannot be given a certificate: a scan of such a target does not start them, and its plan and its result say so. |
| **Sign every request** | An API that checks a signature on each request. Choose what is signed, in which order, and the header it goes in; the secret is never sent. Nuclei and ZAP run without the signature. |
| **Renew the token with a refresh token** | A token that ends during a scan. The scan renews it at the refresh address before it signs in again. |
| **The code comes from: a person** | A sign-in that sends a code by SMS or e-mail. See *A scan that waits for a code* below. |

A stored secret is never shown again. Leave its field empty to keep it.

## 4. Approve it

The plan waits in **Approvals**. Whoever may approve it can also do so on the
last step of New scan, where the policy does not ask for a second person.
Whoever approves it is recorded on the scan.
A plan that would change something on the target asks once more before it
runs. A rejected plan sends nothing.

An approved scan waits in the queue for a free slot, and the authorization is
checked again at the moment it starts.

**The kill switch** (on the Scans page) halts all scanning at once. What the
scans had found is kept. Resuming is for a Lead or an Admin, or whoever
halted it.

**Halt testing** (on a project's page) stops the testing of that project
and no other: for the call that comes during an engagement. It asks why.
The project's running scans end at their next request and keep what they
found, and no scan of its targets starts, by hand or by schedule, until the
halt is lifted. The page says who halted it, when and why. Anyone who may
run a scan can halt; lifting it is for a Lead or an Admin, or whoever halted
it, signed in (an API token can halt and cannot lift). Scans the halt ended
are not started again: plan them again if they are still needed.

### A scan that waits for a code

A target whose sign-in sends a code to a person makes the scan stop at the
sign-in and wait. Its page then shows **Sign-in code**, the account it signs
in as, and the time that is left.

1. Read the code where it was sent (the phone or the mailbox of that
   account).
2. Type it under **Sign-in code** and choose **Send code**. This is for a
   signed-in person who may run scans; an API token cannot do it.
3. The scan signs in and goes on.

If the target turns the code down, the page asks for the code again and says
*The last code was not accepted*. Three codes can be tried; then the sign-in
fails.

The scan waits ten minutes unless your administrator set another time. With
no code by then the sign-in fails, and the scan with it; **Stop** ends it
sooner. The code is passed to the scan and is not kept. A scan asks again if
it has to sign in again, and once for each further account that signs in
this way — so a scheduled scan of such a target needs someone at hand.

## 5. Read the result

A scan's page shows what it found and what it tested.

- **Findings** from this scan, by severity.
- **Coverage** — one line per check, with how many requests it sent and what
  it found. The heading says how many checks finished: *17 checks · 15 done ·
  2 incomplete*. A check that did not finish says so in a word:

  | Word | Meaning |
  |---|---|
  | Incomplete | It ran to its end but could not see everything it asked for. |
  | Partial | It reached its time limit; what it found is kept. |
  | Stopped | The scan was halted or its request budget was spent while it ran. |
  | Failed | The check broke off. |
  | Not available | The engine was not there to run. |
  | Not run | The scan ended before its turn. |

  A check that did not finish has not shown the target to be clean. Findings
  it reported earlier are not treated as fixed.
- **Requests** — every request the scan sent, which a check's line filters.
- **Sent as** — how many requests the run sent under each impact class
  (*1,240 Reads · 6 Signs in · 310 Probes with input*). A request refused
  because its class is not one the plan carries is in the request log as
  blocked, with that reason.
- **What changed** since the target's previous scan: findings that are new,
  reopened or no longer seen. Under it, **New on the target** counts the
  hosts, open ports and API functions this scan saw that the target's last
  ten completed scans had not; a count opens their names. A kind of thing no
  earlier scan looked for says *not compared*. A target's first scan and a
  retest say nothing here.

**Partial results** means at least one check did not finish, the record
includes a limitation, or there is too little evidence to confirm completion.
An administrator can review the saved diagnostics. A missing or reversed
time interval has no usable duration. Equal start and finish times count as zero.

### Reviewing pentest rounds

Open the target's **Runs** tab. In **Pentest**, choose **Round reviews →
Needs review**. This shows finished rounds without a decision, changed
results and decisions a second reviewer returned for changes. The **Unfinished**
filter lists rounds that cannot be reviewed yet.

1. Choose **View record** to compare the saved findings and coverage with
   the authorized scope. The record opens in another tab.
2. Choose **Review round**. A signed-in Tester, Lead or Admin can record a
   decision while the project and pentest are open. An API token cannot.
3. Select **Reviewed** when you have examined the record, **Follow-up** for
   outstanding work, or **Inconclusive** when the evidence is insufficient.
   Add a short explanation and a reference to the retained evidence. For a
   follow-up, include the owner and due date. Keep credentials, personal
   data and raw evidence out of notes. Other staff with access to the
   target can see them.
4. Choose **Save review**. When the result or another person's review has
   changed, compare the latest record with your draft. **Use latest
   version** keeps your draft for editing. Save again to confirm the
   reconciled decision. If the project or pentest closes during editing,
   the dialog keeps your draft read-only. Copy it before closing the dialog.
   A draft is held in the open dialog only.

**Reviewed** means someone read the result. It cannot establish complete
coverage, close a finding, sign off a report or approve another round.
A failed or partial result keeps its original status. Changes to an
individual finding are tracked separately from the saved round.

Open **Quality summary** for the number of finished, partial, failed and
stopped rounds, individual check outcomes, durations and independent decisions.
A missing result for a planned check is listed under **Not run**. **Unknown**
means the stored record cannot establish how the check ended. A completed
round with no usable completion evidence appears as **Partial**.

For an optional independent review, a different signed-in Tester, Lead or
Admin opens **Awaiting check** and selects **Check review for round**.
Compare the evidence and decision. Choose **Agree** or **Return for changes**,
add a short reason and select **Save check**. A returned decision keeps its
original outcome and reappears in **Needs review**. Editing the assessment
clears its independent check. A changed record needs a fresh assessment.
If the reviewed version changes while you write, copy the note and reopen
the record before deciding again.

Before **Close the pentest**, record outstanding limitations and transfer
follow-up work to its owner. An unfinished round blocks closure. Pending,
returned or inconclusive decisions remain visible and cannot be edited after
closure. Independent checks are optional.
Closing cancels every current engagement for this pentest. If another
reviewer changed a decision or a saved result changed while the dialog was
open, compare the updated record even if the counts look the same. Open
**Earlier pentests → Round reviews** for the read-only history. The list
includes the latest 20 pentests, counting any open one. A missing review on
an older pentest means no decision was recorded in this feature.

## 6. Work the findings

A finding moves through these states:

| State | Meaning |
|---|---|
| Open | Reported, not yet looked at. |
| Confirmed | A tester agrees it is real, and has signed it off. |
| Assigned / In progress | Someone is fixing it. |
| Fix claimed | The fixer says it is done. |
| Retesting | It is being checked again. |
| Closed | Checked, and gone. |
| Reopened | It came back, or the fix did not hold. |
| Risk accepted | A Lead accepted the risk, with a reason and a date — and, where the client's person it is accepted for was named, that name. |
| False positive | Judged not to be a weakness. |

Each finding keeps the request and the answer that showed it, so that it can
be shown to the person who has to fix it. A later scan says of each earlier
finding whether it was **reported again**, is **no longer observed**, or was
**not checked** this time.

### Signing a finding off

A finding records two things beside its state: **what stands behind it**, and
**who vouched for it**.

- What stands behind it is *proof on record* (a request and its answer, a
  screenshot, or a file you attached), *a description* (the engine's note, or
  the steps you wrote), or *nothing*. What a retest kept is evidence of the
  retest, not of the finding.
- **Confirm** is the sign-off: you vouch for the finding with what stands
  behind it, and your name and the time are recorded. Only a signed-in
  person can: an API token cannot confirm a finding, and a model cannot. A
  finding with nothing behind it is not confirmed until you attach a file or
  write the steps to reproduce it.
- A finding you write by hand with evidence is signed off by you as you save
  it. Written with nothing behind it, or through an API token, it is a lead.
- A finding that was taken further before anybody vouched for it (its risk
  was accepted, or a scan closed it) is marked **Not signed off**; **More →
  Sign off** signs it without changing its state.
- The sign-off stays while the finding is fixed, retested, closed and
  reopened. It is withdrawn when you move a confirmed finding back to open,
  and when the finding is marked false positive.

A finding's **Trace** says who signed it off and when. A report prints it for
each finding, and is not released while a finding in its body has no sign-off
or nothing behind it (see *Report*).

### Retesting a fix

Every finding can be retested. How depends on what found it, and the
finding's page offers the right action:

| What found it | Retest |
|---|---|
| A built-in check that only reads, a Nuclei template, a check that asks as an account (the access matrix, the session check), or a passive ZAP alert that one of RiftScope's own checks also covers (headers, cookies, CORS, banners) | **Retest this check**: the engine asks again, at once, for that finding alone. |
| A class that changes the target (SQL injection, command injection, file upload, brute force, API access control, API input validation) | **Plan a retest**: a plan of that class alone, aimed at where the finding was found. It waits for approval like any plan, and is made only where the project has destructive testing granted. |
| A person (written by hand or imported), or anything the engine cannot ask again: the page says why | **Record retest**: you retest by hand and record what you found. |

- **Retest this check** and **Re-run this check** send requests to the
  target, so they run under the approval a scan runs under. Signed in, your
  click is that approval, and the audit entry says what was approved: the
  check and its version, the impact classes of its requests, who asked and
  who approved. Where the approval policy asks for a second person for every
  plan (Scan configuration → *Second approver: always*), your click is put
  on record as a request and nothing is sent; it starts when somebody else
  who may run scans asks for the same. An API token's call is always a
  request (it answers `202`), which a signed-in person approves the same
  way. A request stands for seven days.
- The engine's retest of an account check's finding signs in the accounts the
  finding names. Where one of them can no longer sign in, the retest says so
  and moves nothing.
- A plan's scan that ends closes the finding where the class attacked the
  finding's place and no longer found it, and reopens it where it did. A
  rejected plan, or one that could not reach the place, moves nothing.
- **Record retest** (under More where it is not the main button) takes the
  outcome — *Fixed*, *Still there* or *Could not tell* — what you did, and up
  to five files as evidence. The files are attached to the finding, marked
  as the retest's. A Tester, a Lead or an Admin records it, signed in: an API
  token cannot.
- The outcome moves the finding as a person may move it: *Fixed* closes a
  finding whose fix is claimed, *Still there* reopens a closed one and leaves
  an open one open, *Could not tell* moves nothing.
- Every retest, the engine's, a plan's and yours, is listed under
  **History → Retests** with its outcome, who and when.

### A retest round

The project's **Retests** tab → **Start a round** looks at several findings
again together: those whose fix is claimed (of every target, or of one),
every finding of a report that is still open, or the findings you choose.

- The engine retests what it can by itself, one finding after the other. It
  waits while a scan runs on a finding's target.
- The engine's part runs under the same approval as a single retest. A
  round an API token starts, or one you start where the policy asks for a
  second person, is made and waits: its page shows **Approve and start** to
  a signed-in person who may run scans (the second person: not the one who
  started it). Nothing is sent before.
- Each finding that needs a plan gets one, which waits for approval.
- Each finding only a person can retest is listed as theirs, with **Record
  retest** beside it.

The round shows each finding as *Waiting*, *Running*, *Fixed*, *Still there*,
*Could not tell*, *Needs a plan* or *Needs a person*, and keeps who started it
and when. A round the kill switch or a restart stopped is resumed with **Take
up again**. A report's JSON export carries the project's rounds
(`retest_rounds`), each as the round's page shows it.

### Reviewing manual evidence

In **Test coverage**, choose **Review notes**. The number counts records
with one or more documentation issues. Expand a group to see each reason.

- Supply the missing explanation, including the date and a reference to
  the approved evidence where relevant. Keep secrets out of free text.
- If a case marked *Not applicable* has a related finding, check both
  records. Saving a mark as *Not applicable* unlinks a directly linked
  finding and preserves it in the findings register. An independently
  associated finding can keep the warning visible.
- When newer evidence exists, compare it with the saved decision. Saving
  again confirms your review and records your identity and the time.

These prompts never change the recorded outcome, approve a finding or
start a test. A zero count says only that these checks found no issues in
the existing notes. It says nothing about unrecorded work.

If someone saves first, the editor shows the current record beside your
draft. **Keep my draft** lets you reconcile the differences before another
save. **Use latest record** replaces your draft. Unsaved text stays in
memory and can be lost if the tab closes.

For API integrations, read the mark's `revision` and submit it as the
`if_revision` query parameter on PUT or DELETE. For the first PUT, use
`if_revision=absent`. On HTTP 409, reload the record and compare before
retrying. Old clients that omit this parameter retain unconditional writes.
The ordinary permission and closed-project checks still apply.

### Writing on a finding

**More → Edit** on a finding's page.

- A finding **a person wrote** (by hand, or imported) can be rewritten: its
  title, description, evidence, CWE, CVE, OWASP category, address, parameter
  and severity. A severity that comes from a confirmed CVSS 4.0 vector is
  changed by confirming another vector.
- A finding **an engine filed** keeps what the engine observed. You add to
  it, and may give it a title of your own; the engine's title stays on the
  finding and in the report.
- To any finding you add **steps to reproduce**, the **impact**, a
  **remediation** (reports then print yours in place of the generated advice
  and say a tester wrote it), **references**, and the **testing-guide case**
  it belongs to (`WSTG-INPV-05`); the coverage matrix counts the finding for
  that case.

Every change is listed under **History** with what was changed, and kept in
the audit log with what each field was and became. Secrets typed into the
evidence or the steps are masked when they are saved.

**Requests kept** on a finding is what the scan sent and what it was
answered, masked. Each record has a tab **Record**: when the request was
sent, when the record was stored, and the SHA-256 digest taken when it was
stored. The record is checked against its digest every time it is opened and
every time a report is built. One that no longer matches is marked *Changed
after it was stored*, in the application and in the report, and the audit
log gets an entry: do not rely on it, and run the check again. Proof an
earlier scan kept is not replaced when a newer scan reports the finding
again; it is listed under **Earlier proof**. Records from before digests
were kept say that their digest was taken at an upgrade, and records of an
external engine or an import carry no send time.

**Attachments** on the Details tab takes PNG and JPEG pictures, PDFs, text
files and HAR recordings, 15 MB each and 20 a finding, each with a caption.
The technical report prints the pictures as evidence figures. A file is kept
as it was uploaded, with its SHA-256: nothing inside it is masked, so take
sessions and passwords out of a recording before you attach it. Whoever may
read the finding, a client viewer too, may download its attachments.

**Rating → CVSS 3.1 by a tester** opens a calculator. The score is printed
in reports beside the CVSS 4.0 rating, which stays the finding's severity.

**Rating → EPSS**, on a finding that names a CVE: FIRST's estimate that the
CVE is exploited in the next 30 days, its percentile, and the day the score
is as of, beside **Known exploited** when CISA's catalogue lists the CVE. Both
come with the CVE feed (the `cve-db` definitions package, from the Update
Server's vulnerability feed), on the feed's schedule: nothing is fetched to
show them, and an installation without the feed reads "Not known". A score
more than 30 days old says how old it is. EPSS changes neither the severity
nor the priority (a CVE on CISA's catalogue proposes a priority one step
higher, as before).

The finding keeps what the feed said when it was last stored: by a scan
(each time it is seen again), when a person writes it or changes its CVEs,
and by an import. So the score shown is the one the finding was rated with,
with its day and the version of the EPSS model, and the mark carries the day
CISA added the CVE and the catalogue version that was read. Where the feed
in use says something else today, that value stands beside it as "now". The
technical report prints the same beside the CVE, and the JSON and SARIF
exports carry it.

**More → Remove** takes a finding a person wrote out of the lists and the
reports. A Lead or an Admin does it, signed in, with a reason that the audit
log keeps. An engine's finding is not removed: mark it a false positive.

### Importing other tools' results

**Import** on a target's **Findings** panel takes one file:

| Tool | File |
|---|---|
| Burp Suite | The issues export (XML), with requests and responses in base64. |
| ZAP | The JSON or the XML report. |
| Nuclei | JSON lines (`-jsonl`), or the array of `-json-export`. |
| Nessus | The `.nessus` export. |

The answer counts every result of the file:

- **Imported**: a new finding. It says which tool it came from and who
  imported it. Another tool said it, so it is a **lead**: listed apart from
  the findings and counted in no report until you confirm it. A person
  retests it (**Record retest**).
- **Already known**: the target has a finding at the same address, for the
  same parameter and weakness. Nothing is added; the finding notes that the
  tool reported it too.
- **Not this target's**: the result is on another host. It is not imported,
  and the hosts are named.
- **Refused**: the result could not be read as a finding, with the reason.
  Nessus results rated *None* are the scanner's notes about the host and
  are refused.

A file over 30 MB or 5,000 results is refused whole. Nothing is sent to the
target: an import reads the file.

## 7. Report

**Reports** makes, for a project:

| Report | For |
|---|---|
| Executive | Leadership: where things stand. PDF, Word. |
| Technical | The full findings, with evidence and remediation. |
| Tracker | A spreadsheet or issue-tracker export. |
| Delta | What changed since an earlier report. |
| Closure | The formal closure letter — headed a **status letter**, and saying so, while findings remain open. |

Reports are available in English and Bahasa Indonesia.

**The standards a report is held to** are the project's choice (**Settings →
Frameworks**):

- **OWASP Top 10.** A finding shows its category of both lists, 2021 and
  2025. The technical report's table *Findings by OWASP Top 10* is of one of
  them: 2025 for a new project, and 2021 for a project that was there before
  the choice, until you change it.
- **Compliance frameworks.** PCI DSS, ISO/IEC 27001, OWASP ASVS 4.0.3 and
  5.0, MASVS for a mobile app, OJK, Bank Indonesia, the personal data
  protection law, and BSSN's regulation 4/2021 for a government system. A
  new project starts with ASVS 5.0; an older one keeps 4.0.3 until you
  change it. The two versions number their chapters differently, so a
  control always says which version it is of.

A mapping aids judgement. It is not an assessor's opinion, and not legal
advice.

**Whose report it is.** A report is the testing firm's. An administrator sets
the firm's name, logo (PNG or JPEG), contact line, confidentiality marking,
cover text and the signatories of a letter in **Admin → Report identity**.
With no name set, reports carry the name the license was issued to; with no
license either, they name no author. RiftScope is named once, as what
produced the document.

**What a person writes.** On a project's Reports panel, whoever generates
reports can write its **executive summary**, **conclusion** and
**limitations**, in each report language. A written text stands in the
report under the name of whoever saved it; where none is written, the
sentences made from counts stand as before. The limitations section is always
in the technical report: the person's text first, then what the scans' own
records say was not tested. The AI reporter's approved draft can be taken as
the start of an executive summary; it is in no report until a person saves
it. The same panel lists the project's **testers** — accounts of the
installation, with their part in the test and their qualifications — and the
technical report prints them, a statement of what was covered for each
target, and a timeline of activity taken from the audit log.

Wait for the saved text to load before editing. If another author saves
first, the editor keeps your draft alongside the latest text so you can
reconcile the two. Each section and language has its own revision. API
clients must include the saved `revision` when changing or clearing text.
On HTTP 409, reload the section and compare both versions before retrying.

**Finding a report.** The Reports page searches all reports you can see.
Filter by project or report kind, or search for words in the title,
project, filename, author or kind. The total counts all matches across
pages. A newer draft that you cannot see leaves the most recent released
version marked as current.

**Draft and release.** A generated report is a **draft**: its pages are
marked Draft, and client viewers (and anybody pinned to a client's
organization who cannot generate reports) neither see nor download it.
**Release** makes it what the client reads; it is a person's act, recorded
with who and when, and an API token cannot do it. Generating the same report
again makes the next **version**, which says what it replaces; only the
newest version can be released, and a released report never changes. An
administrator can require that another person than the one who generated a
report releases it (Admin → Report identity); that is off unless turned on.

**What holds a release back.** A report's body takes findings that a person
signed off and that have something on record behind them. A draft shows the
others too, each marked **Not signed off** or **No evidence on record**, and
its summary says how many there are. Such a draft is not released: Release
answers with how many findings hold it back and which. Confirm each (or give
it its evidence, or mark it false positive), generate the report again, and
release that version. A draft generated before a finding was signed off stays
as it was generated. Leads do not hold a report back: they are in their own
section, which says that they are not findings of the report. The ⓘ beside
a held draft links to **Findings** narrowed to *Holding a report back only*:
every finding past a lead that nobody signed off or that has nothing on
record behind it, in any project you can see
(`/findings?status=unsigned`).

**Wording and older drafts.** RiftScope checks the wording when it generates
the report. If a claim blocks release, edit the source text and generate a
new version. The original draft still contains the claim. After upgrading,
regenerate any draft that lacks a saved wording check before releasing it.
Reports already released stay available with their original files.

For new reports, editing the text of a finding in the report body or
replacing its sign-off also marks the report out of date. Reports scoped
to other targets stay current. Older reports can only show changes to
fields they recorded.

**The file's digest.** Each stored report has the SHA-256 digest of its
file, taken when it was generated; the ⓘ beside a report's status shows it,
and a download carries it in the `Repr-Digest` header. `sha256sum` on a
downloaded file gives the same value; a copy that gives another is not that
file. A draft and its released document are two files with two digests. The
stored file is checked against its digest before a release and before every
download, and one that was changed after it was stored is not handed out:
generate the report again. A report cannot print its own digest, so a
version prints the digest of the version it replaces. Reports from before
digests were kept got theirs at an upgrade, and the tip says so.

**The signed manifest of a released report.** The same tip has **Signed
manifest** for a released report (`GET /api/reports/{id}/manifest`). It is
this installation's signed statement about that report: its kind, version
and file name, the SHA-256 of its file, who generated and who released it
and when, and the audit entries that recorded both. Hand it over with the
report. Whoever receives the two, and has been told the installation's key
fingerprint (Admin → Audit, the ⓘ beside the chain's status), can check
that the file is the one that was released, without access to RiftScope:

```python
import base64, hashlib, json
from cryptography.hazmat.primitives import serialization

def check(manifest, file_bytes, fingerprint):  # the manifest, parsed
    key = serialization.load_pem_public_key(manifest["public_key_pem"].encode())
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert hashlib.sha256(raw).hexdigest() == fingerprint  # the installation's key
    key.verify(base64.b64decode(manifest["signature"]),
               manifest["statement"].encode())  # raises if it does not hold
    said = json.loads(manifest["statement"])
    assert said["alg"] == "ed25519/v1"  # how it says it was signed: check it that way
    assert said["what"] == "riftscope.report-release/v1"
    assert hashlib.sha256(file_bytes).hexdigest() == said["report"]["sha256"]
    return said
```

Before a manifest is signed, the report's row is held against the audit
entry written when it was generated, and its stored file against the row. A
report that fails either gets no manifest, and the audit log says so. A
draft has no manifest. A manifest says which file was released and by whom;
it says nothing about whether the report's content is right.

**The record of a risk acceptance.** On a finding whose risk is accepted,
History shows the day the acceptance ends. For those who may accept a risk,
the ⓘ beside it has **Signed statement**
(`GET /api/findings/{id}/risk-acceptance/record`): this installation's
signed statement of who accepted the risk and in what role, on whose behalf
as it was stated to them, until when and why, with the audit entry that
recorded it. It is checked as a manifest is: the same key, the same
signature over `statement`, and `what` is `riftscope.risk-acceptance/v1`.
Before it is signed, the finding's row is held against that audit entry; a
row whose end date or named person was changed outside the product gets no
statement, and the audit log says so. The statement says what an account
recorded here. It is not the client's own signature: have the client sign
their acceptance, and keep that document with the statement. A technical
report's table of accepted risks now also gives the day each was accepted.

**The retest record of a finding.** A technical report prints, under each
finding that was retested, its retests on record: when, how (the check run
again, a scan aimed at the finding, or by hand), who started it or carried
it out, in which round, and the outcome with the status change it made. What
a person wrote of a retest by hand is printed under its row, and is read for
the two claim words before the report is released. A report a client viewer
generates does not name who retested. The JSON export has the same records
under each finding (`retests`).

**The JSON export has a published schema.** A report generated as JSON says
which schema it follows and in which version (`meta.schema`,
`meta.schema_version`). The schemas are JSON Schema files that come with the
release and that the installation serves to anyone who may read reports
(`GET /api/report-schemas`). What every key holds, how a version changes (a
key added is a minor version, a key removed or changed a major one) and how
to check a document against its schema are in `docs/report-export.md`. The
comparison a delta report writes has a schema of its own.

**The standards and versions a report used.** A finding is mapped to the
OWASP Top 10 of 2021 and of 2025, to the API Security Top 10 of 2023 on a
target that is an API, and to the controls a person approved for it. Each
mapping is on record with the standard's version and where it came from; the
ⓘ beside a finding's categories lists them. A technical report ends with a
section, **Standards and versions**: every standard it refers to, in the
version it used, with where each list was read, the SHA-256 of the list as
shipped, and how many of its findings are mapped to each. The same list is
stored with the report (the ⓘ beside its status; `standards` in the API),
and is in the JSON and SARIF exports and in the audit pack. A mapping says
which item of a standard a finding bears on. It is not a statement that the
system meets the standard.

A mapping stays as it was filed. An upgrade that ships a changed mapping
table moves no finding and no report by itself. When the tables of the
release in use would file some findings of a project otherwise, the Reports
panel says how many; **Review** lists them with what each is filed under and
what it would be, and **File again** (for whoever may release reports,
signed in) files them under the new tables. Each finding that moves gets an
entry in the audit log with both. Stored reports stay as they are: generate
a report again to issue it under the new mappings. A finding is also filed
again when a person changes its weakness or category, or a scan stores it
with another; the audit log keeps what it was.

**Who accepted a risk.** Reports and letters say a risk was formally
accepted and name the account that accepted it and its role. They say the
client accepted only where the acceptance was recorded as made on behalf of a
named person of the client's ("Accepted on behalf of", when accepting a
risk), and then quote that name.

**Writing up elsewhere.** A technical report can be exported as **SysReptor
JSON**: `cat file.sysreptor.json | reptor finding` creates each finding in
the SysReptor project the client is pointed at.

## Repeating a scan

A **schedule** runs a scan of one target at set times: every N hours, daily,
or on chosen weekdays, at a time in the time zone you pick. It is approved
once, like a plan, and then runs unattended while that approval stands;
changing what or when it runs asks for approval again. A schedule never runs
tests that change the target.

**Watch** sets the schedules up for you. Switching it on, in the Schedules
panel of a target's Runs tab, makes two: a Full scan at Passive intensity
every week and one at Active intensity every 30 days (for a network range,
its hosts and their services every week). They wait for approval like any
schedule. Switching Watch off removes the schedules it made and leaves your
own.

Between scans, two things can tell you something changed, if a notification
channel asks for them (**Admin → Notifications**):

- **Something new appeared**: a scan saw a host, an open port or an API
  function its earlier scans had not.
- **CVE feed matched**: a newer CVE feed names a flaw in a version already
  on record, the libraries of an Android app's newest build or the server
  banner of a web target. Nothing is sent to the target for it. Such a
  finding says *Matched by the CVE feed* until a build, a scan or a retest
  sees it.

A webhook channel can be given the format of Slack or Microsoft Teams.

## A model that writes requests

Off unless you switch it on, and only in a round of a pentest that asks for
it.

**What it is.** In such a round a model is shown the places the earlier
rounds found, one address at a time, and writes requests for them: a place, a
value and what would prove something. RiftScope checks each against its
rules and sends it through the scan like any other request. Code decides
what the answer showed. Nothing the model says is a finding.

**What it needs.**

1. A model configured by an administrator, and the **Full** AI level.
2. The project's switch **A model may write requests** (project → Settings →
   How much AI). Switch it on only where the Rules of Engagement allow it:
   parts of the target's answers are shown to the model, masked.
3. The family **Requests a model writes** in a round, and a person who
   approves that round's plan.

**What it may do.** Without the destructive authorization it may only look
(a GET) and ask a place as another account. With it, it writes values and
requests by POST, PUT and PATCH, each of which does what the request does.
It never sends DELETE and never names another host.

**What you see.** The Pentest panel counts its steps: sent, refused, and
shown. A finding it led to says so in its description. What it suspected
and nothing could check is listed under next steps, for you to test by hand.
An administrator can read every step.

## What a model is sent

Whatever asks a model (a proposal, a report summary, a scan's director, a
model that writes requests, a design reading, a question) goes through one
step first.

- **Secrets** are masked: stored credentials of the project's targets,
  tokens, keys, cookies, card numbers.
- **Personal data** is masked: e-mail addresses, telephone numbers,
  Indonesian identity (NIK) and tax (NPWP) numbers. An administrator can
  leave these in for a model inside your own network
  (`RS_AI_REDACT_PII=false`); a model outside the installation is never sent
  them.
- **Names** on the project's own records go out as stand-ins such as
  `[NAME:1]`: the client organization, the project, the people named on it
  and on its authorization, its testers. They are put back in the answer,
  so what you read names them. A name of fewer than four letters, or one
  that stands on none of these records, is not replaced.
- **A request a model inside your network declined** is not passed on to a
  model outside it. A proposal for it is not made, and says so; a design
  section is read by the built-in reader. A design document is the
  exception, where the project's switch allows it.

**See what the model receives** on a proposal shows the text after this step, and
how many values of each kind were masked. Stored evidence is not changed by
any of this.

**What is kept of a call.** A proposal a model answered keeps the text the
model was sent, as it left this step, and the model's answer. The line under
a proposal says which version of the agent's instructions asked (*Prompt
version*); two answers with the same version were asked in the same words.
An administrator can open **Show what the model was sent** on the proposal;
each such read is written to the audit log. A scan's director and a model
that writes requests keep the same for every call, with the account that
asked for the scan. When the AI log's retention period has passed (Admin →
Retention), the two texts are emptied and their digest stays.

**A month's cap for a project.** Beside the installation's caps, the server
can hold any one project to a number of tokens or a sum of money a month.
A project that reaches it is answered by the built-in forms until the month
ends, and a proposal made then says so.

## Asking a question

On a project's page and on a target's, the **Ask** tab takes a question in
words: which findings were never retested, what changed since the last scan,
which functions were not tested as a second account.

**What it is.** The model your administrator configured reads the project's
stored records — findings, scans, rounds, coverage, the request log — as you,
with your role, and answers from them. It reads one project: the one whose
page you asked on. It sends nothing to a target and changes nothing.

**What it needs.** A model configured by an administrator (the built-in
proposer cannot answer a question), the **Half** AI level or above, for the
installation and for the project, and an edition with model-backed AI. Where
one is missing, the tab says which, and which setting would change it.

**What you see.** The answer, with each record it names as a link to that
record's page, and under it the records that were read for it. An answer may
name only a record that was read: a claim about any other is removed before
you see it, and the answer says that one was left out. A link is there so
that you can check what the answer says of a record; read the record before
you rely on it. Under each answer stands which model answered, whether what
it read left the installation, and how many values were masked first.

An answer may suggest work: a rating, fix advice, the next round. Each is a
button that asks the named agent for a proposal, which then waits in
**Approvals** like any other. Nothing happens until a person approves it.

**What is sent.** Secrets, personal data and the project's names are masked
before a model reads anything, in your question too (see *What a model is
sent*). What a design document says stays out
of a model outside the installation unless the project allows it. **See what
a question sends** shows the first thing the model would be handed, and
where it would go, without asking it.

**What it costs and what is kept.** One question is held to a fixed number of
readings, turns and seconds; one that needs more is not answered, and says
so. Its tokens count toward the month's cap; once the cap is reached, nothing
is answered until the month ends. Your conversations are yours alone: nobody
else can open them, whatever their role. You can delete one, and they are
deleted with the project. That a question was asked — by whom, of which
model, how much was masked — stays in the audit log and the oversight
record, without its words.

## Connecting an assistant

Off unless an administrator switches it on.

**What it is.** RiftScope answers the Model Context Protocol (MCP), so an
assistant you already work with, such as Claude Code or the one in your
editor, can read what you may read and prepare work for you. It signs in
with one of your API tokens and acts as you, with your role. What a tool
returns goes to the model of whoever connects: connect only an assistant
your Rules of Engagement allow to see the results.

**Setting it up.**

1. An administrator turns on **Admin → Agent access**. The page shows the
   address, `https://<your RiftScope>/api/mcp`, and a configuration to copy.
2. Make a token: your name at the top right → **API tokens**. A read-only
   token gives the assistant the tools that read and none that propose.
3. Give the assistant the address and the token. In Claude Code:

   ```
   claude mcp add --transport http riftscope https://<your RiftScope>/api/mcp \
     --header "Authorization: Bearer rs_…"
   ```

   Another client takes the configuration the page shows, in its own
   settings file.

Revoking the token ends the access at once. A client viewer's token is
refused.

**What it can do.** Read projects, targets, findings with their evidence and
fix advice, scans and pentest rounds, coverage, what the scans learned of a
target, its approved functions, the difference between two scans, and the
proposals that wait. And prepare three things, each of which a person
decides in RiftScope:

| It can | Which ends as |
|---|---|
| Plan a scan of a target, from a profile or a saved preset | A plan in **Approvals**, like any other |
| Ask one of the AI agents for a proposal | A proposal under **Admin → AI agents** |
| Write down something you found by hand | A draft on **Findings**, shown only to you |

A draft is not a finding. It is in no list, count or report until you open
it, read it and confirm it; it then becomes a finding you added by hand.
Discarding it throws it away.

**What it cannot do.** Approve or reject anything, verify ownership, read or
set a target's credentials, authorize destructive tests or a port scan, stop
all scans, change users, tokens, the license or the scan configuration, or
release a report. Those stay with a signed-in person.

**Text from a target.** Evidence can hold words somebody put on a page to
steer the assistant that reads them. RiftScope masks secrets in such text
and hands it over apart from its own words, in fields marked as untrusted.
An assistant can still be misled by it: read what it concludes as you would
read a note from a stranger.

**What is recorded.** Every tool call is in the audit log with your name,
the first characters of the token, the tool and what it was about. The
oversight record (**Admin → AI agents** → Oversight record) lists the calls
beside the proposals.

## The application's design document

A scan sees what an application does. Its design document (an FSD) says what
it is meant to do: who may reach what, whose an object is, what a field may
hold. Give RiftScope that document and it aims at it.

**1. Upload it.** A target's **Design** tab takes a PDF, a Word document,
Markdown or text. It is split into sections and read in the background.

**2. Review what was read.** Each item is one thing the document says, with
the sentence it came from behind its ⓘ. Approve what is right, exclude what
is not, edit, or write a rule of your own. Nothing steers a scan before you
approve it. For each role the document names, say which account of the
target stands for it — or that no account of that role was given, which is
worth saying: a function kept for that role must then refuse every account
you have.

**3. Let it lead.** *Fill in the catalog* writes onto the Function Catalog
who a function is for and what its fields may hold, and adds functions the
document names as pending ones. *Propose a design brief* asks for what a
tester would try first for each rule; it waits in Approvals. The next scans
ask the rules about access directly, and try the places a rule names first.

**4. Read the rules.** The Design tab says how each rule stands: held, not
held, tested in part, not tested (and why: no account for its role, no
function known, a test that needs both keys), or left for you. A rule that
is not held is a finding that quotes the rule. The report's method says how
many rules there were and how they stood.

**Who reads the document.** With no model, the built-in reader lists the
sentences that hold a rule — must, only, at most — for you to turn into
rules. With a model, the reading seat's model reads it, and code drops any
item whose sentence is not in the document. A design document is your
customer's: it goes to a model outside your installation only where the
project's switch **Design documents may go to a model** is on. Switch it on
only where the customer agreed.

## How this stands against a standard for autonomous testing

OWASP has a draft *Autonomous Penetration Testing Standard*, built on three
things: a scope that is enforced, a person's oversight, and a record that
can be audited. RiftScope was built on the same three before the draft
existed, and where a customer or an auditor asks how a test that used
automation was governed, this is the answer to give — each line names where
to see it.

| The draft asks for | In RiftScope | Where to see it |
|---|---|---|
| Authorization before anything is sent | Ownership verified, a signed Rules of Engagement on file, inside the window: asked when a scan is planned, approved, started, and every few seconds while it runs | The target's page says which part is missing; `docs/scan-flow.md` section 1 |
| A scope the automation cannot leave | Every request of the built-in checks is held to the target's host, ports and resolved address before it is sent; the external engines send through a proxy that applies the same rules; an installation's own deny list stands above every project | `docs/scan-flow.md` section 3 |
| A person's oversight | A person approves each plan, or once the limits of an engagement; never an API token. A person turns on anything that widens a project's scope | **Approvals**; the audit log |
| No destructive action without consent | Tests that change the target need two separate authorizations, the project's and the scan's own; a plan says in capitals what it will leave behind | The plan's notes |
| A way to stop | The kill switch halts all scanning within seconds; Halt testing stops one project until a named person lifts it; Stop ends one scan; a withdrawn authorization ends a running scan | **Scans**, a project's page |
| A model that cannot act alone | A model proposes; where a project allows it, a model may write a request, which the engine holds to its rules, sends and judges. Nothing a model says is a finding, and a model's doubt about a finding asks for a second look and dismisses nothing | *A model that writes requests*, above |
| Findings that rest on evidence | Code decides what an answer showed; each finding keeps the request and the answer, and records what stands behind it and who signed it off; what the engine was not sure of, and what another tool or a model said, is listed apart as a lead; a report is not released while a finding in its body has no sign-off or no evidence | A finding's page; `docs/scan-flow.md` sections 12 and 13; `docs/adr/0013-evidence-gate.md` |
| A record that can be audited | An append-only log chained by hashes and checkpointed with a signature every hour, with every plan, approval, start, stop and decision; every request a scan sent; every prompt and answer of a model | **Audit**; `GET /api/audit/export` |
| Saying what was not tested | Coverage per check, a ledger per place, the cases left to a person | A scan's **Coverage**; a target's **Coverage** tab |

The draft is not final, and RiftScope claims no conformance to it. The table
is what to point at.

## What a scan asks of bodies, of limits, and of an AI feature

A scan that may not change anything also **measures and reads**: a list's
page-size parameter is asked with a larger size to see whether the list has
a ceiling, a GraphQL endpoint is sent one deep query and one with many
aliases, and what a page hands out is read for serialized objects, for the
addresses of cloud storage, and for names of the target's own domain that no
longer resolve. Each of these is a request or two, or none: nothing is
repeated, and nothing is asked of a storage service.

A scan with **both keys** that attacks goes on to the bodies of requests
that change something — the POST forms of the pages it attacks, what the
pages' scripts send, and the approved functions that write. It writes a
template expression and, where a field names a file, a path into their text
fields; sends an XML body with an external entity and a JSON body with a
prototype member; and sends an upload form's files also where the page's
script sends them. Each request does what the form or the function does, and
the plan says so before you approve it.

**A target's own AI feature.** In the Function Catalog, mark a function
**Takes a prompt** where it hands what it is sent to a language model — a
chat, an assistant, a summary. A scan with both keys then sends it a plain
question and three fixed instructions that ask for two made-up words joined
into one, and nothing else. A finding means the feature followed an
instruction hidden in a document it was asked to summarize; a lead means it
followed one when asked, which only you can judge for what the feature is
for. Each request is a call of the feature. Only a signed-in person can set
the mark.

## What RiftScope leaves to you

Business logic, a flow of several steps that depends on what the application
is for, and anything that needs outside knowledge are listed for a person to
test, not passed over. The **Coverage** tab of a target shows, area by area,
what was tested, what was found, and what still needs a person.

Read a status as what was asked, not as a verdict on the application:

- **Tested, nothing found** is said of four cases only, where a scan asks
  what the case asks: the files for crawlers, the transport-security
  header, the browser cache and cross-origin sharing.
- **Partly tested** is every other case a scan reaches. The line under it
  says what a scan did, and *For a person* says what is left.
- A case rests on the part of a test that asks its question. A scan that
  attacked the sign-in and found no one-time-code step has not tested
  whether a code can be skipped; a scan in which ZAP only read has tested
  none of the cases only ZAP's attack reaches; a page's own script is tested
  only where the scan opened pages in a browser. *To test it* says what a
  scan would have to be.
