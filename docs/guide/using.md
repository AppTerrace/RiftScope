# Using RiftScope

For the people who test with it and read its results. It follows one
assessment from start to finish.

RiftScope does a tester's passes over an application as scans a person
approves, and keeps a record of what was tested as well as what was found.
Four things hold whatever you do:

1. **Authorized targets only.** Nothing is sent to a target until its
   ownership is verified and a signed Rules of Engagement is on file.
2. **A person approves.** Every scan is a plan somebody approves before
   anything is sent. The AI proposes; it never sends traffic.
3. **Non-destructive unless separately authorized.** Tests that change data or
   guess passwords need an explicit, second authorization.
4. **Scope is enforced below the scan.** A proxy the scanner cannot go around
   refuses everything outside the project's scope.

## Who does what

| Role | Can |
|---|---|
| **Admin** | Everything, including users, licensing and the installation. |
| **Lead** | Manage projects and targets, verify ownership, run and approve scans, triage findings, accept risk, generate reports, resume after a halt. |
| **Tester** | Run and approve scans, triage findings, add findings by hand, generate reports. |
| **Developer** | Read findings and reports; work on the findings assigned to them (start fixing, claim the fix). |
| **Client viewer** | Read the projects, findings and reports of their own organization. Nothing else. |

Admin, Lead and Tester accounts are the tester seats a license counts.

## 1. Set up the work

- **Organization** — the client you assess for (**Admin → Organizations**).
- **Project** — one assessment for that client. It carries the **Rules of
  Engagement** document and the **authorization window**: the dates between
  which testing is allowed. Outside the window nothing runs.
- **Target** — what is tested: a web application, an API, a host, a network
  range, or a mobile app (analysed from its APK or IPA file; never scanned
  over the network).

## 2. Verify ownership

A target is verified in one of three ways: a **DNS TXT** record, a file under
**`/.well-known/`** on the target, or a **signed letter** of authorization that
a second person reviews.

A target can be scanned only when all of this holds, and its page says which
part is missing:

- the target is ready and its ownership is verified;
- its project is active, with a signed Rules of Engagement on file;
- today is inside the project's authorization window;
- the Rules of Engagement cover what this target needs (port scans for a
  network range, private addresses for a target at one).

## 3. Plan a scan

Start one from **Scans** or from the target's page.

| Choice | Meaning |
|---|---|
| **Profile** | *Quick* reports High and Critical findings only. *Full* reports every severity. *Focus* tests the API functions you approved from a specification. |
| **Intensity** | *Passive* reads the base page: a handful of requests. *Active* (the default) adds error and reflection probes. *Thorough* adds directory enumeration at a higher rate. |
| **Engines** | Nuclei and ZAP beside the built-in checks, where the license and the installation have them. |
| **Sign-in** | Set on the target: none, a header, a cookie, an API key, a form login, or a sign-in in a browser. Further accounts let the scan test what one user can see of another's. |

RiftScope then shows the **plan**: the checks it will run, an estimate of the
requests it will send, and anything it will leave out and why. Nothing has
been sent at this point.

## 4. Approve it

The plan waits in **Approvals**. Whoever approves it is recorded on the scan.
A plan that would change something on the target asks once more before it
runs. A rejected plan sends nothing.

An approved scan waits in the queue for a free slot, and the authorization is
checked again at the moment it starts.

**The kill switch** (on the Scans page) halts all scanning at once. What the
scans had found is kept. Resuming is for a Lead or an Admin, or whoever
halted it.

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

A result that says **Partial results** means some checks did not finish; ask
an administrator, who can see why, and plan the scan again.

## 6. Work the findings

A finding moves through these states:

| State | Meaning |
|---|---|
| Open | Reported, not yet looked at. |
| Confirmed | A tester agrees it is real. |
| Assigned / In progress | Someone is fixing it. |
| Fix claimed | The fixer says it is done. |
| Retesting | It is being checked again. |
| Closed | Checked, and gone. |
| Reopened | It came back, or the fix did not hold. |
| Risk accepted | A Lead accepted the risk, with a reason and a date. |
| False positive | Judged not to be a weakness. |

Each finding keeps the request and the answer that showed it, so that it can
be shown to the person who has to fix it. A later scan says of each earlier
finding whether it was **reported again**, is **no longer observed**, or was
**not checked** this time.

## 7. Report

**Reports** makes, for a project:

| Report | For |
|---|---|
| Executive | Leadership: where things stand. PDF, Word. |
| Technical | The full findings, with evidence and remediation. |
| Tracker | A spreadsheet or issue-tracker export. |
| Delta | What changed since an earlier report. |
| Closure | The formal closure letter. |

Reports are available in English and Bahasa Indonesia.

## Repeating a scan

A **schedule** runs a scan of one target at set times: every N hours, daily,
or on chosen weekdays, at a time in the time zone you pick. It is approved
once, like a plan, and then runs unattended while that approval stands;
changing what or when it runs asks for approval again. A schedule never runs
tests that change the target.

## What RiftScope leaves to you

Business logic, a flow of several steps that depends on what the application
is for, and anything that needs outside knowledge are listed for a person to
test, not passed over. The **Coverage** tab of a target shows, area by area,
what was tested, what was found, and what still needs a person.
