# 0005. A project's authorization is a record in versions, and the gate holds the project inside it

- Status: accepted
- Date: 2026-12-11
- Matrix rows: A1a, A1b, A6, A10
- Migration: 0078 (M1 of the roadmap, approved by the owner on 11 Dec 2026)

## Context

NIST SP 800-115 (Technical Guide to Information Security Testing and Assessment, September 2008) puts the authority for a test in a signed document and says what follows from it:

- Section 7.2, Assessing: "The plan or ROE should be followed unless specific permission to deviate has been obtained, normally in writing, from the original signatory or individual in command."
- Section 6.5: "The ROE provides authorization for the assessors to conduct such activities as part of the assessment process."
- Appendix B (Rules of Engagement Template), 2.2 Test Schedule: "This section should also address hours during which the testing will take place".
- Appendix B, 3.2 Incident Handling and Response: "The organization's incident response call tree/chain of command should be provided in a quick-reference format."
- Appendix B, 4 Target System/Network: "It is also crucial to identify any system not authorized for testing—this is referred to as the “exclude list.”"
- Appendix B, 5.3 Data Handling: "Identifies guidelines for gathering, storing, transmitting, and destroying test data, and establishes detailed, unambiguous requirements for data handling."
- Section 7.4.2, Data Storage: "Organizations should ensure the secure storage of all sensitive assessment data, such as the assessment plan or ROE, raw vulnerability data, and assessment reports." and "Retention requirements for security assessments data vary and may not be explicitly stated for an organization, in which case retention requirements for the assessment should be specified in the assessment plan or ROE. Maintaining accurate records for an assessment provides an organization with an audit trail".

PTES, Pre-engagement Interactions, asks for the same things by other names (scope, dates and times of testing, emergency contact, permission to test); it is a wiki without numbered clauses, so it is cited by section name only.

The audit found (matrix rows A1a, A1b, A6, A10):

- The project's own row was the authorization: a window, eight switches, a line of free text for who signed, and the uploaded document. One Lead could move the window or turn most switches on at an active project with no new document, and the window could be moved with an API token.
- No exclude list beyond a target's excluded paths, no hours of the day, no emergency contact, no data-handling terms.
- The document's hash was taken at upload and never compared again.
- A scan's approval was in the audit log without the plan it approved.
- Deleting a project deleted its Rules of Engagement with it.

## Decision

1. **A record beside the row.** `authorizations` holds one row per version of a project's authorization: the signatory (name, title, organization, contact, date), the window, the hours of the day, the targets in scope by value, the exclude list, the techniques permitted, a rate ceiling and the hosts a sign-in may use (both enforced with roadmap P0-4), the emergency contact, the data-handling terms, and the signed document with its SHA-256. `projects.authorization_id` names the version in force.
2. **A ceiling, not a copy.** The project's row keeps saying what the team has switched on. The record says what was permitted. On an active project a change that stays inside the record is the team's to make (testing less than was permitted needs nobody's signature); a change beyond it is refused with 409 until an amendment is recorded. An API token may only narrow, as before; it may no longer move the window outward.
3. **Activation records version 1** from the project's fields and whatever further terms the person activating enters. A draft is edited freely until then.
4. **An amendment is the next version**: `POST /projects/{id}/authorization`, by a signed-in person who manages the project, with the signatory's written permission as an uploaded document and a note of what changed. It takes effect at once; scans it no longer covers are stopped by the gate's next look.
5. **The gate asks the record, whatever wrote the row.** `gate.evaluate_target` refuses when an active project has no record, when the row's window or switches reach beyond the record, when the document on file is not the record's or its stored hash differs, when the target is not in the record's scope at the address recorded, when the target is on the exclude list, and outside the record's window or hours. A row changed by hand in the database opens nothing.
6. **The exclude list and the hours are also the transport's.** `scanning/policy.evaluate` refuses a request to an excluded host or an address in an excluded network (after resolution, so a redirect or a link that leads there is not followed), and any request outside the hours of the day. The hours are on the clock of the project's time zone; a period that runs past midnight belongs to the day it starts on.
7. **The document is hashed again** when a scan is approved and when it starts, by the database (`sha256` over the stored bytes), and compared with the hash in the record. A difference stops both.
8. **A scan's approval names what was approved.** The `scan.approve` audit entry carries the SHA-256 of the plan as approved and the version of the authorization it was approved under.
9. **Versions are append-only.** Database triggers refuse UPDATE, DELETE and TRUNCATE on `authorizations`, as they do on the audit log.
10. **The record outlives the project.** Deleting a project keeps its versions and the documents they were recorded with; `GET /api/authorizations?deleted=true` lists them for whoever may read the audit log. How long they are then kept is the retention policy's (roadmap P0-13), which SP 800-115 leaves to the ROE itself.
11. **The sample project has no record.** It has no client and no signatory; `app/practice.py` holds it to the install's practice target, as before.
12. **Existing projects** that are active or closed with a document on file get version 1 at the migration, from the fields they had on that day, marked `migration`. What those fields never held is empty in that version.

## Considered and not chosen

- **Freeze the active project's fields.** Simpler, and wrong for a team that wants to stop port scans for a day: narrowing is not a deviation from the ROE.
- **Parse the document.** A PDF's text does not reliably say which hosts and hours it permits; a person who read it enters them, the record keeps who did and when, and the document is kept beside it for whoever checks.
- **Require every term at activation.** An emergency contact and data-handling terms are what the standard says an ROE should have, and the product cannot know that a given document has them. They are optional fields; the record shows them empty. Whether to require the emergency contact is left to the owner (raised at the P0 review).
- **A second person for an amendment.** The audit recorded that a second approver is off by default by an earlier decision; an amendment follows the same rule and the same role (Lead or Admin, signed in).

## Consequences

- A target added to an active project is not testable until an amendment brings it into scope. That is the point of the clause, and it is a change for teams used to adding targets mid-engagement; the page says so where the target is listed and offers the amendment.
- Changing who signed, the signing date or the document of an active project is an amendment too: the old form for it is gone from an active project's Settings.
- Records and their documents accumulate, also for deleted projects, until a retention policy removes them.
- The check that the record's terms match the document's is a person's. The product shows that a record exists, who made it, under which document, and that nothing ran outside it.
- An installation upgraded with a project that is active without a document on file (not reachable through the product, possible in old data) has no record for it, and the gate refuses its targets until it is activated again.
