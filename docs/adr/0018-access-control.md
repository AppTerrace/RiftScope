# 0018. Who may open what: restricted projects, a permission on every route, a second factor by role, and a confirmation before three actions

- Status: accepted (roadmap package P0-12, migration M7)
- Date: 2026-12-11
- Matrix rows: E1a, E1b, E4, E5, V8

## Context

Five rows of the gap matrix were open on access control.

- **E1a, V8.** Every route that names a project, a target, a finding or a scan reached an organization check, but that was read from the code, not tested, and the team saw every client's projects. Two gaps were known: a finding could be assigned to any active account, and the AI usage figures were counted across all clients for a developer pinned to one.
- **E1b.** The owner decided that a hosted installation is one stack per customer firm. The rule was written nowhere and nothing checked it.
- **E4.** A route with no dependency is public, and no test said that every route declares who may call it.
- **E5.** The second factor was off unless one switch turned it on for every account, and nothing asked for a fresh proof of identity before an action that cannot be taken back.

The clauses these are held against, from OWASP ASVS 5.0.0 (the text as published in the project's `5.0.0` release):

- V8.2.1: "Verify that the application ensures that function-level access is restricted to consumers with explicit permissions."
- V8.2.2: "Verify that the application ensures that data-specific access is restricted to consumers with explicit permissions to specific data items to mitigate insecure direct object reference (IDOR) and broken object level authorization (BOLA)."
- V8.4.1: "Verify that multi-tenant applications use cross-tenant controls to ensure consumer operations will never affect tenants with which they do not have permissions to interact."
- V6.3.3: "Verify that either a multi-factor authentication mechanism or a combination of single-factor authentication mechanisms, must be used in order to access the application. [...]"
- V7.5.3, a Level 3 requirement, above the Level 2 this product is mapped to: "Verify that the application requires further authentication with at least one factor or secondary verification before performing highly sensitive transactions or operations."

The owner's decisions (roadmap, decisions 4 and 5): a second factor on by default for Admin, Lead and Tester on new installations, with existing installations prompted and not forced; a confirmation before deleting a project, granting the destructive authorization and creating an API token; and an optional restricted project that only its named members and administrators can open.

## Decision

### Restricted projects (`app/scoping.py`, migration 0087)

1. A project has a `restricted` flag, false unless someone sets it, and a list of members (`project_members`). Nothing changes for a project nobody restricts.
2. A project must pass two rules to be opened. The organization rule is the one there was: an account pinned to an organization sees that organization's projects only. The restriction is new: a restricted project is opened by its members and by administrators.
3. To anyone else a restricted project does not exist. The answer is the same 404, with the same words, as for a project that was never made, and it is in no list.
4. The rule is applied where every project-bound record is already reached (`can_see_project`, `visible_projects`, `get_project_or_404`, `get_target_or_404`), so targets, scans, findings, reports, documents, schedules and the rest follow without each asking.
5. Being named does not pass the organization rule. A member row for someone pinned to another client opens nothing.
6. `PUT /projects/{id}/access` sets the flag and the whole list. It takes `projects:manage`, a signed-in person (an API token is refused) and an account that can open the project. A member must be an active account that could open the project if it were not restricted. Whoever restricts a project is on its list unless they are an administrator, so nobody closes a project to themselves.
7. The change is written to the audit log (`project.access`) with the people added and removed by account id.
8. The members of a restricted project are who may **open** it. The testers a report names (`project_testers`) are who **tested**. They are separate lists and neither sets the other.

### Places that only name a project

Some records are not reached through a project but name one. Each now leaves out what the reader may not open:

- **The audit log's list** leaves out entries that name a closed project, a target of one, or the project itself. Its count is of what is shown.
- **The audit log's export** keeps the place of such an entry and hands over nothing of what it says: its id, the hash before it and its own, and `withheld`. The chain's links can still be followed across it. `X-Audit-Withheld` says how many, and the export's own audit entry records it. An administrator's export has no withheld entries.
- **Authorization records**, **false-positive rules** of a project or a target, **AI proposals**, the **AI oversight record** and the **AI figures** leave them out.
- **The scan monitor** counts a running scan of a closed project in its totals and its health, does not list it, and says how many it did not list. An alert about such a scan does not say where it runs.

### The two gaps of row V8

- **Assignment.** A finding is given only to an account that can open its project, and not to a client viewer. `GET /assignees?project_id=` lists those accounts, and the web asks with the finding's project.
- **AI figures.** `GET /ai/stats` counts the proposals of the projects the reader can open. A developer pinned to one client is no longer given the other clients' counts.

### A test that asks every route (`tests/test_route_walk.py`, `tests/test_permission_walk.py`)

1. **The route walk.** A project is made with one of every kind of record the test knows how to make, each under a name nothing else has. Every GET route of the application is then asked twice: as someone who may open the project, and as someone who may not. A route whose address names a record of the project must refuse the outsider. No route, a list least of all, may put the project's name, its target's address, its finding's title or one of its identifiers in what it answers the outsider.
2. It is walked for a restricted project (a Lead who is not a member) and for another client's project (a Developer pinned elsewhere). Every route that changes something and names a record of the project is also asked as the outsider, with an empty body: none answers with a success.
3. What the walk does not prove is held as lists in the test: the routes whose address it cannot fill, and the routes where the insider was not answered 200 either. A new route lands in neither list, so it is walked or the test fails.
4. **The permission walk.** Every route names a permission (`require`, `require_any`), or is on one of two lists with its reason: sixteen routes for any signed-in account, about that account's own things or the installation's face, and eleven reached without a session (sign-in, the identity providers' answers, the health probe, agent access with its own check). A route added without a permission fails the test.
5. Two routes that decided inside the handler (`GET /organizations`, `GET /projects/{id}/tracker`) now declare it as a dependency, so that it can be read from the route.

### One installation serves one testing firm

1. The rule: an installation, hosted or on-premises, serves one testing firm. Its client organizations are that firm's clients. A second firm takes an installation of its own, with its own database, secret key and data key.
2. Nothing in the application keeps two testing firms apart, and this record says so in place of claiming a control that is not there. What is single per installation follows from the rule: one license, one report identity, one audit chain, one signing key.
3. **Admin → System check → One firm per installation** states the rule with what the installation says of whose it is: the firm the license names, the name its reports carry, and how many client organizations it holds. It warns where nothing names a firm. The same warning is logged at start-up.
4. Whether a second firm's people were given accounts cannot be told from inside, and the check does not pretend to.

### A second factor by role (`app/second_factor.py`, `app/config.py`)

1. `RS_SECOND_FACTOR_ROLES` names the roles whose accounts with a password set up a second factor before anything else. `RS_REQUIRE_SECOND_FACTOR=true` still asks it of every account with a password.
2. **A new installation** has `RS_SECOND_FACTOR_ROLES=Admin,Lead,Tester` in `.env.example` and in `deploy/offline.env.example`. These are the accounts that run scans, approve them and manage the installation.
3. **An installation from before** has no such line, and the compose files default it to empty, so an update changes nothing for it. It is prompted in two places: the system check's **Second factor** row warns and says how many such accounts have none, and each such account sees a suggestion, once per browser session, that it can put away.
4. A role name that is no role stops the start, so that a misspelt role is not an account silently left without the rule.
5. Accounts that sign in only through an identity provider are left to that provider's factor, and API tokens are not sign-ins, as before.

### A confirmation before three actions (`app/deps.py`, `POST /auth/step-up`)

1. Deleting a project, granting the destructive authorization and creating an API token ask for a session issued in the last `RS_STEP_UP_MINUTES` (10 unless set).
2. A session is issued when its holder proves who they are: at a sign-in, at a change of their own password or second factor, and at a confirmation. It is never renewed otherwise, so its time of issue is the time of the last proof.
3. An older session is refused with `step_up_required` and how this account confirms: a code where it has a second factor (a recovery code works, once), its password where it has none, a new sign-in where it signs in through an identity provider.
4. `POST /auth/step-up` checks the answer, counts a wrong one towards the account's lock as a wrong sign-in is counted, issues a new session and writes `auth.step_up` to the audit log with the method and no secret.
5. The web asks in one dialog for the whole application and sends the refused action again once the answer was accepted. No screen has to know which actions ask.

## Consequences

- A firm can keep an engagement to the people working on it. To the team outside it, the routes the walk asks answer as though the project did not exist; what still tells them that something is there (a count of running scans, withheld lines in an audit export, notifications) is listed under *What this does not do*.
- A reader of the audit log who is not a member of a restricted project gets an export with gaps that says it has gaps. An export for an assessor or a SIEM is taken by an administrator.
- A new installation's first administrator needs an authenticator app on the first day.
- A person who signed in more than ten minutes ago types a code or a password once more before one of the three actions.
- A script that uses an API token is not affected: the three actions already refused tokens. A script that signs in and keeps a session is asked as a person is, and confirms with `POST /auth/step-up`.

## What this does not do

- **No isolation in the database.** The rules are enforced by the application. An account of the database, or a query written past `app/scoping.py`, is not held by them. Row-level security was not built.
- **No roles per project.** A member has the role of their account in a restricted project as everywhere else.
- **Administrators open every project.** A restriction does not keep an administrator out, and an administrator can read the member list of any project.
- **Notifications are not held back.** A channel is set up by an administrator for the installation, not for a person. A notification about a restricted project goes to the channels that subscribed to its event, with the project's and the target's name.
- **Audit entries that name neither a project nor a target are not held back**, whatever their details say. A false-positive rule of organization scope stays visible to the team even when it was made from a restricted project's finding; it carries the rule's title, not the finding.
- **The route walk proves what its fixture holds.** Nineteen tables of project-bound records are left empty by the fixture, and the test holds their names (`FIXTURE_LEAVES_EMPTY`). Their routes by id are reached through a project or a target that the walk does cover; a list of them that named a project by itself would not be caught.
- **A write refused for its empty body proves nothing about access.** Of the 116 writes asked, 78 were refused as not found; the rest were refused before the handler looked at who asked.
- **The earlier session stays valid after a confirmation**, until it expires, as it does after a new sign-in on another device. ASVS V7.2.4 (a new token on re-authentication that "terminates the current session token") is not met by this and is not claimed.
- **A confirmation is not a second factor.** An account without one confirms with its password, the same factor it signed in with.
- **No hardware-bound factor.** The second factor is a code from an authenticator app (TOTP) with recovery codes. The part of V6.3.3 that applies at Level 3 is out of scope.
- **Coolify.** A new deployment through `deploy/docker-compose.coolify.yml` does not get the three roles by default, because the same file updates existing deployments. The system check warns until the variable is set.
- **The one-firm rule is a rule, not a control.** The check reports what the installation says of itself.
