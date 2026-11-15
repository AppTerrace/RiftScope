# RiftScope User Manual (UM)

| Field | Value |
|---|---|
| Document ID | RS-UM |
| Title | RiftScope User Manual |
| Product | RiftScope |
| Documented build | `AppTerrace/RiftScope` commit `8dd5ece` (2026-11-15) |
| Document version | 0.9 |
| Status | Draft for review: not yet approved |
| Date | 2026-11-15 |
| Classification | Customer: may be distributed to licensed users |
| Owner | Product owner (to be confirmed) |
| Language | English (source). Indonesian translation: `USER-MANUAL.id.md` |
| Review cycle | With every release that changes documented behaviour, and at least every six months |

## Revision history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.9 | 2026-11-15 | Drafted with AI assistance (Claude Code), pending human review | First complete draft, verified against commit `8dd5ece` |

## Approvals

| Role | Name | Signature | Date |
|---|---|---|---|
| Prepared by | | | |
| Technical review | | | |
| Usability review | | | |
| Approved by | | | |

## Contents

1. Introduction
2. Getting started
3. Projects and organizations
4. Targets and authorization
5. Scanning
6. Findings
7. Mobile app (APK) analysis
8. AI assistance
9. Reports and documents
10. Working as a client viewer
11. Your account
12. Troubleshooting and FAQ
- Appendix A. Keyboard shortcuts
- Appendix B. Severity and status reference
- Appendix C. Role and task matrix
- Appendix D. Glossary
- Appendix E. Open items
- Appendix F. Verification record

## 1. Introduction

### 1.1 Purpose

This manual tells you how to get your daily work done in RiftScope, a web platform for *authorized* penetration testing and security assessment. Each task says who can do it, what must be true before you start, the steps, and what you see when it worked.

RiftScope sometimes refuses an action: a scan that will not start, a button that is missing, a letter you cannot approve. These refusals are safety features. This manual explains each one, so that you know why the system says no and what to do next.

**Sources:** `README.md` (introduction, Non-negotiable invariants)

### 1.2 Who this manual is for

| Reader | What you do in RiftScope | Start with |
|---|---|---|
| Lead | Open projects, register targets, prove ownership, put the Rules of Engagement on file, approve scans, triage findings, decide on AI proposals | §2.4, chapters 3 to 6 |
| Tester | Plan and run scans, record manual findings, retest fixes, generate reports | §2.4, chapters 5 and 6 |
| Developer | Triage and fix findings, claim fixes, ask the AI for proposals | §2.4, chapter 6 |
| Client viewer | Read your organization's projects, findings and reports | Chapter 10 |
| Admin | Everything above, when you use the app yourself | This manual for work in the app; RS-AM for administration |

Administration (installation, configuration, user accounts, organizations, licensing, definition updates, notification channels and changes to scan configuration) is covered in the RiftScope Administrator Manual, [RS-AM](../admin-manual/ADMIN-MANUAL.en.md).

**Sources:** `api/app/rbac.py` (`Role`, `ROLE_PERMISSIONS`)

### 1.3 Scope

This manual covers the web application as a signed-in user sees it: projects, targets, ownership verification, the Rules of Engagement, scans, schedules, findings, mobile app analysis, AI proposals, reports, documents, the client viewer experience and your own account.

It does not cover:

- installing, configuring, upgrading or backing up RiftScope (RS-AM §4, §5 and §9);
- user accounts, roles and client organizations (RS-AM §6);
- licensing and activation (RS-AM §7);
- definition updates and offline bundles (RS-AM §8);
- changing the scan configuration, presets and notification channels (RS-AM §5);
- the REST API in depth. API tokens are covered only as far as you create and revoke them (§11.2).

**Sources:** `web/src/lib/nav.ts` (`NAV`), `web/src/App.tsx`

### 1.4 Documented version

This manual describes RiftScope at commit `8dd5ece` of `AppTerrace/RiftScope` (2026-11-15). The sidebar of this build shows `v0.1` next to the RiftScope wordmark.

Some features depend on your installation's *edition* (Community, Standard, Professional or Enterprise). A feature your edition does not include stays visible but is switched off, with a small marker naming the edition that adds it (for example "Standard") and a note that starts with the feature's name, for example *API tokens need Standard or above. This install runs Community.* Tasks in this manual name the feature they need under **Before you start**.

| Feature | Lowest edition that includes it |
|---|---|
| Scanning with the built-in checks, triage, retests, reports (with a watermark) | Community |
| Authenticated scanning, Nuclei, ZAP passive scans, destructive testing, scheduled scans, API tokens, notifications, reports without a watermark | Standard |
| Focus scans and function catalogs, issue-tracker sync, model-backed AI proposals, client viewer accounts | Professional |
| Mobile app analysis | Enterprise, or the Mobile add-on for Standard and Professional |

A request refused by the license is explained in TS-23. Without a license in force, an installation runs as Community. The authorization gate, the kill switch, every other safety control and signing in are never switched off by the license. Licensing is described in RS-AM §7.

**Sources:** `api/app/entitlements.py` (`Feature`, `FEATURE_LABELS`, `EDITION_FEATURES`, `_feature_message`), `web/src/features/licensing/EditionBadge.tsx`, `web/src/features/licensing/editions.ts` (`featureReason`), `web/src/components/layout/AppShell.tsx`, `README.md` (Licensing)

### 1.5 How to use this manual

- Chapters 3 to 11 follow the order of real work: open a project, register targets, prove ownership and put the Rules of Engagement on file, plan and approve scans, follow them, triage findings, analyse mobile apps, use the AI, and deliver reports. Chapter headings follow the document set's fixed outline; sections and tasks inside them are named for the goal you want to reach.
- Each task has an ID such as `T-SCN-03`. Appendix C lists every task with the roles that can do it.
- **Who can do this** names the roles and the permission the server checks. If your role lacks the permission, the control is hidden or disabled, and the server refuses the request anyway.
- Labels you see on screen are written in bold, exactly as they appear.
- Error messages are quoted exactly. Chapter 12 lists them with their causes and fixes (`TS-NN`).
- This version has no screenshots. Each task says where on the page a control is.

**Sources:** `docs/scan-flow.md`

### 1.6 Authorized use

RiftScope is for authorized testing only. Unauthorized scanning is illegal. The product enforces this in four ways that no user can switch off:

1. *Authorized targets only.* Nothing is scanned until ownership of the target is verified and a signed Rules of Engagement (RoE) is on file for its project, inside the project's authorization window (chapter 4).
2. *AI proposes, a human approves, the engine acts.* The AI never sends traffic to a target (chapter 8).
3. *Non-destructive by default.* Data-modifying and brute-force tests need a separate, explicit opt-in on the project and on the scan (§5.9).
4. *Scope is enforced below the scanner.* An egress policy, applied by the scan client and by an egress proxy, constrains the scan engine: it cannot reach anything outside the target's scope (§5.2).

The sign-in page repeats this: "Sessions are recorded · Unauthorized testing is illegal". Sign-ins, approvals and every other privileged action are written to the audit log.

**Sources:** `README.md` (Non-negotiable invariants), `web/src/features/auth/LoginPage.tsx`, `api/app/gate.py`, `api/app/scanning/policy.py`

## 2. Getting started

### 2.1 Signing in and out

Your administrator creates your account and tells you which sign-in method your installation uses: email and password, single sign-on (SSO) through your identity provider, or both. The sign-in page shows only the methods that are enabled.

Things to know about sessions:

- A session lasts 8 hours from sign-in by default; your administrator can change this (RS-AM §5). When it ends, RiftScope shows "Your session ended" and takes you to the sign-in page (TS-05). After signing in you return to the page you were on.
- Changing your password ends your other sessions (you stay signed in where you changed it). A change to your role or organization, deactivation of your account, and signing out end all your sessions. Deactivation also revokes your API tokens, and they stay revoked if your account is enabled again (§11.2).
- After repeated wrong passwords your account is locked for a while (by default 10 wrong attempts lock it for 15 minutes). A locked account answers exactly like a wrong password, so the message does not tell anyone that the account exists or is locked.

#### T-GS-01 Sign in with your work email and password

**Who can do this:** Everyone (no permission needed).
**Before you start:** You have an account with a password, and password sign-in is enabled.

1. Open the RiftScope address your administrator gave you. The page **Sign in to RiftScope** opens.
2. In **Work email**, type your email address.
3. In **Password**, type your password. If Caps Lock is on, the field shows "Caps Lock is on".
4. Optional: to check what you typed, select the eye button in the field (**Show password**).
5. Select **Sign in**.

**Result:** The **Overview** page opens (or the page you were trying to reach). Your name and role appear at the bottom of the sidebar.
**If something goes wrong:** see TS-01 and TS-02.
**Sources:** `web/src/features/auth/LoginPage.tsx`, `api/app/routers/auth.py` (`login`, `change_password`), `api/app/routers/users.py` (`update_user`), `api/app/api_tokens.py` (`revoke_all`), `api/app/config.py` (`max_failed_logins`, `lockout_minutes`, `session_ttl_minutes`), `web/src/main.tsx`

#### T-GS-02 Sign in with single sign-on

**Who can do this:** Everyone (no permission needed).
**Before you start:** SSO is configured for your installation. A client viewer account must already exist: SSO never creates one automatically.

1. Open the RiftScope address. The page **Sign in to RiftScope** opens.
2. Select the button that starts with **Continue with** followed by your identity provider's name. It is the first button on the form.
3. Sign in at your identity provider as you normally do.

**Result:** You return to RiftScope, signed in, on the page that asked you to sign in.
**If something goes wrong:** the sign-in page shows the reason in a red box; see TS-03.
**Sources:** `web/src/features/auth/LoginPage.tsx` (`SSO_ERRORS`), `web/src/lib/nav.ts` (`stashSsoReturn`), `api/app/routers/oidc.py`

#### T-GS-03 Sign out

**Who can do this:** Everyone (no permission needed).
**Before you start:** You are signed in.

1. At the bottom of the sidebar, select your name to open the **Account menu**.
2. Select **Sign out**.

**Result:** The sign-in page opens. Signing out ends your sessions on every device, not only this browser.
**Sources:** `web/src/components/layout/AppShell.tsx`, `api/app/routers/auth.py` (`logout`), `web/src/features/auth/AuthContext.tsx`

### 2.2 Finding your way around

*Screen layout.* Every page has the same frame:

- *Sidebar* (left): the RiftScope wordmark, a **Search…** button that opens the command menu, the navigation links in four groups (Workspace, Assess, Govern, System), and at the bottom your name and role, which open the **Account menu**. On a narrow screen the sidebar shows icons only; on a wide screen you can collapse it with the button at the far left of the top bar (**Collapse sidebar** / **Expand sidebar**) or with `[`.
- *Top bar*: the breadcrumb trail (for example Assess › Projects › Q4 External Assessment) and, on the right, the **Keyboard shortcuts** button and the theme button.
- *Page header*: a small label above the page title, a one-line description, and the page's main actions on the right (for example **New project**).
- *Status bar* (bottom): whether the API answers and how fast, the reminder that scope is "authorized targets only", shortcut hints, your edition and your role.
- A license notice may appear as a strip under the top bar, for example when the license has expired and the installation runs as Community. Your administrator handles it (RS-AM §7); you can put it away with **Dismiss license notice**.

*Navigation.* You see only the links your role can use.

| Group | Link | What it is for | Shortcut | Needs permission |
|---|---|---|---|---|
| Workspace | **Overview** | What needs you now, readiness, your access | `g` `o` | none |
| Assess | **Projects** | Scoped assessments under a signed RoE | `g` `p` | `projects:read` |
| Assess | **Targets** | Every target with its gate decision | `g` `t` | `targets:read` |
| Assess | **Findings** | Triage, rate and drive findings to closed | `g` `f` | `findings:read` |
| Assess | **Scans** | Plan, approve and track scans; the kill switch | `g` `s` | `targets:read` |
| Assess | **False-positive rules** | What is already known to be a false alarm | `g` `x` | `findings:triage` |
| Govern | **Organizations** | Client organizations (administration, RS-AM §6) | `g` `c` | `orgs:manage` |
| Govern | **Audit log** | Append-only record of privileged actions (RS-AM §9) | `g` `a` | `audit:read` |
| Govern | **Users** | Team members, roles and access (RS-AM §6) | `g` `u` | `users:read` |
| System | **Scan configuration** | What every scan does (read-only unless you are an Admin) | `g` `n` | `scans:run` |
| System | **AI Console** | Propose-only agents and the proposals inbox | `g` `i` | `ai:propose` |
| System | **Licensing & Offline** | Licenses and offline bundles (RS-AM §7, §8) | `g` `l` | `system:manage` |
| System | **Notifications** | Webhook and email channels (RS-AM §5) | `g` `m` | `system:manage` |
| System | **Design system** | Reference page of the interface's tokens and components | `g` `d` | none |

Opening an address your role may not use takes you back to **Overview**.

**Sources:** `web/src/lib/nav.ts` (`NAV`, `GROUPS`), `web/src/components/layout/AppShell.tsx`, `web/src/components/layout/StatusBar.tsx`, `web/src/features/licensing/LicenseBanner.tsx`, `web/src/routes/ProtectedRoute.tsx`

#### T-GS-04 See what needs your attention

**Who can do this:** Everyone (no permission needed). What the page lists depends on your permissions.
**Before you start:** You are signed in.

1. Select **Overview** in the sidebar (or press `g` then `o`).
2. Read the four tiles at the top: **Projects** (active), **Verified targets**, **Open findings** and **Team**. A tile your role cannot see shows a dash and says "Not visible to your role" (the **Team** tile says "Visible to leads and admins").
3. Read the **Needs attention** panel. Each row is something waiting on a person, most urgent first:
   - "Scanning is halted" when the kill switch is engaged;
   - scans waiting for approval;
   - unresolved critical and high findings;
   - fixes claimed but not yet retested;
   - project windows that have closed or close within 72 hours;
   - for Leads and Admins: draft projects not yet active, and targets not yet verified.
4. Select a row. It opens the list already filtered to those items, or the project it is about.

**Result:** You see the filtered list, for example the **Scans** page showing only plans that need approval. If nothing is waiting, the panel says "Nothing needs you right now".

The rest of the page shows **Recent scans**, the **Authorization chain** (the five conditions every scan must pass), the **Get the workspace ready** checklist, **Your access** (your role and permissions) and, for Leads and Admins, the **Role matrix**.
**Sources:** `web/src/pages/OverviewPage.tsx` (`NeedsAttention`, `AuthorizationChain`, `Checklist`, `YourAccess`, `RoleMatrix`), `web/src/lib/format.ts` (`windowPhase`)

#### T-GS-05 Jump to a page or record with the command menu

**Who can do this:** Everyone (no permission needed). Search results include only the records you can see.
**Before you start:** You are signed in.

1. Press `Ctrl` `K` (on a Mac, `⌘` `K`), or select **Search…** at the top of the sidebar. The command menu opens with a search field.
2. Type part of a page name, a project name, a target's host or label, or a finding's title, CWE or CVE. Findings are searched once you have typed two characters.
3. Move through the results with `↑` and `↓` (`Home` and `End` jump to the first and last result).
4. Press `Enter` to open the highlighted result, or press `Esc` to close the menu.

**Result:** The page, project, target or finding opens. With an empty search the menu lists the pages (with their `g` shortcuts), the theme commands (**Light theme**, **Dark theme**, **Match system theme**) and **Sign out**. It shows at most six projects, six targets and six findings per search; when nothing matches it says "Nothing matches" followed by your search.
**Sources:** `web/src/components/layout/CommandPalette.tsx`, `web/src/lib/useHotkeys.ts`

#### T-GS-06 Move around with the keyboard

**Who can do this:** Everyone (no permission needed).
**Before you start:** You are signed in, and no dialog is open.

1. Press `?` to open the **Keyboard shortcuts** sheet. It lists the general shortcuts and a `G` + letter shortcut for every page your role can open.
2. To jump to a page, press `g`, then within about one second press the page's letter (for example `g` then `f` for **Findings**).
3. On a list page with a search field (**Projects**, **Targets**, **Findings**, **Scans**, and the **Users** and **Audit log** pages), press `/` to put the cursor in the search field.
4. To clear the search, press `Esc` in the field.
5. Press `[` to collapse or expand the sidebar.

**Result:** The page or field you asked for is in focus. Single-key shortcuts do nothing while you are typing in a field or while a dialog is open; `Ctrl`/`⌘` `K` works everywhere. The search box of a target page's **Findings** panel is not reached by `/` (OI-09). Appendix A lists every shortcut.
**Sources:** `web/src/lib/useHotkeys.ts`, `web/src/lib/useSearchHotkey.ts`, `web/src/components/ui/SearchInput.tsx`, `web/src/components/layout/ShortcutsDialog.tsx`

#### T-GS-07 Share or bookmark a filtered list

**Who can do this:** Everyone (no permission of its own; you need the permission of the list you share, see the navigation table in §2.2).
**Before you start:** The person you share with has a RiftScope account; they see only what their role and organization allow.

1. Open **Projects**, **Targets**, **Findings** or **Scans**.
2. Type a search and choose the filters you want. The address in the browser changes as you go (for example `/findings?status=unresolved&sev=critical`).
3. On **Findings**, open a finding if you want to share that one finding: its ID is added to the address (`?finding=…`).
4. Copy the address from the browser's address bar.
5. Send it, or bookmark it.

**Result:** Whoever opens the link sees the same search and filters, and the same open finding, applied to the records their own role and organization allow. A reload keeps the filters. Sort order is not part of the address (OI-01).

| Page | What the address keeps |
|---|---|
| **Projects** | search (`q`), status filter (`status`) |
| **Targets** | search (`q`), filter (`filter`) |
| **Findings** | search (`q`), severity (`sev`), status (`status`), priority (`priority`), open finding (`finding`), page size (`size`) |
| **Scans** | search (`q`), filter (`filter`) |
| **Scan configuration** | open tab (`tab`) |

**Sources:** `web/src/lib/useQueryState.ts`, `web/src/features/projects/ProjectsPage.tsx`, `web/src/features/targets/TargetsPage.tsx`, `web/src/features/findings/FindingsPage.tsx`, `web/src/features/scans/ScansDashboardPage.tsx`, `web/src/features/system/ScanConfigurationPage.tsx`

### 2.3 What your role can do

RiftScope has five roles. Roles are coarse; the server checks *permissions*, and the web app hides what your role cannot do. The **Your access** panel on **Overview** lists your own permissions. The full role and permission matrix is in RS-AM §6; Appendix C maps every task in this manual to the roles that can do it.

| Role | In short | Key permissions |
|---|---|---|
| Admin | Everything, including administration (RS-AM) and deleting a project | all permissions |
| Lead | Runs the assessment: opens and closes projects, registers and verifies targets, records the RoE, plans and approves scans, triages findings, approves AI proposals, connects issue trackers, reads the audit log | `projects:manage`, `targets:manage`, `targets:verify`, `scans:run`, `findings:write`, `findings:triage`, `reports:generate`, `ai:approve`, `audit:read` |
| Tester | Does the testing: plans, approves and stops scans, runs schedules, retests fixes, records manual findings, generates reports, asks the AI for proposals | `scans:run`, `findings:write`, `reports:generate`, `ai:propose` |
| Developer | Fixes what was found: triages findings (status, priority, assignee, severity, false positives, risk acceptance), files issues, asks the AI for proposals. Cannot run scans | `findings:triage`, `ai:propose` |
| Client viewer | Reads one organization's projects, findings, reports and documents. Cannot change anything | `projects:read`, `findings:read`, `reports:read` |

Every role except Client viewer can read projects, targets, scans, findings and reports; a client viewer cannot see targets or scans.

Three rules apply to every role:

- *A person approves.* Approving or rejecting a scan plan or an AI proposal, approving a signed letter, a schedule or a function catalog, accepting a risk, granting destructive testing, resuming after the kill switch, changing your password, creating an API token and deleting a project need a signed-in person. An API token acting for you is refused with "This action needs a signed-in person: API tokens cannot approve or grant".
- *Client viewers see only their organization.* A client viewer belongs to exactly one organization and sees nothing of any other. Staff roles see every organization (chapter 10).
- *The server decides.* If a control is visible but your request is refused with "Missing permission: …", your role lacks that permission (TS-04).

**Sources:** `api/app/rbac.py` (`ROLE_PERMISSIONS`), `api/app/deps.py` (`require`, `require_human`), `api/app/scoping.py`, `web/src/pages/OverviewPage.tsx` (`YourAccess`)

### 2.4 Quick start by role

*Lead: from contract to first scan*

1. Open the project for the client organization (T-PRJ-01).
2. Add the targets in scope (T-TGT-01).
3. Prove ownership of each target (T-TGT-02 to T-TGT-05). A signed letter needs a second reviewer (T-TGT-06).
4. Upload the signed RoE and record who signed it (T-TGT-07), then activate the project (T-TGT-08).
5. Mark each verified target ready (T-TGT-09) and confirm the **Gate** says it is actionable (T-TGT-10).
6. Approve the scan plans your testers build (T-SCN-05), and triage what they find (chapter 6).

*Tester: run and follow a scan*

1. Open an actionable target (T-TGT-10).
2. Build a plan with **Run scan** (T-SCN-03), approve it or leave it for a second approver (T-SCN-05).
3. Follow it on the **Scans** page and in its detail (T-SCN-07). Stop it if you must (T-SCN-08).
4. Record anything found by hand (T-FND-09); retest claimed fixes (T-FND-08); generate the report (T-RPT-01).

*Developer: fix and close findings*

1. Open **Overview** and select the unresolved findings row (T-GS-04), or open **Findings** filtered to your work (T-FND-01).
2. Confirm severity and set the priority and assignee (T-FND-02, T-FND-03).
3. Move the finding through **Start fixing** and **Claim fix** with a fix note (T-FND-04). A tester retests it.

*Client viewer: follow your assessment*

1. Open **Projects** to see your organization's projects (T-CV-01).
2. Download the reports on a project's page (T-RPT-03).
3. Open **Findings** to see each finding and its remediation status (T-CV-02).

*Admin:* use the Lead path for work in the app. For administration see RS-AM.

**Sources:** `web/src/pages/OverviewPage.tsx` (`Checklist`), `docs/scan-flow.md`

## 3. Projects and organizations

### 3.1 How organizations and projects fit together

An *organization* is a client you assess for. An Admin creates organizations (RS-AM §6). Every project belongs to one organization, and a client viewer belongs to exactly one organization.

A *project* is one scoped assessment for one organization. It holds:

- the *targets* in scope (chapter 4);
- the signed *Rules of Engagement (RoE)*, with who signed it and when;
- the *authorization window*: the date and time testing may start and must end. Nothing is scanned before the window opens or after it closes. Times are entered and shown in your browser's time zone;
- the *criticality* (Low, Medium, High or Critical) and the **PIC**, the person in charge;
- the scans, findings, schedules and reports of its targets.

A project moves through three statuses:

```mermaid
flowchart LR
    D["Draft"] -- "Activate (RoE uploaded, signer and date recorded)" --> A["Active"]
    D -- "Close" --> C["Closed"]
    A -- "Close" --> C
```

A project starts as Draft, becomes Active when a Lead or Admin activates it with a complete RoE, and can be closed from either status; a closed project never reopens.

| Status | What it means for your work |
|---|---|
| Draft | You can add targets, prove ownership and upload the RoE. Nothing can be scanned yet. |
| Active | Verified, ready targets can be scanned while the window is open. |
| Closed | The assessment is over. No further testing; targets are frozen; reports and findings stay readable. |

**Sources:** `api/app/enums.py` (`ProjectStatus`, `Criticality`), `web/src/lib/labels.ts` (`PROJECT_STATUS`, `CRITICALITY`), `api/app/routers/projects.py`, `api/app/gate.py`

### 3.2 Open a project for a client

#### T-PRJ-01 Open a new project

**Who can do this:** Admin, Lead (permission `projects:manage`).
**Before you start:** The client organization exists (an Admin adds it under **Organizations**; RS-AM §6). Agree the authorization window with the client.

1. Select **Projects** in the sidebar.
2. In the page header, select **New project** (top right). The **New project** dialog opens.
3. In **Organization**, select the client. If the list is empty, the field says "Add an organization first."
4. In **Name**, type the project name, for example "Q4 External Assessment".
5. In **Description**, say what is being assessed and why.
6. In **PIC**, type the person in charge.
7. In **Project criticality**, choose Low, Medium, High or Critical. The default is Medium.
8. Set **Window opens** (the label shows your time zone). The default is now.
9. Set **Window closes**. The default is seven days from now. It must be after the opening time; otherwise the field shows "Must be after the window opens."
10. Select **Create project**.

**Result:** The message "<name> created as draft" appears with "Upload the signed RoE, then activate it.", and the new project's page opens with the status **Draft**.

> **Note:** The web app does not let you edit a project's name, description, PIC, criticality or window after creation (OI-03). Check them before you select **Create project**.

**Next:** add targets (T-TGT-01).
**If something goes wrong:** see TS-06.
**Sources:** `web/src/features/projects/ProjectsPage.tsx` (`CreateProjectDialog`), `api/app/routers/projects.py` (`create_project`)

### 3.3 Find a project and read its state

#### T-PRJ-02 Find a project and check its window

**Who can do this:** Admin, Lead, Tester, Developer, Client viewer (permission `projects:read`).
**Before you start:** Your account may see the project's organization (a client viewer sees only their own).

1. Select **Projects** in the sidebar (or press `g` then `p`).
2. To narrow the list, type in **Search project or organization**, or choose a status above the table: **All**, **Active**, **Draft** or **Closed**. Each shows how many projects it holds.
3. Select a project's row. The project page opens.
4. Read the header: the project name, its status and its organization.
5. In the right-hand column, read the **Details** panel: **Criticality**, **Window opens**, **Window closes** (in your time zone; point at a time to see it in UTC) and **Window state** (**Open now**, **Not yet open** or **Closed**).

**Result:** You know whether testing is possible now. The project page also shows the **Targets** panel (not for client viewers), the **Reports** panel, the **Rules of Engagement** panel, the **Destructive testing** panel and, for those who manage the project or triage its findings, the **Issue tracker** panel.

You see only projects of organizations you may see: a client viewer sees only their own organization's projects (chapter 10).
**Sources:** `web/src/features/projects/ProjectsPage.tsx`, `web/src/features/projects/ProjectDetailPage.tsx`, `api/app/scoping.py` (`visible_projects`)

### 3.4 End or remove a project

#### T-PRJ-03 Close a project at the end of the assessment

**Who can do this:** Admin, Lead (permission `projects:manage`).
**Before you start:** Testing is finished. Generate the final reports first if you want them to show the final state (chapter 9); reports stay available after closing.

> **Warning:** Closing cannot be undone. All targets drop out of scope immediately, and any scan running in the project stops at its next request.

1. Open the project's page.
2. In the header, select **Close**. The dialog **Close project?** opens and says "No further testing will be possible. This can't be reopened."
3. Select **Close project**.

**Result:** The message "Project closed" appears and the status changes to **Closed**. The **Activate**, **Close**, **Add targets** and RoE upload controls disappear; findings, reports and documents stay readable.
**Sources:** `web/src/features/projects/ProjectDetailPage.tsx` (`CloseButton`), `api/app/routers/projects.py` (`close_project`)

#### T-PRJ-04 Delete a project

**Who can do this:** Admin (permission `projects:delete`). Signed-in person only.
**Before you start:** No scan or app analysis of the project is running or queued.

> **Warning:** Deletion is permanent. It removes the project with its targets, scans, findings, reports, schedules, AI proposals and documents, the signed RoE included. The audit log keeps a record of the project and of the deletion. A Lead can close a project but never delete one.

1. Open the project's page.
2. In the header, select **Delete**. The dialog **Delete this project?** opens and lists what will be removed.
3. In the confirmation field (its label asks you to type the project's name to confirm), type the name exactly.
4. Select **Delete project**.

**Result:** The message "Project deleted" appears and the **Projects** list opens without the project.
**If something goes wrong:** see TS-07.
**Sources:** `web/src/features/projects/DeleteProjectDialog.tsx`, `api/app/routers/projects.py` (`delete_project`), `api/app/rbac.py` (`PROJECTS_DELETE`)

## 4. Targets and authorization

### 4.1 How the authorization gate decides

A *target* is one asset in a project's scope: a web app, an API or a host, given as an IP, IP:port, host name or URL. (A mobile app is also a target, but it is analysed from its file, never over the network; see chapter 7.)

Before anything sends traffic to a target, RiftScope asks one question: is this target *actionable*? This check is the *authorization gate*. A target is actionable only when all of these hold:

1. its ownership is *verified* (§4.3) and it is marked *ready* (T-TGT-09);
2. its project is *active*, with a signed RoE on file (§4.4);
3. now is inside the project's *authorization window*.

```mermaid
flowchart LR
    T["Target added (Unverified)"] --> V["Ownership verified"]
    V --> R["Marked ready"]
    P["Project active, signed RoE on file"] --> G{"Inside the window?"}
    R --> G
    G -- "yes" --> OK["Actionable: scans allowed"]
    G -- "no" --> L["Locked"]
```

A target becomes actionable only when its ownership is verified, it is marked ready, its project is active with a signed RoE, and the window is open; otherwise it is locked.

When the gate says no, it gives its reasons in these words: "Target is not marked ready", "Target ownership is not verified", "Project is not active", "No signed Rules of Engagement on file", "Before the authorization window opens", "After the authorization window has closed". For a mobile app it says "A mobile app is analysed from its APK; it is not scanned over the network".

*Why it works this way.* The gate keeps every test inside the written authorization you hold: proof that the owner controls the asset, a signed agreement on what may be tested, and the agreed time. The gate is asked again when a plan is approved, when the scan starts, and every few seconds while it runs. If the window closes, the project is closed or a verification is revoked, a running scan stops at its next request and keeps what it found.

**Sources:** `api/app/gate.py` (`evaluate_target`), `docs/scan-flow.md` (section 1), `api/app/routers/targets.py` (`target_gate`)

### 4.2 Add the targets in scope

#### T-TGT-01 Add targets to a project

**Who can do this:** Admin, Lead (permission `targets:manage`).
**Before you start:** The project is not closed. Your edition's limit on active targets is not reached.

1. Open the project's page.
2. In the **Targets** panel (left column), select **Add targets** at the top right of the panel. The **Add targets** dialog opens.
3. In **Type**, choose **Web app**, **API** or **Host**. (**Mobile app** is for an Android app; see T-APK-01.)
4. Under **Scheme for bare IPs and hosts**, choose **https://** or **http://**. It applies to lines without a scheme.
5. In **Targets**, paste one target per line: an IP, IP:port, host name or full URL, optionally followed by a label (for example `10.0.0.5  db-server`). Lines starting with `#` are ignored. At most 256 lines per paste.
6. Read the preview under the field. Each line shows **Ready to add**, **Repeated** (same as an earlier line), **Already here** (already a target in this project) or **Invalid** (with the reason). A line may also carry a warning, for example that scans of a private address are blocked unless the project allows private IPs.
7. Select **Add targets**. The button shows how many lines will be added.

**Result:** The message "Added N targets" appears with "Verify ownership before marking them ready." The targets appear in the **Targets** panel with the verification status **Unverified**.

> **Note:** Scans of private, loopback, link-local and reserved addresses, and of cloud metadata addresses, are refused unless the project records that the RoE authorizes them. The web app has no control for this setting (OI-02); ask your administrator.

**Next:** prove ownership of each target (§4.3).
**If something goes wrong:** see TS-10.
**Sources:** `web/src/features/targets/AddTargetsDialog.tsx`, `api/app/routers/targets.py` (`bulk_create_targets`, `_address_warning`), `api/app/schemas.py` (`MAX_BULK_TARGETS`), `api/app/scanning/policy.py`

### 4.3 Prove that you are authorized to test the target

Ownership verification proves that whoever controls the asset agreed to the test. There are three methods. All of them are in the **Verification** panel on the target's page (right-hand column, labelled "Ownership"), under **Verification method**: **DNS TXT**, **Well-known** and **Letter**.

| Method | You need | Touches the application? |
|---|---|---|
| **DNS TXT** | The owner adds a TXT record to the target's DNS. Not offered for a bare IP, which has no DNS name. | No: RiftScope only looks up the record. |
| **Well-known** | The owner serves a token at `/.well-known/riftscope-challenge.txt` on the target. | Only to read that one file. |
| **Letter** | A signed authorization letter, approved by a second reviewer. | No. |

To open a target's page: open its project and select the target in the **Targets** panel, or select it on the **Targets** page.

**Sources:** `api/app/verification.py`, `web/src/features/targets/TargetVerificationPanel.tsx`, `web/src/lib/labels.ts` (`VERIFICATION_METHOD`)

#### T-TGT-02 Prove ownership with a DNS TXT record

**Who can do this:** Admin, Lead (permission `targets:verify`).
**Before you start:** The target has a host name (not a bare IP), and you can ask its DNS owner to add a record.

1. Open the target's page.
2. In the **Verification** panel, choose **DNS TXT**.
3. Copy **Record name** with its copy button. It has the form `_riftscope.<host>`.
4. Copy **Record value** with its copy button. It starts with `riftscope-site-verification=`.
5. Ask the DNS owner to publish a TXT record with that name and value, and wait until it is published.
6. Select **Check DNS record**.

**Result:** The message "Ownership verified" appears with the host name, the panel status changes to **Verified**, and the panel shows the method and date. Every attempt, failed or not, is listed under **History**.
**If something goes wrong:** the status becomes **Check failed**; see TS-08.
**Sources:** `web/src/features/targets/TargetVerificationPanel.tsx`, `api/app/routers/targets.py` (`verify_dns`, `_run_check`), `api/app/verification.py` (`check_dns_txt`)

#### T-TGT-03 Prove ownership with a file on the target

**Who can do this:** Admin, Lead (permission `targets:verify`).
**Before you start:** The owner can place a file on the target's web server, and the target answers RiftScope over the network.

1. Open the target's page.
2. In the **Verification** panel, choose **Well-known**.
3. Copy **File URL** with its copy button.
4. Copy **File contents** with its copy button.
5. Ask the owner to serve exactly that text at that URL.
6. Select **Fetch and check file**.

**Result:** "Ownership verified" appears and the status changes to **Verified**.

> **Note:** The fetch follows the same address rules as a scan: a target on a private address fails this check unless the project allows private addresses (OI-02). Use a letter instead.

**If something goes wrong:** see TS-08.
**Sources:** `web/src/features/targets/TargetVerificationPanel.tsx`, `api/app/routers/targets.py` (`verify_well_known`), `api/app/verification.py` (`check_well_known`, `WELL_KNOWN_PATH`)

#### T-TGT-04 Prove ownership with a signed letter

**Who can do this:** Admin, Lead (permission `targets:verify`).
**Before you start:** You have the signed authorization letter as a PDF, PNG, JPEG or plain-text file of at most 15 MB. A second reviewer will have to approve it (T-TGT-06).

1. Open the target's page.
2. In the **Verification** panel, choose **Letter**.
3. Use the file field (**Authorization letter**) to choose the letter. The upload starts as soon as you choose the file.

**Result:** "Letter uploaded" appears with "Awaiting a second reviewer." The status changes to **Awaiting review**, and the panel shows "A signed letter is awaiting review." with **View letter**.
**If something goes wrong:** see TS-11.
**Sources:** `web/src/features/targets/TargetVerificationPanel.tsx`, `api/app/routers/targets.py` (`upload_letter`), `api/app/documents.py`

#### T-TGT-05 Cover several targets with one signed letter

**Who can do this:** Admin, Lead (permission `targets:verify`).
**Before you start:** The letter names all the targets it covers. The project is not closed.

1. Open the project's page.
2. In the **Targets** panel, tick the checkbox of each unverified target the letter covers. The header checkbox selects every unverified target on the page.
3. In the toolbar that appears above the table, select **Verify with letter**. The dialog **Verify with one letter** opens and lists the targets under "Covers".
4. In **Signed letter**, choose the file (PDF, PNG, JPEG or plain text).
5. Select the upload button. Its label names the number of targets ("Upload for <n> targets").

**Result:** "Letter uploaded" appears. Each target is **Awaiting review**, and the **Targets** panel shows one row per letter, starting "A signed letter covering" and naming its targets.
**If something goes wrong:** see TS-11.
**Sources:** `web/src/features/targets/SharedLetter.tsx`, `web/src/features/projects/ProjectDetailPage.tsx` (`TargetsPanel`), `api/app/routers/targets.py` (`upload_shared_letter`)

#### T-TGT-06 Approve a signed letter as the second reviewer

**Who can do this:** Admin, Lead (permission `targets:verify`). Signed-in person only. You must not be the person who uploaded the letter or who registered any of the targets it covers.
**Before you start:** A signed letter is **Awaiting review** (T-TGT-04 or T-TGT-05).

1. For one target: open the target's page. For a letter that covers several targets: open the project's page; the letter's row is at the top of the **Targets** panel.
2. Select **View letter**.
3. Check that the letter is signed and names these targets.
4. Select **Approve letter** (one target) or **Approve for all** (several targets).

**Result:** "Letter approved — ownership verified" (one target) or "Letter approved" with the number of targets verified appears. The targets are **Verified**.

*Why a second person.* One person must not be able to both claim and accept an authorization. The four-eyes rule makes every letter-based verification a decision by two people.
**If something goes wrong:** see TS-09.
**Sources:** `web/src/features/targets/TargetVerificationPanel.tsx`, `web/src/features/targets/SharedLetter.tsx` (`PendingLetterRow`), `api/app/routers/targets.py` (`approve_letter`, `approve_shared_letter`, `_require_independent_reviewer`)

### 4.4 Put the signed Rules of Engagement on file

The *Rules of Engagement (RoE)* is the signed agreement with the client on scope, window and criticality. A project cannot be activated without it, and the gate refuses every target of a project without it.

#### T-TGT-07 Upload the signed RoE and record who signed it

**Who can do this:** Admin, Lead (permission `projects:manage`).
**Before you start:** You have the signed RoE as a PDF, PNG, JPEG or plain-text file of at most 15 MB. The project is not closed.

1. Open the project's page.
2. In the right-hand column, find the **Rules of Engagement** panel. Until a document is on file it shows **required**.
3. Select **Upload document**.
4. Choose the file.
5. Wait for "RoE uploaded". The panel shows **on file**, the file name, its size and the start of its SHA-256 fingerprint.
6. In **Signed by**, type the signer's name and title.
7. In **Signed on**, choose the signing date.
8. Select **Save signer details**.

**Result:** "Signer details saved" appears. To replace the document later, select **Replace document**. Replacing it withdraws any destructive-testing grant on the project: grant it again if the new RoE authorizes it (T-SCN-13).

> **Note:** On an active project you can correct the signer and date but not clear them.

**If something goes wrong:** see TS-11 and TS-12.
**Sources:** `web/src/features/projects/ProjectDetailPage.tsx` (`RoePanel`), `api/app/routers/projects.py` (`upload_roe`, `update_project`), `api/app/documents.py`

#### T-TGT-08 Activate the project

**Who can do this:** Admin, Lead (permission `projects:manage`).
**Before you start:** The RoE is uploaded and the signer and date are recorded (T-TGT-07).

1. Open the project's page.
2. In the header, select **Activate**.
3. In the dialog **Activate project?**, check that all three conditions are ticked: **Signed RoE uploaded**, **Signer recorded** and **Signing date recorded**.
4. Select **Activate**.

**Result:** "Project activated" appears with "Targets can now be acted on once verified and in-window." The status changes to **Active**.
**If something goes wrong:** see TS-12.
**Sources:** `web/src/features/projects/ProjectDetailPage.tsx` (`ActivateButton`), `api/app/routers/projects.py` (`activate_project`)

### 4.5 Make a target scannable

#### T-TGT-09 Mark a verified target ready

**Who can do this:** Admin, Lead (permission `targets:manage`).
**Before you start:** The target is **Verified**.

1. Open the target's page. In the **Verification** panel, above **History**, the readiness row says "Verified — not yet ready".
2. Select **Mark ready**.

**Result:** "Target marked ready" appears. The row says "Marked ready" and "Inside an open window, scans are allowed."
**Sources:** `web/src/features/targets/TargetVerificationPanel.tsx`, `api/app/routers/targets.py` (`mark_ready`)

#### T-TGT-10 Check whether a target can be scanned

**Who can do this:** Admin, Lead, Tester, Developer (permission `targets:read`).
**Before you start:** The target is registered in a project you can see.

1. Select **Targets** in the sidebar (or press `g` then `t`).
2. Choose **Actionable**, **Locked** or **Unverified** above the table to filter. The **Gate** column shows **actionable** or **locked**; point at **locked** to read the reasons.
3. Select a target's row to open its page.
4. Read the **Gate** panel at the top of the right-hand column.

**Result:** The panel shows **Actionable** and "This target has cleared every gate. Scans are allowed.", or **Locked** with the list of reasons (§4.1). The page header shows the same badge. If the target is actionable and you can run scans, the header also shows **Run scan**.
**Sources:** `web/src/features/targets/TargetsPage.tsx`, `web/src/features/targets/TargetPage.tsx` (`GatePanel`)

### 4.6 Withdraw or remove a target

#### T-TGT-11 Revoke a target's verification

**Who can do this:** Admin, Lead (permission `targets:verify`).
**Before you start:** The target is verified and marked ready; the **Revoke** button appears only then.
**When:** the owner withdraws consent, or the asset is no longer theirs.

1. Open the target's page. In the **Verification** panel, the readiness row says "Marked ready".
2. Select **Revoke**.

**Result:** "Verification revoked" appears with "Target returned to draft." The status changes to **Revoked** and the target is locked. A scan running on it stops at its next request. To test it again, prove ownership again (§4.3).
**Sources:** `web/src/features/targets/TargetVerificationPanel.tsx`, `api/app/routers/targets.py` (`revoke_verification`)

#### T-TGT-12 Delete a target

**Who can do this:** Admin, Lead (permission `targets:manage`).
**Before you start:** The project is not closed, and no scan is running or queued on the target.

> **Warning:** Deletion is permanent and removes the target with its scans, findings, specs and verification history. The audit log keeps a record.

1. Open the target's page.
2. At the bottom of the right-hand column, in the **Delete target** panel, select **Delete**.
3. In the dialog **Delete this target?**, read what will be removed.
4. Select **Delete target**.

**Result:** "Target deleted" appears and the project's page opens.
**If something goes wrong:** see TS-07.
**Sources:** `web/src/features/targets/DeleteTargetDialog.tsx`, `web/src/features/targets/TargetPage.tsx`, `api/app/routers/targets.py` (`delete_target`)

## 5. Scanning

### 5.1 How a scan goes from plan to result

A scan is a *plan* first. Nothing is sent to the target until a person approves the plan.

```mermaid
flowchart LR
    P["Build plan"] -->|"gate open"| AA["Awaiting approval"]
    P -->|"gate closed"| B["Blocked by gate"]
    AA -->|"Approve"| Q["Approved / Queued"]
    AA -->|"Reject"| RJ["Rejected"]
    Q --> RU["Running"]
    RU --> C["Completed (may be partial)"]
    RU --> F["Failed"]
    Q -->|"Stop"| X["Cancelled"]
    RU -->|"Stop, or authorization withdrawn"| X
    Q -->|"Kill switch"| K["Killed"]
    RU -->|"Kill switch"| K
```

A built plan waits for approval (or is blocked if the gate is closed); an approved scan queues or runs, and ends as completed, failed, cancelled or killed, while a rejected plan never runs.

| Step | Who | What is checked |
|---|---|---|
| Plan | a user with `scans:run` | the kill switch, the license, the gate, the destructive grant |
| Approve | a signed-in person with `scans:run`, never an API token | the same again, the approval policy, and whether the plan still says what would run |
| Start | RiftScope's scan dispatcher | free capacity, one scan per target, the kill switch, the gate, the license, the destructive grant, the age of the approval, and whether the plan still says what would run |
| Run | the scan executor | the gate every few seconds; every request passes the scope rules in §5.2 |

A plan freezes what will run: the checks, the request rate and the estimate are read when you build it. If the probe lists, the target's settings or credentials, or a Focus scan's functions change before approval, the plan is refused at approval with "This plan no longer says what would run", and you build it again.

**Sources:** `docs/scan-flow.md` (sections 1 and 2), `api/app/routers/scans.py` (`plan_scan`, `approve_scan`), `api/app/scanning/plan_basis.py`, `api/app/scanning/dispatch.py` (`_start_refusal`, `_approval_too_old`)

### 5.2 The safety rules every scan follows

These rules hold for every scan, retest and schedule. None of them can be switched off by a user.

- *The gate.* A target must be actionable (§4.1) when the plan is made, when it is approved, when it starts and throughout the run.
- *Scope.* A scan reaches only the target's own host: its own port, plus ports 80 and 443 so the transport check can try the other scheme. Any other host is refused, and so are private, loopback, link-local and reserved addresses and cloud metadata addresses unless the project's RoE authorizes them. The same rules are enforced in the scan client that the built-in checks use and in an egress proxy that the external engines (Nuclei, ZAP) must send through, so not even a misbehaving engine can leave the scope. Each refused request is listed in the scan's request log with its reason.
- *Non-destructive by default.* The built-in checks send only `GET`, `HEAD` and `OPTIONS` requests; the one exception is the login request of an authenticated scan, which still passes the scope rules. State-changing tests need two separate authorizations (§5.9).
- *Paced and capped.* Each intensity has a request rate; a target can carry a lower ceiling (T-SCN-02); a request budget caps what one scan sends. A scan that reaches the budget stops and keeps what it found.
- *Human approval.* Every scan plan waits for a person; a schedule runs only under a person's standing approval (§5.8); a retest repeats the one check behind a finding and is not a new plan (T-FND-08). Your installation's approval policy, set by an Admin, says who may approve: **Anyone** (the default, including the person who planned it), **Second person for destructive** or **Always a second person**. You can see the policy under **Who may approve a plan** in **Scan configuration** (T-SCN-15).
- *One at a time per target.* Only one scan runs on a target at a time, and the installation runs a limited number at once; an approved scan waits in the queue for a free slot. An approval is for about now: a scan that has not started within 24 hours of its approval (the default; your administrator can change it) is blocked and must be planned and approved again.
- *The kill switch* halts all scanning at once (T-SCN-09).
- *Silence is not a clean result.* If the target answered nothing, the scan ends as Failed, never as "no findings". A check that could not finish is marked in the scan's coverage, and its earlier findings are not treated as fixed.

**Sources:** `api/app/scanning/policy.py` (`scope_ports`, module docstring), `api/app/scanning/transport.py` (module docstring), `api/app/scanning/runner.py` (egress context), `api/app/scanning/settings.py` (`SecondApprover`, `ScanSettings`), `api/app/config.py` (`scan_approval_max_age_hours`), `web/src/features/system/ScanConfigurationPage.tsx` (`APPROVER_OPTIONS`), `docs/scan-flow.md`

### 5.3 Prepare a target for scanning

#### T-SCN-01 Give the scanner a login for a protected target

**Who can do this:** Admin, Lead (permission `targets:manage`). **Test login** also needs `scans:run`.
**Before you start:** Your edition includes authenticated scanning (Standard or above). To use **Test login**, the target must be actionable.

1. Open the target's page.
2. In the right-hand column, find the **Login** panel (labelled "Authenticated scanning").
3. In **Method**, choose **Request header**, **Session cookie**, **API key** or **Login with username & password**. (**None (anonymous)** scans as an unauthenticated visitor.)
4. Fill in the fields the method asks for:
   - Request header: **Header name** (default `Authorization`).
   - API key: **Parameter name** and **Sent as** (**Request header** or **Query parameter**).
   - Login with username & password: **Credentials sent as** (**Form fields (HTML form)** or **JSON (API login)**), **Login URL**, **Username field**, **Password field**, **Username** and, if needed, **Extra form fields** (not for secrets: they are stored unencrypted).
5. Type the secret (header value, cookie value, API key value or password). If a secret is already stored, leave the field blank to keep it.
6. Recommended: in **Logged-in check URL**, give a page that works only when logged in. Without it nothing shows that the credentials are accepted.
7. In **Expected text on that page**, type text that page shows only when logged in (for example "Sign out").
8. Select **Save**.
9. Select **Test login**.

**Result:** "Authentication saved" appears, then "Login succeeded" or "Login failed" with the reason. Secrets are encrypted at rest, never shown again and kept out of findings and request logs. To go back to anonymous scans, select **Clear** ("Authentication cleared", "Scans run anonymously.").

> **Note:** If your edition does not include authenticated scanning, scans of a target that has credentials are refused until you select **Clear**.

**Sources:** `web/src/features/targets/TargetAuthPanel.tsx`, `web/src/lib/labels.ts` (`TARGET_AUTH_KIND`), `api/app/routers/targets.py` (`set_target_auth`, `test_target_auth`, `clear_target_auth`), `api/app/target_auth.py`

#### T-SCN-02 Set limits for scanning one target

**Who can do this:** Admin, Lead (permission `targets:manage`). Everyone with `targets:read` can read the settings.
**Before you start:** You know which paths the owner wants left alone and what request rate they accept (usually from the RoE).

1. Open the target's page.
2. In the right-hand column, find the panel **This target** (labelled "Scan settings").
3. In **Excluded paths**, enter one path prefix per line that the scanner must never request (for example `/admin/`).
4. In **Maximum requests per second**, enter a ceiling between 0.1 and 50, or leave it empty for no ceiling. It caps every plan's rate for this target, Nuclei's included.
5. In **Extra request headers**, enter one `Name: value` line per header to send on every request (for example to identify your traffic). Not for secrets.
6. Only if the target uses a self-signed or internal certificate: switch on **Accept this target's certificate**.
7. Select **Save**.

**Result:** "Scan settings saved" appears with "They apply to the next scan, retest and test login." The panel shows **Customised**. If you accepted the certificate, the target's header shows **Certificate not verified**; the change is recorded in the audit log, and the TLS check still reports what is wrong with the certificate.
**Sources:** `web/src/features/targets/TargetScanSettingsPanel.tsx`, `web/src/features/targets/TargetPage.tsx`, `api/app/routers/targets.py` (`set_target_scan_settings`)

### 5.4 Plan a scan

#### T-SCN-03 Plan a scan of a target

**Who can do this:** Admin, Lead, Tester (permission `scans:run`).
**Before you start:** The target is actionable (T-TGT-10) and scanning is not halted.

1. Open the target's page.
2. Select **Run scan** at the top right of the header. The dialog **Plan a scan** opens with the target's host under the title.
3. Optional: choose a **Preset** (T-SCN-04).
4. Under **Profile**, choose:
   - **Quick**: report High and Critical findings only;
   - **Full** (default): report findings at every severity;
   - **Focus**: scope the scan to approved API functions (§5.6).
5. Under **Intensity**, choose:
   - **Passive**: reads the base page only, a handful of requests;
   - **Active** (default): adds error and reflection probes;
   - **Thorough**: adds directory enumeration, at a higher rate.
6. Optional: open **Checks and rate** and tick the checks you want. A struck-through check is switched off for every scan in **Scan configuration**. **Back to the** … **preset** undoes your selection.
7. Optional: in **Requests per second**, enter a rate from 0.1 to 50; leave it empty to use the intensity's rate.
8. Optional: switch on **Crawl the site first** to run the per-page checks on every page found on the same origin (`GET` only; not with Focus).
9. Optional, where installed and licensed: switch on **Include Nuclei templates (CVE)**, **Include ZAP passive scan** or both. Both send all traffic through the same scope-enforced proxy.
10. Leave the destructive option off unless §5.9 applies.
11. Read the line above the buttons: "Non-destructive · read-only requests · scope-enforced · awaits your approval".
12. Select **Build plan**.

**Result:** The dialog becomes **Review plan**. It shows **Gate cleared** and **awaiting approval**, the profile, the intensity, **Est. requests**, **Rate**, the checks that will run, and notes (for example that the estimate exceeds the request budget). The plan is saved with the status **Awaiting approval**, even if you close the dialog. Next, approve it or leave it for a reviewer (T-SCN-05).

To repeat a scan that has ended (completed, failed, killed or cancelled), open it from the **Scans** page and select **Plan again**. The new plan has the same profile, intensity, Nuclei and ZAP choice and Focus scope, but not your custom checks, rate or crawl, and never a destructive opt-in. It waits for approval like any plan.
**If something goes wrong:** if the gate refuses, the form shows "The gate refused this scan" with the reasons, and the refused plan is recorded as **Blocked by gate**; see TS-13.
**Sources:** `web/src/features/scans/RunScanDialog.tsx`, `web/src/features/scans/ScanActions.tsx` (`PlanAgainButton`), `web/src/lib/labels.ts` (`SCAN_PROFILE`, `SCAN_INTENSITY`), `api/app/routers/scans.py` (`plan_scan`), `api/app/scanning/planner.py`

#### T-SCN-04 Start a plan from a preset

**Who can do this:** Admin, Lead, Tester (permission `scans:run`).
**Before you start:** An Admin has defined presets under **Scan configuration** (RS-AM §5). Without presets the **Preset** field is not shown.

1. In the dialog **Plan a scan**, open **Preset** (**Start from a preset…**).
2. Choose a preset. A preset that uses something your edition lacks is marked, for example "Needs Professional".
3. Read the summary under the field. The form below is filled in from the preset.
4. Change anything you need, then continue from step 4 of T-SCN-03.

**Result:** The plan is built from the preset's profile, intensity, checks, rate and engine choices, with your changes.
**Sources:** `web/src/features/scans/PresetPicker.tsx`, `api/app/routers/scan_presets.py` (`list_presets`)

### 5.5 Approve or reject a plan

Approval makes every scan a human decision taken on the exact plan: the reviewer sees which checks will run, how many requests are estimated and at what rate, before a single request is sent.

#### T-SCN-05 Approve or reject a scan plan

**Who can do this:** Admin, Lead, Tester (permission `scans:run`). Signed-in person only. Under a second-person approval policy, you cannot approve a plan you requested.
**Before you start:** A plan is **Awaiting approval** (T-SCN-03), and scanning is not halted.

1. Find the plan in one of three places:
   - right after **Build plan**, in **Review plan**;
   - on the **Scans** page, filtered to **Needs approval** (the **Overview** row "… waiting for approval" opens it), in the **Action** column;
   - in the scan's detail (select its row on the **Scans** page).
2. Read the plan: the checks, **Est. requests**, **Rate** and the notes.
3. In **Review plan**, optionally type a **Decision note**.
4. Select **Approve & run** (in **Review plan**) or **Approve** (in a list or the scan detail). To refuse the plan, select **Reject**.

**Result:** "Scan approved — running" appears, or "Scan approved — queued" with its place in line. A rejected plan shows "Plan rejected" and the status **Rejected**. If the policy needs a second person and you requested the plan, the button says **Needs a second approver** (or **Leave for a second approver** in **Review plan**): ask another reviewer. You can still reject it.
**If something goes wrong:** see TS-14.
**Sources:** `web/src/features/scans/RunScanDialog.tsx` (`PlanReview`), `web/src/features/scans/ScanActions.tsx`, `web/src/features/scans/queue.ts` (`approvedToast`), `api/app/routers/scans.py` (`approve_scan`, `reject_scan`)

### 5.6 Scope a Focus scan to approved API functions

A **Focus** scan tests only the API functions you approved from a specification (OpenAPI, Postman, Markdown, DOCX or PDF), and its findings trace back to the function and the section of the spec. The approved functions form the target's *function catalog*.

#### T-SCN-06 Build and approve a function catalog

**Who can do this:** Admin, Lead, Tester (permission `scans:run`). Approving the catalog needs a signed-in person.
**Before you start:** Your edition includes Focus scans and function catalogs (Professional or above). You have the target's API specification (at most 15 MB).

1. Open the target's page.
2. In the **Function catalog** panel (labelled "Focus scans"), select **Build catalog** (or **Manage catalog** if one exists). The **Function catalog** dialog opens.
3. If a catalog exists, select **New spec** to add another.
4. Under **Ingest method**, choose **Paste text** (enter **File name** and paste the **Specification**) or **Upload file**.
5. Select **Build catalog** (pasted text) or **Choose file** (upload). "Catalog built — N functions" appears and the functions are listed with their role and data sensitivity.
6. Tick the functions to include. Unticked functions are excluded.
7. Select the approve button. It reads "Approve <n> of <m>" (or "Exclude all <m>" if none is ticked).

**Result:** The approved functions become the scope a Focus scan can use. When you choose **Focus** in **Plan a scan**, they are listed, all ticked; untick any you want to leave out of that scan.
**If something goes wrong:** see TS-15.
**Sources:** `web/src/features/specs/SpecCatalogDialog.tsx`, `web/src/features/targets/TargetPage.tsx` (`CatalogPanel`), `api/app/routers/specs.py`, `web/src/features/scans/RunScanDialog.tsx`

### 5.7 Follow, stop and halt scans

#### T-SCN-07 Follow a scan and read its result

**Who can do this:** Admin, Lead, Tester, Developer (permission `targets:read`). The monitor strip on the **Scans** page needs `scans:run`.
**Before you start:** A scan has been planned (T-SCN-03).

1. Select **Scans** in the sidebar (or press `g` then `s`).
2. Choose **In progress** to see plans awaiting approval, approved, queued and running scans.
3. Read the **Status** column: a queued scan shows its place in line (for example *Queued · #2 in line*), a running one the stage at work.
4. If you can run scans, read the monitor strip above the list: the scan workers and whether they report, **Running** (how many of the limit), **Queue**, the last 24 hours, and any alert in words.
5. Select a scan's row. The **Scan detail** dialog opens.
6. Read, from top to bottom: **What changed** (**New**, **Reopened**, **No longer observed**), the stages of the run, **Findings**, **Coverage** (per check: requests, findings, filtered), **Requests** (every request, live while it runs; select a stage or check to filter) and **Plan** (what was approved).

**Result:** You know where the scan stands and what it found. A scan that ended early says so first ("This scan was stopped", "The kill switch halted this scan" or "This scan did not finish") and keeps what it found. "Partial results" means part of the plan did not run; checks that did not finish are marked in **Coverage**, and their earlier findings are not treated as fixed. Statuses are explained in Appendix B.
**Sources:** `web/src/features/scans/ScansDashboardPage.tsx`, `web/src/features/scans/ScanMonitorPanel.tsx`, `web/src/features/scans/ScanDetailDialog.tsx`, `web/src/features/scans/ScanChangeSummary.tsx`, `web/src/features/scans/queue.ts`, `docs/scan-flow.md` (sections 5 and 6)

#### T-SCN-08 Stop one scan

**Who can do this:** Admin, Lead, Tester (permission `scans:run`).
**Before you start:** The scan is approved, queued or running.

1. On the **Scans** page, find the running or queued scan (choose **In progress**).
2. In the **Action** column, select **Stop**. (You can also select **Stop** at the top of the scan's detail.)

**Result:** "Stopping — it ends at its next request" appears for a running scan, or "Removed from the queue — it never ran" for a queued one. The scan ends as **Cancelled** and keeps what it found. Other scans carry on.
**Sources:** `web/src/features/scans/ScanActions.tsx`, `api/app/routers/scans.py` (`stop_scan`)

#### T-SCN-09 Halt all scanning with the kill switch, and resume

**Who can do this:** Admin, Lead, Tester (permission `scans:run`). **Resume scanning** needs a signed-in person.
**Before you start:** Nothing else: the kill switch is always available to roles that run scans.
**When:** the client asks you to pause, a target misbehaves, or anything looks wrong. Use it without hesitation: it is meant to be pulled.

1. Open **Scans**.
2. In the page header, select **Kill switch** (top right). The dialog **Halt all scanning?** opens.
3. In **Reason**, say why (for example "client asked us to pause").
4. Select **Halt everything**.

**Result:** "Scanning halted" appears with "All traffic stopped." Every running scan aborts at its next request and ends as **Killed**; queued scans are ended; new plans, approvals and retests are refused. The **Scans** page shows "Scanning is halted" with the reason and time, and **Overview** lists it first under **Needs attention**.

To resume: on the **Scans** page, select **Resume scanning**. "Scanning resumed" appears. Scans that were killed or ended do not restart; plan them again (T-SCN-03).
**Sources:** `web/src/features/scans/KillSwitch.tsx`, `api/app/routers/system.py` (`engage_kill_switch`, `resume_scanning`), `api/app/scanning/killswitch.py`

#### T-SCN-10 Compare two scans of a target

**Who can do this:** Admin, Lead, Tester, Developer (permission `targets:read`).
**Before you start:** The target has at least two scans that ran.

1. Open the target's page.
2. In the **Scans** panel, tick two scans that ran.
3. Select **Compare**.

**Result:** The dialog **Compare scans** shows the **Earlier scan** and **Later scan** and three groups: **Only in the later scan**, **Only in the earlier scan** and **In both**, each finding with its current severity and status. Select a finding to open it.
**Sources:** `web/src/features/scans/ScansPanel.tsx`, `web/src/features/scans/ScanCompareDialog.tsx`, `api/app/routers/scans.py` (`compare_scans`)

### 5.8 Run scans on a schedule

A schedule repeats a non-destructive scan of one target. It runs only under a person's *standing approval*; changing what or when it runs clears that approval.

#### T-SCN-11 Create a schedule

**Who can do this:** Admin, Lead, Tester (permission `scans:run`).
**Before you start:** Your edition includes scheduled scans (Standard or above).

1. Open the target's page.
2. In the **Schedules** panel (labelled "Recurring"), select **New schedule**. The **New schedule** dialog opens; all times are UTC.
3. In **Name**, type a name (for example "Weekly light").
4. Under **How often**, choose **Every N hours**, **Daily** or **Weekly**.
5. Set when it runs: **Hours between runs** for Every N hours; **Time (UTC)** for Daily; the days and **Time (UTC)** for Weekly.
6. Choose the **Profile** (**Quick** or **Full**) and the **Intensity**.
7. Optional: set **Choose the checks**, **Requests per second**, **Include Nuclei templates**, **Include ZAP passive scan** and **Crawl the site first**.
8. Leave **Enabled** on.
9. Select **Create schedule**.

**Result:** "Schedule created" appears with "It will not run until it is approved." The schedule is listed with **awaiting approval**.
**Sources:** `web/src/features/targets/SchedulesPanel.tsx` (`ScheduleDialog`), `web/src/features/scans/ScanRecipeFields.tsx`, `api/app/routers/schedules.py` (`create_schedule`)

#### T-SCN-12 Approve, run, pause or delete a schedule

**Who can do this:** Admin, Lead, Tester (permission `scans:run`). **Approve** and **Run now** need a signed-in person. Under the **Always a second person** policy, the person who last changed the schedule cannot approve it.
**Before you start:** The schedule exists (T-SCN-11). **Approve**, **Run now**, **Edit** and **Enable** need scheduled scans in your edition; **Pause** and delete always work.

1. Open the target's page and find the schedule in the **Schedules** panel.
2. To give the standing approval, select **Approve**. "Schedule approved — it runs at its next time" appears.
3. To run it once now, select **Run now**. "Run started — it goes through the queue" appears.
4. To change it, select **Edit**. Changing what or when it runs clears the approval; renaming or pausing does not.
5. To stop it for a while, select **Pause**; select **Enable** to start it again.
6. To remove it, select the delete button.
7. In the dialog, confirm the deletion. Scans the schedule already created, and their findings, are kept.

**Result:** The row shows the state (**approved**, **awaiting approval**, **paused** or **disabled**), **Next run** and **Last result**. A run is skipped while the kill switch is engaged, when the target does not pass the gate, while the previous run is still active, or when the standing approval no longer holds (for example the plan a run would get has changed since the approval, or would send more than twice as many requests; the approval must then be given again); the reason appears under **Last result**. The schedule disables itself when the project's window closes.
**Sources:** `web/src/features/targets/SchedulesPanel.tsx`, `api/app/routers/schedules.py` (`approve_schedule`, `run_schedule_now`), `api/app/scanning/schedules.py`

### 5.9 Destructive testing: a separate opt-in

State-changing tests (active SQL injection, brute force, command injection, file-upload abuse) are never part of a normal scan. They need *two keys*: a Lead or Admin grants destructive testing on the project, after the signed RoE authorizes it, and each scan opts in separately. A reviewer then approves the plan, and the scope, window and kill switch still apply to every request. Schedules never run destructive checks, and **Plan again** never carries the opt-in over.

> **Note (not available in this version):** In this build the destructive test classes are placeholders. A destructive scan sends nothing for them, and its plan says that the authorized attack classes "are not implemented in this build" (OI-04).

#### T-SCN-13 Authorize destructive testing on a project

**Who can do this:** Admin, Lead (permission `projects:manage`). Signed-in person only.
**Before you start:** The signed RoE authorizes destructive testing in writing, and it is on file with its signer and date (T-TGT-07). Your edition includes destructive testing (Standard or above). The project is not closed.

1. Open the project's page.
2. In the right-hand column, find the **Destructive testing** panel. It shows **off**.
3. Switch on **Allow destructive scans**.

**Result:** "Destructive testing authorized" appears and the panel shows **enabled**. To withdraw the grant, switch it off ("Destructive authorization revoked"); revoking never needs a license. A scan already running keeps the grant it started with; a destructive plan that has not started yet is refused at approval or at start.
**If something goes wrong:** see TS-16.
**Sources:** `web/src/features/projects/ProjectDetailPage.tsx` (`DestructiveAuthPanel`), `api/app/routers/projects.py` (`authorize_destructive`, `revoke_destructive`), `api/app/routers/scans.py` (`approve_scan`), `api/app/scanning/dispatch.py` (`_start_refusal`)

#### T-SCN-14 Include destructive checks in a scan

**Who can do this:** Admin, Lead, Tester (permission `scans:run`).
**Before you start:** The project carries the destructive grant (T-SCN-13).

1. Plan the scan as in T-SCN-03, steps 1 to 9.
2. In the **Destructive tests** section, switch on **Include destructive checks**. If the section shows **not authorized**, the project has no grant.
3. Check the line above the buttons: it now reads "Destructive · state-changing · scope-enforced · awaits your approval".
4. Select **Build plan**.

**Result:** **Review plan** shows a red **Destructive** badge with the number of classes, and the plan notes list them. The plan waits for approval (T-SCN-05); under the **Second person for destructive** policy, someone other than you must approve it.
**Sources:** `web/src/features/scans/RunScanDialog.tsx` (`DestructiveOptIn`, `PlanReview`), `api/app/routers/scans.py` (`plan_scan`), `api/app/scanning/destructive.py`, `api/app/scanning/planner.py`

### 5.10 See how scans are configured

#### T-SCN-15 Read the scan configuration

**Who can do this:** Admin, Lead, Tester (permission `scans:run`). Only an Admin can change it (RS-AM §5).
**Before you start:** Nothing else: the page is read-only for you unless you are an Admin.

1. Select **Scan configuration** in the sidebar (or press `g` then `n`).
2. Choose a tab: **Engine**, **Presets**, **Nuclei templates**, **Header rules**, **Probe lists**, **APK rules** or **History**.

**Result:** You see how every scan is configured: on **Engine**, the request rates, budget, User-Agent, **Built-in checks** switched off for every scan and **Who may approve a plan**. Unless you are an Admin, the page says "You can see how scans are configured. Only an administrator can change it."
**Sources:** `web/src/features/system/ScanConfigurationPage.tsx`, `api/app/routers/system.py` (`get_scan_settings`)

## 6. Findings

### 6.1 What a finding is and how it moves

A *finding* is one weakness on one target. Findings come from the built-in checks, the Nuclei and ZAP engines, mobile app analysis, an AI code review that a person approved, or a tester's manual entry. The AI never creates a finding by itself. When a later scan sees the same weakness again, RiftScope updates the existing finding ("N× · last …" under **Observed**) instead of adding a new one.

Each finding carries:

- a *severity* (Critical, High, Medium, Low, Info) from a CVSS 4.0 vector. The engine proposes the vector (**engine proposed**); a person confirms or corrects it (**human-confirmed**);
- a *priority* from **P1** (urgent, fix now) to **P4** (backlog), proposed from severity, confidence and data sensitivity;
- a *status* in the remediation lifecycle;
- a marker when the latest run did not report it: **earlier scan** or **earlier build** (the latest run looked and did not see it), or **not re-checked** (the latest run did not look for it, so it is not taken as fixed).

```mermaid
flowchart LR
    O["Open"] -->|"Confirm"| CF["Confirmed"]
    CF -->|"Mark assigned"| AS["Assigned"]
    AS -->|"Start fixing"| IP["In progress"]
    IP -->|"Claim fix"| FC["Fix claimed"]
    FC -->|"Retest / Send to manual retest"| RT["Retesting"]
    RT -->|"not reproduced / Close · verified"| CL["Closed"]
    RT -->|"still present / Reopen"| RO["Reopened"]
    RO -->|"Mark assigned"| AS
    RO -->|"Start fixing"| IP
    CL -->|"seen again / Reopen"| RO
    O -->|"Reject · false positive"| FP["False positive"]
    O -->|"Accept risk…"| RA["Risk accepted"]
```

A finding is confirmed, assigned, fixed and retested until it is closed or reopened; at the earlier stages it can instead be rejected as a false positive or have its risk accepted.

The full set of allowed steps is in Appendix B. False positive is reachable from Open, Confirmed, Assigned and Reopened; risk acceptance from Open, Confirmed, Assigned, In progress and Reopened. Both can be undone back to Open. Changing a status, priority or assignee needs `findings:triage` (Admin, Lead, Developer). Retesting needs `scans:run` (Admin, Lead, Tester).

**Sources:** `api/app/triage.py` (`ALLOWED_TRANSITIONS`, `propose_priority`), `api/app/enums.py` (`FindingStatus`, `LatestRun`), `web/src/features/findings/FindingDetailDialog.tsx` (`ACTION_LABEL`), `web/src/features/findings/FindingsTable.tsx`, `web/src/features/findings/FindingsPage.tsx`

### 6.2 Find the findings you need

#### T-FND-01 Find, filter and export findings

**Who can do this:** Admin, Lead, Tester, Developer, Client viewer (permission `findings:read`).
**Before you start:** The projects you can see have findings (from scans, app analyses or manual entry).

1. Select **Findings** in the sidebar (or press `g` then `f`). The page **Findings & remediation** opens.
2. Type in **Search title, CWE, CVE, endpoint, target**.
3. Choose a severity above the table (**All** or one severity; each shows its count).
4. In the status list, choose **Any status**, **Needs work** (every status that still needs work) or one status.
5. In the priority list, choose **Any priority** or **P1** to **P4**.
6. Select a column heading to sort by it; select it again to reverse the order.
7. Select a finding's row. Its detail opens over the list.
8. To take the filtered list away, select **Export CSV** in the page header.

**Result:** You see the findings that match, and the address holds your filters (T-GS-07). The export says "Exported N findings". On a target's page, the **Findings** panel shows the same for one target; choose **All history** to include findings the latest run did not report.
**Sources:** `web/src/features/findings/FindingsPage.tsx`, `web/src/features/findings/FindingsPanel.tsx`, `web/src/features/findings/FindingsTable.tsx`, `api/app/routers/findings.py` (`list_all_findings`)

### 6.3 Rate and assign a finding

#### T-FND-02 Confirm or correct a finding's severity

**Who can do this:** Admin, Lead, Developer (permission `findings:triage`).
**Before you start:** The finding is open in front of you (T-FND-01).

1. Open the finding (T-FND-01).
2. In the **CVSS 4.0 severity** card, read the severity and the vector. **engine proposed** means nobody has confirmed it yet.
3. If the proposed vector is right, select **Confirm proposed** and stop here.
4. Otherwise select **Edit vector**.
5. Change the metrics.
6. Select **Confirm severity**.

**Result:** "Severity confirmed" appears and the card shows **human-confirmed**. The severity follows the confirmed vector.
**Sources:** `web/src/features/findings/FindingDetailDialog.tsx` (`SeverityCard`), `web/src/features/findings/Cvss4Builder.tsx`, `api/app/routers/findings.py` (`confirm_severity`)

#### T-FND-03 Set a finding's priority and assignee

**Who can do this:** Admin, Lead, Developer (permission `findings:triage`).
**Before you start:** The person you assign has an active staff account.

1. Open the finding.
2. In **Priority**, choose **P1** to **P4** (each with its meaning, for example "Urgent — fix now").
3. In **Assignee**, choose a team member, or **Unassigned**. Client viewers are never offered.

**Result:** The change is saved at once. The assignee appears in lists and, to a client viewer, as a name without contact details.
**Sources:** `web/src/features/findings/FindingDetailDialog.tsx` (`RatingsRow`), `api/app/routers/findings.py` (`update_finding`, `list_assignees`), `api/app/serializers.py` (`finding_out`)

### 6.4 Drive a finding to closed

#### T-FND-04 Move a finding through remediation

**Who can do this:** Admin, Lead, Developer (permission `findings:triage`).
**Before you start:** The finding is in a status that allows the step (Appendix B).

1. Open the finding. The **Lifecycle** card shows the current status and a button for each allowed next step.
2. Select **Confirm** when the finding is real.
3. Set an assignee (T-FND-03), then select **Mark assigned**.
4. When work starts, select **Start fixing**.
5. In **Fix note**, write what was changed to fix it.
6. Select **Claim fix**.

**Result:** The status is **Fix claimed**. If the scanner can retest the finding, someone who can run scans retests it (T-FND-08); to a user who cannot, the card says "Fix claimed — someone who can run scans retests it to close or reopen." **Overview** lists claimed fixes for testers. A finding without an automated check is verified by hand: select **Send to manual retest**, then **Close · verified** or **Reopen**.
**If something goes wrong:** see TS-17.
**Sources:** `web/src/features/findings/FindingDetailDialog.tsx` (`LifecycleCard`), `api/app/routers/findings.py` (`update_finding`), `api/app/triage.py`

#### T-FND-05 Reject a false positive, and remember it

**Who can do this:** Admin, Lead, Developer (permission `findings:triage`).
**Before you start:** The finding is Open, Confirmed, Assigned or Reopened, and you can say why it is a false positive.

1. Open the finding.
2. To reject only this finding, select **Reject · false positive** in the **Lifecycle** card. To also teach RiftScope, continue with the **False-positive memory** card instead.
3. Tick **Also apply to matching findings**.
4. Under **How far the rule reaches**, choose **This target**, **This project** or **Whole organization**.
5. In **Reason (required)**, say why this is a false positive there.
6. Optional: set **Rule expires (optional)**.
7. Select **Reject and remember**.

**Result:** "Marked false positive and remembered" appears. Matching open findings in that scope (same check, CWE, parameter and title) become **False positive** now, and new ones are created that way. A rule never marks a High or Critical finding by itself: such a match stays open with a note. Each finding a rule marks gets its own audit entry.
**Sources:** `web/src/features/findings/FalsePositiveMemory.tsx`, `api/app/routers/suppressions.py` (`mark_false_positive_and_remember`), `api/app/suppressions.py`

#### T-FND-06 Review and change false-positive rules

**Who can do this:** Admin, Lead, Developer (permission `findings:triage`).
**Before you start:** At least one rule exists (T-FND-05).

1. Select **False-positive rules** in the sidebar (or press `g` then `x`).
2. Read each rule: **Matches**, **Applies to**, **Reason**, **Holding** (how many findings it holds as false positive), **Expires** and **Enabled**.
3. Change the expiry date, switch the rule off or on, or delete it with the button at the end of its row.

**Result:** "Rule enabled" or "Rule disabled", "Expiry saved" or "Expiry removed", or "Rule deleted" appears. Disabling or deleting a rule stops it matching; findings it already marked stay as they are. When a rule's expiry date passes, the findings it marked return to **Open**, unless a person has since made the verdict their own.
**Sources:** `web/src/features/findings/SuppressionRulesPage.tsx`, `api/app/routers/suppressions.py`, `api/app/suppressions.py`

#### T-FND-07 Accept a risk until a date

**Who can do this:** Admin, Lead, Developer (permission `findings:triage`). Signed-in person only.
**Before you start:** The finding is Open, Confirmed, Assigned, In progress or Reopened, and the client accepts the risk.

1. Open the finding.
2. In the **Lifecycle** card, select **Accept risk…**.
3. In **Expires**, choose the last day the acceptance is valid (a future date).
4. In **Reason**, describe the compensating control.
5. Select **Accept risk**. You are recorded as the approver.

**Result:** "Risk accepted" appears; the status is **Risk accepted** until the date shown. Seven days before it expires, notification channels that subscribe are told; when the date has passed, the finding returns to **Open** automatically. (Developers can accept risk because their role holds `findings:triage`; this is logged for confirmation as OI-08.)
**If something goes wrong:** see TS-17.
**Sources:** `web/src/features/findings/FindingDetailDialog.tsx` (`LifecycleCard`), `api/app/routers/findings.py` (`risk_accept`), `api/app/risk_acceptance.py`

#### T-FND-08 Retest a fix

**Who can do this:** Admin, Lead, Tester (permission `scans:run`).
**Before you start:** The finding came from a built-in check (manual and engine findings are verified by hand, T-FND-04) and is Confirmed, Assigned, In progress, Fix claimed or Reopened. The target is actionable, scanning is not halted and no scan is running on the target.

1. Open the finding (for example from the **Overview** row about claimed fixes).
2. In the **Lifecycle** card, select **Retest**.

**Result:** "Retest started" appears with "Re-running only this check." The status is **Retesting** until the check has run; then the finding is **Closed** (not reproduced) or **Reopened** (still present), and the card shows the date of the last retest. If the target did not let the check look (for example it answered 401, 403, 404, 429 or a server error), the retest is inconclusive: the finding returns to its earlier status, with the reason recorded. A retest needs no plan approval because it repeats only the one check behind the finding, under the same gate and kill switch as a scan.
**If something goes wrong:** see TS-18.
**Sources:** `web/src/features/findings/FindingDetailDialog.tsx` (`LifecycleCard`), `api/app/routers/findings.py` (`retest_finding_endpoint`), `api/app/scanning/retest.py`

### 6.5 Record what the scanner cannot find

#### T-FND-09 Record a manual finding

**Who can do this:** Admin, Lead, Tester (permission `findings:write`).
**Before you start:** The target is registered in a project you can see, and you confirmed the weakness by hand.

1. Open **Findings**.
2. In the page header, select **New finding**.
3. In the dialog **New finding**, choose the **Target**.
4. Fill in **Title** and **Description** (what is wrong and how you confirmed it).
5. Choose **Severity** and **Confidence**.
6. Optional: fill in **CWE**, **CVE** and **Endpoint**.
7. Select **Add finding**.

**Result:** "Finding recorded" appears with "Manually entered — triage it like any other." The finding is **Open** and marked **manual**; a CVSS 4.0 vector is proposed from the severity for a triager to confirm.
**Sources:** `web/src/features/findings/ManualFindingDialog.tsx`, `api/app/routers/findings.py` (`create_manual_finding`)

### 6.6 Work with an issue tracker

#### T-FND-10 Connect a project to Jira or GitHub Issues

**Who can do this:** Admin, Lead (permission `projects:manage`).
**Before you start:** Your edition includes issue-tracker sync (Professional or above). You have an API token for the tracker.

1. Open the project's page.
2. In the right-hand column, find the **Issue tracker** panel and select **Connect a tracker**.
3. Under **Tracker**, choose **Jira** or **GitHub Issues**.
4. For Jira, fill in **Jira base URL** (https only), **Project key**, **Issue type** and **Account email** (leave it blank for a Data Center personal access token). For GitHub, fill in **Repository** as owner/name.
5. Paste the **API token**. It is stored encrypted and never shown again.
6. Select **Connect**.

**Result:** "Connected to <tracker>" appears. The panel shows the connection and **Linked findings**. Linked issues are checked hourly. **Edit** changes the connection; **Disconnect** deletes the token and keeps existing issue links, which are then no longer synced.
**Sources:** `web/src/features/projects/TrackerPanel.tsx`, `api/app/routers/trackers.py` (`put_tracker`, `delete_tracker`)

#### T-FND-11 File a finding as an issue and follow its state

**Who can do this:** Admin, Lead, Developer (permission `findings:triage`).
**Before you start:** The project is connected to a tracker (T-FND-10).

1. Open the finding. Find the **Issue tracker** card.
2. Optional: tick **Include evidence**. It is off by default; the issue gets the title, severity, description, remediation summary and a link back.
3. Select the create button. Its label names the tracker ("Create <tracker> issue").
4. Later, select **Sync** to read the issue's state, or select **Sync now** in the project's **Issue tracker** panel for every linked finding.

**Result:** "Issue <key> created" appears and the card links to the issue. When the issue is closed in the tracker, a finding in remediation moves to **Fix claimed**; a retest here is still what closes the finding.
**Sources:** `web/src/features/findings/IssueTrackerCard.tsx`, `web/src/features/projects/TrackerPanel.tsx`, `api/app/routers/trackers.py` (`create_finding_issue`, `sync_finding_issue`, `sync_project_issues`)

### 6.7 Use the remediation guidance

#### T-FND-12 Read and share the remediation for a finding

**Who can do this:** Admin, Lead, Tester, Developer, Client viewer (permission `findings:read`). Recording a target's technology stack needs `targets:manage`.
**Before you start:** The finding is open in front of you (T-FND-01).

1. Open the finding and scroll to the remediation section.
2. Read **Do now**, **Permanent fix**, the example and **Verify the fix** (commands to run and what to expect).
3. If the example depends on technology, choose the stack: **Target stack** saves it for the target's findings and reports (needs `targets:manage`); **Show for** only changes your view.
4. Select **Copy as ticket** to copy the finding, the fix and how to verify it as Markdown.

**Result:** "Copied as a ticket" appears; paste it where your team tracks work.
**Sources:** `web/src/features/findings/RemediationCard.tsx`, `api/app/routers/findings.py` (`finding_remediation`)

## 7. Mobile app (APK) analysis

### 7.1 What mobile app analysis does

An Android app is a target of its own, of type **Mobile app**, named after its package. You add it by uploading its APK, and each build you upload is analysed inside RiftScope: it is never installed or run. Nothing is sent over the network for it, so it has no ownership check, gate, scan or schedule; the app's backends are tested as the project's web and API targets.

The built-in checks are **Manifest**, **Network**, **Signing**, **Secrets**, **Code** and **Components** (libraries with a known CVE). Where your administrator has set them up, a deep analysis follows in the background: **MobSF**, **Decompile** and **AI code review**. What the checks find is filed with the target's findings like any engine's. An APK may be up to 200 MB by default; your administrator can change the limit (RS-AM §5).

**Before you start (all tasks in this chapter):** your edition includes mobile app analysis (Enterprise, or the Mobile add-on for Standard and Professional).

**Sources:** `web/src/features/targets/TargetPage.tsx` (`AppPanel`), `web/src/lib/labels.ts` (`APK_CHECK`, `APK_STAGE`), `api/app/enums.py` (`TargetType`), `api/app/config.py` (`apk_max_mb`), `api/app/routers/apk.py`

### 7.2 Analyse an app and use what it names

#### T-APK-01 Add a mobile app to a project

**Who can do this:** Admin, Lead (permissions `targets:manage` and `scans:run`).
**Before you start:** The project is not closed.

1. Open the project's page.
2. In the **Targets** panel, select **Add targets**.
3. In **Type**, choose **Mobile app**.
4. In **APK file**, select **Choose file**.
5. Pick the APK file.
6. Select **Add mobile app**. The dialog shows the upload, then "Analysing — a large app can take a minute."

**Result:** The app's target is created, named after its package, and its page opens with the build listed in the **Builds** panel; a message "Analysed <app>" gives the number of findings. If the project already has this app, the upload is analysed as its next build.
**If something goes wrong:** see TS-20.
**Sources:** `web/src/features/targets/AddTargetsDialog.tsx`, `web/src/features/apk/ApkFileField.tsx`, `web/src/features/apk/analysed.ts` (`apkAnalysed`), `api/app/routers/apk.py` (`add_mobile_app`)

#### T-APK-02 Analyse a new build of an app

**Who can do this:** Admin, Lead, Tester (permission `scans:run`).
**Before you start:** The app's target exists (T-APK-01) and its project is not closed.

1. Open the app's target page.
2. In the **Builds** panel (labelled "Static analysis"), select **Analyse a build**.
3. Choose the APK file.

**Result:** The upload and analysis run, then the build's analysis opens and the build is listed with its findings and SDK levels. While the deep analysis runs, the build shows a badge and the page follows it.
**If something goes wrong:** see TS-20.
**Sources:** `web/src/features/apk/ApkBuildsPanel.tsx`, `api/app/routers/apk.py` (`upload_apk`)

#### T-APK-03 Read an app analysis

**Who can do this:** Admin, Lead, Tester, Developer (permission `targets:read`).
**Before you start:** At least one build of the app has been analysed.

1. Open the app's target page.
2. In the **Builds** panel, select a build's row.
3. Read the facts at the top: **File**, **SHA-256**, **Android versions**, **Manifest flags**, **Signature**, **Signed by** and **Analysed**.
4. Read **Checks**: each check with what it found; **not checked** or **chosen code** means it did not look at everything.
5. Read **Findings of this build**, then **Deep analysis** (each stage shows **waiting**, **done**, **failed**, **not run** or **not set up**).
6. Open the folds for **Exported components**, **Libraries identified**, **Permissions requested** and **Hosts named in the app**, and read **Endpoints the app names**.

**Result:** You know what the build is and what it exposes. "Some checks could not look at everything." at the top means the result is incomplete; earlier findings are not treated as fixed.
**Sources:** `web/src/features/apk/ApkAnalysisDialog.tsx`, `web/src/features/apk/ApkDeepAnalysis.tsx`

#### T-APK-04 Request an AI review of a build's code

**Who can do this:** Admin, Lead, Tester, Developer (permission `ai:propose`).
**Before you start:** In the build's **Deep analysis**, the **Decompile** stage is **done** and the **AI code review** stage shows **not run** or **failed**. (Where the review ran by itself, its row links to the proposal instead.)

1. Open the build's analysis.
2. On the **AI code review** row of **Deep analysis**, select **Request the review**.

**Result:** "Review requested" appears with "What it proposes waits for approval in the AI Console." Select **Review the proposal in the AI Console** to follow it. Nothing becomes a finding until a Lead or Admin approves the proposal (T-AI-04). A hosted model is never sent an app's code unless a person asks like this.
**Sources:** `web/src/features/apk/ApkDeepAnalysis.tsx` (`RequestReview`), `api/app/ai/agents/apk_review.py`

#### T-APK-05 Send the paths an app names to a target's catalog

**Who can do this:** Admin, Lead, Tester (permission `scans:run`).
**Before you start:** Your edition includes Focus scans and function catalogs (Professional or above). The host the paths are under is a web or API target of this project.

1. Open the build's analysis and find **Endpoints the app names**.
2. For a host marked **target of this project**, select **Send to its catalog**. For **API client paths**, which name no host, choose the target in **Send to a target's catalog…**.

**Result:** A message says how many paths were sent to the target's catalog. The paths wait for approval in that target's function catalog (T-SCN-06); approved paths scope a Focus scan.
**Sources:** `web/src/features/apk/ApkDeepAnalysis.tsx`, `api/app/routers/apk.py` (`import_apk_endpoints`)

## 8. AI assistance

### 8.1 What the AI can and cannot do

RiftScope's AI agents *only propose*. Every suggestion waits in the **AI Console** until a person approves or rejects it; only then does RiftScope's own deterministic code apply it. The AI:

- never sends traffic to a target, plans a scan that runs by itself, or approves anything;
- never creates a finding by itself;
- receives target content as data, never as instructions, and evidence is redacted (secrets, credentials and, if enabled, personal data masked) before any model sees it.

| Agent | Proposes for | What approving does |
|---|---|---|
| Planner | a target | Creates a scan plan, which still waits for its own approval (T-SCN-05) |
| Triage | a finding | Writes the CVSS 4.0 rating, confidence and priority, or marks the finding a false positive |
| Remediation | a finding | Writes the guidance into the finding's fix note |
| Reporter | a project | Nothing changes: the executive summary draft is advisory |
| Spec | a spec document | Applies its approve or exclude decisions and data sensitivity to the function catalog, never over a person's decision |
| APK code review | an app analysis | Files the proposed findings |
| Compliance | a finding | Maps the finding to the PCI DSS, ISO 27001 and OWASP ASVS / MASVS controls it bears on |

*Why the AI only proposes.* A model can be wrong, and text on a target can try to manipulate it. Keeping a person between every proposal and every change, and keeping the AI away from traffic, means a bad suggestion can at worst be rejected.

The **Propose with AI** dialog (T-AI-01) offers the agents that propose for a finding, a target or a project. An APK code review is requested from the build's analysis (T-APK-04); the Spec agent has no control in the web app (OI-11).

Which model answers (the built-in proposer, a self-hosted model or a hosted one) is set by your administrator (RS-AM §5). Without model-backed proposals in your edition (Professional or above), the console says "Model-backed proposals are not part of this edition: the built-in proposer answers instead." To approve a proposal you need `ai:approve` (Admin, Lead) and also the permission of the change it makes.

**Sources:** `web/src/features/ai/AiConsolePage.tsx`, `api/app/ai/agents/planner.py`, `api/app/ai/agents/triage.py`, `api/app/ai/agents/remediation.py`, `api/app/ai/agents/reporter.py`, `api/app/ai/agents/spec.py`, `api/app/ai/agents/apk_review.py`, `api/app/ai/agents/compliance.py`, `api/app/routers/ai.py` (`approve_proposal`), `api/app/rbac.py` (`AI_PROPOSE`, `AI_APPROVE`)

### 8.2 Ask the AI for proposals

#### T-AI-01 Ask an agent for a proposal

**Who can do this:** Admin, Lead, Tester, Developer (permission `ai:propose`).
**Before you start:** The AI layer is enabled; otherwise **Propose with AI** is disabled and the status strip says why.

1. Select **AI Console** in the sidebar (or press `g` then `i`).
2. In the page header, select **Propose with AI**. The dialog **Propose with AI** opens.
3. In **Agent**, choose an agent. Each shows what it proposes.
4. Choose the subject (a finding, target or project, depending on the agent). For agents that can, **Propose for** offers **One finding** or **A whole project** (T-AI-02).
5. Optional: open **See what the model receives** to read the task and data and the standing instructions, and whether anything was masked.
6. Select **Generate proposal**.

**Result:** "Proposal generated" appears with "Review it below, then approve or reject." The proposal is listed under **Proposals** as **Pending**.
**Sources:** `web/src/features/ai/AiConsolePage.tsx` (`NewProposalButton`), `web/src/features/ai/PromptPreview.tsx`, `api/app/routers/ai.py` (`create_proposal`, `preview_proposal`)

#### T-AI-02 Ask for proposals for a whole project

**Who can do this:** Admin, Lead, Tester, Developer (permission `ai:propose`).
**Before you start:** The AI layer is enabled, and the project has findings that still need a decision.

1. In the dialog **Propose with AI**, choose an agent that proposes for findings.
2. Under **Propose for**, choose **A whole project**, then choose the **Project**. The dialog counts the findings that need a proposal.
3. Select the button that names the count ("Propose for <n> findings"). One request from this dialog covers at most 25 findings, the most severe first; ask again for the rest (the server accepts at most 50 per request).

**Result:** A message says how many proposals were generated; each waits for its own decision. If no finding needs one, the dialog says so.
**Sources:** `web/src/features/ai/AiConsolePage.tsx` (`BATCH_SIZE`), `api/app/routers/ai.py` (`create_batch`), `api/app/ai/service.py` (`BATCH_MAX`)

#### T-AI-03 Propose a compliance mapping from a finding

**Who can do this:** Admin, Lead, Tester, Developer (permission `ai:propose`).
**Before you start:** The AI layer is enabled.

1. Open the finding.
2. In the **Compliance** section, select **Propose a mapping** (or **Propose again**).

**Result:** "Mapping proposed" appears; the proposal waits in the **AI Console** and the finding is unchanged until someone approves it.
**Sources:** `web/src/features/findings/ComplianceCard.tsx`, `api/app/ai/agents/compliance.py`

### 8.3 Decide on proposals

#### T-AI-04 Approve a proposal

**Who can do this:** Admin, Lead (permission `ai:approve`). Signed-in person only.
**Before you start:** A proposal is **Pending**. Your role also holds the permission of the change it makes.

1. Open **AI Console**.
2. Under **Proposals**, choose **Pending**.
3. Find the proposal. A pending proposal opens with its details shown under it; the arrow button (**Toggle details**) hides and shows them.
4. Read the proposed values and the rationale.
5. Select **Approve**.

**Result:** "Proposal approved" appears. The proposal shows **Applied** (the change was written) or **Approved** (advisory content, nothing to apply), with your name as reviewer.
**If something goes wrong:** see TS-21.
**Sources:** `web/src/features/ai/AiConsolePage.tsx`, `api/app/routers/ai.py` (`approve_proposal`), `api/app/ai/types.py` (`ProposalStatus`)

#### T-AI-05 Reject a proposal

**Who can do this:** Admin, Lead (permission `ai:approve`). Signed-in person only.
**Before you start:** A proposal is **Pending**.

1. On a pending proposal, select **Reject**. The dialog **Reject this proposal** opens.
2. Optional: choose a common reason (for example "Not supported by the evidence") or type one in **Reason**. The reason is kept with the decision.
3. Select **Reject proposal**.

**Result:** "Proposal rejected" appears; nothing changes. Reasons go into the oversight record and help improve the agents.
**Sources:** `web/src/features/ai/AiConsolePage.tsx` (`RejectButton`), `api/app/routers/ai.py` (`reject_proposal`)

#### T-AI-06 Promote approved remediation guidance to the library

**Who can do this:** Admin (permission `system:manage`). Signed-in person only.
**Before you start:** A Remediation proposal has been approved (T-AI-04).

1. On an approved Remediation proposal, select **Promote to library**.
2. In the dialog **Promote to the resolution library**, select **Promote** (or **Replace existing entry** if the weakness already has one for that stack).

**Result:** "Added to the resolution library" appears: every project's findings and reports now read this guidance for that weakness (CWE) and stack.
**Sources:** `web/src/features/ai/AiConsolePage.tsx` (`PromoteToLibrary`), `api/app/routers/ai.py` (`promote_proposal`)

### 8.4 Account for what the AI did

#### T-AI-07 Export the AI oversight record

**Who can do this:** Admin, Lead (permissions `ai:propose` and `audit:read`).
**Before you start:** Proposals were made in the period you choose.

1. Open **AI Console**.
2. In the panel **What the proposals came to**, choose the **Period**.
3. Select **Oversight record**.

**Result:** A CSV file downloads with every proposal of the period: who asked, which model answered and where, and who decided. "Oversight record exported" appears, or "Nothing to export" if no proposal was made.
**Sources:** `web/src/features/ai/ImpactPanel.tsx` (`OversightExport`), `api/app/routers/ai.py` (`ai_oversight`)

## 9. Reports and documents

### 9.1 Report kinds, formats and languages

Every report is built from the same stored findings of one project, for all its targets or the targets you choose. A report is stored as generated and never changes; when findings change afterwards, it is marked **Outdated** (otherwise **Up to date**) and you can regenerate it. On editions without unwatermarked reports (Community, and trial licenses), PDF and Word reports carry a watermark; data exports never do.

| Report | For | Formats |
|---|---|---|
| **Executive summary** | Risk posture for leadership | PDF, Word (DOCX), JSON |
| **Technical report** | Every finding, in full | PDF, Word (DOCX), SARIF, JSON |
| **Tracker export** | Spreadsheet or issue tracker | CSV, Excel (XLSX), Jira JSON, JSON |
| **Delta report** | Change since a prior report | PDF, Word (DOCX), JSON |
| **Closure letter** | Formal end-of-assessment letter | PDF, Word (DOCX) |

Each report can be generated in **English** or **Bahasa Indonesia**.

**Sources:** `api/app/enums.py` (`ReportKind`, `ReportFormat`, `ReportLang`, `REPORT_FORMATS`), `web/src/lib/labels.ts` (`REPORT_KIND`, `REPORT_FORMAT`, `REPORT_LANG`), `api/app/models.py` (`Report`), `api/app/routers/reports.py` (`create_report`), `api/app/reporting/generate.py` (`watermark_html`, `watermark_docx`), `web/src/features/reports/ReportsPanel.tsx` (`Freshness`)

### 9.2 Generate and download reports

#### T-RPT-01 Generate a report

**Who can do this:** Admin, Lead, Tester (permission `reports:generate`).
**Before you start:** Findings are triaged as far as the report needs; for a final report, finish triage first.

1. Open the project's page.
2. In the **Reports** panel (left column, labelled "Deliverables"), select **Generate report** at the top right.
3. In the menu, choose the kind of report. The dialog **Generate report** opens with it selected in **Report**.
4. If the project has more than one target, choose under **Targets**: keep **All targets**, or tick only the targets the report should cover.
5. Choose the **Format**.
6. Choose the **Language**.
7. Select **Generate**.

**Result:** "Report generated" appears with the kind, format and scope. The report is listed under **Latest** with **Up to date**.
**If something goes wrong:** see TS-22.
**Sources:** `web/src/features/reports/GenerateReportDialog.tsx`, `web/src/features/reports/ReportsPanel.tsx`, `api/app/routers/reports.py` (`create_report`)

#### T-RPT-02 Generate a delta report against an earlier one

**Who can do this:** Admin, Lead, Tester (permission `reports:generate`).
**Before you start:** An earlier report covers the targets you choose.

1. In the **Reports** panel, select **Generate report**.
2. In the menu, choose **Delta report**.
3. Choose **Targets**, **Format** and **Language** as in T-RPT-01.
4. In **Compare against**, keep **Most recent report** or choose an earlier report. Only reports that cover the selected targets are listed.
5. Select **Generate**.

**Result:** The delta report lists what changed since the report it compares against.
**Sources:** `web/src/features/reports/GenerateReportDialog.tsx`, `api/app/routers/reports.py` (`create_report`, `_covers`)

#### T-RPT-03 Download a report

**Who can do this:** Admin, Lead, Tester, Developer, Client viewer (permission `reports:read`).
**Before you start:** A report has been generated (T-RPT-01).

1. Open the project's page and find the **Reports** panel.
2. If the project has earlier reports, choose **Latest** (the newest report of each kind, format, language and target scope) or **History** (every report generated, newest first).
3. Select **Download** on the report's row (or its download icon, shown in **History** and next to **Regenerate**).

**Result:** The file downloads with its stored name.
**Sources:** `web/src/features/reports/ReportsPanel.tsx` (`DownloadLink`), `api/app/routers/reports.py` (`download_report`)

#### T-RPT-04 Regenerate an outdated report

**Who can do this:** Admin, Lead, Tester (permission `reports:generate`).
**Before you start:** A report is marked **Outdated**.

1. In the **Reports** panel, find a report marked **Outdated**.
2. On its row, select **Regenerate**.

**Result:** "Report generated" appears. The new report shows **Up to date**; the earlier one stays in **History**. A report that is still up to date can be regenerated too: select the menu button at the end of its row (three dots), then **Regenerate**.
**Sources:** `web/src/features/reports/ReportsPanel.tsx`, `web/src/features/reports/GenerateReportDialog.tsx`

### 9.3 Documents: the RoE and authorization letters

The signed RoE and authorization letters are stored with the project. Anyone who can read the project can download its documents; an organization-pinned user, such as a client viewer, only those of their organization's projects.

#### T-RPT-05 Download the RoE or an authorization letter

**Who can do this:** Admin, Lead, Tester, Developer, Client viewer (permission `projects:read`).
**Before you start:** The RoE or the letter has been uploaded (T-TGT-07, T-TGT-04).

1. For the RoE: open the project's page. In the **Rules of Engagement** panel, select the file name.
2. For a letter awaiting review: select **View letter** on the target's **Verification** panel, or on the letter's row in the project's **Targets** panel (staff roles only, since client viewers do not see targets). Once a letter is approved, the web app no longer links to it (OI-10).

**Result:** The document downloads or opens in a new tab, exactly as uploaded.
**Sources:** `web/src/features/projects/ProjectDetailPage.tsx` (`RoePanel`), `web/src/features/targets/TargetVerificationPanel.tsx`, `web/src/features/targets/SharedLetter.tsx`, `api/app/routers/documents.py` (`download_document`)

## 10. Working as a client viewer

### 10.1 What you see, and why

As a client viewer you follow the assessment of your own organization. You belong to exactly one organization, and RiftScope shows you that organization's projects, findings, reports and documents and nothing else.

| You can | You cannot |
|---|---|
| Open **Overview**: open findings; under **Needs attention**, unresolved critical and high findings, claimed fixes and closing project windows; the authorization chain; your access | See targets, scans, schedules or the AI Console |
| Open **Projects** and each project's details, RoE and reports | See any other organization's data |
| Open **Findings**: severity, status, evidence (redacted), remediation, compliance mapping, linked issue | Change any finding, plan anything, or approve anything |
| Download reports and the RoE; export findings as CSV | See team members' email addresses or roles (an assignee shows as a name) |

*Why.* A client's findings are confidential to that client. RiftScope therefore scopes every request on the server: a client viewer account that has no organization sees nothing at all rather than everything, a project or finding of another organization answers as if it did not exist, and single sign-on never creates a client viewer by itself. If you see nothing, ask the administrator who created your account to check your organization.

**Sources:** `api/app/scoping.py`, `api/app/rbac.py` (`CLIENT_VIEWER`), `api/app/routers/documents.py`, `api/app/routers/findings.py` (`list_assignees`), `api/app/serializers.py` (`finding_out`), `api/app/routers/oidc.py`, `web/src/pages/OverviewPage.tsx`

### 10.2 Follow your assessment

#### T-CV-01 Review your organization's projects and reports

**Who can do this:** Admin, Lead, Tester, Developer, Client viewer (permissions `projects:read` and `reports:read`). This chapter describes it as a client viewer sees it.
**Before you start:** Your account is assigned to your organization; otherwise you see nothing.

1. Select **Projects** in the sidebar.
2. Select a project. Its page shows **Details** (criticality and window), **Rules of Engagement**, **Destructive testing** (whether the project allows it) and **Reports**.
3. Download a report (T-RPT-03) or the RoE (T-RPT-05).

**Result:** You have the current deliverables. A report marked **Outdated** was generated before findings changed; ask your assessment lead for a new one.
**Sources:** `web/src/features/projects/ProjectDetailPage.tsx`, `web/src/features/reports/ReportsPanel.tsx`

#### T-CV-02 Review findings and how they are being fixed

**Who can do this:** Admin, Lead, Tester, Developer, Client viewer (permission `findings:read`). This chapter describes it as a client viewer sees it.
**Before you start:** Your account is assigned to your organization.

1. On **Overview**, select the row about unresolved critical or high findings, or select **Findings** in the sidebar.
2. Filter as in T-FND-01, for example **Needs work** in the status list.
3. Select a finding.
4. Read the severity, the **Lifecycle** status, the evidence, the remediation and, if present, the linked issue.

**Result:** You see where each finding stands. Statuses are explained in Appendix B.
**Sources:** `web/src/features/findings/FindingsPage.tsx`, `web/src/features/findings/FindingDetailDialog.tsx`

## 11. Your account

### 11.1 Change your password

#### T-ACC-01 Change your password

**Who can do this:** Everyone (no permission needed). Signed-in person only. Accounts that sign in only with SSO have no password here and do not see the menu item.
**Before you start:** You know your current password.

1. At the bottom of the sidebar, select your name to open the **Account menu**.
2. Select **Change password**.
3. In **Current password**, type your current password.
4. In **New password**, type a new password of at least 12 characters.
5. In **New password again**, type it again.
6. Select **Change password**.

**Result:** "Password changed" appears with "Your other sessions were signed out." You stay signed in here.
**If something goes wrong:** see TS-19.
**Sources:** `web/src/features/account/ChangePasswordDialog.tsx`, `web/src/components/layout/AppShell.tsx`, `api/app/routers/auth.py` (`change_password`), `api/app/security.py` (`MIN_PASSWORD_LENGTH`)

### 11.2 Use API tokens for scripts and pipelines

An API token lets a script or CI pipeline call RiftScope as you, with your role's permissions. It is sent as `Authorization: Bearer rs_…`. A token can plan scans and read results, but it can never approve or grant anything: approvals always need a signed-in person. A **Read-only** token can only make read requests (`GET`, `HEAD` and `OPTIONS`). A token stops working when it is revoked (T-ACC-03) or when it expires. If an administrator disables your account, all your tokens that still work are revoked, and they stay revoked if the account is enabled again: create new ones (T-ACC-02). If a token is refused, see TS-24.

#### T-ACC-02 Create an API token

**Who can do this:** Everyone (no permission needed). Signed-in person only.
**Before you start:** Your edition includes API tokens (Standard or above). You have fewer than 25 active tokens.

1. Open the **Account menu**.
2. Select **API tokens**. The page **API tokens** opens.
3. In the page header, select **Create token**. The dialog **Create API token** opens.
4. In **Name**, say where it will be used, for example "GitLab pipeline".
5. In **Expires after**, choose **30 days**, **90 days** (default), **180 days** or **1 year (the maximum)**.
6. Optional: tick **Read-only**.
7. Select **Create token**. The dialog **Copy your token now** shows the token.
8. Select **Copy**.
9. Store the token in your pipeline's secret store.
10. Select **Done** (until you select **Copy**, this button reads **I have copied it**).

**Result:** The token is listed under **Your tokens** as **Active**, with its prefix, access (read-only or read + write), expiry and last use. RiftScope keeps only a hash: the token is never shown again. If you lose it, revoke it and create another.
**Sources:** `web/src/features/account/ApiTokensPage.tsx` (`CreateTokenDialog`), `api/app/routers/api_tokens.py` (`create_token`), `api/app/api_tokens.py`

#### T-ACC-03 Revoke an API token

**Who can do this:** Everyone (no permission needed). An Admin can also revoke other users' tokens under **Other users' tokens**.
**Before you start:** The token is **Active**.

1. Open the **Account menu**.
2. Select **API tokens**.
3. Under **Your tokens**, select **Revoke** on the token's row.
4. In the dialog, select **Revoke token**.

**Result:** "Token “<name>” revoked" appears with "It stopped working immediately." The token stays listed as **Revoked**.
**Sources:** `web/src/features/account/ApiTokensPage.tsx`, `api/app/routers/api_tokens.py` (`revoke_token`), `api/app/api_tokens.py` (`revoke_all`), `api/app/routers/users.py` (`update_user`)

### 11.3 Notifications

This version has no personal notification settings (OI-07). Notifications go to channels (webhook URLs or email recipient lists) that an Admin configures under **Notifications** (RS-AM §5). A channel can subscribe to these events:

- a scan finished (completed, failed, killed or cancelled);
- a scan plan is waiting for approval;
- a finding closed as fixed was observed again;
- a risk acceptance expires within 7 days;
- a risk acceptance expired and the finding is open again.

To receive them, ask your administrator to add your address to a channel. In the app, **Overview** › **Needs attention** shows what waits on you (T-GS-04).

**Sources:** `api/app/notify.py` (`EVENTS`), `api/app/routers/notifications.py`, `api/app/models.py` (`NotificationChannel`)

### 11.4 Choose a theme

#### T-ACC-04 Choose a light, dark or system theme

**Who can do this:** Everyone (no permission needed).
**Before you start:** You are signed in.

1. Open the **Account menu**.
2. Under **Theme**, choose **System** (follow your operating system), **Light** or **Dark**.

**Result:** The interface changes at once. The choice is kept in this browser. You can also cycle themes with the theme button at the right of the top bar, or use **Light theme**, **Dark theme** or **Match system theme** in the command menu.
**Sources:** `web/src/components/layout/AppShell.tsx`, `web/src/lib/theme.ts`, `web/src/components/layout/CommandPalette.tsx`

## 12. Troubleshooting and FAQ

### 12.1 How to read these entries

Each entry quotes the message exactly as RiftScope shows it. A part in angle brackets, such as `<status>`, stands for a value that changes. Most messages appear in a toast at the bottom right of the screen, above the status bar, or in a red box in the dialog you are using; refusals with reasons list each reason under the message. If pages do not load at all, see TS-25.

**Sources:** `web/src/lib/api.ts` (`errorMessage`, `errorReasons`), `web/src/lib/toast.ts`

### 12.2 Signing in and access

#### TS-01 Sign-in refused

**Symptom:** "Invalid email or password", or "Sign-in failed. Check your connection."
**Cause:** A wrong email or password. A locked account (after repeated wrong passwords) and a disabled account give the same answer on purpose. The second message means the browser could not reach RiftScope.
**Fix:** Check Caps Lock and retype. After repeated failures, wait for the lock to pass (15 minutes by default) or ask your administrator. For the second message, check your network.
**Sources:** `api/app/routers/auth.py` (`login`, `_INVALID`), `web/src/features/auth/LoginPage.tsx`

#### TS-02 No password field on the sign-in page

**Symptom:** Only **Continue with** … is shown, or "No sign-in method is enabled. Contact an administrator.", or "Password login is disabled".
**Cause:** Your installation allows only single sign-on, or no method is configured.
**Fix:** Use single sign-on (T-GS-02), or ask your administrator (RS-AM §5).
**Sources:** `web/src/features/auth/LoginPage.tsx`, `api/app/routers/auth.py`

#### TS-03 Single sign-on refused

**Symptom:** After the identity provider, the sign-in page shows one of: "Your SSO identity isn't provisioned in RiftScope. Ask an administrator to add you.", "Your identity provider hasn't verified your email address.", "This email is already linked to another SSO identity.", "Every tester seat of this RiftScope license is taken. Ask an administrator to free one or add seats.", "This account has been disabled.", "Single sign-on didn't complete. Try again." or "Single sign-on returned an invalid token."
**Cause:** No RiftScope account matches you (client viewers are never created automatically), your email is not verified at the provider, the account is linked to another identity, no seat is free, or the account is disabled.
**Fix:** Do what the message says; most need your administrator (RS-AM §5 and §6).
**Sources:** `web/src/features/auth/LoginPage.tsx` (`SSO_ERRORS`), `api/app/routers/oidc.py`

#### TS-04 "Missing permission"

**Symptom:** "Missing permission: <permission>", or "Not available to client viewers".
**Cause:** Your role does not include the permission the action needs (§2.3).
**Fix:** Ask someone whose role has it (Appendix C), or ask your administrator about your role.
**Sources:** `api/app/deps.py` (`require`), `api/app/entitlements.py` (`staff_only`)

#### TS-05 "Your session ended"

**Symptom:** "Your session ended" with "Sign in again to pick up where you left off.", or a request answers "Session is no longer valid" or "Not authenticated".
**Cause:** The session expired (8 hours by default), you signed out elsewhere, your password, role or organization changed, or the account was disabled.
**Fix:** Sign in again; you return to the page you were on.
**Sources:** `web/src/main.tsx` (`onRequestError`), `api/app/deps.py` (`get_current_user`)

### 12.3 Projects, targets and authorization

#### TS-06 Project cannot be created or changed

**Symptom:** "The window must end after it starts" (or "Must be after the window opens." in the form), "Organization not found", or "A closed project cannot be changed".
**Cause:** The window closes before it opens; the organization does not exist or is not one you may see; the project is closed.
**Fix:** Correct the window. Ask an Admin to add the organization. A closed project stays closed: open a new project.
**Sources:** `api/app/routers/projects.py`, `web/src/features/projects/ProjectsPage.tsx`

#### TS-07 Project or target cannot be deleted

**Symptom:** "A scan is running or queued in this project; wait for it or stop it", "An app analysis is still running in this project; wait for it to finish", "A scan is running or queued on this target; wait for it or stop it", or "Targets of a closed project are frozen".
**Cause:** Deleting would remove records the engine is still writing; targets of a closed project cannot change.
**Fix:** Stop the scan (T-SCN-08) or wait, then retry. Targets of a closed project are kept as the assessment record.
**Sources:** `api/app/routers/projects.py` (`delete_project`), `api/app/routers/targets.py` (`delete_target`)

#### TS-08 Ownership check failed

**Symptom:** "Verification failed" with one of: "No TXT record found at <name>", "<name> has TXT records but none contain the token", "Could not fetch <url>: <reason>", "<url> returned HTTP <status>" or "<url> did not contain the token". The status shows **Check failed**. Or "Target is already verified".
**Cause:** The record or file is not published yet, holds a different value, or the target cannot be reached under the project's address rules.
**Fix:** Compare with the values in the **Verification** panel, wait for DNS to propagate, make sure the file is served with HTTP 200, and run the check again. For private addresses use a letter (T-TGT-04).
**Sources:** `api/app/verification.py`, `api/app/routers/targets.py` (`_run_check`)

#### TS-09 Letter cannot be approved

**Symptom:** "A reviewer who neither uploaded the letter nor registered its targets must approve it", "No letter is awaiting review" or "No targets are awaiting review on this letter".
**Cause:** You uploaded the letter or registered one of its targets (four-eyes rule), or the letter was already decided.
**Fix:** Ask another Lead or Admin to approve it (T-TGT-06).
**Sources:** `api/app/routers/targets.py` (`_require_independent_reviewer`, `approve_letter`, `approve_shared_letter`)

#### TS-10 Targets cannot be added

**Symptom:** "Cannot add targets to a closed project", "Paste at least one target", "At most <n> targets per paste" (the limit is 256), "That base URL is already a target here", "Targets changed while adding; check again and retry", or "This install's <edition> edition allows <n> <limit>, and <m> are in use" (here the limit is active targets).
**Cause:** The project is closed, the paste is empty or too long, the target exists, someone added targets at the same moment, or the license's active-target limit is reached.
**Fix:** Correct the paste and retry. For the limit, close finished projects (their targets stop counting) or ask your administrator (RS-AM §7).
**Sources:** `api/app/routers/targets.py` (`create_target`, `bulk_create_targets`), `api/app/entitlements.py` (`assert_limit`)

#### TS-11 Document upload refused

**Symptom:** "Upload a PDF, PNG, JPEG or plain-text file", "The uploaded file is empty", "File exceeds 15 MB", "Choose at least one target for the letter" or "Already verified: <hosts>".
**Cause:** RoE documents and letters must be PDF, PNG, JPEG or plain text, not empty and at most 15 MB; a shared letter needs unverified targets.
**Fix:** Convert or compress the file; untick targets that are already verified.
**Sources:** `api/app/documents.py`, `api/app/routers/targets.py` (`upload_shared_letter`)

#### TS-12 Project cannot be activated

**Symptom:** "Upload the signed Rules of Engagement before activating", "Record who signed the RoE and the date before activating", "A closed project cannot be reactivated", or "An active project keeps who signed the RoE and the date; correct them, do not clear".
**Cause:** The RoE record is incomplete, or the project is closed.
**Fix:** Complete T-TGT-07, then activate (T-TGT-08).
**Sources:** `api/app/routers/projects.py` (`activate_project`, `update_project`)

### 12.4 Scanning

#### TS-13 Scan plan refused

**Symptom:** In **Plan a scan**: "The gate refused this scan" (from "Target is not actionable; scan refused") with reasons such as "Target ownership is not verified"; or "Scanning is halted by the kill switch"; or "This plan has nothing to run: every selected check is switched off in Scan configuration (or none was selected)"; or "Destructive testing is not authorized for this project; grant it on the project (after the RoE authorizes destructive testing) before requesting it".
**Cause:** The target is not actionable (§4.1), the kill switch is engaged, every selected check is switched off, or the project has no destructive grant. A gate refusal is recorded as a **Blocked by gate** scan.
**Fix:** Fix each listed reason (T-TGT-07 to T-TGT-10), resume scanning if appropriate (T-SCN-09), select at least one check, or ask a Lead for the grant (T-SCN-13).
**Sources:** `api/app/routers/scans.py` (`plan_scan`), `api/app/gate.py`, `web/src/features/scans/RunScanDialog.tsx` (`PlanRefusal`)

#### TS-14 Scan plan cannot be approved

**Symptom:** "The approval policy requires a second person: a plan cannot be approved by the user who requested it", "Target is no longer actionable", "This plan no longer says what would run", "This scan is not awaiting approval", "Destructive testing is no longer authorized for this project", or "This action needs a signed-in person: API tokens cannot approve or grant".
**Cause:** You requested the plan under a second-person policy; the gate closed since planning; what the plan is built from changed; someone already decided; the destructive grant was revoked; or an API token tried to approve.
**Fix:** Ask another reviewer; fix the gate reasons; build the plan again (T-SCN-03); approve in the web app as yourself.
**Sources:** `api/app/routers/scans.py` (`approve_scan`), `api/app/deps.py` (`require_human`)

#### TS-15 Spec not accepted for the function catalog

**Symptom:** "No API functions were found. Expecting endpoints like 'GET /path', an OpenAPI document, or a Postman collection.", "Could not parse this spec: <reason>", "The uploaded spec is empty" or "Spec exceeds 15 MB".
**Cause:** The file holds no recognisable API functions, cannot be parsed, is empty or too large.
**Fix:** Upload an OpenAPI or Postman file, or paste lines like `GET /path`.
**Sources:** `api/app/routers/specs.py`

#### TS-16 Destructive testing cannot be authorized

**Symptom:** The **Destructive testing** panel says "Complete the signed Rules of Engagement first." or "Only a manager can authorize destructive testing.", the switch is disabled with an edition marker, or the request answers "Complete the signed Rules of Engagement before authorizing destructive testing" or "A closed project cannot authorize destructive testing".
**Cause:** The RoE document, signer or date is missing; your role lacks `projects:manage`; your edition lacks destructive testing; or the project is closed.
**Fix:** Complete T-TGT-07; ask a Lead; ask your administrator about the edition.
**Sources:** `web/src/features/projects/ProjectDetailPage.tsx` (`DestructiveAuthPanel`), `api/app/routers/projects.py` (`authorize_destructive`)

### 12.5 Findings, apps, AI and reports

#### TS-17 Finding change refused

**Symptom:** "Cannot move a finding from <status> to <status>", "Assign a user before moving to Assigned", "Unknown or inactive assignee", "Risk acceptance must expire in the future" or "Cannot accept risk from <status>".
**Cause:** That step is not allowed from the current status (Appendix B), no assignee is set, or the date is not in the future.
**Fix:** Use the buttons the **Lifecycle** card offers; set an assignee first; choose a later date.
**Sources:** `api/app/routers/findings.py` (`update_finding`, `risk_accept`), `api/app/triage.py`

#### TS-18 Retest refused

**Symptom:** "This finding has no automated check to retest (manual or engine finding)", "Only an open finding can be retested", "Target is not actionable; retest refused", "A scan is running on this target; retest when it has finished" or "Scanning is halted by the kill switch".
**Cause:** The finding has no built-in check behind it, it is already resolved, the target fails the gate, the target is busy, or scanning is halted.
**Fix:** Verify by hand (**Send to manual retest**, T-FND-04), wait for the scan to finish, or fix the gate reasons.
**Sources:** `api/app/routers/findings.py` (`retest_finding_endpoint`), `api/app/scanning/retest.py` (`busy_reason`)

#### TS-19 Password change refused

**Symptom:** "Current password is incorrect", "Too many wrong attempts. Try again later.", "Use at least <n> characters." (the minimum is 12) or "The two new passwords are not the same."
**Cause:** A wrong current password (it counts towards the same lock as wrong sign-ins), a locked account, or an invalid new password.
**Fix:** Retype carefully; after a lock, wait and retry.
**Sources:** `api/app/routers/auth.py` (`change_password`), `web/src/features/account/ChangePasswordDialog.tsx`

#### TS-20 APK upload or analysis refused

**Symptom:** "Other APKs are being analysed right now. Try again in a minute.", "This APK is <package>, not <host>. Add it to the project as its own mobile app.", "<package> is not a target of this project yet, and adding a target needs <permission>. Ask a lead to add the app first.", "Cannot analyse a build in a closed project", "This APK's package name is not a valid Android application id" or "This file could not be analysed (<error>)".
**Cause:** The analysis capacity is busy, the file is another app, the app is not yet a target and your role cannot add one, the project is closed, or the file is not a valid APK.
**Fix:** Retry in a minute; upload the APK on the right app's page or ask a Lead to add the app (T-APK-01); check the file.
**Sources:** `api/app/routers/apk.py`

#### TS-21 AI proposal cannot be approved or generated

**Symptom:** "Approving this proposal requires <permission>", a refusal naming the reason (for example "this finding's severity was confirmed by a person and a proposal does not replace it; reject this proposal, or change the rating with Confirm severity"), or the console shows "AI is misconfigured: <error>".
**Cause:** Your role lacks the permission of the change; the subject changed after the proposal was made; or the AI layer is not set up correctly.
**Fix:** Ask a Lead or Admin; reject the outdated proposal and ask for a new one; tell your administrator (RS-AM §5).
**Sources:** `api/app/routers/ai.py` (`approve_proposal`), `api/app/ai/agents/triage.py`, `web/src/features/ai/AiConsolePage.tsx`

#### TS-22 Report cannot be generated

**Symptom:** "PDF rendering unavailable: <reason>", "The base report does not cover every selected target", or "Pick at least one target." in the dialog.
**Cause:** The PDF renderer is not available on the server; the delta's base report covers fewer targets; no target is ticked.
**Fix:** Choose another format and tell your administrator; choose a base report that covers the targets; tick a target.
**Sources:** `api/app/routers/reports.py` (`create_report`), `web/src/features/reports/GenerateReportDialog.tsx`

### 12.6 License, tokens and the server

#### TS-23 Feature or limit refused by the license

**Symptom:** A control is disabled with an edition marker, or a request answers "<feature> needs <where>; this install runs <edition>" (where `<where>` is "the <edition> edition or above", or for mobile app analysis "Enterprise, or the Mobile add-on for Standard and Professional"), "<feature> is not included in this license" or "This install's <edition> edition allows <n> <limit>, and <m> are in use".
**Cause:** Your installation's edition or license does not include the feature, or a limit is used up. Safety controls and existing data are never affected.
**Fix:** Ask your administrator (RS-AM §7).
**Sources:** `api/app/entitlements.py` (`_feature_message`, `assert_limit`), `web/src/features/licensing/EditionBadge.tsx`

#### TS-24 API token refused

**Symptom:** "Invalid, expired or revoked API token", "This API token is read-only: it can only make GET requests", "You already have <n> active tokens; revoke one first" (the limit is 25), or "This action needs a signed-in person: API tokens cannot approve or grant".
**Cause:** The token is wrong, expired or revoked (an administrator who disables your account revokes your tokens, and they stay revoked when the account is enabled again); a read-only token tried to change something; you reached the token limit; or the action is an approval or grant.
**Fix:** Create a new token (T-ACC-02), use a read + write token, revoke unused tokens (T-ACC-03), or do the approval in the web app.
**Sources:** `api/app/api_tokens.py` (`authenticate`, `revoke_all`), `api/app/routers/api_tokens.py` (`create_token`), `api/app/deps.py` (`require_human`)

#### TS-25 The server is busy, or a page will not load

**Symptom:** "The server is busy. Try again in a moment.", or a page shows "This page couldn't be loaded".
**Cause:** The server is admitting requests a few at a time under heavy load, or RiftScope was updated since you opened the tab.
**Fix:** Wait a moment and retry; reload the page. If it persists, tell your administrator.
**Sources:** `api/app/admission.py` (`BUSY`), `web/src/components/layout/RouteErrorBoundary.tsx`

### 12.7 Why can't I…

- *…start a scan on a target I just added?* The gate needs verified ownership, a ready target, an active project with a signed RoE, and an open window (§4.1). The target's **Gate** panel lists what is missing.
- *…see a Run scan button?* It appears only on an actionable target and only for roles with `scans:run`.
- *…approve my own scan plan?* Your installation's approval policy requires a second person (§5.2). Under the default policy (**Anyone**) you can.
- *…approve the letter I uploaded?* Four-eyes rule: a reviewer who neither uploaded the letter nor registered its targets must approve it (T-TGT-06).
- *…scan an internal IP address?* Private, loopback, link-local, reserved and cloud metadata addresses are refused unless the project records that the RoE authorizes them. The web app has no control for this (OI-02); ask your administrator.
- *…turn on destructive checks?* They need the project's grant (T-SCN-13), a per-scan opt-in (T-SCN-14) and an edition that includes them. In this build they send nothing (§5.9).
- *…see the AI's suggestion take effect?* Proposals change nothing until a Lead or Admin approves them (T-AI-04).
- *…edit a project's window or name?* The web app does not offer it in this version (OI-03).
- *…retest this finding?* Only findings from the built-in checks can be retested automatically; others are verified by hand (T-FND-04).
- *…see targets or scans as a client viewer?* Client viewers see findings, reports and documents of their own organization only (chapter 10).
- *…get "no findings" from a scan of a silent target?* A scan that got no answer ends as **Failed**, never as a clean result (§5.2).
- *…keep a finding closed?* A later scan that sees it again reopens it, and an expired risk acceptance returns it to **Open** (T-FND-07).

**Sources:** `api/app/gate.py`, `api/app/scanning/settings.py`, `api/app/routers/targets.py`, `api/app/scanning/policy.py`, `api/app/scanning/destructive.py`, `api/app/routers/findings.py`, `docs/scan-flow.md`

## Appendix A. Keyboard shortcuts

Single-key shortcuts are ignored while you type in a field and while a dialog is open. On a Mac, `⌘` replaces `Ctrl`. Press `?` in RiftScope for the same list, limited to the pages your role can open.

| Keys | Action | Where it works |
|---|---|---|
| `Ctrl` `K` / `⌘` `K` | Open or close the command menu | Everywhere, also while typing |
| `?` | Show the keyboard shortcuts sheet | Any page |
| `[` | Collapse or expand the sidebar | Any page (wide screens) |
| `/` | Put the cursor in the list's search field | **Projects**, **Targets**, **Findings**, **Scans**, **Users**, **Audit log** |
| `Esc` | Clear the search field | In a list's search field |
| `g` then `o` | **Overview** | Any page; press the letter within about one second |
| `g` then `p` / `t` / `f` / `s` | **Projects** / **Targets** / **Findings** / **Scans** | Same |
| `g` then `x` | **False-positive rules** | Same |
| `g` then `c` / `a` / `u` | **Organizations** / **Audit log** / **Users** | Same |
| `g` then `n` / `i` | **Scan configuration** / **AI Console** | Same |
| `g` then `l` / `m` | **Licensing & Offline** / **Notifications** | Same |
| `g` then `d` | **Design system** | Same |
| `↑` / `↓` | Move through results | Command menu |
| `Home` / `End` | First / last result | Command menu |
| `Enter` | Open the highlighted result | Command menu |
| `Esc` | Close the command menu | Command menu |

A `g` shortcut to a page your role cannot open does nothing.

**Sources:** `web/src/lib/useHotkeys.ts`, `web/src/lib/useSearchHotkey.ts`, `web/src/components/ui/SearchInput.tsx`, `web/src/features/audit/AuditPage.tsx`, `web/src/components/layout/CommandPalette.tsx`, `web/src/components/layout/ShortcutsDialog.tsx`, `web/src/lib/nav.ts`, `web/src/components/layout/AppShell.tsx`

## Appendix B. Severity and status reference

Values are as stored (from `api/app/enums.py` unless noted); labels are as shown on screen.

### B.1 Severity and priority

| Severity | CVSS 4.0 score | Meaning |
|---|---|---|
| `critical` (Critical) | 9.0–10.0 | Direct compromise of systems or data with little effort |
| `high` (High) | 7.0–8.9 | Exploitable weakness with significant impact |
| `medium` (Medium) | 4.0–6.9 | Weakness that needs conditions or chaining to exploit |
| `low` (Low) | 0.1–3.9 | Hardening gap with limited impact on its own |
| `info` (Info) | 0 | No direct risk; an observation recorded for context |

| Priority | Meaning | Proposed when |
|---|---|---|
| `p1` (P1) | Urgent — fix now | Critical; or High with high confidence or confidential/restricted data |
| `p2` (P2) | High — fix this cycle | Other High; Medium touching restricted data |
| `p3` (P3) | Medium — scheduled | Other Medium; Low touching confidential/restricted data |
| `p4` (P4) | Low — backlog | Other Low, and Info |

Confidence is `low`, `medium` or `high`. Data sensitivity of an API function is `public`, `internal`, `confidential` (personal or user data) or `restricted` (credentials, payment, secrets); it drives review priority, not severity.

**Sources:** `api/app/enums.py` (`Severity`, `Priority`, `Confidence`, `DataSensitivity`), `api/app/reporting/i18n.py` (`def.critical` to `def.info`), `api/app/triage.py` (`propose_priority`), `web/src/lib/labels.ts` (`PRIORITY`, `DATA_SENSITIVITY`)

### B.2 Scan status

| Value | Label | Meaning |
|---|---|---|
| `awaiting_approval` | Awaiting approval | Planned; waits for a person to approve or reject |
| `approved` | Approved | Approved; about to start |
| `queued` | Queued | Approved; waiting for a free slot or for the target to be free (OI-06) |
| `running` | Running | Sending requests now |
| `completed` | Completed | The plan ran; may be partial (the detail says what is missing) |
| `failed` | Failed | No answer from the target, a failed login, an error, or the executor was interrupted |
| `cancelled` | Cancelled | Stopped by a person, or authorization was withdrawn or the window closed |
| `killed` | Killed | Halted by the kill switch |
| `rejected` | Rejected | The plan was refused at approval; it never ran |
| `blocked` | Blocked by gate | Refused when it was planned, approved or about to start: the gate said no, the plan no longer said what would run, or (at start) the approval had expired or the license or destructive grant no longer allowed it |
| `awaiting_triage` | Awaiting triage | Legacy value; no longer entered |

Profiles: `quick`, `full`, `focus`. Intensities: `passive`, `active`, `thorough`; the legacy `safe` is treated as Active.

**Sources:** `api/app/enums.py` (`ScanStatus`, `ScanProfile`, `ScanIntensity`), `web/src/lib/labels.ts` (`SCAN_STATUS`), `docs/scan-flow.md` (sections 1 and 6), `api/app/scanning/dispatch.py` (`WAITING`, `_start_refusal`, `_approval_too_old`), `api/app/routers/scans.py` (`approve_scan`)

### B.3 Finding status

| Value | Label | Meaning | Allowed next steps |
|---|---|---|---|
| `open` | Open | New, not yet triaged | Confirmed, False positive, Risk accepted |
| `confirmed` | Confirmed | A person confirmed it is real | Assigned, Open, False positive, Risk accepted |
| `assigned` | Assigned | Someone is responsible | In progress, Confirmed, Risk accepted, False positive |
| `in_progress` | In progress | Being fixed | Fix claimed, Assigned, Risk accepted |
| `fix_claimed` | Fix claimed | The fixer says it is fixed | Retesting, In progress |
| `retest` | Retesting | Being retested, automatically or by hand | Closed, Reopened, In progress |
| `closed` | Closed | Verified fixed | Reopened |
| `reopened` | Reopened | Seen again after being closed, or the retest reproduced it | Assigned, In progress, Risk accepted, False positive |
| `risk_accepted` | Risk accepted | Accepted until a date, with the approver recorded | Open, Reopened |
| `false_positive` | False positive | Not a real issue | Open |
| `remediated` | Remediated | Legacy value, treated like Closed | Reopened |

"Needs work" in filters means Open, Confirmed, Assigned, In progress, Fix claimed, Retesting and Reopened. How a finding stands with the latest run (`LatestRun`): `reported`; `no_longer_observed` (marked **earlier scan** or **earlier build**); `not_checked` (marked **not re-checked**).

**Sources:** `api/app/enums.py` (`FindingStatus`, `LatestRun`), `api/app/triage.py` (`ALLOWED_TRANSITIONS`), `web/src/lib/labels.ts` (`FINDING_STATUS`, `UNRESOLVED_STATUSES`), `web/src/features/findings/FindingsTable.tsx`

### B.4 Projects, targets and verification

| Kind | Value | Label | Meaning |
|---|---|---|---|
| Project | `draft` | Draft | Being prepared; nothing can be scanned |
| Project | `active` | Active | Activated with a complete RoE; scanning possible inside the window |
| Project | `closed` | Closed | Assessment over; read-only |
| Target | `draft` | Draft | Not marked ready (new, or verification revoked) |
| Target | `ready` | Ready | Verified and marked ready |
| Target | `retired` | Retired | Defined, but nothing sets it in this version (OI-05) |
| Verification | `unverified` | Unverified | No proof yet |
| Verification | `pending` | Check failed | The last DNS or well-known check failed |
| Verification | `pending_review` | Awaiting review | A signed letter waits for a second reviewer |
| Verification | `verified` | Verified | Ownership proven |
| Verification | `revoked` | Revoked | Verification withdrawn; prove ownership again |

Verification methods: `dns_txt` (DNS TXT), `well_known` (Well-known file), `signed_letter` (Signed letter). Target types: `web_app` (Web app), `api` (API), `host` (Host), `mobile_app` (Mobile app).

**Sources:** `api/app/enums.py` (`ProjectStatus`, `TargetStatus`, `VerificationStatus`, `VerificationMethod`, `TargetType`), `web/src/lib/labels.ts`, `api/app/routers/targets.py`

### B.5 Reports and other statuses

| Item | Values (label) | Meaning |
|---|---|---|
| Report | none stored | A report never changes after it is generated. Its kind (`executive`, `technical`, `tracker`, `delta`, `closure`), format and language are in §9.1 |
| Report freshness | **Up to date**, **Outdated** | Computed: whether findings, or their status, severity or priority, changed since generation |
| AI proposal | `pending` (Pending), `applied` (Applied), `approved` (Approved), `rejected` (Rejected) | Awaiting a decision; approved and written; approved, advisory with nothing to apply; declined |
| Function catalog entry | `pending` (Pending), `approved` (Approved), `excluded` (Excluded) | Only approved functions scope a Focus scan |
| Schedule | **approved**, **awaiting approval**, **paused**, **disabled** | Standing approval held or not; paused by a person; disabled by itself (for example when the window closed). Last result: started, skipped or disabled |
| API token | **Active**, **Expired**, **Revoked** | Usable; past its expiry; revoked |
| App deep analysis stage | **waiting**, **done**, **failed**, **not run**, **not set up** | State of MobSF, Decompile and AI code review for a build |

**Sources:** `api/app/models.py` (`Report`, `ScanSchedule`, `ApkAnalysis`), `api/app/ai/types.py` (`ProposalStatus`), `api/app/enums.py` (`ReportKind`, `CatalogFunctionStatus`), `web/src/features/reports/ReportsPanel.tsx`, `web/src/features/targets/SchedulesPanel.tsx`, `web/src/features/account/ApiTokensPage.tsx`, `web/src/features/apk/ApkDeepAnalysis.tsx`

## Appendix C. Role and task matrix

"Yes" means the role holds every permission the task's server routes check; "—" means the server refuses the role. The table is generated from the **Who can do this** lines of this manual and checked against `api/app/rbac.py` (AC-UM-01). In "Also needs": P = a signed-in person (an API token is refused); Std, Pro, Mob = the task needs a feature of the Standard, Professional or Mobile entitlement (§1.4). The full permission matrix is in RS-AM §6.

| Task | Admin | Lead | Tester | Developer | Client viewer | Permission | Also needs |
|---|---|---|---|---|---|---|---|
| T-GS-01 Sign in with your work email and password | Yes | Yes | Yes | Yes | Yes | none |  |
| T-GS-02 Sign in with single sign-on | Yes | Yes | Yes | Yes | Yes | none | SSO configured |
| T-GS-03 Sign out | Yes | Yes | Yes | Yes | Yes | none |  |
| T-GS-04 See what needs your attention | Yes | Yes | Yes | Yes | Yes | none |  |
| T-GS-05 Jump to a page or record with the command menu | Yes | Yes | Yes | Yes | Yes | none |  |
| T-GS-06 Move around with the keyboard | Yes | Yes | Yes | Yes | Yes | none |  |
| T-GS-07 Share or bookmark a filtered list | Yes | Yes | Yes | Yes | Yes | none |  |
| T-PRJ-01 Open a new project | Yes | Yes | — | — | — | `projects:manage` |  |
| T-PRJ-02 Find a project and check its window | Yes | Yes | Yes | Yes | Yes | `projects:read` |  |
| T-PRJ-03 Close a project at the end of the assessment | Yes | Yes | — | — | — | `projects:manage` |  |
| T-PRJ-04 Delete a project | Yes | — | — | — | — | `projects:delete` | P |
| T-TGT-01 Add targets to a project | Yes | Yes | — | — | — | `targets:manage` |  |
| T-TGT-02 Prove ownership with a DNS TXT record | Yes | Yes | — | — | — | `targets:verify` |  |
| T-TGT-03 Prove ownership with a file on the target | Yes | Yes | — | — | — | `targets:verify` |  |
| T-TGT-04 Prove ownership with a signed letter | Yes | Yes | — | — | — | `targets:verify` |  |
| T-TGT-05 Cover several targets with one signed letter | Yes | Yes | — | — | — | `targets:verify` |  |
| T-TGT-06 Approve a signed letter as the second reviewer | Yes | Yes | — | — | — | `targets:verify` | P; not the uploader or a target's registrar |
| T-TGT-07 Upload the signed RoE and record who signed it | Yes | Yes | — | — | — | `projects:manage` |  |
| T-TGT-08 Activate the project | Yes | Yes | — | — | — | `projects:manage` |  |
| T-TGT-09 Mark a verified target ready | Yes | Yes | — | — | — | `targets:manage` |  |
| T-TGT-10 Check whether a target can be scanned | Yes | Yes | Yes | Yes | — | `targets:read` |  |
| T-TGT-11 Revoke a target's verification | Yes | Yes | — | — | — | `targets:verify` |  |
| T-TGT-12 Delete a target | Yes | Yes | — | — | — | `targets:manage` |  |
| T-SCN-01 Give the scanner a login for a protected target | Yes | Yes | — | — | — | `targets:manage` | Std; **Test login** also `scans:run` |
| T-SCN-02 Set limits for scanning one target | Yes | Yes | — | — | — | `targets:manage` |  |
| T-SCN-03 Plan a scan of a target | Yes | Yes | Yes | — | — | `scans:run` | Nuclei, ZAP: Std; Focus: Pro |
| T-SCN-04 Start a plan from a preset | Yes | Yes | Yes | — | — | `scans:run` |  |
| T-SCN-05 Approve or reject a scan plan | Yes | Yes | Yes | — | — | `scans:run` | P; approval policy |
| T-SCN-06 Build and approve a function catalog | Yes | Yes | Yes | — | — | `scans:run` | Pro; approving: P |
| T-SCN-07 Follow a scan and read its result | Yes | Yes | Yes | Yes | — | `targets:read` | monitor strip: `scans:run` |
| T-SCN-08 Stop one scan | Yes | Yes | Yes | — | — | `scans:run` |  |
| T-SCN-09 Halt all scanning with the kill switch, and resume | Yes | Yes | Yes | — | — | `scans:run` | resume: P |
| T-SCN-10 Compare two scans of a target | Yes | Yes | Yes | Yes | — | `targets:read` |  |
| T-SCN-11 Create a schedule | Yes | Yes | Yes | — | — | `scans:run` | Std |
| T-SCN-12 Approve, run, pause or delete a schedule | Yes | Yes | Yes | — | — | `scans:run` | Std; approve, run now: P; approval policy |
| T-SCN-13 Authorize destructive testing on a project | Yes | Yes | — | — | — | `projects:manage` | Std; P |
| T-SCN-14 Include destructive checks in a scan | Yes | Yes | Yes | — | — | `scans:run` | Std; project grant (T-SCN-13) |
| T-SCN-15 Read the scan configuration | Yes | Yes | Yes | — | — | `scans:run` |  |
| T-FND-01 Find, filter and export findings | Yes | Yes | Yes | Yes | Yes | `findings:read` |  |
| T-FND-02 Confirm or correct a finding's severity | Yes | Yes | — | Yes | — | `findings:triage` |  |
| T-FND-03 Set a finding's priority and assignee | Yes | Yes | — | Yes | — | `findings:triage` |  |
| T-FND-04 Move a finding through remediation | Yes | Yes | — | Yes | — | `findings:triage` |  |
| T-FND-05 Reject a false positive, and remember it | Yes | Yes | — | Yes | — | `findings:triage` |  |
| T-FND-06 Review and change false-positive rules | Yes | Yes | — | Yes | — | `findings:triage` |  |
| T-FND-07 Accept a risk until a date | Yes | Yes | — | Yes | — | `findings:triage` | P |
| T-FND-08 Retest a fix | Yes | Yes | Yes | — | — | `scans:run` |  |
| T-FND-09 Record a manual finding | Yes | Yes | Yes | — | — | `findings:write` |  |
| T-FND-10 Connect a project to Jira or GitHub Issues | Yes | Yes | — | — | — | `projects:manage` | Pro |
| T-FND-11 File a finding as an issue and follow its state | Yes | Yes | — | Yes | — | `findings:triage` | Pro |
| T-FND-12 Read and share the remediation for a finding | Yes | Yes | Yes | Yes | Yes | `findings:read` | saving the stack: `targets:manage` |
| T-APK-01 Add a mobile app to a project | Yes | Yes | — | — | — | `targets:manage`, `scans:run` | Mob |
| T-APK-02 Analyse a new build of an app | Yes | Yes | Yes | — | — | `scans:run` | Mob |
| T-APK-03 Read an app analysis | Yes | Yes | Yes | Yes | — | `targets:read` |  |
| T-APK-04 Request an AI review of a build's code | Yes | Yes | Yes | Yes | — | `ai:propose` |  |
| T-APK-05 Send the paths an app names to a target's catalog | Yes | Yes | Yes | — | — | `scans:run` | Pro |
| T-AI-01 Ask an agent for a proposal | Yes | Yes | Yes | Yes | — | `ai:propose` |  |
| T-AI-02 Ask for proposals for a whole project | Yes | Yes | Yes | Yes | — | `ai:propose` |  |
| T-AI-03 Propose a compliance mapping from a finding | Yes | Yes | Yes | Yes | — | `ai:propose` |  |
| T-AI-04 Approve a proposal | Yes | Yes | — | — | — | `ai:approve` | P; and the permission of the change |
| T-AI-05 Reject a proposal | Yes | Yes | — | — | — | `ai:approve` | P |
| T-AI-06 Promote approved remediation guidance to the library | Yes | — | — | — | — | `system:manage` | P |
| T-AI-07 Export the AI oversight record | Yes | Yes | — | — | — | `ai:propose`, `audit:read` |  |
| T-RPT-01 Generate a report | Yes | Yes | Yes | — | — | `reports:generate` |  |
| T-RPT-02 Generate a delta report against an earlier one | Yes | Yes | Yes | — | — | `reports:generate` |  |
| T-RPT-03 Download a report | Yes | Yes | Yes | Yes | Yes | `reports:read` |  |
| T-RPT-04 Regenerate an outdated report | Yes | Yes | Yes | — | — | `reports:generate` |  |
| T-RPT-05 Download the RoE or an authorization letter | Yes | Yes | Yes | Yes | Yes | `projects:read` |  |
| T-CV-01 Review your organization's projects and reports | Yes | Yes | Yes | Yes | Yes | `projects:read`, `reports:read` |  |
| T-CV-02 Review findings and how they are being fixed | Yes | Yes | Yes | Yes | Yes | `findings:read` |  |
| T-ACC-01 Change your password | Yes | Yes | Yes | Yes | Yes | none | P; account with a password |
| T-ACC-02 Create an API token | Yes | Yes | Yes | Yes | Yes | none | Std; P |
| T-ACC-03 Revoke an API token | Yes | Yes | Yes | Yes | Yes | none | Admin: also other users' tokens |
| T-ACC-04 Choose a light, dark or system theme | Yes | Yes | Yes | Yes | Yes | none |  |

**Sources:** `api/app/rbac.py` (`ROLE_PERMISSIONS`), `api/app/deps.py` (`require`, `require_human`), `api/app/entitlements.py` (`require_feature`, `plan_features`), `api/app/routers/` (route dependencies)

## Appendix D. Glossary

| Term | Meaning |
|---|---|
| Actionable | A target that passes the authorization gate: verified, ready, in an active project with a signed RoE, inside the window |
| API token | A personal key (`rs_…`) that lets a script act as you; it can never approve or grant |
| Approval policy | Who may approve a scan plan: **Anyone**, **Second person for destructive** or **Always a second person** (set by an Admin) |
| Authorization gate | The check every action that sends traffic must pass (§4.1) |
| Authorization window | The agreed period in which a project's targets may be tested |
| Client viewer | A read-only role pinned to one client organization |
| Coverage | Per check, what a scan sent and found, and whether the check finished |
| CVSS 4.0 | The scoring system for a finding's severity; the engine proposes a vector, a person confirms it |
| Destructive testing | State-changing tests; need the project's grant and a per-scan opt-in (§5.9) |
| Edition | The licensed feature set: Community, Standard, Professional or Enterprise |
| Egress proxy | The component that confines the external engines' scan traffic to the target's scope; the built-in checks' scan client applies the same rules (§5.2) |
| Finding | One weakness on one target, with severity, priority and status |
| Focus scan | A scan scoped to the approved functions of a target's function catalog |
| Four-eyes rule | An action that a second, independent person must approve |
| Function catalog | A target's API functions parsed from a specification; approved ones scope a Focus scan |
| Kill switch | The control that halts all scanning at once |
| Organization | A client you assess for; every project belongs to one |
| Ownership verification | Proof by DNS TXT, a well-known file or a signed letter that the owner authorized testing |
| Plan | What a scan will do (checks, rate, estimate), made before anything is sent and approved by a person |
| Preset | A saved scan recipe an Admin defines, to fill in a plan |
| Project | One scoped assessment for one organization, under a signed RoE |
| Proposal | A suggestion from an AI agent; it changes nothing until a person approves it |
| Retest | Re-running only the check behind a finding to verify a fix |
| Rules of Engagement (RoE) | The signed agreement with the client on scope, window and criticality |
| Scope | What a scan may reach: the target's host, its port and ports 80 and 443 |
| Standing approval | A person's approval recorded on a schedule, under which each of its runs starts |
| Suppression rule | A false-positive rule that marks matching findings as false positives |
| Target | One asset in scope: web app, API, host or mobile app |

**Sources:** `README.md`, `api/app/enums.py`, `api/app/gate.py`, `api/app/suppressions.py`, `web/src/lib/labels.ts`

## Appendix E. Open items

| ID | Type | Description | Sources | Suggested action |
|---|---|---|---|---|
| OI-01 | Discrepancy | README (Design language) says search, sort and filters on Projects, Targets, Findings and Scans live in the URL. The code keeps search and filters (and the open finding and page size) in the URL, but sort order only in page state. | `README.md`, `web/src/lib/useSort.ts`, `web/src/features/findings/FindingsPage.tsx` | Correct the README, or move sort into the URL |
| OI-02 | Gap | A project's authorization of private, loopback, link-local and reserved addresses and of cloud metadata addresses (`allow_private_ips`, `allow_metadata_ip`) can only be set through the API (`PATCH /api/projects/{id}`). The web app warns that such targets are blocked but offers no control. | `api/app/routers/projects.py` (`update_project`), `api/app/routers/targets.py` (`_address_warning`), `web/src/features/targets/AddTargetsDialog.tsx` | Add a control for Leads, or document the API procedure in RS-AM |
| OI-03 | Gap | A project's name, description, PIC, criticality and window, and a target's label and type, cannot be edited in the web app after creation; the API accepts these changes. | `api/app/routers/projects.py` (`update_project`), `api/app/routers/targets.py` (`update_target`), `web/src/features/projects/ProjectDetailPage.tsx` | Add edit dialogs, or confirm the restriction is intended |
| OI-04 | Gap | The four destructive test classes are stubs in this build: a destructive scan sends nothing for them, although the UI offers the opt-in. The plan notes say so. | `api/app/scanning/destructive.py`, `api/app/scanning/planner.py`, `web/src/features/scans/RunScanDialog.tsx` | Implement per deployment as the RoE allows, or label the toggle in the UI |
| OI-05 | Discrepancy | Target status `retired` is defined and labelled "Retired", but no route or screen sets it. | `api/app/enums.py` (`TargetStatus`), `web/src/lib/labels.ts` (`TARGET_STATUS`) | Implement retiring a target, or remove the value |
| OI-06 | Discrepancy | `ScanStatus.QUEUED` is commented "retained for back-compat", but the dispatcher uses it as the live queue state. | `api/app/enums.py`, `api/app/scanning/dispatch.py` (`WAITING`) | Correct the comment |
| OI-07 | Gap | There are no personal notification settings: notifications go only to channels an Admin configures. | `api/app/notify.py`, `api/app/routers/notifications.py` | Product decision on per-user notifications |
| OI-08 | Question | The Developer role holds `findings:triage`, so Developers can accept risk on findings and create organization-wide false-positive rules. Confirm this matches the intended separation of duties. | `api/app/rbac.py`, `api/app/routers/findings.py` (`risk_accept`), `api/app/routers/suppressions.py` | Owner decision |
| OI-09 | Discrepancy | README says `/` focuses the search on any list; the search box of a target page's **Findings** panel is not reached by `/` (it does not use the shared search field). | `README.md`, `web/src/features/findings/FindingsPanel.tsx`, `web/src/components/ui/SearchInput.tsx` | Use `SearchInput` there, or narrow the README |
| OI-10 | Gap | Once a letter is approved, the web app no longer links to it; it can be fetched only by its document ID through the API. | `web/src/features/targets/TargetVerificationPanel.tsx`, `api/app/routers/documents.py` | Add a link to the verified target's letter |
| OI-11 | Gap | The Spec agent (proposals for a spec document's pending catalog functions) can be asked only through the API (`POST /api/ai/proposals` with agent `spec`). The web app's **Propose with AI** dialog lists only the agents for findings, targets and projects, and no other screen requests a Spec proposal. | `web/src/features/ai/AiConsolePage.tsx` (`NewProposalButton`), `api/app/ai/agents/spec.py`, `api/app/routers/ai.py` (`create_proposal`) | Add a control (for example in the function catalog dialog), or state that the Spec agent is for API use |


**Sources:** `README.md` (Design language), `api/app/routers/projects.py`, `api/app/routers/targets.py`, `api/app/scanning/destructive.py`, `api/app/enums.py`, `api/app/notify.py`, `api/app/rbac.py`, `web/src/features/findings/FindingsPanel.tsx`, `web/src/features/targets/TargetVerificationPanel.tsx`, `web/src/features/ai/AiConsolePage.tsx`, `api/app/ai/agents/spec.py`

## Appendix F. Verification record

### F.1 Desk verification performed

| Date | Method | Scope | Result |
|---|---|---|---|
| 2026-11-15 | Desk check of every statement against source at commit `814d332`: web UI components and route guards, API routers and their permission and license dependencies, `rbac.py`, `enums.py`, `gate.py`, `docs/scan-flow.md` | Whole document | Done; exceptions listed in Appendix E |
| 2026-11-15 | Script (Python `ast`): parse `ROLE_PERMISSIONS` from `api/app/rbac.py`; for each task, the roles holding every permission named in its **Who can do this** line must equal the roles it names; Appendix C generated from the same data | 73 tasks | 73 match, 0 mismatches |
| 2026-11-15 | Script: extract every `**…**` span except the manual's own field names (such as "Result:"); search each as a substring of `web/src/**/*.ts` and `*.tsx` (tests excluded, HTML entities decoded); second pass with code comments removed and the label bounded by quotes, tags or spaces | 1,286 bold spans: 473 are the manual's own field names, the other 813 are 464 distinct UI labels | First run: 5 not found and 1 found only inside other text; none of the six was a UI label (references to field names, layout region names, an emphasised word), so they were reformatted. Final: 464 of 464 found |
| 2026-11-15 | Script: collect API string constants and f-string literal parts with Python `ast` (so implicitly joined strings count as one) plus `web/src` text; check every double-quoted string in chapters 1 to 12; a quote with `<placeholders>` passes when each literal part is found | Chapter 12: 106 quoted strings. Chapters 1 to 12: 236 | First run: 2 not found in chapter 12 and 32 in the whole text (license messages and computed labels quoted with sample values; diagram labels, which are code and now excluded). Quotes rewritten with placeholders. Final: 106 of 106 and 236 of 236 found (198 verbatim, 38 by literal parts) |
| 2026-11-15 | Script: every path in a **Sources** line exists, and every function or class named in parentheses occurs in its file; task IDs, `TS-NN` and `OI-NN` are sequential and unique, every reference resolves; Contents matches the top-level headings; every task has who, prerequisites, steps, result and sources | Whole document | Passed |
| 2026-11-15 | Delta review for commits `4a246de` (disabling an account revokes its API tokens) and `8dd5ece` (enabling an account revokes any token it kept from before): `git diff 814d332 8dd5ece -- api web deploy` read (it changes `api/app/api_tokens.py`, `api/app/routers/users.py`, `api/tests/test_api_tokens.py` and `web/src/features/users/UsersPage.tsx`, and no other file under `api`, `web` or `deploy`); every passage on disabled accounts, sessions and API tokens checked against `update_user`, `revoke_all`, `authenticate` and the tests `test_disabling_a_user_revokes_their_tokens_and_enabling_them_does_not_bring_them_back` and `test_enabling_an_account_disabled_before_tokens_were_revoked_revokes_them_then`; `python3 tools/docs/check_docs.py --doc UM` run | Front matter, §1.4, §2.1, §11.2, TS-24 | Done; documented build moved to `8dd5ece`; every check passes, with no warning; no open item added |

**Sources:** `api/app/rbac.py`, `api/app/routers/`, `api/app/`, `web/src/`, this document

### F.2 Acceptance criteria for this document

| ID | Criterion | Method | Status | Evidence |
|---|---|---|---|---|
| AC-UM-01 | Every role statement matches `api/app/rbac.py` | Scripted check (F.1, second row) plus desk check of each task's permission against the route that serves it | Passed | 73 of 73 tasks match; Appendix C generated from the same data. Independent re-check (F.3): 73 of 73 match `rbac.py`, each task's permission equals the check on the API route it calls (188 routes parsed), Appendix C 73 of 73 rows consistent |
| AC-UM-02 | Every bold UI label exists in `web/src` at the documented build | Script extracts bold labels and searches `web/src` (F.1, third row) | Passed | 464 distinct labels checked, 464 found, 0 missing after six formatting fixes. Independent re-check (F.3): `tools/docs/check_docs.py` finds 459 of 459; every label also found as UI text (string literal or JSX text), 738 label uses checked against the files each section cites |
| AC-UM-03 | Every quoted error message exists in source | Scripted check (F.1, fourth row) | Passed | Chapter 12: 106 of 106; chapters 1 to 12: 236 of 236. Independent re-check (F.3): 238 of 238 (233 found by script in product strings with code comments excluded, 5 computed labels checked by hand) |
| AC-UM-04 | Each task states who can do it, prerequisites, steps and result | Desk check; script confirms each of the 73 tasks has **Who can do this**, **Before you start**, numbered steps, **Result** and **Sources** | Passed | 73 of 73 tasks complete. Independent re-check (F.3): 73 of 73 |
| AC-UM-05 | Usability: 3 to 5 representative users per role complete the top ~10 tasks using only this manual; target at least 90% completed without help | Moderated test in a staging installation with seeded projects, targets and findings; one session per participant; record completion, assists and time per task. Candidate tasks: T-GS-01, T-GS-04, T-PRJ-01, T-TGT-01, T-TGT-02, T-SCN-03, T-SCN-05, T-SCN-07, T-FND-04, T-RPT-01 (Lead and Tester); T-FND-02, T-FND-04, T-FND-11 (Developer); T-CV-01, T-CV-02, T-RPT-03 (Client viewer) | Pending | Not run: needs a live environment and real users |

**Sources:** brief for RS-UM (acceptance criteria AC-UM-01 to AC-UM-05), F.1

### F.3 Independent review

| Date | Reviewer | Scope | Result |
|---|---|---|---|
| 2026-11-15 | Independent AI-assisted review (Claude Code) | Against commit `814d332` (code unchanged since): every reference-table row (236), every bold UI label (459 distinct), every quoted message (238), the 2 API calls named, every Sources path (407) and named symbol (270); the permission statement of all 73 tasks against the checks of the 188 API routes; the step sequence of all 73 tasks against their web components; 25 troubleshooting entries; 80 narrative claims in all chapters (guardrails, limits, defaults, keyboard shortcuts); RS-AM references reduced to top-level sections | 1,186 claims checked, 47 corrected (29 content corrections, 18 RS-AM references), 1 open item added (OI-11) |
