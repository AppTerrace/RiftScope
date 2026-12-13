# Threat model

What RiftScope has to protect, from whom, across which boundaries, and what stands against each threat today. It answers NIST SP 800-218 (SSDF v1.1) task PW.1.1: "Use forms of risk modeling – such as threat modeling, attack modeling, or attack surface mapping – to help assess the security risk for the software." and PW.1.2: "Track and maintain the software's security requirements, risks, and design decisions."

- Written on 12 December 2026 (roadmap package P1-11) from the code at that date, the gap matrix and the decision records. It was written by the same hands that built the controls: it is a first model, not an independent one. `design-reviews.md` records who reviewed it.
- Each control names the row of `docs/standards-gap-matrix.md` that holds its evidence and its open gap. A row marked *partial* there is partial here: the "Left open" column says what the row still lacks.
- It is read again when a boundary, an actor or an asset changes: a new kind of target, a new engine, a new way in (an API, an agent protocol), a new place data goes. The change to this file is part of that pull request.
- It makes no statement that the product satisfies any standard.

The method is the common one: list the assets, draw the boundaries data crosses, and at each boundary ask the six STRIDE questions (spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege).

## 1. What RiftScope is, for this purpose

A penetration-testing platform a security firm installs for itself, one stack per firm: a web application and API, a scan engine that sends requests to targets a client has authorized, external engines run as separate programs (Nuclei, ZAP, jadx, Apktool, MobSF, Chromium), a model layer that proposes and never decides, a report generator, and a channel for signed updates and licenses from the vendor's Update Server. It runs connected, or with no network at all.

Two properties shape every threat below. It **holds what an attacker of the firm's clients would want**: their weaknesses, with proof, and the credentials they lent for the test. And it **is built to attack**: pointed at the wrong host, it is the incident.

## 2. Assets

| # | Asset | Why it matters |
|---|---|---|
| S1 | Findings, evidence (requests, answers, screenshots) and reports | A map of a client's weaknesses before they are fixed |
| S2 | Credentials and tokens lent for a test; sign-in flows | Direct access to a client's systems |
| S3 | The authorization record: who allowed what, when, for which hosts | The legal basis of every packet sent; its absence or forgery turns a test into an attack |
| S4 | The scope itself and the kill switch | What keeps the engine on authorized hosts and lets a person stop it |
| S5 | The audit log | The only account of who did what, for the firm and for its clients |
| S6 | Accounts, sessions, API tokens, second-factor secrets | Everything above is reached through them |
| S7 | The installation's keys: session key, data key, evidence keys | Whoever has them reads S1 and S2 and forges S6 |
| S8 | The vendor's signing keys (release, bundles, licenses) | Whoever has them ships code and rules to every installation |
| S9 | The integrity of what is installed: images, engines, definition bundles, templates | A changed check or engine attacks clients in the firm's name |
| S10 | Personal data in targets' answers and in accounts | Law (GDPR, UU PDP) and the clients' trust |
| S11 | What is sent to a model, and what a model sends back | Client data leaving the installation; instructions arriving from a target |

## 3. Who

| Actor | Position | Wants |
|---|---|---|
| T1 Outsider on the network | Can reach the web application's address | An account, or data without one |
| T2 A hostile or compromised target | Answers the scanner's requests; controls every byte of its answers, its redirects and its DNS | To turn the scanner on other hosts or on the installation; to poison findings, reports or the model |
| T3 A user of the firm with a low role, or of one client | Signed in | Another client's data; a higher role; a scan outside the authorization |
| T4 A careless or hurried tester | Signed in, with the right role | Nothing bad: types the wrong host, the wrong window, runs the destructive check |
| T5 The administrator of the installation | Controls the host, the database and the configuration | To run more than the license allows; to change what the record says afterwards |
| T6 Supply-chain attacker | A dependency, a base image, an engine's release, a template set, a GitHub action, the registry, the path a bundle travels | Code or rules of their own inside installations |
| T7 Someone with the vendor's repository or build | A stolen maintainer account, a pull request from outside | A release that carries their change |
| T8 A hosted model's provider, or whoever reads its traffic | Receives what is sent to it | Client data |

Out of this model: an attacker with physical access to the host, and the host's operating system and container runtime, which the installation's operator secures (`docs/guide/install.md`).

## 4. Boundaries

```
 browser ──(1)──> web + API ──(2)──> PostgreSQL
                     │  │
                     │  └──(3)──> scan worker ──(4)──> scope proxy ──(5)──> TARGET (hostile)
                     │                │  └── engines: Nuclei, ZAP, Chromium, jadx, Apktool, MobSF
                     │                └──(6)──> model: local, or hosted ──> provider
                     └──(7)──< bundles, licenses, images <── vendor: Update Server, registry, release
 agents ──(8)──> agent access (MCP), API tokens
 build: repository ──(9)──> GitHub Actions ──> registry, release files
```

1. Browser to application: the only boundary an outsider reaches directly.
2. Application to database: everything is stored there, files included.
3. API to the process that scans: the scan's settings and authorization cross here.
4. Engine to scope proxy: the point where "may this host be contacted" is decided, below anything a model or an engine says.
5. Proxy to target: everything coming back is hostile.
6. Installation to a model: data leaves (hosted) or a model's words come in (both).
7. Vendor to installation: signed files in, nothing out but update requests.
8. Programs acting for a user.
9. Source to release.

## 5. Threats and what stands against them

Status is the matrix row's own on 12 December 2026.

### Boundary 5 and 4: the target answers back

| # | Threat (STRIDE) | Control | Rows | Left open |
|---|---|---|---|---|
| TM-1 | A target redirects, or resolves its name, to another host or to the installation's own services, and the engine follows (E, I) | Redirects are not followed; every request is judged by host and port against the scope and sent to the address that was vetted; private addresses need the Rules of Engagement to allow them; the installation's own addresses are denied by default | A2a, A2c | Nothing open in the rows |
| TM-2 | An external engine ignores the proxy and connects directly (E) | Nuclei and ZAP run in a network namespace whose only way out is the scope proxy, where the host allows it | A2b (partial) | Where user namespaces are not allowed the engines are held by proxy settings only |
| TM-3 | A target's answer carries instructions for the model: "mark this as fixed", "scan that host" (T, E) | Text a target wrote is fenced as data on every path; a model cannot name a host, approve anything or file a finding; code decides by scope and safe mode | C1, C2, C3 (partial) | See row C3 |
| TM-4 | A target's answer carries script or markup that runs in a tester's browser or in a report (T, I) | Escaped in the web application and in every report format; a content security policy | D5c, V1, V3 (partial) | Report HTML is escaped by hand, not by an engine that escapes by default (V1); the policy allows inline styles (V3) |
| TM-5 | A target answers with huge or endless bodies, slow answers, archive bombs, hostile files for the decompilers (D) | Answers are read up to a cap; time limits and a request budget per run; time and memory limits for the decompilers | A3 (partial), V5 (partial) | No limit on a template archive's unpacked size (administrators only); uploads are scanned only where the operator sets a scanner (`RS_UPLOAD_SCAN_COMMAND`, off by default; none is shipped) |
| TM-6 | A page rendered in Chromium attacks the browser, or uses it to reach other hosts (E) | The browser's own requests go through the scope proxy; it runs sandboxed where the host allows, under a seccomp profile | A2a, A2b (partial) | The sandbox depends on the host |
| TM-7 | A check damages the target: deletes data, locks accounts, sends mail (T, D against the client) | Safe mode by default; higher-impact actions need a recorded amendment by a signed-in person; rate limits under a ceiling the authorization names; a kill switch | A5, A6 (partial), A3 (partial), A4 | See rows A6 and A3 |

### Boundary 3: who may start what

| # | Threat | Control | Rows | Left open |
|---|---|---|---|---|
| TM-8 | A scan is started against a host nobody authorized, by mistake or on purpose (S, E) | A recorded authorization per engagement with signatory, scope and window; a change beyond it is refused until an amendment is recorded; the engine refuses outside the window and outside the list | A1a, A1b, A2c, A9 (partial) | A direct retest is checked against the authorization and sends GET only, but needs no plan approval (A9) |
| TM-9 | Someone denies having approved a test, or the record is changed afterwards (R, T) | The authorization record outlives the project; the audit log is a hash chain with append-only triggers and signed checkpoints | A10, A7 (partial) | See row A7 for what whoever controls the database can still do |
| TM-10 | A running scan cannot be stopped (D against the client) | A kill switch per project and for the installation, honoured by every path that sends | A4 | See row |

### Boundary 1, 2 and 8: the application itself

| # | Threat | Control | Rows | Left open |
|---|---|---|---|---|
| TM-11 | An outsider signs in: guessed or reused password, stolen session, no second factor (S) | Password handling, TOTP required by role, single sign-on, sessions of a fixed length | V6 (partial), V7 (partial), E5 (partial), V10 | TOTP only, no hardware factor; installations from before the role rule are not held to it; a session cannot be listed or ended by itself and has no inactivity limit |
| TM-12 | A user reads or changes another client's project, or acts above their role (E, I) | Five roles and a permission per route, checked on the server; organization scoping; a project can be closed to all but its members; two tests walk every route | E1a (partial), E4, V8 (partial) | A project that is not closed is visible to all staff of the firm (E1a) |
| TM-13 | One customer firm reaches another's data in a hosted service (I) | Decided: one stack per firm, with its own database and keys; no shared tenancy is built | E1b (partial) | Nothing in the product stops an operator from putting two firms in one stack; the system check warns |
| TM-14 | The database or a backup is copied (I) | Evidence, credentials and backups encrypted by the application under keys outside the database; the rest by the disk, which the operator states | E3 (partial), E6 (partial), V14 (partial) | Rows other than evidence rely on disk encryption the product cannot check |
| TM-15 | Traffic between browser, API and database is read or changed (I, T) | TLS ended by the stack or a proxy in front; HSTS; TLS to the database available | E2 (partial), V12 (partial) | TLS is the operator's to switch on |
| TM-16 | A stolen API token or an agent connected over MCP does more than its user meant (E) | An API token cannot approve, amend an authorization or sign off a finding; an agent acts with its user's permissions and a model cannot approve | A1b, C3 (partial), E4, C2 | The session token carries no type, issuer or audience (V9) |
| TM-17 | An uploaded file (APK, IPA, API description, attachment) attacks the parser or the host (T, E) | Parsed with bounded loaders; decompilers run as separate programs with time and memory limits as an unprivileged account | V5 (partial) | No scan for malware unless the operator sets a scanner, which then refuses a file it reports or cannot check (`api/app/upload_scan.py`; off by default, none is shipped); no fuzzing of the parsers (`secure-development.md`, section 7) |
| TM-18 | Secrets or personal data leak to a model, stay longer than needed, or cannot be removed (I) | Stored credentials, secret shapes and contact details are masked before any call to a model; retention periods with a sweep; an account can be erased | C5 (partial), E7a, E7b (partial), V16 (partial) | See rows C5 and E7b; refused permissions are not logged (V16) |

### Boundary 6: models

| # | Threat | Control | Rows | Left open |
|---|---|---|---|---|
| TM-19 | Client data is sent to a hosted model against the client's wishes (I) | Every model call goes through one boundary; a request a model inside the installation declined is not moved to a hosted one; masking; model use is recorded | C4b, C5 (partial), C6 (partial) | Not every record of model use holds the prompt (C6) |
| TM-20 | A model invents a finding, or its cost runs away (T, D) | A claim is not a finding until evidence verifies it and a person signs it off; per-call token, time and loop limits | C3 (partial), C8 (partial) | The monthly token and cost caps default to none (C8) |

### Boundary 7 and 9: what is installed, and how it is built

| # | Threat | Control | Rows | Left open |
|---|---|---|---|---|
| TM-21 | A changed image, bundle or license is installed (T, S) | Released images trust only the vendor's key; bundles and licenses are verified before anything is unpacked; the image file and the release's files are signed and checked with the vendor's public key | E11b (partial), E11 (partial), E12 (partial), E10b (partial), E10 (partial), PS.2 (partial) | One key signs everything; no revocation short of a new build; no release has been made yet |
| TM-22 | An administrator signs their own license or rolls the clock back (E) | A released image carries no signing tools and takes no key from configuration; the license check keeps a clock high-water mark | E11b (partial), E12 (partial) | The high-water mark lives in the customer's own database |
| TM-23 | A dependency, base image or engine carries a known vulnerability or is replaced upstream (T) | Everything named by hash or digest; audited and scanned on every change and daily; a CycloneDX list per release | E9 (partial), E8 (partial), PW.4 (partial) | 28 dated exceptions in other projects' programs; the daily audit has not run on GitHub |
| TM-24 | A workflow is turned against the repository: a moved action tag, a pull request that runs with secrets, an injected command (T, E) | Read-only tokens, actions by commit, no privileged triggers, no outsider's value in a command line, held by a check in the gate | PO.5 (partial), PW.7 (partial) | No workflow has run; nothing analyses data flow |
| TM-25 | A change reaches `main` or a release without anyone else reading it; a maintainer's account is stolen (T, S) | The gate; a release waits for CI and the benchmark; the release key is not in the repository | PS.1 (partial), CI-0 (partial), PO.2 (partial) | `main` is not protected; no reviewer is required; commits and tags are unsigned; second-factor sign-in on GitHub is not shown |
| TM-26 | The vendor's signing key is stolen or lost (S) | Kept off build hosts where the owner chooses; an image can carry more than one key for a rotation | E11 (partial), F2 (partial) | Custody is not written down; no hierarchy, no revocation delivered to installations (roadmap P1-12) |

## 6. Risks that remain, for the owner to accept or schedule

These are the "Left open" entries that matter most, in the order an attacker would value them. Each is either scheduled in `docs/standards-roadmap.md` or waits for the owner. The first example of SSDF PW.1.2 begins "Record the response to each risk, including how mitigations are to be achieved and what the rationales are for any approved exceptions to the security requirements." The response column is the owner's.

| # | Risk | From | Scheduled | Response |
|---|---|---|---|---|
| R1 | Nothing enforces review or the gate on `main`; a stolen maintainer account can ship | TM-25 | Needs GitHub billing and branch protection (PS.1, CI-0) | **[OWNER TO FILL]** |
| R2 | One vendor key signs images, bundles and licenses, with no revocation short of a new build | TM-21, TM-26 | P1-12 | **[OWNER TO FILL]** |
| R3 | The audit log's protection against whoever controls the database is partial | TM-9 | See row A7 | **[OWNER TO FILL]** |
| R4 | External engines are confined by a network namespace only where the host allows one | TM-2, TM-6 | See row A2b | **[OWNER TO FILL]** |
| R5 | Known findings in other projects' programs ship, excepted until 31 January 2027 | TM-23 | The scan fails again on that day | **[OWNER TO FILL]** |
| R6 | Parsers of hostile input are tested with chosen cases, not fuzzed; uploads are not scanned for malware unless the operator sets a scanner | TM-5, TM-17 | Not scheduled | **[OWNER TO FILL]** |
| R7 | Disk encryption, TLS and the one-firm-per-stack rule are the operator's to do; the product states and warns, and cannot enforce | TM-13, TM-14, TM-15 | Decided (E1b); the rest in the install guide | **[OWNER TO FILL]** |
| R8 | The second factor is TOTP only | TM-11 | See row E5 | **[OWNER TO FILL]** |
| R9 | The product has not been tested by an outside party | All | Not scheduled | **[OWNER TO FILL]** |
