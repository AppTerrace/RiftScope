# Architecture decision records

One file per decision that shapes how RiftScope is built: what was decided, why, and what follows from it. A record is written when the decision is taken, in the commit that first acts on it.

- Copy `0000-template.md` to the next number and a short name.
- A record is not edited after it is accepted, except to mark it superseded and name the record that replaces it.
- Where a standard's wording drove the decision, quote the clause and name its source.
- The plan documents under `docs/plan-*.md` hold the decisions taken before these records began. Those that still shape the code are now written up as records 0031 onward. Each says what it was written up from and when the decision itself was taken; where no document gives a reason it says so, and where the code has left a plan it names the record that replaced that part.

| No. | Decision | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | accepted |
| [0002](0002-standards-programme-scope.md) | The scope of the standards programme | accepted |
| [0003](0003-a-gate-run-outside-the-ci-service.md) | A gate that can be run outside the CI service | accepted |
| [0004](0004-claim-words.md) | Two claim words are written nowhere, and a report with one is not released | accepted |
| [0005](0005-authorization-record.md) | A project's authorization is a record in versions, and the gate holds the project inside it | accepted |
| [0006](0006-project-halt.md) | The testing of one project can be halted, and resumed by a named person | accepted |
| [0007](0007-rate-ceiling.md) | The record's rate ceiling binds every sender, and processes share one clock | accepted |
| [0008](0008-who-receives-traffic.md) | A sign-in host is named in the authorization record, and the installation's own addresses are denied by default | accepted |
| [0009](0009-engine-hold.md) | Nuclei and ZAP run in a network whose only way out is the scope proxy | accepted |
| [0010](0010-impact-classes.md) | Every check declares an impact class, and a scan is held to the classes its plan carries | accepted |
| [0011](0011-evidence-integrity.md) | Stored evidence and stored reports carry a digest; evidence also the time it was sent, and it is kept when newer evidence arrives | accepted |
| [0012](0012-audit-checkpoints.md) | The audit log is checkpointed with a signature, a released report has a signed manifest, and the application can have a database role that cannot rewrite the log | accepted |
| [0013](0013-evidence-gate.md) | A finding records what stands behind it and who signed it off, and a report is not released without both | accepted |
| [0014](0014-traceability.md) | A finding keeps the mappings it was issued under, and a stored report says which standards and versions it used | accepted |
| [0015](0015-ai-data-boundary.md) | Every call to a model goes through one boundary, and a request a model inside the installation declined stays inside | accepted |
| [0016](0016-keys-roles-transport.md) | One key per purpose, a database account per process, and TLS the stack can end itself | accepted |
| [0017](0017-encryption-at-rest.md) | Evidence and backups encrypted by the application; the rest by the disk | accepted |
| [0018](0018-access-control.md) | A project can be closed to all but its named members; two tests walk every route for a permission and for what it shows of such a project; a second factor by role, and a confirmation before three actions | accepted |
| [0019](0019-privacy-controls.md) | A retention period per class of data with a sweep that says what it removed; new audit entries name a person by id and a keyed pseudonym; an account can be erased and an organization deleted, and the audit log is not rewritten for either | accepted |
| [0020](0020-release-integrity.md) | A released image carries the vendor's public key and no signing tools, and its build checks both; the image file for installations without a network is signed and checked before it is loaded; base images are named by digest, Debian packages come from one dated snapshot, and built images are scanned | accepted |
| [0021](0021-standards-registry.md) | A standard is a versioned data file that says what it is, found by a loader; an added version is read with no change to code; the choices that are ours are a file of their own with reasons | accepted |
| [0022](0022-report-exports.md) | A SARIF file names the standards its results are filed under as taxonomies, and both SARIF files are held to the standard's own schema; a finding's retest record is printed with it; an acceptance that stands has a signed statement held against its audit entry; the Word report has the sections the PDF has; the JSON export follows a published, versioned schema | accepted |
| [0023](0023-release-description.md) | A release says what it is made of in CycloneDX 1.7, names its images by digest in one signed set, and is archived with its tag; the workflows are held to four rules by a check in the gate | accepted |
| [0024](0024-update-and-license-trust.md) | A vendor key endorses role keys for licenses, bundles, packages, the catalog and releases; a list a root signs revokes keys and withdraws licenses, travels in bundles and is kept in the offline data directory; a bundle has a last day of import; the vendor's tools sign through a program that holds the key | accepted |
| [0025](0025-ai-layer-interface-and-records.md) | The hosted AI mode names no provider and its backend, models, presets and prices are a data file; every seat can have an address of its own; every role's prompt has a version held against the code; a proposal keeps what the model was sent and answered, read by an administrator with an audit entry; a project has a month's cap of its own | accepted |
| [0026](0026-cryptographic-inventory.md) | A report lists the public-key algorithms a target was seen to use and what NIST IR 8547 says of each, read from two data files; it is an inventory for migration planning, kept with the scans, and rates nothing | accepted |
| [0030](0030-crypto-agility.md) | A signature names its scheme (`riftsig/2`) and which schemes are required is a setting, `RS_SIGNATURE_SCHEMES`; ML-DSA-65 (FIPS 204) beside Ed25519 as two signatures that must both hold; a root endorses role keys of its own scheme only, and revocation lists work per scheme; what the installation's key signs is verified by the algorithm it names; every encrypted or hashed format is read by the identifier it carries, in one table | accepted |
| [0031](0031-one-database.md) | What RiftScope records is in one PostgreSQL database, the files it is handed included; definitions and uploads in waiting are on one volume | accepted |
| [0032](0032-one-gate.md) | One gate decides whether a target may be acted on, and it is asked at plan, at approval, at start and while a scan runs | accepted |
| [0033](0033-ownership-proof.md) | A target is ready only once its ownership is proved: by a DNS record, by a file on the site, or by a signed letter a second person approves | accepted |
| [0034](0034-one-client-one-policy.md) | Every request to a target passes one client and one policy, and the engines that are not ours go through a proxy that asks the same policy | accepted |
| [0035](0035-two-keys.md) | Nothing that changes a target is sent unless two keys are held: the project's destructive authorization and the scan's own opt-in | accepted |
| [0036](0036-a-plan-a-person-approves.md) | A scan is a plan first; a signed-in person approves it, and an API token never approves or grants anything | accepted |
| [0037](0037-queue-in-the-database.md) | Approved scans wait in a queue kept in the database; whichever process executes them shares nothing with the API but the database | accepted |
| [0038](0038-kill-switch.md) | One kill switch halts all scanning: a row in the database every executor reads, and an event checked before every request | accepted |
| [0039](0039-checks-by-test-class.md) | What a scan can run is a fixed list of test classes, each registered with one function; a plan names classes and nothing else | accepted |
| [0040](0040-external-engines.md) | Nuclei and ZAP run as separate programs behind one adapter interface, started once per scan, with all their traffic through the scope proxy | accepted |
| [0041](0041-findings-normalized-and-fingerprinted.md) | Every finding passes one normalizing step before it is stored, and a target holds one row per fingerprint | accepted |
| [0042](0042-request-log-and-proof.md) | A scan keeps one line for every request; a whole request and its answer are kept only as proof of a finding, masked and cut to size | accepted |
| [0043](0043-audit-log-hash-chain.md) | The audit log is one table that can only be added to, each entry carrying the hash of the one before | accepted |
| [0044](0044-sessions-and-api-tokens.md) | A person's session is a signed cookie tied to a version kept on the account; a program signs in with an API token that is stored only as a hash | accepted |
| [0045](0045-roles-and-organization-scoping.md) | Five roles and one permission table; which projects a person sees is decided in one module that every read goes through | accepted |
| [0046](0046-one-report-dataset.md) | Every report, in every format and both languages, is rendered from one dataset built from the stored findings | accepted |
| [0047](0047-license-checked-offline.md) | A license is a signed file checked without a network; without a valid one the installation runs as Community, and safety and signing in are never gated | accepted |
| [0048](0048-signed-bundles-and-the-air-gapped-build.md) | RiftScope needs no outbound connection for its own operation: content arrives as signed bundles, and one setting marks an installation as air-gapped | accepted |
| [0049](0049-ai-proposes-a-person-approves.md) | The AI layer proposes and a person approves; a model sends nothing, and every agent has a built-in form that calls no model | accepted |
| [0050](0050-ai-level.md) | How much of the AI layer's work a model does is one setting with four levels: No AI, Less, Half, Full | accepted |
| [0051](0051-three-seats-and-a-role-table.md) | Which model answers a role is said by a table: three seats (planning, run, reading), each role with a default seat, and spending counted in money | accepted |
| [0052](0052-places-tactics-facts-follow-ups.md) | The engine is built in layers that need no model: places, tactics, facts and follow-up rules, with attack values as data held to a lint | accepted |
| [0053](0053-an-engagement-approved-once.md) | A person may approve the limits of a pentest once; inside them the system starts each round through the same approvals a click calls | accepted |
| [0054](0054-director-composer-oracles.md) | Inside a run a model may put the allowed moves in an order, and, where a project and a person allow it, write a request; the engine sends it and code decides what the answer showed | accepted |
| [0055](0055-design-documents.md) | A design document is untrusted data: it is read into items that must quote the document, a person approves them, and only approved rules reach a scan | accepted |
| [0056](0056-agent-access.md) | An outside agent reaches RiftScope through one layer of tools that read or propose, as the person whose token it carries; no tool approves anything | accepted |
| [0057](0057-mobile-apps-from-the-file.md) | A mobile app is analysed from its file and never run; as a target it is not an address, and the gate never opens for it | accepted |
| [0058](0058-benchmark-as-a-customer.md) | What the engine finds is measured by driving the product over its own API as a customer would, against answer keys, with every unknown finding judged by a person | accepted |
| [0059](0059-probes-for-an-ai-application.md) | A target is an AI application because a person says so; its probes are fixed texts judged by code, and a finding is filed under the lists for AI applications by the check that filed it | accepted |
| [0060](0060-plugin-contract.md) | A check can arrive as data in a signed package, an engine adapter is code that ships with the build, and both are held to one written, versioned contract | accepted |
