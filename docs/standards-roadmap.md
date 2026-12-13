# Standards roadmap

Phase 2 of the standards programme: the plan that follows from `docs/standards-gap-matrix.md`. Written on 11 December 2026 against RiftScope `3e3bb58` and Update Server `bbd202c`. Nothing here is built yet; Phase 3 starts when this plan is approved.

Every row of the matrix that is partial or missing (167 rows) is assigned to exactly one work package below. Packages are ordered P0 safety and legal, P1 standards coverage, P2 future-proofing.

## 1. Rules the build keeps

- The two claim words the owner's first rule forbids are never written. Reports and documents show a mapping and its evidence; a judgement on it belongs to an assessor.
- Tests and scans run only against local lab targets. No external host is touched.
- Small commits, each with tests, each updating the matrix row it changes (status, evidence, date).
- A schema migration, a breaking dependency upgrade or a deletion happens only if it is listed in section 4 and approved, or asked for at the time.
- Where a standard's wording decides the design, the clause is quoted with its source in the commit or the ADR.
- An ADR is written for each architectural decision as it is taken (see the one ordering exception in section 8).

## 2. Decisions that are yours

Each changes what is built. My recommendation is first.

| # | Decision | Recommendation | The alternative |
|---|---|---|---|
| 1 | What a report needs before release | A report cannot be released while a finding in its body lacks evidence or a person's sign-off. Drafts show such findings, marked. Imported findings enter as leads until a person reviews them. This changes today's behaviour: an open, high-confidence engine finding now goes straight into the body | Keep today's rule and print "not reviewed" beside each such finding |
| 2 | What "safe mode" means | Keep Active as the default intensity and define safe mode as: no request that changes state, except signing the test accounts in and out. Each check declares its impact class, the engine enforces it, and the report lists what was sent under it. GET probes that carry an injection string stay in | Make Passive the default and require an opt-in for Active |
| 3 | Encryption at rest | Encrypt evidence blobs in the application (request/response proof, screenshots, attachments, authorization documents, stored reports) with a data key separate from the session key, and encrypt the backup file. Finding text stays searchable in the database and relies on volume encryption, which the install guide then requires | Volume and backup encryption only, documented, with no application change |
| 4 | Second factor | On by default for Admin, Lead and Tester on new installations; existing installations are prompted, not forced. Step-up for deleting a project, granting the destructive authorization and creating an API token | Leave it off by default |
| 5 | Project membership | Add an optional "restricted project": only its named members and Admins can open it. Projects are unrestricted unless someone restricts them, so nothing changes for a current installation | Keep staff access to every client's projects and record it as a stated limit |
| 6 | Network testing depth | Extend the built-in sweep (UDP, more ports, service probes), turn on Nuclei's network templates once the firewall rule holds the scanner (P0-4), and add default-credential tests of network services under the destructive authorization. Offline password cracking and exploitation beyond a proof stay "for a person to test" and the report says so | Add Nmap as a third external engine |
| 7 | Erasure and the audit log | New audit entries name a person by account id and a keyed pseudonym, not by e-mail. Existing entries stay: the chain cannot be rewritten without losing what it proves. This needs a legal reading of the PDP Law's implementing regulation | Keep e-mail addresses in the audit log and state the retention basis |
| 8 | Where Phase 3 stops | I stop for your review after each tier (P0, then P1, then P2) and after any package marked L | One stop at the end of Phase 3 |

## 3. What only you can supply

| Input | Needed by | Why |
|---|---|---|
| Clear the GitHub billing lock, then protect `main` (required checks, one review) | P0-1 | No workflow can start until the lock is lifted; I do not change repository settings without being asked |
| A security contact address, an acknowledgement time, and the period a release is supported | P1-11 | `SECURITY.md` holds placeholders |
| The text of PCI DSS v4.0.1 Requirement 11.4 and of ISO/IEC 27001:2022 Annex A, from your licensed copies | P1-2 | The PCI library could not be fetched, and today's identifiers were checked against reproductions. Only identifiers and our own short descriptions are stored, not the standards' text |
| The official text of PP 33/2026 (the PDP Law's implementing regulation), and the list of markets besides Indonesia | P0-13 | The government portals were unreachable; press reports give 16 January 2027 as its effective date |
| The production vendor public key, and where its private half lives | P0-14 | The release image has to carry the key it trusts |
| Which hosted model, if any, the evaluation runs may call | P1-9 | The evaluation suite runs with a scripted model and a local model here; a hosted run needs your key and your choice |

## 4. Changes that need your approval

### Schema migrations

All are additive unless the last column says otherwise. Each ships with a downgrade, and each is tested by the existing migration round-trip test.

| # | Package | What changes | Backfill | Note |
|---|---|---|---|---|
| M1 | P0-3 | New table for versioned authorization records (approver identity, hosts in and out of scope, sign-in hosts, window, daily hours, permitted techniques, rate ceiling, emergency contact, data handling, document and its hash); the project points at its current one | One record per project from today's fields | The record survives a project's deletion |
| M2 | P0-4 | Project halt (who, when) | None | |
| M3 | P0-6 | Hash, hash algorithm and send time on request/response proof and screenshots; proof kept per scan, no longer replaced; digest on stored reports; a table of signed audit checkpoints | Hashes computed for existing rows, marked "hashed at migration" | Proof no longer deleted by a newer scan, so storage grows until P0-13's retention applies. Splitting the database owner from the application's role is a deployment step for existing installations |
| M4 | P0-7 | Sign-off on a finding (who, when) and its evidence state | Findings already confirmed count as signed off by whoever confirmed them, taken from the audit log | |
| M5 | P0-8 | A table of the mappings a finding was issued under (standard, version, item, where it came from); the standards manifest on a stored report | Today's derived mappings, marked "derived at migration" | |
| M6 | P0-11 | Key identifier on every encrypted value; evidence blobs re-encrypted under the data key | A one-time re-encryption job that can resume | Not reversible without the key. Largest risk of the list: rehearsed on a copy first |
| M7 | P0-12 | Project members (only if decision 5 is yes) | None | |
| M8 | P0-13 | Retention periods per data class; erasure markers on accounts; pseudonym on new audit entries | None | |
| M9 | P1-1 | Check id, check version and definitions version on a finding | Check id from the stored test class; version "before registry" | |
| M10 | P1-3 | EPSS score, percentile, model version and date; date added to the known-exploited catalogue and the catalogue version; the CVSS version of the stored 3.x column | EPSS and catalogue fields from the installed feed where a CVE is named | |
| M11 | P1-9 | Prompt version and triggering account on AI decisions and steps; raw prompt and output on proposals | None | |
| M12 | P1-10 | Per-session records | None | Everyone signs in again once |
| M13 | P2-3 | Target type from a database enum to a text column checked against the registry | Values copied | The one migration that rewrites a column type |

### Changes in behaviour a user will notice

- Report release refuses unreviewed findings (decision 1).
- Changing the test window or a permission switch on an active project needs a new authorization version with its document, and a person, not an API token.
- AI settings and confirming a finding become human-only.
- The API description (`/api/docs`) needs a sign-in.
- The session cookie is renamed with the `__Host-` prefix: everyone signs in again once.
- The first administrator's generated password is no longer written to the log and must be changed at first sign-in.
- Quick is defined by a CVSS threshold of 7.0, so a few checks may enter or leave it.

### Dependency changes

- New, development or build only: a JSON Schema validator for the SARIF and JSON tests; a CycloneDX generator; cosign in the release workflow.
- Possibly breaking, asked again at the time: a newer Python runtime in the image if reading the negotiated TLS group needs it (P2-2). Whether the installed `cryptography` (50.0.2) offers ML-DSA is checked in P2-1 before anything is planned on it.

### Deletions

None are planned. The vendor signing tools are kept in the repository and left out of the product image. If a deletion turns out to be needed, I ask first.

## 5. P0: safety and legal

### P0-1 Gates that run
- **Closes:** CI-0, PS.1, B5c
- **Build:** `tools/gate.sh` runs the CI's own steps in a session (lint, types, migrations, the test suite in shards, the dependency audit) so every Phase 3 commit is checked while Actions is locked. A quick benchmark job (the stand-in and its hardened twin) on pull requests; the full benchmark stays nightly. The release workflow depends on both. Branch protection once the lock is lifted (yours to switch on).
- **Proof:** the gate's output in each commit message; a pull request that lowers a benchmark count fails.
- **Effort:** S. **Needs:** the billing lock cleared.

### P0-2 Wording guard
- **Closes:** D8 (met today, unguarded)
- **Build:** a test that fails on the two forbidden claim words and their Indonesian equivalents in report strings, web strings, the README and the guides, with a short allowlist for control titles that contain them. At release, the same check runs over text a person or a model wrote, and the releaser must edit it.
- **Proof:** the test; a release attempt with such a sentence is refused.
- **Effort:** S.

### P0-3 Authorization record
- **Closes:** A1a, A1b, A6, A10
- **Build:** a versioned authorization record (M1) with a structured approver, hosts in and out of scope, the window and daily hours, permitted techniques, a rate ceiling, an emergency contact and data-handling terms. The gate reads the record. Any change to scope, window or a permission on an active project creates a new version, needs its document and a person. The document's hash is checked when the gate reads it. A scan approval's audit entry carries the plan's fingerprint and the authorization version. The record is kept when a project is deleted.
- **Proof:** gate tests for each field and for a tampered document; an API token cannot move the window; a deleted project leaves its record.
- **Standard:** NIST SP 800-115 §6.5, §7.2 and Appendix B; PTES Pre-engagement Interactions.
- **Effort:** M. **Migration:** M1.

### P0-4 Scope and stop controls
- **Closes:** A2b, A2c, A3, A4
- **Build:** the scanner's firewall rule applied by compose, for IPv4 and IPv6, so an engine that ignores the proxy still cannot leave scope. Sign-in hosts must be listed in the authorization record. A built-in denied-networks default (the platform's own network, cloud metadata addresses). A start-up warning that names what `RS_SCAN_ALLOW_ENV_PROXY` removes. The rate ceiling from the authorization record enforced across processes. A project-level halt that can be lifted (M2).
- **Proof:** a compose smoke test in which an engine told to bypass the proxy cannot reach a second lab container; rate tests across two processes; halt and resume tests.
- **Effort:** M. **Migration:** M2. **Depends on:** P0-3.

### P0-5 Safe mode declared on every check
- **Closes:** A5, B1c
- **Build:** each check declares an impact class (reads only, signs in, probes with input, changes state, destructive). The transport refuses a request whose class the scan does not carry, instead of inferring it from the HTTP method. A test fails if a check has no class. The report lists what was sent under each class. This is the first slice of the check registry (P1-1).
- **Proof:** a test per class against the stand-in lab target; the list of what a default scan sends is generated and checked in.
- **Effort:** M. **Depends on:** decision 2.

### P0-6 Evidence and audit integrity
- **Closes:** A7, A8, D5b
- **Build:** a hash and the send time on every request/response proof and screenshot at capture, with the algorithm's identifier stored beside it; proof kept per scan (M3). A digest of each stored report in its row, in the audit entry and printed in the report, plus a signed release manifest. The audit chain gets signed checkpoints under an installation key, a scheduled verification, and a database role for the application that cannot disable the append-only trigger. Hashes are checked when evidence is read.
- **Proof:** a changed byte in proof, a report or an audit row is detected; an audit row altered with every later hash recomputed is caught at the next checkpoint.
- **Standard:** ASVS 5.0.0 V16.4.2; NIST SP 800-115 §7.4.
- **Effort:** M to L. **Migration:** M3.

### P0-7 Evidence gate and sign-off
- **Closes:** B2, C3
- **Build:** a finding records its evidence state and who signed it off (M4). A report's body takes only findings with both; release refuses otherwise. Imports and CVE matches enter as leads. Confirming is human-only. An approved APK review files leads for a person to sign off one by one. AI-written text is labelled wherever it is shown or printed.
- **Proof:** release tests; an import with no proof stays out of the body; an API token cannot confirm.
- **Effort:** M. **Migration:** M4. **Depends on:** decision 1.

### P0-8 Traceability core
- **Closes:** TR1, F1c
- **Build:** the mappings a finding is issued under are stored with the standard's version (M5), and a stored report carries a manifest of every standard version it used. SARIF and JSON export them. Regenerating an old report uses its manifest unless a person asks for today's.
- **Proof:** change a mapping table, regenerate an old report, and its mappings do not move.
- **Effort:** M. **Migration:** M5.

### P0-9 AI data boundary
- **Closes:** C1, C2, C4b, C5
- **Build:** one redaction step inside the provider call that no caller can skip, extended to phone numbers, Indonesian identity numbers and names from a project's own list. A request never moves from a local seat to a hosted one unless the project's switch for that kind of data allows it. The composer's case line goes inside the fence, and every prompt builder breaks look-alike fences. AI settings become human-only. The planner's intensity is capped in code by the authorization record. An injection test set runs against the scripted model in the test suite.
- **Proof:** a test that a refused local call with the switch off raises instead of falling back; redaction tests per data kind; the injection set.
- **Standard:** OWASP LLM Top 10 2026 LLM01, LLM02, LLM03.
- **Effort:** M.

### P0-10 Keys, secrets and transport
- **Closes:** E2, V12, V13, E6
- **Build:** separate keys for signing sessions and for encrypting data, each with an identifier and a rotation command. The callback listener no longer receives the data key or a full database account; the scanner gets a database role limited to what it writes. An optional TLS listener in the shipped stack, HSTS, and TLS to the database in the compose files. The API description behind a sign-in. The first administrator's password shown once at set-up, never logged, and changed at first sign-in. A secret scan in the gate.
- **Proof:** a start-up test that the callback service holds no data key; a rotation test; a smoke test of the TLS stack.
- **Standard:** ASVS 5.0.0 V12.2.1, V12.3.1, V13.2.2, V13.3.2, V13.4.5.
- **Effort:** M.

### P0-11 Encryption at rest
- **Closes:** E3
- **Build:** per decision 3: evidence blobs encrypted under the data key with a key identifier (M6), a resumable re-encryption job, an encrypted backup, and the volume-encryption requirement in the install guide.
- **Proof:** a database dump holds no readable proof; restore from an encrypted backup; rotation with old data still readable.
- **Standard:** ASVS 5.0.0 V14.2.4, V11.2.2.
- **Effort:** L. **Migration:** M6. **Depends on:** P0-10, decision 3.

### P0-12 Access control
- **Closes:** E1a, E1b, E4, E5, V8
- **Build:** a test that walks every route and fails if one has no permission and no scope check. The written rule that one stack serves one customer firm, with a start-up check. Second factor per decision 4. Restricted projects per decision 5 (M7). The two authorization gaps of the matrix (assignee, AI usage counts) fixed.
- **Proof:** the route walk; cross-organization tests for the two gaps; step-up tests.
- **Standard:** ASVS 5.0.0 V8.2.1, V8.2.2, V8.4.1, V6.3.3.
- **Effort:** M. **Migration:** M7 if decision 5 is yes.

### P0-13 Privacy controls
- **Closes:** E7a, E7b, E7c
- **Build:** a retention period per data class (findings, proof, reports, AI logs, request log, backups) with a sweep and an audit entry for what it removed (M8). Deleting a client organization. Erasing a person's account data, with the audit log handled per decision 7. An export of what the platform holds about a person. A record-of-processing template, a breach runbook that starts from the PDP Law's notice period, and a statement of where data is stored. Redaction of hand-attached files is offered at upload.
- **Proof:** sweep tests per class; an erased account leaves no e-mail outside the audit log's kept entries.
- **Standard:** UU PDP Art. 46(1); GDPR Art. 5(1)(e), 17, 30, 33 as the shape of the controls for other markets.
- **Effort:** L. **Migration:** M8. **Needs:** the regulation's text; decision 7.

### P0-14 Trust anchor and release integrity
- **Closes:** E11b, E10b, E9
- **Build:** the release image carries the vendor's public key and leaves the signing tools out. The air-gapped tarball ships with a checksum file and a signature, and the install guide verifies them before `docker load`. Base images pinned by digest, Chromium pinned, an image scan in the gate, and the dependency audit and Dependabot added to the Update Server.
- **Proof:** an image built by the release job refuses a license signed with any other key; a changed tarball fails verification.
- **Effort:** M. **Needs:** the production public key.

## 6. P1: standards coverage

### P1-1 Check registry and profiles
- **Closes:** B1a, B1b, B1d, B4a, B4b, B4c, TR2, A9
- **Build:** each check becomes an entry with an ID, a version, its CWE, the standard items it tests (WSTG, Top 10, API Top 10, ATT&CK, LLM and agentic lists), its CVSS vectors, its impact class and its references. The roughly 168 places that emit a finding name a registered check; a test fails on one that does not. A finding stores the check's ID and version and the definitions version (M9). Profiles become data files: Quick selects by a CVSS base score of 7.0 and above, Full takes all, Focus is a list of functions that the egress also enforces. A retest runs the registered check under the approval rule its impact class calls for.
- **Proof:** a profile file changed in a test changes the plan with no code change; Focus traffic outside the list is refused at the egress.
- **Effort:** L, done family by family. **Migration:** M9. **Depends on:** P0-5, P0-8.

### P1-2 Standards registry
- **Closes:** F1a, F1b, TR3, TR4, TR5, CWE-1, ATK-1, D7a, D7b, D7c, D4d, M-PTES
- **Build:** every standard as a versioned data file found by a loader: WSTG v4.2, Top 10:2021 and 2025, API Top 10 2023, LLM Top 10 2026, Agentic Top 10 2026, AI Testing Guide v1, CWE 5.0, ATT&CK v20.1, PCI DSS v4.0.1 (with Requirement 11.4), ISO/IEC 27001:2022 with Amd 1:2024, NIST CSF 2.0, ASVS 5.0.0, PTES and SP 800-115 phases. Crosswalks keyed on CWE, with an explicit entry where a standard cites none. A CWE is validated against the catalogue. Top 10 tables say tested, not tested or for a person. Links point at the version cited. The Python catalogues move to data with tests that the output is unchanged.
- **Proof:** adding a made-up "Top 10:2029" file in a test maps findings with no code change; snapshot tests hold today's mappings.
- **Effort:** L. **Needs:** the PCI and ISO texts. **Depends on:** P0-8.

### P1-3 Scoring
- **Closes:** SC1, SC2, SC3, SC4, D4a, D4b
- **Build:** a CVSS v4.0 vector declared per check instead of translated; FIRST's published examples as tests; the 3.x column guarded by version and printed with its vector. EPSS stored with its model version and date; the known-exploited flag with its date and catalogue version, for manual and imported findings too (M10). The feed reader accepts the catalogue's new `forensicTriage` field and EPSS v5.
- **Proof:** FIRST's example set; a feed fixture in the new format.
- **Effort:** M. **Migration:** M10. **Depends on:** P1-1.

### P1-4 Reports
- **Closes:** D2, D4g, D5a, D6a, D6b, D9
- **Build:** a methodology statement that names PTES, NIST SP 800-115 and WSTG with versions and says which phases were and were not carried out. HTML as an export. The DOCX brought level with the PDF. SARIF with CWE and OWASP taxonomies, validated against the 2.1.0 schema in tests. A published, versioned schema for the JSON export. The retest record (who, when, round, outcome) printed; a client's risk acceptance as a signed artefact.
- **Proof:** schema validation tests; snapshot tests of each format.
- **Effort:** M. **Depends on:** P1-2.

### P1-5 Benchmark with precision and recall
- **Closes:** B5a, B5b
- **Build:** crAPI and OWASP Benchmark added as local targets; precision and recall computed as rates against each target's answer key, with the reachable set stated beside the full one; Nuclei templates measured; thresholds in the baseline file fail the run.
- **Proof:** the scorecard, committed; a seeded regression fails the gate.
- **Effort:** M. **Depends on:** P0-1.

### P1-6 Web and API coverage
- **Closes:** WSTG-INFO, WSTG-IDNT, WSTG-ATHN, WSTG-BUSL, WSTG-CLNT, A03:2025, A06:2025, A08:2025, A10:2025, API4:2023, API6:2023, API9:2023
- **Build:** new checks for the cases the matrix names (password policy, WebSockets, web messaging, REST rate and payload limits, old API versions, fail-open behaviour, read-side excessive exposure), each a registry entry with a lab case. Cases that need a person are recorded as such, not left blank.
- **Proof:** each new check finds its lab case and stays silent on the hardened twin.
- **Effort:** L. **Depends on:** P1-1, P1-5.

### P1-7 Network testing
- **Closes:** M-115-1, M-115-2, M-115-3, M-115-4
- **Build:** per decision 6.
- **Proof:** a lab network of containers with known services and default credentials.
- **Standard:** NIST SP 800-115 §4.1 to §4.3, §5.1.
- **Effort:** L. **Depends on:** P0-4, P1-1.

### P1-8 AI targets, first set
- **Closes:** AI-T0, LLM01:2026, LLM02:2026, LLM03:2026, LLM06:2026, LLM08:2026, LLM10:2026, ASI01, AITG
- **Build:** a target can be declared an AI application. New fixed probe kinds, each with its own rule in code as the canary has today: indirect injection through a stored document, disclosure of planted canary data, a tool call the feature should refuse, hidden-context exposure, consumption limits, unsafe rendering of output. Findings map to the 2026 lists and to AI Testing Guide test IDs. A small local lab application with a scripted model stands in for the target.
- **Proof:** each probe against the lab application and its hardened twin.
- **Effort:** L. **Depends on:** P1-1, P1-2.

### P1-9 AI layer: interface, logs, evaluation
- **Closes:** C4, C6, C7, C8
- **Build:** vendor names leave the interface (modes become "hosted" and "self-hosted", model names become configuration); every seat can have its own endpoint. Prompt versions, the triggering account, raw prompt and output on every call's record, with retention (M11). Cost and token caps per project. An evaluation suite: a golden set per agent, the injection set, and a comparison report between two models or two prompt versions that gates a release.
- **Proof:** the suite run with the scripted model in the gate; a comparison report from a local model.
- **Effort:** M to L. **Migration:** M11. **Needs:** the hosted-model choice, if any.

### P1-10 ASVS 5.0.0 Level 2 walk
- **Closes:** V2, V3, V5, V6, V7, V9, V11, V14, V15, V16
- **Build:** all 253 Level 1 and 2 requirements walked, one matrix row each, then the gaps fixed: sign-in throttling per client, cookie prefix, password checks against common and breached lists (an offline list for air-gapped installs), expiring initial passwords, inactivity timeout and a session list (M12), token type and audience, a key-management policy and cryptographic inventory, refused permissions logged, upload scanning as an option.
- **Proof:** a test per requirement fixed; the walk's rows in the matrix.
- **Effort:** L. **Migration:** M12.

### P1-11 Secure development and release
- **Closes:** PO.1, PO.2, PO.3, PO.4, PO.5, PS.2, PS.3, PW.1, PW.2, PW.4, PW.5, PW.6, PW.7, PW.8, PW.9, RV.1, RV.2, RV.3, E8, E10
- **Build:** written security requirements, CODEOWNERS, a threat model, and a filled-in `SECURITY.md`. A release that runs the gate, produces a CycloneDX 1.7 SBOM for the API, the web app and both images, signs images with provenance attached, and archives each release. Workflow permissions set; static analysis in the gate; the Update Server brought to the same lint, audit and release steps. Remediation time frames for vulnerable components; a root-cause note template.
- **Proof:** a release dry run on a test tag whose signature and SBOM verify.
- **Standard:** NIST SSDF v1.1 (SP 800-218).
- **Effort:** M. **Needs:** contact, response time, support period. **Depends on:** P0-1, P0-14.

### P1-12 Update and license trust
- **Closes:** E11, E12
- **Build:** a key hierarchy (a root that signs role keys for licenses, packages and bundles), key revocation delivered in a bundle, an expiry on bundles, the signer behind the KMS interface that exists but is not wired in. Offline license revocation through bundles.
- **Proof:** a bundle signed by a revoked key is refused; an expired bundle is refused; old bundles and licenses still verify.
- **Effort:** L. **Depends on:** P0-14.

## 7. P2: future-proofing

### P2-1 Crypto-agility
- **Closes:** F2
- **Build:** an algorithm identifier in every signed or encrypted format (license, package, bundle, audit checkpoint, evidence hash, stored secret), a registry of accepted algorithms in configuration, and verification that reads the identifier. A second signature scheme can then sit beside Ed25519; a hybrid with ML-DSA (FIPS 204) is added only after checking what the installed library supports.
- **Proof:** a test scheme added in configuration verifies new data while old data still verifies.
- **Standard:** ASVS 5.0.0 V11.2.2; NIST IR 8547.
- **Effort:** L. **Depends on:** P0-6, P0-11, P1-12.

### P2-2 Quantum-vulnerable cryptography on targets
- **Closes:** PQ1, PQ2, PQ3, PQ4, PQ5, PQ6
- **Build:** an inventory per target of key-exchange groups, certificate keys and signature algorithms, token algorithms and SSH algorithms; each marked against IR 8547's dates (deprecated after 2030, disallowed after 2035); a report section for it. Informational, not a vulnerability rating.
- **Proof:** lab servers with classical-only and hybrid configurations.
- **Effort:** M to L. **Depends on:** P1-1, P1-7.

### P2-3 Plugin interface
- **Closes:** PL1, PL2, PL3, PL4
- **Build:** a target-type registry in place of the enum (M13), an adapter contract an engine implements, checks that can arrive as registry entries in a signed package, and a documented, versioned contract with a sample plugin.
- **Proof:** a sample target type and engine added in a test with no edit to core files.
- **Effort:** L. **Migration:** M13. **Depends on:** P1-1.

### P2-4 Feeds and standards as packages
- **Closes:** F6, F1d
- **Build:** scheduled feed builds on the Update Server (CVE, known-exploited, EPSS, ATT&CK, CWE), each with its source, version, date and licence; the standards registry's files delivered in the `taxonomy` package, online and in offline bundles.
- **Proof:** a new standard file installed from a bundle on an air-gapped lab instance maps findings.
- **Effort:** M. **Depends on:** P1-2.

### P2-5 Governance documents
- **Closes:** F5, F7, F8
- **Build:** `docs/adr/` with a template and the decisions already taken written up from the plan documents; a deprecation policy for the API, the formats and the engine versions; `docs/standards-watch.md` with a quarterly checklist, an owner and a primary source per standard, starting from the table in the matrix's section 2.
- **Effort:** M.

### P2-6 AI targets, second set
- **Closes:** LLM04:2026, LLM05:2026, LLM07:2026, LLM09:2026, ASI02, ASI03, ASI04, ASI05, ASI06, ASI07, ASI08, ASI09, ASI10
- **Build:** multi-turn and agent-level probes where a black-box test can show something (tool misuse, memory poisoning, inter-agent messages, code execution, retrieval); the rest recorded as review items for a person, with the reason.
- **Effort:** L. **Depends on:** P1-8.

### P2-7 Remaining rows
- **Closes:** C9, D10, M-115-5
- **Build:** the Update Server's draft generator behind the same provider interface with a prompt log and a spend cap; report strings checked for a missing translation; the report states that network exploitation beyond a proof was not carried out.
- **Effort:** M.

## 8. Order of work

1. **Before anything else:** the ADR folder and template from P2-5 (a day), so each decision below is recorded as it is taken. This is the one item taken out of tier order.
2. **P0, in this order:** P0-1, P0-2, then P0-3 and P0-4 (authorization and scope), P0-5 (safe mode), P0-6 to P0-8 (evidence, sign-off, traceability), P0-9 (AI boundary), P0-10 to P0-12 (keys, encryption, access), P0-13 (privacy), P0-14 (release integrity). Stop for review.
3. **P1:** P1-1 and P1-2 first, because scoring, reports, coverage and AI targets all build on the two registries; then P1-3 to P1-5; then P1-6 to P1-9; P1-10 to P1-12 can run beside them. Stop for review.
4. **P2:** P2-1, P2-4, the rest of P2-5, P2-2, P2-3, P2-6, P2-7. Stop for review.

Sizes, as estimates only: P0 is two S, nine M and two L packages plus one M to L; P1 is four M and seven L plus one M to L; P2 is three M and three L plus one M to L. At the matrix's scale (M up to a week, L more than a week) P0 is roughly ten to fourteen weeks of work, and the whole roadmap is most of a year for one engineer. The quarterly standards watch runs from the first quarter of 2027 whatever the build's progress.

## 9. What each commit carries

- The code and its tests, run with `tools/gate.sh`, and the gate's result in the commit message.
- The matrix row or rows it changes: new status, new evidence line, the date.
- An ADR if a design choice was made, quoting the clause that drove it.
- A changelog entry; a line in the upgrade notes if an installation has to do something.

## 10. Risks in this plan

- **The CI lock.** Until it is lifted, the only gate is the one run in a session; a commit pushed from elsewhere is unchecked.
- **M6, the re-encryption.** A failed run must leave data readable. It is rehearsed on a copy and can resume.
- **P1-1 touches about 168 emit sites.** Done family by family with snapshot tests of today's findings, so a regression shows as a changed snapshot.
- **Standards move during the build.** WSTG v5, SSDF v1.2, SARIF 2.2, CycloneDX 2.0 and a possible PCI DSS revision are all in progress. The registry (P1-2) is what makes each a data update; until it lands, a new version means a code change.
- **Texts I could not read.** PCI DSS 11.4, ISO Annex A and PP 33/2026 are built only from the text you supply.

## 11. Where Phase 3 stopped (12 December 2026)

The matrix's rows say, at HEAD, what each requirement has and what it still lacks. This section says what is left, and what waits for you.

**Built.** Every P0 and every P1 package. Of P2: P2-1, P2-2, P2-3 without M13, P2-4 and P2-5, and P2-7 in part (C9 and D10 are met; M-115-5 stays partial). Open rows: P0, 26 partial; P1, 79 partial; P2, 13 partial and 14 missing. No P0 or P1 row is missing.

**Not built.** P2-6, AI targets, second set. Thirteen of the fourteen missing rows wait on it: LLM04, LLM05, LLM07 and LLM09 of 2026, and ASI02 to ASI10.

**Waiting for your approval.** M13 (P2-3): the target type from a database enum to a text column checked against the registry. It was asked for twice during the build and not answered. Row PL1, the fourteenth missing row, stays missing until it is.

**Measured once, not finished.** P1-5 ran OWASP Benchmark once, with each round stopped at 15 minutes, so its injection tests hardly ran (row B5b). A run without that limit is still owed, and no target has a baseline entry or floors yet.

**Defaults chosen during the build, for you to confirm or change.** Each is a setting.

| Where | What was chosen | Setting |
|---|---|---|
| Sessions (P1-10) | A session ends after 60 minutes without use, and after 8 hours at most | `RS_SESSION_IDLE_MINUTES`, `RS_SESSION_TTL_MINUTES` |
| Sign-in (P1-10) | 30 failed sign-ins per client address in 15 minutes; people behind one address share the count; off in the Coolify stack | `RS_SIGN_IN_CLIENT_FAILURES`, `RS_SIGN_IN_CLIENT_WINDOW_MINUTES` |
| Passwords (P1-10) | The system check warns until an operator's password list is installed | `RS_PASSWORD_LIST_DIR` |
| Uploads (P1-10) | No scanner is shipped; an operator's command runs on each upload, with no limit on how many run at once | `RS_UPLOAD_SCAN_COMMAND` |
| SSH services (P2-2) | The scanner's own identification line is not sent unless switched on | `RS_SCAN_SSH_IDENTIFICATION` |
| Signatures (P2-1) | Ed25519 alone, until an installation asks for ML-DSA-65 beside it | `RS_SIGNATURE_SCHEMES` |

**Missing in the ASVS annex.** V6.5.2: recovery codes are stored as SHA-256, not with a password hash. V16.1.1: there is no inventory of the logs.

**Session records (13 December update).** Sign-in removes session records that ended more than 30 days ago. An hourly sweep also removes up to 5,000 such records across accounts, including those whose owners never sign in again.

**Update Server, second signing key.** As built: once a second key is set, a revocation list must carry both signatures; a role's first key stays Ed25519; `GET /v1/keys` lists the Ed25519 keys only; the second key is read from a file, not from a variable; the console's pages were not changed for it. The Update Server does not yet build or check the check entries (`checks.yaml`) that P2-3 lets a release of the Nuclei templates carry.

**Dates.** The 28 entries of `deploy/image-scan-exceptions.yaml` end on 31 January 2027.

**What only you can supply** (section 3) is all still open, and the documents mark the gaps `[OWNER TO FILL]`: `SECURITY.md`, `.github/CODEOWNERS`, and in `docs/security/` the key-management policy, the cryptographic inventory, the threat model, the design reviews and the secure-development document.
