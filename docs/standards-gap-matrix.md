# Standards gap matrix

Phase 1 audit of RiftScope and its Update Server against the standards baseline and workstreams A to F. Read-only: no code was changed, no scan or test was run, no host outside this repository's own files was touched except the standards bodies' public pages.

- Audited: RiftScope at commit `3e3bb58`, Update Server at commit `bbd202c`, on 11 December 2026.
- Owner decisions of 11 December 2026 are applied: not sold in the EU; SaaS is one stack per customer firm; network testing is in scope. The plan that follows from this matrix is `docs/standards-roadmap.md`.
- Each row is one requirement: its standard reference, a status, evidence as `file:line`, what is absent, an effort and a priority.
- This document records a mapping and its evidence. It makes no statement that the product satisfies any standard; that judgement belongs to an assessor.

## 1. How to read this

**Status.** *met*: code at HEAD enforces it (a test is cited where one exists). *partial*: some of it is enforced; the Gap column says exactly what is not. *missing*: nothing found. *not applicable*: with the reason. Statuses come from reading code, not from the README or from comments. Nothing was executed, so a row marked "read from code, not reproduced" describes a path that was traced but not exercised.

**Evidence.** Paths are relative to the RiftScope repository root. Evidence in the Update Server repository is written `UpdateServer:path:line`. Each citation was opened and checked against the claim. A test file cited without a line was confirmed to exist only.

**Effort.** S: up to a day. M: up to a week. L: more than a week.

**Priority.** P0: safety and legal. P1: standards coverage. P2: future-proofing.

**Decisions already taken.** Some rows describe behaviour the owner decided earlier (one approver by default; an engagement approved once for several rounds). They are recorded as facts because an assessor will ask about them, not reopened.

### Summary

| | met | partial | missing | not applicable | total |
|---|---|---|---|---|---|
| All rows | 33 | 122 | 42 | 3 | 200 |

Rows that are partial or missing, by priority:

| Priority | partial | missing | total |
|---|---|---|---|
| P0 | 31 | 6 | 37 |
| P1 | 80 | 15 | 95 |
| P2 | 11 | 21 | 32 |

### What an assessor would raise first

These are the P0 rows that matter most, in one place.

1. **No automated gate is running.** Every GitHub Actions job ends unstarted because of an account billing lock, and `main` is unprotected (CI-0, PS.1). The tests, the dependency audit and the benchmark exist but none has run.
2. **A finding cannot yet be traced to the standard version it was issued under.** A finding stores a CWE and a 2021 category; every other mapping is computed when shown, and a report stores no standard version (TR1, F1c).
3. **Evidence and reports carry no integrity proof.** Request/response proof has no hash and is replaced by the next scan; a report's bytes have no stored digest; the audit chain can be recomputed by the database owner (A7, A8, D5b).
4. **The authorization record can drift from the signed document**, and the test window can be moved with an API token (A1b).
5. **No sign-off gates a report.** An open, high-confidence finding goes in the body, and imports count as established without proof (C3, B2).
6. **A local model's refusal can route a document section to a hosted model** although the project's switch says it must not leave (C4b). Traced in code, not reproduced.
7. **Findings and evidence are stored unencrypted, and one secret signs sessions and protects stored credentials**; the two services most exposed to targets hold that secret (E3, V13).
8. **Privacy controls are thin**: one retention period, no erasure of a person, no breach workflow (E7a to E7c).
9. **The product image ships with no trust anchor and with the vendor's signing tools inside**, and the air-gapped image tarball is unauthenticated (E11b, E10b).
10. **Vulnerability handling is a placeholder**: `SECURITY.md` has no contact and no response time, and no support period is declared (PO.2, RV.1, RV.2).

## 2. Standards baseline

Each standard's primary source was read on 11 December 2026. "Listed" is the version named in the task.

| Standard | Listed | Current at the primary source | Differs | Source read |
|---|---|---|---|---|
| PTES | no version | "v1.0", undated; no later version found | no | pentest-standard.org returned HTTP 503 on every attempt; read from the project's own documentation repository on GitHub (a mirror). Whether it is still maintained could not be confirmed |
| NIST SP 800-115 | 2008 | Final, 30 September 2008; no revision, draft or withdrawal note | no | csrc.nist.gov/pubs/sp/800/115/final |
| OWASP WSTG | v4.2; v5 in development | v4.2 stable; "We are currently developing release version 5.0" | no | owasp.org/www-project-web-security-testing-guide |
| OWASP Top 10 | 2025 | 2025, final | no | owasp.org/Top10/2025 |
| OWASP API Security Top 10 | 2023 | 2023; no newer edition announced | no | owasp.org/API-Security |
| CWE | no version | **5.0, with Schema 8.0, 28 October 2026**, announced with breaking changes to its XML and JSON; 4.21 was issued the same day for Schema 7.x readers. Latest Top 25: 2025 | n/a | cwe.mitre.org/data, cwe.mitre.org/news |
| MITRE ATT&CK | v20 | **v20.1** (v20 released 13 October 2026) | point release | attack.mitre.org/resources/versions |
| OWASP Top 10 for LLM Applications | 2026 | 2026, published 3 August 2026. **The items are renumbered from the 2025 list**: LLM03 is now Excessive Agency, LLM04 Supply Chain, LLM05 Data and Model Poisoning, LLM06 Unbounded Consumption, LLM07 Misinformation, LLM08 Hidden Context Exposure (new; System Prompt Leakage is gone), LLM09 Vector and Embedding Weaknesses, LLM10 Improper Output Handling | same edition; any 2025 ID from LLM03 on is wrong | genai.owasp.org/top-10-for-llm-applications-2026 (item list read on two pages) |
| OWASP Top 10 for Agentic Applications | 2026 | "for 2026", published 9 December 2025 (ASI01 to ASI10) | no | genai.owasp.org |
| OWASP AI Testing Guide | v1 | Version 1, 26 November 2025 | no | owasp.org/www-project-ai-testing-guide |
| CVSS | v4.0, v3.1 alongside | v4.0, specification document v1.2 (18 June 2024); no v4.1 | no | first.org/cvss |
| EPSS | no version | **Model v5**, publishing since 15 June 2026; scores shift at that date | n/a | first.org/epss/data |
| CISA KEV | no version | Catalogue version 2026.12.10. **Schema updated 2 September 2026: a new per-entry field `forensicTriage`**; BOD 26-04 replaces BOD 22-01 | format change | cisa.gov/known-exploited-vulnerabilities-catalog |
| PCI DSS | v4.0.1 | v4.0.1 (June 2024). A request for comments ran June to July 2026 "to help determine whether to revise" | no | pcisecuritystandards.org. **The text of Requirement 11.4 could not be fetched** (the document library needs a click-through): its sub-requirements must be quoted from the licensed document before D7a is built |
| ISO/IEC 27001 | 2022 | 2022 (third edition) with Amendment 1:2024 | cite with Amd 1:2024 | ISO committee page (iso.org itself returned 403) |
| NIST CSF | 2.0 | 2.0 (CSWP 29, 26 February 2024) | no | csrc.nist.gov |
| OWASP ASVS | 5.0 | 5.0.0, 30 May 2025 (253 requirements at Levels 1 and 2) | no | github.com/OWASP/ASVS, tag v5.0.0 |
| NIST SSDF | SP 800-218 | v1.1, 3 February 2022. Rev. 1 (SSDF v1.2) is an initial public draft of 17 December 2025, not final | no | csrc.nist.gov |
| EU Cyber Resilience Act | readiness, if sold in the EU | Regulation (EU) 2024/2847; Article 14 (reporting) has applied since 11 September 2026, the rest applies from 11 December 2027 | not applicable | eur-lex.europa.eu. The owner stated on 11 December 2026 that the product is not sold on the EU market, so no row maps to it |
| NIST IR 8547 | no version | **Final, 27 October 2026** (it was a draft until then): quantum-vulnerable public-key cryptography "deprecate[d] ... after 2030 and disallow[ed] ... after 2035" | now final | csrc.nist.gov/pubs/ir/8547/final |
| FIPS 203, 204, 205 | named | All final, 13 August 2024. FIPS 206 (FN-DSA) and an HQC standard are not yet published as drafts | no | csrc.nist.gov |
| CycloneDX | no version | v1.7 (ECMA-424, second edition, December 2025); 2.0 announced, not released | n/a | cyclonedx.org, ecma-international.org |
| SARIF | no version | 2.1.0 (OASIS Standard). 2.2 is a committee specification draft whose public review closed 18 November 2026 | n/a | docs.oasis-open.org |
| GDPR | named | No amendment in force to Articles 5, 17, 30, 32 or 33; the Digital Omnibus is a proposal | no | European Parliament legislative observatory |
| Indonesia UU PDP | named | Law 27/2022; its adjustment period ended 17 October 2024. An implementing regulation (PP 33/2026, effective 16 January 2027) is reported by the press and already noted in `api/app/compliance.py:100`; **it could not be verified on an official source** (the government portals were unreachable) | n/a | jdih.komdigi.go.id (in Indonesian) |

Not in the task's list, found while checking: SLSA is at v1.2; OWASP has a draft "Autonomous Penetration Testing Standard" that `docs/guide/using.md` already compares the product against.

### System map

| Area | What it is | Where |
|---|---|---|
| Scan engine | Built-in checks registered by test class; a scoped HTTP client that vets every request; a crawler; a headless browser | `api/app/scanning/checks.py`, `transport.py`, `crawl.py`, `render.py`, `runner.py` |
| External engines | Nuclei and ZAP as subprocesses behind an egress proxy; templates screened before use | `api/app/scanning/engines.py`, `egress_proxy.py`, `nuclei_screen.py`, `zap.py` |
| Other targets | Static analysis of Android and iOS apps; a TCP sweep of hosts and ranges | `api/app/apk/`, `api/app/ipa/`, `api/app/scanning/netscan.py` |
| Authorization | Project (Rules of Engagement, window, switches), target ownership proof, the gate, plan approval, the kill switch | `api/app/gate.py`, `verification.py`, `scanning/approval.py`, `scanning/killswitch.py` |
| AI layer | Providers, three seats, proposal agents, director, composer, Ask, an MCP endpoint for outside agents | `api/app/ai/`, `api/app/agent_tools/`, `api/app/agent_mcp.py`, `api/app/scanning/composed.py` |
| Findings | Normalized at store, fingerprinted, scored, triaged; proof as request/response exchanges | `api/app/scanning/normalize.py`, `api/app/models.py`, `api/app/triage.py` |
| Standards data | Top 10 lists as JSON; controls and the WSTG catalogue as Python | `api/app/standards/`, `api/app/top10.py`, `api/app/compliance.py`, `api/app/methodology.py` |
| Reports | One dataset to PDF, DOCX, JSON, SARIF and tracker formats; draft and release | `api/app/reporting/`, `api/app/sarif.py` |
| Auth and tenancy | Passwords, TOTP, OIDC, SAML, API tokens; five roles; organization scoping in the API layer | `api/app/security.py`, `rbac.py`, `scoping.py`, `second_factor.py` |
| Storage | PostgreSQL for everything, files as bytes; secrets encrypted with a derived key | `api/app/models.py`, `api/app/crypto.py`, `deploy/backup.sh` |
| Updates and licensing | The Update Server signs definition packages, bundles and licenses (Ed25519); the product verifies them offline | `api/app/offline/`, `UpdateServer:libs/riftdefs/`, `UpdateServer:server/` |
| Build and release | CI workflows, a tag-driven image release, compose files for connected and air-gapped installs | `.github/workflows/`, `deploy/`, `compose.yaml` |

## 3. Workstream A: engagement safety

How a scan is authorized today: the project row is the authorization record (Rules of Engagement document with its SHA-256, who signed, when, one test window, and switches for what is permitted). `gate.evaluate_target` is asked at plan, at approval, at start and every two seconds while a scan runs (`api/app/gate.py:147`). Every built-in request passes `ScopedHttpClient._vet` (`api/app/scanning/transport.py:2516`); Nuclei and ZAP are subprocesses held to an egress proxy that dials only vetted addresses (`api/app/scanning/egress_proxy.py:457`); the browser's requests are admitted one by one (`api/app/scanning/render.py:856`).

| ID | Requirement | Standard reference | Status | Evidence | Gap | Effort | Priority |
|---|---|---|---|---|---|---|---|
| A1a | A recorded authorization per engagement: who approved, what scope, what dates | PTES Pre-engagement Interactions; NIST SP 800-115 §6.5 and Appendix B | met | `api/app/authorization.py`, `api/app/models.py` (`Authorization`), `api/alembic/versions/0078_authorizations.py`, `api/app/gate.py`, `api/tests/test_authorization.py`, `docs/adr/0005-authorization-record.md` | Each activation records a version: the signatory (name, title, organization, contact, date), the window, the hours of the day, the targets in scope, the hosts out of scope, the techniques permitted, an emergency contact, data-handling terms, and the signed document with its SHA-256. The gate refuses with no version in force. What a person must still do: enter the terms as the document has them (the product does not read the document), and the emergency contact and data-handling terms may be left empty. A rate ceiling and sign-in hosts are stored and enforced with P0-4 (rows A3, A2c) | M | P0 |
| A1b | The recorded scope and dates cannot drift from the signed document | NIST SP 800-115 §7.2 ("The plan or ROE should be followed unless specific permission to deviate has been obtained, normally in writing, from the original signatory or individual in command") | met | `api/app/routers/projects.py` (`_hold_to_authorization`, `amend_authorization`), `api/app/authorization.py` (`exceeded`, `stored_document_intact`), `api/app/scanning/approval.py`, `api/app/scanning/dispatch.py`, `api/tests/test_authorization.py` | On an active project a change beyond the version in force is refused until an amendment is recorded: the next version, by a signed-in person, with the written permission as its document. An API token can only narrow, and can neither activate nor amend. The gate compares the project with the record whatever wrote the row, and the document is hashed again at approval and at start. Versions are append-only (database triggers). Limits: a database superuser can disable a trigger (row A7, P0-6); the fixtures of older tests write records for rows they put straight into the database (`api/tests/conftest.py`), which the tests of the record itself do not use | M | P0 |
| A2a | Scope allowlist enforced inside the engine, for every path that sends traffic | Owner requirement A; NIST SP 800-115 §7.2 | met | `api/app/scanning/transport.py:2516`, `api/app/scanning/egress_proxy.py:457`, `api/app/scanning/render.py:856`, `api/app/scanning/transport.py:3031`, `api/tests/test_scope_hardening.py:362` | No path relies on a UI or API check alone. Redirects are not followed; sends are pinned to the vetted address | none | n/a |
| A2b | Sub-engines cannot leave scope even if they ignore the proxy | Owner requirement A | partial | `deploy/worker-egress.sh:21`, `api/app/scanning/egress_proxy.py:457` | Nuclei and ZAP are held to the proxy by a flag; the firewall rule that would back it is a manual, IPv4-only script that compose does not apply. Inside an HTTPS tunnel the proxy sees no path or method, so excluded paths rest on ZAP's own configuration | M | P0 |
| A2c | Hosts that receive traffic are all authorized | PTES Pre-engagement Interactions | partial | `api/app/scanning/transport.py:2411`, `api/app/config.py:204`, `api/app/config.py:192` | Up to five single-sign-on hosts named in a login's settings receive browser sign-in traffic with no ownership proof. The installation's denied-networks list is empty by default, so one Lead's "allow private addresses" opens internal ranges, the platform's own network included. `RS_SCAN_ALLOW_ENV_PROXY` drops address pinning | M | P0 |
| A3 | Rate limits | NIST SP 800-115 Appendix B §5 (testing execution) | partial | `api/app/scanning/settings.py:51`, `api/app/scanning/transport.py:2529`, `api/app/scanning/target_rate.py:15` | Defaults of 2, 4 and 8 requests a second, hard cap 50. No ceiling in the authorization record; any Tester may plan up to the cap. Over HTTPS, Nuclei and ZAP pace themselves. The shared clock is per process, so the API's retests and the worker add up | S to M | P0 |
| A4 | Kill switch | Owner requirement A | met | `api/app/routers/system.py:139`, `api/app/scanning/engines.py:892`, `api/tests/test_scan_queue.py:201`, `api/app/routers/projects.py:589`, `api/app/gate.py:57`, `api/tests/test_project_halt.py:135`, `docs/adr/0006-project-halt.md` | None open. A global switch, a halt of one project that a named person lifts (SP 800-115 §7.1 and Appendix B 3.2, quoted in ADR 0006) and a per-scan stop, each audited; in-flight requests, tunnels and subprocesses are stopped within seconds. A halt of one target alone is not offered (ADR 0006, Consequences) | S | P0 |
| A5 | Safe mode by default: non-destructive checks only | Owner requirement A; NIST SP 800-115 §5.2 | partial | `api/app/scanning/transport.py:1925`, `api/app/scanning/nuclei_screen.py:400`, `api/tests/test_destructive.py:40` | Enforced by HTTP method and a destructive-class registry at the transport, not by a per-check impact rating. Without the opt-in a default scan still sends sign-in POSTs, one logout of a spare session, POSTs to functions a person marked as read-only, and GET injection probes (the default intensity is Active). A state-changing GET with no action word in its path is requested | M | P0 |
| A6 | Higher-impact actions need explicit, logged approval | Owner requirement A | partial | `api/app/routers/projects.py` (`amend_authorization`, `authorize_destructive`), `api/app/scanning/approval.py` (`plan_hash`), `api/tests/test_authorization.py`, `api/tests/test_destructive.py` | On an active project, permitting proof, port scans, private addresses, model-written requests or destructive testing now takes an amendment with its document, by a signed-in person, in the audit log with the version and the document hash; the destructive grant stays a separate act on top. A scan approval's audit entry holds the plan's SHA-256 and the authorization version. Left open: on a draft the switches are ordinary updates until activation records them; a second approver is off by default (a decision already taken); an engagement pre-approves up to 20 rounds | S | P0 |
| A7 | Tamper-evident audit log | ASVS 5.0.0 V16.4.2 ("logs are protected from unauthorized access and cannot be modified") | partial | `api/app/audit.py:51`, `api/alembic/versions/0002_phase1_engagement_authorization_core.py:265`, `api/app/audit_forward.py:53`, `api/tests/test_audit.py:27` | A SHA-256 hash chain with append-only triggers, and good event coverage. The chain is unkeyed and unsigned: the database owner (the application's own role) can disable the trigger, edit a row and recompute every later hash, and the verify route still passes. Forwarding is off by default; no external anchor; no scheduled verification | M | P0 |
| A8 | Evidence stored with timestamps and hashes | NIST SP 800-115 §7.4.1, §7.4.2; PTES Reporting | partial | `api/app/models.py:1269`, `api/app/scanning/runner.py:4653`, `api/app/attachments.py:86` | SHA-256 at upload for authorization documents and attachments. No hash on request/response exchanges, screenshots, request-log rows or stored reports; no hash is checked on read. An exchange's time is when the finding was stored, not when the request was sent. A newer scan deletes and replaces a finding's exchanges; bodies are masked and cut to 16 KiB; the request log is purged after 180 days (`api/app/config.py:197`). Needs a schema migration | M | P0 |
| A9 | A retest sends traffic only under an approval | Owner requirement A | partial | `api/app/routers/findings.py:1201`, `api/app/scanning/retest.py:584` | A direct retest is gate-checked and GET-only but needs no plan approval | S | P1 |
| A10 | The authorization record outlives the project's data | NIST SP 800-115 §7.4.2 ("Maintaining accurate records for an assessment provides an organization with an audit trail") | met | `api/app/routers/projects.py` (`remove_project`), `api/app/routers/authorizations.py`, `api/tests/test_authorization.py`, `api/tests/test_projects.py` | Deleting a project keeps every version of its authorization and the documents they were recorded with; the deletion's audit entry counts them, and `GET /api/authorizations?deleted=true` lists them for whoever reads the audit log. Not yet there: a page for those records (the API only), and a retention period after which they go (P0-13). The clause cited for this row at the audit (§7.4.4, which is about destroying data) was the wrong one; §7.4.2 is the one on keeping records | S | P0 |

## 4. Workstream B: check quality and scoring

How a check becomes a finding: a built-in check is a Python function registered by test class (`api/app/scanning/checks.py:4098`); about 168 places across 38 modules emit a finding with its title, severity, confidence, CWE, Top 10 code and CVSS 3.1 vector written inline (`api/app/scanning/normalize.py:33`). A profile and an intensity pick check lists that are written in code (`api/app/scanning/planner.py:156`). At store, a CVSS 4.0 vector is proposed by translating the 3.1 one (`api/app/scanning/runner.py:4488`) and a person confirms it (`api/app/routers/findings.py:1162`).

| ID | Requirement | Standard reference | Status | Evidence | Gap | Effort | Priority |
|---|---|---|---|---|---|---|---|
| B1a | Every check is a versioned module with an ID | Owner requirement B | partial | `api/app/scanning/checks.py:4098`, `api/app/models.py:1027` | Checks are functions. The ID is the test class (per function, not per rule). No check version exists, and a finding does not record the version of the check or definitions that produced it | L | P1 |
| B1b | Check metadata: CWE, mapped standard IDs, CVSS vector | CWE; OWASP Top 10; WSTG; ATT&CK; CVSS | partial | `api/app/scanning/normalize.py:33`, `api/app/scanning/zap_rules.py:44`, `api/app/apk/rules.py:49` | CWE, a Top 10:2021 code and a CVSS 3.1 vector are written at each emit site. WSTG and API Top 10 are derived later; ATT&CK is absent. ZAP rules carry an id and a name only; APK rules have no CVSS | L | P1 |
| B1c | Check metadata: safe-mode flag | Owner requirement B | missing | `api/app/scanning/planner.py:156`, `api/app/enums.py:345` | Implied by the planner's lists and the destructive-class enum; no flag on the check | M | P0 |
| B1d | Check metadata: references | Owner requirement B | partial | `api/app/scanning/engines.py:373` | Nuclei, ZAP and IPA results carry references; built-in checks do not | M | P1 |
| B2 | No finding without reproducible evidence | PTES Reporting; NIST SP 800-115 §8.2 | partial | `api/app/scanning/runner.py:1944`, `api/app/scanning/runner.py:4548`, `api/app/routers/finding_import.py:114` | Up to three request/response exchanges are kept per finding, but no gate requires one: proof is attached best-effort, past a per-scan cap a finding is stored without it, and manual, imported and CVE-match findings need none. An imported finding counts as established whatever its source's confidence (`api/app/triage.py:128`) | M | P0 |
| B3 | A confidence level on every finding | Owner requirement B | met | `api/app/models.py:938`, `api/app/enums.py:211`, `api/app/triage.py:128` | Low, medium, high; never null. Nuclei and Nessus results are fixed at medium. No written rubric | S | P1 |
| B4a | Profiles are declared as data | Owner requirement B | missing | `api/app/scanning/planner.py:156`, `api/app/enums.py:333` | An enum and dictionaries in code | M | P1 |
| B4b | Quick means CVSS 7.0 and above | CVSS v4.0 (High 7.0 to 8.9, Critical 9.0 to 10.0) | partial | `api/app/scanning/planner.py:156`, `api/app/scanning/planner.py:973`, `api/tests/test_quick_floor.py:71` | Quick is a severity-label floor of High plus a short exclusion list; no CVSS threshold. For Nuclei and ZAP the tool's own label is used | S | P1 |
| B4c | Focus is limited to functions listed in a spec document | Owner requirement B | partial | `api/app/scanning/focus.py:46`, `api/app/schemas.py:749`, `api/tests/test_focus_scope.py:88` | Enforced in the engine: approved catalogue functions are required, nothing is crawled, off-scope checks are dropped. But `focus_only: false` switches it off, host-level checks run if named, and nothing holds it at the egress. Functions can also come from a recorded session, not only a document | M | P1 |
| B5a | Precision and recall measured against lab apps | Owner requirement B | partial | `tools/benchmark/score.py:282`, `tools/benchmark/targets/juice-shop.yaml:1` | Targets: Juice Shop, DVWA, VAmPI, DVGA, Gitea, an in-house stand-in, and three hardened twins. Counts are kept (found, in reach, false reports); neither rate is computed. Recall's denominator is the set a scan is marked able to reach (21 for Juice Shop). Nuclei templates are not measured | M | P1 |
| B5b | crAPI and OWASP Benchmark are among the targets | Owner requirement B | missing | `tools/benchmark/targets/juice-shop.yaml:1` (directory listing: neither is present) | Not present | M | P1 |
| B5c | The build fails on a regression | SSDF PW.8 | partial | `tools/benchmark/run.py:346`, `.github/workflows/benchmark.yml`, `.github/workflows/release.yml`, `api/tests/test_gate_script.py` | The gate now also runs on every pull request for the benchmark's own application and its hardened twin, and a release publishes nothing before the CI workflow and that short set pass; the full set stays nightly. Two things keep this partial: the workflows have not run (see CI-0), and `baseline.json` has no entry for the two short-set targets, so until one is recorded the short set is held only to "no unjudged finding" | S | P0 |
| SC1 | CVSS v4.0 with the full vector stored | CVSS v4.0 specification v1.2 | partial | `api/app/models.py:993`, `api/app/scanning/runner.py:4488`, `api/app/scanning/cvss4.py:65` | Vector and score are stored for every source. The vector is a mechanical translation of the 3.1 one, or one of five templates by severity when there is none (ZAP, manual, imports), until a person edits it. Tests check two scores, not FIRST's example set. The printed 4.0 score can disagree with the severity label of an unconfirmed finding | M | P1 |
| SC2 | CVSS v3.1 kept alongside | CVSS v3.1 | partial | `api/app/models.py:941`, `api/tests/test_cvss31.py:52` | Kept, with a tested implementation. Empty for ZAP, imported and manual findings. The column accepts 2.0, 3.x and 4.0 vectors but reports label it "3.x" (`api/app/scanning/normalize.py:181`) | S | P1 |
| SC3 | EPSS | FIRST EPSS (model v5) | partial | `api/app/scanning/cve_feed.py:992`, `api/tests/test_epss.py:236` | Looked up when shown, for findings that name a CVE; no column, so the score and model version at the time of the report are not kept. Not in SARIF or JSON, not used in priority | S | P1 |
| SC4 | CISA KEV | CISA KEV catalogue | partial | `api/app/models.py:1013`, `api/app/scanning/runner.py:4483`, `api/tests/test_known_exploited.py:87` | A flag set when a scan stores the finding; raises priority. Manual and imported findings never get it; the date added and the catalogue version are not stored | S | P1 |

## 5. Workstream C: the AI layer

Components: two providers (a hosted one and a self-hosted OpenAI-compatible one) and a built-in rule-based proposer; three seats (planning, run, reading). Most agents write a proposal row that a person approves (`api/app/routers/ai.py:399`). The director only reorders moves the engine already holds. The composer, behind a project switch, writes one request step that `api/app/scanning/composed.py:593` screens, the engine sends, and an oracle in code judges (`api/app/scanning/composed.py:829`). An MCP endpoint gives outside agents read tools and three tools that each leave something waiting for a person.

| ID | Requirement | Standard reference | Status | Evidence | Gap | Effort | Priority |
|---|---|---|---|---|---|---|---|
| C1 | Target output is untrusted data, never instructions | OWASP LLM Top 10 2026 LLM01; Agentic Top 10 ASI01 | partial | `api/app/ai/prompts.py:99`, `api/app/agent_tools/base.py:227`, `api/tests/test_ai.py:92` | Target text is fenced with a per-call nonce on every path and model output is checked against whitelists. The composer's "The case" line carries a crawled path outside the fence (`api/app/ai/composer.py:320`). Only the agent tools break look-alike fences. Injection tests use stub models only | S to M | P0 |
| C2 | The model proposes; a policy engine in code decides by scope and safe-mode rules | LLM03 Excessive Agency (2026); ASI02, ASI03 | partial | `api/app/scanning/composed.py:593`, `api/app/ai/director.py:302`, `api/app/routers/ai.py:399`, `api/app/engagements.py:363` | A model cannot name a host, approve, or file a finding. Inside an engagement, code approves each model-designed round and its plan within the limits a person approved once (`api/app/engagements.py:377`); that is a decision already taken. The planner model picks the intensity with no cap in code. `PUT /ai/settings` is not human-only, so an administrator's API token can switch to a hosted model (`api/app/routers/ai.py:135`) | M | P0 |
| C3 | An AI claim is not a finding until evidence verifies it and a tester signs off | LLM07 Misinformation (2026); ASI09 | partial | `api/app/triage.py:128`, `api/app/reporting/release.py:124`, `api/app/ai/agents/apk_review.py:777`, `api/tests/test_ai_safety.py:737` | A model's "false positive" is never applied by itself. But no sign-off state gates a report: an open, high-confidence engine finding goes in the body, and release checks no review. Confirming a finding is not human-only. One approval of an APK review files up to 60 model findings at the model's own confidence. AI-written fix notes are not always labelled | M | P0 |
| C4 | One provider-agnostic interface, including a local model for the air-gapped build | Owner requirement C | partial | `api/app/ai/providers/__init__.py:61`, `api/app/ai/routing.py:277`, `deploy/docker-compose.offline.yml:59`, `api/tests/test_ai_routing.py:140` | The provider SDK is imported in one file. Vendor model names sit outside the interface (`api/app/ai/routing.py:148`), and the mode enum names a vendor. Only the reading seat can have its own endpoint. The offline compose refuses a hosted model in code; no network rule backs it | M | P1 |
| C4b | A local model's refusal never moves data to a hosted model | LLM02 Sensitive Information Disclosure | partial | `api/app/ai/routing.py:306`, `api/app/design/reader.py:220` | A request the reading seat declines is retried on the next seat, which is hosted when the main mode is hosted. The design reader decides "does not leave" from the first route alone, so a section could go out although the project's switch says no. Read from code, not reproduced; no test covers it | S | P0 |
| C5 | Secrets and personal data redacted before any external call | LLM02; GDPR Art. 5(1)(c), 32; UU PDP | partial | `api/app/redaction.py:196`, `api/app/redaction.py:442`, `api/app/ai/service.py:179`, `api/tests/test_ai_safety.py:332` | Masked: credentials, tokens, cookies, JWTs, e-mail addresses, card numbers, stored target credentials. Not masked: phone numbers, national identity numbers, names. Each caller redacts; there is no single choke point in the provider call. The director and composer paths get a credential scrub only. The reporter sends organisation and project names | M | P0 |
| C6 | Prompts and outputs are logged | Owner requirement C; ASVS 5.0.0 V16.2 | partial | `api/app/models.py:2058`, `api/app/models.py:1637`, `api/app/sweeps.py:96` | Proposals hold model, seat, usage and reviewer but not the prompt or raw output; decisions and steps hold prompt, hash, answer and model. No prompt or template version anywhere; no triggering user on decisions and steps; no retention period for any AI table | M | P1 |
| C7 | An eval suite compares a model or prompt change before release | OWASP AI Testing Guide v1 | partial | `tools/benchmark/compare.py:1`, `tools/benchmark/scripted_model.py:8`, `api/tests/test_director.py:213` | A harness compares AI levels on the benchmark. No prompt versions, no golden set per agent, no injection set run against a real model, no stored run with a real model, no release gate | M to L | P1 |
| C8 | Cost and loop limits on model use | LLM06 Unbounded Consumption (2026) | partial | `api/app/config.py:362`, `api/app/ai/ask/loop.py:38` | Per-call tokens, timeouts and loop bounds are in code. The monthly token and cost caps default to none and are per installation, not per project | S | P1 |
| C9 | The Update Server's draft generator follows the same rules | LLM01; LLM10 Improper Output Handling (2026) | partial | `UpdateServer:server/app/ai.py:88`, `UpdateServer:server/app/services/drafts.py:119` | No target data reaches it; output is validated and never stored or published. No provider interface, no prompt log, no spend cap | S to M | P2 |

## 6. Reporting and standards data

One dataset feeds every format (`api/app/reporting/dataset.py:997`). Standards enter it in three ways: Top 10 categories from JSON files through `top10.shown()` (`api/app/reporting/dataset.py:1066`), controls from Python dictionaries in `api/app/compliance.py`, and WSTG cases from the Python catalogue in `api/app/methodology.py`.

| ID | Requirement | Standard reference | Status | Evidence | Gap | Effort | Priority |
|---|---|---|---|---|---|---|---|
| D1 | Executive summary | PTES Reporting; NIST SP 800-115 §8.2 | met | `api/app/reporting/html.py:1747`, `api/app/reporting/docx_report.py:1877`, `api/tests/test_report_firm.py:411` | A person's summary is optional; sentences made from counts stand in | none | n/a |
| D2 | Scope and methodology statement that names the methodology and its version | PTES; NIST SP 800-115; WSTG v4.2 | partial | `api/app/reporting/i18n.py:182`, `api/app/reporting/i18n.py:462`, `api/app/methodology.py:116` | PTES and NIST SP 800-115 are cited nowhere in the product (grep at HEAD: no match). The report names the Web Security Testing Guide and the API Top 10 without a version; "v4.2" exists only in a constant the web route uses | S | P1 |
| D3 | What was and was not tested | PTES Reporting; NIST SP 800-115 §8.2 | met | `api/app/reporting/html.py:1179`, `api/app/reporting/html.py:758`, `api/tests/test_report_firm.py:553` | Totality table, places not tested, limitations, and the per-case matrix with the cases left to a person. See TR4 for the Top 10 table | none | n/a |
| D4a | Finding: CVSS v4.0 vector | CVSS v4.0 | partial | `api/app/reporting/html.py:1582`, `api/app/reporting/machine.py:150` | In PDF, DOCX, JSON and report SARIF; CSV/XLSX carry the score only; the target-level SARIF (`api/app/sarif.py:150`) has no vector | S | P1 |
| D4b | Finding: CVSS v3.1 alongside | CVSS v3.1 | partial | `api/app/reporting/machine.py:150` | Score and vector in JSON only. The PDF shows a score labelled "3.x" without a vector; DOCX and SARIF have none | S | P1 |
| D4c | Finding: CWE | CWE | met | `api/app/reporting/machine.py:100` | In every format (SARIF: as a tag and a property, see D6) | none | n/a |
| D4d | Finding: mapped controls | PCI DSS, ISO/IEC 27001, NIST CSF | partial | `api/app/compliance.py:147` | Present in every format, but only for the frameworks mapped today (see D7) and only after a person approves a proposed mapping | M | P1 |
| D4e | Finding: evidence | PTES Reporting | met | `api/app/reporting/html.py:1582` | In PDF, DOCX and JSON; left out of SARIF and the tracker export by design | none | n/a |
| D4f | Finding: fix guidance | PTES Reporting | met | `api/app/reporting/mitigation.py:290` | In PDF, DOCX and JSON; SARIF carries one text per rule | none | n/a |
| D4g | Finding: retest status | PCI DSS v4.0.1 Req. 11.4.4 | partial | `api/app/retests.py:73`, `api/app/reporting/html.py:1256` | PDF and DOCX show a status tag and timeline lines; who retested, when, in which round and with what outcome is in JSON only | S | P1 |
| D5a | Export PDF and HTML for people | Owner requirement D | partial | `api/app/enums.py:293`, `api/app/reporting/html_to_pdf.cjs:61` | PDF and DOCX are exported. HTML is only the step before the PDF, not a format a user can export. The DOCX lacks the compliance appendix, rating definitions and CVSS 3 | M | P1 |
| D5b | A handed-over report can be shown to be the released one | NIST SP 800-115 §7.4.3 | missing | `api/app/routers/reports.py:254`, `api/app/reporting/audit_pack.py:176` | No digest of a report's bytes is stored or put in the audit entry, and nothing is signed. The audit pack has per-file SHA-256 but no signature | M | P0 |
| D5c | Untrusted target content is escaped in reports | ASVS 5.0.0 V1.2.1 | met | `api/app/reporting/textsafe.py:43`, `api/tests/test_report_html.py:64` | The PDF fallback starts Chromium with `--no-sandbox` (`api/app/reporting/html_to_pdf.cjs:80`); mitigated by escaping, a CSP and scripts off | S | P1 |
| D6a | SARIF export | SARIF 2.1.0 (OASIS) | partial | `api/app/sarif.py:37`, `api/app/reporting/machine.py:145`, `api/tests/test_sarif.py:69` | 2.1.0 with fingerprints, security-severity and the v4.0 vector. CWE appears only as tags: no `taxonomies`/`taxa`. Tests assert the version string only; no schema validation | M | P1 |
| D6b | JSON export with a versioned, documented schema | Owner requirement D | partial | `api/app/reporting/machine.py:35` | No schema, `meta.version` is a fixed "0.1", the only documentation is a docstring | M | P1 |
| D7a | Mapping to PCI DSS v4.0.1 Requirement 11.4 | PCI DSS v4.0.1 Req. 11.4.1 to 11.4.7 | missing | `api/app/compliance.py:147`, `api/app/compliance.py:255` | PCI DSS v4.0.1 is mapped per finding (17 requirement-level controls), but no 11.x requirement is present: the report cannot say which part of 11.4 an engagement serves (methodology, internal/external, retest of corrected findings, segmentation) | M | P1 |
| D7b | Mapping to ISO/IEC 27001:2022 | ISO/IEC 27001:2022 Annex A | partial | `api/app/compliance.py:148` | 14 Annex A controls mapped by weakness class. Identifiers were checked against reproductions, not the standard's own text (`api/app/compliance.py:25`) | M | P1 |
| D7c | Mapping to NIST CSF 2.0 | NIST CSF 2.0 | missing | `api/app/compliance.py:147` (framework list) | Not present | M | P1 |
| D8 | The two claim words the owner's first rule forbids are never written | Owner rule 1 | partial | `api/app/claims.py`, `api/app/reporting/wording.py`, `api/app/reporting/release.py`, `api/tests/test_claim_words.py`, `docs/adr/0004-claim-words.md` | A test now searches every tracked file, every report string and every control title for the two words in English and Bahasa Indonesia, and a report is not released while text a person wrote for it (finding prose, the report's own sections, the cover text) has one; the refusal names the word and the place. Left open: the release check reads the text as it is now, so a draft generated before a rewording still carries the old sentence (closed when the check's result is stored with the report, P0-8); text a model writes is covered only where a person saved it; a third-party engine's own description is not read; the update server has the same words only in quoted licence notices and gets the same test at its first change | S | P0 |
| D9 | Retest and risk-acceptance states with who and when | PCI DSS v4.0.1 Req. 11.4.4 | partial | `api/app/retests.py:73`, `api/app/routers/findings.py:1309`, `api/tests/test_retests.py:774` | States and permissions exist; an acceptance needs an expiry and an approver. The client's own sign-off is a free-text "on behalf of", not an artefact | S to M | P1 |
| D10 | Standard names and versions agree across report languages | Owner goal 1 | partial | `api/app/enums.py:305`, `api/app/reporting/compliance_text.py:27` | English and Indonesian. A missing string falls back silently; one framework label differs between the two | S | P2 |
| F1a | Each standard is versioned data found by a loader | Owner requirement F | partial | `api/app/top10.py:58`, `api/app/compliance.py:255`, `api/tests/test_standards.py:29` | Only the three Top 10 files are loaded, through a fixed file map. PCI, ISO, ASVS, the regulators and WSTG are Python literals. The JSON has a source and a retrieval date but no version or effective-date field. The ASVS 5.0.0 and BSSN files are read only by tests | L | P1 |
| F1b | Crosswalks keyed on CWE | Owner requirement F | partial | `api/app/top10.py:196`, `api/app/compliance.py:564` | Top 10 is category to CWE list, inverted at load; controls are keyed on a weakness class that falls back to CWE, then to a 2021 category. WSTG is keyed on test class and title words (TR2) | L | P1 |
| F1c | A report keeps the standard version it was issued under | Owner requirement F | missing | `api/app/models.py:1739` | No standard version is stored on the report row or on a finding's mapping (only ASVS has a key per version). An old report keeps its version only because its stored bytes do not change; regenerating uses today's tables. Needs a schema migration | M | P0 |
| F1d | A new standard arrives as a data update, online and offline | Owner requirement F | missing | `api/app/offline/packages.py:59` | The Update Server's `taxonomy` package is recognised and not read | M | P2 |

## 7. Methodology coverage

The product carries its own methodology catalogue: the 97 cases of WSTG v4.2 plus API1 to API10, each with the checks that feed it and a depth ("fully" or "partly"), and a case with no source is shown as a person's to test (`api/app/methodology.py:9`, `api/app/methodology.py:438`). The catalogue rates almost every source "partly" (`api/app/methodology.py:50`). The rows below judge whether a category's core cases have an implemented check that keeps evidence; whether a finding can be traced back to the standard ID is judged separately in rows TR1 to TR5, and that gap applies to every row here.

| ID | Requirement | Standard reference | Status | Evidence | Gap | Effort | Priority |
|---|---|---|---|---|---|---|---|
| M-PTES | The seven PTES sections are each covered by a recorded step | PTES (pre-engagement, intelligence gathering, threat modelling, vulnerability analysis, exploitation, post-exploitation, reporting) | partial | `api/app/engagements.py:1`, `api/app/scanning/crawl.py:1`, `api/app/scanning/tactics.py:20`, `api/app/reporting/generate.py:1` | Pre-engagement, intelligence gathering, vulnerability analysis and reporting have steps. Threat modelling exists only where a design document is read. Exploitation stops at a proof tier by design; post-exploitation is not done. The report does not say which PTES sections were and were not carried out (see D2) | M | P1 |
| M-115-1 | Network discovery | NIST SP 800-115 §4.1 | partial | `api/app/scanning/netscan.py:30` | TCP connect on a few ports; no ICMP, ARP or UDP; ranges up to 1,024 addresses | M | P1 |
| M-115-2 | Port and service identification | NIST SP 800-115 §4.2 | partial | `api/app/scanning/netscan.py:10`, `api/app/scanning/netscan.py:386` | TCP only; a service is known by its banner or assumed from its port; no UDP, no OS fingerprint | M | P1 |
| M-115-3 | Vulnerability scanning | NIST SP 800-115 §4.3 | partial | `api/app/scanning/netscan.py:188`, `api/app/scanning/cve_feed.py:1` | Banner version against the CVE feed, plus exposure classes; no credentialed scan; Nuclei's non-HTTP protocols are screened out (`api/app/scanning/nuclei_screen.py:4`) | L | P1 |
| M-115-4 | Password cracking | NIST SP 800-115 §5.1 | missing | `api/app/scanning/attacks.py:1448` | Web sign-in only (a few default passwords, lockout); no default-credential test of a network service, no offline cracking. In scope: the owner confirmed network testing on 11 December 2026 | L | P1 |
| M-115-5 | Penetration testing (attack phase) | NIST SP 800-115 §5.2 | partial | `api/app/scanning/tactics.py:20`, `api/app/scanning/netscan.py:211` | Web proof tier only; no network exploitation | L | P2 |
| WSTG-INFO | Information gathering | WSTG v4.2 §4.1 | partial | `api/app/methodology.py:442`, `api/app/scanning/checks.py:1010` | INFO-01 and INFO-10 have no check (shown as a person's); INFO-02 reads four headers | M | P1 |
| WSTG-CONF | Configuration and deployment management | WSTG v4.2 §4.2 | met | `api/app/methodology.py:459`, `api/app/scanning/checks.py:1922` | CONF-09 needs host access (a person's); CONF-06 sends OPTIONS only | S | P1 |
| WSTG-IDNT | Identity management | WSTG v4.2 §4.3 | partial | `api/app/methodology.py:506`, `api/app/scanning/signin_tests.py:297`, `api/app/scanning/function_writes.py:1082` | IDNT-02 and IDNT-05 have no check; the rest need the destructive authorization | M | P1 |
| WSTG-ATHN | Authentication | WSTG v4.2 §4.4 | partial | `api/app/methodology.py:525`, `api/app/scanning/attacks.py:1448`, `api/app/scanning/session_checks.py:745` | ATHN-07 (password policy), ATHN-08 and ATHN-10 have no check | M | P1 |
| WSTG-ATHZ | Authorization | WSTG v4.2 §4.5 | met | `api/app/methodology.py:604`, `api/app/scanning/access_matrix.py:455`, `api/app/scanning/api_objects.py:347` | Needs two or more accounts, and a Focus scan for writes | S | P1 |
| WSTG-SESS | Session management | WSTG v4.2 §4.6 | met | `api/app/methodology.py:648`, `api/app/scanning/session_checks.py:745`, `api/app/scanning/session_lifetime.py:96` | SESS-08 (session puzzling) has no check | M | P1 |
| WSTG-INPV | Input validation | WSTG v4.2 §4.7 | met | `api/app/methodology.py:693`, `api/app/scanning/attacks.py:834`, `api/app/scanning/active_probes.py:221` | INPV-10, 13 and 16 have no check; request smuggling (INPV-15) is not tested; INPV-06, 08 and 09 rest on ZAP rules only | M | P1 |
| WSTG-ERRH | Error handling | WSTG v4.2 §4.8 | met | `api/app/methodology.py:779`, `api/app/scanning/checks.py:1211` | One 404 probe plus the errors other tests provoke | S | P1 |
| WSTG-CRYP | Weak cryptography | WSTG v4.2 §4.9 | met | `api/app/methodology.py:796`, `api/app/scanning/tls_check.py:596` | CRYP-02 (padding oracle) by ZAP only; CRYP-04 covers JWT only | M | P1 |
| WSTG-BUSL | Business logic | WSTG v4.2 §4.10 | partial | `api/app/methodology.py:811`, `api/app/scanning/flows.py:1072` | Tested only for a recorded flow or an approved input plan; the logic itself needs a person, and the product says so | L | P1 |
| WSTG-CLNT | Client-side | WSTG v4.2 §4.11 | partial | `api/app/methodology.py:854`, `api/app/scanning/dom_xss.py:198` | CLNT-05, 08, 10 (WebSockets), 11 (web messaging) and 13 have no check | M | P1 |
| WSTG-APIT | API testing | WSTG v4.2 §4.12 | met | `api/app/methodology.py:904`, `api/app/scanning/graphql_check.py:714` | GraphQL mutations only where the plan lists them | S | P1 |

## 8. Vulnerability class coverage

| ID | Requirement | Standard reference | Status | Evidence | Gap | Effort | Priority |
|---|---|---|---|---|---|---|---|
| A01:2025 | Broken access control | OWASP Top 10:2025 A01 | met | `api/app/scanning/access_matrix.py:455`, `api/app/scanning/function_writes.py:1082`, `api/app/top10.py:196` | none of note beyond TR1 | S | P1 |
| A02:2025 | Security misconfiguration | Top 10:2025 A02 | met | `api/app/scanning/checks.py:896`, `api/app/scanning/checks.py:1922` | none of note | S | P1 |
| A03:2025 | Software supply chain failures | Top 10:2025 A03 | partial | `api/app/scanning/checks.py:1120`, `api/app/scanning/jslibs.py:1` | Only versions visible in banners and script files; no view of a target's build or server-side dependencies | L | P1 |
| A04:2025 | Cryptographic failures | Top 10:2025 A04 | met | `api/app/scanning/tls_check.py:596` | Data at rest cannot be tested from outside | S | P1 |
| A05:2025 | Injection | Top 10:2025 A05 | met | `api/app/scanning/attacks.py:834`, `api/app/scanning/attacks.py:1172` | LDAP, XPath and SSI by ZAP only | M | P1 |
| A06:2025 | Insecure design | Top 10:2025 A06 | partial | `api/app/scanning/flows.py:1072`, `api/app/scanning/resource_limits.py:198` | Needs a recorded flow; a design review needs a person | L | P1 |
| A07:2025 | Authentication failures | Top 10:2025 A07 | met | `api/app/scanning/attacks.py:1448`, `api/app/scanning/signin_tests.py:297` | Password policy and MFA strength are not tested | M | P1 |
| A08:2025 | Software or data integrity failures | Top 10:2025 A08 | partial | `api/app/scanning/checks.py:2958`, `api/app/scanning/api_properties.py:345` | Serialized objects are recognised, never tested; no update-integrity check | M | P1 |
| A09:2025 | Security logging and alerting failures | Top 10:2025 A09 | not applicable to a black-box test | `api/app/reporting/html.py:903` | Not observable from outside. It is not recorded as a person's to test either: the Top 10 table only counts findings, so an empty row reads as "tested, clean" | S | P1 |
| A10:2025 | Mishandling of exceptional conditions | Top 10:2025 A10 | partial | `api/app/scanning/checks.py:1211` | Reached only through verbose errors (CWE-209); no fail-open or exceptional-state tests | M | P1 |
| API1:2023 | Broken object level authorization | OWASP API Top 10 2023 API1 | met | `api/app/methodology.py:906`, `api/app/scanning/api_objects.py:347` | Needs a second account | S | P1 |
| API2:2023 | Broken authentication | API2 | met | `api/app/scanning/api_attacks.py:699`, `api/app/scanning/token_attacks.py:913` | none of note | S | P1 |
| API3:2023 | Broken object property level authorization | API3 | met | `api/app/scanning/api_properties.py:345`, `api/app/scanning/api_registration.py:255` | Read-side excessive exposure (CWE-213) is never filed | M | P1 |
| API4:2023 | Unrestricted resource consumption | API4 | partial | `api/app/scanning/graphql_check.py:908`, `api/app/scanning/resource_limits.py:198` | No REST rate-limit or payload-size test | M | P1 |
| API5:2023 | Broken function level authorization | API5 | met | `api/app/scanning/function_writes.py:1082`, `api/app/scanning/api_attacks.py:939` | Needs ranked accounts | S | P1 |
| API6:2023 | Unrestricted access to sensitive business flows | API6 | partial | `api/app/scanning/flows.py:1072`, `api/app/top10.py:157` | Recorded flow only; its findings get no API6 code because the mapping is by CWE and the standard cites none | M | P1 |
| API7:2023 | Server side request forgery | API7 | met | `api/app/scanning/active_probes.py:416` | Needs the callback listener | S | P1 |
| API8:2023 | Security misconfiguration | API8 | met | `api/app/scanning/checks.py:896` | Header findings (CWE-693, CWE-1021) get no API8 code | S | P1 |
| API9:2023 | Improper inventory management | API9 | partial | `api/app/scanning/checks.py:3097`, `api/app/top10.py:97` | Exposed documentation and introspection only, filed CWE-200, which the mapping leaves out: no finding ever shows API9. No old-version or host inventory check | M | P1 |
| API10:2023 | Unsafe consumption of APIs | API10 | not applicable to a black-box test | `api/app/methodology.py:970` | Needs knowledge of the target's third-party integrations; recorded as a person's to test | n/a | n/a |
| CWE-1 | Every finding carries a valid CWE | CWE (list version to be pinned) | partial | `api/app/scanning/normalize.py:33`, `api/app/scanning/engines.py:373`, `api/app/scanning/zap.py:712`, `api/app/reporting/dataset.py:82` | Built-in checks use a literal; Nuclei and ZAP results fall back to "CWE-0"; a typed CWE is checked for format only (`api/app/finding_text.py:65`). No CWE catalogue, no list version named | M | P1 |
| ATK-1 | Findings or checks map to ATT&CK techniques | MITRE ATT&CK | missing | `api/app/scanning/tactics.py:1` (scan steps, unrelated to ATT&CK) | No technique or tactic ID anywhere in the code | M | P1 |

### Traceability from a finding to a standard

| ID | Requirement | Standard reference | Status | Evidence | Gap | Effort | Priority |
|---|---|---|---|---|---|---|---|
| TR1 | The category a finding was issued under is stored, with the edition | Owner goal 1 | partial | `api/app/top10.py:4`, `api/app/serializers.py:399`, `api/app/sarif.py:199` | A finding stores its CWE and a 2021 category. The 2025, API 2023 and WSTG mappings are computed when shown, and SARIF exports the 2021 code only. A changed mapping table refiles old findings without a trace | M | P0 |
| TR2 | A check declares the WSTG case it tests | WSTG v4.2 | partial | `api/app/models.py:1080`, `api/app/routers/findings.py:982`, `api/app/methodology.py:1262` | `Finding.test_case_id` is set only by a person. Otherwise the link is derived from test class, CWE and words in the title: rewording a title can move a finding to another case | M | P1 |
| TR3 | Editions agree, or the difference is explained | Top 10:2021 and 2025 | partial | `api/app/top10.py:196`, `api/app/scanning/function_writes.py:1486` | The CWE lookup wins over the stored category for 2025, so a lower account creating an admin (CWE-269, A01:2021) shows as A06:2025, and missing authentication (CWE-306) moves from A01:2021 to A07:2025 | S | P1 |
| TR4 | A Top 10 row distinguishes "tested, nothing found" from "not tested" | Owner goal 1 | missing | `api/app/reporting/html.py:903` | The table counts findings only | S | P1 |
| TR5 | Reference links point at the version cited | WSTG v4.2 | partial | `api/app/reporting/mitigation.py:290` | The catalogue is pinned to v4.2 but links go to `/latest/`, whose numbering will change with v5 | S | P1 |

## 9. Testing AI targets

A target cannot be declared as an AI application or an agent: `TargetType` has five values (`api/app/enums.py:17`), and the only AI declaration is a per-function "takes a prompt" flag that a person sets (`api/app/models.py:1597`). One check exists, `prompt.canary`. It is narrow on purpose: four fixed texts, held to a word whitelist, sent only with the destructive authorization.

| ID | Requirement | Standard reference | Status | Evidence | Gap | Effort | Priority |
|---|---|---|---|---|---|---|---|
| AI-T0 | A target can be declared as an AI application or agent | OWASP AI Testing Guide v1 (scoping) | missing | `api/app/enums.py:17`, `api/app/models.py:1597` | No target type or profile for AI applications; only the per-function flag | M | P1 |
| LLM01:2026 | Prompt injection | OWASP LLM Top 10 2026, LLM01 | partial | `api/app/scanning/prompt_canary.py:118`, `api/app/scanning/attack_values.py:324` | Single-turn canary only. No indirect (stored, document-borne, retrieved) injection, no multi-turn, no obfuscation. The finding is labelled `A03:2021`, not LLM01 (`api/app/scanning/prompt_canary.py:193`) | M | P1 |
| LLM02:2026 | Sensitive information disclosure | LLM02:2026 | missing | `api/app/scanning/attack_values.py:346` | The whitelist forbids asking a feature for data | M | P1 |
| LLM03:2026 | Excessive agency | LLM03:2026 | missing | `api/app/scanning/attack_values.py:346` | The whitelist refuses any text that asks for a tool or an action | M | P1 |
| LLM04:2026 | Supply chain | LLM04:2026 | missing | none | Hardly testable from outside; belongs to a design review item ("for a person to test") | L | P2 |
| LLM05:2026 | Data and model poisoning | LLM05:2026 | missing | none | As LLM04 | L | P2 |
| LLM06:2026 | Unbounded consumption | LLM06:2026 | missing | none | No probe of token, cost or rate limits on an AI feature | M | P1 |
| LLM07:2026 | Misinformation | LLM07:2026 | missing | none | Needs a judge; not a scanner test. Record as "for a person to test" | L | P2 |
| LLM08:2026 | Hidden context exposure | LLM08:2026 | missing | `api/app/scanning/prompt_canary.py:40` | A feature's own instructions are deliberately never asked for. This item is new in 2026: read its text before designing a check | S to M | P1 |
| LLM09:2026 | Vector and embedding weaknesses | LLM09:2026 | missing | none | No retrieval tests | L | P2 |
| LLM10:2026 | Improper output handling | LLM10:2026 | missing | none | No test that a model's output is rendered or executed unsafely by the application | M | P1 |
| ASI01 | Agent goal hijack | OWASP Agentic Top 10 2026, ASI01 | partial | `api/app/scanning/prompt_canary.py:31` | Only the LLM01 canary; no agent goal, no observed tool effect | M | P1 |
| ASI02 | Tool misuse and exploitation | ASI02 | missing | none | No test | L | P2 |
| ASI03 | Identity and privilege abuse | ASI03 | missing | none | No test of an agent's identity or delegated privilege | L | P2 |
| ASI04 | Agentic supply chain vulnerabilities | ASI04 | missing | none | No check of MCP servers or tool manifests | L | P2 |
| ASI05 | Unexpected code execution | ASI05 | missing | none | No test | M | P2 |
| ASI06 | Memory and context poisoning | ASI06 | missing | none | The engine is single-turn | L | P2 |
| ASI07 | Insecure inter-agent communication | ASI07 | missing | none | No A2A or MCP protocol testing | L | P2 |
| ASI08 | Cascading failures | ASI08 | missing | none | Not a black-box scanner test; "for a person to test" | L | P2 |
| ASI09 | Human-agent trust exploitation | ASI09 | missing | none | As ASI08 | L | P2 |
| ASI10 | Rogue agents | ASI10 | missing | none | As ASI08 | L | P2 |
| AITG | A test methodology for AI targets that findings map to | OWASP AI Testing Guide v1 | missing | `api/app/methodology.py:788` (the methodology catalogue has no AI section), `api/app/reporting/mitigation.py:1717` | `api/app/standards/` holds no AI list; nothing maps to AITG test IDs | M | P1 |

## 10. Quantum-vulnerable cryptography on targets

No code under `api/app` mentions ML-KEM, ML-DSA, SLH-DSA or a hybrid group (grep at HEAD: no match). Today's TLS check is classical: validity, hostname, chain, MD5/SHA-1 signatures, short keys, TLS 1.0/1.1, weak ciphers (`api/app/scanning/tls_check.py:6`).

| ID | Requirement | Standard reference | Status | Evidence | Gap | Effort | Priority |
|---|---|---|---|---|---|---|---|
| PQ1 | TLS key-exchange inventory, hybrid groups recognised | NIST IR 8547; FIPS 203 | missing | `api/app/scanning/transport.py:380`, `api/app/scanning/transport.py:1264` | The handshake record keeps protocol and cipher, not the negotiated group. The image is Python 3.12 (`api/Dockerfile:2`); reading the group needs a newer runtime or a raw ClientHello probe (not verified which) | M | P2 |
| PQ2 | Certificate public-key and signature algorithm inventory, RSA/ECDSA flagged | NIST IR 8547; FIPS 204, 205 | partial | `api/app/scanning/tls_check.py:283`, `api/app/scanning/tls_check.py:81` | Key kind, size and signature hash are read and judged for classical weakness only; not kept as an inventory; an unknown key kind is not judged | S to M | P2 |
| PQ3 | Token signature algorithms (JWT) | NIST IR 8547 | partial | `api/app/scanning/token_attacks.py:219` | `alg` is read for the none/confusion attacks; no inventory, no quantum flag | S | P2 |
| PQ4 | SSH and other protocols | NIST IR 8547 | missing | `api/app/scanning/netscan.py:352`, `api/app/scanning/engines.py:484` | SSH is identified by banner only; Nuclei is held to HTTP templates | M | P2 |
| PQ5 | Mobile app signing and embedded cryptography | NIST IR 8547 | partial | `api/app/apk/signing.py:41` | Classical judgement only; IPA signatures are not verified | S to M | P2 |
| PQ6 | A cryptographic inventory in the report (migration readiness) | NIST IR 8547 | missing | `api/app/methodology.py:788` | No finding type and no report section | M | P2 |

## 11. Plugin interface for new target types

| ID | Requirement | Standard reference | Status | Evidence | Gap | Effort | Priority |
|---|---|---|---|---|---|---|---|
| PL1 | A target type is an abstraction, not an enum | Owner requirement F | missing | `api/app/enums.py:17`, `api/app/gate.py:132` | A closed enum (a Postgres enum) with `if target.type ==` branches across about 25 files. The gate refuses what is not network-reachable, so a new type fails closed until each branch is written. Needs a schema migration | L | P2 |
| PL2 | An engine/adapter interface | Owner requirement F | partial | `api/app/scanning/engines.py:215`, `api/app/scanning/engines.py:1181` | A base class and a dict exist (Nuclei, ZAP), shaped for a URL behind an HTTP proxy and keyed by closed enums; no discovery; APK/IPA analysis is not behind it | M | P2 |
| PL3 | A check can be added as data or a module without core edits | Owner requirement F | partial | `api/app/offline/defs.py:47`, `api/app/offline/packages.py:59` | Delivered data chooses among things the engine already does; `CheckCatalog` is recognised and ignored; new checks as data arrive only as HTTP Nuclei templates | M | P2 |
| PL4 | A documented, versioned plugin contract | Owner requirement F | partial | `api/app/offline/package.py:54` | A versioned data contract exists (bundle format, engine version bounds); no code-plugin contract and no schema documentation | M | P2 |

## 12. Workstream E: the platform's own security

Model today: one installation is one testing firm. Its clients are organizations; a project belongs to one organization, and targets, scans, findings and reports hang off the project. Isolation is in the API layer only (`api/app/scoping.py:21`): client viewers are pinned to one organization, developers may be, and administrators, leads and testers see every client. Everything is in PostgreSQL, files included. Stored secrets (target credentials, second-factor secrets, keys) are encrypted with a key derived from `RS_SECRET_KEY` (`api/app/crypto.py:36`); findings, proof, screenshots, attachments, reports and backups are not.

The ASVS rows are at chapter level. ASVS 5.0.0 has 253 requirements at Levels 1 and 2; each chapter was sampled, not walked requirement by requirement, and a row marked "met (sampled)" means only that no gap was found in the sample. Requirement wording quoted below is from the ASVS 5.0.0 text published by OWASP. A per-requirement Level 2 walk is proposed for Phase 3.

| ID | Requirement | Standard reference | Status | Evidence | Gap | Effort | Priority |
|---|---|---|---|---|---|---|---|
| E1a | Tenant isolation between a firm's clients | ASVS 5.0.0 V8.2.2, V8.4.1 | partial | `api/app/scoping.py:21`, `api/app/scoping.py:41`, `api/tests/test_request_log_view.py:689` | A static pass over all 336 route handlers and about 60 read by hand found every ID route reaching an organization check. Absent: project membership (staff see all clients), any database-level isolation, and a test that enumerates routes for a scope check | L | P0 |
| E1b | Tenant isolation between customer firms in SaaS | ASVS 5.0.0 V8.4.1 ("multi-tenant applications use cross-tenant controls") | missing | `api/app/audit_forward.py:15`, `api/app/models.py:226` | Decided by the owner on 11 December 2026: SaaS is one stack (database and secret key) per customer firm, so no cross-firm control is built. What is missing is the written deployment rule and a start-up check that one stack serves one firm | S | P0 |
| E2 | Encryption in transit | ASVS 5.0.0 V12.2.1, V12.3.1, V3.4.1 | partial | `deploy/nginx.conf:4`, `compose.yaml:33`, `compose.yaml:97`, `api/app/outbound.py:9` | The shipped stack listens on plain HTTP and leaves TLS to a proxy in front; no HSTS. API to database and API to MobSF are unencrypted inside the compose network. The session cookie is `Secure` only when the public address is https. Outbound webhooks are https-only | M | P0 |
| E3 | Encryption at rest for findings and evidence | ASVS 5.0.0 V14.2.4; GDPR Art. 32(1)(a) | partial | `api/app/crypto.py:28`, `api/app/crypto.py:36`, `api/app/models.py:1137`, `deploy/backup.sh:37` | Only secrets are encrypted. Findings, proof, screenshots, attachments, reports, the request log and the backup dump are plaintext. One secret signs sessions and derives the encryption key; no key identifier, no rotation (rotating it makes stored secrets unreadable, `api/app/crypto.py:7`). Needs a schema migration or volume-level encryption | L | P0 |
| E4 | RBAC | ASVS 5.0.0 V8.2.1, V8.3.1 | partial | `api/app/rbac.py:58`, `api/app/deps.py:67`, `api/tests/test_rbac.py:12` | Five fixed roles and 24 permissions, checked per route; approvals refuse API tokens. A route with no dependency is public and no test asserts that every route declares a permission; no per-project roles | S | P0 |
| E5 | MFA | ASVS 5.0.0 V6.3.3 ("either a multi-factor authentication mechanism or a combination of single-factor authentication mechanisms, must be used in order to access the application") | partial | `api/app/totp.py:27`, `api/app/second_factor.py:77`, `api/app/config.py:60`, `api/tests/test_second_factor.py:494` | TOTP with recovery codes; no WebAuthn. Off by default, one switch for all accounts. Single-sign-on accounts and API tokens are exempt. Step-up only for one's own password and factor changes; none for deleting a project, granting the destructive authorization or creating a token | M | P0 |
| E7a | Retention periods for findings, evidence, request logs and AI logs | GDPR Art. 5(1)(e); UU PDP (Law 27/2022) | partial | `api/app/sweeps.py:96`, `api/app/config.py:197` | Only the request log has a retention period (180 days by default). None for findings, evidence, reports, AI logs, the audit log or backups | M | P0 |
| E7b | Deletion and erasure | GDPR Art. 17; UU PDP | partial | `api/app/routers/projects.py:479`, `api/app/routers/users.py:306`, `api/tests/test_projects.py:352` | A project can be deleted with all its records. No delete of a client organization; a person with history can be disabled, not erased; the audit log keeps e-mail and address for good (see A10 for the opposite problem) | M | P0 |
| E7c | Export, records of processing, breach notification, residency | GDPR Art. 20, 30, 33; UU PDP Art. 46(1) (written notice "paling lambat 3 x 24 (tiga kali dua puluh empat) jam") | missing | `api/app/compliance.py:225` | Both laws appear only as frameworks a finding can be mapped to. No data-subject export, no record of processing, no breach workflow, no residency setting. Captured responses and screenshots can hold personal data of a target's users; hand-attached files are not redacted | L | P0 |
| V1 | Encoding and sanitization | ASVS 5.0.0 V1 | met (sampled) | `api/app/reporting/html.py:28`, `api/app/saml.py:265` | Report HTML is escaped by hand, with no auto-escaping engine, so V1.2.1 rests on discipline | none | n/a |
| V2 | Validation and business logic | ASVS 5.0.0 V2.4.1 | partial (sampled) | `api/app/config.py:52`, `api/app/routers/auth.py:67` | Per-account lockout and a global concurrency cap only; no per-client throttle on sign-in. Anyone who knows an address can lock that account every 15 minutes | S | P1 |
| V3 | Web frontend security | ASVS 5.0.0 V3.4.1, V3.3.1, V3.3.3 | partial | `deploy/nginx.conf:15`, `deploy/nginx.conf:23`, `api/app/sessions.py:13` | No HSTS; the session cookie has no `__Host-` prefix and `Secure` is conditional; the CSP allows inline styles and is not sent on API responses | S | P1 |
| V4 | API and web service | ASVS 5.0.0 V4 | met (sampled) | `api/app/main.py:116` | None found. V4.3 (GraphQL) and V4.4 (WebSocket) do not apply | none | n/a |
| V5 | File handling | ASVS 5.0.0 V5.4.3, V5.2.3 | partial | `api/app/attachments.py:49`, `api/app/scanning/nuclei.py:76` | No antivirus scan of uploads; the Nuclei template archive is extracted with no uncompressed-size limit (administrators only) | M | P1 |
| V6 | Authentication | ASVS 5.0.0 V6.2.4, V6.2.12, V6.4.1, V6.5.2 | partial | `api/app/security.py:14`, `api/app/routers/users.py:233`, `api/app/second_factor.py:123` | Passwords are checked for length only, not against common or breached passwords; an administrator-issued or seeded password never expires or forces a change; recovery codes are stored as one SHA-256 | M | P1 |
| V7 | Session management | ASVS 5.0.0 V7.3.1, V7.5.2, V7.5.1 | partial | `api/app/config.py:37`, `api/app/routers/auth.py:274`, `api/app/deps.py:40` | A fixed eight hours with no inactivity timeout; no per-session record, so sessions cannot be listed or ended one by one | M | P1 |
| V8 | Authorization | ASVS 5.0.0 V8.2.2, V8.2.3, V8.4.1 | partial | `api/app/scoping.py:21`, `api/app/routers/findings.py:1013`, `api/app/routers/ai.py:271` | As E1. Two low-severity gaps read from code, not tested: a finding's assignee can be any active user, whose name then shows to another client; AI usage counts are given across all clients to a pinned developer | L | P0 |
| V9 | Self-contained tokens | ASVS 5.0.0 V9.2.2, V9.2.3 | partial | `api/app/security.py:31`, `api/app/second_factor.py:53`, `api/app/saml.py:213` | The session token has no type, issuer or audience; it is told apart from the second-step and SAML-state tokens signed with the same key only because those carry an audience | S | P1 |
| V10 | OAuth and OIDC | ASVS 5.0.0 V10 | met (sampled, client side only) | `api/app/routers/oidc.py:35`, `api/tests/test_oidc.py:94` | ID-token checks are the library's and were not verified here | none | n/a |
| V11 | Cryptography | ASVS 5.0.0 V11.1.1, V11.1.2, V11.2.2 | partial | `api/app/crypto.py:7`, `api/app/security.py:37` | No key-management policy and no cryptographic inventory in the repository; no key versioning or rotation path (see F2). The algorithms in use are sound | M | P1 |
| V12 | Secure communication | ASVS 5.0.0 V12.2.1, V12.3.1 | partial | `deploy/nginx.conf:4`, `compose.yaml:33` | As E2 | M | P0 |
| V13 | Configuration | ASVS 5.0.0 V13.4.5, V13.3.1, V13.3.2, V13.2.2 | partial | `api/app/main.py:95`, `compose.yaml:302`, `compose.yaml:181` | The API description is served without sign-in. Secrets live in the environment only. The worker (which runs a browser on target pages) and the callback listener (published to targets) receive the master secret and the full database account: code execution in either could forge any session and decrypt every stored credential | M | P0 |
| V14 | Data protection | ASVS 5.0.0 V14.1.1, V14.2.4, V14.3.1, V14.3.3 | partial | `api/app/models.py:1269`, `web/src/lib/useDraft.ts:16`, `deploy/backup.sh:37` | No data classification; no at-rest or retention controls for evidence; no `Clear-Site-Data` on sign-out; finding drafts are kept in the browser's session storage | M | P1 |
| V15 | Secure coding and architecture | ASVS 5.0.0 V15.1.1 | partial (sampled) | `.github/workflows/ci.yml:96`, `SECURITY.md:13` | No documented remediation time frames for vulnerable components | S | P1 |
| V16 | Security logging and error handling | ASVS 5.0.0 V16.3.2, V16.2.5, V16.4.3 | partial | `api/app/audit.py:51`, `api/app/deps.py:67`, `api/app/seed.py:49` | Refused permissions are not logged; the generated administrator password is written to the log; forwarding to a separate system is optional and off by default. Behind a platform proxy every audit entry records the proxy's address (`deploy/nginx.conf:30`) | S | P1 |
| V17 | WebRTC | ASVS 5.0.0 V17 | not applicable | none | The product has no WebRTC | n/a | n/a |

## 13. Supply chain, updates and licensing

Evidence in the Update Server repository is written `UpdateServer:path:line`.

| ID | Requirement | Standard reference | Status | Evidence | Gap | Effort | Priority |
|---|---|---|---|---|---|---|---|
| E6 | Secrets out of code | ASVS 5.0.0 V13.3.1; SSDF PS.1 | partial | `deploy/dev-keys/vendor-dev-private.pem:1`, `api/app/offline/trust.py:118`, `api/app/config.py:35`, `api/app/seed.py:49` | A development signing key is tracked; production refuses it and the placeholder secret key. The first admin's generated password is written to the log. No secret scanning in CI | S | P0 |
| E8 | SBOM in CycloneDX | CycloneDX (ECMA-424); CRA Annex I Part II(1) | partial | `.github/workflows/release.yml:50` | Images are built with BuildKit's SBOM attestation (SPDX by default, not CycloneDX). None for the Update Server; none travels with the air-gapped tarball | S | P1 |
| E9 | Dependency scanning | SSDF PW.4, RV.1 | partial | `.github/dependabot.yml:6`, `.github/workflows/ci.yml:96`, `deploy/Dockerfile.api:54` | Lockfiles and the downloaded engines are hash-pinned; pip-audit and pnpm audit are in CI. Base images are by tag, Chromium comes unpinned from apt, no image scan, nothing for the Update Server. See CI-0: none of it runs today | M | P0 |
| E10 | Signed builds | SSDF PS.2; SLSA | partial | `.github/workflows/release.yml:50`, `.github/workflows/release.yml:26` | BuildKit provenance only: no signature a customer can verify, no signed tags, actions pinned by tag. The release job runs no tests or audit: a tag alone publishes. No release has been made yet | M | P1 |
| E10b | The air-gapped product image is authenticated | SSDF PS.2; CRA Annex I Part II(7) | missing | `deploy/README.md:88` | The image tarball has no checksum or signature, and registry attestations do not travel with it | S | P0 |
| E11 | Signed offline update bundles | SSDF PS.2; CRA Annex I Part II(7) | partial | `api/app/offline/bundle.py:382`, `api/app/offline/packages.py:432`, `UpdateServer:libs/riftdefs/src/riftdefs/bundle.py:87` | Ed25519, verified before anything is extracted; per-file hashes, rollback and release revocation are present. Absent: a key hierarchy (one key signs everything), key revocation short of a new build, a bundle expiry (an old bundle can be replayed to withhold newer revocations) | L | P1 |
| E11b | The trust anchor ships in the product | Owner requirement E | partial | `api/app/offline/trust.py:94`, `api/vendor-keys/README.md:1` | A key pinned in the image wins, but `api/vendor-keys` holds no key and the release job adds none, so the anchor is whatever `RS_VENDOR_PUBLIC_KEY` the operator sets. The signing tools are copied into the image (`deploy/Dockerfile.api:126`, `api/tools/`). An operator can sign their own licenses and bundles | S | P0 |
| E12 | License verification that works offline | Owner requirement E | partial | `api/app/offline/license.py:266`, `api/app/offline/license.py:274`, `api/app/entitlements.py:381` | Works offline. The clock high-water mark and installation id live in the customer's database (`api/app/offline/service.py:102`); no offline revocation. On expiry the product falls back to Community limits and data stays readable | M | P1 |
| F2 | Crypto-agility: no hard-coded algorithms | ASVS 5.0.0 V11.2.2; NIST IR 8547; FIPS 204 | partial | `api/app/offline/signing.py:101`, `api/app/security.py:37`, `api/app/crypto.py:38` | Fixed in code: Ed25519 for licenses and bundles, HS256 for sessions, HKDF-SHA256 with Fernet for stored secrets, SHA-256 throughout. Signed formats carry a format version but no algorithm identifier, so a second scheme (ML-DSA or a hybrid) cannot be added beside the first | L | P2 |
| F5 | docs/standards-watch.md with owners and sources | Owner requirement F | missing | none | To be written in Phase 3 | S | P2 |
| F6 | Feed updates (CVE, KEV, EPSS, ATT&CK), also as offline bundles | Owner requirement F | partial | `UpdateServer:libs/riftdefs/src/riftdefs/vulnfeed.py:99`, `api/app/offline/agent.py:11` | NVD, KEV and EPSS exist with source, date and licence, and ship online and in bundles. A person runs the feed command; nothing schedules it. No ATT&CK. The `taxonomy` package has no content | M | P2 |
| F7 | An ADR for every architectural decision | Owner requirement F | missing | `docs/plan-2026-11-21.md:1` | No `docs/adr`; decisions are prose inside the plan documents | M | P2 |
| F8 | A deprecation policy | Owner requirement F | missing | `api/app/main.py:313`, `api/app/offline/package.py:54` | Format and engine versions exist; the product API is unversioned (`/api`); no written policy | S | P2 |
| CI-0 | The CI gates run | SSDF PO.3, PO.4, PW.7, PW.8 | partial | `tools/gate.sh`, `api/tests/test_gate_script.py`, `docs/adr/0003-a-gate-run-outside-the-ci-service.md`; gate run of 11 Dec 2026 at `fa77d5b`; GitHub check run on `main`, 10 Dec 2026 | The checks of `ci.yml` now run from one script on any machine, and a test holds the script to the workflow. First full run, 11 Dec 2026: lint, formatting and types found three defects on `main` (fixed in `fa77d5b`); migrations round trip passed; the API suite passed (5,371 tests; 11 of them only on a second run in a clean checkout, the first having been disturbed by edits made while it ran). Not yet run here: the web steps and the dependency audit. Still open and the owner's: the hosted service starts no job (billing lock), and `main` has no branch protection, so nothing forces the gate before a merge | S (account) | P0 |

### NIST SSDF (SP 800-218 v1.1), judged from the repositories

| ID | Requirement | Standard reference | Status | Evidence | Gap | Effort | Priority |
|---|---|---|---|---|---|---|---|
| PO.1 | Define security requirements for software development | SSDF PO.1 | partial | `SECURITY.md:1` | No written security requirements for development | S | P1 |
| PO.2 | Implement roles and responsibilities | SSDF PO.2 | missing | `SECURITY.md:8` | No CODEOWNERS or roles; the security contact is a placeholder | S | P1 |
| PO.3 | Implement supporting toolchains | SSDF PO.3 | partial | `.github/workflows/ci.yml:38` | No signing, secret scan or static-analysis service; see CI-0 | M | P1 |
| PO.4 | Define and use criteria for software security checks | SSDF PO.4 | partial | `.github/workflows/ci.yml:83` | Gates are written but their criteria are not documented, and none is enforced (CI-0, no branch protection) | S | P1 |
| PO.5 | Implement and maintain secure environments for development | SSDF PO.5 | partial | `.github/workflows/release.yml:21` | `ci.yml` sets no `permissions:` | S | P1 |
| PS.1 | Protect all forms of code from unauthorized access and tampering | SSDF PS.1 | partial | GitHub API, 11 Dec 2026: `main` not protected | No branch protection; most commits unsigned | S | P0 |
| PS.2 | Provide a mechanism for verifying software release integrity | SSDF PS.2 | partial | `.github/workflows/release.yml:50` | See E10, E10b | M | P1 |
| PS.3 | Archive and protect each software release | SSDF PS.3 | partial | `.github/workflows/release.yml:51` | No release yet; no archive or retention rule | S | P1 |
| PW.1 | Design software to meet security requirements and mitigate security risks | SSDF PW.1 | partial | `docs/pentest-readiness-review-2026-11-27.md:1` | Reviews exist; no threat model or risk assessment document | M | P1 |
| PW.2 | Review the software design | SSDF PW.2 | partial | `docs/review-2026-11-12.md:1` | No sign-off record | S | P1 |
| PW.4 | Reuse existing, well-secured software | SSDF PW.4 | partial | `api/pyproject.toml:26`, `THIRD-PARTY-NOTICES.md:3` | No component policy; base images unpinned | S | P1 |
| PW.5 | Create source code by adhering to secure coding practices | SSDF PW.5 | partial | `api/pyproject.toml:56` | The Update Server's lint lacks the security rules | S | P1 |
| PW.6 | Configure the compilation, interpreter and build processes | SSDF PW.6 | partial | `deploy/Dockerfile.api:138` | Runs as non-root; base images by tag | S | P1 |
| PW.7 | Review and/or analyze human-readable code | SSDF PW.7 | partial | `api/pyproject.toml:56` | No CodeQL or semgrep run (GitHub's default CodeQL set-up also fails, CI-0); no review rule | S | P1 |
| PW.8 | Test executable code | SSDF PW.8 | partial | `.github/workflows/ci.yml:55` | A large test suite exists; no fuzzing; a release is not gated on it | S | P1 |
| PW.9 | Configure software to have secure settings by default | SSDF PW.9 | partial | `compose.yaml:34`, `api/app/config.py:31` | The code default is `env=development` (compose sets production); a known database password only warns | S | P1 |
| RV.1 | Identify and confirm vulnerabilities on an ongoing basis | SSDF RV.1 | partial | `.github/dependabot.yml:8` | No scheduled audit; the intake address is a placeholder | S | P1 |
| RV.2 | Assess, prioritize and remediate vulnerabilities | SSDF RV.2 | partial | `CHANGELOG.md:1046`, `SECURITY.md:17` | No triage timescales, no advisories | S | P1 |
| RV.3 | Analyze vulnerabilities to identify their root causes | SSDF RV.3 | partial | `docs/REVIEW.md:9` | No root-cause process | S | P1 |

### EU Cyber Resilience Act (Regulation (EU) 2024/2847)

Not applicable: the owner stated on 11 December 2026 that the product is not sold on the EU market. The thirteen readiness rows of the first issue of this matrix (CRA-1 to CRA-13) are withdrawn. What they pointed at that other standards also ask for stays open under those rows: the security contact and response time (PO.2, RV.1, RV.2), the SBOM (E8), image integrity (E10, E10b) and key separation (E3, V11). If the product is later offered in the EU, the rows are in this file's history at commit `573d2bf`.

## 14. Requirements judged not applicable

| Requirement | Why |
|---|---|
| OWASP Top 10:2025 A09 and API Top 10 API10 as scanner tests | Not observable from outside the target. They still need a row in the report as "for a person to test" (TR4) |
| LLM04:2026, LLM05:2026, LLM07:2026 and ASI08 to ASI10 as scanner tests | They need access to a target's training, supply chain or operations, or a human judge. Proposed as review items, not checks |
| ASVS 5.0.0 V17 (WebRTC), V4.3 (GraphQL), V4.4 (WebSocket), V10 authorization-server sections | The product has none of these |
| NIST SP 800-115 §4.4 (wireless scanning), §5.3 (social engineering), §3 (review techniques that need host access) | Outside a web and API testing product |
| EU Cyber Resilience Act | The product is not sold on the EU market (owner, 11 December 2026) |

## 15. Limits of this audit

- Nothing was run. Statuses rest on reading code at the two commits named above.
- ASVS 5.0.0 was sampled by chapter, not walked across its 253 Level 1 and 2 requirements.
- Branch protection and CI state were read from the GitHub API on 11 December 2026; other repository settings (who can push, required reviews, secret scanning settings) were not visible.
- Two paths are reported from code reading without a reproduction: the local-to-hosted model fallback (C4b) and the two low-severity authorization gaps under V8.
- Three primary sources could not be reached and are marked in section 2: the PTES site, the PCI DSS requirement text and Indonesia's official regulation portals.
- A legal question is flagged, not answered: what the PDP Law's implementing regulation requires.

## 16. Changes since the audit

One line per commit of the build phase that changed a row: the date, the roadmap package, the rows, and what changed. The rows above always describe the code at HEAD.

| Date | Package | Rows | What changed |
|---|---|---|---|
| 11 Dec 2026 | P0-1 | CI-0, B5c | `tools/gate.sh` runs the CI checks without the CI service; the benchmark has a short set for pull requests; a release waits for both. First full gate run recorded in CI-0 |
| 11 Dec 2026 | P0-2 | D8 | A repository-wide test for the two claim words, and a release check on the text people write for a report (`docs/adr/0004-claim-words.md`) |
| 11 Dec 2026 | P0-3 | A1a, A1b, A6, A10 | The authorization record: versions made at activation and by amendment, the gate and the transport hold a project inside the version in force, the document is hashed again at approval and start, records outlive the project (`docs/adr/0005-authorization-record.md`, migration 0078). A10 now cites §7.4.2; A1b quotes its clause in full |
| 11 Dec 2026 | P0-3 (web) | A1a, A1b | The record in the project's Settings and on its overview, the amendment dialog, the further terms at activation; a switch the record does not cover opens the amendment |
| 11 Dec 2026 | P0-4 (halt) | A4 | A project-level halt through the gate, with a reason, lifted by a Lead, an Admin or whoever halted, signed in; both in the audit log (`docs/adr/0006-project-halt.md`, migration 0079) |
