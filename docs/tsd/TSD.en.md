# RiftScope Technical Specification Document (TSD)

| Field | Value |
|---|---|
| Document ID | RS-TSD |
| Title | RiftScope Technical Specification Document |
| Product | RiftScope |
| Documented build | `AppTerrace/RiftScope` commit `8dd5ece` (2026-11-15) |
| Document version | 0.9 |
| Status | Draft for review: not yet approved |
| Date | 2026-11-15 |
| Classification | Confidential: engineering, security reviewers and auditors |
| Owner | Engineering lead (to be confirmed) |
| Language | English (source). Indonesian translation: `TSD.id.md` |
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
| Security review | | | |
| Approved by | | | |

## Contents

1. Introduction
2. System overview
3. Architecture
4. Runtime behaviour
5. Data design
6. Interfaces
7. Security design
8. Non-functional design
9. Design decisions
10. Known limitations and planned work

- Appendix A. Requirements traceability matrix
- Appendix B. Glossary
- Appendix C. Open items and discrepancies
- Appendix D. Verification record

## 1. Introduction

### 1.1 Purpose

This document specifies how RiftScope is built and why. It describes the system's structure, its runtime behaviour, its data, its interfaces, its security design and the decisions behind them, at one documented build. It is the technical baseline against which engineering changes, security reviews and audits are judged.

RiftScope is an on-premises web platform for **authorized** penetration testing and security assessment. It can run fully air-gapped. A human tester drives the work; deterministic scan engines and an optional AI layer only assist.

**Sources:** `README.md`, `deploy/README.md`

### 1.2 Audience

| Reader | Uses this document to |
|---|---|
| Engineers and architects | Understand components, flows and contracts before changing them |
| Security reviewers | Locate each control in code and judge whether it holds |
| Auditors | Trace each statement to source and to automated tests |
| Vendor support | Understand behaviour behind a customer report |

Administrators who install and operate RiftScope use the Administrator Manual (RS-AM). End users use the User Manual (RS-UM). This document does not repeat procedures or task guidance.

**Sources:** `README.md`

### 1.3 Scope

**In scope.** The RiftScope product in repository `AppTerrace/RiftScope` at the documented build:

- the API and scan executor (`api/app/`), run as the `api` and `worker` services;
- the web application (`web/`);
- the PostgreSQL schema and its migrations (`api/alembic/`);
- the deployment files (`compose.yaml`, `docker-compose.override.yml`, `deploy/`);
- every interface RiftScope offers or uses, including what it accepts from the vendor's Update Server.

**Out of scope.**

- The internals of the RiftScope Update Server. They are specified in US-TSD (UpdateServer repository, `docs/tsd/TSD.en.md`). This document describes only what RiftScope sends, accepts, verifies and refuses.
- The internals of third-party programs that RiftScope runs or calls: MobSF, Nuclei, ZAP, jadx, apktool, Chromium, PostgreSQL, nginx, identity providers and AI model servers.
- The customer's own infrastructure (host firewall, reverse proxy, backups), except where RiftScope depends on it.
- The full configuration reference and the role/permission matrix. They are in RS-AM §5.2 and RS-AM §6.1. This document describes the configuration design and the enforcement points.

Sections 1 to 6 of this document describe structure, behaviour, data and interfaces. Sections 7 to 10 cover security design, non-functional design, design decisions and known limitations. Appendix A traces requirements to the design.

**Sources:** `README.md`, `compose.yaml`, `api/app/main.py`, `web/package.json`

### 1.4 Documented build and verification method

**Documented build.** `AppTerrace/RiftScope` commit `8dd5ece` ("users: enabling an account revokes tokens it kept from before", 2026-11-15 11:02 +0000) on branch `claude/jolly-bohr-bkk78o`. It is commit `814d332` ("Merge pull request #62", 2026-11-14 19:44 +0700), at which the branch was identical to `main`, plus two code changes: `4a246de` (disabling an account revokes its API tokens) and `8dd5ece` (enabling an account revokes any token it kept from before). The commits in between change only documentation and the documentation audit script (`tools/docs/check_docs.py`).

**Method.** Every statement in this document was checked at the desk against the source code at commit `814d332`, and every statement that `4a246de` and `8dd5ece` affect was checked again at `8dd5ece` (Appendix D):

1. The code is the source of truth. READMEs, review notes and the requirements document were read for context, and each fact taken from them was confirmed in code before it was written down. Where a document and the code disagree, this document describes the code and records the difference as an open item (`OI-NN`, Appendix C).
2. Reference tables were generated from source with read-only scripts, not transcribed by hand:
   - the entity table (§5.1) from `api/app/models.py` with a Python `ast` walk (37 mapped classes, 37 tables);
   - the route-group table (§6.1) from `api/app/routers/*.py` and `api/app/main.py` with an `ast` walk (25 routers, 188 routes) that resolves each route's permission dependency;
   - the container table (§3.1) from the compose files;
   - library versions (§3.5) from `api/pyproject.toml`, `api/uv.lock`, `web/package.json`, `web/pnpm-lock.yaml` and the Dockerfiles.
3. Test names cited as evidence (§2.3) were confirmed to exist with `grep` in `api/tests/` (85 test modules, 1,728 test functions).
4. Nothing was executed against a running system. No container was built or started, no test suite was run, and no network call was made. Statements about runtime behaviour therefore rest on code reading. Behaviour that the repository's own notes record as never exercised against the real external service is listed in OI-15.

The verification record (Appendix D) states which acceptance criteria were checked this way and which need a live environment.

**Sources:** `api/app/models.py`, `api/app/routers/`, `api/app/main.py`, `api/tests/`, `api/pyproject.toml`, `api/uv.lock`, `web/package.json`

### 1.5 Conventions and identifiers

Code, paths, settings, routes, permissions and commands are written in backticks (`RS_SECRET_KEY`, `/api/scans/{scan_id}/approve`, `scans:run`). Settings are named by their environment variable; every setting has the `RS_` prefix (`api/app/config.py`, `Settings`). Section references inside this document use "§" and the section number. References to other documents use the document ID and section (for example "RS-AM §6").

Identifiers are stable: an ID is never renumbered or reused. The ID is placed at the start of the heading or table row that defines it.

| Prefix | Meaning | Defined in | Example |
|---|---|---|---|
| `C-NN` | Container (`C-01` to `C-05`, one per service in `compose.yaml`) or major backend component (`C-06` onward) | §3.1, §3.2 | `C-03 worker` |
| `IF-NN` | Interface: a REST API route group, an external system, or a file format | §6 | `IF-37 License file` |
| `SEC-NN` | Security control, listed in the security controls register | §7.8 | |
| `DEC-NN` | Design decision | §9 | |
| `LIM-NN` | Known limitation or planned item | §10 | |
| `OI-NN` | Open item: a discrepancy between sources, an unverified statement, a gap in the product, or a question for an owner | Appendix C | |
| `AC-TSD-NN` | Acceptance criterion for this document | Appendix D | |
| Requirement IDs | Requirements of the requirements document (§1.6), written `<AREA>-NN` with a priority M (must), S (should) or C (could). Section numbers here are the requirements document's. RiftScope areas (its §7): `DEF` definition format, `PKG` packages, versions and signing, `UPD` update agent, `ACT` activation, rollback and scans, `LIC` license and entitlement, `OVR` operator configuration and overrides, `OFF` offline and air-gapped, `UI` user interface, `AUD` provenance, audit and notifications, `FND` finding continuity. Update Server area (its §8): `SRV`. Both systems (its §9): `NFR` non-functional | Appendix A | `UPD-03` |

IDs from other documents (procedures `P-…`, hardening items `HC-…`, tasks `T-…`, troubleshooting entries `TS-…`) are always written with their document ID, for example "RS-AM P-OPS-03".

**Sources:** `api/app/config.py`, `UpdateServer/docs/requirements/scan-definitions-and-updates.md`

### 1.6 Related documents

| ID or name | Title | Location | Relationship |
|---|---|---|---|
| RS-AM | RiftScope Administrator Manual | [RS-AM](../admin-manual/ADMIN-MANUAL.en.md) | How to install, configure, secure, operate and recover RiftScope. Holds the configuration reference (§5.2) and the role/permission matrix (§6.1) |
| RS-UM | RiftScope User Manual | [RS-UM](../user-manual/USER-MANUAL.en.md) | How each role gets its tasks done |
| US-TSD | Update Server Technical Specification Document | UpdateServer repository, `docs/tsd/TSD.en.md` | Authoritative for what the Update Server emits: license, license key, activation request and key, package manifest, catalog, bundles v1/v2, the `/v1` instance API (US-TSD §6) |
| Requirements document | RiftScope Definitions & Update Service — Requirements, version 0.2 (2026-11-12, draft) | UpdateServer repository, `UpdateServer/docs/requirements/scan-definitions-and-updates.md` | Source of the requirement IDs traced in Appendix A. Its §3 describes an older RiftScope build (see OI-11) |
| README | RiftScope README | [`README.md`](../../README.md) | Product overview, invariants, licensing summary, feature notes |
| Deploy README | RiftScope on-prem and air-gapped deployment | [`deploy/README.md`](../../deploy/README.md) | Deployment paths, key trust, bundles, worker and network posture |
| Licensing contract | Licensing | [`docs/licensing.md`](../licensing.md) | Editions, features, limits, license file and key formats, activation |
| Scan flow | How a web scan flows | [`docs/scan-flow.md`](../scan-flow.md) | Scan states, run stages and monitoring, drawn from code |
| Review notes | Reviews of November 2026 | [`docs/REVIEW.md`](../REVIEW.md), [`docs/review-2026-11-12.md`](../review-2026-11-12.md), [`docs/scanner-review-2026-11-13.md`](../scanner-review-2026-11-13.md) | Findings and fixes; context only, partly superseded (see OI-10) |

**Sources:** `README.md`, `deploy/README.md`, `docs/licensing.md`, `docs/scan-flow.md`, `docs/REVIEW.md`

## 2. System overview

### 2.1 Product summary

RiftScope supports an assessment team from authorization to closure:

| Capability | What the system does | Main code |
|---|---|---|
| Projects and targets | A project (formerly "engagement") belongs to an organization and holds the Rules of Engagement (RoE) document, the authorization window and the targets: web apps, APIs, hosts and mobile apps | `api/app/routers/projects.py`, `api/app/routers/targets.py` |
| Target authorization | Ownership is proven per target by a DNS TXT record, a `/.well-known` token or a signed letter approved by a second person. A hard gate refuses any traffic to a target that is not verified, ready and inside an active, RoE-backed window | `api/app/verification.py`, `api/app/gate.py` |
| Scanning | A deterministic, non-destructive engine: built-in checks, an optional crawl, and the external engines Nuclei and ZAP. Every scan is a plan that a person approves. All traffic passes the egress policy; external engines go through an in-process scope proxy | `api/app/scanning/` |
| Findings | Normalized, de-duplicated findings with triage, remediation, retest, risk acceptance, false-positive rules and compliance mapping | `api/app/routers/findings.py`, `api/app/triage.py`, `api/app/suppressions.py`, `api/app/compliance.py` |
| Mobile app (APK) analysis | Static analysis of an uploaded APK in the request, then optional MobSF, decompilation and AI code review as a background job. Nothing is installed, run or sent to the app's backends | `api/app/apk/` |
| AI assistance | Seven propose-only agents. A person approves each proposal before anything changes; the AI never sends traffic to a target | `api/app/ai/` |
| Reporting | Executive, technical, tracker, delta and closure reports in PDF, DOCX, SARIF, JSON, CSV, XLSX and Jira formats, from one dataset | `api/app/reporting/` |
| Licensing and definitions | Ed25519-signed license files and keys, verified offline; definition bundles and packages imported by file or, on request, from the vendor's Update Server | `api/app/entitlements.py`, `api/app/offline/` |
| Notifications and trackers | Webhook and email channels; Jira and GitHub Issues sync | `api/app/notify.py`, `api/app/trackers/` |
| Governance | Five roles with a server-side permission matrix, organization scoping for client viewers, an append-only hash-chained audit log, personal API tokens that can never approve | `api/app/rbac.py`, `api/app/scoping.py`, `api/app/audit.py`, `api/app/api_tokens.py` |

The product is sold by edition (Community, Standard, Professional, Enterprise). Without a license in force the installation runs as Community. Safety controls and signing in are never gated by the license (§4.9).

**Sources:** `README.md`, `docs/licensing.md`, `api/app/enums.py` (`TargetType`, `ReportKind`, `ReportFormat`), `api/app/ai/agents/__init__.py` (`REGISTRY`), `api/app/entitlements.py`

### 2.2 System context

```mermaid
flowchart LR
    people(["People in a browser<br/>Admin, Lead, Tester,<br/>Developer, ClientViewer"])
    ci(["CI pipelines<br/>API token"])
    subgraph rs["RiftScope installation"]
        web["C-05 web<br/>nginx and SPA"]
        api["C-02 api"]
        worker["C-03 worker"]
        db[("C-01 db")]
        mobsf["C-04 mobsf"]
    end
    targets(["Authorized scan targets"])
    us(["Vendor Update Server"])
    idp(["OIDC identity provider"])
    smtp(["SMTP relay"])
    hooks(["Webhook receivers"])
    trk(["GitHub Issues and Jira"])
    llm(["AI model endpoint<br/>optional"])
    dns(["DNS resolvers"])
    people -- "HTTPS" --> web
    ci -- "HTTPS /api" --> web
    web -- "/api" --> api
    api --> db
    worker --> db
    api --> mobsf
    worker --> mobsf
    worker -- "IF-35 scans" --> targets
    api -- "IF-35 retests, test login,<br/>well-known check" --> targets
    api -- "IF-26 on request" --> us
    worker -- "IF-26 automatic mode" --> us
    api -- "IF-27" --> idp
    people -. "IF-27 sign-in redirect" .-> idp
    api -- "IF-28" --> smtp
    api -- "IF-29" --> hooks
    api -- "IF-30, IF-31" --> trk
    api -- "IF-33, IF-34" --> llm
    worker -- "IF-33, IF-34 APK review" --> llm
    api -- "IF-36" --> dns
    worker -- "IF-36" --> dns
```

The diagram shows the five RiftScope containers inside the installation boundary, the people and pipelines that use them through C-05, and the external systems each container contacts, labelled with their interface IDs.

It depicts the root `compose.yaml` layout, where scans run in C-03. In the Coolify and offline layouts there is no C-03: C-02 executes scans and makes every connection shown for C-03 (§3.4). Every external system except the scan targets is optional; each is contacted only when configured (§6.2). With `RS_AIR_GAPPED=true` RiftScope never contacts the Update Server or a hosted model; integrations configured on the internal network (identity provider, SMTP relay, webhooks, Jira, a self-hosted model) still work.

| Relationship | Direction | Initiated by | Interface |
|---|---|---|---|
| People and CI to RiftScope | Inbound HTTP(S) to C-05, proxied to C-02 under `/api` | User action, pipeline | IF-01 to IF-25 |
| Scan and retest traffic | Outbound HTTP(S) and TLS handshakes to the target's own host and ports | Approved scan, retest, test login, ownership check | IF-35 |
| Vendor Update Server | Outbound HTTPS to `RS_UPDATE_SERVER_URL` | Administrator, or automatic mode once an administrator enabled it | IF-26 |
| Identity provider | Browser redirect, plus server-side discovery and code exchange | User choosing SSO | IF-27 |
| Notifications and trackers | Outbound SMTP and HTTPS | Events, filing an issue, hourly sync | IF-28 to IF-31 |
| AI model | Outbound HTTP(S) to the configured model | A person asking for a proposal, or the APK review stage | IF-33, IF-34 |
| MobSF | HTTP on the internal `mobsf` network | APK deep-analysis job | IF-32 |

**Sources:** `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `api/app/offline/online.py`, `api/app/offline/agent.py`, `api/app/scanning/retest.py` (`launch_retest`), `api/app/routers/targets.py`, `api/app/apk/pipeline.py`, `api/app/notify.py`, `api/app/trackers/service.py`, `api/app/routers/oidc.py`

### 2.3 Non-negotiable invariants

The README states four invariants that "hold in every phase of the build". Each subsection below gives the mechanisms that enforce one invariant, where they live in code, and the automated tests in `api/tests/` that fail if the mechanism breaks. Test names are written `<file>::<function>`. Every name was confirmed with `grep` at commit `814d332`.

#### 2.3.1 Invariant 1: authorized targets only

> "Ownership is verified and a signed RoE is on file before any target can be acted on."

| Mechanism | Where in code | Tests that fail if it breaks |
|---|---|---|
| Ownership is proven per target: a TXT record at `_riftscope.<hostname>`, the token at `/.well-known/riftscope-challenge.txt`, or a signed letter. A letter is approved only by a person who neither uploaded it nor registered any target it covers, and never by an API token | `api/app/verification.py` (`check_dns_txt`, `check_well_known`, `HttpxFetcher`); `api/app/routers/targets.py` (`approve_letter`, `_require_independent_reviewer`) | `test_verification.py::test_dns_verification_fails_without_record`, `test_verification.py::test_well_known_wrong_token_fails`, `test_verification.py::test_letter_flow_with_four_eyes`, `test_verification.py::test_letter_uploader_cannot_approve_their_own_upload`, `test_verification.py::test_shared_letter_uses_the_same_four_eyes_rule`, `test_verification.py::test_well_known_route_refuses_an_internal_target` |
| The database refuses a `ready` target that is not `verified` (`ck_target_ready_verified`), a verified target without evidence (`ck_target_verified_evidence`), an `active` project without an RoE document (`ck_project_active_has_roe`) and a window that does not end after it starts (`ck_project_window_order`). The API also requires the RoE signer and date before activation | `api/app/models.py` (`Target`, `Project` table arguments); `api/app/routers/projects.py` (`activate_project`); `api/app/routers/targets.py` (`revoke_verification` drops the target to `draft` first) | `test_verification.py::test_ready_requires_verified`, `test_verification.py::test_mark_ready_then_revoke_drops_out_of_ready`, `test_projects.py::test_activation_requires_roe_and_signer`, `test_projects.py::test_window_must_end_after_start` (all through the API; see OI-06) |
| The gate: a target is actionable only if it is `ready` and `verified`, and its project is `active`, has an RoE document and the current time is inside its window. A mobile app target is never actionable | `api/app/gate.py` (`evaluate_target`, `assert_actionable`, `MOBILE_APP_REASON`) | `test_gate.py::test_unverified_target_is_blocked`, `test_gate.py::test_verified_but_not_ready_is_blocked`, `test_gate.py::test_window_not_yet_open_is_blocked`, `test_gate.py::test_window_closed_is_blocked`, `test_gate.py::test_closed_project_blocks_even_a_ready_target`, `test_apk_api.py::test_a_mobile_app_target_is_never_scanned_or_verified` |
| The gate is asked wherever traffic could start or continue: when a scan is planned, approved and started, on every executor poll while it runs, before a retest, a test login or a preflight, when a schedule fires, and when the AI planner drafts a plan | `api/app/routers/scans.py` (`plan_scan`, `approve_scan`); `api/app/scanning/dispatch.py` (`_start_refusal`, `enforce_gate`, `sync_signals`); `api/app/routers/findings.py` (`retest_finding_endpoint`); `api/app/scanning/retest.py`; `api/app/routers/targets.py` (`test_target_auth`, `preflight`); `api/app/scanning/schedules.py`; `api/app/ai/agents/planner.py` | `test_scans.py::test_scan_blocked_when_target_not_actionable`, `test_scan_queue.py::test_a_queued_scan_is_blocked_if_the_gate_fails_when_it_starts`, `test_scan_queue.py::test_revoking_verification_ends_the_scan_running_on_that_target`, `test_scan_queue.py::test_the_executor_learns_of_a_withdrawal_made_by_another_process`, `test_review_flow.py::test_a_retest_is_not_started_when_the_gate_has_closed`, `test_scan_schedules.py::test_a_run_is_skipped_when_the_gate_fails`, `test_gate.py::test_preflight_blocks_unverified_target` |
| Closing a project, moving its window, revoking verification or the window running out ends running scans within one executor poll | `api/app/routers/projects.py` (`close_project`, `update_project` call `dispatch.enforce_gate`); `api/app/scanning/dispatch.py` (`sync_signals` asks the gate again on every poll); `api/app/scanning/runner.py` (`withdraw`) | `test_scan_queue.py::test_revoking_verification_ends_the_scan_running_on_that_target`, `test_scan_schedules.py::test_a_schedule_disables_itself_when_the_window_has_closed` |

#### 2.3.2 Invariant 2: AI proposes, human approves, engine acts

> "The AI never sends traffic to a target."

| Mechanism | Where in code | Tests that fail if it breaks |
|---|---|---|
| An agent only produces a proposal. It is stored as an `ai_proposals` row with status `pending`; nothing else changes | `api/app/ai/service.py` (`propose`); `api/app/ai/agents/base.py` (`Agent`) | `test_ai.py::test_triage_propose_redacts_and_approve_applies`, `test_ai.py::test_triage_reject_leaves_finding_untouched` |
| A proposal takes effect only when a person with `ai:approve` approves it. API tokens are refused (`HumanOnly`). The decision is taken once, under a row lock, and refused if the subject changed since the proposal | `api/app/routers/ai.py` (approve, reject, promote routes); `api/app/ai/service.py` (`approve`, `_locked`, `_assert_fresh`); `api/app/deps.py` (`require_human`) | `test_ai.py::test_developer_can_propose_but_not_approve`, `test_ai_safety.py::test_a_proposal_can_only_be_decided_once`, `test_ai_safety.py::test_concurrent_approval_waits_for_the_lock`, `test_ai_safety.py::test_stale_false_positive_proposal_cannot_override_the_lifecycle`, `test_api_tokens.py::test_a_token_is_refused_on_every_human_only_route`, `test_api_tokens.py::test_human_only_routes_are_exactly_the_approval_and_grant_routes` |
| Approving the planner's proposal creates a scan in `awaiting_approval`. The scan itself still needs a separate human approval and passes every gate of §4.3 | `api/app/ai/agents/planner.py` (`PlannerAgent.apply`) | `test_ai.py::test_planner_approve_creates_awaiting_scan` |
| The AI package calls no code that sends target traffic. No module in `api/app/ai/` imports `app.scanning.transport`, `app.scanning.egress_proxy` or `app.scanning.engines` directly; the planner agent loads `app.scanning.transport` only indirectly, through the deterministic planner (`app.scanning.planner`), which reads constants from it. Its providers call only the configured model endpoint | `api/app/ai/providers/self_hosted.py`, `api/app/ai/providers/anthropic.py`, `api/app/ai/agents/planner.py` (desk check by `grep` of imports) | None. No test asserts the import boundary (OI-06, OI-54) |
| Model input is redacted: secrets, stored target credentials and, by default, personal data are masked, and target content is fenced as data | `api/app/ai/redaction.py`, `api/app/redaction.py`, `api/app/ai/prompts.py` | `test_ai_safety.py::test_stored_target_credentials_never_reach_a_model`, `test_ai.py::test_redaction_strips_secrets_and_pii`, `test_ai.py::test_data_boundary_fences_with_nonce` |
| APK code review findings are filed only on approval; decompiled code goes to a hosted model only when `RS_APK_REVIEW_HOSTED=true` or a person asks | `api/app/ai/agents/apk_review.py`; `api/app/apk/pipeline.py` (`review_policy`) | `test_apk_deep.py::test_approving_a_review_files_its_findings_with_the_app`, `test_apk_deep.py::test_code_is_not_sent_to_a_hosted_model_unasked` |

#### 2.3.3 Invariant 3: non-destructive by default

> "Data-modifying and brute-force tests require an explicit, separately-authorized opt-in."

| Mechanism | Where in code | Tests that fail if it breaks |
|---|---|---|
| The built-in client sends only `GET`, `HEAD` and `OPTIONS`. `POST`, `PUT`, `DELETE` and `PATCH` are allowed only when the egress context carries the destructive authorization; anything else raises `NonDestructiveViolation` | `api/app/scanning/transport.py` (`ScopedHttpClient.request`, `SAFE_METHODS`, `DESTRUCTIVE_METHODS`) | `test_destructive.py::test_transport_blocks_state_changing_methods_by_default`, `test_egress.py::test_transport_rejects_non_safe_methods` |
| The scope proxy applies the same method rule to plain-HTTP requests from external engines | `api/app/scanning/egress_proxy.py` (`EgressProxy._handle_http`) | `test_review_net.py::test_the_proxy_refuses_state_changing_methods_without_the_authorization` |
| Two keys: the project grant (`projects:manage`, a person, license feature `scan.destructive`, a signed RoE on file, enforced also by `ck_project_destructive_requires_roe`) and the per-scan opt-in. Both are checked at plan, approval and start; the run computes `allow_destructive = scan.destructive and project.allow_destructive`. Replacing the RoE withdraws the grant | `api/app/routers/projects.py` (`authorize_destructive`, `revoke_destructive`, `upload_roe`); `api/app/routers/scans.py` (`plan_scan`, `approve_scan`); `api/app/scanning/dispatch.py` (`_start_refusal`); `api/app/scanning/runner.py` (`_run_scan`) | `test_destructive.py::test_grant_requires_signed_roe`, `test_destructive.py::test_tester_cannot_grant`, `test_destructive.py::test_destructive_scan_refused_without_project_grant`, `test_destructive.py::test_destructive_scan_refused_at_approval_after_revoke`, `test_scan_queue.py::test_destructive_grant_is_rechecked_when_the_scan_starts`, `test_projects.py::test_replacing_the_roe_of_an_active_project_withdraws_the_destructive_grant` |
| No destructive class is part of a normal profile, and every destructive check of this build is an empty stub: nothing destructive is sent even with both keys | `api/app/enums.py` (`DestructiveClass`); `api/app/scanning/destructive.py` (`stub`, `is_implemented`, `NOT_IMPLEMENTED`) | `test_workflow.py::test_destructive_classes_are_not_in_any_plan`, `test_destructive.py::test_every_destructive_class_of_this_build_is_a_stub`, `test_destructive.py::test_the_plan_does_not_present_a_stub_as_an_attack_it_will_run` |
| External engines run in non-destructive configurations: Nuclei with `-etags intrusive,dos,fuzz`, `-dast=false` and only templates whose requests are `GET`, `HEAD` or `OPTIONS` (unless authorized); ZAP spider (GET) and passive scanner only | `api/app/scanning/engines.py` (Nuclei command), `api/app/scanning/nuclei_screen.py` (`EXCLUDED_TAGS`), `api/app/scanning/zap.py` | `test_nuclei.py::test_command_is_airgapped_and_proxied`, `test_review_engines.py::test_a_template_is_held_to_get_head_and_options`, `test_zap.py::test_a_whole_target_is_spidered_get_only_and_read_passively` |
| Schedules never run destructive scans | `api/app/scanning/schedules.py` (`fire` creates scans with `destructive=False`) | `test_scan_schedules.py::test_invalid_schedules_are_rejected`, `test_scan_schedules.py::test_a_due_schedule_creates_an_approved_scan_that_runs_through_the_queue` |

#### 2.3.4 Invariant 4: scope enforced below the AI

> "An egress proxy constrains the engine; it cannot reach anything the proxy does not allow."

| Mechanism | Where in code | Tests that fail if it breaks |
|---|---|---|
| A pure, deny-by-default egress policy decides every connection: host in scope, port in scope (the target's port, 80 and 443), time inside the window, and no private, loopback, link-local, reserved or shared address unless the RoE authorizes it, and no cloud metadata address unless separately authorized. The context is built only from the target and its project | `api/app/scanning/policy.py` (`evaluate`, `ip_category`, `scope_ports`, `METADATA_IPS`); `api/app/scanning/runner.py` (`build_context`) | `test_egress.py::test_out_of_scope_host_is_denied`, `test_egress.py::test_outside_window_is_denied`, `test_egress.py::test_private_and_loopback_denied_by_default`, `test_egress.py::test_metadata_ip_denied_even_when_private_allowed`, `test_egress.py::test_mapped_and_shared_addresses_are_not_public`, `test_scope_hardening.py::test_port_outside_the_scope_is_denied`, `test_scope_hardening.py::test_build_context_scopes_the_targets_port_plus_80_and_443` |
| The built-in client vets each request against the policy and connects only to the address it vetted (no second DNS lookup) | `api/app/scanning/transport.py` (`ScopedHttpClient._vet`, `pinned_send`) | `test_egress.py::test_transport_denies_out_of_scope`, `test_scope_hardening.py::test_client_refuses_another_port_on_the_scoped_host`, `test_scans.py::test_out_of_scope_address_fails_with_the_egress_reason` |
| External engines are started pointed at the scope proxy, which applies the same policy to each `CONNECT` and plain-HTTP request and refuses everything once the scan is halted | `api/app/scanning/egress_proxy.py` (`EgressProxy`); `api/app/scanning/proxy_thread.py` (`ProxyThread`); `api/app/scanning/runner.py` (`_run_engines`) | `test_scope_hardening.py::test_proxy_refuses_connect_to_another_port`, `test_scope_hardening.py::test_proxy_forwards_the_target_port_and_refuses_the_rest`, `test_nuclei.py::test_scope_proxy_refuses_everything_once_halted`, `test_zap.py::test_zap_is_started_silent_proxied_and_rate_limited` |
| Nuclei is held to what the proxy can see: `-pt http`, `-no-interactsh`, and only templates with no non-HTTP protocol block and no port outside the scope | `api/app/scanning/engines.py`; `api/app/scanning/nuclei_screen.py` | `test_scope_hardening.py::test_nuclei_is_held_to_http_templates`, `test_nuclei.py::test_nuclei_is_given_only_the_screened_templates`, `test_nuclei.py::test_a_template_for_a_port_out_of_scope_is_left_out` |

Boundaries of this invariant, stated so that no reader assumes more:

- Inside a `CONNECT` tunnel (HTTPS) the proxy sees only host and port, not method or path. There, the engine's own configuration (screened templates, ZAP's passive plan) is what keeps requests non-destructive and out of excluded paths.
- MobSF (C-04) is not behind the scope proxy. The root `compose.yaml` confines it to an internal network instead (§3.1).
- RiftScope cannot stop a program it runs from opening its own sockets. The deploy README recommends a host firewall that allows the executor to reach only the authorized targets. RiftScope does not configure or check that firewall.

**Sources:** `README.md` (Non-negotiable invariants), `api/app/gate.py`, `api/app/verification.py`, `api/app/models.py`, `api/app/scanning/policy.py`, `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/proxy_thread.py`, `api/app/scanning/destructive.py`, `api/app/scanning/dispatch.py`, `api/app/ai/service.py`, `api/app/deps.py`, `api/tests/`, `deploy/README.md` (Network posture)

### 2.4 Constraints and assumptions

**Constraints** (fixed by the design or the code):

| Constraint | Consequence | Evidence |
|---|---|---|
| RiftScope must run with no outbound internet. The images bake in every runtime dependency (Node, Playwright, Chromium, fonts, the Nuclei, jadx, apktool and ZAP binaries) | Images are built on a connected host. Nuclei templates, CVE data and rules arrive as signed files or on explicit request (§4.8) | `deploy/Dockerfile.api`, `api/Dockerfile`, `deploy/README.md` §1 |
| PostgreSQL is required, not just SQL: advisory locks, `FOR UPDATE SKIP LOCKED`, JSONB, native enums, a partial unique index, triggers on `audit_log` and the `pg_trgm` extension | Another database engine is not supported. The database role must be allowed to create `pg_trgm` (migration `0017`) | `api/app/scanning/dispatch.py`, `api/app/offline/packages.py`, `api/alembic/versions/0002_phase1_engagement_authorization_core.py`, `api/alembic/versions/0017_audit_log_paging_indexes.py` |
| The external engines are optional and installed best-effort at image build. The Nuclei download is the `linux_amd64` build | Without build-time egress, or on another CPU architecture, an engine reports itself unavailable and plans cannot include it | `deploy/Dockerfile.api`, `api/app/scanning/engines.py` |
| One installation serves one customer. Organizations inside it separate client data for client viewers; it is not a multi-tenant service | Staff roles without an organization see every organization | `api/app/scoping.py` |
| The engine version is the constant `APP_VERSION = "0.1.0"` | Definition packages that need a newer engine are refused (§6.4) | `api/app/__init__.py`, `api/app/offline/package.py` |
| One API process admits at most `RS_MAX_CONCURRENT_REQUESTS` (default 16, at most 32) requests at once, and the value must be below the connection pool | The API refuses to start otherwise; excess requests get `503` after `RS_REQUEST_QUEUE_SECONDS` | `api/app/admission.py`, `api/app/config.py` (`capacity_problem`) |
| The reverse proxy waits at most 300 seconds for the API | Long operations are held under it: one APK analysis (at most 280 s), one AI proposal (240 s), one manual update check (240 s download budget) | `deploy/nginx.conf`, `api/app/config.py`, `api/app/offline/updates.py` (`DOWNLOAD_BUDGET_SECONDS`) |

**Assumptions** (RiftScope depends on them but does not enforce them):

- A reverse proxy (C-05) sits in front of the API and overwrites `X-Real-IP`. Audit records take the client address from it (`api/app/deps.py`, `client_ip`).
- TLS is terminated in front of C-05 and `RS_PUBLIC_URL` is an `https://` address in production, so session cookies carry `Secure` (`api/app/config.py`).
- The host clock does not run far ahead. A clock set back cannot revive an expired license (§4.9), but a clock set forward by mistake stays binding until the stored high-water date is cleared in the database.
- Operators keep `RS_SECRET_KEY` secret and stable, and back up the database and the content volume (RS-AM §9).
- A host firewall limits where the scan executor may connect (deploy README, "Network posture").
- Release images carry the vendor's public key in `api/vendor-keys/`. At the documented commit that directory holds only `README.md`, so a build from source trusts `RS_VENDOR_PUBLIC_KEY` (and, in development only, the development key) or nothing (§4.9).
- Schedules and all stored times use UTC.

**Sources:** `deploy/Dockerfile.api`, `api/Dockerfile`, `deploy/nginx.conf`, `api/app/config.py`, `api/app/admission.py`, `api/app/scoping.py`, `api/app/__init__.py`, `api/app/offline/service.py` (`observe_date`), `api/vendor-keys/README.md`, `deploy/README.md`

## 3. Architecture

### 3.1 Container view

The root `compose.yaml` defines five services. They are the reference layout of this document and carry the fixed IDs `C-01` to `C-05`. The Coolify and offline compose files are variants of it (§3.4).

```mermaid
flowchart TB
    client(["Browser or API client"])
    targets(["Authorized targets"])
    subgraph host["Docker host: root compose.yaml"]
        web["C-05 web<br/>nginx, single-page app<br/>container port 80"]
        api["C-02 api<br/>FastAPI on uvicorn<br/>container port 8000"]
        worker["C-03 worker<br/>python -m app.worker<br/>scope proxy in-process"]
        db[("C-01 db<br/>PostgreSQL 16<br/>port 5432")]
        mobsf["C-04 mobsf<br/>MobSF REST API<br/>container port 8000"]
        vdb[("volume db-data")]
        vcontent[("volume content-data<br/>/data/offline")]
    end
    client -- "HTTP to port 80<br/>published as 8080 by the override" --> web
    web -- "network default: /api/ to api:8000" --> api
    api -- "network default: SQL" --> db
    worker -- "network default: SQL" --> db
    api -- "network mobsf, internal" --> mobsf
    worker -- "network mobsf, internal" --> mobsf
    db --- vdb
    api --- vcontent
    worker --- vcontent
    worker -- "network default: scan traffic" --> targets
```

The diagram shows the five containers, the two networks that join them (`default` and the internal `mobsf` network), the two named volumes, and the one route out to the authorized targets.

| ID | Service | Responsibility | Image and technology | Ports | Networks | Persistent volumes |
|---|---|---|---|---|---|---|
| C-01 | `db` | PostgreSQL database for every table in §5.1, including stored documents, reports and the audit log | `postgres:16-alpine`. Health check `pg_isready -U riftscope -d riftscope` every 5 s, 10 retries. User and database `riftscope`, password `${RS_DB_PASSWORD:-riftscope}` | 5432 on the compose network only. `docker-compose.override.yml` publishes `127.0.0.1:5432:5432` for local development | `default` | `db-data` at `/var/lib/postgresql/data` |
| C-02 | `api` | The REST API: sign-in, authorization gate, planning and approval, uploads, reports, licensing and definitions. At start it applies migrations and seeds the first administrator. It runs the notification sender and the periodic sweep. With `RS_SCAN_WORKER: external` it only queues scans | Built from `./api` (`api/Dockerfile`): `python:3.12-slim` with Node 22, Chromium, Playwright 1.49.1, and best-effort Nuclei, jadx, apktool, ZAP and a JRE. Runs as uid 10001 (`riftscope`). Command `alembic upgrade head && python -m app.seed && uvicorn app.main:app --host 0.0.0.0 --port 8000`. Depends on `db` being healthy | 8000, exposed to the compose networks, not published | `default`, `mobsf` | `content-data` at `/data/offline` |
| C-03 | `worker` | The scan executor: claims queued scans and runs them, fires due schedules, runs APK deep-analysis jobs, and makes the automatic definitions check when an administrator has enabled it | Same build as C-02, command `python -m app.worker`. `restart: unless-stopped`, `stop_grace_period: 30s`. Depends on `db` healthy and `api` started. `RS_SCAN_WORKER_ID` defaults to `worker` | None | `default`, `mobsf` | `content-data` at `/data/offline` |
| C-04 | `mobsf` | Mobile Security Framework, called over its REST API for the MobSF stage of APK deep analysis | `opensecurity/mobile-security-framework-mobsf:latest` (not pinned, OI-05). `MOBSF_API_KEY` from `RS_MOBSF_API_KEY`, `MOBSF_DOMAIN_MALWARE_SCAN: "0"`, `restart: unless-stopped` | 8000, exposed on `mobsf` only | `mobsf` | None |
| C-05 | `web` | nginx: serves the built single-page application and reverse-proxies `/api/` to `api:8000`, with per-route body limits and security headers | Built from `./web` (`web/Dockerfile`): build stage `node:22-alpine` with pnpm 10.28.0, runtime `nginx:1.27-alpine` with `web/nginx.conf`. `SERVICE_FQDN_WEB_80: "/"` lets Coolify assign it a domain. Depends on `api` | 80, exposed, not published. The override publishes `8080:80` | `default` | None |

Networks and volumes declared in `compose.yaml`:

- `default`: the project's default network (not declared explicitly). C-01, C-02, C-03 and C-05 are on it. It is the route to the scan targets.
- `mobsf`: `internal: true`, so it has no route out of the host. Only C-02, C-03 and C-04 are on it. MobSF is not behind the scope proxy and, left to itself, contacts hosts an app names; this network is what stops it.
- `db-data`: the database files.
- `content-data`: uploaded Nuclei templates, imported bundles and definition packages, and APKs waiting for deep analysis (§5.5). C-02 writes it and C-03 reads it.

Both C-02 and C-03 need the same `RS_SECRET_KEY` (C-03 decrypts stored target credentials, §5.4), the same database and the content volume. They share no memory: the queue, stop requests and the kill switch travel through the database (§4.3).

#### 3.1.1 Where the egress proxy runs

The scope proxy is **not a separate container or process**. It runs inside whichever process executes scans: C-03 in the root `compose.yaml`, or C-02 when `RS_SCAN_WORKER=embedded` (the Coolify and offline layouts).

- For each external engine run of a scan, `runner._run_engines` opens a `ProxyThread`, which starts an `EgressProxy` on its own asyncio event loop in a background thread.
- The proxy listens on `127.0.0.1` on an ephemeral port (`asyncio.start_server(..., host, 0)`), so only processes in the same container can reach it.
- The engine subprocess is started pointed at it: Nuclei with `-proxy <url>`, ZAP with `-config network.connection.httpProxy.*`. Engines are started with a minimal environment (`PATH`, `HOME`, `XDG_*`, `LANG`, `TMPDIR`), not the executor's, which holds the database address and the secret key.
- The proxy is stopped, and every connection it holds closed, when the engine run ends.
- The built-in checks, the crawl, the login and the TLS check do not use the proxy. They send through `ScopedHttpClient`, which applies the same egress policy (`policy.evaluate`) directly (§4.4).

```mermaid
flowchart LR
    subgraph exec["Scan executor process: C-03, or C-02 when embedded"]
        run["Scan thread<br/>runner._run_scan"]
        client["ScopedHttpClient<br/>checks, crawl, login, TLS"]
        proxy["EgressProxy<br/>127.0.0.1, ephemeral port<br/>own thread: ProxyThread"]
    end
    nuclei["nuclei subprocess"]
    zap["zap.sh subprocess"]
    target(["Target host and port"])
    run --> client
    run -- "one per engine run" --> proxy
    run -- "-proxy URL" --> nuclei
    run -- "httpProxy config" --> zap
    nuclei -- "CONNECT or absolute-form HTTP" --> proxy
    zap -- "CONNECT or absolute-form HTTP" --> proxy
    client -- "policy.evaluate, then pinned connection" --> target
    proxy -- "policy.evaluate, then vetted address" --> target
```

The diagram shows that both paths to a target, the built-in client and the scope proxy used by Nuclei and ZAP, live inside the executor process and apply the same egress policy before connecting.

**Sources:** `compose.yaml`, `docker-compose.override.yml`, `api/Dockerfile`, `web/Dockerfile`, `web/nginx.conf`, `api/app/scanning/proxy_thread.py` (`ProxyThread`), `api/app/scanning/egress_proxy.py` (`EgressProxy.start`), `api/app/scanning/runner.py` (`_run_engines`), `api/app/scanning/engines.py` (`child_environment`, Nuclei command), `api/app/scanning/zap.py`

### 3.2 Backend component view

The backend is one Python package, `api/app` (180 modules). The same code runs in C-02 and C-03; `RS_SCAN_WORKER` decides which process executes scans and APK jobs. The components below group its modules by responsibility.

| ID | Component | Responsibility | Main modules | Runs in |
|---|---|---|---|---|
| C-06 | HTTP API layer | Application factory, start-up guards, middleware chain (body limit, admission, CORS, OIDC state cookie, CSRF header and security headers), router registration under `/api`, error mapping (license refusals to `403`, unstorable values to `422`) | `main.py`, `body_limit.py`, `admission.py`, `routers/__init__.py`, `routers/health.py` | C-02 |
| C-07 | Identity and access | Password sign-in and lockout, OIDC sign-in, signed session cookies, API tokens, roles and permissions, organization scoping, human-only routes | `security.py`, `sessions.py`, `deps.py`, `rbac.py`, `scoping.py`, `api_tokens.py`, `routers/auth.py`, `routers/oidc.py`, `routers/users.py`, `routers/organizations.py`, `routers/api_tokens.py` | C-02 |
| C-08 | Engagement authorization | Projects, RoE documents, targets, ownership verification and the hard gate | `gate.py`, `verification.py`, `documents.py`, `routers/projects.py`, `routers/targets.py`, `routers/documents.py` | C-02 |
| C-09 | Scan orchestration | Deterministic planner, plan fingerprint, approval, queue and dispatcher, executor loop, heartbeat and reaper, kill switch, schedules, the worker entry point | `scanning/planner.py`, `scanning/plan_basis.py`, `scanning/dispatch.py`, `scanning/monitor.py`, `scanning/killswitch.py`, `scanning/schedules.py`, `worker.py`, `routers/scans.py`, `routers/schedules.py`, `routers/system.py` (kill switch, monitor) | C-02 (API side), executor |
| C-10 | Scan engine | One run of a plan: stages, login, crawl, built-in checks, TLS check, destructive stubs, normalization, de-duplication and storage, retests | `scanning/runner.py`, `scanning/stages.py`, `scanning/transport.py`, `scanning/policy.py`, `scanning/checks.py`, `scanning/crawl.py`, `scanning/auth.py`, `scanning/tls_check.py`, `scanning/normalize.py`, `scanning/destructive.py`, `scanning/retest.py`, `target_auth.py` | Executor; retests and test logins in C-02 |
| C-11 | Scope proxy and external engines | Forward proxy enforcing the egress policy for external engines; Nuclei and ZAP adapters; Nuclei template screening and resolution | `scanning/egress_proxy.py`, `scanning/proxy_thread.py`, `scanning/engines.py`, `scanning/nuclei.py`, `scanning/nuclei_screen.py`, `scanning/zap.py` | Executor |
| C-12 | Findings and triage | Finding lifecycle, triage and remediation, risk acceptance, false-positive rules, compliance mapping, remediation guidance | `triage.py`, `findings_scope.py`, `suppressions.py`, `risk_acceptance.py`, `compliance.py`, `resolutions_seed.py`, `reporting/mitigation.py`, `routers/findings.py`, `routers/suppressions.py` | C-02 |
| C-13 | Mobile app analysis | In-request static analysis of an APK, then the deep-analysis job (MobSF, decompile, AI review) | `apk/analyzer.py`, `apk/service.py`, `apk/pipeline.py`, `apk/mobsf.py`, `apk/decompile.py`, `apk/rules.py`, `routers/apk.py` | C-02 (upload), executor (job) |
| C-14 | Focus scan specifications | Parsing uploaded API specifications into a function catalog that a person approves | `specs/parsers.py`, `scanning/focus.py`, `routers/specs.py` | C-02 |
| C-15 | AI layer | Seven propose-only agents, providers, redaction, preview, batch, statistics and oversight record | `ai/service.py`, `ai/agents/*`, `ai/providers/*`, `ai/redaction.py`, `ai/prompts.py`, `routers/ai.py` | C-02; the APK review stage in the executor |
| C-16 | Reporting | One dataset rendered as HTML/PDF, DOCX, SARIF, JSON, CSV, XLSX and Jira JSON; freshness and deltas | `reporting/generate.py`, `reporting/dataset.py`, `reporting/html.py`, `reporting/pdf.py`, `reporting/html_to_pdf.cjs`, `reporting/docx_report.py`, `reporting/machine.py`, `reporting/tracker.py`, `reporting/freshness.py`, `routers/reports.py` | C-02 |
| C-17 | Licensing and entitlements | Trusted vendor keys, license verification and installation, license keys and activation requests, online activation, edition features and limits | `entitlements.py`, `offline/trust.py`, `offline/signing.py`, `offline/license.py`, `offline/licensekey.py`, `offline/service.py`, `offline/online.py`, `routers/offline.py` | C-02 |
| C-18 | Definitions and content updates | v1 bundles, v2 bundles and definition packages, revocations and fallback, online checks and the automatic update agent | `offline/bundle.py`, `offline/package.py`, `offline/packages.py`, `offline/defs.py`, `offline/updates.py`, `offline/agent.py` | C-02 (imports, manual checks), executor (automatic checks) |
| C-19 | Scan configuration | Engine settings, probe lists, header rules, APK rules, presets, configuration history, export and import | `scanning/settings.py`, `scanning/wordlists.py`, `scanning/header_rules.py`, `scan_config_history.py`, `routers/system.py`, `routers/scan_presets.py`, `routers/scan_config_history.py` | C-02; read by the executor |
| C-20 | Notifications and integrations | Notification outbox and sender, SSRF-guarded outbound requests, Jira and GitHub Issues clients | `notify.py`, `outbound.py`, `trackers/service.py`, `trackers/jira.py`, `trackers/github.py`, `routers/notifications.py`, `routers/trackers.py` | C-02 |
| C-21 | Audit log | Append-only, hash-chained audit records and chain verification | `audit.py`, `routers/audit.py` | C-02 and executor (both write entries) |
| C-22 | Uploads and files | Bounded reads, uploads sent in pieces, private working directories of external programs | `uploads.py`, `staging.py`, `workdirs.py`, `routers/uploads.py` | C-02; `workdirs.py` in the executor |
| C-23 | Persistence and housekeeping | Settings, database engine and sessions, ORM models, migrations, seeding, periodic sweep | `config.py`, `db.py`, `models.py`, `enums.py`, `seed.py`, `sweeps.py`, `api/alembic/` | Both |

"Executor" means the process that executes scans: C-03 when `RS_SCAN_WORKER=external`, otherwise C-02.

```mermaid
flowchart LR
    c06["C-06 HTTP API layer"] --> c07["C-07 Identity and access"]
    c06 --> c08["C-08 Engagement authorization"]
    c06 --> c09["C-09 Scan orchestration"]
    c06 --> c13["C-13 Mobile app analysis"]
    c06 --> c15["C-15 AI layer"]
    c06 --> c16["C-16 Reporting"]
    c06 --> c17["C-17 Licensing"]
    c06 --> c18["C-18 Definitions"]
    c09 --> c08
    c09 --> c10["C-10 Scan engine"]
    c10 --> c11["C-11 Scope proxy and engines"]
    c10 --> c12["C-12 Findings"]
    c10 --> c19["C-19 Scan configuration"]
    c18 --> c19
    c15 -. "proposals only, applied on approval" .-> c12
    c15 -. "planner creates a plan awaiting approval" .-> c09
    c09 --> c17
    c09 --> c20["C-20 Notifications"]
    c09 --> c21["C-21 Audit log"]
```

The diagram shows the main dependencies between components: requests enter through C-06, scans flow from orchestration (C-09) to the engine (C-10) and the scope proxy (C-11), and the AI layer (C-15) reaches findings and plans only through approved proposals. Most components also write audit entries through C-21, and all of them use persistence (C-23); those edges are left out for readability.

**Sources:** `api/app/main.py`, `api/app/worker.py`, `api/app/scanning/dispatch.py`, `api/app/routers/`, `api/app/scanning/`, `api/app/offline/`, `api/app/ai/`, `api/app/apk/`, `api/app/reporting/`, `api/app/trackers/`

### 3.3 Frontend structure

The web application is a single-page application (SPA) in `web/`, written in TypeScript with React and built by Vite into static files. C-05 serves the files and proxies `/api/`, so the browser talks to one origin only. The development server (`pnpm dev`, port 5173) proxies `/api` to `http://localhost:8000` instead (`web/vite.config.ts`).

**Start-up** (`web/src/main.tsx`). The theme is applied before the first paint. The application is wrapped in a TanStack Query client, a `BrowserRouter`, a theme provider, a tooltip provider and the `AuthProvider`. The query client's global error handler does two things: a `401` while signed in drops the cached user, so the route guard sends the person to sign in ("Your session ended"); a license refusal (`403` with `code` `feature`, `limit` or `entitlement`) re-reads the entitlements. Failed reads are retried once, never for a `4xx` answer.

**Routing and permission guards** (`web/src/App.tsx`, `web/src/routes/ProtectedRoute.tsx`). Every page except `/login` and the not-found page is inside the authenticated shell (`AppShell`). `ProtectedRoute` sends a signed-out user to `/login` with a return path, and a user without the route's permission to `/`. Pages that no everyday workflow passes through are loaded lazily (`lib/lazyPage.ts`).

| Path | Page | Permission required in the UI |
|---|---|---|
| `/login` | `LoginPage` | None |
| `/` | `OverviewPage` | Signed in |
| `/projects`, `/projects/:id` | `ProjectsPage`, `ProjectDetailPage` | `projects:read` |
| `/projects/:projectId/targets/:targetId`, `/targets` | `TargetPage`, `TargetsPage` | `targets:read` |
| `/findings` | `FindingsPage` | `findings:read` |
| `/scans` | `ScansDashboardPage` | `targets:read` |
| `/suppressions` | `SuppressionRulesPage` | `findings:triage` |
| `/organizations` | `OrganizationsPage` | `orgs:manage` |
| `/audit` | `AuditPage` | `audit:read` |
| `/users` | `UsersPage` | `users:read` |
| `/system/offline`, `/system/notifications` | `OfflinePage`, `NotificationsPage` | `system:manage` |
| `/system/scan-configuration` | `ScanConfigurationPage` | `scans:run` |
| `/system/ai` | `AiConsolePage` | `ai:propose` |
| `/account/tokens`, `/gallery` | `ApiTokensPage`, `GalleryPage` | Signed in |

Legacy paths redirect: `/engagements` and `/engagements/:id` to the project pages, `/mobile` to `/targets`, `/system/scan-tuning` to `/system/scan-configuration`. The navigation (`web/src/lib/nav.ts`) groups the pages under **Workspace**, **Assess**, **Govern** and **System**, with the labels **Overview**, **Projects**, **Targets**, **Findings**, **Scans**, **False-positive rules**, **Organizations**, **Audit log**, **Users**, **Scan configuration**, **AI Console**, **Licensing & Offline**, **Notifications** and **Design system**.

The UI's permission checks only hide what a user cannot do. `can(permission)` (`web/src/features/auth/AuthContext.tsx`) reads the permission list that `GET /api/auth/me` returns, which the server computes from `api/app/rbac.py`. Enforcement is always on the server (§7.3).

**API client** (`web/src/lib/api.ts`). A thin `fetch` wrapper calls `/api<path>` with `credentials: "same-origin"`, adds `X-RiftScope-CSRF: 1` to every request that is not `GET`, `HEAD` or `OPTIONS`, and turns FastAPI's `detail` into an `ApiError`. `getPage` reads the `X-Total-Count` header of paged lists. Large files go through `web/src/lib/upload.ts`, which sends them in pieces of the size the server proposes (`chunk_bytes`, 4 MB) and retries a failed piece up to four attempts.

**Source layout** (`web/src/`):

| Directory | Contents |
|---|---|
| `features/` | One folder per product area (15): `account`, `ai`, `apk`, `audit`, `auth`, `findings`, `licensing`, `organizations`, `projects`, `reports`, `scans`, `specs`, `system`, `targets`, `users` |
| `components/ui/` | The design system's base components (buttons, dialogs, tables, tabs, severity badges, toasts) built on Radix primitives |
| `components/layout/` | Application shell, command palette, shortcut sheet, status bar, page header, error boundary, theme provider |
| `lib/` | API client, uploads, labels, navigation, types, formatting and hooks |
| `pages/` | Overview, design-system gallery, not-found page |
| `routes/` | `ProtectedRoute` |
| `styles/` | Design tokens and global styles |

The source tree holds 208 TypeScript files: 156 application files, 49 test files (Vitest with Testing Library) and 3 test helpers in `test/`.

**Sources:** `web/package.json`, `web/vite.config.ts`, `web/src/main.tsx`, `web/src/App.tsx`, `web/src/routes/ProtectedRoute.tsx`, `web/src/features/auth/AuthContext.tsx`, `web/src/lib/api.ts`, `web/src/lib/upload.ts`, `web/src/lib/nav.ts`, `api/app/staging.py` (`CHUNK_BYTES`)

### 3.4 Deployment view

Three compose files deploy RiftScope. All three build the images from this repository; none pulls a published RiftScope image.

| Aspect | `compose.yaml` (with `docker-compose.override.yml`) | `deploy/docker-compose.coolify.yml` | `deploy/docker-compose.offline.yml` |
|---|---|---|---|
| Intended use | Quick start, local development, the CI smoke test | Connected self-hosting on Coolify | On-premises and air-gapped |
| Services | `db`, `api`, `worker`, `mobsf`, `web` | `db`, `api`, `web`; `mobsf` is a commented-out optional block | `db`, `api`, `web` |
| API image | `api/Dockerfile` (`python:3.12-slim`) | `deploy/Dockerfile.api` (`python:3.13-slim`) | `deploy/Dockerfile.api`, tagged `riftscope/api:offline` |
| Web image | `web/Dockerfile` with `web/nginx.conf` | `deploy/Dockerfile.web` with `deploy/nginx.conf` | `deploy/Dockerfile.web`, tagged `riftscope/web:offline` |
| Database image | `postgres:16-alpine` | `postgres:16` | `postgres:16` |
| `RS_ENV` | `${RS_ENV:-development}`; `.env.example` sets `development` | `production` | `production` |
| `RS_AIR_GAPPED` | Not set (default `false`) | Not set in the file, but the image sets `RS_AIR_GAPPED=true` (OI-01) | `"true"` |
| Who executes scans | `worker` (`RS_SCAN_WORKER: external` on both services) | `api` (default `embedded`) | `api` (default `embedded`) |
| Secrets come from | `.env` beside `compose.yaml`; `RS_SECRET_KEY` and `RS_MOBSF_API_KEY` are mandatory (`${VAR:?…}`) | Coolify's generated `SERVICE_*` variables; the operator sets `RS_VENDOR_PUBLIC_KEY` | `deploy/offline.env` through `env_file` (OI-16) |
| Networks | `default`; `mobsf` (`internal: true`) | `default` (the `mobsf` network is commented out) | `data` (`internal: true`: `db`, `api`) and `edge` (`api`, `web`) |
| Published ports | None in `compose.yaml`; the override publishes `web` `8080:80` and `db` `127.0.0.1:5432:5432` | None; Coolify's proxy gives `web` a domain with TLS (`SERVICE_FQDN_WEB_80`) | `web` `${RS_HTTP_PORT:-8080}:80` |
| Volumes | `db-data`, `content-data` | `db-data`, `offline-data` | `db-data`, `offline-data` |
| Health checks | `db` | `db`; `api` (`curl -fsS http://localhost:8000/api/health`) | `db` |
| Restart policy | `worker`, `mobsf`: `unless-stopped` | None declared | `db`, `api`, `web`: `unless-stopped` |
| `RS_COOKIE_SECURE` | Follows `RS_PUBLIC_URL` unless set | `"true"` | Follows `RS_PUBLIC_URL` unless set |
| MobSF | Service `mobsf`; `RS_MOBSF_URL` defaults to `http://mobsf:8000` | Optional; blank `RS_MOBSF_URL` turns the stage off | Not included; `offline.env.example` shows how to point at an operator-run MobSF |

**The two API images differ** (OI-04). `api/Dockerfile` runs as `USER riftscope` (uid 10001) and starts uvicorn without `exec`. `deploy/Dockerfile.api` adds `postgresql-client`, sets `RS_ENV=production`, `RS_AIR_GAPPED=true` and `UV_OFFLINE=1` in the image, starts through `deploy/api-entrypoint.sh` (which hands `/data/offline` to the service user and then drops root with `setpriv`), and starts uvicorn with `exec` so it receives the stop signal. Only the `api/Dockerfile` build has `api/.dockerignore` in effect; `deploy/Dockerfile.api` copies `api/` from the repository root (OI-58). Both images install Node 22, Chromium from the Debian archive, Playwright 1.49.1, Nuclei 3.11.1 and ZAP 2.17.0 (each checked against its published SHA-256), jadx 1.5.1 and apktool 2.11.1 (no checksum), all best-effort.

**Start-up sequence.**

1. C-01 starts; C-02 waits for its health check (`depends_on: condition: service_healthy`).
2. C-02 runs `alembic upgrade head`, then `python -m app.seed` (creates the first administrator if none exists), then uvicorn (§5.3).
3. `create_app` refuses to start when `RS_SECRET_KEY` is unusable, when the vendor key configuration is refused, when `RS_UPDATE_SERVER_URL` is not `https://` outside development, or when the request limit does not fit the connection pool (§4.1, §4.9).
4. The start-up hook syncs the kill switch from the database, seeds the remediation library, records the scan-configuration history baseline, and, only when C-02 executes scans, closes out scans and APK jobs its last run left behind and starts the executor loop. The notification sender and the periodic sweep start when `RS_BACKGROUND_JOBS` is true (default).
5. In the root layout, C-03 starts after C-02 has started. It does not migrate: if it reaches the database before the migrations are done, it fails and `restart: unless-stopped` starts it again (comment in `compose.yaml`). It refuses to start on an unusable secret key, on executor settings under which a scan could outlive its row, and under a worker ID another live worker is reporting under (§4.3).

**Reverse proxy** (C-05, identical server blocks in `web/nginx.conf` and `deploy/nginx.conf`):

| Location | Upstream | Body limit | Purpose |
|---|---|---|---|
| `/api/` | `http://api:8000` | 2 MB | JSON API |
| `^/api/uploads/[^/]+$` | `http://api:8000` | 8 MB | One piece of an upload sent in pieces |
| APK, Nuclei templates and bundle uploads sent whole | `http://api:8000` | 512 MB | `/api/(projects\|targets)/{id}/apk`, `/api/system/nuclei-templates`, `/api/system/bundles` |
| Documents, specifications, bulk pastes, configuration import | `http://api:8000` | 20 MB | RoE, letters, specs, `targets/bulk`, `scan-wordlists/bulk`, `scan-config/import` |
| `/`, `/index.html` | Static SPA | n/a | SPA fallback to `index.html`; `Cache-Control: no-cache` |
| `/assets/` | Static files | n/a | Fingerprinted bundle, cached one year; a missing file is `404` |

For every API location nginx sets `Host`, `X-Real-IP` (overwritten with the connecting address), `X-Forwarded-For` and `X-Forwarded-Proto`, and waits up to 300 seconds (`proxy_read_timeout`). It hides its version (`server_tokens off`), sends `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: same-origin` on every location, and on the SPA locations a Content-Security-Policy that allows only same-origin scripts, styles (plus inline styles), images, fonts and connections, with `frame-ancestors 'none'`. The API applies its own body limits whether or not it sits behind nginx (`api/app/body_limit.py`, §7.4).

```mermaid
flowchart LR
    op(["Operator browser"])
    subgraph offline["deploy/docker-compose.offline.yml"]
        web["web<br/>nginx, published port"]
        api["api<br/>executes scans, embedded"]
        db[("db")]
    end
    targets(["Authorized targets"])
    op -- "RS_HTTP_PORT to 80" --> web
    web -- "network edge" --> api
    api -- "network data, internal" --> db
    api -- "scan traffic, should be pinned<br/>by a host firewall" --> targets
```

The diagram shows the offline layout: only `web` publishes a port, the database sits alone on an internal network with the API, and the API itself executes scans.

**Sources:** `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `deploy/offline.env.example`, `.env.example`, `api/Dockerfile`, `deploy/Dockerfile.api`, `deploy/api-entrypoint.sh`, `web/Dockerfile`, `deploy/Dockerfile.web`, `web/nginx.conf`, `deploy/nginx.conf`, `api/app/main.py` (`create_app`, start-up hooks), `api/app/worker.py` (`main`), `api/app/seed.py`

### 3.5 Technology stack

Versions are those resolved at commit `814d332`: Python packages from `api/uv.lock` (the specifier in `api/pyproject.toml` in brackets), web packages from `web/pnpm-lock.yaml`, system components from the Dockerfiles and compose files.

| Layer | Component and version | Where fixed |
|---|---|---|
| Backend runtime | Python 3.12 (`api/Dockerfile`) or 3.13 (`deploy/Dockerfile.api`); `requires-python >=3.12` | Dockerfiles, `api/pyproject.toml` |
| Web framework | FastAPI 0.162.0 (`>=0.115`) on Starlette 1.10.0; uvicorn 0.54.0 (`uvicorn[standard]>=0.30`) | `api/uv.lock` |
| Data access | SQLAlchemy 2.1.6 (`>=2.0.30`), Alembic 1.20.1 (`>=1.13`), psycopg 3.3.6 (`psycopg[binary]>=3.2`) | `api/uv.lock` |
| Settings and validation | pydantic 2.14.1, pydantic-settings 2.16.1 | `api/uv.lock` |
| Authentication | argon2-cffi 25.1.0, PyJWT 2.15.1, Authlib 1.9.1 (OIDC client), itsdangerous 2.2.0 (signed OIDC state cookie) | `api/uv.lock` |
| Cryptography | cryptography 50.0.2 (Ed25519 verification, HKDF, Fernet) | `api/uv.lock` |
| Outbound HTTP and DNS | httpx 0.28.1, dnspython 2.9.0 | `api/uv.lock` |
| Parsing and documents | python-multipart 0.0.32, PyYAML 6.0.3, python-docx 1.2.0, pypdf 6.21.3, openpyxl 3.1.5, cvss 3.6 | `api/uv.lock` |
| PDF rendering | Node.js 22 (NodeSource `setup_22.x`), Playwright 1.49.1, Chromium and `fonts-liberation` from the Debian archive; Geist and Geist Mono embedded (`api/app/reporting/fonts/`) | Dockerfiles |
| Scan engines | Nuclei 3.11.1, ZAP 2.17.0, Debian `default-jre-headless` | Dockerfile build arguments |
| APK tools | jadx 1.5.1, apktool 2.11.1; MobSF `opensecurity/mobile-security-framework-mobsf:latest` | Dockerfile build arguments, `compose.yaml` |
| Packaging | uv 0.5.11 | Dockerfiles |
| Database | PostgreSQL 16 (`postgres:16-alpine` in `compose.yaml` and CI, `postgres:16` in the deploy files); extension `pg_trgm` | Compose files, `.github/workflows/ci.yml`, migration `0017` |
| Web server | nginx 1.27 (`nginx:1.27-alpine`) | `web/Dockerfile`, `deploy/Dockerfile.web` |
| Frontend libraries | React 19.3.1, React Router DOM 7.18.4, TanStack Query 5.105.0, Radix UI primitives (for example `@radix-ui/react-dialog` 1.3.1), lucide-react 1.62.0, clsx 2.1.1, Geist fonts (`@fontsource-variable/geist` 5.3.0) | `web/pnpm-lock.yaml` |
| Frontend build | TypeScript 6.0.3, Vite 8.3.5, Tailwind CSS 4.3.3, Node 22 (`node:22-alpine` or `node:22-slim`), pnpm 10.28.0 | `web/pnpm-lock.yaml`, `web/package.json`, Dockerfiles |
| Quality tools | pytest 9.1.1, ruff 0.17.3, mypy 2.4.0 (Python dev group); ESLint 10.13.0, Vitest 5.0.5, jsdom 30.1.3 | `api/uv.lock`, `web/pnpm-lock.yaml` |
| AI providers (optional) | A self-hosted OpenAI-compatible endpoint over httpx; or the hosted provider through the `anthropic` SDK, which is not a declared dependency (OI-02). Default model ID `claude-opus-5-5` | `api/app/ai/providers/`, `api/app/config.py` |

**Sources:** `api/pyproject.toml`, `api/uv.lock`, `web/package.json`, `web/pnpm-lock.yaml`, `api/Dockerfile`, `deploy/Dockerfile.api`, `web/Dockerfile`, `deploy/Dockerfile.web`, `compose.yaml`, `.github/workflows/ci.yml`

## 4. Runtime behaviour

Each subsection describes one flow: a sequence diagram where the flow involves several parties, then the steps, states and failure handling, as the code implements them.

### 4.1 Authentication and sessions

A request to the API is authenticated in one of two ways (`api/app/deps.py`, `get_current_user`):

- **API token.** A request with `Authorization: Bearer rs_…` is judged by the token alone, even if a session cookie rides along.
- **Session cookie.** Otherwise the `rs_session` cookie (setting `RS_SESSION_COOKIE`) must hold a valid session.

Anything else is `401 Not authenticated`. The only routes that need no authentication are `GET /api/health`, `GET /api/auth/config`, `POST /api/auth/login`, `POST /api/auth/logout` and the two OIDC routes, besides the OpenAPI document and its viewer (§6.1).

**Password sign-in** (`POST /api/auth/login`, `api/app/routers/auth.py`, `login`):

1. If `RS_PASSWORD_LOGIN_ENABLED` is false, answer `403 Password login is disabled`.
2. Look up the user by e-mail (case-insensitive) and always run the Argon2 verification, against a fixed dummy hash when the account does not exist, so timing does not reveal which accounts exist (`api/app/security.py`, `verify_password`).
3. An unknown address, a locked account, a wrong password and a disabled account all get the same `401 Invalid email or password`.
4. A wrong password adds one to `users.failed_logins` in a single `UPDATE`, so parallel guesses each count. At `RS_MAX_FAILED_LOGINS` (default 10) the account is locked for `RS_LOCKOUT_MINUTES` (default 15) and the counter resets. Audit: `auth.login_failed` or `auth.lockout`; the tried password is never recorded.
5. A correct password clears the counter only if the account is still unlocked at that instant, then issues the session and records `auth.login`.

**Session.** The cookie holds a JWT signed with HS256 under `RS_SECRET_KEY` (`api/app/security.py`, `create_session_token`), with claims `sub` (user ID), `ver` (the user's `session_version`), `iat` and `exp` (now plus `RS_SESSION_TTL_MINUTES`, default 480). It is set `HttpOnly`, `SameSite=Lax`, path `/`, with a matching `max-age`, and `Secure` when `RS_COOKIE_SECURE` is true, or is unset and `RS_PUBLIC_URL` starts with `https://` (`api/app/sessions.py`, `api/app/config.py`). There is no server-side session store. On every request the user must exist, be active, and have the same `session_version` as the token, or the answer is `401 Session is no longer valid`.

**Revocation.** Incrementing `users.session_version` ends every outstanding session of that user. It happens on sign-out (which therefore signs the user out on every device), on a password change (the current session is then re-issued), and when an administrator changes the user's role, organization or active state (`api/app/routers/users.py`).

**Cross-site request forgery.** Middleware in `api/app/main.py` refuses any request that is not `GET`, `HEAD` or `OPTIONS` and lacks the header `X-RiftScope-CSRF: 1` (`403 Missing CSRF header`). A request that carries a bearer token and no session cookie is exempt, because it carries no ambient credential. The same middleware adds `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` and `Cache-Control: no-store` to responses that do not set them.

**Password change** (`POST /api/auth/password`). A person only (API tokens are refused). The new password must be at least 12 characters (`MIN_PASSWORD_LENGTH`). A wrong current password counts towards the same lock as a failed sign-in; a locked account gets `429`.

**OIDC single sign-on** is enabled when `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID` and `RS_OIDC_CLIENT_SECRET` are all set (`Settings.oidc_enabled`).

```mermaid
sequenceDiagram
    autonumber
    actor U as User browser
    participant API as C-02 api
    participant IdP as OIDC identity provider
    participant DB as C-01 db
    U->>API: GET /api/auth/oidc/login
    API->>IdP: GET issuer/.well-known/openid-configuration
    API-->>U: 302 to authorize endpoint, PKCE S256, state and nonce in signed rs_oidc cookie
    U->>IdP: authenticate
    IdP-->>U: 302 to RS_PUBLIC_URL/api/auth/oidc/callback with code
    U->>API: GET /api/auth/oidc/callback
    API->>IdP: exchange code with PKCE verifier, receive ID token
    API->>DB: find user by issuer and subject, or link, or provision
    alt accepted
        API->>DB: audit auth.login method sso
        API-->>U: 303 to RS_PUBLIC_URL/ with rs_session cookie
    else refused
        API-->>U: 303 to /login?error=code
    end
```

The diagram shows the authorization-code flow with PKCE: the browser is redirected to the identity provider and back, and the API exchanges the code server-side before it maps the identity to a local user.

1. `GET /api/auth/oidc/login` registers the provider with Authlib from the issuer's discovery document, keeps state, nonce and the PKCE verifier in the `rs_oidc` cookie (Starlette session middleware, signed with `RS_SECRET_KEY`, valid 600 seconds, `SameSite=Lax`, `Secure` as above) and redirects with scopes `RS_OIDC_SCOPES` (default `openid email profile`) and `code_challenge_method=S256`.
2. The callback exchanges the code; a failure redirects to `/login?error=sso_failed`.
3. `resolve_sso_user` (`api/app/routers/oidc.py`) maps the claims to a user and never raises privileges:
   - an account already linked to the same issuer and subject signs in;
   - otherwise an account with the same e-mail is linked only if the IdP sets `email_verified: true` and the account has no other subject (`user.sso_link` in the audit log); otherwise `sso_email_unverified` or `sso_account_conflict`;
   - otherwise a new user is created only if `RS_OIDC_AUTO_PROVISION` is true, the token has an e-mail the IdP marks as verified, the default role (`RS_OIDC_DEFAULT_ROLE`, default `Developer`) is not `ClientViewer`, the license includes `sso.provisioning` and a seat is free (`user.create`, `via: sso_auto_provision`); otherwise `sso_not_provisioned` or `sso_seat_limit`;
   - a disabled account is refused (`account_disabled`).
4. On success the API issues the session cookie, records `auth.login` with `method: sso`, and redirects to `RS_PUBLIC_URL/`.

**API tokens** (`api/app/api_tokens.py`). A token is `rs_` followed by 43 URL-safe characters (256 random bits). It is shown once. The database stores its SHA-256 hash and an 11-character display prefix. Expiry defaults to 90 days and is at most 365; a user has at most 25 active tokens. A token acts as its user with the user's current role; a read-only token may only send `GET`, `HEAD` and `OPTIONS`. A token stops working when it is revoked or when it expires, and is refused while its user is inactive. A change of the user's active state revokes each of their tokens that still works (`api_tokens.revoke_all`, one `api_token.revoke` audit entry per token): disabling the account revokes them, and enabling it revokes any token that an account disabled by a build before `4a246de` still holds, so no token comes back with the account. Expired tokens are left as they are. A password change, a lockout or disabled password sign-in does not affect a token. Tokens are refused on every human-only route (`deps.require_human`): approving or rejecting a scan plan or an AI proposal, promoting a proposal to the library, approving a schedule or running it now, approving a letter or a function catalog (and deciding single functions, checked in the handler), accepting a risk, granting destructive testing, resuming after the kill switch, creating, changing or deleting users, creating tokens, changing one's password and deleting a project. Creating a token needs a person and the license feature `api_tokens`.

**Client address.** Audit records take the client address from `X-Real-IP`, which C-05 overwrites, and fall back to the socket peer; `X-Forwarded-For` is ignored (`deps.client_ip`).

**Sources:** `api/app/deps.py`, `api/app/security.py`, `api/app/sessions.py`, `api/app/main.py` (`csrf_and_headers`, `SessionMiddleware`), `api/app/routers/auth.py`, `api/app/routers/oidc.py`, `api/app/routers/users.py`, `api/app/api_tokens.py`, `api/app/schemas.py` (`LoginIn`, `PasswordChangeIn`), `api/app/config.py`

### 4.2 Target authorization (ownership verification and RoE)

```mermaid
sequenceDiagram
    autonumber
    actor L as Lead
    actor R as Second reviewer
    participant API as C-02 api
    participant DB as C-01 db
    participant DNS as DNS resolver
    participant T as Target host
    L->>API: POST /api/projects (name, organization, window)
    API->>DB: project status draft
    L->>API: PUT /api/projects/{id}/roe (signed RoE file)
    API->>DB: document with SHA-256, project.roe_document_id
    L->>API: PATCH /api/projects/{id} (roe_signed_by, roe_signed_on)
    L->>API: POST /api/projects/{id}/activate
    API->>DB: status active, CHECK requires the RoE document
    L->>API: POST /api/projects/{id}/targets
    API->>DB: target draft, unverified, verification token
    alt DNS TXT
        L->>API: POST /api/targets/{id}/verify/dns
        API->>DNS: TXT _riftscope.hostname
    else well-known file
        L->>API: POST /api/targets/{id}/verify/well-known
        API->>T: GET /.well-known/riftscope-challenge.txt to a policy-checked address
    else signed letter
        L->>API: PUT /api/targets/{id}/verify/letter
        API->>DB: verification pending_review
        R->>API: POST /api/targets/{id}/verify/letter/approve
        API->>API: reviewer is a person, not the uploader or a registrant
    end
    API->>DB: verified with method, time and actor, attempt and audit entry
    L->>API: POST /api/targets/{id}/ready
    API->>DB: status ready, CHECK requires verified
    Note over API,DB: gate.evaluate_target is now actionable while inside the window
```

The diagram shows the path from a new project to an actionable target: the RoE and its signer are recorded, the project is activated, and each target's ownership is proven by one of three methods before it is marked ready. The order of project activation and target verification is not fixed; the gate needs both.

**States** (`api/app/enums.py`):

| Entity | States | Rules |
|---|---|---|
| Project (`ProjectStatus`) | `draft`, `active`, `closed` | Activation needs an RoE document, a signer and a signing date. `closed` is final: a closed project cannot be changed, reactivated, or given targets, and its targets are frozen (`api/app/routers/projects.py`, `api/app/routers/targets.py`) |
| Target (`TargetStatus`) | `draft`, `ready`, `retired` | `ready` requires `verification_status = verified` (database CHECK). `retired` is defined but no code path sets it (OI-12) |
| Ownership (`VerificationStatus`) | `unverified`, `pending`, `pending_review`, `verified`, `revoked` | `verified` requires `verified_at` and `verification_method` (CHECK). A failed DNS or well-known check sets `pending`, except while a letter is waiting for review, which is `pending_review` |
| Method (`VerificationMethod`) | `dns_txt`, `well_known`, `signed_letter` | |

**Verification steps** (`api/app/verification.py`, `api/app/routers/targets.py`):

1. Each target gets a random verification token when it is created.
2. `dns_txt`: a TXT record at `_riftscope.<hostname>` must contain the token.
3. `well_known`: `GET <origin>/.well-known/riftscope-challenge.txt` must answer `200` with a body that contains the token (OI-56). The fetcher resolves the host, refuses private, loopback, link-local, reserved and metadata addresses unless the project authorizes them (the same categories as the scan egress policy), connects only to the vetted address and reads at most 4,096 characters.
4. `signed_letter`: an uploaded letter (PDF, PNG, JPEG or text, at most 15 MB) puts the target in `pending_review`. One letter can cover several targets of the project (`PUT /api/projects/{id}/verify/letter`). Approval needs `targets:verify`, a person, and a reviewer who neither uploaded the letter nor registered any of its targets.
5. Every check, submission, approval and revocation is appended to `verification_attempts` and to the audit log.
6. `POST /api/targets/{id}/ready` (`targets:manage`) sets `ready`; it is refused unless the target is verified.

**Withdrawal.** `POST /api/targets/{id}/verification/revoke` sets the target to `draft` and `revoked` and calls `dispatch.enforce_gate`, so a scan running on it ends at its next request (in another process, within one executor poll). Closing the project or moving its window does the same.

**The gate** (`api/app/gate.py`, `evaluate_target`) is a pure function of the target and its project. It returns the list of reasons the target is not actionable:

- the target is a mobile app (never actionable: it is analysed from its APK, §4.5);
- the target is not `ready`, or its ownership is not `verified`;
- the project is not `active`, has no RoE document, or the time is before `window_start` or at or after `window_end`.

`assert_actionable` raises `TargetNotActionable` with those reasons. Routes answer `409` with `{"message", "reasons"}`; a scan refused at planning is still stored as `blocked` with the reasons and an audit entry `scan.blocked`. `GET /api/targets/{id}/gate` shows the decision, and `POST /api/targets/{id}/preflight` exercises it without sending traffic. Every call site is listed in §2.3.1.

**Sources:** `api/app/gate.py`, `api/app/verification.py`, `api/app/documents.py` (`ALLOWED_TYPES`, `MAX_BYTES`), `api/app/routers/projects.py`, `api/app/routers/targets.py`, `api/app/models.py` (`Project`, `Target`, `VerificationAttempt`), `api/app/enums.py`

### 4.3 Scan lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor P as Tester
    actor A as Approver
    participant API as C-02 api
    participant DB as C-01 db
    participant W as Executor C-03
    participant T as Target
    P->>API: POST /api/targets/{id}/scans (profile, intensity, options)
    API->>API: kill switch, license features, gate, destructive grant
    API->>DB: scan awaiting_approval with plan and fingerprint, audit scan.plan
    A->>API: POST /api/scans/{id}/approve (a person)
    API->>DB: lock row, gate, fingerprint, license, grant, four-eyes policy
    API->>DB: approved then queued, audit scan.approve and scan.queued
    loop every RS_SCAN_POLL_SECONDS
        W->>DB: heartbeat, kill switch, stop requests, gate of running scans
        W->>DB: dispatch lock, waiting scans FOR UPDATE SKIP LOCKED
    end
    W->>DB: start checks pass: running, claimed_by, audit scan.start
    W->>T: stages: login, crawl, checks, engines through the scope proxy
    W->>DB: request log and live progress while it runs
    W->>DB: findings, coverage, timeline, final status
    W->>DB: audit scan.executed, notification scan.finished
```

The diagram shows a scan in the root layout: a plan made by one person, approved by a person, queued, claimed by the worker on one of its polls, run against the target and stored. With `RS_SCAN_WORKER=embedded` the API dispatches at approval and runs the scan in a thread of its own process.

**States** (`api/app/enums.py`, `ScanStatus`). Terminal states are `completed`, `rejected`, `cancelled`, `killed`, `failed` and `blocked`. `awaiting_triage` is a legacy value no longer entered (migration `0012`).

```mermaid
flowchart LR
    plan(("plan")) -- "gate open" --> AA["awaiting_approval"]
    plan -- "gate closed" --> BL["blocked"]
    AA -- "approve" --> AP["approved"]
    AA -- "reject" --> RJ["rejected"]
    AA -- "gate closed or plan changed" --> BL
    AP -- "slot and target free" --> RU["running"]
    AP -- "no slot, target busy,<br/>or external worker" --> QU["queued"]
    AP -- "kill switch" --> KI["killed"]
    QU -- "claimed" --> RU
    QU -- "gate, license, plan change,<br/>or approval too old" --> BL
    QU -- "kill switch" --> KI
    QU -- "Stop" --> CA["cancelled"]
    RU -- "plan ran, possibly partial" --> CO["completed"]
    RU -- "kill switch" --> KI
    RU -- "Stop, or authorization withdrawn" --> CA
    RU -- "no answer, error, interrupted" --> FA["failed"]
```

The diagram shows every transition of a scan's status and what causes it.

**Steps.**

1. **Plan** (`scans:run`, API tokens allowed). Refused with `409` while the kill switch is engaged. The license must include `scan`, plus `focus`, `scan.nuclei`, `scan.zap` or `scan.destructive` when the plan uses them, and `scan.authenticated` when the target has credentials (`entitlements.plan_features`). The gate is asked (§4.2). A destructive plan needs the project grant. The deterministic planner (`api/app/scanning/planner.py`, `build_plan`) turns profile (`quick`, `full`, `focus`), intensity (`passive`, `active`, `thorough`; `safe` is read as `active`) and options into test classes, a severity floor and a request estimate, freezing rates, budget, timeouts and User-Agent from Scan configuration into the plan. `plan_basis.stamp` adds a fingerprint of what the plan does not freeze: probe lists, header rules, the target's settings and credentials, the project's network permissions, the Nuclei templates. A plan with nothing to run is refused with `422`.
2. **Approve** (`scans:run`, a person). The row is locked so two decisions cannot interleave. Approval is refused if the kill switch is engaged, the gate is closed (the scan becomes `blocked`), the fingerprint no longer matches (`blocked`, "This plan no longer says what would run"), the license no longer covers it, or the destructive grant was withdrawn. When the approval policy asks for a second person (`second_approver`: `off` by default, `destructive` or `always`), the planner cannot approve their own plan (`403`). **Reject** sets `rejected`.
3. **Queue.** `dispatch.submit` either starts the scan at once (embedded, slot free) or marks it `queued` (audit `scan.queued` with the reason).
4. **Start.** Each dispatch pass (`dispatch._claim`) takes a transaction-scoped advisory lock and reads waiting scans oldest approval first with `FOR UPDATE SKIP LOCKED`. A scan starts only if: it was approved within `RS_SCAN_APPROVAL_MAX_AGE_HOURS` (default 24, else `blocked` "Approved too long ago"); fewer than `min(Scan configuration max_concurrent_scans, license concurrent_scans)` scans run (default 2, at most 20); no other scan and no retest of this process runs on the same target; and the gate, the destructive grant, the license and the fingerprint all still hold (else `blocked`, audit `scan.blocked`).
5. **Run** (`api/app/scanning/runner.py`). The run reads everything it needs, releases its database connection, then goes through fixed stages (`api/app/scanning/stages.py`): login (targets with credentials), crawl (when planned), each built-in check, each external engine, each destructive class (two-key scans only), store. Every request is logged in `scan_requests`; live progress is published to `scan_live_progress`. §4.4 describes what each request passes.
6. **Store.** Findings are normalized, filtered by the severity floor, de-duplicated by fingerprint (`sha256` of target, endpoint, parameter and CWE), inserted or refreshed; a human-confirmed severity is kept and a finding closed as fixed that is seen again is reopened. Coverage per check, the timeline and the change summary are stored on the scan.
7. **Finish.** The executor records `scan.executed`, runs the finish hooks (the `scan.finished` notification, §4.10) and dispatches the next waiting scan.

**Failure handling** (`api/app/scanning/runner.py`, `api/app/scanning/dispatch.py`, `api/app/scanning/monitor.py`):

| Cause | Final status | Findings so far |
|---|---|---|
| Kill switch | `killed` | Kept |
| Stop of one scan | `cancelled` | Kept |
| Authorization withdrawn or window closed (gate refusal while running) | `cancelled` | Kept |
| Request budget reached, a check, the crawl or an engine failed, an engine hit its time limit | `completed` with `partial_reason` | Kept |
| Executor shutting down (`SIGTERM`), or unable to read the kill switch for the grace period | `failed`, interrupted | Kept |
| Target answered nothing, or the login failed | `failed` | None to keep |
| Executor died (killed, crashed, host lost) | `failed`, interrupted, set by the reaper | Lost; the request log and the stages up to the last report remain |

- **Heartbeat and reaper.** Every executor writes a row to `scan_executors` on each poll (`RS_SCAN_POLL_SECONDS`, default 2). Every 30 seconds it closes out scans whose thread ended without recording it, and reaps the running scans of executors silent for longer than `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS` (default 180), declared lost on a second look. The API's minute sweep reaps as well, so a lone worker that died is still noticed (`api/app/sweeps.py`).
- **Dead-man's switch.** When an executor has not read the kill switch and stop requests for `RS_SCAN_SIGNAL_GRACE_SECONDS` (default 60, never less than five polls), its scans end themselves. The executor refuses to start if that grace is not shorter than the executor timeout, or is zero with an external worker (`Settings.scan_executor_problem`).
- **Drain.** On `SIGTERM` the executor starts nothing more, asks its scans to end at their next request and waits `RS_SCAN_SHUTDOWN_GRACE_SECONDS` (default 20) for them to store what they found.
- **Restart recovery.** At start an executor marks the scans it had claimed and left running as `failed` (interrupted); queued scans are kept (`runner.recover_interrupted`). A worker refuses to start under a `RS_SCAN_WORKER_ID` another live worker reports under.
- **Monitoring.** `GET /api/system/scan-monitor` (`scans:run`) returns executors, queue, running scans, recent outcomes and alerts (`no_executor`, `executor_lost`, `executor_late`, `scan_stalled`, `queue_waiting`, `kill_switch`); with `?strict=true` it answers `503` while a `danger` alert stands.

**Stop** (`POST /api/scans/{id}/stop`, `scans:run`, API tokens allowed). A waiting scan is cancelled at once. For a running scan `scans.stop_requested` is persisted and the in-process signal is set; the scan ends at its next request (in a worker, within one poll). A scan whose executor is gone is closed at once.

**Schedules** (`api/app/scanning/schedules.py`). A schedule runs a non-destructive Quick or Full scan of one target every N hours, daily or weekly at a UTC time. It fires only under a standing approval recorded by a person; changing what or when it runs clears the approval, and the second-approver policy applies. The executor checks due schedules every `RS_SCHEDULE_TICK_SECONDS` (default 30). Each firing creates an ordinary approved scan that goes through the queue and the start checks. A firing is skipped, with the reason recorded, when the kill switch is engaged, the gate fails, the previous run has not finished, the license no longer covers it or the standing approval no longer matches the plan (`approved_basis`). A firing found later than `RS_SCHEDULE_MISFIRE_GRACE_HOURS` (default 6) is recorded as missed. A schedule disables itself when its project window has closed.

#### 4.3.1 Kill switch

| Aspect | Behaviour | Code |
|---|---|---|
| Engage | `POST /api/system/kill-switch` with a reason (`scans:run`; API tokens allowed). Sets `system_state.scanning_halted`, sets the in-process halt event, ends every `approved` or `queued` scan as `killed`, audit `killswitch.engage` | `api/app/routers/system.py` (`engage_kill_switch`), `api/app/scanning/killswitch.py` (`halt`), `api/app/scanning/dispatch.py` (`halt_waiting`) |
| Effect on running scans | The scoped client checks the halt before every request and while waiting for the rate limiter; the scope proxy checks it every 0.5 s and closes open tunnels; Nuclei and ZAP are stopped. A scan run by a worker learns of the halt within one poll, because the switch travels through the database | `api/app/scanning/transport.py` (`_halt_guard`), `api/app/scanning/egress_proxy.py` (`HALT_POLL`), `api/app/scanning/dispatch.py` (`sync_signals`), `api/app/scanning/killswitch.py` (`mirror_from_db`) |
| While engaged | Planning and approval answer `409`; nothing is dispatched (each pass ends waiting scans again); schedules are skipped; retests and test logins are refused | `api/app/routers/scans.py`, `api/app/scanning/dispatch.py` (`_claim`), `api/app/scanning/schedules.py`, `api/app/routers/targets.py` |
| Resume | `POST /api/system/resume` (`scans:run`, a person). Clears the flag, audit `killswitch.resume`. Killed scans do not restart: each needs a new plan and approval | `api/app/routers/system.py` (`resume_scanning`), `api/app/scanning/killswitch.py` (`resume`) |
| Licensing | Never gated | `api/app/entitlements.py` (`ALWAYS_ON`) |

#### 4.3.2 Destructive-test opt-in

Destructive test classes (`DestructiveClass`: `active_sql_injection`, `brute_force`, `command_injection`, `file_upload_abuse`) are never part of a normal profile. They need two keys:

1. **Project grant.** `POST /api/projects/{id}/destructive-authorization` (`projects:manage`, a person, license feature `scan.destructive`), refused for a closed project and unless an RoE document, signer and signing date are on file. The database also refuses `allow_destructive` without an RoE document (`ck_project_destructive_requires_roe`). Replacing the RoE document withdraws the grant. `DELETE` on the same path withdraws it; a scan already running keeps the grant it started with.
2. **Per-scan opt-in.** `destructive: true` in the plan request.

Both are checked at plan, approval and start. The run sets `allow_destructive = scan.destructive and project.allow_destructive`; only then does the scoped client (and the scope proxy on plain HTTP) allow `POST`, `PUT`, `DELETE` and `PATCH`. Scope, window and address rules do not change. In this build every destructive check is an empty stub marked `@stub`: a two-key scan sends no destructive traffic, and the plan and timeline say "not implemented in this build — nothing was sent" (`api/app/scanning/destructive.py`). A deployment that implements a class does so in code, for the techniques its RoE authorizes.

**Sources:** `api/app/routers/scans.py` (`plan_scan`, `approve_scan`, `reject_scan`, `stop_scan`), `api/app/scanning/planner.py`, `api/app/scanning/plan_basis.py`, `api/app/scanning/dispatch.py`, `api/app/scanning/runner.py`, `api/app/scanning/stages.py`, `api/app/scanning/monitor.py`, `api/app/scanning/killswitch.py`, `api/app/scanning/schedules.py`, `api/app/scanning/settings.py` (`ScanSettings`), `api/app/scanning/destructive.py`, `api/app/routers/system.py`, `api/app/routers/projects.py`, `api/app/worker.py`, `api/app/config.py`, `api/app/enums.py`, `docs/scan-flow.md`

### 4.4 Scope enforcement and the egress proxy

```mermaid
sequenceDiagram
    autonumber
    participant R as Scan thread
    participant C as ScopedHttpClient
    participant P as EgressProxy 127.0.0.1
    participant E as Nuclei or ZAP
    participant D as DNS resolver
    participant T as Target
    R->>C: request for a built-in check
    C->>C: halt, logout and action links, method, excluded path
    C->>D: resolve host, answer reused for 30 s
    C->>C: policy.evaluate host, port, window, addresses
    C->>C: request budget, rate limiter, halt again
    C->>T: connect to a vetted address, deadline, capped body
    T-->>C: response, logged in scan_requests
    R->>P: open ProxyThread for one engine run
    R->>E: start engine pointed at the proxy
    E->>P: CONNECT host:port, or absolute-form HTTP request
    P->>D: resolve host, answer reused for 30 s
    P->>P: policy.evaluate, and on plain HTTP the method and excluded path
    alt allowed
        P->>T: connect to a vetted address and relay
    else refused
        P-->>E: 403 Blocked by RiftScope egress policy
    end
    R->>P: engine ended, stop proxy, read denials
```

The diagram shows the two paths a scan's traffic takes, the built-in client and the scope proxy used by external engines, and the checks each request passes before a connection is opened.

**The egress policy** (`api/app/scanning/policy.py`, `evaluate`) is a pure function. Its context (`EgressContext`) is built per scan from the target and its project only (`runner.build_context`):

| Rule | Allowed when | Refusal reason (example) |
|---|---|---|
| Host | The host equals the target's hostname, compared lower-case without a trailing dot. A scan has exactly one host in scope | "… is not in the project scope" |
| Port | The port is the target's own port, 80 or 443 (`scope_ports`) | "port 22 on … is not in the project scope" |
| Window | `window_start <= now < window_end` | "outside the authorization window" |
| Resolution | The host resolves to at least one address | "… did not resolve to any address" |
| Private addresses | No resolved address is loopback, link-local, private (RFC 1918, unique-local IPv6, `fec0::/10`), reserved, multicast, unspecified or otherwise not global (including shared space `100.64.0.0/10`), unless the project sets `allow_private_ips` | "private address 10.0.0.5 is blocked (RoE does not authorize it)" |
| Metadata addresses | No resolved address is a cloud metadata or platform address (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`, `169.254.170.2`, `169.254.170.23`, `fd00:ec2::23`, `168.63.129.16`), unless the project sets `allow_metadata_ip`. `allow_private_ips` does not cover them | "cloud metadata address … is blocked" |

An IPv4 address written as IPv4-mapped IPv6 is judged as the IPv4 address. Every applicable reason is collected; any reason refuses the connection.

**The built-in client** (`api/app/scanning/transport.py`, `ScopedHttpClient`). The checks, the crawl, the login and the TLS handshakes all send through it. For each request:

1. Refuse if the scan is halted: kill switch, Stop, authorization withdrawn, executor stopping, or the dead-man's switch (`_halt_guard`).
2. Skip logout links, and links that act each time they are requested unless the scan has the destructive authorization.
3. Allow only `GET`, `HEAD` and `OPTIONS`, or `POST`, `PUT`, `DELETE`, `PATCH` with the destructive authorization (§4.3.2).
4. Refuse paths the target's settings exclude.
5. Resolve the host (an answer is kept 30 seconds, `RESOLVE_TTL`) and apply the policy with the resolved addresses and the port.
6. Refuse once the plan's request budget (`max_requests_per_scan`, default 5,000) is spent.
7. Wait for the per-target rate limiter (interrupted by a halt), then check the halt again.
8. Connect only to an address that was vetted (`pinned_send`): the URL is rewritten to the address, `Host` and SNI carry the name, redirects are not followed, a wall-clock deadline bounds the exchange and the body is read up to a cap. A kept connection is reused only for the same name and vetted address, and only for a body-less safe request.
9. Record the request, with credentials scrubbed, in `scan_requests`.

When the environment routes a URL through an outbound HTTP proxy, the connection cannot be pinned (the proxy resolves the name), and the TLS check reports itself as not finished.

**The scope proxy** (`api/app/scanning/egress_proxy.py`, `EgressProxy`), started per engine run inside the executor (§3.1.1):

- A `CONNECT host:port` is refused with `403` unless the policy allows the host, port and every resolved address; an allowed tunnel goes to a vetted address (each tried for 10 seconds).
- An absolute-form plain-HTTP request passes the same policy, then the method rule and the excluded paths, and is relayed with its `Host` pinned. Bodies are limited to 8 MB and headers to 200 lines.
- While connections are open the proxy checks the halt every 0.5 seconds and closes them when the scan is halted. An exchange idle for 120 seconds is closed.
- Every refusal is counted (the first 500 are kept word for word) and reported in the scan's coverage, so out-of-scope attempts by an engine are visible rather than silent.

Inside a `CONNECT` tunnel the proxy sees host and port only. What keeps the engines non-destructive and inside the plan there is their configuration:

| Engine | Configuration that holds it to the scope | Code |
|---|---|---|
| Nuclei | `-proxy <scope proxy>`; `-pt http`; only templates the screen passes (no non-HTTP protocol block, no port outside the scope, no file helper, requests `GET`/`HEAD`/`OPTIONS` unless destructive, none tagged `intrusive`, `dos` or `fuzz`); `-etags intrusive,dos,fuzz`; `-dast=false`; `-no-interactsh`; `-disable-update-check`; `-rate-limit` and `-timeout` from the plan; headers passed in a file, not on the command line | `api/app/scanning/engines.py`, `api/app/scanning/nuclei_screen.py` |
| ZAP | Started once per scan with `-cmd -silent` (no update check or telemetry); every request through the scope proxy (`network.connection.httpProxy.*`); spider following links and GET forms plus the passive scanner, no active scan; the plan's rate (at least one request per second) and the ZAP time limit (default 900 s) | `api/app/scanning/engines.py` (ZAP command), `api/app/scanning/zap.py` |

Both engines run as subprocesses with a minimal environment and a private working directory that is removed afterwards; directories left by a killed process are removed when an executor starts (`api/app/workdirs.py`).

**Traffic to targets outside this path.** Three API routes send traffic to a target from C-02 itself, even when C-03 executes scans: retests (`POST /api/findings/{id}/retest`, run in a thread of the API process), test logins (`POST /api/targets/{id}/auth/test`) and the well-known ownership check. Retests and test logins pass the gate, the kill switch and the same egress policy. The well-known check runs before the target is verified, so it passes neither the gate nor the kill switch; it applies only the address rules of §4.2 (OI-03, OI-59). MobSF (C-04) is not behind the scope proxy at all; the root layout isolates it on an internal network.

**Sources:** `api/app/scanning/policy.py`, `api/app/scanning/transport.py` (`ScopedHttpClient`, `_vet`, `pinned_send`, `RESOLVE_TTL`), `api/app/scanning/egress_proxy.py`, `api/app/scanning/proxy_thread.py`, `api/app/scanning/runner.py` (`build_context`, `_run_engines`), `api/app/scanning/engines.py`, `api/app/scanning/nuclei_screen.py`, `api/app/scanning/zap.py`, `api/app/scanning/settings.py`, `api/app/scanning/retest.py`, `api/app/routers/targets.py`, `api/app/verification.py`, `api/app/workdirs.py`

### 4.5 Mobile app (APK) analysis

```mermaid
sequenceDiagram
    autonumber
    actor P as Tester or Lead
    participant API as C-02 api
    participant DB as C-01 db
    participant V as Content volume
    participant W as Executor C-03
    participant M as C-04 mobsf
    participant AI as AI layer
    P->>API: POST /api/uploads, then PUT pieces (or send the file whole)
    P->>API: POST /api/projects/{id}/apk or /api/targets/{id}/apk
    API->>API: license feature mobile, permissions, active-target limit for a new app
    API->>API: built-in static analysis, at most 2 at once, time-bounded
    API->>DB: apk_analyses row, findings upserted with engine apk, audit
    API->>V: keep the APK as apk-jobs/analysis-id when a stage will run
    API->>DB: job_status queued
    W->>DB: claim the job FOR UPDATE SKIP LOCKED, one at a time
    W->>M: upload, scan, report_json, delete_scan
    W->>W: jadx and apktool with time, heap and disk limits
    W->>AI: selected code excerpts for review
    AI-->>DB: pending proposal for a person to approve
    W->>DB: stage states, MobSF findings, endpoints, excerpts
    W->>V: delete the APK
```

The diagram shows the two halves of an APK analysis: the built-in checks answer the upload in the request, and the slower stages run later as a job on the scan executor, after which the file is deleted.

1. **Upload.** The file arrives whole (`file`, at most `RS_APK_MAX_MB`, default 200, at most 500) or as a finished upload sent in pieces (§5.5). `POST /api/projects/{id}/apk` creates a new mobile app target, which needs `scans:run` plus `targets:manage` and a free active-target slot (when the project already has the app, the upload is analysed as its next build with `scans:run` alone); `POST /api/targets/{id}/apk` adds a build to an existing app (`scans:run`). Both need the license feature `mobile`. The package name read from the APK becomes the target's name.
2. **Built-in analysis** (`api/app/apk/analyzer.py`, `analyze`). It runs in a worker thread of the API, at most two at once per process (`MAX_CONCURRENT`), within `RS_APK_ANALYSIS_SECONDS` (default 120). The file is treated as hostile: every read is bounded per entry and in total, a part that cannot be read makes its check *incomplete*, and only a file that is not an APK at all is an error. Checks cover the manifest, network security, signing, secrets (masked), code patterns and third-party components matched against the imported CVE feed.
3. **Store** (`api/app/apk/service.py`). Findings go through the same upsert as scan findings: de-duplicated by fingerprint, a human-confirmed severity kept, a fixed finding that is back reopened. What a new build no longer shows is listed, never closed automatically. Only the file's SHA-256 and the results are kept.
4. **Queue the deep analysis** (`api/app/apk/pipeline.py`, `enqueue`). If any stage is configured, the APK is moved to `RS_OFFLINE_DATA_DIR/apk-jobs/` and the job is `queued`; otherwise the file is discarded.
5. **Run the job** on the executor (C-03, or C-02 when embedded): one job at a time per executor (`MAX_PARALLEL = 1`), at most two attempts (`MAX_ATTEMPTS = 2`). The stages are independent; one that is not configured or installed is `unavailable` with the reason, one that fails is `failed`, and the others still run.
   - **MobSF** (`api/app/apk/mobsf.py`): with `RS_MOBSF_URL` and `RS_MOBSF_API_KEY` set, the APK is uploaded (`POST /api/v1/upload`), scanned (`/api/v1/scan`), its JSON report read (`/api/v1/report_json`) and the scan deleted (`/api/v1/delete_scan`) unless `RS_MOBSF_KEEP_SCANS=true`; bounded by `RS_MOBSF_TIMEOUT_SECONDS` (1800).
   - **Decompile** (`api/app/apk/decompile.py`): jadx and apktool run as subprocesses with `RS_APK_DECOMPILE_SECONDS` (900), `RS_APK_DECOMPILE_MEMORY_MB` (2048) heap and `RS_APK_DECOMPILE_DISK_MB` (4096) of disk, in a private directory that is removed afterwards. The app's own classes are ranked by security-relevant code and the top `RS_APK_REVIEW_MAX_FILES` (40) are kept as numbered, masked excerpts of up to `RS_APK_REVIEW_FILE_CHARS` (6000) characters. API paths of the app's client are collected as endpoints.
   - **AI review** (`api/app/ai/agents/apk_review.py`): the excerpts go to the AI layer, which proposes findings tied to a file and line (§4.6). With a hosted model this happens only when `RS_APK_REVIEW_HOSTED=true`; a person can always request it for one build.
6. **End.** The APK is deleted when the job ends, fails or is given up. At start an executor restarts its interrupted jobs once if the file is still there and removes orphaned files older than six hours (`pipeline.recover`, `pipeline.sweep_files`).

Nothing in this flow installs or runs the app, and nothing is sent to the app's backends: a mobile app target never passes the gate. Endpoints the app names are only listed; a tester may send a host's paths to the function catalog of one of the project's own web or API targets, where they are approved like any specification (§6.3, IF-46).

**Sources:** `api/app/routers/apk.py` (`MAX_CONCURRENT`, `upload_apk`), `api/app/apk/analyzer.py`, `api/app/apk/service.py`, `api/app/apk/pipeline.py` (`enqueue`, `dispatch`, `recover`, `sweep_files`, `MAX_PARALLEL`, `MAX_ATTEMPTS`), `api/app/apk/mobsf.py`, `api/app/apk/decompile.py`, `api/app/ai/agents/apk_review.py`, `api/app/config.py`, `api/app/gate.py`

### 4.6 AI assistance

```mermaid
sequenceDiagram
    autonumber
    actor U as Proposer
    actor A as Approver
    participant API as C-02 api
    participant M as Model endpoint
    participant DB as C-01 db
    U->>API: POST /api/ai/proposals (agent, subject)
    API->>API: effective mode, gather subject, redact, mask credentials, fence data
    alt built-in proposer
        API->>API: deterministic proposal
    else self-hosted or hosted model
        API->>M: prompt, time-bounded
        M-->>API: JSON object
    end
    API->>API: validate against the agent schema
    API->>DB: ai_proposals row pending, audit
    A->>API: POST /api/ai/proposals/{id}/approve (a person)
    API->>DB: lock row, still pending, subject unchanged
    API->>DB: agent.apply through the normal gated change, proposal applied, audit ai.approve
```

The diagram shows that a model's answer only ever becomes a stored proposal, and that a separate person's approval applies it through the same code paths a manual change uses.

**Modes** (`api/app/ai/providers/__init__.py`, `current_mode`; `api/app/ai/service.py`, `_effective_mode`):

| `RS_AI_MODE` | Behaviour |
|---|---|
| `heuristic` (default) | The built-in deterministic proposer. No model, no network. Always available, whatever the license |
| `self_hosted` | An OpenAI-compatible endpoint at `RS_AI_BASE_URL` (`POST …/chat/completions`, temperature 0, a JSON object requested). Refused if `RS_AI_BASE_URL` is unset |
| `anthropic` | The hosted model `RS_AI_MODEL` (default `claude-opus-5-5`) with `RS_AI_API_KEY`, through the optional `anthropic` package (OI-02). Refused when `RS_AIR_GAPPED=true` |
| `disabled`, or `RS_AI_ENABLED=false` | The layer is off; proposals are refused |

A model-backed mode is used only when the license includes `ai.models`; otherwise proposals fall back to the built-in proposer. One model call is bounded by `RS_AI_TIMEOUT_S` (60) and one proposal by `RS_AI_TOTAL_TIMEOUT_S` (240).

**Agents** (`api/app/ai/agents/`, `REGISTRY`) and what approving their proposal does:

| Agent | Subject | Approval applies |
|---|---|---|
| `spec` | A specification's pending function catalog | Approve or exclude each pending function, with a data sensitivity; functions people already decided are left alone |
| `planner` | A target | Creates a scan plan in `awaiting_approval`; the scan still needs its own approval (§4.3) |
| `triage` | A finding | A CVSS v4.0 vector, confidence and priority; the score and severity are recomputed by the deterministic calculator, through the same path as a person's "confirm severity"; never overwrites a confirmed severity |
| `remediation` | A finding | Adds the fix to that finding's note. Filing it in the shared resolution library is a separate action (`POST …/promote`, `system:manage`) |
| `reporter` | A project | An executive-summary draft from aggregates only; nothing is changed |
| `compliance` | A finding | Writes the control mapping (identifiers outside the catalog in `api/app/compliance.py` are dropped before storage) |
| `apk_review` | An APK analysis | Files the proposed findings with the app's target; the stored evidence is the line from RiftScope's own copy of the code, and a finding about a file the model was not shown is dropped |

**Safeguards.**

- Proposing needs `ai:propose`; approving or rejecting needs `ai:approve` and a person (API tokens refused). A proposal is decided once, under a row lock, and refused if its subject changed since it was made (§2.3.2).
- Input is gathered by the agent, evidence is truncated to `RS_AI_MAX_EVIDENCE_CHARS` (6000) and redacted (secrets always, personal data when `RS_AI_REDACT_PII` is true), the project's stored target credentials are masked, and target content is fenced as data with a nonce (`api/app/ai/redaction.py`, `api/app/ai/prompts.py`).
- `GET /api/ai/preview` shows the exact prompt a proposal would send and where it would go, without calling a model or storing anything.
- `POST /api/ai/batch` proposes for many findings of a project, at most 50 per request (`BATCH_MAX`; the AI Console sends 25), each stored and decided on its own.
- `GET /api/ai/oversight` (`audit:read`) lists, per proposal, who asked, which model answered and whether data left the installation, what was masked, and who decided what and when.
- The AI layer calls no code that sends target traffic (§2.3.2).

**Sources:** `api/app/ai/service.py`, `api/app/ai/agents/` (all agents), `api/app/ai/providers/__init__.py`, `api/app/ai/providers/self_hosted.py`, `api/app/ai/providers/anthropic.py`, `api/app/ai/redaction.py`, `api/app/ai/prompts.py`, `api/app/routers/ai.py`, `api/app/config.py`, `api/app/entitlements.py` (`Feature.AI_MODELS`)

### 4.7 Reporting

```mermaid
sequenceDiagram
    autonumber
    actor U as Report author
    participant API as C-02 api
    participant DB as C-01 db
    participant N as Node and Chromium subprocess
    U->>API: POST /api/projects/{id}/reports (kind, format, lang, target_ids)
    API->>API: license feature reports, watermark from the license
    API->>DB: read findings, targets, scans, prior reports
    API->>API: build the single-source dataset and render the format
    opt format pdf
        API->>N: html_to_pdf.cjs, JavaScript off, offline, 90 s limit
        N-->>API: PDF bytes
    end
    API->>DB: reports row with bytes and finding snapshot, audit report.generate
    U->>API: GET /api/reports/{id}/download
    API-->>U: stored bytes
```

The diagram shows a report being rendered once from stored findings and kept, after which every download returns the same stored bytes.

1. `POST /api/projects/{id}/reports` needs `reports:generate` and the license feature `reports`. The body names the kind, the format, the language (`en` or `id`) and optionally `target_ids`; omitted, empty or naming every target means the whole project.
2. The kind decides the formats allowed (`api/app/enums.py`, `REPORT_FORMATS`); another combination is `400`:

   | Kind | Formats |
   |---|---|
   | `executive` | `pdf`, `docx`, `json` |
   | `technical` | `pdf`, `docx`, `sarif`, `json` |
   | `tracker` | `csv`, `xlsx`, `jira`, `json` |
   | `delta` | `pdf`, `docx`, `json` |
   | `closure` | `pdf`, `docx` |

3. `reporting/generate.py` builds one dataset from the stored findings (`reporting/dataset.py`) and renders it: HTML for the PDF (`reporting/html.py`), native Word (`reporting/docx_report.py`), our JSON and SARIF 2.1.0 (`reporting/machine.py`), CSV, XLSX and Jira bulk-create JSON (`reporting/tracker.py`). Every format describes the same findings.
4. A PDF is produced by `reporting/pdf.py`, which runs `node reporting/html_to_pdf.cjs` with Playwright driving Chromium (`RS_CHROMIUM_PATH`). The browser context has JavaScript disabled and is offline, and every request except `data:` and `about:blank` is aborted, so the renderer runs no script and fetches nothing. The fonts are embedded. A missing toolchain or a render over 90 seconds answers `503 PDF rendering unavailable`.
5. When the license lacks `reports.unwatermarked` (Community, and every trial) the PDF and DOCX carry a watermark on every page: "RiftScope Community edition", or "Trial license — not for distribution" under a trial.
6. A delta report is diffed against a base: the one given, or the latest prior report that covered all the chosen targets.
7. The report is stored as an immutable `reports` row: the rendered bytes, a snapshot of each finding's status, severity, priority and title, the targets it covers and its base. The audit log records `report.generate`.
8. Lists mark each newest report as up to date or outdated by comparing current findings with its snapshot (`reporting/freshness.py`). Downloads (`GET /api/reports/{id}/download`, `reports:read`) return the stored bytes and follow organization scoping, so a client viewer reads only their organization's reports.

**Sources:** `api/app/routers/reports.py` (`create_report`), `api/app/reporting/generate.py`, `api/app/reporting/dataset.py`, `api/app/reporting/html.py`, `api/app/reporting/pdf.py`, `api/app/reporting/html_to_pdf.cjs`, `api/app/reporting/docx_report.py`, `api/app/reporting/machine.py`, `api/app/reporting/tracker.py`, `api/app/reporting/freshness.py`, `api/app/enums.py`, `api/app/models.py` (`Report`)

### 4.8 Definitions and content updates

Definitions are the vendor's detection data: the CVE database, Nuclei templates, security-header rules, probe lists and APK rule classifications. They change without a RiftScope release. They arrive by three paths that end in the same checks:

| Path | Trigger | Unit installed | Code |
|---|---|---|---|
| v1 content bundle (file) | An administrator imports a `.riftbundle` whose first entry is `manifest.json` | The whole bundle, or nothing | `api/app/offline/bundle.py`, `api/app/offline/service.py` (`import_bundle_file`) |
| v2 package bundle (file) | An administrator imports a bundle whose first entry is `index.json` | Each package on its own | `api/app/offline/package.py`, `api/app/offline/packages.py` (`import_file`) |
| Online check | **Check for updates**, or the automatic schedule once an administrator enabled it | Each package on its own | `api/app/offline/updates.py`, `api/app/offline/agent.py` |

```mermaid
sequenceDiagram
    autonumber
    actor A as Administrator
    participant API as C-02 api
    participant DB as C-01 db
    participant V as Content volume
    A->>API: POST /api/system/bundles (file, or a finished upload)
    API->>API: system:manage, license feature content.updates
    API->>API: first archive entry decides v1 or v2, nothing trusted yet
    API->>API: read signed head only, verify Ed25519 against trusted keys
    alt v1 bundle
        API->>API: schema_version, strictly newer version, signed date within updates
        API->>API: extract listed files only, each held to size and SHA-256
        API->>V: stage and swap in offline_data_dir/bundle_version
        API->>DB: previous bundle inactive, new offline_bundles row active, audit bundle.import
    else v2 bundle
        API->>API: index names this install's license
        API->>DB: import lock, apply revocations
        loop each package
            API->>API: verify package, engine, schema, entitlement, downgrade, validate
            API->>V: stage and swap in packages/name/sequence
            API->>DB: switch the active release, audit definitions.install or reject
        end
    end
```

The diagram shows a bundle file being verified before anything is unpacked, then installed whole (v1) or package by package (v2).

**Verification of a bundle file.**

1. The first archive entry decides the verifier; nothing is trusted yet (`package.bundle_format`).
2. Only the signed head is read first: `manifest.json` (at most 1 MB) and `manifest.sig` (at most 4 KB) for v1, `index.json` and `index.sig` for v2. They must be the first two entries. The signature must verify against a trusted vendor key (§4.9) before anything reaches disk.
3. The signed document is validated: v1 `schema_version` at most 1 (a newer one is refused with "upgrade RiftScope first"), a version, a creation date, a key ID, counts, and at most 10,000 content entries of kinds `nvd_cve`, `nuclei_templates` and `cwe_owasp` with safe, unique paths, sizes and SHA-256 hashes. A v2 index must have `format` `riftbundle/2`, a license ID, a creation date and at most 64 packages, each with a version `YYYY.MM.DD.N`, a sequence, a size and a hash, plus the vendor's revocation list.
4. Only the files the signed document lists are extracted, each held to its declared size and hash; links, special files and unlisted entries reject the bundle.

**v1 install.** The bundle must be strictly newer than the active one (no re-import, no downgrade), the license must include `content.updates` (the route refuses a license without it with `403` code `feature`), and the bundle's signed `created_at` must not be after the license's update end (`updates.until`, else `expires_at`; otherwise `403` with code `entitlement`). The listed files are staged beside `RS_OFFLINE_DATA_DIR/<bundle_version>/` and swapped in, the previous bundle row is marked inactive (its files stay on disk) and the new row becomes active. There is no way back to an earlier v1 bundle. Content of a v1 bundle whose `source` names a release the vendor has since withdrawn is no longer used (`service.active_content_path`).

**v2 install** (`packages.import_file`, `packages.apply`). The index must name the installed license's ID, or the whole bundle is refused. Under a PostgreSQL advisory lock (one import or check at a time) the revocation list is applied first, then each package is decided on its own. In code order (OI-57), a package is refused with a code when:

| Code | Reason |
|---|---|
| `unsupported` | This engine does not read the package (`remediation-kb`, `taxonomy`). Read are `cve-db`, `nuclei-templates`, `web-rules`, `probe-lists`, `apk-rules` |
| `signature`, `hash` | Its own manifest signature does not verify, it is not the file the index lists, or its files do not match |
| `revoked` | The vendor withdrew this release, now or in a list seen before |
| `engine` | `min_engine` is above, or `max_engine` below, this engine's version (§6.4) |
| `schema` | Its definitions are not `defs.riftscope/v1` |
| `entitlement` | It was released after the license's update end |
| `downgrade` | A newer, not withdrawn release of the package was installed before |
| `validation` | Its content cannot be read the way the engine reads it |

**Activation.** A package that passes is read the way a scan would read it (the CVE file must hold usable records; the Nuclei archive is unpacked now, not during a scan; rule files are parsed), placed under `RS_OFFLINE_DATA_DIR/packages/<package>/<sequence>/` through a staging directory that is swapped in whole, and only then made active: the previous release's row is set inactive and the new one active in the same transaction. A partial unique index (`uq_definition_package_active`) allows one active release per package. The newest four releases of each package stay on disk (`KEEP_RELEASES`); older inactive ones are deleted. A refused package changes nothing.

**Rollback.** When a signed revocation list (a v2 index or the catalog) withdraws a release, it is recorded in `definition_revocations` even if it was never installed here. If it was in use, the newest release still on disk that is not withdrawn becomes active; with none left, the engine uses what is built into the code. A release whose files cannot be read at scan time is not used either (`packages.layer`).

**How the engine uses them.** Each run reads the active release of each package as a layer under the operator's own changes (Scan configuration). Scan configuration shows the source of each rule set. The CVE feed in use is the `cve-db` package or a v1 bundle's `nvd_cve`, whichever is dated later (`scanning/cve_feed.py`, `active_path`). Nuclei templates come from `RS_NUCLEI_TEMPLATES_DIR`, then a direct upload, then the vendor's set (`scanning/nuclei.py`, `resolve_templates_dir`).

```mermaid
sequenceDiagram
    autonumber
    participant X as Admin request or executor tick
    participant API as RiftScope process
    participant DB as C-01 db
    participant US as Update Server
    X->>API: Check for updates, or automatic check due and claimed
    API->>DB: session advisory lock, else 409 busy
    alt no instance token stored
        API->>US: POST /v1/registrations (license, installation ID, engine version)
        US-->>API: instance token, stored encrypted
    end
    API->>US: GET /v1/license (Bearer token)
    US-->>API: newest license document, installed if newer
    API->>US: GET /v1/catalog (Bearer token, X-RiftScope-Engine)
    US-->>API: signed catalog
    API->>API: verify signature, license and installation match, not expired
    API->>DB: apply revocations
    loop each new release
        API->>US: GET /v1/packages/name/sequence
        API->>API: hold to catalog size and SHA-256, then install as a v2 package
    end
    API->>DB: record outcome, audit definitions.check
    API->>US: POST /v1/status (installed sequences, set ID, refusal codes, mode)
```

The diagram shows one online check: registration when needed, a license refresh, the signed catalog, downloads of new releases installed with the same checks as a bundle, and a final status report.

**Online check** (`updates.check` under `agent.check`):

1. Preconditions: `RS_UPDATE_SERVER_URL` set (an `https://` address outside development), `RS_AIR_GAPPED` false, mode not `off`, and a license with `content.updates`. Otherwise `POST /api/system/definitions/check` answers `409` (not set up, mode `off`, or a check already running), `403` (license), or `502` with the reason when the server refuses or cannot be reached.
2. One check runs per deployment: each check holds a PostgreSQL advisory lock on a connection of its own from its first request to its report.
3. The server is believed about nothing. The catalog arrives as a signed `{payload, signature, key_id}` document. It must verify against a trusted vendor key, have `catalog_version` 1, name this license and this installation, and not have expired. Each package carries its own signature, and each download is held to the size and hash the catalog lists, within 240 seconds for a manual check and 30 minutes for an automatic one. A revoked license stops the check; what is installed stays in use.
4. What RiftScope sends: the license document (when registering), the installation ID and its token, the engine version, installed package sequences and the definition set ID, refusal codes, and whether the check was manual or automatic. Never targets, hosts, scans, findings or users.

**Update modes** (`agent.py`; `GET` and `PUT /api/system/definitions/updates`, `system:manage`, audited as `updates.settings`): `off` (bundle files only), `manual` (the default) and `automatic` (also every `interval_hours`, 1 to 168, default 6). Switching to `automatic` needs `content.updates` (`403`) and an installation that can reach the server (`409`). An air-gapped installation, or one without `RS_UPDATE_SERVER_URL`, is `off` whatever was chosen. The executor's schedule tick claims a due automatic check (`FOR UPDATE SKIP LOCKED`, moving `next_check_at` on first) and runs it in a thread of its own, so the kill switch keeps reaching running scans. After success the next check is one interval later, give or take 10%. After a failure checks back off from 5 minutes, doubling up to one day, give or take 20%, and never sooner than the server's `Retry-After`. An automatic check names no user: its audit entries have no actor and record `trigger: automatic` and `enabled_by`. The last outcome is kept in `definition_update_state` and per package in `definition_package_status`; a due check not taken for 15 minutes is shown as overdue.

**Failure handling.** A failed or refused update changes nothing in use; scans keep the definitions they have. A bundle that does not verify is refused whole (`422` with the reason).

**Sources:** `api/app/offline/bundle.py`, `api/app/offline/package.py`, `api/app/offline/packages.py`, `api/app/offline/defs.py`, `api/app/offline/updates.py`, `api/app/offline/agent.py`, `api/app/offline/service.py`, `api/app/offline/online.py`, `api/app/routers/offline.py` (`import_bundle`, `_import_any`), `api/app/scanning/cve_feed.py`, `api/app/scanning/nuclei.py`, `api/app/models.py` (`OfflineBundle`, `DefinitionPackage`, `DefinitionRevocation`, `DefinitionUpdateState`, `DefinitionPackageStatus`), `deploy/README.md` §6

### 4.9 Licensing and activation

A license is a vendor-signed document verified offline against a trusted vendor key. RiftScope never signs anything; it only verifies. Field-level formats are in §6.3 (IF-37 to IF-40) and US-TSD §6.

**Trusted keys** (`api/app/offline/trust.py`, `trusted`), in order:

1. Every `*.pem` under `api/vendor-keys/` (at most eight). When there is one, these are the only trust roots in any environment; configuration cannot add to or replace them. At commit `814d332` the directory holds only `README.md`.
2. Otherwise the keys in `RS_VENDOR_PUBLIC_KEY` (one or more PEM blocks, at most eight; the development key is never taken from here outside development).
3. The development key (private half in `deploy/dev-keys/`), only in a development `RS_ENV` and only when `RS_TRUST_DEV_VENDOR_KEY=true` or that key is configured, and never beside built-in keys.

The API refuses to start when `RS_VENDOR_PUBLIC_KEY` is set but holds no Ed25519 key, and, outside development, when `RS_TRUST_DEV_VENDOR_KEY=true` or the configured key is the development key (`trust.problem`). With no trusted key nothing verifies: no license installs, no bundle imports, and the installation runs as Community. A document is tried against each trusted key, the one its `key_id` names first.

**Installing a license** (`POST /api/system/license`, `system:manage`; exactly one of `file`, at most 64 KB, or `key`, at most 8,192 characters):

1. A key (`RSK1-…`) is decoded back into the signed document (§6.3, IF-38); a mistyped key fails its CRC-32 check before any signature is tried.
2. The wrapper `{payload, signature, key_id}` is parsed and the Ed25519 signature is verified over the exact `payload` string (`offline/license.py`, `verify`). Unknown payload fields are ignored.
3. A license bound to another installation (`instance` not equal to this installation's `rsi_…` ID) is invalid here.
4. Expiry is judged against the later of today's date and the highest date this installation has seen (`system_state.clock_high_water`, written in its own transaction by `service.observe_date`), so setting the clock back does not revive a license.
5. Only a currently `valid` license installs (not one in grace or expired), and not one issued before the installed license. The raw document is stored in a new `license_records` row; the newest row is authoritative. Audit: `license.install` with `via` (`file` or `key`).

**State and entitlements** (`api/app/entitlements.py`, `current`). The installed document is verified again whenever entitlements are read.

| License state | Edition in force |
|---|---|
| None installed | Community |
| `valid` | The license's |
| `grace` (up to `grace_days`, default 14, after `expires_at`) | The license's, with a warning |
| `expired` (past grace), or `invalid` (bad signature, malformed, bound elsewhere) | Community |
| Activation `overdue` | Community, state `unactivated` |

The edition sets the features and the limits (`EDITION_FEATURES`, `EDITION_LIMITS`; the matrix is in `docs/licensing.md` §2–§3). A `trial` term removes `reports.unwatermarked`. A license issued before editions (no `edition` field) keeps its old meaning: its `modules` decide the features and `target_cap` the active-target limit. Enforcement:

- A route that starts gated work declares its feature (`require_feature`); routes whose feature depends on the body check in the handler (`HANDLER_GATED`); state-changing routes that are never gated are listed (`ALWAYS_ON`: core work, safety controls, signing in, removals, configuration). `tests/test_entitlements.py::test_every_route_that_changes_state_has_a_license_decision` fails when a state-changing route is in none of the three.
- Limits are checked only where capacity is added (`assert_limit`): seats (active Admin, Lead and Tester users), active targets (targets in projects that are not closed), organizations; concurrent scans cap the dispatcher (§4.3). An installation over a limit keeps everything it has.
- Work that starts later is checked again when it starts: approval, dispatch, a schedule firing, a retest and a test login.
- A refusal is `403` with a machine-readable `detail`: `{"code": "feature", "feature", "edition", "message"}`, `{"code": "limit", "limit", "max", "used", "message"}` or `{"code": "entitlement", "message"}` (`main.py` maps `LicenseBlock`).
- `GET /api/system/entitlements` returns the edition, term, state, features, limits with usage, watermark and dates to any staff user (not to client viewers).

**Activation.** A license with `"activation": "required"` and no `instance` works for 30 days (`ACTIVATION_GRACE_DAYS`) from the day its license ID was first installed on this installation, judged by the clock high-water date, so neither reinstalling nor setting the clock back restarts the window. After that the installation runs as Community until the license is bound. A license that already names this installation needs no activation. Activation status (`service.activation`): `none`, `not_required`, `pending`, `overdue` or `activated`.

```mermaid
sequenceDiagram
    autonumber
    actor A as Administrator
    participant API as C-02 api
    participant DB as C-01 db
    actor V as Vendor staff
    participant US as Update Server console
    A->>API: GET /api/system/license/activation
    API-->>A: status pending, days left, request RSR1
    A->>V: send the request by any channel
    V->>US: activate offline with the request
    US-->>V: activation key, the license re-signed with instance set
    V->>A: activation key RSK1, or a license file
    A->>API: POST /api/system/license (key)
    API->>API: verify signature, instance equals this installation
    API->>DB: new license_records row, status activated, audit license.install
```

The diagram shows offline activation: the installation's request travels to the vendor by any channel, and the vendor's activation key is installed like any license.

**Offline activation.** `GET /api/system/license/activation` (`system:manage`) returns the status, days left, the installation ID, the license ID, whether online activation is available, and, when the status is `pending` or `overdue`, the request text `RSR1-…`. The request carries the license ID, the installation ID, the organization, the engine version and the date; it is not signed and is protected only by a CRC-32 against typos (`offline/licensekey.py`, `encode_request`). The vendor answers with an activation key: the same license re-signed with `instance` set to this installation. It installs through `POST /api/system/license` and is refused on any other installation.

```mermaid
sequenceDiagram
    autonumber
    actor A as Administrator
    participant API as C-02 api
    participant DB as C-01 db
    participant US as Update Server
    A->>API: POST /api/system/license/activate-online
    API->>API: RS_UPDATE_SERVER_URL set and not air-gapped, else 409
    API->>US: POST /v1/registrations (license, installation ID, engine version)
    US-->>API: 201 with instance token
    API->>DB: token encrypted in system_state, committed
    API->>US: GET /v1/license (Bearer token)
    US-->>API: license bound to this installation
    API->>API: verify locally like any license
    API->>DB: license_records row, audit license.activate_online
```

The diagram shows online activation: one registration and one license request, after which the returned document is verified and installed locally.

**Online activation** (`offline/online.py`, `activate`). Available only when `RS_UPDATE_SERVER_URL` is set and `RS_AIR_GAPPED` is false, and only when an administrator presses the button. The HTTP client follows no redirects and waits at most 20 seconds per request. The registration takes one of the license's `max_instances` seats on the server; its instance token is stored encrypted (§5.4) and committed at once. If the server returns the document already installed, nothing more is installed. Refusals are translated into plain sentences (`registration_limit`, `registration_exists`, `instance_revoked`, `instance_mismatch`, `revoked`, `license_unknown`, `license_invalid`) and answered `502`. **Check for updates** uses the same registration and token and asks for the license again before the catalog, so a renewal arrives without a file (§4.8).

**Sources:** `api/app/offline/trust.py`, `api/app/offline/license.py`, `api/app/offline/licensekey.py`, `api/app/offline/service.py` (`install_license`, `observe_date`, `installation_id`, `activation`, `activation_request`), `api/app/offline/online.py`, `api/app/entitlements.py`, `api/app/routers/offline.py`, `api/app/main.py`, `api/vendor-keys/README.md`, `docs/licensing.md`

### 4.10 Notifications and issue trackers

```mermaid
sequenceDiagram
    autonumber
    participant S as Scan executor or API
    participant DB as C-01 db
    participant N as Notification sender in C-02
    participant H as Webhook receiver or SMTP relay
    S->>DB: event: one notification_deliveries row per subscribed channel
    S->>N: wake after commit
    N->>DB: due deliveries
    N->>N: webhook: SSRF guard, HMAC signature if a secret is set
    N->>H: POST JSON, or send e-mail
    alt delivered
        N->>DB: status delivered
    else failed
        N->>DB: attempts plus one, next attempt after a growing pause
    end
```

The diagram shows the notification outbox: events are written as delivery rows in the same transaction as the change, and a background sender delivers them with retries.

**Channels** (`POST`, `PATCH`, `DELETE /api/notifications/channels`, `system:manage`; creating, changing and testing need the license feature `notifications`). A channel is a webhook URL or a list of e-mail recipients, with the events it wants:

| Event | When |
|---|---|
| `scan.finished` | A scan ended: completed, failed, killed or cancelled |
| `scan.awaiting_approval` | A scan plan is waiting for approval |
| `finding.reopened` | A finding closed as fixed was observed again |
| `risk_acceptance.expiring` | A risk acceptance expires within 7 days |
| `risk_acceptance.expired` | A risk acceptance expired and the finding is open again |

**Delivery** (`api/app/notify.py`):

1. `emit` writes one `notification_deliveries` row per enabled channel subscribed to the event, in the caller's transaction, and wakes the sender after the commit.
2. The sender thread runs in C-02 when `RS_BACKGROUND_JOBS` is true (default); set it false on additional API replicas so it runs once.
3. A delivery is attempted up to 5 times, with pauses of 30 seconds, 2 minutes, 10 minutes and 30 minutes; a permanent error (for example, an undecryptable secret) stops retrying. The outcome is kept for the delivery log (`GET /api/notifications/deliveries`).
4. **Webhook:** a JSON `POST`, signed with `X-RiftScope-Signature: sha256=<HMAC-SHA256 of the body>` when the channel has a secret. The URL passes the SSRF guard (`api/app/outbound.py`): `https` only unless `RS_NOTIFY_ALLOW_HTTP=true`; no credentials in the URL; every resolved address public unless `RS_NOTIFY_ALLOW_PRIVATE=true`; the connection goes to the vetted address; redirects are not followed; timeout `RS_NOTIFY_TIMEOUT_SECONDS` (10).
5. **E-mail:** plain text through `RS_SMTP_HOST` on `RS_SMTP_PORT` (587), with STARTTLS when `RS_SMTP_STARTTLS` is true, implicit TLS on port 465, login when `RS_SMTP_USER` is set, from `RS_SMTP_FROM`. With no host, e-mail channels report "not configured".
6. Payloads carry IDs, titles, counts and links built from `RS_PUBLIC_URL`, never evidence, credentials or cookie values; `_scrub` drops any key that looks like one.

**Issue trackers** (`api/app/trackers/`). A project has at most one connection (`PUT /api/projects/{id}/tracker`, `projects:manage`, license feature `trackers`):

- **Jira** (REST API v2): the base URL is administrator-supplied and passes the SSRF guard; authentication is Basic `email:api_token` when an e-mail is configured, otherwise `Bearer` (a Data Center personal access token).
- **GitHub Issues**: always `https://api.github.com`, `Bearer` token.
- The token is encrypted at rest (§5.4) and never returned.
- Filing (`POST /api/findings/{id}/issue`, `findings:triage`, license `trackers`) sends the finding's title, severity, description, a remediation summary and a link back; raw evidence only when the person filing asks for it.
- Sync runs hourly in the sweep and on demand (`POST …/issue/sync`, `POST /api/projects/{id}/tracker/sync`). An issue closed in the tracker (Jira status category `done`, GitHub state `closed`) moves a finding that is in remediation to `fix_claimed`, never to `closed`; a retest is what closes a finding. A finding closed in RiftScope gets a "closed" comment on its issue (minute job, best effort).
- Neither client has been exercised against the real service (OI-15).

**Periodic sweep** (`api/app/sweeps.py`, C-02 with `RS_BACKGROUND_JOBS`): hourly, expired risk acceptances return to `open` (with the expiring and expired notifications), findings of an expired false-positive rule return to `open`, and tracker links are synced; every minute, close comments are posted and lost executors are reaped.

**Sources:** `api/app/notify.py` (`EVENTS`, `MAX_ATTEMPTS`, `BACKOFF_SECONDS`, `sign`, `send_email`), `api/app/outbound.py`, `api/app/routers/notifications.py`, `api/app/trackers/service.py`, `api/app/trackers/jira.py`, `api/app/trackers/github.py`, `api/app/routers/trackers.py`, `api/app/sweeps.py`, `api/app/risk_acceptance.py`, `api/app/config.py`

## 5. Data design

### 5.1 Data model

All persistent state is in PostgreSQL, mapped with SQLAlchemy 2 in `api/app/models.py`: 37 mapped classes, one table each. Every table created by a migration has a mapped class. Primary keys are UUIDs except where noted. Most tables carry `created_at` and `updated_at` (`TimestampMixin`).

| Entity (table) | Purpose | Key relationships and constraints |
|---|---|---|
| **Identity** | | |
| `Organization` (`organizations`) | A client organization; projects and client viewers belong to one | Referenced by `projects`, `users` (both `RESTRICT`) and `suppression_rules` (`CASCADE`) |
| `User` (`users`) | An account: e-mail, role, active flag, organization pin, Argon2 hash (null for SSO-only accounts), failed-login counter and lock, OIDC issuer and subject, `session_version` | `organization_id` to `organizations`; unique (`oidc_issuer`, `oidc_subject`) |
| `ApiToken` (`api_tokens`) | A personal API token: SHA-256 hash, display prefix, read-only flag, expiry, revocation, last use | `user_id` to `users`, `ON DELETE CASCADE` |
| **Engagement authorization** | | |
| `Document` (`documents`) | Uploaded evidence (RoE, authorization letters): bytes, type, size, SHA-256; immutable once written | Referenced by `projects.roe_document_id` and `targets.letter_document_id` |
| `Project` (`projects`) | An assessment under an RoE: status, criticality, authorization window, private and metadata address authorizations, RoE document and signer, destructive grant, person in charge | `organization_id` (`RESTRICT`); CHECKs `ck_project_window_order`, `ck_project_active_has_roe`, `ck_project_destructive_requires_roe` |
| `Target` (`targets`) | A web app, API, host or mobile app: base URL, hostname, status, ownership verification, letter, technology stack, credentials (kind, non-secret configuration, encrypted secret), per-target scan settings | `project_id` (`RESTRICT`); unique (`project_id`, `base_url`); CHECKs `ck_target_ready_verified`, `ck_target_verified_evidence` |
| `VerificationAttempt` (`verification_attempts`) | Append-only record of every ownership check, submission, approval and revocation | `target_id` (`RESTRICT`) |
| **Scanning** | | |
| `Scan` (`scans`) | One engine run against one target: status, profile, intensity, plan (with its fingerprint), approvals, counters, finding IDs, partial reason, `stop_requested`, `claimed_by`, timeline, change summary | `project_id`, `target_id` (`RESTRICT`); `schedule_id` (`SET NULL`) |
| `ScanRequest` (`scan_requests`) | Each request a scan sent or the egress policy refused, in order, with status, reasons and time | Big-integer identity primary key; `scan_id` (`CASCADE`); unique (`scan_id`, `seq`) |
| `ScanLiveProgress` (`scan_live_progress`) | What a running scan is doing now, as its executor last published | Primary key `scan_id` (`CASCADE`); deleted when the scan ends |
| `ScanExecutor` (`scan_executors`) | Heartbeat of each process that executes scans | Primary key `owner` |
| `ScanSchedule` (`scan_schedules`) | A recurring scan of one target, with its standing approval and the basis it was given for | `project_id`, `target_id` (`CASCADE`) |
| `ScanPreset` (`scan_presets`) | A named, reusable scan recipe for the Run-scan dialog | Users as creator and editor |
| `ScanSettingsRow` (`scan_settings`) | Single row: the engine settings an administrator changed, including APK rule overrides | Integer primary key 1; absent keys fall back to built-in defaults |
| `ScanWordlistEntry` (`scan_wordlist_entries`) | An operator probe-list entry, added or disabling a default | Unique (`category`, `value`) |
| `SecurityHeaderRule` (`security_header_rules`) | An operator security-header rule, overriding or adding to the base rules | Unique `header` |
| `ScanConfigVersion` (`scan_config_versions`) | The whole scan configuration after one change (the export document), who changed it and how | Big-integer identity primary key; `actor_id` (`SET NULL`) |
| `SystemState` (`system_state`) | Single row: the kill switch, the license clock high-water date, the installation ID (`rsi_…`), the encrypted Update Server instance token | Integer primary key 1 |
| **Findings** | | |
| `Finding` (`findings`) | A normalized, de-duplicated finding: classification, CVSS 3.1 and 4.0, evidence (redacted), status, triage, priority, assignee, remediation, retest, risk acceptance, compliance mapping | `project_id`, `target_id` (`RESTRICT`); unique (`target_id`, `fingerprint`); `catalog_function_id`, `assignee_id`, `suppressed_by_rule_id` (`SET NULL`) |
| `SuppressionRule` (`suppression_rules`) | False-positive memory for one target, one project or the whole organization | `organization_id`, `project_id`, `target_id` (`CASCADE`); CHECK on `scope` |
| `ResolutionGuide` (`resolution_guides`) | Remediation library entry, CWE by technology stack | Unique (`cwe`, `stack`) |
| `TrackerConnection` (`tracker_connections`) | A project's Jira or GitHub connection; the token is encrypted | `project_id` (`CASCADE`), unique |
| `FindingIssueLink` (`finding_issue_links`) | The external issue filed for a finding and its last known state | `finding_id`, `project_id` (`CASCADE`); unique `finding_id` |
| **Focus specifications** | | |
| `SpecDocument` (`spec_documents`) | An uploaded specification (bytes, format, hash) and who approved its catalog | `project_id`, `target_id` (`RESTRICT`) |
| `CatalogFunction` (`catalog_functions`) | One function parsed from a specification, `pending`, `approved` or `excluded` | `spec_document_id` (`CASCADE`); unique (`spec_document_id`, `method`, `path`) |
| **Mobile apps** | | |
| `ApkAnalysis` (`apk_analyses`) | One analysis of an uploaded APK: file hash, package and versions, report, per-check completeness, finding counters, deep-analysis job state and stages, endpoints, code excerpts. The APK itself is not stored | `project_id`, `target_id` (`RESTRICT`) |
| **Reporting and AI** | | |
| `Report` (`reports`) | A generated report: rendered bytes and a snapshot of finding states; immutable | `project_id` (`RESTRICT`); `base_report_id` (`SET NULL`) |
| `AiProposal` (`ai_proposals`) | A propose-only AI suggestion: agent, subject, proposed change, rationale, mode and model, redaction counts, decision | `project_id`; users as creator and reviewer |
| **Licensing and definitions** | | |
| `LicenseRecord` (`license_records`) | Each installed, verified license with its raw document; the newest is authoritative | Users as installer |
| `OfflineBundle` (`offline_bundles`) | Each imported v1 content bundle; one is active | Users as importer |
| `DefinitionPackage` (`definition_packages`) | Each installed release of a definition package, with revocation state | Unique (`package`, `sequence`); partial unique index `uq_definition_package_active` (one active per package) |
| `DefinitionRevocation` (`definition_revocations`) | Each release the vendor withdrew, installed here or not | Unique (`package`, `sequence`) |
| `DefinitionUpdateState` (`definition_update_state`) | Single row: update mode, interval, next check, back-off, last check | Integer primary key; CHECK `id = 1`; CHECK on `mode` |
| `DefinitionPackageStatus` (`definition_package_status`) | Per package: last check, last success, last refusal, last offer | Primary key `package` |
| **Notifications and audit** | | |
| `NotificationChannel` (`notification_channels`) | A webhook or e-mail channel and its events; the webhook secret is encrypted | Users as creator |
| `NotificationDelivery` (`notification_deliveries`) | One notification for one channel and how sending it went (outbox) | `channel_id` (`CASCADE`); index on (`status`, `next_attempt_at`) |
| `AuditLog` (`audit_log`) | Append-only, hash-chained record of privileged actions | Big-integer identity primary key; no foreign keys (actors are kept by ID and e-mail); database triggers refuse `UPDATE`, `DELETE` and `TRUNCATE` |

```mermaid
erDiagram
    organizations ||--o{ projects : owns
    organizations |o--o{ users : "pins client viewers"
    users ||--o{ api_tokens : owns
    projects ||--o{ targets : holds
    documents |o--o{ projects : "RoE of"
    documents |o--o{ targets : "letter of"
    targets ||--o{ verification_attempts : logs
    projects ||--o{ scans : has
    targets ||--o{ scans : "scanned by"
    scans ||--o{ scan_requests : sent
    scan_schedules |o--o{ scans : fired
    targets ||--o{ scan_schedules : "scheduled by"
    targets ||--o{ findings : has
    scans |o--o{ findings : "first and last seen"
    findings ||--o| finding_issue_links : "filed as"
    targets ||--o{ spec_documents : "described by"
    spec_documents ||--o{ catalog_functions : yields
    catalog_functions |o--o{ findings : scopes
    targets ||--o{ apk_analyses : "builds of"
    projects ||--o{ reports : "reported in"
    projects |o--o{ ai_proposals : "subject of"
```

The diagram shows the core entities: an organization owns projects, a project holds targets, and scans, findings, specifications, APK analyses, reports and AI proposals hang off targets and projects.

**Sources:** `api/app/models.py` (all classes), `api/app/db.py` (`Base`, `TimestampMixin`), `api/alembic/versions/`

### 5.2 Data lifecycle and retention

RiftScope keeps engagement data until a person deletes it; there is no time-based purge of business records (OI-07). The rules found in code:

| Data | Rule | Mechanism |
|---|---|---|
| A project and everything under it | Deleted only by an Admin (`projects:delete`), only by a person, and refused while a scan is approved, queued or running or an APK job is queued or running. Deletes, in order, verification attempts, issue links, findings, scans, schedules, catalog functions, specifications, APK analyses, reports, AI proposals, the tracker link, targets, the project, and the documents uploaded for it. The audit log keeps the project's record and a `project.delete` entry with counts | `api/app/routers/projects.py` (`delete_project`) |
| A target | Deleted with its scans, schedules, findings, specifications, APK analyses and verification history, and with its letter when no other target shares it (`targets:manage`); refused while a scan is in flight and when the project is closed | `api/app/routers/targets.py` (`delete_target`) |
| A user | Deleted only if no work record refers to it: foreign keys refuse the delete, and the account is to be disabled instead. Tokens are deleted with the user (`CASCADE`); findings assigned to it become unassigned (`SET NULL`). The last active Admin cannot be removed | `api/app/routers/users.py` (`delete_user`) |
| Audit log | Never updated or deleted; triggers raise on `UPDATE`, `DELETE` and `TRUNCATE`; rows survive the deletion of what they describe | `api/alembic/versions/0002_phase1_engagement_authorization_core.py`, `api/app/audit.py` |
| Closed projects | Kept read-only; a closed project cannot be reopened, and its targets no longer count as active | `api/app/routers/projects.py`, `api/app/entitlements.py` (`usage`) |
| Scan request logs, notification deliveries, reports, documents, AI proposals, license records | Kept until their parent is deleted (`CASCADE` from scan or channel, or project deletion); license records are never deleted; no age limit | `api/app/models.py` |
| Scan live progress | Deleted when the scan ends or is closed out | `api/app/scanning/runner.py`, `api/app/scanning/monitor.py` |
| Executor heartbeats | A row silent for 7 days is deleted | `api/app/scanning/monitor.py` (`_FORGET_AFTER`) |
| Scan configuration history | The newest 200 versions are kept | `api/app/scan_config_history.py` (`KEEP_VERSIONS`) |
| Risk acceptances and false-positive rules | An accepted risk returns to `open` after its date, and a rule's findings after the rule expires (hourly sweep, so up to an hour late) | `api/app/sweeps.py`, `api/app/risk_acceptance.py`, `api/app/suppressions.py` |
| Definition package releases | The newest four releases of each package stay on disk; older inactive ones are deleted. Rows and revocations are kept | `api/app/offline/packages.py` (`_prune`) |
| v1 bundles | Every imported bundle's row and directory are kept; only one is active | `api/app/offline/service.py` (`import_bundle_file`) |
| Uploads sent in pieces | Removed when the request that uses them claims them; an unfinished upload is removed after one hour without a new piece; a user has at most three open, and starting another drops the oldest | `api/app/staging.py` (`MAX_IDLE_SECONDS`, `MAX_OPEN_PER_USER`) |
| Uploaded APK files | Kept under `apk-jobs/` only until the deep-analysis job ends, fails or is given up; orphans older than six hours are removed when an executor starts. Only the SHA-256 and the results are stored | `api/app/apk/pipeline.py` |
| MobSF scans | Deleted from MobSF after the report is read, unless `RS_MOBSF_KEEP_SCANS=true` | `api/app/apk/mobsf.py` |
| Working directories of Nuclei, ZAP and the decompilers | Removed when the run ends; those of a process that no longer exists are removed when an executor starts (a ZAP directory can hold session headers) | `api/app/workdirs.py` |

**Sources:** `api/app/routers/projects.py`, `api/app/routers/targets.py`, `api/app/routers/users.py`, `api/app/models.py`, `api/app/audit.py`, `api/app/scanning/monitor.py`, `api/app/scan_config_history.py`, `api/app/sweeps.py`, `api/app/offline/packages.py`, `api/app/offline/service.py`, `api/app/staging.py`, `api/app/apk/pipeline.py`, `api/app/apk/mobsf.py`, `api/app/workdirs.py`

### 5.3 Schema migrations

- **Tool.** Alembic (`api/alembic.ini`, `script_location = alembic`). `api/alembic/env.py` imports `app.models` for the metadata and connects with `RS_DATABASE_URL`.
- **Revisions.** 40 revisions, `0001` (`users_and_roles`) to `0040` (`review_flow`), in one linear chain: each `down_revision` is the previous revision. The head is `0040`.
- **When they run.** C-02's container command runs `alembic upgrade head` before seeding and serving, in both API images. C-03 never migrates; the root compose file relies on its restart policy if it starts against an old schema. No separate migration job exists.
- **Objects that exist only in migrations.** The audit-log guard (function `riftscope_audit_block()` and triggers `audit_log_no_update`, `audit_log_no_delete`, `audit_log_no_truncate`, migration `0002`); the `pg_trgm` extension and the trigram index `ix_audit_log_search` (migration `0017`).
- **Renames.** Migration `0018` renamed "engagement" to "project" in tables, columns, types, constraints and indexes as metadata-only changes. The audit hash still covers the column under its original key `engagement_id`, so earlier rows verify (`api/app/audit.py`, `_content`).
- **Reversibility.** Every revision has a `downgrade`. CI runs `alembic upgrade head` and then `alembic downgrade base` against PostgreSQL 16 on every push to `main` and every pull request.

**Sources:** `api/alembic.ini`, `api/alembic/env.py`, `api/alembic/versions/` (all 40 files), `api/Dockerfile`, `deploy/Dockerfile.api`, `compose.yaml`, `api/app/audit.py`, `.github/workflows/ci.yml`

### 5.4 Sensitive data and encryption

**Keys derived from `RS_SECRET_KEY`.** One secret protects three things:

| Use | Mechanism | Code |
|---|---|---|
| Session cookies | HS256 JWT signed with `RS_SECRET_KEY` itself | `api/app/security.py` (`create_session_token`, `decode_session_token`) |
| OIDC state cookie (`rs_oidc`) | Starlette session middleware, signed (not encrypted) with `RS_SECRET_KEY`, valid 600 s | `api/app/main.py` |
| Secrets stored in the database | Fernet (AES-128-CBC with HMAC-SHA256, versioned tokens; tampering fails closed) under a key derived with HKDF-SHA256 from `RS_SECRET_KEY` (no salt, info `riftscope.target-auth.v1`, 32 bytes) | `api/app/crypto.py` (`_fernet`, `encrypt_json`, `encrypt_bytes`) |

The Fernet key encrypts exactly four things: target credentials (`targets.auth_secret_enc`), webhook signing secrets (`notification_channels.secret_enc`), tracker API tokens (`tracker_connections.secret_enc`) and the Update Server instance token (`system_state.update_token_enc`). None of them is ever returned by the API. The worker needs the same `RS_SECRET_KEY` because it decrypts target credentials to log in.

**Hashes.**

| Data | Algorithm | Notes |
|---|---|---|
| User passwords | Argon2 through argon2-cffi `PasswordHasher` with library defaults | Minimum length 12 when set by a person; a fixed dummy hash equalizes timing for unknown accounts; SSO-only accounts have no hash (`api/app/security.py`) |
| API tokens | SHA-256 of the token, plus an 11-character display prefix | A fast hash is used deliberately: tokens are 256 random bits, not chosen by people (`api/app/api_tokens.py`) |
| Audit log | SHA-256 chain: each row's hash covers the previous hash and the canonical JSON of its fields; `GET /api/audit/verify` walks the chain | `api/app/audit.py` |
| Webhook bodies | HMAC-SHA256 with the channel secret, sent as `X-RiftScope-Signature` | `api/app/notify.py` (`sign`) |
| Documents, specifications, APKs, bundles, packages | SHA-256 recorded for integrity and identification | `api/app/documents.py`, `api/app/apk/`, `api/app/offline/` |
| Finding identity | SHA-256 of target ID, endpoint, parameter and CWE | `api/app/scanning/normalize.py` (`fingerprint`) |

**Other sensitive data.** Evidence is redacted before it is stored and before it reaches a model, with one redactor (`api/app/redaction.py`). Credentials are scrubbed from request logs and evidence (`ScopedHttpClient._scrub`). Secrets found in APKs are stored masked. Everything else in the database (documents, reports, findings, specifications) is stored unencrypted: protecting it at rest is left to the database and its volume.

**Requirements on the key** (`Settings.secret_key_problem`, checked by `create_app` and by the worker): a value starting with `change-me` is refused everywhere; outside development a value starting with `dev-` or shorter than 32 characters is refused. Any `RS_ENV` not in `development`, `dev`, `local`, `test`, `testing`, `ci` counts as production.

**Losing or rotating `RS_SECRET_KEY`.** There is no re-encryption tool and no support for an old key beside a new one (OI-08). With a new key:

| Item | Effect | Recovery |
|---|---|---|
| Sessions | Every session is invalid; everyone signs in again | None needed |
| OIDC sign-ins in progress | Fail (`sso_failed`) | Retry |
| Target credentials | Decrypt to nothing (`target_auth._stored_secret`); authenticated scans of those targets fail at the login stage ("authentication is misconfigured") and their test logins report that the saved authentication cannot be used | Enter each target's credentials again |
| Webhook secrets | Deliveries fail permanently ("the signing secret could not be decrypted") | Enter the secret again |
| Tracker tokens | Tracker calls fail ("the stored tracker token could not be decrypted; enter it again") | Enter the token again |
| Update Server instance token | Treated as absent; the next online activation or check registers again, which the server may refuse with `registration_exists` until the vendor releases the old registration | Ask the vendor to release it |
| Not affected | Passwords, API tokens, the audit chain, license and bundle verification (vendor public key), unencrypted data | |

**Sources:** `api/app/crypto.py`, `api/app/security.py`, `api/app/api_tokens.py`, `api/app/audit.py`, `api/app/notify.py`, `api/app/config.py` (`secret_key_problem`, `_DEVELOPMENT_ENVS`), `api/app/main.py`, `api/app/worker.py`, `api/app/target_auth.py`, `api/app/trackers/service.py`, `api/app/offline/online.py`, `api/app/redaction.py`, `api/app/scanning/normalize.py`, `api/app/models.py`

### 5.5 File storage

| Location | Content | Written by | Read by | Lifetime |
|---|---|---|---|---|
| PostgreSQL data directory (`db-data` volume at `/var/lib/postgresql/data`) | Every table, including the bytes of documents (`documents.data`), specifications (`spec_documents.data`) and reports (`reports.data`), and the raw license documents | C-02, executor | C-02, executor | Persistent |
| `RS_OFFLINE_DATA_DIR/<bundle_version>/` | Verified v1 bundle content and its `_manifest.json` | C-02 (import) | Executor, C-02 | Persistent |
| `RS_OFFLINE_DATA_DIR/packages/<package>/<sequence>/` | Installed definition package releases with `_manifest.json`; Nuclei templates unpacked under `templates/` | C-02 (import, manual check), executor (automatic check) | Executor, C-02 | Persistent; newest four kept |
| `RS_OFFLINE_DATA_DIR/nuclei-templates-uploaded/` | A directly uploaded Nuclei template set | C-02 | Executor | Until replaced or removed (`DELETE /api/system/nuclei-templates`) |
| `RS_OFFLINE_DATA_DIR/apk-jobs/<analysis-id>.apk` | APKs waiting for deep analysis (directory mode `0700`) | C-02 | Executor | Until the job ends |
| `RS_NUCLEI_TEMPLATES_DIR` (optional) | An operator-mounted Nuclei template set; takes precedence | Operator | Executor | Operator-managed |
| `<temp>/riftscope-uploads/` | Uploads sent in pieces (`<id>.part`, `<id>.json`) | C-02 | C-02 | Until claimed, or one hour idle |
| `<temp>/rs-nuclei-<pid>-*`, `rs-zap-<pid>-*`, `rs-decompile-<pid>-*` | Working directories of external programs | Executor | Executor | Until the run ends |
| `<temp>/riftbundle-*`, `riftdef-*`, `riftupdate-*`; staging directories `.import-*` and `.install-*` beside their destination under `RS_OFFLINE_DATA_DIR` | Bundle verification, downloads and staged installs | C-02, executor | Same | Until the step ends |

`RS_OFFLINE_DATA_DIR` defaults to `offline-data` (relative to the working directory); all three compose files set it to `/data/offline` on a named volume (`content-data` in `compose.yaml`, `offline-data` in the deploy files). With a separate worker the volume must be mounted in both C-02 and C-03, as `compose.yaml` does. The upload staging directory is in the container's temporary directory, not on the shared volume (OI-18). Back up the database and the content volume together (RS-AM §9).

**Sources:** `api/app/config.py` (`offline_data_dir`, `nuclei_templates_dir`), `api/app/offline/service.py`, `api/app/offline/packages.py` (`root_dir`, `release_dir`), `api/app/scanning/nuclei.py` (`uploaded_dir`, `resolve_templates_dir`), `api/app/apk/pipeline.py` (`jobs_dir`, `job_path`), `api/app/staging.py` (`root`), `api/app/workdirs.py`, `api/app/offline/bundle.py`, `api/app/offline/package.py`, `api/app/offline/updates.py`, `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`

## 6. Interfaces

### 6.1 REST API

**Conventions.**

- Every route is mounted under `/api` (`api/app/main.py`). Bodies are JSON, except file uploads (multipart `file`, or raw bytes for one piece of an upload) and the license form (`file` or `key`).
- FastAPI generates the OpenAPI document at `GET /api/openapi.json` and an interactive viewer at `GET /api/docs`. They are the reference for request and response fields; this section does not repeat them. Both are served without authentication, as FastAPI does by default (OI-17).
- Authentication is a session cookie, with `X-RiftScope-CSRF: 1` on every state-changing request, or `Authorization: Bearer rs_…` (§4.1).
- Common answers: `401` not authenticated; `403` missing permission (`Missing permission: <permission>`), a human-only route reached with a token, or a license refusal with `code` (§4.9); `404` also for objects in an organization the user may not see (scoping answers "not found", not "forbidden"); `409` state conflicts and gate refusals with `{"message", "reasons"}`; `413` a body over the route's limit; `422` validation errors and values the database cannot store; `503` with `Retry-After` when a request waited `RS_REQUEST_QUEUE_SECONDS` for admission.
- Paged lists return their full size in `X-Total-Count`.

**Route groups.** One interface per router module, in the order `api/app/main.py` registers them. "Person" means the route also refuses API tokens (`HumanOnly`). License features are those declared on routes with `require_feature`; others are checked in handlers as noted.

| ID | Router | Paths | Routes | Authentication and main permissions | License features |
|---|---|---|---|---|---|
| IF-01 | `routers/health.py` | `/api/health` | 1 | None; runs `SELECT 1` | None |
| IF-02 | `routers/auth.py` | `/api/auth/config`, `/login`, `/logout`, `/me`, `/password` | 5 | `config`, `login`, `logout` need none; `me` any user; `password` a person | None |
| IF-03 | `routers/oidc.py` | `/api/auth/oidc/login`, `/callback` | 2 | None (browser redirect flow); `404` when SSO is not configured | `sso.provisioning` checked in the handler for new users |
| IF-04 | `routers/users.py` | `/api/roles`, `/api/users` | 5 | `users:read`; create, update and delete need `users:manage` and a person | Seat limit and `client_portal` (client viewer accounts) checked in the handler |
| IF-05 | `routers/organizations.py` | `/api/organizations` | 3 | List: `orgs:manage` or `projects:read` (scoped); create and update: `orgs:manage` | Organization limit checked in the handler |
| IF-06 | `routers/projects.py` | `/api/projects` and below: `roe`, `activate`, `destructive-authorization`, `close` | 10 | `projects:read`, `projects:manage`; destructive grant needs a person; delete needs `projects:delete` (Admin) and a person | `scan.destructive` (grant) |
| IF-07 | `routers/targets.py` | `/api/targets`, `/api/projects/{id}/targets` (and `bulk`), `/api/targets/{id}/…` (`auth`, `auth/test`, `scan-settings`, `verification`, `attempts`, `verify/dns`, `verify/well-known`, `verify/letter`, `ready`, `gate`, `preflight`), `/api/projects/{id}/verify/letter` | 24 | `targets:read`, `targets:manage`, `targets:verify`; test login and preflight need `scans:run`; letter approvals need a person | `scan.authenticated` (credentials, test login); active-target limit checked in handlers |
| IF-08 | `routers/scans.py` | `/api/targets/{id}/scans`, `/api/projects/{id}/scans`, `/api/scans` and below (`requests`, `approve`, `reject`, `stop`, `compare`) | 10 | Read: `targets:read`; plan, approve, reject, stop: `scans:run`; approve and reject need a person | `scan`, `focus`, `scan.nuclei`, `scan.zap`, `scan.destructive`, `scan.authenticated` checked in handlers |
| IF-09 | `routers/schedules.py` | `/api/targets/{id}/schedules`, `/api/schedules/{id}` and below (`approve`, `enable`, `disable`, `run`) | 9 | Read: `targets:read`; change: `scans:run`; approve and run now need a person | `scan.schedules` |
| IF-10 | `routers/scan_presets.py` | `/api/system/scan-presets` | 4 | Read: `scans:run`; change: `system:manage` | None |
| IF-11 | `routers/specs.py` | `/api/targets/{id}/specs` (and `text`), `/api/targets/{id}/catalog`, `/api/specs/{id}` (and `approve`), `/api/functions/{id}` | 7 | Read: `targets:read`; upload, edit, approve: `scans:run`; approve needs a person | `focus` |
| IF-12 | `routers/apk.py` | `/api/projects/{id}/apk`, `/api/targets/{id}/apk`, `/api/apk` and below, `/api/system/apk-engines`, `/api/system/apk-rules` | 11 | Read: `targets:read`, `findings:read`; upload: `scans:run` (a new app also `targets:manage`); APK engines and reading APK rules: `scans:run`; changing APK rules: `system:manage` | `mobile` (upload), `focus` (endpoint import) |
| IF-13 | `routers/uploads.py` | `/api/uploads`, `/api/uploads/{id}` | 3 | Any user; the kind's permission is checked when the upload begins (`apk`: `scans:run`; `nuclei_templates`, `bundle`: `system:manage`) | The kind's feature (`mobile`, `scan.nuclei`, `content.updates`) checked in the handler |
| IF-14 | `routers/findings.py` | `/api/findings` and below, `/api/projects/{id}/findings`, `/api/targets/{id}/findings`, `/api/scans/{id}/findings`, `/api/assignees`, `/api/resolutions` | 15 | `findings:read`; manual findings `findings:write`; update, confirm severity, risk acceptance `findings:triage` (risk acceptance needs a person); retest `scans:run` | Retest checked in the handler (`scan`, `scan.authenticated`) |
| IF-15 | `routers/reports.py` | `/api/projects/{id}/reports`, `/api/reports/{id}` (and `download`) | 4 | `reports:read`; generate: `reports:generate` | `reports` |
| IF-16 | `routers/offline.py` | `/api/system/entitlements`, `/offline`, `/bundles`, `/license`, `/license/activation`, `/license/activate-online`, `/definitions`, `/definitions/updates`, `/definitions/check` | 11 | Entitlements: any staff user (not client viewers); everything else `system:manage` | `content.updates` (bundle import, check); automatic mode checked in the handler |
| IF-17 | `routers/system.py` | `/api/system/scan-state`, `/scan-monitor`, `/kill-switch`, `/resume`, `/scan-engines`, `/nuclei-templates`, `/scan-wordlists`, `/scan-header-rules`, `/scan-settings`, `/scan-config/export`, `/scan-config/import` | 21 | Scan state: `targets:read`; monitor, kill switch, engines, reading configuration: `scans:run`; resume: `scans:run` and a person; changing configuration, export and import: `system:manage` | `scan.nuclei` (template upload) |
| IF-18 | `routers/scan_config_history.py` | `/api/system/scan-config/history` and below (`preview`, `revert`) | 3 | Read: `scans:run`; revert: `system:manage` | None |
| IF-19 | `routers/notifications.py` | `/api/notifications/meta`, `/channels`, `/channels/{id}` (and `test`), `/deliveries` | 7 | `system:manage` | `notifications` (create, change, test) |
| IF-20 | `routers/api_tokens.py` | `/api/tokens`, `/api/tokens/all`, `/api/tokens/{id}` | 4 | Own tokens: any user; all tokens: `users:manage`; create needs a person | `api_tokens` (create) |
| IF-21 | `routers/suppressions.py` | `/api/findings/{id}/false-positive-rule`, `/api/suppression-rules` | 4 | `findings:triage` | None |
| IF-22 | `routers/trackers.py` | `/api/projects/{id}/tracker` (and `sync`), `/api/findings/{id}/issue` (and `sync`) | 8 | Read connection: `projects:manage` or `findings:triage`; connect, disconnect: `projects:manage`; file, sync: `findings:triage`; issue state: `findings:read` | `trackers` (connect, file, sync) |
| IF-23 | `routers/documents.py` | `/api/documents/{id}` | 1 | `projects:read`, scoped to the document's project | None |
| IF-24 | `routers/audit.py` | `/api/audit`, `/api/audit/facets`, `/api/audit/verify` | 3 | `audit:read` | None |
| IF-25 | `routers/ai.py` | `/api/ai` and below (`agents`, `stats`, `oversight`, `preview`, `batch`, `proposals`, `approve`, `reject`, `promote`) | 13 | `ai:propose`; approve and reject `ai:approve` and a person; promote `system:manage` and a person; oversight `audit:read` | `ai.models` decides the mode in the handler |

The 25 routers hold 188 routes. The full role-to-permission matrix is in RS-AM §6.1; the authorization model is in §7.3.

**Sources:** `api/app/main.py`, `api/app/routers/` (all 25 modules), `api/app/deps.py`, `api/app/entitlements.py` (`require_feature`, `StaffUser`, `HANDLER_GATED`), `api/app/uploads.py` (`KINDS`), `api/app/admission.py`, `api/app/body_limit.py`

### 6.2 External systems

Every external system is optional except the scan targets. None is contacted unless the configuration in the table is present.

| ID | System | Direction and protocol | Trigger | Enabled by | From |
|---|---|---|---|---|---|
| IF-26 | Vendor Update Server | Outbound HTTPS (HTTP only in development), no redirects, 20 s per request. `POST /v1/registrations`, `GET /v1/license`, `GET /v1/catalog` (header `X-RiftScope-Engine`), `GET /v1/packages/{name}/{sequence}`, `POST /v1/status`; `Authorization: Bearer <instance token>` after registration | **Activate online**, **Check for updates**, or the automatic check once enabled | `RS_UPDATE_SERVER_URL`, `RS_AIR_GAPPED=false`; update mode not `off` for definitions | C-02 (manual); the executor (automatic) |
| IF-27 | OIDC identity provider | Browser redirect to the authorization endpoint; outbound HTTPS from C-02 for the discovery document and the code exchange (Authlib) | A user chooses SSO | `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID`, `RS_OIDC_CLIENT_SECRET`; `RS_OIDC_SCOPES`, `RS_OIDC_PROVIDER_NAME`, `RS_OIDC_AUTO_PROVISION`, `RS_OIDC_DEFAULT_ROLE`; redirect URI `RS_PUBLIC_URL/api/auth/oidc/callback` | C-02 |
| IF-28 | SMTP relay | Outbound SMTP with STARTTLS (default port 587) or implicit TLS (port 465) | Deliveries to e-mail channels | `RS_SMTP_HOST`, `RS_SMTP_PORT`, `RS_SMTP_USER`, `RS_SMTP_PASSWORD`, `RS_SMTP_FROM`, `RS_SMTP_STARTTLS` | C-02 sender thread |
| IF-29 | Webhook receivers | Outbound HTTPS `POST` of a JSON document; `X-RiftScope-Signature: sha256=<HMAC-SHA256 hex>` when a secret is set; SSRF-guarded, pinned, no redirects | Subscribed events (§4.10) and the channel test | A webhook channel; `RS_NOTIFY_ALLOW_HTTP`, `RS_NOTIFY_ALLOW_PRIVATE`, `RS_NOTIFY_TIMEOUT_SECONDS` | C-02 sender thread |
| IF-30 | GitHub Issues | Outbound HTTPS to `https://api.github.com`: `POST /repos/{owner}/{repo}/issues`, `GET …/issues/{number}`, `POST …/issues/{number}/comments`; `Authorization: Bearer` | Filing an issue; hourly and manual sync; close comments | A project's tracker connection with a token | C-02 |
| IF-31 | Jira | Outbound HTTPS to the configured base URL (REST API v2): `POST /rest/api/2/issue`, `GET /rest/api/2/issue/{key}?fields=status`, `POST /rest/api/2/issue/{key}/comment`; Basic `email:token` or Bearer; SSRF-guarded like webhooks | As IF-30 | A project's tracker connection; the same two `RS_NOTIFY_ALLOW_*` switches | C-02 |
| IF-32 | MobSF (C-04) | HTTP REST on the `mobsf` network; header `X-Mobsf-Api-Key`: `POST /api/v1/upload`, `/api/v1/scan`, `/api/v1/report_json`, `/api/v1/delete_scan`; `GET /api/v1/scans` as a reachability check | APK deep-analysis job; the APK engines status | `RS_MOBSF_URL`, `RS_MOBSF_API_KEY`; `RS_MOBSF_TIMEOUT_SECONDS`, `RS_MOBSF_KEEP_SCANS` | Executor (job); C-02 (status) |
| IF-33 | Self-hosted AI model | Outbound HTTP(S) `POST {RS_AI_BASE_URL}/chat/completions` (OpenAI-compatible), temperature 0, JSON object requested, optional `Authorization: Bearer` | A person asks for a proposal or a batch; the APK review stage | `RS_AI_MODE=self_hosted`, `RS_AI_BASE_URL`, `RS_AI_MODEL`, `RS_AI_API_KEY`; license `ai.models` (the root and Coolify compose files do not pass all of these to the containers, OI-55) | C-02; executor (APK review) |
| IF-34 | Hosted AI model | Outbound HTTPS through the `anthropic` SDK to its default endpoint | As IF-33; decompiled APK code only with `RS_APK_REVIEW_HOSTED=true` or a person's request | `RS_AI_MODE=anthropic`, `RS_AI_API_KEY`, `RS_AI_MODEL`, `RS_AIR_GAPPED=false`, license `ai.models`, and the optional `anthropic` package (OI-02) | C-02; executor (APK review) |
| IF-35 | Authorized scan targets | Outbound HTTP and HTTPS, and TLS handshakes, to the target's hostname on its own port, 80 or 443 only; built-in client or scope proxy (§4.4) | Approved scans and schedules; retests; test logins; the well-known ownership check | Project and target records (RoE, window, `allow_private_ips`, `allow_metadata_ip`), per-target scan settings, Scan configuration | Executor (scans); C-02 (retests, test logins, ownership checks) |
| IF-36 | DNS resolvers | Outbound DNS through the container's resolver: TXT lookups at `_riftscope.<hostname>` (dnspython), address lookups for every policy decision (`getaddrinfo`) | Ownership verification; every scan request; outbound integrations | The host's DNS configuration | C-02 and executor |

What RiftScope sends to the Update Server, and what it never sends, is listed in §4.8. RiftScope verifies everything the Update Server returns against trusted vendor keys; US-TSD §6 (UpdateServer repository, `docs/tsd/TSD.en.md`) is authoritative for the formats it emits.

**Sources:** `api/app/offline/online.py`, `api/app/offline/updates.py`, `api/app/routers/oidc.py`, `api/app/notify.py`, `api/app/outbound.py`, `api/app/trackers/github.py`, `api/app/trackers/jira.py`, `api/app/apk/mobsf.py`, `api/app/ai/providers/self_hosted.py`, `api/app/ai/providers/anthropic.py`, `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/verification.py`, `api/app/config.py`

### 6.3 File formats

This section states, for each file RiftScope accepts or produces, what it checks and what it refuses. For the formats the Update Server emits, US-TSD §6 (UpdateServer repository, `docs/tsd/TSD.en.md`) is authoritative at field level.

#### IF-37 License file (`.riftlicense`)

- **Direction.** Accepted at `POST /api/system/license` (`file`). RiftScope never issues licenses; `api/tools/riftlicense.py` signs one for development and tests.
- **Format.** JSON `{"payload": "<canonical JSON string>", "signature": "<base64 Ed25519 signature over payload>", "key_id": "<key ID>"}`. The payload holds `license_id`, `org`, `target_cap`, `modules`, `issued_at`, `expires_at`, `grace_days`, and, in `riftlicense/2`, `format`, `edition`, `term`, `limits`, `add_ons`, optional `instance`, `activation` and `updates` (`docs/licensing.md` §4).
- **Verified.** Size at most 64 KB; the signature over the exact payload bytes against a trusted vendor key (§4.9); field types and sizes (`license_id` at most 100 characters, `org` at most 200, at most 32 limits each an integer from 0 to 2,000,000,000, at most 20 add-ons matching `^[a-z][a-z0-9_.-]{0,63}$`, `instance` matching `rsi_` and 32 lowercase hex digits, ISO dates); the binding to this installation; the state against the clock high-water date.
- **Refused.** A signature that does not verify, or no trusted key; a malformed payload; a license bound to another installation; a license that is not currently valid; a license issued before the installed one.
- **Tolerated.** Unknown payload fields; an unknown `edition` (read as a pre-edition license); an unknown term (read as `subscription`); unknown limit and add-on values (ignored when entitlements are computed); a far-future `expires_at` (the end of grace is clamped to the largest date).

#### IF-38 License key (`RSK1-…`)

- **Direction.** Accepted at `POST /api/system/license` (`key`, at most 8,192 characters). Issued by the Update Server.
- **Format** (`api/app/offline/licensekey.py`, the same code as the Update Server's `riftdefs/licensekey.py` per its docstring). Crockford base32 in groups of five after `RSK1-`. Bytes: version `1` (1 byte), key ID (8 bytes), Ed25519 signature (64 bytes), the canonical payload compressed with raw deflate and the fixed dictionary `ZDICT`, and a big-endian CRC-32 of everything before it (4 bytes).
- **Verified.** Read the way people paste: case-insensitive, spaces, dashes and line breaks ignored, `O` read as `0`, `I` and `L` as `1`. The CRC-32 is checked first, so a mistyped key is reported as such. The payload may inflate to at most 64 KB. The document is rebuilt as `{payload, signature, key_id}` and verified exactly as IF-37.
- **Refused.** Another prefix or version, a bad checksum, an oversized key, and everything IF-37 refuses.

#### IF-39 Activation request (`RSR1-…`)

- **Direction.** Produced by RiftScope (`GET /api/system/license/activation`, when the activation status is `pending` or `overdue`); sent to the vendor by any channel.
- **Format.** Prefix `RSR1`, version byte `1`, raw-deflated canonical JSON `{"format": "riftactivation-request/1", "license_id", "instance", "org", "engine", "requested_at"}` with the same dictionary, and a CRC-32. It is not signed and not secret; the checksum only catches typos.

#### IF-40 Activation key

- **Direction.** Accepted at `POST /api/system/license`, as an IF-38 key or an IF-37 file.
- **Format.** The same license document, re-signed by the vendor with `instance` set to this installation's ID.
- **Verified and refused.** As IF-37. On any other installation it is invalid ("This license is bound to installation …").

#### IF-41 Content bundle, v1 (`.riftbundle`)

- **Direction.** Accepted at `POST /api/system/bundles` (`system:manage`, license `content.updates`), sent whole (at most 512 MB through C-05) or as a finished upload sent in pieces (at most 2 GB, `uploads.MAX_BUNDLE_BYTES`). The vendor's Update Server builds bundles; `api/tools/riftbundle.py` is a packer kept in this repository (deploy README §7).
- **Format.** A gzip-compressed tar archive. The first two entries are `manifest.json` (canonical JSON, at most 1 MB) and `manifest.sig` (a detached Ed25519 signature, at most 4 KB), then `content/<path>` files. The manifest holds `schema_version`, `bundle_version`, `created_at`, `key_id`, `counts` and `contents` (path, kind, size, SHA-256 per file).
- **Verified.** The signature before anything is extracted; `schema_version` at most `1`; a `bundle_version` matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` and strictly newer than the active bundle; at most 10,000 content entries of kind `nvd_cve`, `nuclei_templates` or `cwe_owasp`, with safe, unique paths; each extracted file held to its declared size and hash; the license entitlement (§4.8).
- **Refused.** A missing or misplaced manifest or signature; a bad signature; a newer schema ("upgrade RiftScope first"); the same or an older version; links, special files, unlisted, unsafe or repeated entries; a size or hash mismatch; no entitlement (`403`, code `entitlement`).

#### IF-42 Package bundle, v2

- **Direction.** Accepted at the same route as IF-41; the first entry decides which verifier reads it. Built by the Update Server for one license.
- **Format.** A gzip-compressed tar archive: `index.json` and `index.sig` first, then `packages/<file>.riftdef`. The index holds `format` (`riftbundle/2`), `license_id`, `created_at`, `key_id`, `packages` (file, package, version, sequence, size, SHA-256) and `revocations`.
- **Verified.** The index signature before anything else; the format; at most 64 packages with valid names, versions (`YYYY.MM.DD.N`), sequences, sizes and hashes; that `license_id` is the installed license's; then each package as IF-43.
- **Refused whole.** A bad signature, a newer `riftbundle/N` format, a malformed index, another license's bundle, or a license without `content.updates`. A package that is refused does not stop the others (§4.8).

#### IF-43 Definition package (`.riftdef`)

- **Direction.** Accepted inside an IF-42 bundle or downloaded from the Update Server (IF-26).
- **Format.** A gzip-compressed tar archive: `manifest.json` and `manifest.sig`, then `content/<path>`. The manifest holds `format` (`riftdef/1`), `package`, `version`, `sequence`, `released_at`, `created_at`, `schema`, `min_engine`, `max_engine`, `files`, `counts`, `notes` and `key_id` (requirements document Appendix B.1). Content read by this build: `cve-db` (`cve-db.jsonl`, one JSON record per line), `nuclei-templates` (`templates.tar.gz`), and YAML definitions with `apiVersion: defs.riftscope/v1` of kinds `HeaderRuleSet` (`web-rules`), `ProbeList` (`probe-lists`) and `ApkRuleSet` (`apk-rules`). Other kinds of the schema are recognised and left alone; a kind the schema does not have makes the package a `schema` refusal.
- **Verified and refused.** The checks and refusal codes of §4.8, in code order: `unsupported`, `signature` or `hash`, `revoked`, `engine`, `schema`, `entitlement`, `downgrade`, `validation`.

#### IF-44 Catalog and license answers from the Update Server

- **Direction.** Received over IF-26.
- **Format.** `GET /v1/catalog` answers a signed `{payload, signature, key_id}` document whose payload has `catalog_version`, `license_id`, `instance_id`, `issued_at`, `expires_at`, `license_status`, `updates_until`, `updates_state`, `channel`, `packages` (name, version, sequence, size, SHA-256) and `revoked` (package, sequence, reason). `GET /v1/license` answers an IF-37 document. `POST /v1/registrations` answers `instance_token`.
- **Verified.** Catalog at most 2 MB; signature against a trusted vendor key; `catalog_version` equal to 1; `license_id` and `instance_id` equal to this installation's; not expired; at most 64 packages and 10,000 revocations, each well-formed. Each download is held to the catalog's size and hash and to at most 2 GB.
- **Refused.** Anything that fails these checks; nothing is installed from such an answer.

#### IF-45 Uploaded APK

- **Direction.** Accepted at `POST /api/projects/{id}/apk` and `POST /api/targets/{id}/apk`, whole or as an upload sent in pieces.
- **Verified.** Size at most `RS_APK_MAX_MB`; the package name matches `^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$` for a new app and equals the target's name for a new build; all reads bounded (§4.5).
- **Refused.** An empty file (`400`); a file that is not an APK or cannot be analysed (`422`); an APK of another app for an existing target (`422`); a closed project (`409`); a third concurrent analysis in one API process (`429`; an upload sent in pieces is kept for a retry). The README states that App Bundles (`.aab`) and split sets must be converted to an APK first.
- **Kept.** Only the SHA-256 and the results; the file is deleted when its deep-analysis job ends (§5.2).

#### IF-46 API specification

- **Direction.** Accepted at `POST /api/targets/{id}/specs` (file) and `POST /api/targets/{id}/specs/text` (pasted), `scans:run`, license `focus`, at most 15 MB; also generated as an OpenAPI document from an APK analysis's endpoints (`POST /api/apk/{id}/endpoints/import`).
- **Formats.** OpenAPI and Postman collections (JSON or YAML), Markdown, DOCX and PDF (`SpecFormat`).
- **Verified.** Parsed off the event loop with no network access and no code execution: safe YAML and JSON loaders with a node budget (1,000,000 nodes, 100,000 merged pairs), DOCX inflation at most 48 MB, at most 5,000 functions, length limits on names, paths, roles and parameters (`api/app/specs/parsers.py`). Parsed functions start `pending`; only functions a person approves scope a Focus scan.
- **Refused.** An empty file (`400`), an oversized one (`413`), an unparseable one (`422`), and any specification for a mobile app target (`409`).

#### IF-47 Evidence documents (RoE and authorization letters)

- **Direction.** Accepted at `PUT /api/projects/{id}/roe`, `PUT /api/targets/{id}/verify/letter` and `PUT /api/projects/{id}/verify/letter`; downloaded at `GET /api/documents/{id}`.
- **Verified.** Declared content type `application/pdf`, `image/png`, `image/jpeg` or `text/plain`; not empty; at most 15 MB. The SHA-256 is recorded and the bytes are stored in the database, immutable.
- **Refused.** Another content type (`415`), an empty file (`400`), an oversized one (`413`).

#### IF-48 Nuclei templates archive

- **Direction.** Accepted at `POST /api/system/nuclei-templates` (`system:manage`, license `scan.nuclei`), whole or in pieces, at most 300 MB.
- **Verified.** A `.zip`, `.tar.gz`, `.tgz` or `.tar` archive; member names with control characters refused; tar members extracted with Python's `data` filter; at least one `.yaml` or `.yml` template. It replaces any earlier upload. At run time each template is screened again (§4.4). No limit is applied to the extracted size (OI-19).

#### IF-49 Scan configuration document

- **Direction.** Produced by `GET /api/system/scan-config/export` and accepted by `POST /api/system/scan-config/import` (both `system:manage`; at most 8 MB).
- **Format.** JSON with `version` (`1`), `settings`, `wordlists` (at most 20,000), `header_rules` (at most 2,000), `presets` (at most 200, or absent to keep the existing ones) and the versions of the rule packages it was made over (`ScanConfigExport`). The same document is stored for each configuration version.
- **Verified.** Every part is validated before anything changes; one invalid entry refuses the whole import (`422` naming the entry).

#### IF-50 Report outputs

- **Direction.** Produced by `POST /api/projects/{id}/reports` and downloaded at `GET /api/reports/{id}/download` (§4.7).
- **Formats.** PDF (A4, fonts embedded), DOCX, SARIF 2.1.0, RiftScope JSON, CSV, XLSX and Jira bulk-create JSON, for the kinds in §4.7. CSV and XLSX cells that would start a formula are prefixed so a spreadsheet keeps them as text (`reporting/textsafe.py`, `defuse_formula`). PDF and DOCX carry the watermark of §4.7 when the license lacks `reports.unwatermarked`.

**Sources:** `api/app/offline/license.py`, `api/app/offline/licensekey.py`, `api/app/offline/bundle.py`, `api/app/offline/package.py`, `api/app/offline/packages.py`, `api/app/offline/defs.py`, `api/app/offline/updates.py`, `api/app/routers/offline.py`, `api/app/uploads.py`, `api/app/routers/apk.py`, `api/app/routers/specs.py`, `api/app/specs/parsers.py`, `api/app/documents.py`, `api/app/scanning/nuclei.py`, `api/app/routers/system.py`, `api/app/schemas.py` (`ScanConfigExport`), `api/app/reporting/machine.py`, `api/app/reporting/tracker.py`, `api/app/reporting/textsafe.py`, `api/tools/riftlicense.py`, `api/tools/riftbundle.py`, `docs/licensing.md`

### 6.4 Versioning and compatibility

| Item | Version or scheme at `814d332` | Compatibility rule | Code |
|---|---|---|---|
| Engine version | `APP_VERSION = "0.1.0"`; the same value is the project version in `api/pyproject.toml` and `web/package.json` | Sent as `engine_version` when registering, as `engine` in activation requests and as `X-RiftScope-Engine` on catalog and status requests. Each package's `min_engine` and `max_engine` are compared with it by numeric groups padded to four (`1.3` equals `1.3.0`). It is also the OpenAPI `info.version` (OI-14) | `api/app/__init__.py`, `api/app/offline/package.py` (`version_key`, `engine_supports`) |
| REST API | No version in the path; every route under `/api` | The API and the SPA ship together in one build; no compatibility is promised to external clients across builds, and no deprecation mechanism exists | `api/app/main.py` |
| License document | v1 (no `format` field) and `riftlicense/2` (written when any v2 field is present) | Readers ignore unknown fields; an unknown edition is read as v1; v1 licenses keep their meaning (`modules`, `target_cap`). Builds that predate editions read a v2 license through `modules` and `target_cap` (`docs/licensing.md` §6) | `api/app/offline/license.py`, `api/app/entitlements.py` (`from_license`) |
| License key and activation request | Prefixes `RSK1` and `RSR1`, version byte `1`, fixed dictionary | Another dictionary needs another prefix; unknown prefixes are refused | `api/app/offline/licensekey.py` |
| v1 content bundle | `schema_version` 1; `bundle_version` ordered by numeric groups (dated, e.g. `2026.10.27`) | A newer schema is refused; only a strictly newer version installs | `api/app/offline/bundle.py` (`SCHEMA_VERSION`, `_ver_key`) |
| v2 package bundle | `format` `riftbundle/2` | A newer `riftbundle/N` is refused ("upgrade RiftScope first") | `api/app/offline/package.py` (`BUNDLE_FORMAT`, `check_index`) |
| Definition package | `format` `riftdef/1`; `schema` `defs.riftscope/v1`; version `YYYY.MM.DD.N`; a sequence per package | Engine range, schema and anti-rollback by sequence (§4.8) | `api/app/offline/package.py`, `api/app/offline/packages.py`, `api/app/offline/defs.py` |
| Update Server catalog | `catalog_version` 1 | Any other value is refused ("upgrade RiftScope first") | `api/app/offline/updates.py` (`read_catalog`) |
| Scan configuration document | `version` 1 | Validated in full on import | `api/app/schemas.py` (`ScanConfigExport`) |
| Database schema | Alembic head `0040` | Migrated forward at API start; a worker built from a newer image must not start before the migration (deploy README) | `api/alembic/versions/` |
| Audit hash | Fixed field set, including the historical key `engagement_id` | Changing it would break verification of existing rows; `tests/test_audit.py::test_hash_format_is_frozen` guards it | `api/app/audit.py` (`_content`) |

**Sources:** `api/app/__init__.py`, `api/pyproject.toml`, `web/package.json`, `api/app/main.py`, `api/app/offline/license.py`, `api/app/offline/licensekey.py`, `api/app/offline/bundle.py`, `api/app/offline/package.py`, `api/app/offline/packages.py`, `api/app/offline/defs.py`, `api/app/offline/updates.py`, `api/app/schemas.py`, `api/app/audit.py`, `api/tests/test_audit.py`, `docs/licensing.md`, `deploy/README.md`
## 7. Security design

This section describes how RiftScope protects its assets, and where each protection is implemented and tested. It defines the security controls `SEC-01` to `SEC-40` (register in §7.8). Behaviour that the controls act on is described in §4: sign-in in §4.1, target authorization in §4.2, the scan lifecycle in §4.3, the egress proxy in §4.4, AI assistance in §4.6, definitions in §4.8 and licensing in §4.9. The full role and permission matrix is in RS-AM §6 ([RS-AM](../admin-manual/ADMIN-MANUAL.en.md)); this section describes the model and its enforcement point only. Settings are named here; their full reference is RS-AM §5.2.

Backend modules are named by their Python module path under `api/app/` (for example `app.scanning.egress_proxy`). Containers use the fixed identifiers `C-01 db`, `C-02 api`, `C-03 worker`, `C-04 mobsf` and `C-05 web`. The *scan executor* is the process that runs scans: `C-03 worker` when `RS_SCAN_WORKER=external` (the root `compose.yaml`), otherwise `C-02 api` (`RS_SCAN_WORKER=embedded`, the default, which the offline and Coolify compose files keep).

### 7.1 Threat model summary

The threat model below is a design-level summary built from the code at commit `814d332`. It follows STRIDE (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege). The labels `B1` to `B7` name trust boundaries inside this section only; they are not document-wide identifiers.

#### 7.1.1 Assets

| Asset | Why it matters | Where it lives |
|---|---|---|
| Target authorization records | They decide what may be scanned: the signed Rules of Engagement (RoE), ownership verification, the authorization window and the destructive-testing grant | `projects`, `targets` and `documents` tables in `C-01 db` |
| Scan egress capability | Traffic sent to a system nobody authorized is unauthorized scanning, which is illegal | The scan executor (`C-03 worker`, or `C-02 api` in embedded mode) and, for retests, test logins and ownership checks, `C-02 api` |
| Findings, evidence and reports | Confidential vulnerability data of the assessed organization | `C-01 db` |
| Stored secrets | Target login credentials, webhook signing secrets, issue-tracker tokens and the Update Server instance token | `C-01 db`, encrypted (§7.5) |
| `RS_SECRET_KEY` | Signs every session and derives the key that encrypts stored secrets. Whoever holds it can sign in as anyone | Environment of `C-02 api` and `C-03 worker` |
| User credentials | Password hashes, API token hashes and session cookies | `C-01 db`; the browser's cookie store |
| Audit log | Accountability for sign-ins, approvals, grants and configuration changes | `audit_log` table in `C-01 db` |
| Vendor trust root and license state | Decide the edition, the limits and whether definitions install | `api/vendor-keys/` in the image, `RS_VENDOR_PUBLIC_KEY`, `C-01 db` |
| Definitions content | Decides what scans test (probe lists, header rules, Nuclei templates, CVE data, APK rule classification) | `RS_OFFLINE_DATA_DIR` volume and `C-01 db` |
| Uploaded APKs | Intellectual property of the app's owner | `RS_OFFLINE_DATA_DIR/apk-jobs` until the deep-analysis job ends; `C-04 mobsf` until the report is read (unless `RS_MOBSF_KEEP_SCANS=true`) |

#### 7.1.2 Actors

| Actor | Trust | How it reaches RiftScope |
|---|---|---|
| Signed-in user (Admin, Lead, Tester, Developer, Client viewer) | Trusted within the role's permissions and, when pinned, one organization | Web app through `C-05 web` |
| CI pipeline | Acts as the token's owner; cannot approve or grant (`SEC-11`) | `Authorization: Bearer rs_…` |
| Unauthenticated network client | Untrusted | The published port of `C-05 web`: sign-in, `/api/auth/config`, `/api/health`, the OIDC routes, `/api/docs` |
| Insider exceeding their authority | Authenticated, possibly malicious | Any route the role allows |
| Hostile or compromised target | Untrusted data source | Responses to scans, retests and verification checks; DNS answers for its name |
| Hostile file | Untrusted | APK uploads, content bundles, Nuclei template archives, documents, API specifications |
| Vendor (Update Server and its signing key) | Trusted signer | Signed licenses, bundles and packages; the `/v1` instance API when online |
| External services | Partly trusted | OIDC identity provider, AI provider, webhook receivers, Jira or GitHub, SMTP relay |
| MobSF | Third-party program, partly trusted | Receives APKs from the executor and returns a JSON report |
| Host administrator | Fully trusted: holds the database, the environment and the secrets | Host shell, environment variables, database |

#### 7.1.3 Trust boundaries

| Label | Boundary | Enforced by |
|---|---|---|
| B1 | Browser or CI client to `C-05 web` | TLS terminated in front of `C-05 web` (an operator task), nginx body limits and security headers (`SEC-23`, `SEC-38`) |
| B2 | `C-05 web` to `C-02 api` | Same-origin reverse proxy; authentication, CSRF guard, RBAC, body limit and admission control in the API (`SEC-03` to `SEC-11`, `SEC-23`, `SEC-24`) |
| B3 | `C-02 api` and `C-03 worker` to `C-01 db` | Database credentials; the `data` network is `internal: true` in `deploy/docker-compose.offline.yml` (`SEC-39`) |
| B4 | Scan traffic to targets | Authorization gate, egress policy, scoped transport, egress proxy, kill switch (`SEC-12` to `SEC-22`); a host firewall is an operator task (RS-AM §10) |
| B5 | `C-02 api` and `C-03 worker` to `C-04 mobsf` | The internal `mobsf` network and MobSF's API key (`SEC-39`) |
| B6 | `C-02 api` (and the worker, for automatic update checks and the AI review of APK code) to external services | SSRF guard, https-only Update Server channel, redaction before any model call (`SEC-27` to `SEC-30`) |
| B7 | Vendor to installation | Ed25519 signatures verified against the vendor public key (`SEC-33` to `SEC-35`) |

```mermaid
flowchart LR
    subgraph B1Z["Users' network"]
        U["Users by role"]
        CI["CI pipeline (API token)"]
    end
    subgraph HOST["RiftScope host (root compose.yaml)"]
        WEB["C-05 web (nginx)"]
        API["C-02 api"]
        WRK["C-03 worker with per-scan egress proxy"]
        DB[("C-01 db")]
        subgraph MNET["mobsf network (internal)"]
            MOB["C-04 mobsf"]
        end
    end
    T["Authorized targets"]
    EXT["IdP, AI provider, webhooks, Jira or GitHub, SMTP"]
    US["Update Server (vendor)"]
    FILES["Signed license and bundle files"]
    U -- "B1: HTTPS via operator TLS" --> WEB
    CI -- "B1" --> WEB
    WEB -- "B2: /api reverse proxy" --> API
    API -- "B3" --> DB
    WRK -- "B3" --> DB
    API -- "B5" --> MOB
    WRK -- "B5" --> MOB
    WRK -- "B4: scans, scope-enforced" --> T
    API -- "B4: retests, test logins, ownership checks" --> T
    API -- "B6: SSRF guard, redaction" --> EXT
    API -- "B6: admin-initiated, https" --> US
    WRK -- "B6: automatic checks, opt-in" --> US
    WRK -- "B6: AI review of APK code" --> EXT
    FILES -- "B7: Ed25519 verified" --> API
```

The diagram shows the five containers of the root `compose.yaml` inside the host, MobSF alone on its internal network, and the seven trust boundaries crossed by traffic to users, the database, MobSF, the authorized targets, external services, the vendor's Update Server and imported signed files.

In `deploy/docker-compose.offline.yml` there is no worker and no MobSF: `C-02 api` runs scans itself, sits on the `edge` and `data` networks, and `C-01 db` is reachable only on the internal `data` network.

#### 7.1.4 Threats

| STRIDE | Threat | Affected asset | Controls | Residual risk |
|---|---|---|---|---|
| Spoofing | Password guessing or credential stuffing at `POST /api/auth/login` | User credentials | `SEC-01`, `SEC-02` | The lock is per account, not per source address, so an attacker who knows an address can keep that account locked (15 minutes per 10 failures) |
| Spoofing | Forged or stolen session cookie | User credentials | `SEC-03`, `SEC-04`, `SEC-07` | A stolen cookie works until it expires (8 hours) or the user's session version changes; it is not bound to a client |
| Spoofing | Stolen API token used as its owner | User credentials | `SEC-10`, `SEC-11` | A token is a bearer secret valid until revoked or expired (at most 365 days). Disabling its owner revokes it, and enabling the owner again does not bring it back |
| Spoofing | SSO account takeover through an unverified email or an over-privileged first sign-in | User credentials | `SEC-06` | Linking relies on the identity provider's `email_verified` claim; the redirect flow has no automated test (`OI-25`) |
| Spoofing | False client address written into the audit log | Audit log | `SEC-37` | Behind a second proxy in front of nginx the recorded address is that proxy's (`LIM-14`) |
| Tampering | Cross-site request forgery of a state-changing request | Target authorization records, findings | `SEC-05`, `SEC-03` | None known while the custom header is required |
| Tampering | Forged license, bundle or package; license signed with the development key | Vendor trust root and license state, definitions | `SEC-33`, `SEC-34`, `SEC-35` | A build from source can be edited; release images must carry the vendor key under `api/vendor-keys/` (`LIM-23`) |
| Tampering | Editing or deleting audit entries | Audit log | `SEC-36` | The account that owns the schema can drop the triggers and recompute the unkeyed chain (`OI-21`, `LIM-15`) |
| Tampering | Changing stored secrets or target settings in the database | Stored secrets | `SEC-32` | Authenticated encryption detects tampering of secrets, not of other columns |
| Tampering | Malicious content in a definitions package | Definitions content | `SEC-35`, `SEC-18` | Definitions are data; Nuclei templates are still run by Nuclei and rely on the template screen |
| Tampering | Script or formula injection through finding text in reports, exports and issue descriptions | Findings, evidence and reports | `SEC-31` | The PDF renderer runs Chromium without its sandbox (`--no-sandbox`) and relies on JavaScript being disabled and every non-`data:` request being aborted |
| Repudiation | Denying an approval, a grant or a configuration change | Audit log | `SEC-36`, `SEC-37`, `SEC-11` | An automatic definitions check has no actor; its entry names the administrator who enabled the mode |
| Information disclosure | A client viewer reads another organization's projects, findings, reports or documents | Findings, evidence and reports | `SEC-09`, `SEC-08` | None known; scoping fails closed |
| Information disclosure | Secrets captured in evidence, or sent to a hosted AI model | Stored secrets, evidence | `SEC-29`, `SEC-30` | Pattern redaction can miss an unknown secret shape; a hosted model is used only when configured |
| Information disclosure | A database dump reveals credentials | Stored secrets, user credentials | `SEC-32`, `SEC-01`, `SEC-10` | The encryption key derives from `RS_SECRET_KEY`, held in the same deployment |
| Information disclosure | Clickjacking, MIME sniffing or cached API responses | Findings, evidence and reports | `SEC-38` | No automated test of the headers (`OI-23`); the CSP allows inline styles |
| Denial of service | Oversized request bodies, sent before authentication | API availability | `SEC-23` | None known |
| Denial of service | A request flood stalls the API | API availability | `SEC-24` | Excess requests are refused with `503`; one API process uses one CPU core (`LIM-18`) |
| Denial of service | A crafted archive (APK, bundle) or decompiler output exhausts memory or disk | Executor availability | `SEC-25`, `SEC-26` | jadx and apktool are external programs, bounded only by time, heap and a disk quota |
| Denial of service | A hostile target stalls the scanner with slow or huge responses | Executor availability | `SEC-16`, `SEC-17` | None known |
| Elevation of privilege | A user scans a system that is not authorized | Scan egress capability | `SEC-12`, `SEC-13`, `SEC-14`, `SEC-15`, `SEC-16`, `SEC-17` | Network-layer confinement of the executor is an operator task (`LIM-03`) |
| Elevation of privilege | DNS rebinding, a private address or a cloud metadata endpoint reached through an in-scope name | Internal network | `SEC-15`, `SEC-16`, `SEC-17` | Behind an outbound HTTP proxy connections cannot be pinned to the vetted address (`LIM-13`) |
| Elevation of privilege | An external engine bypasses the proxy (other protocols, other ports) | Scan egress capability | `SEC-17`, `SEC-18` | Inside an HTTPS tunnel the proxy sees host and port only (`LIM-02`) |
| Elevation of privilege | An API token or the AI approves work | Target authorization records | `SEC-11`, `SEC-14`, `SEC-30` | An Admin's full API token can still change configuration (`LIM-20`) |
| Elevation of privilege | Destructive testing without authorization | Targets | `SEC-19` | Destructive checks are stubs in this build (`LIM-01`) |
| Elevation of privilege | Server-side request forgery through a webhook URL, a Jira base URL or the ownership check | Internal network | `SEC-27`, `SEC-13` | `RS_NOTIFY_ALLOW_HTTP` and `RS_NOTIFY_ALLOW_PRIVATE` relax the guard when set |
| Elevation of privilege | MobSF used as a way out of the host | Internal network | `SEC-39` | A platform that attaches its own network to every service gives MobSF a route out |
| Elevation of privilege | A first SSO sign-in creates an account with too much access | User credentials | `SEC-06` | Auto-provisioning is off by default; the default role is `Developer` |

**Sources:** `compose.yaml`, `deploy/docker-compose.offline.yml`, `deploy/nginx.conf`, `deploy/README.md` (Network posture, APK deep analysis), `README.md` (Non-negotiable invariants), `api/app/deps.py`, `api/app/routers/auth.py`, `api/app/routers/oidc.py`, `api/app/api_tokens.py`, `api/app/audit.py`, `api/app/crypto.py`, `api/app/scanning/policy.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/nuclei_screen.py`, `api/app/offline/trust.py`, `api/app/outbound.py`

### 7.2 Authentication and session security

Every authenticated request resolves to a user in `app.deps.get_current_user`. A request that carries `Authorization: Bearer rs_…` is judged by that API token alone; any other request needs a valid session cookie. People sign in with a password or through OIDC single sign-on (SSO).

#### 7.2.1 Passwords and lockout

- **Hashing.** `app.security` hashes with `argon2-cffi`'s `PasswordHasher()` using the library's default parameters. `api/uv.lock` pins `argon2-cffi` 25.1.0. Per that library's documentation its defaults are Argon2id, time cost 3, memory 65,536 KiB, parallelism 4, a 16-byte random salt and a 32-byte hash (the RFC 9106 low-memory profile). RiftScope's code does not set these values and does not rehash when they change (`OI-22`).
- **Timing.** For an unknown account, `verify_password` still verifies against a fixed dummy hash, and a locked account's password is still verified, so response time does not reveal whether an account exists or is locked.
- **Policy.** A new password must be 12 to 1,024 characters (`MIN_PASSWORD_LENGTH`; schemas `PasswordChangeIn` and `UserCreateIn`). A sign-in password is accepted at 1 to 1,024 characters. The seeded administrator (`app.seed`) refuses a password that starts with `change-me` or is shorter than 12 characters.
- **Uniform refusal.** `POST /api/auth/login` answers every refusal (unknown address, wrong password, disabled account, locked account) with the same `401` and the message `Invalid email or password`.
- **Lockout.** `RS_MAX_FAILED_LOGINS` (default 10) consecutive failures lock the account for `RS_LOCKOUT_MINUTES` (default 15). The count is one SQL `UPDATE` computed in the database, so parallel guesses each count. When the threshold is reached the counter resets and `locked_until` is set. A correct password clears the counter only if the account is still unlocked at that instant.
- **Password change.** `POST /api/auth/password` requires the current password. Wrong guesses count towards the same lock; while the account is locked the route answers `429` with `Too many wrong attempts. Try again later.` The route is human-only (`SEC-11`), because it answers with a session.
- **Switching passwords off.** With `RS_PASSWORD_LOGIN_ENABLED=false` the login route answers `403` with `Password login is disabled`. API tokens keep working.
- **Audit.** Failures are recorded as `auth.login_failed` and lockouts as `auth.lockout` (details: email and whether the attempt was a sign-in or a password change). The password is never recorded.

#### 7.2.2 Sessions

- **Token.** A session is a JWT signed with HMAC-SHA256 (`HS256`) using `RS_SECRET_KEY`. Its claims are `sub` (user id), `ver` (the user's `session_version`), `iat` and `exp`. Decoding accepts `HS256` only.
- **Lifetime.** `RS_SESSION_TTL_MINUTES` (default 480, that is 8 hours), counted from issue. There is no renewal. Sessions are issued at password sign-in, at a password change and at the end of the SSO callback.
- **Cookie.** Name `rs_session` (`RS_SESSION_COOKIE`), `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age` equal to the lifetime. `Secure` is set when `RS_COOKIE_SECURE=true`, or when `RS_COOKIE_SECURE` is unset and `RS_PUBLIC_URL` starts with `https://`.
- **Per-request check.** The signature and expiry must verify, the user must exist and be active, and the token's `ver` must equal the user's current `session_version`; otherwise `401` (`Not authenticated` or `Session is no longer valid`).
- **Revocation.** There is no per-session record. Incrementing `users.session_version` revokes every outstanding session of that user. This happens on sign-out (only a token that is still current can do it, and it signs the user out on every device), on a password change (the current session is then re-issued), and on a change of role, organization or active state (`app.routers.users`).
- **SSO round trip.** During the OIDC redirect, Starlette's `SessionMiddleware` keeps the state, nonce and PKCE verifier in a cookie named `rs_oidc`, signed with `RS_SECRET_KEY`, with a maximum age of 600 seconds, `SameSite=Lax`, and `Secure` under the same rule as the session cookie.

#### 7.2.3 Cross-site request forgery

The middleware `csrf_and_headers` in `app.main` refuses any request whose method is not `GET`, `HEAD` or `OPTIONS` unless it carries the header `X-RiftScope-CSRF: 1`. The refusal is `403` with `Missing CSRF header`. A cross-site form cannot set a custom header, and a cross-origin script that sets one needs a CORS preflight, which succeeds only for the origins in `RS_CORS_ORIGINS`. The web app sends the header on every mutating request (`web/src/lib/api.ts`). A request that authenticates with an API token and carries no session cookie is exempt, because it has no ambient credential a foreign page could use. `SameSite=Lax` on the session cookie is a second layer.

#### 7.2.4 OIDC single sign-on

- **Enabling.** SSO is on when `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID` and `RS_OIDC_CLIENT_SECRET` are all set. Authlib's Starlette client reads the provider's metadata from `<issuer>/.well-known/openid-configuration` and requests the scopes in `RS_OIDC_SCOPES` (default `openid email profile`).
- **Flow.** `GET /api/auth/oidc/login` redirects to the provider with `redirect_uri` `<RS_PUBLIC_URL>/api/auth/oidc/callback`, using the authorization-code flow with PKCE (`code_challenge_method` `S256`). Authlib keeps the state, nonce and PKCE verifier in the `rs_oidc` cookie between the two requests and uses them when `GET /api/auth/oidc/callback` exchanges the code (`authorize_access_token`); RiftScope then reads the claims Authlib returns as `userinfo`. Any `OAuthError` redirects to `/login?error=sso_failed`.
- **Account mapping** (`resolve_sso_user`). A user is found by issuer and subject. Failing that, an existing account is linked by email only when the claim `email_verified` is `true` and the account has no other subject (`user.sso_link` is audited). Failing that, a new account is created only when `RS_OIDC_AUTO_PROVISION=true`, the token has a verified email, the license includes SSO provisioning, a seat is free and the default role (`RS_OIDC_DEFAULT_ROLE`, default `Developer`) is not `ClientViewer`. SSO never changes an existing account's role.
- **Refusals** redirect to `/login?error=<code>` with one of `sso_invalid_token`, `sso_email_unverified`, `sso_account_conflict`, `sso_not_provisioned`, `sso_seat_limit` or `account_disabled`.

#### 7.2.5 API tokens

- **Format.** `rs_` followed by 43 URL-safe characters from `secrets.token_urlsafe(32)` (256 bits). The token is shown once, at creation. The database keeps its SHA-256 hash and an 11-character display prefix.
- **Validity.** Default expiry 90 days, at most 365; at most 25 active tokens per user. A token stops working when it is revoked, when it expires, or while its user is inactive. It does not stop working when password sign-in is disabled, when the user's password changes or when the account is locked.
- **Revocation with the account.** A change of the user's active state revokes each of their tokens that still works (`app.api_tokens.revoke_all`, called by `app.routers.users.update_user` in the same transaction): disabling the account revokes them, and enabling it revokes any token that an account disabled by a build before `4a246de` still holds. A token therefore never works again once its user has been disabled. Expired tokens are not revoked and keep the status `expired`. Each revocation is audited as `api_token.revoke` with a `reason` (§7.6.1).
- **Use.** A presented token longer than 200 characters is refused. A request that presents a token is judged by it alone: a bad token is refused even with a valid session cookie. The token acts with its user's current role. A read-only token may only make `GET`, `HEAD` and `OPTIONS` requests (otherwise `403`). Last use is recorded at most once a minute.
- What a token may not do is in §7.3.4.

#### 7.2.6 Start-up guards for the signing key

`create_app` refuses to start when `Settings.secret_key_problem` reports a problem. A key that starts with `change-me` is refused in every environment. Outside development a key must not start with `dev-` and must be at least 32 characters long. Development means `RS_ENV` is one of `development`, `dev`, `local`, `test`, `testing` or `ci`; every other value gets the production checks. The worker applies the same check before it starts (`app.worker.main`). The root `compose.yaml` defaults `RS_ENV` to `development`; the offline and Coolify compose files set `production` (`LIM-24`).

**Sources:** `api/app/security.py` (`hash_password`, `verify_password`, `create_session_token`, `decode_session_token`), `api/app/sessions.py` (`issue_session`), `api/app/deps.py` (`get_current_user`), `api/app/routers/auth.py` (`login`, `logout`, `change_password`, `_record_failed_login`), `api/app/routers/oidc.py` (`_oauth`, `resolve_sso_user`, `oidc_callback`), `api/app/main.py` (`csrf_and_headers`, `SessionMiddleware`), `api/app/api_tokens.py` (`authenticate`, `revoke_all`), `api/app/routers/users.py` (`update_user`), `api/app/config.py` (`Settings`, `secret_key_problem`), `api/app/schemas.py` (`LoginIn`, `PasswordChangeIn`, `UserCreateIn`), `api/app/seed.py`, `api/app/worker.py`, `api/uv.lock`, `web/src/lib/api.ts`, `compose.yaml`

### 7.3 Authorization model

#### 7.3.1 Roles and permissions

Roles are coarse; permissions are what the code checks. `app.rbac` defines five roles (`Admin`, `Lead`, `Tester`, `Developer`, `ClientViewer`) and 19 permissions (`Permission`), and maps each role to a fixed set in `ROLE_PERMISSIONS`. `Admin` holds every permission; `Lead` holds 15, `Tester` 8, `Developer` 6 and `ClientViewer` 3 (`projects:read`, `findings:read`, `reports:read`). `users:manage`, `orgs:manage`, `projects:delete` and `system:manage` belong to `Admin` alone. The full role-by-permission matrix is maintained in RS-AM §6 (matrix in §6.1) and is not repeated here.

#### 7.3.2 Enforcement point

- **Server side.** Every protected route declares the permission it needs through the FastAPI dependency `app.deps.require(permission)`, usually as a typed alias such as `Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]`. The dependency first authenticates (`get_current_user`, §7.2) and then answers `403` with `Missing permission: <permission>` when the role lacks it. Where the permission depends on the request, the route calls `rbac.has_permission` itself (for example the apply permission of an AI agent in `app.routers.ai`, the upload kind in `app.routers.uploads`, the approver of a schedule in `app.scanning.schedules`). Every decision reads the one matrix in `app.rbac`.
- **Frontend mirror.** `GET /api/auth/me` returns the signed-in user's `permissions`, computed from the same matrix (`app.serializers.me_out` calls `rbac.permissions_for`). The web app's `useAuth().can()`, `ProtectedRoute` and the `permission` field of navigation entries (`web/src/lib/nav.ts`) hide pages and controls the user cannot use. The mirror is read-only and never authoritative: a hidden control that is called anyway is refused by the API.
- **License layer.** Routes that start gated work also declare `app.entitlements.require_feature(...)`. It runs after authentication, so an anonymous caller learns nothing about the license. License state never gates the authorization gate, the kill switch, other safety controls or signing in (`DEC-13`).

#### 7.3.3 Organization scoping

`app.scoping` adds row-level scoping on top of RBAC. A user is restricted when they are pinned to an organization (`users.organization_id`) or hold `ClientViewer`. A restricted user sees only projects of their organization; a `ClientViewer` with no organization sees nothing (fail closed). Staff roles without an organization see every organization. `get_project_or_404` and `get_target_or_404` answer `404`, not `403`, for an object the user may not see, so its existence is not revealed. SSO auto-provisioning never creates a `ClientViewer` (§7.2.4), and moving a user to another organization revokes their sessions (§7.2.2).

#### 7.3.4 API tokens: what they cannot do

- **Approve or grant.** `app.deps.require_human` (used as `dependencies=[HumanOnly]`) refuses any request authenticated by an API token with `403` and `This action needs a signed-in person: API tokens cannot approve or grant`. It guards 19 routes: approving or rejecting a scan, approving an ownership letter (per target and per project), approving, rejecting or promoting an AI proposal, accepting a risk, granting destructive testing, resuming after the kill switch, creating, changing and deleting users, creating API tokens, approving or running a schedule, approving a specification's functions, changing one's own password, and deleting a project. `tests/test_api_tokens.py` pins this exact set; the 12 November review gives an older count (OI-53).
- **Halting is allowed, resuming is not.** `POST /api/system/kill-switch` needs `scans:run` and accepts a token, so a pipeline can stop scanning; `POST /api/system/resume` is human-only.
- **Writing as a read-only token.** Refused by HTTP method (§7.2.5).
- **Hiding.** Every audit entry written while a token authenticated the request carries `via_token` with the token's display prefix (`app.audit.record`).
- A full (not read-only) token of an `Admin` can still change configuration that is not an approval or grant (`LIM-20`).

#### 7.3.5 Authorization of actions on targets

Target authorization is a second authorization layer that applies to every role, including `Admin`. Its runtime flow is in §4.2 and §4.3.

- **The gate.** `app.gate.evaluate_target` is the single decision. A target is actionable only when it is `ready`, its ownership is `verified`, its project is `active` with a signed RoE on file, and the current time is inside the project's authorization window. A mobile app target is never actionable. `assert_actionable` is called when a scan is planned and approved, when the dispatcher starts it, on every executor poll while it runs (`app.scanning.dispatch.enforce_gate`, which ends a running scan whose authorization was withdrawn), and before a retest, a test login, a scheduled run and an AI-drafted plan.
- **Database constraints.** The schema backs the gate: `ck_target_ready_verified` (a target is `ready` only when `verified`), `ck_target_verified_evidence` (a verified target records when and how), `ck_project_active_has_roe` (an active project has an RoE document), `ck_project_window_order` and `ck_project_destructive_requires_roe`.
- **Ownership verification** (`app.verification`, `targets:verify`, held by `Admin` and `Lead`). A DNS TXT record at `_riftscope.<hostname>`, a token file at `/.well-known/riftscope-challenge.txt`, or a signed authorization letter that a second person approves (the uploader cannot approve their own letter). The HTTP check connects only to vetted public addresses, follows no redirects and caps what it reads (`SEC-13`).
- **Scan approval.** A planned scan waits in `awaiting_approval` until a person approves it (human-only). The scan configuration's `second_approver` policy (`off` by default, `destructive` or `always`) can require that the approver is not the requester. An approval older than `RS_SCAN_APPROVAL_MAX_AGE_HOURS` (default 24) is not started; the scan is blocked and must be planned again.
- **Destructive testing** needs two keys: the project's destructive grant (`projects:manage`, human-only, licensed feature `scan.destructive`, refused for a closed project or an incomplete signed RoE) and the scan's own opt-in. The grant is checked again at approval and at start; a running scan keeps the grant it started with. Until both keys are present the scan transport and the egress proxy permit only `GET`, `HEAD` and `OPTIONS` (`SEC-19`).

**Sources:** `api/app/rbac.py` (`ROLE_PERMISSIONS`), `api/app/deps.py` (`require`, `require_human`, `HumanOnly`), `api/app/routers/ai.py`, `api/app/routers/uploads.py`, `api/app/serializers.py` (`me_out`), `api/app/entitlements.py` (`require_feature`), `api/app/scoping.py`, `api/app/gate.py`, `api/app/models.py` (`Project`, `Target` constraints), `api/app/verification.py`, `api/app/routers/scans.py` (`approve_scan`), `api/app/routers/projects.py` (`authorize_destructive`), `api/app/routers/system.py` (`engage_kill_switch`, `resume_scanning`), `api/app/scanning/dispatch.py` (`_start_refusal`, `enforce_gate`), `api/app/scanning/settings.py` (`needs_second_approver`), `api/tests/test_api_tokens.py` (`HUMAN_ONLY`), `docs/review-2026-11-12.md` (§2), `web/src/routes/ProtectedRoute.tsx`, `web/src/lib/nav.ts`

### 7.4 Input handling and request limits

#### 7.4.1 Request size

Two layers cap what a request may carry. nginx (`C-05 web`) caps the body per location. Inside the API, `app.body_limit.BodyLimitMiddleware` is the outermost middleware: it answers `413` without reading a request whose `Content-Length` is over its route's limit, and cuts off a body that grows past the limit while it streams. The API limit holds when the API is reached without nginx.

| Route | nginx `client_max_body_size` | API limit (`app.body_limit`) |
|---|---|---|
| Any other `/api/` route (JSON) | 2 MB | 2 MB (`DEFAULT_LIMIT`) |
| `/api/uploads/<id>` (one piece of a staged upload) | 8 MB | 8 MB + 64 KB (`staging.MAX_CHUNK_BYTES`) |
| `/api/projects/<id>/apk`, `/api/targets/<id>/apk` | 512 MB | `RS_APK_MAX_MB` (default 200, at most 500) + 1 MB |
| `/api/system/nuclei-templates` | 512 MB | 300 MB + 1 MB |
| `/api/system/bundles` | 512 MB | 2,048 MB + 1 MB (through nginx, a bundle over 512 MB is sent in pieces) |
| RoE and ownership letters (`/api/projects/<id>/roe`, `.../verify/letter`, `/api/targets/<id>/verify/letter`) | 20 MB | 15 MB + 1 MB |
| API specifications (`/api/targets/<id>/specs`, `.../specs/text`) | 20 MB | 16 MB + 1 MB |
| `/api/system/scan-config/import`, `/api/system/scan-wordlists/bulk`, `/api/projects/<id>/targets/bulk` | 20 MB | 8 MB |

Schemas bound strings where it matters (for example passwords at 1,024 characters). A value the database cannot store, such as a NUL character, is answered `422` instead of `500` (`app.main`, handler for `DataError`).

#### 7.4.2 Concurrency

`app.admission.AdmissionMiddleware` admits at most `RS_MAX_CONCURRENT_REQUESTS` (default 16, range 1–32) requests into the application at once. Others wait, first come first served, holding no thread and no database connection. A request that has waited `RS_REQUEST_QUEUE_SECONDS` (default 10) is answered `503` with `Retry-After: 2` and `The server is busy. Try again in a moment.` At most 20 requests per admitted slot may wait (320 by default); beyond that a request is refused at once. `/api/health` bypasses the queue. The API does not start when the limit is not smaller than `RS_DB_POOL_SIZE` + `RS_DB_MAX_OVERFLOW` (`Settings.capacity_problem`). Capacity effects are in §8.1 and §8.2.

#### 7.4.3 Uploads and hostile files

- **Documents** (RoE, ownership letters; `app.documents.store_upload`). The declared content type must be `application/pdf`, `image/png`, `image/jpeg` or `text/plain` (else `415`); empty files are refused; at most 15 MB. The file is stored in the database with its SHA-256. Downloads are served as `attachment` with a sanitised `Content-Disposition` (ASCII fallback plus RFC 5987 `filename*`), so a crafted file name cannot add a header. The content itself is not inspected (`OI-33`, `LIM-26`).
- **Staged uploads** (`app.staging`, `app.routers.uploads`). A large file is sent in pieces of at most 8 MB (the web app sends 4 MB). An upload belongs to the user who started it, must receive each piece at the offset where it ends, may not exceed its declared size, and is removed after one hour without activity. A user holds at most three unfinished uploads. Each kind of file has its own size limit and permission (`app.uploads.KINDS`: APK with `scans:run`, Nuclei templates and bundles with `system:manage`) and the license feature it needs is checked when the upload begins. Pieces are kept in `riftscope-uploads` under the system temporary directory, created with mode `0700`; starting a fourth unfinished upload drops the oldest.
- **APK analysis** (`app.apk.container`). An APK is treated as a hostile ZIP archive: nothing is extracted to disk and no declared size is trusted. Limits per analysis: 100,000 entries, 96 MB per inflated entry, 1,024 MB inflated in total, 4 MB of manifest, 100 DEX files and 120 seconds (`RS_APK_ANALYSIS_SECONDS`). A check stopped by a limit is reported as incomplete, not clean. One API process runs at most two analyses at once and answers a third with `429`.
- **Decompilers** (`app.apk.decompile`). jadx and apktool run with a time limit (`RS_APK_DECOMPILE_SECONDS`, 900), a heap limit (`RS_APK_DECOMPILE_MEMORY_MB`, 2048) and a disk quota for their output (`RS_APK_DECOMPILE_DISK_MB`, 4096).
- **Bundles** (`app.offline.bundle`). The manifest and its signature must come first in the archive and are read under small caps (1 MB and 4,096 bytes). Nothing else is read until the signature verifies. The reader is then capped at the content size the signed manifest declares, which stops gzip bombs and padded archives; only listed files are extracted, each checked for size and SHA-256, with no `..`, empty or `.` path segments and no file named `_manifest.json`; at most 10,000 entries (`SEC-35`).
- **Licenses.** A license over 64 KiB is refused before parsing (`app.offline.license.MAX_LICENSE_BYTES`).

#### 7.4.4 Data from targets

Responses from targets are untrusted. The scoped transport (`app.scanning.transport`) caps each response body (64 KiB, or 2 MiB where a check reads a whole script), applies a socket timeout (default 8 seconds) and a wall-clock limit per request (four times the timeout, at least 5 seconds), and caps decompression as it inflates. The egress proxy refuses request bodies over 8 MiB, more than 200 header lines, header lines over 64 KiB, and closes an exchange idle for 120 seconds. Evidence is redacted before it is stored (`SEC-29`). Text from targets and findings that reaches an AI model is fenced inside per-call nonce delimiters and declared untrusted data in the system preamble (`app.ai.prompts`, `SEC-30`). Redaction patterns are written to run in linear time on hostile input (`app.redaction`).

#### 7.4.5 Output encoding

Output encoding is control `SEC-31`. HTML reports escape text that comes from findings. The PDF renderer (`app/reporting/html_to_pdf.cjs`) loads the report into Chromium with JavaScript disabled, in an offline browser context, and aborts every request that is not a `data:` URL, so a report cannot fetch anything. CSV and spreadsheet exports neutralise values that a spreadsheet would read as formulas (`app.reporting.textsafe.defuse_formula`) and drop control characters. Evidence placed in issue-tracker descriptions cannot break out of its code block.

#### 7.4.6 Outbound requests and SSRF

Requests to a URL an administrator typed in (notification webhooks, a Jira base URL) go through `app.outbound`. The URL must be `https` (unless `RS_NOTIFY_ALLOW_HTTP=true`) and contain no user name or password. The host is resolved and every address must be public: private, loopback, link-local, reserved, multicast, unspecified, shared (100.64.0.0/10) and cloud-metadata addresses are refused (unless `RS_NOTIFY_ALLOW_PRIVATE=true`); an IPv4-mapped IPv6 address is judged as its IPv4 form. The connection then goes to exactly the vetted address (`transport.pinned_send`), so a second DNS answer cannot substitute an internal one, and redirects are never followed. The guard runs when a channel or connection is saved and again at every send. The Update Server channel is separate (`SEC-28`): `RS_UPDATE_SERVER_URL` must be `https://` outside development, redirects are not followed, and no call is made when `RS_AIR_GAPPED=true`. Scan traffic is governed by the egress policy, not by this guard (§7.7).

**Sources:** `deploy/nginx.conf`, `web/nginx.conf`, `api/app/body_limit.py`, `api/app/admission.py`, `api/app/config.py` (`capacity_problem`), `api/app/main.py`, `api/app/documents.py`, `api/app/staging.py`, `api/app/uploads.py`, `api/app/routers/uploads.py`, `api/app/routers/apk.py` (`MAX_CONCURRENT`), `api/app/apk/container.py` (`Limits`), `api/app/apk/decompile.py`, `api/app/offline/bundle.py`, `api/app/offline/license.py`, `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/redaction.py`, `api/app/ai/prompts.py`, `api/app/reporting/html_to_pdf.cjs`, `api/app/reporting/textsafe.py`, `api/app/outbound.py`, `api/app/offline/online.py` (`problem`, `_client`)

### 7.5 Cryptography and key management

#### 7.5.1 Inventory

| Purpose | Mechanism | Key material | Code |
|---|---|---|---|
| Session tokens | JWT, HMAC-SHA256 (`HS256` only) | `RS_SECRET_KEY` | `app.security` |
| OIDC round-trip cookie `rs_oidc` | Starlette `SessionMiddleware` signed cookie | `RS_SECRET_KEY` | `app.main` |
| Stored secrets (target credentials, webhook secrets, tracker tokens, Update Server instance token) | Fernet (AES-128-CBC with HMAC-SHA256, versioned token) | 32-byte key derived from `RS_SECRET_KEY` with HKDF-SHA256, no salt, `info` = `riftscope.target-auth.v1` | `app.crypto` |
| Passwords | Argon2id with per-hash random salt (library defaults, §7.2.1) | none | `app.security` |
| API tokens | SHA-256 of a 256-bit random token | none | `app.api_tokens` |
| Licenses, license keys (`RSK1-…`) and activation keys | Ed25519 signature over the exact payload bytes | Vendor public key (verify only) | `app.offline.license`, `app.offline.licensekey`, `app.offline.signing` |
| Content bundles v1 and v2, definition packages | Ed25519 signature over the canonical manifest; SHA-256 of every listed file | Vendor public key (verify only) | `app.offline.bundle`, `app.offline.package`, `app.offline.packages` |
| Audit log | SHA-256 hash chain, unkeyed | none | `app.audit` |
| Uploaded documents | SHA-256 digest stored beside the file | none | `app.documents` |
| Webhook deliveries | `X-RiftScope-Signature: sha256=<HMAC-SHA256 of the body>` when the channel has a secret | Channel secret (stored encrypted) | `app.notify` |
| Ownership challenge | `riftscope-site-verification=` followed by `secrets.token_urlsafe(24)` | none | `app.verification` |

The running service never signs. The vendor's Ed25519 private key signs licenses and bundles on the vendor side (see US-TSD §7, repository `UpdateServer`, `docs/tsd/TSD.en.md`); a RiftScope installation holds public keys only. The signing functions in the code base (`license.issue`, `bundle.pack`, and the `LocalSigner` and `KmsSigner` classes in `app.offline.signing`) are called only by the vendor-side command-line tools `api/tools/riftlicense.py` and `api/tools/riftbundle.py`, not by any route. The only vendor private key in the repository is the development key (§7.5.5).

#### 7.5.2 `RS_SECRET_KEY` and derived keys

One secret signs sessions, signs the OIDC round-trip cookie and derives the encryption key for stored secrets. It is checked at start-up (§7.2.6). The API and the worker must share it, because the worker decrypts target credentials when it logs in to a target. Consequences of rotating it:

- every session and every pending SSO round trip becomes invalid;
- every stored secret becomes undecryptable (`app.crypto.SecretDecryptError`). Target logins then fail as misconfigured, notification and tracker deliveries fail, and the installation registers again with the Update Server as a new instance would. There is no re-encryption tool (`LIM-12`).

#### 7.5.3 Encryption of stored secrets

`app.crypto.encrypt_json` serialises the secret fields as compact JSON and encrypts them with Fernet; `decrypt_json` reverses it. Fernet authenticates the ciphertext, so a tampered or truncated value fails closed. Secrets are encrypted before they reach the database and are never returned by the API (the target, notification and tracker routes report only whether a secret is set). Target credentials are decrypted only in the process that performs the login (`app.target_auth`). The same derived key protects all four kinds of secret, although its `info` label names target authentication only.

#### 7.5.4 Vendor signatures

- **Licenses.** `app.offline.license.verify` parses a JSON wrapper with `payload` (a string) and `signature` (base64), and verifies the Ed25519 signature over the UTF-8 bytes of `payload` with `cryptography`'s `Ed25519PublicKey.verify`. It refuses files over 64 KiB, malformed wrappers and payload fields outside their bounds. A license bound to another installation (`instance`, of the form `rsi_` followed by 32 hexadecimal characters) is invalid here. Expiry is judged against the later of the wall clock and the latest date the installation has observed (`system_state.clock_high_water`), so setting the clock back does not revive a license. An older license cannot replace a newer one. Expired licenses keep working for `grace_days` (default 14); after that the installation runs as Community. The field-level format is in US-TSD §6; what RiftScope accepts and refuses is in §6.3.
- **License keys and activation keys.** An `RSK1-…` key carries the same payload bytes and signature as a license file, packed as Crockford base32 with a CRC-32, and is verified exactly like the file. An activation key is the license re-signed by the vendor with `instance` set to this installation. An activation request (`RSR1-…`) is not signed; its CRC-32 only catches typing errors.
- **Bundles and packages.** The signature covers the canonical manifest, which lists every file with its size and SHA-256. Import refuses a bad signature, a file not listed, a changed size or hash, a downgrade, and (for v2 packages) a release the vendor revoked, a release made after the license's update entitlement ended, or one built for another engine version (`app.offline.packages`).

#### 7.5.5 Trust root and the development key

`app.offline.trust.trusted` decides which public keys verify licenses and bundles:

1. Keys built into the build: every `*.pem` under `api/vendor-keys/` (at most 8). When at least one exists, these are the only trust roots; configuration cannot add to or replace them in any environment.
2. Otherwise the Ed25519 keys in `RS_VENDOR_PUBLIC_KEY` (one or several PEM blocks, to allow rotation).
3. The development key (`DEV_VENDOR_PUBLIC_KEY` in `app.config`; its private half is in `deploy/dev-keys/`, so anyone can sign with it) is trusted only in a development environment, and there only when `RS_TRUST_DEV_VENDOR_KEY=true` or `RS_VENDOR_PUBLIC_KEY` contains it; never beside built-in keys. It is never accepted as a built-in key.

With no trusted key nothing verifies, no license installs, no bundle imports, and the installation runs as Community. Outside development, `trust.problem` stops the API from starting when `RS_TRUST_DEV_VENDOR_KEY=true` or when `RS_VENDOR_PUBLIC_KEY` holds the development key, and in every environment when `RS_VENDOR_PUBLIC_KEY` is set but holds no Ed25519 key. A key is identified by `key_id`: the first 16 hexadecimal characters of the SHA-256 of its PEM encoding (`signing.key_id`). At the documented commit `api/vendor-keys/` contains only a `README.md`; release images must add the vendor key (`LIM-23`).

#### 7.5.6 Transport security

RiftScope's containers speak plain HTTP to each other. TLS for users is terminated in front of `C-05 web` by the operator's reverse proxy or platform, and `RS_COOKIE_SECURE` (or an `https://` `RS_PUBLIC_URL`) marks cookies `Secure`. nginx sets no `Strict-Transport-Security` header. Outbound, the Update Server must be `https://` outside development; integrations must be `https` unless relaxed (§7.4.6); SMTP uses implicit TLS on port 465 and otherwise STARTTLS when `RS_SMTP_STARTTLS=true` (the default). The scan transport verifies a target's certificate unless the target's owner accepted that certificate in the target's scan settings.

**Sources:** `api/app/security.py`, `api/app/main.py`, `api/app/crypto.py`, `api/app/target_auth.py`, `api/app/api_tokens.py`, `api/app/offline/signing.py`, `api/app/offline/trust.py`, `api/app/offline/license.py` (`verify`), `api/app/offline/licensekey.py`, `api/app/offline/bundle.py`, `api/app/offline/packages.py`, `api/app/offline/service.py` (`clock_high_water`), `api/app/offline/online.py`, `api/app/notify.py` (`sign`, SMTP sender), `api/app/verification.py` (`new_token`), `api/app/config.py` (`DEV_VENDOR_PUBLIC_KEY`), `api/app/scanning/transport.py`, `api/vendor-keys/README.md`, `deploy/README.md` (Which key is trusted, Keys in a KMS/HSM), `docs/licensing.md` (§8)

### 7.6 Audit logging

#### 7.6.1 Events

`app.audit.record` appends one entry per security-relevant action, in the same database transaction as the change it records, so both commit or neither does. 122 call sites at commit `8dd5ece` write the following actions (grouped by prefix; `{a,b}` abbreviates alternatives).

| Area | Actions |
|---|---|
| Sign-in | `auth.login` (details: method `password` or `sso`), `auth.login_failed`, `auth.lockout`, `auth.logout` |
| Users and access | `user.create`, `user.delete`, `user.role_change`, `user.organization_change`, `user.activate`, `user.deactivate`, `user.password_change`, `user.sso_link`, `api_token.create`, `api_token.revoke` (also one per token that disabling or enabling a user revokes; details: `reason` `user deactivated` or `user re-enabled`), `organization.{create,update}` |
| Projects and authorization | `project.{create,update,activate,close,delete}`, `project.roe_upload`, `project.destructive_authorize`, `project.destructive_revoke` |
| Targets and verification | `target.{create,update,delete,ready}`, `target.verify.{dns_txt,well_known}`, `target.verify.letter_upload`, `target.verify.letter_approve`, `target.verification_revoke`, `target.preflight.{allowed,blocked}`, `target.auth.{update,clear,test}`, `target.scan_settings.update` |
| Scans | `scan.{plan,approve,reject,queued,start,stop,blocked,killed,cancelled,interrupted,executed,scheduled}`, `schedule.{create,update,approve,enable,disable,delete,skip,missed,error}`, `scan_preset.{create,update,delete}`, `killswitch.engage`, `killswitch.resume` |
| Scan configuration | `scan_settings.update`, `scan_settings.apk_rule`, `scan_settings.apk_rule_reset`, `scan_config.{import,revert}`, `header_rule.{add,update,reset,delete}`, `wordlist.{add,bulk_add,toggle,default_toggle,delete}`, `nuclei_templates.{upload,remove}` |
| Findings | `finding.{update,manual_create,severity_confirm,reopened,risk_accept,risk_acceptance_expired,risk_acceptance_ended,compliance_map}`, `finding.{suppressed_by_rule,suppression_released}`, `finding.{retest_start,retest_done,retest_result}`, `finding.{issue_create,issue_unlink,issue_close_comment,fix_claimed_by_tracker}`, `suppression_rule.{create,update,delete}`, `resolution.promote` |
| Specifications and reports | `spec.ingest`, `spec.approve`, `function.decide`, `report.generate` |
| Licensing and definitions | `license.install`, `license.activate_online`, `bundle.import`, `definitions.{check,install,reject,revoked}`, `updates.settings` |
| AI and APK | `ai.{propose,approve,reject}`, `apk.analyze`, `apk.deep_analysis`, `apk.review.apply` |
| Integrations | `notification_channel.{create,update,delete,test}`, `tracker.{connect,update,disconnect}` |

#### 7.6.2 Entry content

Each entry holds `created_at` (UTC), the actor's id and email (empty for system actions such as an automatic definitions check), `action`, `entity_type`, `entity_id`, the project and target it concerns, the client address (`SEC-37`) and a JSON `details` object. An action taken with an API token adds `via_token` (the token's display prefix, never the token). Passwords are never written; the password-change entry records only the fact of the change. Entries that change the scan configuration also create a configuration version (`app.scan_config_history.note_audit`).

#### 7.6.3 Integrity properties

- **Hash chain.** Each entry stores `prev_hash` and `hash` = SHA-256 of `prev_hash`, a newline and the canonical JSON (sorted keys, compact separators) of the entry's content. The first entry's `prev_hash` is `genesis`. The hashed field names are frozen: the project column is hashed under its original name `engagement_id`, so existing hashes stay valid after the rename in migration 0018.
- **Linear order.** Writers take the PostgreSQL transaction-level advisory lock `0x52696674` before reading the previous hash, so concurrent writers cannot fork the chain.
- **Append-only at the database.** Migration 0002 adds triggers that raise `audit_log is append-only: <operation> is not permitted` on `UPDATE`, `DELETE` and `TRUNCATE`.
- **Verification.** `GET /api/audit/verify` (`audit:read`, held by `Admin` and `Lead`) recomputes the whole chain in batches of 5,000 rows and returns `ok`, `entries` and `first_bad_id`.
- **Reading.** `GET /api/audit` filters, searches (with a trigram index from migration 0017) and pages the log; `GET /api/audit/facets` lists filter values. Both need `audit:read`.

#### 7.6.4 Limits of the integrity guarantee

The chain is tamper-evident against editing or deleting individual rows. It is not keyed and its head is not anchored outside the database, and the account that runs the migrations owns the table (the downgrade of migration 0002 drops the triggers). Someone holding that account can therefore disable the triggers, change rows and recompute every later hash, and `/api/audit/verify` would report a clean chain. The module docstring of `app.audit` states that such a bypass would be detected; that holds only for partial edits (`OI-21`, `LIM-15`). RiftScope does not audit signing with the vendor key; `deploy/README.md` §8 recommends logging it in the vendor's KMS or HSM audit trail.

**Sources:** `api/app/audit.py` (`record`, `verify_chain`, `_content`, `_hash`), `api/app/routers/audit.py`, `api/alembic/versions/0002_phase1_engagement_authorization_core.py`, `api/alembic/versions/0017_audit_log_paging_indexes.py`, `api/alembic/versions/0018_rename_engagement_to_project.py`, `api/app/api_tokens.py` (`via_token`), `api/app/routers/users.py`, `api/app/routers/auth.py`, `api/app/scan_config_history.py`, `api/app/offline/agent.py`, `deploy/README.md` (§8)

### 7.7 Network security

#### 7.7.1 Container networks

| Deployment file | Networks | Published host ports | Notes |
|---|---|---|---|
| `compose.yaml` (root) | `default` (db, api, worker, web); `mobsf`, `internal: true` (api, worker, mobsf) | None (`expose` only) | `docker-compose.override.yml`, merged automatically when present, publishes web on `8080` and db on `127.0.0.1:5432` for local development |
| `deploy/docker-compose.offline.yml` | `data`, `internal: true` (db, api); `edge` (api, web) | web on `${RS_HTTP_PORT:-8080}` | No worker, no MobSF; `RS_ENV=production`, `RS_AIR_GAPPED=true` |
| `deploy/docker-compose.coolify.yml` | The compose default network (no networks declared) | None (`expose` only; the platform routes to web) | MobSF and its internal `mobsf` network are a commented block |

Only `C-05 web` is meant to be reachable by users. `C-02 api` is reached through nginx's `/api/` reverse proxy, which makes the browser's traffic same-origin.

#### 7.7.2 Scan egress below the AI and the engines

RiftScope originates scan traffic only from code that consults `app.scanning.policy.evaluate` before a connection opens (§4.4):

- **Built-in checks, crawl, target login and TLS probes** send only through `app.scanning.transport.ScopedHttpClient`.
- **Nuclei and ZAP** are started with a per-scan `app.scanning.egress_proxy.EgressProxy` as their proxy. It listens on `127.0.0.1` on an ephemeral port inside the executor process, exists for one scan, and closes every connection when it stops.
- **Policy.** The only allowed host is the target's hostname (lower case, without a trailing dot). Allowed ports are the target's own port plus 80 and 443. The time must be inside the authorization window. Every address the name resolves to must be acceptable: cloud-metadata addresses (seven listed in `METADATA_IPS`, including `169.254.169.254`, `fd00:ec2::254` and `168.63.129.16`) need the project's `allow_metadata_ip`; private, loopback, link-local, reserved and other non-global addresses need `allow_private_ips`. Both flags are set on the project by `projects:manage` and audited as `project.update`.
- **Pinning.** The connection goes only to an address that was vetted, so a rebinding name cannot redirect it. A host's addresses are reused for 30 seconds, but every request is decided again against them.
- **What the proxy sees.** For a `CONNECT` tunnel (HTTPS) it decides host, port, window and addresses when the tunnel opens, and closes open tunnels within 0.5 seconds of a halt. For a plain-HTTP request it also enforces the permitted methods and the target's excluded paths. Inside a tunnel it cannot see methods, paths or the request count (`LIM-02`); the Nuclei template screen (`SEC-18`) holds back templates that would need that.
- **Host firewall.** `deploy/README.md` (Network posture) recommends a host with no default route or a deny-by-default egress firewall that allows only the targets named in the RoE, and holding the engines' container to the targets at the network layer. RiftScope does not ship such rules (`LIM-03`); see RS-AM §10.

#### 7.7.3 MobSF isolation

In the root `compose.yaml`, `C-04 mobsf` is attached only to the `mobsf` network, which is `internal: true`: the API and the worker can reach it, and it can reach nothing outside. Its port is not published. It requires `MOBSF_API_KEY`, taken from `RS_MOBSF_API_KEY` on both sides, and sets `MOBSF_DOMAIN_MALWARE_SCAN=0` so it does not look up domains an app names. MobSF is not behind the scope proxy; the network is what contains it. RiftScope deletes each scan from MobSF after reading the report unless `RS_MOBSF_KEEP_SCANS=true`. A platform that attaches its own network to every service gives MobSF a route out again (`DEC-04`).

#### 7.7.4 Outbound connections

| Connection | From | To | When | Controls |
|---|---|---|---|---|
| Scans | Scan executor | Authorized targets | Approved scans and schedules | `SEC-12` to `SEC-22` |
| Retests, test logins, ownership checks | `C-02 api` (also when a worker runs scans) | Targets; DNS for TXT records | A user's action | Gate, egress policy, verification fetch policy (`OI-28`, `LIM-07`) |
| APK deep analysis | Scan executor | `C-04 mobsf` | After an APK upload | Internal network, API key |
| Update Server | `C-02 api` (manual); scan executor (automatic mode) | `RS_UPDATE_SERVER_URL` | An administrator's action, or every 6 hours by default once automatic updates are switched on | `SEC-28` |
| Webhooks, Jira, GitHub | `C-02 api` (requests and background jobs) | Administrator-supplied URLs | Notifications, issue creation and sync | `SEC-27` |
| SMTP | `C-02 api` | `RS_SMTP_HOST` | Email notifications | TLS as in §7.5.6 |
| Identity provider | `C-02 api` | `RS_OIDC_ISSUER` | SSO sign-in | OIDC with PKCE (`SEC-06`) |
| AI model | `C-02 api`; scan executor for the APK code review | `RS_AI_BASE_URL` (self-hosted) or the hosted provider | AI proposals | Redaction (`SEC-29`); hosted mode refused when `RS_AIR_GAPPED=true` |

With `RS_AIR_GAPPED=true`, or with no `RS_UPDATE_SERVER_URL`, RiftScope makes no call to the vendor. The default AI mode (`heuristic`) makes no network call.

#### 7.7.5 Browser-facing hardening

nginx (`deploy/nginx.conf`, identical to `web/nginx.conf` apart from one comment and indentation) sets `server_tokens off`, and on every response `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: same-origin`. Pages of the web app also carry the Content Security Policy `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`; `'unsafe-inline'` styles are needed because the component library writes `<style>` elements at run time. nginx replaces `X-Real-IP` with the connecting address and allows the API 300 seconds to answer. The API itself adds `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` and `Cache-Control: no-store` to its responses. `/api/docs` and `/api/openapi.json` are served without sign-in (`OI-34`).

**Sources:** `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `deploy/nginx.conf`, `web/nginx.conf`, `deploy/README.md` (Network posture, APK deep analysis), `api/app/scanning/policy.py` (`METADATA_IPS`, `evaluate`, `scope_ports`), `api/app/scanning/runner.py` (`build_context`), `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/proxy_thread.py`, `api/app/routers/projects.py`, `api/app/routers/findings.py` (retest thread), `api/app/routers/trackers.py`, `api/app/offline/agent.py`, `api/app/offline/online.py`, `api/app/ai/providers/__init__.py`, `api/app/main.py`

### 7.8 Security controls register

Each control names the code that implements it and the automated tests that exercise it. Test references are `file::function` under `api/tests/` unless stated otherwise; every name was checked against the test files at commit `814d332`, and again at `8dd5ece`. A control with a gap in its tests is also logged in Appendix C.

| SEC-NN | Control | Threat addressed | Mechanism | Code | Tests |
|---|---|---|---|---|---|
| SEC-01 | Password hashing and password policy | Cracking of stolen hashes; weak passwords; account discovery by timing | Argon2id with the library's default parameters; new passwords 12–1,024 characters; unknown accounts verified against a dummy hash | `api/app/security.py` (`hash_password`, `verify_password`); `api/app/schemas.py` (`PasswordChangeIn`, `UserCreateIn`); `api/app/seed.py` | `test_auth.py::test_wrong_password_and_unknown_user_look_identical`, `test_auth.py::test_seed_admin_does_not_use_a_placeholder_or_short_password`. The minimum length for created users and changed passwords has no direct test (`OI-37`) |
| SEC-02 | Login lockout and uniform refusal | Password guessing; learning which accounts exist or are locked | 10 consecutive failures lock for 15 minutes, counted by one atomic SQL update; one `401` for every refusal; wrong current passwords count too | `api/app/routers/auth.py` (`login`, `_record_failed_login`, `change_password`); `api/app/config.py` (`max_failed_logins`, `lockout_minutes`) | `test_auth.py::test_lockout_after_repeated_failures`, `::test_lock_expires_and_success_resets_the_counter`, `::test_failed_login_count_is_atomic`, `::test_parallel_failures_lock_the_account`, `::test_wrong_current_passwords_lock_the_account`, `::test_inactive_user_cannot_log_in` |
| SEC-03 | Signed session cookie | Session forgery; theft of the cookie by script or over plain HTTP | `HS256` JWT (`sub`, `ver`, `iat`, `exp`), 8-hour lifetime; `HttpOnly`, `SameSite=Lax`, `Secure` behind https | `api/app/security.py` (`create_session_token`, `decode_session_token`); `api/app/sessions.py` (`issue_session`); `api/app/config.py` (`secure_cookies`) | `test_auth.py::test_login_and_me` (asserts `HttpOnly`), `test_auth.py::test_tampered_session_rejected`, `test_startup_guards.py::test_session_cookies_are_secure_behind_https_unless_told_otherwise`. `SameSite` is not asserted (`OI-23`) |
| SEC-04 | Per-user session revocation | Use of a session after sign-out, password change, role or organization change, or deactivation | `users.session_version` compared on every request and incremented on those events | `api/app/deps.py` (`get_current_user`); `api/app/routers/auth.py` (`logout`, `change_password`); `api/app/routers/users.py` | `test_auth.py::test_password_change_revokes_other_sessions`, `::test_logout_revokes_the_session_on_the_server`, `::test_logout_without_a_valid_session_is_harmless`; `test_rbac.py::test_role_change_revokes_target_sessions`; `test_access_control.py::test_moving_a_viewer_to_another_organization_ends_their_sessions` |
| SEC-05 | CSRF header guard | Cross-site request forgery | Methods other than `GET`, `HEAD`, `OPTIONS` need `X-RiftScope-CSRF: 1`, except token-only requests | `api/app/main.py` (`csrf_and_headers`); `web/src/lib/api.ts` | `test_auth.py::test_mutations_require_csrf_header`; `test_api_tokens.py::test_csrf_header_is_still_required_for_cookie_sessions`, `::test_bearer_token_authenticates_as_the_user_without_csrf_header` |
| SEC-06 | OIDC sign-in with PKCE and safe account linking | Account takeover through SSO; privilege gained at a first sign-in; login CSRF | Authorization-code flow with PKCE `S256`, state and nonce in the signed `rs_oidc` cookie; link only verified emails; auto-provisioning off by default, never `ClientViewer`, never elevates | `api/app/routers/oidc.py` (`_oauth`, `resolve_sso_user`, `oidc_callback`); `api/app/main.py` (`SessionMiddleware`) | `test_oidc.py::test_links_existing_user_by_verified_email`, `::test_unverified_email_is_not_linked`, `::test_unknown_user_rejected_without_auto_provision`, `::test_existing_subject_wins_over_email`, `::test_disabled_user_rejected`, `::test_auto_provision_never_creates_an_unpinned_client_viewer`, `::test_auto_provisioning_is_audited`. The redirect flow (PKCE, state, nonce) has no automated test (`OI-25`) |
| SEC-07 | Secret-key strength guard | Forgeable sessions and decryptable secrets from a placeholder or weak key | API and worker refuse to start on a `change-me…` key anywhere, and outside development on a `dev-…` key or one under 32 characters | `api/app/config.py` (`secret_key_problem`); `api/app/main.py` (`create_app`); `api/app/worker.py` (`main`) | `test_startup_guards.py::test_the_placeholder_key_is_refused_everywhere`, `::test_a_weak_key_is_refused_outside_development`, `::test_an_unknown_environment_gets_the_production_guards`, `::test_a_good_key_passes` |
| SEC-08 | Server-side RBAC | A user acting beyond their role | `require(permission)` dependency on protected routes, and `has_permission` inline where the permission depends on the request; one matrix in `rbac.py`; the frontend reads the user's permissions from `/api/auth/me` and only hides controls | `api/app/rbac.py`; `api/app/deps.py` (`require`); `api/app/serializers.py` (`me_out`); `web/src/routes/ProtectedRoute.tsx` | `test_rbac.py::test_every_role_has_a_permission_set`, `::test_client_viewer_is_read_only`, `::test_only_lead_and_admin_can_verify_targets`, `::test_user_endpoints_enforce_roles`; `test_audit.py::test_audit_requires_permission`, `::test_developer_cannot_read_audit`; `test_access_control.py::test_generating_a_report_needs_reports_generate` |
| SEC-09 | Organization scoping, fail closed | A client viewer reading another organization's data | Restricted users see only their organization; an unpinned `ClientViewer` sees nothing; invisible objects answer `404` | `api/app/scoping.py` (`visible_projects`, `get_project_or_404`, `get_target_or_404`) | `test_access_control.py::test_unpinned_client_viewer_sees_nothing`, `::test_pinned_client_viewer_sees_only_their_organization`, `::test_created_viewer_is_scoped_end_to_end`, `::test_documents_are_scoped_to_the_owning_project`, `::test_client_viewer_must_be_created_with_an_organization` |
| SEC-10 | API token issuance, storage and limits | Token theft from the database; over-broad or long-lived automation access; a disabled user's token working again | 256-bit random token shown once, SHA-256 at rest; 90-day default and 365-day maximum expiry; 25 active per user; read-only tokens by HTTP method; current role; inactive user refused; a change of the user's active state revokes every token that still works (on disabling, and on enabling for tokens kept from a build before `4a246de`) | `api/app/api_tokens.py` (`revoke_all`); `api/app/routers/api_tokens.py`; `api/app/routers/users.py` (`update_user`) | `test_api_tokens.py::test_token_is_shown_once_and_stored_only_as_a_hash`, `::test_expiry_bounds`, `::test_read_only_token_can_only_read`, `::test_invalid_revoked_expired_tokens_and_deactivated_users`, `::test_token_follows_the_users_current_role`, `::test_admin_lists_and_revokes_any_token_others_cannot`, `::test_disabling_a_user_revokes_their_tokens_and_enabling_them_does_not_bring_them_back`, `::test_enabling_an_account_disabled_before_tokens_were_revoked_revokes_them_then` |
| SEC-11 | Human-only approvals and grants | Automation or a leaked token approving scans, letters, proposals, risk or destructive testing | `require_human` on 19 routes; actions through a token are marked `via_token` in the audit log | `api/app/deps.py` (`require_human`, `HumanOnly`); `api/app/audit.py` (`record`) | `test_api_tokens.py::test_human_only_routes_are_exactly_the_approval_and_grant_routes`, `::test_a_token_is_refused_on_every_human_only_route`, `::test_a_token_can_plan_a_scan_but_not_approve_it`, `::test_audit_entries_from_a_session_carry_no_token_note` |
| SEC-12 | Authorization gate | Acting on a target without verified ownership, an active project, a signed RoE or an open window | `gate.evaluate_target`, asked at plan, approval, start, every executor poll, retest, test login, schedule and AI plan; database `CHECK` constraints behind it | `api/app/gate.py`; `api/app/scanning/dispatch.py` (`_start_refusal`, `enforce_gate`); `api/app/routers/scans.py`; `api/app/scanning/retest.py`; `api/app/models.py` (`Project`, `Target` constraints) | `test_gate.py::test_unverified_target_is_blocked`, `::test_window_closed_is_blocked`, `::test_closed_project_blocks_even_a_ready_target` (11 tests in that file); `test_scan_queue.py::test_a_queued_scan_is_blocked_if_the_gate_fails_when_it_starts`, `::test_revoking_verification_ends_the_scan_running_on_that_target`, `::test_a_scan_ends_when_its_window_runs_out`, `::test_the_executor_learns_of_a_withdrawal_made_by_another_process`; `test_review_flow.py::test_a_retest_is_not_started_when_the_gate_has_closed`; `test_auth_scan.py::test_test_login_blocked_when_not_actionable`. The constraints are not exercised directly (`OI-27`) |
| SEC-13 | Ownership verification | Claiming a target one does not control; SSRF through the HTTP check | DNS TXT, well-known file, or a signed letter approved by a second person; HTTP check pinned to vetted public addresses, no redirects, capped read | `api/app/verification.py`; `api/app/routers/targets.py` (`_run_check`) | `test_verification.py::test_dns_verification_succeeds`, `::test_well_known_verification_succeeds`, `::test_well_known_wrong_token_fails`, `::test_letter_flow_with_four_eyes`, `::test_letter_uploader_cannot_approve_their_own_upload`, `::test_fetcher_refuses_internal_addresses_by_default`, `::test_fetcher_refuses_a_name_with_any_internal_address`, `::test_fetcher_caps_what_it_returns`, `::test_ready_requires_verified` |
| SEC-14 | Scan approval policy | A scan starting without a person's approval, or long after it | Human approval; optional second approver (`off`, `destructive`, `always`); approval lapses after 24 hours in the queue; a plan whose inputs changed is not approved | `api/app/routers/scans.py` (`approve_scan`); `api/app/scanning/settings.py` (`needs_second_approver`); `api/app/scanning/dispatch.py` | `test_workflow.py::test_scan_pauses_for_approval`, `::test_reject_scan`; `test_scan_engine.py::test_second_approver_policy`; `test_scan_schedules.py::test_second_approver_policy_applies_to_schedules`; `test_review_flow.py::test_an_approval_does_not_wait_in_the_queue_for_ever`, `::test_a_plan_is_not_approved_once_the_lists_or_the_credentials_changed` |
| SEC-15 | Egress policy | Traffic to out-of-scope hosts or ports, outside the window, or to private and metadata addresses | Deny by default: host, port, window and every resolved address decided per connection | `api/app/scanning/policy.py` (`evaluate`, `ip_category`, `scope_ports`); `api/app/scanning/runner.py` (`build_context`) | `test_egress.py::test_out_of_scope_host_is_denied`, `::test_outside_window_is_denied`, `::test_private_and_loopback_denied_by_default`, `::test_metadata_ip_denied_even_when_private_allowed`, `::test_metadata_allowed_only_with_explicit_grant`, `::test_mapped_and_shared_addresses_are_not_public`; `test_scope_hardening.py::test_port_outside_the_scope_is_denied`, `::test_build_context_scopes_the_targets_port_plus_80_and_443`, `::test_a_trailing_dot_names_the_same_host_on_both_sides` |
| SEC-16 | Scoped transport for built-in checks | Out-of-scope traffic; DNS rebinding; state-changing requests; stalls caused by a hostile target | Every request resolved, vetted and sent to the vetted address only; safe methods only; caps on body, time and decompression; excluded paths and logout links refused | `api/app/scanning/transport.py` (`ScopedHttpClient`) | `test_egress.py::test_transport_allows_in_scope_get`, `::test_transport_denies_out_of_scope`, `::test_transport_rejects_non_safe_methods`, `::test_transport_records_blocked_requests`; `test_scope_hardening.py::test_client_refuses_another_port_on_the_scoped_host`; `test_transport_limits.py::test_headers_dripped_a_byte_at_a_time_are_cut_off`, `::test_a_compressed_body_is_capped_as_it_is_inflated`, `::test_the_total_limit_follows_the_request_timeout` |
| SEC-17 | Per-scan egress proxy for external engines | Nuclei or ZAP reaching anything outside scope | Loopback proxy per scan; `CONNECT` and absolute-form requests decided by the egress policy; methods and excluded paths enforced on plain HTTP; tunnels closed on a halt | `api/app/scanning/egress_proxy.py` (`EgressProxy`); `api/app/scanning/proxy_thread.py` | `test_scope_hardening.py::test_proxy_forwards_the_target_port_and_refuses_the_rest`, `::test_proxy_refuses_connect_to_another_port`, `::test_each_plain_http_request_is_a_connection_and_a_decision_of_its_own`; `test_nuclei.py::test_scope_proxy_refuses_everything_once_halted`; `test_review_net.py::test_a_halt_closes_the_tunnels_that_are_open`; CI job `compose` (`.github/smoke-nuclei`, `.github/smoke-zap`) |
| SEC-18 | Nuclei template screen | Templates that open their own sockets, use other ports or send unsafe methods past the proxy | Only templates that speak HTTP alone, about the target, on in-scope ports, with permitted methods, and not self-contained, intrusive, dos or fuzz, are handed to Nuclei | `api/app/scanning/nuclei_screen.py`; `api/app/scanning/nuclei.py` | `test_scope_hardening.py::test_nuclei_is_held_to_http_templates`; `test_nuclei.py::test_nuclei_is_given_only_the_screened_templates`, `::test_a_template_for_a_port_out_of_scope_is_left_out`, `::test_the_engine_screens_by_the_ports_the_scope_allows` |
| SEC-19 | Non-destructive default and two-key destructive authorization | Data-modifying or brute-force tests without written authorization | Only `GET`, `HEAD`, `OPTIONS` unless the project grant (manager, human, signed RoE, database constraint) and the scan's opt-in are both present; checked again at approval and start; destructive classes ship as stubs | `api/app/scanning/transport.py` (`DESTRUCTIVE_METHODS`); `api/app/scanning/egress_proxy.py`; `api/app/routers/projects.py` (`authorize_destructive`); `api/app/scanning/destructive.py`; `api/app/models.py` (`ck_project_destructive_requires_roe`) | `test_destructive.py::test_transport_blocks_state_changing_methods_by_default`, `::test_grant_requires_signed_roe`, `::test_tester_cannot_grant`, `::test_destructive_scan_refused_without_project_grant`, `::test_destructive_scan_refused_at_approval_after_revoke`, `::test_every_destructive_class_of_this_build_is_a_stub`; `test_scan_queue.py::test_destructive_grant_is_rechecked_when_the_scan_starts`; `test_workflow.py::test_destructive_classes_are_not_in_any_plan` |
| SEC-20 | Kill switch | Scanning that must stop now, everywhere | Persisted `system_state.scanning_halted` plus an in-process event checked before every request; executors poll the database; queued scans end as `killed`; resume is human-only | `api/app/scanning/killswitch.py`; `api/app/routers/system.py` (`engage_kill_switch`, `resume_scanning`); `api/app/scanning/dispatch.py` | `test_workflow.py::test_kill_switch_blocks_new_scans`, `::test_kill_switch_halts_in_flight_scan`; `test_scan_worker.py::test_the_worker_observes_the_kill_switch_from_the_database`, `::test_the_embedded_loop_never_un_halts_the_api_process`; `test_scan_queue.py::test_the_kill_switch_ends_queued_scans_too`, `::test_nothing_starts_while_the_kill_switch_is_engaged_in_the_database`; `test_zap.py::test_the_time_limit_and_the_kill_switch_stop_zap_and_what_it_started` |
| SEC-21 | Dead-man's switch and executor lease | A scan nobody can stop any more (its executor lost the database) going on sending traffic | Scans end themselves after `RS_SCAN_SIGNAL_GRACE_SECONDS` without a successful poll; a silent executor's scans are closed after `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS`; start refused when the grace is not the shorter of the two | `api/app/config.py` (`scan_executor_problem`); `api/app/scanning/dispatch.py` (`ExecutorLoop`); `api/app/scanning/monitor.py` (`reap_lost`); `api/app/worker.py` | `test_scan_monitor.py::test_a_scan_nobody_can_stop_any_more_stops_itself`, `::test_an_executor_loop_arms_and_feeds_the_switch`, `::test_the_scans_of_a_lost_executor_are_closed_out`; `test_review_flow.py::test_settings_under_which_a_scan_outlives_its_row_are_refused`, `::test_a_second_worker_under_the_same_id_does_not_start` |
| SEC-22 | Per-target rate limit and request budget | Overloading a target; sending more than was planned | Rates of 2, 4 or 8 requests per second by intensity (at most 50), capped by the target's ceiling; one clock per target per process; `max_requests_per_scan` (5,000) | `api/app/scanning/ratelimit.py`; `api/app/scanning/target_rate.py`; `api/app/scanning/settings.py`; `api/app/scanning/target_settings.py` (`cap_rate`) | `test_egress.py::test_rate_limiter_spaces_requests`; `test_review_flow.py::test_retests_of_one_target_share_its_rate`, `::test_parallel_retests_keep_to_the_targets_ceiling`, `::test_a_retest_has_a_request_budget`; `test_tls_check.py::test_probe_honours_halt_budget_and_rate_limit` |
| SEC-23 | Request body limits | Memory or disk exhaustion by large bodies sent before authentication | nginx limits per location; `BodyLimitMiddleware` outermost, `413` on declared or streamed excess | `deploy/nginx.conf`; `web/nginx.conf`; `api/app/body_limit.py` | `test_request_limits.py::test_every_file_route_has_a_limit_of_its_own_and_the_rest_the_default`, `::test_file_routes_are_all_known_to_the_limiter`, `::test_an_oversized_request_is_refused_before_it_is_read`, `::test_a_body_longer_than_it_declared_is_cut_off_at_the_limit`, `::test_a_nul_character_is_a_client_error_not_a_crash` |
| SEC-24 | Admission control | API stall under load | 16 requests inside, a 10-second queue of up to 320, then `503` with `Retry-After`; health check exempt; start refused when the limit does not fit the pool | `api/app/admission.py`; `api/app/config.py` (`capacity_problem`) | `test_admission.py::test_only_the_limit_is_inside_and_the_rest_wait_their_turn`, `::test_a_request_that_waits_too_long_is_told_the_server_is_busy`, `::test_a_full_queue_refuses_at_once`, `::test_the_health_check_does_not_wait`, `::test_the_limit_must_fit_inside_the_connection_pool` |
| SEC-25 | Upload validation and staged uploads | Unexpected file types; header injection through file names; use of another user's upload | Document type allow-list and 15 MB; staged uploads bound to their starter, offset-checked, size-capped and expiring; permission and limit per kind; two APK analyses per process | `api/app/documents.py`; `api/app/staging.py`; `api/app/uploads.py`; `api/app/routers/uploads.py`; `api/app/routers/apk.py` | `test_uploads.py::test_an_upload_belongs_to_whoever_started_it`, `::test_a_piece_must_start_where_the_upload_ends`, `::test_an_upload_takes_no_more_than_it_declared`, `::test_each_kind_of_file_has_its_own_limit_and_permission`, `::test_abandoned_uploads_are_removed_and_one_user_holds_only_a_few`; `test_access_control.py::test_download_survives_any_filename`; `test_apk_api.py::test_an_oversized_upload_is_refused`, `::test_a_failed_analysis_gives_its_slot_back` |
| SEC-26 | Hostile archive handling | ZIP bombs, entry floods, decompiler output floods, bundle bombs | APK read budgets (entries, per entry, total, time); decompiler time, heap and disk limits; bundle reader capped to the signed manifest | `api/app/apk/container.py` (`Limits`); `api/app/apk/decompile.py`; `api/app/offline/bundle.py` | `test_apk_engine.py::test_a_zip_bomb_stops_at_the_read_budget`, `::test_too_many_entries_are_refused`, `::test_an_oversized_entry_makes_its_checks_incomplete_not_clean`, `::test_the_entries_of_a_zip64_archive_are_counted_before_they_are_read`; `test_apk_deep.py::test_a_decompiler_is_stopped_when_it_writes_more_than_it_may`, `::test_a_decompiler_that_is_missing_or_too_slow_is_reported`; `test_offline.py::test_bundle_cannot_expand_beyond_what_its_manifest_declares`, `::test_bundle_manifest_and_signature_must_come_first_and_be_small` |
| SEC-27 | Outbound SSRF guard | Webhook or tracker URLs pointing at internal services or metadata endpoints | `https` only, no URL credentials, every resolved address public, connection pinned, no redirects; checked when saved and when sent | `api/app/outbound.py` (`vet_url`, `send`); `api/app/notify.py`; `api/app/trackers/service.py` | `test_notifications.py::test_guard_refuses_non_public_addresses`, `::test_guard_rules`, `::test_send_connects_to_the_vetted_address_and_does_not_follow_redirects`, `::test_delivery_is_blocked_by_the_guard_at_send_time`, `::test_redirect_response_is_a_permanent_failure`; `test_trackers.py::test_jira_requests_are_blocked_when_the_host_turns_internal`, `::test_a_saved_token_is_not_carried_to_another_jira_server` |
| SEC-28 | Update Server channel restrictions | Unencrypted or redirected vendor traffic; calls from an air-gapped installation | `https://` outside development; no redirects; off when air-gapped or unconfigured; automatic mode only when an administrator switches it on and the license includes updates; instance token encrypted; everything received is verified | `api/app/offline/online.py` (`problem`, `_client`); `api/app/offline/agent.py`; `api/app/offline/updates.py` | `test_online_activation.py::test_the_address_must_be_https_outside_development`, `::test_off_when_not_configured_or_air_gapped`, `::test_what_the_server_sends_is_verified_here`; `test_update_agent.py::test_a_new_install_checks_only_when_asked`, `::test_air_gapped_or_no_server_is_off_whatever_was_chosen`, `::test_switched_off_nothing_is_asked_of_the_vendor`, `::test_automatic_needs_a_license_that_includes_updates`; `test_online_updates.py::test_a_package_signed_with_another_key_is_refused_even_when_the_catalog_lists_it` |
| SEC-29 | Secret redaction | Secrets stored in evidence or sent to a model | One redactor masks secrets and PII by pattern; the AI layer also scrubs the exact stored target credentials before and after the prompt is built; the request log masks credentials | `api/app/redaction.py`; `api/app/secret_patterns.py`; `api/app/ai/redaction.py`; `api/app/scanning/normalize.py` | `test_ai_safety.py::test_redaction_masks_secrets_in_every_form`, `::test_stored_target_credentials_never_reach_a_model`, `::test_redaction_runs_in_linear_time_on_hostile_input`, `::test_more_credential_shapes_are_masked`; `test_ai.py::test_redaction_strips_secrets_and_pii`; `test_auth_scan.py::test_api_key_in_query_is_scrubbed_from_request_log` |
| SEC-30 | AI propose-only boundary | The AI sending traffic or changing data without a person; prompt injection through evidence | Proposals apply only on approval (`ai:approve`, human-only); an approved plan becomes a scan awaiting approval; untrusted data fenced with a per-call nonce; hosted mode refused when air-gapped; hosted APK code review needs `RS_APK_REVIEW_HOSTED` | `api/app/ai/service.py`; `api/app/ai/agents/planner.py`; `api/app/ai/prompts.py`; `api/app/ai/providers/__init__.py` (`current_mode`); `api/app/routers/ai.py` | `test_ai.py::test_planner_approve_creates_awaiting_scan`, `::test_data_boundary_fences_with_nonce`, `::test_mode_selection_and_airgap_guard`, `::test_developer_can_propose_but_not_approve`, `::test_client_viewer_cannot_propose`, `::test_triage_reject_leaves_finding_untouched`; `test_ai_safety.py::test_a_proposal_can_only_be_decided_once` |
| SEC-31 | Report and export output encoding | Script injection in reports; formula injection in spreadsheets; reports fetching external content | HTML escaping; PDF rendered offline with JavaScript off and every non-`data:` request aborted; formulas defused; control characters dropped | `api/app/reporting/html.py`; `api/app/reporting/html_to_pdf.cjs`; `api/app/reporting/textsafe.py` (`defuse_formula`) | `test_report_html.py::test_text_from_findings_is_escaped`, `::test_the_document_loads_nothing_from_outside`; `test_report_integrity.py::test_csv_export_defuses_formulas`, `::test_xlsx_export_stores_strings_not_formulas`, `::test_exports_drop_control_characters_instead_of_failing`; `test_trackers.py::test_evidence_cannot_get_out_of_its_code_block` |
| SEC-32 | Encryption of stored secrets | Disclosure or tampering of credentials in the database | Fernet with a key derived from `RS_SECRET_KEY` by HKDF-SHA256; secrets never returned by the API | `api/app/crypto.py`; `api/app/target_auth.py`; `api/app/routers/targets.py`; `api/app/routers/notifications.py`; `api/app/routers/trackers.py`; `api/app/offline/online.py` | `test_auth_scan.py::test_secret_encryption_round_trip_and_rotation`, `::test_set_get_clear_auth_hides_secret`; `test_notifications.py::test_webhook_secret_is_encrypted_and_never_returned`; `test_trackers.py::test_connection_token_is_encrypted_and_never_returned` |
| SEC-33 | Vendor trust root; development key refused | Self-signed licenses; trust in a key whose private half is public | Built-in keys pin trust; configured keys only without built-in ones; the development key only in development and only when asked for; otherwise the API does not start | `api/app/offline/trust.py` (`trusted`, `problem`); `api/app/main.py` (`create_app`) | `test_trust.py::test_nothing_is_trusted_by_default`, `::test_the_development_key_must_be_asked_for_and_only_in_development`, `::test_built_in_keys_cannot_be_added_to_or_replaced`, `::test_with_no_trusted_key_the_install_is_community`; `test_startup_guards.py::test_the_app_does_not_start_on_a_bad_key_or_the_development_vendor_key` |
| SEC-34 | License verification and anti-rollback | Forged, altered, transferred, replayed or clock-revived licenses | Ed25519 over the payload bytes; 64 KiB cap; installation binding; clock high-water mark; an older license cannot replace a newer one | `api/app/offline/license.py` (`verify`); `api/app/offline/licensekey.py`; `api/app/offline/service.py` | `test_offline.py::test_signing_roundtrip_and_tamper`, `::test_license_states`, `::test_clock_set_back_does_not_revive_a_license`, `::test_install_refuses_older_license_than_the_active_one`, `::test_signed_license_with_bad_fields_is_rejected`, `::test_oversized_license_upload_is_refused`; `test_licensekey.py::test_a_round_trip_keeps_the_signed_bytes`; `test_activation.py::test_offline_activation_end_to_end` |
| SEC-35 | Signed bundle and package verification | Tampered, injected, downgraded or withdrawn content | Manifest signature checked before content is read; only listed files, with size and hash; no unsafe paths; downgrade, revocation, engine and entitlement checks | `api/app/offline/bundle.py` (`verify`, `check_manifest`); `api/app/offline/package.py`; `api/app/offline/packages.py` | `test_offline.py::test_bundle_bad_signature`, `::test_bundle_content_tamper_detected`, `::test_bundle_downgrade_rejected`, `::test_bundle_rejects_files_the_manifest_does_not_list`, `::test_bundle_signature_is_checked_before_content_is_read`; `test_definitions.py::test_a_bundle_signed_with_another_key_is_refused`, `::test_a_tampered_package_is_refused`, `::test_a_withdrawn_release_never_installed_here_does_not_install_from_an_older_file` |
| SEC-36 | Hash-chained, append-only audit log | Undetected change or deletion of the record; denial of actions | SHA-256 chain written under an advisory lock in the same transaction as the change; triggers block `UPDATE`, `DELETE`, `TRUNCATE`; verification endpoint | `api/app/audit.py`; `api/app/routers/audit.py`; `api/alembic/versions/0002_phase1_engagement_authorization_core.py` | `test_audit.py::test_actions_are_recorded_with_a_chain`, `::test_chain_verifies_clean`, `::test_tampering_breaks_the_chain`, `::test_audit_log_is_append_only_at_the_database`, `::test_hash_format_is_frozen`; `test_access_control.py::test_user_lifecycle_is_audited_without_secrets`, `::test_password_change_is_audited_without_the_password`. A full recomputation is not detectable (`OI-21`) |
| SEC-37 | Trusted client address for audit records | False addresses in the audit log | `X-Real-IP`, which nginx overwrites with the connecting address; `X-Forwarded-For` ignored; socket peer as fallback | `api/app/deps.py` (`client_ip`); `deploy/nginx.conf` | `test_access_control.py::test_audit_ip_comes_from_the_proxy_not_the_client` |
| SEC-38 | Browser security headers and same-origin proxy | Clickjacking, MIME sniffing, script injection, caching of sensitive responses | nginx: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, CSP on app pages, `server_tokens off`; API: `nosniff`, `Referrer-Policy`, `Cache-Control: no-store` | `deploy/nginx.conf`; `web/nginx.conf`; `api/app/main.py` (`csrf_and_headers`) | No automated test (`OI-23`) |
| SEC-39 | Network isolation of the database and MobSF | Direct access to the database; MobSF contacting the internet | `data` network internal (offline compose); `mobsf` network internal (root compose); no published API, database or MobSF port | `compose.yaml` (`networks`, service `mobsf`); `deploy/docker-compose.offline.yml` | No automated test of the isolation; CI job `compose` proves only that the worker reaches MobSF (`OI-24`) |
| SEC-40 | Unprivileged containers and verified engine downloads | Impact of a compromised process; tampered engine binaries | API image runs as user `riftscope` (uid 10001); the air-gapped image starts with no network; Nuclei and ZAP downloads checked against SHA-256 at build | `api/Dockerfile`; `deploy/Dockerfile.api` | CI job `airgapped-image` (checks uid 10001 and a start with `--network none`). Checksum verification has no test; jadx and apktool downloads are not checksum-verified and MobSF is pulled as `latest` (`OI-26`, `LIM-16`) |

#### 7.8.1 Controls by invariant

| Invariant (§2.3) | Controls |
|---|---|
| 1. Authorized targets only | `SEC-12`, `SEC-13`, `SEC-14`, `SEC-15` |
| 2. AI proposes, human approves, engine acts | `SEC-30`, `SEC-11`, `SEC-14` |
| 3. Non-destructive by default | `SEC-19`, `SEC-16`, `SEC-17`, `SEC-18` |
| 4. Scope enforced below the AI | `SEC-15`, `SEC-16`, `SEC-17`, `SEC-18`, `SEC-20`, `SEC-21`; a host firewall (RS-AM §10) adds network-layer enforcement |

**Sources:** the files named in the Code column; `api/tests/` (every cited test function verified by name); `.github/workflows/ci.yml` (jobs `compose`, `airgapped-image`); `README.md` (Non-negotiable invariants)

## 8. Non-functional design

### 8.1 Performance and capacity

#### 8.1.1 Targets

The RiftScope repository states no formal performance requirement. Two sources give criteria:

- The load-test report (`docs/load-test-2026-11-13.md`) describes its "works well" band as 95 % of requests answered in under 1.5 s.
- The definitions requirement document in the Update Server repository (`UpdateServer/docs/requirements/scan-definitions-and-updates.md`, NFR-03) sets initial targets for definition processing, "to confirm with Phase 1 measurements": full `cve-db` compressed ≤ 150 MB; daily `cve-db` delta ≤ 5 MB; validate and activate a full `cve-db` ≤ 2 minutes on reference hardware; CVE lookup per banner or component ≤ 5 ms at p95; activate any rule package ≤ 10 seconds.

#### 8.1.2 Measured results

The figures below are quoted from the load-test report. Sections 1–6 of the report were measured at RiftScope commit `1dfa8b2`; section 8 repeats the ramps after admission control and server-side paging were added. Neither is the documented build `814d332`; the measurements were not repeated for this document (`OI-35`).

| Measure | Target or criterion | Measured (report section) | Assessment |
|---|---|---|---|
| Interactive latency, real page mix, one API process | 95 % under 1.5 s | After the fixes: 200 users p95 186 ms; 300 users p95 715 ms; 400 users p95 1,831 ms; no errors up to 400 users (§8) | Met up to 300 concurrent users |
| Behaviour past capacity | An overloaded server refuses at once and recovers with the load (`app.admission`) | 800 users: 47 % answered `503`, health check answers at once; pool timeouts in the API log: none, against 144–506 per run before (§8) | Met |
| Same, before the fixes | Same | Works well up to ~20 users; from 80 users the API stalls: CPU drops to 4 %, requests wait 30 s and return 500, `/api/health` stops answering (§1, §3.1) | Superseded by `SEC-24` |
| Sign-in (Argon2) | None stated | 5 sign-ins/s per core, 0.17 s each; 16 at once take 3.1 s each and 1 GB (§3.3) | Unchanged after the fixes (§8) |
| Technical report, 400 findings | Within nginx's 300 s `proxy_read_timeout` | PDF 9 s, DOCX 7 s alone; 25–28 s each with three at once; ~3 GB of host memory for three (§3.3) | Within the timeout; DOCX is built inside the API process and slows other requests while it runs |
| `GET /api/audit/verify` | None stated | 0.45 s of CPU per 20,000 audit entries, on every Audit page load (§3.3) | Grows with the log; measured at `1dfa8b2` only. At `814d332` the Audit page asks once per visit and keeps the answer for 5 minutes |
| Built-in scan checks | None stated | 8 scans at once used 15 % of a core and 137 MB (§2) | No target; measured at `1dfa8b2` |
| NFR-03 definition targets | As in §8.1.1 | Not measured | Unverified |

Step table quoted from the report (§8, "RiftScope, real page mix, after"; one process; the API test suite was running on the same machine during this run, so the figures are on the low side). Columns: users, requests per second, error %, latency p50 and p95 (ms), API CPU (% of one core), API memory (MB).

| users | req/s | err % | p50 | p95 | API CPU | API MB |
|---|---|---|---|---|---|---|
| 20 | 7.0 | 0 | 10 | 61 | 9 | 186 |
| 50 | 17.3 | 0 | 11 | 71 | 19 | 213 |
| 100 | 35.8 | 0 | 12 | 75 | 35 | 260 |
| 150 | 51.2 | 0 | 17 | 99 | 52 | 315 |
| 200 | 69.2 | 0 | 25 | 186 | 67 | 318 |
| 300 | 95.1 | 0 | 256 | 715 | 98 | 366 |
| 400 | 97.9 | 0 | 1,400 | 1,831 | 99 | 388 |
| 800 | 157.5 | 47.0 | 4,071 | 5,081 | 99 | 408 |

#### 8.1.3 Test conditions

As stated in the report (§1, §5):

- A "concurrent user" is a signed-in person who opens a page every 5–15 s (10 s on average); 20 concurrent users is typically 60–100 people signed in during a working day.
- Stack: PostgreSQL 16 with default settings, one uvicorn process, nginx with the repository's own `nginx.conf`, started natively (no Docker daemon was available). API, database, nginx and the load generator were each pinned to their own CPU core of a 4-core, 16 GB machine (Intel Xeon 2.1 GHz cores).
- Data: 201 users in five roles, 10 organizations, 40 projects, 403 targets, 1,360 scans, 16,006 findings, 72,000 request-log rows, 138 reports, 20,000 audit entries, and an Enterprise license signed with the development key.
- Load: Locust 2.47, stepped ramps of 50–60 s per step; page views make the calls the React app makes on each page (read from `web/src`, not captured from a browser). Real scans ran only against a stub server on `127.0.0.1`.
- Limits: one run per scenario (expect ±10–15 %); no TLS proxy, Docker network or real network latency in the path; Python 3.13 (the report says the images use 3.12; at `814d332`, `api/Dockerfile` uses 3.12 and `deploy/Dockerfile.api` 3.13; OI-52). Not load-tested: Nuclei, ZAP, jadx and apktool, MobSF, realistic-size APK uploads, OIDC sign-in, outbound integrations, AI drafting.

#### 8.1.4 Capacity model

One API process serves requests on one CPU core. The report's sizing (§2) for up to ~20 users as shipped is `api` 2 vCPU and 4 GB, `db` 1 vCPU, 2 GB and 20 GB SSD, `web` 0.5 vCPU and 256 MB, `worker` 2 vCPU and 4 GB, and `mobsf` 2 vCPU and 4–8 GB (an estimate); on one host, 4 vCPU and 8 GB without MobSF, or 8 vCPU and 16 GB with MobSF, ZAP and APK decompiling. Section 8 states that after the fixes these sizes carry ten times the users or more, that beyond about 300 users the answer is more API processes, and that memory per process is 0.2–0.5 GB. More API processes are added behind `C-05 web` with `RS_BACKGROUND_JOBS=false` on all but one, so the notification sender and the hourly sweep run once (`deploy/README.md`, Capacity of the API process). Each process keeps its own database pool (up to 30 connections with the defaults), so PostgreSQL's `max_connections` must cover every API process and every worker.

**Sources:** `docs/load-test-2026-11-13.md` (§1, §2, §3, §5, §8), `tools/loadtest/README.md`, `deploy/README.md` (Capacity of the API process), `api/app/admission.py`, `api/app/config.py`, `api/Dockerfile`, `deploy/Dockerfile.api`, `web/src/features/audit/AuditPage.tsx`, `UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§9, NFR-03)

### 8.2 Concurrency and limits

Settings below are environment variables (full reference: RS-AM §5.2) unless marked *scan configuration*, which is stored in the database and edited under **System → Scan configuration**.

| Limit | Setting (default, range) | Enforced by | When exceeded |
|---|---|---|---|
| Requests inside one API process | `RS_MAX_CONCURRENT_REQUESTS` (16, 1–32) | `app.admission` | The request waits its turn |
| Wait for a turn | `RS_REQUEST_QUEUE_SECONDS` (10, 0.05–120) | `app.admission` | `503` with `Retry-After: 2` |
| Waiting requests | 20 per admitted slot (320 by default), fixed | `app.admission` (`WAITING_PER_SLOT`) | `503` at once |
| Request threads | 40 (Starlette's default pool), fixed | `app.admission` (`THREAD_POOL_SIZE`) | The admission limit stays below it |
| Database connections per process | `RS_DB_POOL_SIZE` (10, 1–500) + `RS_DB_MAX_OVERFLOW` (20, 0–500), `pool_pre_ping` on | `app.db.get_engine` | The API refuses to start when `RS_MAX_CONCURRENT_REQUESTS` is not smaller than their sum |
| Scans running at once | *Scan configuration* `max_concurrent_scans` (2, 1–20) and the license's `concurrent_scans` ceiling; one scan per target | `app.scanning.dispatch` | The scan stays `queued` |
| Request rate per target | *Scan configuration* `rate_passive` / `rate_active` / `rate_thorough` (2 / 4 / 8 requests/s, at most 50); target's `max_rate_per_second`; Nuclei `nuclei_rate_limit` (20) | `app.scanning.ratelimit`, `app.scanning.target_rate` | The sender waits |
| Requests per scan | *Scan configuration* `max_requests_per_scan` (5,000, 0–1,000,000) | `app.scanning.transport` | Further requests are refused and logged |
| Engine run time | *Scan configuration* `nuclei_timeout_seconds` (3,600), `zap_timeout_seconds` (900); `RS_ZAP_MEMORY_MB` (1024) | `app.scanning.nuclei`, `app.scanning.zap` | The engine is stopped; partial results are kept |
| APK analysis in the request | 2 per API process; `RS_APK_ANALYSIS_SECONDS` (120, 5–280); `RS_APK_MAX_MB` (200, 1–500) | `app.routers.apk`, `app.apk.container` | `429` for a third; checks past the deadline are incomplete |
| APK deep analysis | One job at a time per executor; `RS_MOBSF_TIMEOUT_SECONDS` (1800), `RS_APK_DECOMPILE_SECONDS` (900), `RS_APK_DECOMPILE_MEMORY_MB` (2048), `RS_APK_DECOMPILE_DISK_MB` (4096) | `app.apk.pipeline`, `app.apk.decompile`, `app.apk.mobsf` | The stage fails with the reason; other stages still run |
| Staged uploads | 3 unfinished per user; 1 hour idle; 8 MB per piece | `app.staging` | The oldest is dropped; idle uploads are removed |
| API tokens | 25 active per user | `app.routers.api_tokens` | Creation refused |
| AI calls | `RS_AI_TIMEOUT_S` (60), `RS_AI_TOTAL_TIMEOUT_S` (240), evidence truncated to `RS_AI_MAX_EVIDENCE_CHARS` (6000) | `app.ai.service`, providers | The proposal fails with the reason; if some batches were already answered, it keeps them and says so |
| Notifications | `RS_NOTIFY_TIMEOUT_SECONDS` (10); 5 attempts | `app.notify` | Retried, then given up |
| Proxy wait for the API | nginx `proxy_read_timeout 300s` | `C-05 web` | `504` from nginx |

Executor timing settings: `RS_SCAN_POLL_SECONDS` (2, 0.2–60), `RS_SCHEDULE_TICK_SECONDS` (30, 1–3,600), `RS_SCAN_SIGNAL_GRACE_SECONDS` (60, 0–3,600; never fewer than five polls), `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS` (180, 30–86,400), `RS_SCAN_SHUTDOWN_GRACE_SECONDS` (20, 0–600), `RS_SCAN_APPROVAL_MAX_AGE_HOURS` (24, 0–8,760) and `RS_SCHEDULE_MISFIRE_GRACE_HOURS` (6, 0–168). The executor refuses to start when the effective signal grace is not shorter than the executor timeout, or is 0 with an external worker (`Settings.scan_executor_problem`).

Work that is not held to an API slot runs in background threads: scans and APK jobs on the executor, retests in a thread of the API process that received the request, the notification sender and the sweeps where `RS_BACKGROUND_JOBS=true`.

**Sources:** `api/app/config.py` (`Settings`, `capacity_problem`, `scan_executor_problem`), `api/app/admission.py`, `api/app/db.py`, `api/app/scanning/settings.py` (`ScanSettings`), `api/app/scanning/target_settings.py`, `api/app/scanning/dispatch.py`, `api/app/routers/apk.py`, `api/app/apk/container.py`, `api/app/apk/pipeline.py` (`MAX_PARALLEL`), `api/app/staging.py`, `api/app/api_tokens.py`, `api/app/ai/service.py`, `api/app/notify.py`, `api/app/routers/findings.py`, `deploy/nginx.conf`, `deploy/README.md` (Running scans in a separate worker)

### 8.3 Reliability and recovery

#### 8.3.1 Executor modes

With `RS_SCAN_WORKER=embedded` the API runs scans in its own threads, and restarting it ends them: at the next start they are marked failed (interrupted), and queued scans are kept and start afterwards (`LIM-25`). With `RS_SCAN_WORKER=external` the API only queues approved scans and `python -m app.worker` claims and runs them, so an API restart does not end a scan (`DEC-03`). The two processes share only the database.

#### 8.3.2 Worker restarts and shutdown

- `SIGTERM` or `SIGINT` drains the worker: it starts nothing more, asks running scans to end at their next request, and waits up to `RS_SCAN_SHUTDOWN_GRACE_SECONDS` for each to store what it found; the root compose file gives it `stop_grace_period: 30s`.
- If the worker's loop ends on an error, it drains and exits with status 1; the root compose file restarts it (`restart: unless-stopped`).
- At start a worker closes out only the scans that its own `RS_SCAN_WORKER_ID` left running, and refuses to start while another live worker reports under the same id.
- A worker that starts before the API has applied migrations stops on the old schema and is started again by its restart policy (comment in `compose.yaml`).

#### 8.3.3 Scan recovery

- Every executor writes a heartbeat to `scan_executors` on each poll. A running scan whose executor has been silent for `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS` is closed out as failed (interrupted) by any other executor, or by the API's housekeeping thread, which runs every minute in the process where `RS_BACKGROUND_JOBS=true`. An executor is declared lost only on a second look, so a reader coming back from a database outage does not act on stale data.
- An executor that cannot read the database for `RS_SCAN_SIGNAL_GRACE_SECONDS` ends its own scans (dead-man's switch, `SEC-21`).
- Findings are stored when a run ends; an executor killed outright loses the findings of its running scans, while the request log and the stages recorded up to its last report remain (`LIM-05`).
- An approved scan that waited longer than `RS_SCAN_APPROVAL_MAX_AGE_HOURS` is blocked; a scheduled run found later than `RS_SCHEDULE_MISFIRE_GRACE_HOURS` is recorded as missed, and the schedule moves to its next time.
- An APK deep-analysis job that was running when its executor stopped is started once more if its file is still there (`MAX_ATTEMPTS` = 2); a job that takes its executor down a second time is closed out as failed. APK files are deleted when the job finishes, fails or is given up.
- In embedded mode the API removes working directories that engine runs of a killed process left behind (`app.workdirs.sweep_stale`).

#### 8.3.4 Kill switch

The kill switch's source of truth is the `system_state` row. The process that engages it sets its in-process flag in the same request; executors read the row on every poll (`RS_SCAN_POLL_SECONDS`), halt running scans and end queued ones as `killed`. A worker follows the row both ways, halt and resume. The API process sets its flag from a poll but clears it only in the request that resumes, so a poll cannot un-halt it in the instant after someone engaged the switch (`killswitch.mirror_from_db`). A worker that cannot read the database stops its scans after the signal grace (`SEC-20`, `SEC-21`).

#### 8.3.5 Retries

| What | Retry behaviour | Code |
|---|---|---|
| Notification deliveries | 5 attempts; pauses of 30, 120, 600 and 1,800 s before attempts 2–5; a refusal by the SSRF guard or a redirect is permanent | `app.notify` (`MAX_ATTEMPTS`, `BACKOFF_SECONDS`) |
| Issue-tracker close comments | Bounded attempts, best effort | `app.trackers.service` |
| Automatic definition checks | After a failure: 5 minutes, doubling up to a day, ±20 % jitter, never sooner than the server's `Retry-After`; after a success: the interval ±10 % | `app.offline.agent` |
| Kept scan connections | A request that finds its kept connection closed is sent once more on a new one | `app.scanning.transport` (`KeptConnections`) |
| Web app reads | A failed query is retried once, except on a 4xx answer | `web/src/main.tsx` (`QueryClient`) |
| APK deep analysis after a crash | One more attempt | `app.apk.pipeline` |

#### 8.3.6 Idempotency and exclusivity

- The scan queue, due schedules, APK jobs, notification deliveries and the due automatic definitions check are claimed with `SELECT … FOR UPDATE SKIP LOCKED`; the scan queue also takes one advisory lock so two executors cannot both take the last slot. One scan runs per target at a time.
- Approval decisions on one plan are taken one after the other; an AI proposal can be decided only once, and concurrent approvals wait for a lock.
- Audit writes are serialised by an advisory lock (§7.6.3).
- A definitions check, manual or automatic, holds a PostgreSQL session-level advisory lock on a connection of its own.
- Staged uploads accept a piece only at the current offset, so a resent piece cannot be applied twice.
- Seeding the administrator is idempotent; importing the same or an older v1 bundle version is refused as a downgrade, and a v2 package older than one installed before is refused; an older license cannot replace a newer one.

#### 8.3.7 Database and migrations

Schema changes are Alembic migrations (`api/alembic/versions/`, 40 at commit `814d332`), applied by the API container's start command (`alembic upgrade head`). CI applies all migrations and then downgrades to base on every run (§8.5). Backup and restore are operator procedures (RS-AM §9.4, §9.5).

**Sources:** `deploy/README.md` (Running scans in a separate worker, APK deep analysis), `compose.yaml` (service `worker`), `api/app/worker.py`, `api/app/main.py` (`_startup_sync`, `_shutdown`), `api/app/scanning/dispatch.py`, `api/app/scanning/monitor.py`, `api/app/scanning/killswitch.py`, `api/app/scanning/runner.py` (`recover_interrupted`), `api/app/scanning/schedules.py`, `api/app/sweeps.py`, `api/app/apk/pipeline.py`, `api/app/workdirs.py`, `api/app/notify.py`, `api/app/trackers/service.py`, `api/app/offline/agent.py`, `api/app/scanning/transport.py`, `api/app/staging.py`, `web/src/main.tsx`, `api/Dockerfile`, `.github/workflows/ci.yml`

### 8.4 Observability

| Signal | What it shows | Access |
|---|---|---|
| Application log | Plain-text lines (`%(asctime)s %(levelname)s %(name)s %(message)s`) on standard error at `INFO` and above, from loggers under `riftscope` (for example `riftscope.dispatch`, `riftscope.monitor`, `riftscope.notify`, `riftscope.updates`, `riftscope.worker`). The scan lifecycle is logged at `INFO` | Container logs. The API adds its handler only when the server has configured none |
| `GET /api/health` | `{"status": "ok"}` after a `SELECT 1` on the database; bypasses admission control, so it answers while the API is saturated | No sign-in. `deploy/docker-compose.coolify.yml` uses it as the API healthcheck; the root compose file has a healthcheck for `db` only |
| `GET /api/system/scan-monitor` | Executors and when each last reported, the queue, every running scan with its stage and last activity, the last day's outcomes, and alerts. With `?strict=true` the status is `503` while a `danger` alert stands (no executor for waiting scans, or a silent executor holding scans) | `scans:run`; usable with an API token by a monitoring system |
| `GET /api/system/scan-state` | Kill-switch state, who changed it and why | `targets:read` |
| Scan records | Per scan: the stages with timing and outcome, live progress (`scan_live_progress`), and the request log (`scan_requests`), including refused requests and their reasons | Scans pages and API (`targets:read` and scan permissions) |
| Audit log | Every security-relevant action (§7.6) and chain verification | `audit:read` |
| Notification delivery log | Attempts, status and last error per delivery (`notification_deliveries`) | Administrators |
| Definitions update state | Time, trigger, outcome and error of the last check; per package the last check, success and refusal (`definition_update_state`, `definition_package_status`) | **System → Licensing & Offline** |

RiftScope exposes no metrics endpoint and writes no structured (JSON) logs (`LIM-17`). Logs are kept by the container runtime; retention and forwarding are operator tasks (RS-AM §9.2).

**Sources:** `api/app/main.py` (`_startup_logging`), `api/app/worker.py` (`main`), `api/app/routers/health.py`, `api/app/admission.py` (`EXEMPT_PATHS`), `api/app/routers/system.py` (`scan_monitor`, `scan_state`), `api/app/scanning/monitor.py` (`snapshot`), `api/app/models.py` (`ScanExecutor`, `ScanLiveProgress`, `ScanRequest`, `DefinitionUpdateState`, `DefinitionPackageStatus`), `api/app/notify.py`, `api/app/offline/agent.py`, `compose.yaml`, `deploy/docker-compose.coolify.yml`

### 8.5 Quality assurance and CI

#### 8.5.1 CI pipeline

`.github/workflows/ci.yml` runs on every push to `main`, on every pull request, and by hand (`workflow_dispatch`). It has four jobs:

| Job | Steps, in order |
|---|---|
| `api` — API (lint, types, tests) | Service `postgres:16-alpine`. `uv sync`; **Ruff (lint)** `uv run ruff check .`; **Ruff (format)** `uv run ruff format --check .`; **Mypy** `uv run mypy app`; **Migrations round-trip** `uv run alembic upgrade head` then `uv run alembic downgrade base`; **PDF toolchain** (Playwright 1.49.1 and Chromium, so report tests render real PDFs); **Pytest** `uv run pytest -q` |
| `web` — Web (lint, types, tests, build) | pnpm 10, Node.js 22, `pnpm install --frozen-lockfile`; **ESLint** `pnpm lint`; **Typecheck** `pnpm exec tsc -b`; **Unit tests** `pnpm test` (Vitest); **Build** `pnpm build` |
| `compose` — Docker Compose smoke test | Builds and starts the root stack with generated secrets; waits up to 120 s for `/api/health` through nginx; signs in as the seeded administrator and polls `/api/system/apk-engines` until MobSF is reachable and jadx and apktool are present; checks that the `worker` service runs and logged its start; decompiles a real APK built by `.github/smoke-apk` inside the worker; runs a real ZAP passive scan through a scope proxy that allows nothing else (`.github/smoke-zap`); runs the real Nuclei through RiftScope's adapter and the scope proxy (`.github/smoke-nuclei`); tears the stack down |
| `airgapped-image` — Air-gapped API image starts without a network | Builds `deploy/Dockerfile.api` and runs it with `--network none`, checking that it runs as uid 10001, that `alembic` and `uvicorn` run, and that `create_app()` loads |

#### 8.5.2 Static checks

- **Ruff** (`api/pyproject.toml`): line length 100, target Python 3.12, rule sets `E`, `F`, `I`, `B`, `UP`, `S` and `SIM` (`S` is the flake8-bandit security rule set), `B008` ignored; tests may use `assert` and literal test secrets (`S101`, `S105`, `S106`).
- **Mypy**: Python 3.12, the pydantic plugin, `strict_optional`, `warn_unused_ignores`, `ignore_missing_imports`.
- **TypeScript**: `strict: true` in `web/tsconfig.app.json` and `web/tsconfig.node.json`; ESLint per `web/eslint.config.js`.

#### 8.5.3 Test inventory

At commit `814d332`, `api/tests/` holds 91 Python files: 85 test modules with 1,728 test functions, plus helpers (`conftest.py`, `apk_builder.py`, `defpack.py`, `pieces.py`, `tls_util.py`, `__init__.py`). Tests run against a real PostgreSQL database (a service container in CI). Targets are local stub servers, and integrations are replaced by fakes (`app/trackers/base.py`: no test talks to a real tracker). `tests/test_entitlements.py` fails when a route that changes state has no license decision. The web app has 49 Vitest test files under `web/src`.

#### 8.5.4 What CI does not cover

CI never contacts a real identity provider, AI provider, issue tracker, chat webhook or SMTP relay, and never runs two workers at once (`LIM-22`). It runs no dependency vulnerability scan and no container image scan; the README's own summary of CI lists fewer steps than `ci.yml` runs (`OI-36`).

**Sources:** `.github/workflows/ci.yml`, `.github/smoke-apk/`, `.github/smoke-zap/`, `.github/smoke-nuclei/`, `api/pyproject.toml`, `web/package.json`, `web/tsconfig.app.json`, `web/eslint.config.js`, `api/tests/`, `README.md` (Checks), `docs/REVIEW.md` (§3)

## 9. Design decisions

Each decision records what the sources say. Where the sources record no alternative, the entry says so rather than inventing one.

### 9.1 DEC-01 Signed license file verified offline, no license server

**Context.** RiftScope runs on-premises and fully disconnected; entitlement must work with no network. The licensing review compared meters and required each to work air-gapped: per-scan metering needs usage reporting, and a database restore resets a counter.

**Decision.** A license is a JSON document whose payload is signed with the vendor's Ed25519 key. It is installed as a `.riftlicense` file or pasted as an `RSK1-…` key and verified fully offline (`SEC-34`). A license can require activation: the installation's request goes to the vendor, and the vendor's activation key binds the license to that installation, with no network on either side. Without a license in force the installation runs as Community.

**Alternatives considered.** A license server is ruled out in so many words ("never a license server", `deploy/README.md`). Per-scan metering was rejected because it does not work air-gapped. Online activation exists as an optional path that an administrator starts by pressing **Activate online**.

**Consequences.** No dependency on the vendor's availability. Rolling the clock back is countered by the clock high-water mark, which in turn has no reset in the UI (`LIM-11`). Trust depends on the image carrying the vendor key (`DEC-09`, `LIM-23`).

**Sources:** `deploy/README.md` (introduction, §5), `docs/licensing.md` (§1, §4, §8), `docs/review-2026-11-12.md` (§5, "The model and why"), `README.md` (Licensing), `api/app/offline/license.py`, `api/app/offline/licensekey.py`, `api/app/offline/service.py`

### 9.2 DEC-02 Scope enforced below the AI and the engines

**Context.** Scanning a system without authorization is illegal, and invariant 4 (§2.3) requires that the engine cannot reach anything the scope does not allow. Nuclei and ZAP are other people's programs with behaviour RiftScope does not control.

**Decision.** One pure, deterministic egress policy (`app.scanning.policy`) decides every connection: host, port, authorization window and every resolved address. The built-in checks send only through the scoped transport, and the external engines only through a per-scan forward proxy, both of which consult the policy and connect only to vetted addresses (`SEC-15` to `SEC-18`). The AI has no network path to targets at all (`DEC-05`).

**Alternatives considered.** The sources record two complements, not replacements: confining the executor at the network layer so that only the proxy can reach the network (recommended to operators, not shipped), and terminating TLS in the scope proxy with a per-run CA so that methods, paths and budgets are also enforced inside HTTPS tunnels (proposed by the scanner review, not built).

**Consequences.** Scope holds whatever a planner, an engine or the AI proposes, and the policy can be tested exhaustively. Inside an HTTPS tunnel the proxy sees only host and port (`LIM-02`), which is why the Nuclei template screen exists. A host firewall remains the operator's responsibility (`LIM-03`).

**Sources:** `README.md` (Non-negotiable invariants), `deploy/README.md` (Network posture), `api/app/scanning/policy.py`, `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/nuclei_screen.py`, `docs/review-2026-11-12.md` (§3.1, §5 "Still open"), `docs/scanner-review-2026-11-13.md` (§0, §5.5)

### 9.3 DEC-03 Scans in a separate worker process, coordinated through the database

**Context.** When the API runs scans in its own threads, restarting the API ends every running scan.

**Decision.** Both modes are supported. `RS_SCAN_WORKER=embedded` (the default, used by the offline and Coolify compose files) runs scans in the API. `RS_SCAN_WORKER=external` (the root `compose.yaml`) makes the API queue approved scans only; `python -m app.worker`, built from the same image, claims them with `SELECT … FOR UPDATE SKIP LOCKED`. Stop requests and the kill switch travel through the database, and every executor writes a heartbeat so that a lost executor's scans are closed out.

**Alternatives considered.** Embedded execution is the other option and remains the default. The sources do not record a message broker being considered; `app.scanning.dispatch` states that everything the executor needs is in the database, so the processes never share memory.

**Consequences.** An API restart no longer ends scans. The kill switch reaches a worker's scans within one poll interval rather than at the next request (`LIM-04`). The worker needs the same `RS_SECRET_KEY`, the shared content volume and the same network reach to targets. Retests and test logins still run in the API (`LIM-07`), and a lost executor's scans are closed out, not taken over (`LIM-27`).

**Sources:** `deploy/README.md` (Running scans in a separate worker), `compose.yaml` (service `worker`), `api/app/worker.py`, `api/app/scanning/dispatch.py`, `api/app/scanning/monitor.py`, `api/app/config.py` (`scan_worker`)

### 9.4 DEC-04 MobSF isolated on an internal network

**Context.** MobSF is a separate program. It is not behind the scope proxy and, when it can, contacts hosts an app names (reputation and geolocation lookups, App Link `assetlinks.json` checks, the Play Store).

**Decision.** MobSF runs as `C-04 mobsf` on the `mobsf` network, which is `internal: true`; only `C-02 api` and `C-03 worker` attach to it, with the key from `RS_MOBSF_API_KEY`. Domain lookups are switched off (`MOBSF_DOMAIN_MALWARE_SCAN=0`), and RiftScope deletes each scan from MobSF after reading its report. The stage is optional: with `RS_MOBSF_URL` blank it is off and nothing is sent.

**Alternatives considered.** None recorded beyond leaving the stage off, or keeping scans in MobSF for its own UI (`RS_MOBSF_KEEP_SCANS=true`).

**Consequences.** MobSF can be reached but cannot reach out. A platform that attaches its own network to every service breaks the isolation; the Coolify file carries MobSF only as a commented block. The isolation has no automated test (`OI-24`) and the image is not pinned (`LIM-16`).

**Sources:** `compose.yaml` (service `mobsf`, `networks`), `deploy/docker-compose.coolify.yml`, `deploy/README.md` (APK deep analysis), `api/app/apk/mobsf.py`, `api/app/config.py`

### 9.5 DEC-05 AI proposes, a person approves, the deterministic engine acts

**Context.** Invariant 2 (§2.3). A hosted model is an external service, and target content can carry prompt injection.

**Decision.** The AI layer only produces stored proposals. Applying one needs `ai:approve` and a signed-in person (`SEC-11`, `SEC-30`). An approved scan plan becomes a scan that still awaits human approval before it runs. Input to every provider is redacted and scrubbed of stored credentials (`SEC-29`), and untrusted data is fenced with a per-call nonce. Modes are `heuristic` (the default built-in deterministic proposer), `self_hosted`, `anthropic` (refused when `RS_AIR_GAPPED=true`) and `disabled`.

**Alternatives considered.** The configuration records the choice of default: the built-in proposer needs no external model and makes no network call, "a safe air-gapped default"; model-backed modes are options.

**Consequences.** The AI cannot send traffic or change data without a person, and safety does not depend on the model following its prompt. A hosted model reviews decompiled APK code only with `RS_APK_REVIEW_HOSTED=true`. The quality of proposals depends on the configured mode.

**Sources:** `README.md` (Non-negotiable invariants), `api/app/config.py` (AI layer), `api/app/ai/service.py`, `api/app/ai/agents/planner.py`, `api/app/ai/prompts.py`, `api/app/ai/redaction.py`, `api/app/ai/providers/__init__.py`, `api/app/routers/ai.py`

### 9.6 DEC-06 Non-destructive by default, with a two-key destructive authorization

**Context.** Invariant 3 (§2.3). Data-modifying and brute-force techniques need explicit, separate, written authorization for each project.

**Decision.** The scan transport and the egress proxy permit only `GET`, `HEAD` and `OPTIONS` unless the project carries the destructive grant and the scan opted in (`SEC-19`). The grant needs a manager, a person and a complete signed RoE, and is enforced by a database constraint. The destructive check functions ship as empty stubs; a deployment fills in exactly what its RoE permits, and until then a plan says the class is "not implemented in this build — nothing was sent".

**Alternatives considered.** Shipping ready-to-run exploit payloads was rejected: "each project authorizes a specific, written set of techniques" (`app.scanning.destructive`).

**Consequences.** A destructive scan of this build sends no destructive traffic (`LIM-01`). Target logins may use a state-changing method on any scan, because a login is authorized; they still pass every scope check. Nuclei templates with unsafe methods are held back unless both keys are present.

**Sources:** `README.md` (Non-negotiable invariants), `api/app/scanning/destructive.py`, `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/nuclei_screen.py`, `api/app/routers/projects.py` (`authorize_destructive`), `api/app/models.py`, `api/app/scanning/dispatch.py`

### 9.7 DEC-07 Offline-first definitions; online updates only by an administrator's choice

**Context.** Installations may be air-gapped, and detection content changes more often than code. The definitions requirement document adopts an "antivirus model" (engine and definitions released separately; definitions are data, never code) and cites a faulty content update that crashed millions of machines as the reason a bad release must be caught and withdrawable.

**Decision.** Definitions arrive as signed bundles that an administrator imports (`SEC-35`). An installation that can reach the Update Server checks when an administrator presses **Check for updates**, and on a schedule (every 6 hours by default) only after an administrator switches automatic updates on. Air-gapped or unconfigured installations are off whatever was chosen. Definitions select among things the engine already does; a refused package changes nothing; an ended update subscription freezes definitions rather than removing them.

**Alternatives considered.** The requirement document's decision D2 recommends `manual` until an administrator turns on `automatic`, and `off` for air-gapped installations; the code follows it. Automatic updates by default were not chosen.

**Consequences.** RiftScope never contacts the vendor unless an administrator asked for it. Content freshness depends on operators. Administrator rollback and pinning, definition provenance on scans and separate key roles are not built (`LIM-28`, `LIM-29`, `LIM-32`).

**Sources:** `deploy/README.md` (introduction, §6), `api/app/offline/agent.py`, `api/app/offline/packages.py`, `api/app/offline/defs.py`, `api/app/offline/bundle.py`, `UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§2, §12, §13)

### 9.8 DEC-08 Server-side RBAC with a read-only frontend mirror

**Context.** Permission decisions must hold for API clients and pipelines, not only for the web app.

**Decision.** The role-to-permission matrix lives in one module (`app.rbac`) and is enforced on the server, mostly by the `require` dependency on each route (§7.3.2). The web app receives the user's permission list from `/api/auth/me` and uses it only to hide what the user cannot do. Organization scoping (`SEC-09`) and human-only routes (`SEC-11`) add to it.

**Alternatives considered.** None recorded. `app.rbac` states the intent: keep the matrix in one place so it can be reviewed there and mirrored, read-only, by the frontend.

**Consequences.** One review point, and the UI can never grant anything. Roles are not configurable: changing what a role may do is a code change, and RS-AM §6 must follow `rbac.py`.

**Sources:** `api/app/rbac.py`, `api/app/deps.py`, `api/app/serializers.py` (`me_out`), `web/src/routes/ProtectedRoute.tsx`, `web/src/lib/nav.ts`, `README.md` (Authentication & authorization)

### 9.9 DEC-09 Vendor trust root pinned by the build, not by configuration

**Context.** The 12 November review (finding L2) showed that the trust root was the environment variable `RS_VENDOR_PUBLIC_KEY`, that the root compose file defaulted to development, which trusted the development key, and that the development key's private half is in the repository, so a license signed with it verified as unlimited.

**Decision.** Public keys under `api/vendor-keys/` travel with the image and, when present, are the only trust roots. `RS_VENDOR_PUBLIC_KEY` is used only when none is built in. The development key needs `RS_TRUST_DEV_VENDOR_KEY=true` in a development environment, and production refuses to start with it (`SEC-33`).

**Alternatives considered.** The previous design (configuration as the trust root, checked only for "not the development key") was replaced.

**Consequences.** An installation cannot be pointed at a key of its own. Release images must carry the vendor key (`LIM-23`). Keys rotate by shipping a second key beside the first. A build from source can always be edited; signed updates and image distribution are the controls with teeth (review §5).

**Sources:** `api/app/offline/trust.py`, `deploy/README.md` (Which key is trusted, §8), `docs/review-2026-11-12.md` (§5, L2 and "Still open")

### 9.10 DEC-10 Stateless signed sessions revoked by a per-user version

**Context.** Sessions must end on sign-out and whenever a user's access changes.

**Decision.** A session is a signed JWT in an `HttpOnly` cookie, carrying the user's `session_version`; there is no session table. Incrementing the version revokes all of the user's sessions (`SEC-03`, `SEC-04`).

**Alternatives considered.** None recorded. The sign-out handler records the trade-off: with no per-session record, revoking one session means revoking all of the user's sessions.

**Consequences.** Signing out ends the user's sessions on every device. Each request reads the user row, which also applies role and active-state changes at once. Rotating `RS_SECRET_KEY` ends every session.

**Sources:** `api/app/security.py`, `api/app/sessions.py`, `api/app/deps.py` (`get_current_user`), `api/app/routers/auth.py` (`logout`)

### 9.11 DEC-11 Admission control instead of unbounded concurrency

**Context.** The load test showed the API stalling instead of slowing down: each request held one of 15 database connections while waiting for one of 40 threads, and from 64 simultaneous cheap requests nothing moved until 30-second timeouts fired, the health check included.

**Decision.** An ASGI middleware admits a limited number of requests (below both the thread pool and the connection pool), queues the rest on the event loop, answers `503` with `Retry-After` after `RS_REQUEST_QUEUE_SECONDS`, exempts `/api/health`, and the API refuses to start with a limit that does not fit the pool (`SEC-24`). The big lists were paged on the server at the same time.

**Alternatives considered.** Recorded in the load-test report: a larger pool of 50 connections only moved the stall; `uvicorn --limit-concurrency 12` removed it by refusing the excess at once (tested on the Update Server only). The report names not holding a database connection across thread hand-offs as the lasting fix.

**Consequences.** Overload produces `503` answers and a responsive health check instead of a stall (§8.1). Throughput per process is still one CPU core (`LIM-18`).

**Sources:** `api/app/admission.py`, `api/app/config.py` (`capacity_problem`), `docs/load-test-2026-11-13.md` (§1, §3.1, §4, §8), `deploy/README.md` (Capacity of the API process)

### 9.12 DEC-12 Hash-chained, append-only audit log in the application database

**Context.** Authorization decisions, approvals and grants must be accountable, and the record must resist quiet alteration.

**Decision.** Audit entries are written in the same PostgreSQL transaction as the change they record, chained with SHA-256 under an advisory lock, protected by append-only triggers, and verifiable through `/api/audit/verify` (`SEC-36`).

**Alternatives considered.** None recorded. For signing with the vendor key, `deploy/README.md` §8 recommends a separate audit trail in the vendor's KMS or HSM.

**Consequences.** An entry exists exactly when its change committed. Verification time grows with the log (§8.1). The chain has no key and no external anchor (`LIM-15`, `OI-21`), and there is no retention or pruning path.

**Sources:** `api/app/audit.py`, `api/app/routers/audit.py`, `api/alembic/versions/0002_phase1_engagement_authorization_core.py`, `deploy/README.md` (§8), `docs/load-test-2026-11-13.md` (§3.3)

### 9.13 DEC-13 License state never gates safety controls or sign-in

**Context.** A lapsed or missing license must not make an assessment unsafe or lock people out. Before the 12 November review, having no license meant having no limits at all (finding L1).

**Decision.** The authorization gate, ownership verification, the RoE, scope enforcement, the kill switch, Stop, revoking verification and the audit log work the same in every edition and license state; signing in is never gated; limits stop new work, never what exists; no environment variable turns enforcement off; with no license in force the installation runs as Community. Gated work is checked when it is requested and again when deferred work starts (approval, dispatch, schedules, retests).

**Alternatives considered.** The earlier behaviour (no license, no limits) was replaced by the Community edition.

**Consequences.** Safety and licensing are independent, and `tests/test_entitlements.py` fails when a state-changing route has no license decision.

**Sources:** `docs/licensing.md` (§1 Principles), `README.md` (Licensing), `api/app/entitlements.py`, `api/app/scanning/dispatch.py` (`_start_refusal`), `docs/review-2026-11-12.md` (§5, L1)

## 10. Known limitations and planned work

Every entry was checked against the code at commit `814d332`. Where a review document lists a limitation that the code has since removed, the entry is left out and the stale statement is logged in Appendix C. LIM-19 was resolved later, by `4a246de` and `8dd5ece`; it stays in the table, marked resolved, so that references to it still resolve. Items in §10.2 are not available in this version and must not appear in procedures.

### 10.1 Limitations of the documented build

| LIM-NN | Limitation or planned item | Impact | Status | Sources |
|---|---|---|---|---|
| LIM-01 | The four destructive check classes (active SQL injection, brute force, command injection, file-upload abuse) are stubs | A destructive scan sends no destructive traffic and produces no findings for those classes; the plan and timeline say so | As built, by design (`DEC-06`) | `api/app/scanning/destructive.py`, `api/tests/test_destructive.py` |
| LIM-02 | Inside an HTTPS `CONNECT` tunnel the egress proxy enforces host, port, window and address only, not methods, excluded paths or the request budget | A target's excluded paths do not bind Nuclei or ZAP over HTTPS; unsafe-method Nuclei templates are held back by the template screen instead | As built | `api/app/scanning/egress_proxy.py`, `api/app/scanning/nuclei_screen.py`, `docs/REVIEW.md` (§3) |
| LIM-03 | No network-layer confinement of the scan executor is shipped | If an engine opened a connection outside the proxy, only a host firewall would stop it; the operator must provide one | As built; recommended to operators | `deploy/README.md` (Network posture), `docs/review-2026-11-12.md` (§5 "Still open") |
| LIM-04 | The kill switch and Stop reach scans run by an external worker within one poll interval, not at the next request | Up to `RS_SCAN_POLL_SECONDS` (default 2 s) of further traffic after a halt | As built | `api/app/scanning/killswitch.py`, `deploy/README.md` (Running scans in a separate worker) |
| LIM-05 | Findings are stored when a run ends, not per stage | An executor killed outright loses the findings of its running scans; the request log and recorded stages remain | As built | `deploy/README.md`, `docs/scanner-review-2026-11-13.md` (§0) |
| LIM-06 | The per-target rate limit is per process | The API (retests, test logins) and each worker pace a target separately; Nuclei and ZAP pace themselves | As built | `api/app/scanning/target_rate.py` |
| LIM-07 | Retests, test logins and ownership checks run in the API process, also when an external worker runs scans | The API container also sends traffic to targets and needs the same firewall allowances; a retest in progress ends when the API restarts | As built (`OI-28`) | `api/app/routers/findings.py` (retest thread), `api/app/scanning/retest.py`, `api/app/routers/targets.py` |
| LIM-08 | Schedules are in UTC only | Operators convert local times by hand | As built | `api/app/scanning/schedules.py`, `docs/REVIEW.md` (§3) |
| LIM-09 | The crawl reads links from HTML, `robots.txt` and sitemaps and executes no JavaScript | Pages reachable only through script are not crawled | As built | `api/app/scanning/crawl.py` |
| LIM-10 | Risk acceptances and false-positive rules expire in the hourly sweep | An expired acceptance or rule stays in force for up to an hour | As built | `api/app/sweeps.py`, `docs/REVIEW.md` (§3) |
| LIM-11 | The license clock high-water mark cannot be reset from the UI | A clock that once jumped forward by mistake stays binding until `system_state.clock_high_water` is cleared in the database | As built | `api/app/offline/service.py`, `docs/REVIEW.md` (§3) |
| LIM-12 | Rotating `RS_SECRET_KEY` has no re-encryption path | All sessions end; stored target credentials, webhook secrets and tracker tokens must be entered again; the installation registers with the Update Server again | As built | `api/app/crypto.py`, `api/app/offline/online.py` |
| LIM-13 | Behind an outbound HTTP proxy, connections are sent by host name and cannot be pinned to the vetted address; the TLS check cannot run | DNS-rebinding protection depends on the outbound proxy; TLS findings are reported as not finished | As built | `api/app/scanning/transport.py` (`_outbound_proxy_applies`), `api/app/outbound.py` |
| LIM-14 | The audit client address is the address nginx accepted the connection from | Behind a second proxy in front of nginx, every audit address is that proxy's, unless nginx is configured with `set_real_ip_from` (the shipped configuration is not) | As built | `api/app/deps.py` (`client_ip`), `deploy/nginx.conf`, `docs/REVIEW.md` (§3) |
| LIM-15 | The audit chain is unkeyed and not anchored outside the database | An attacker with the schema owner's database access can rewrite the log undetectably | As built (`OI-21`) | `api/app/audit.py`, `api/alembic/versions/0002_phase1_engagement_authorization_core.py` |
| LIM-16 | jadx and apktool downloads are not checksum-verified at build; the MobSF image is pulled as `latest` | Supply-chain integrity of those components rests on the download source | As built (`OI-26`) | `api/Dockerfile`, `deploy/Dockerfile.api`, `compose.yaml`, `docs/scanner-review-2026-11-13.md` (§0) |
| LIM-17 | No metrics endpoint and no structured logs | Monitoring uses `/api/health`, `/api/system/scan-monitor` and plain-text logs | As built | `api/app/main.py`, `api/app/routers/health.py` |
| LIM-18 | One API process uses one CPU core | Beyond about 300 concurrent users, more API containers are needed, with `RS_BACKGROUND_JOBS=false` on all but one | As built | `docs/load-test-2026-11-13.md` (§8), `deploy/README.md` (Capacity of the API process) |
| LIM-19 | Deactivating a user does not revoke their API tokens | Reactivating the user makes every unexpired, unrevoked token work again | Resolved: `4a246de` revokes the tokens on deactivation, and `8dd5ece` on reactivation for tokens kept from before (`OI-20`) | `api/app/routers/users.py` (`update_user`), `api/app/api_tokens.py` (`authenticate`, `revoke_all`) |
| LIM-20 | A full (not read-only) API token of an `Admin` can change configuration that is not an approval or grant | A leaked Admin token can, for example, change scan configuration or notification channels | As built | `api/app/deps.py` (`require_human`), `docs/REVIEW.md` (§3) |
| LIM-21 | The definition packages `remediation-kb` and `taxonomy` are refused as `unsupported`, and the kinds `PageSignatureSet`, `CheckCatalog`, `SecretPatternSet` and `LibrarySignatureSet` are recognised but not read | What they describe is still built into the code; a package that carries those kinds installs, and the import names them as not read | As built | `api/app/offline/packages.py` (`SUPPORTED`), `api/app/offline/defs.py` |
| LIM-22 | Integrations were not exercised against real services: Jira and GitHub sync, SMTP with implicit TLS (port 465), the AI providers, OIDC against an identity provider, two workers at once | Behaviour against those services rests on documentation and fakes | Open verification gap | `docs/REVIEW.md` (§3), `.github/workflows/ci.yml` |
| LIM-23 | `api/vendor-keys/` holds no key at commit `814d332` | An image built from this tree trusts only `RS_VENDOR_PUBLIC_KEY`, or nothing (Community); release images must add the vendor key | Release step | `api/vendor-keys/README.md`, `api/app/offline/trust.py`, `docs/review-2026-11-12.md` (§5 "Still open") |
| LIM-24 | The root `compose.yaml` defaults `RS_ENV` to `development` | The production checks on the secret key and the vendor key apply only when the operator sets `RS_ENV`; the offline and Coolify files set `production` | As built | `compose.yaml`, `api/app/config.py` (`is_development`) |
| LIM-25 | In embedded mode (the default, and the offline and Coolify files) restarting the API ends running scans | They are marked failed (interrupted) at the next start; queued scans are kept | As built (`DEC-03`) | `deploy/README.md` (Running scans in a separate worker), `api/app/main.py` (`_startup_sync`) |
| LIM-26 | Document uploads are read whole into memory and typed by the declared `Content-Type` | Up to 16 MB per upload in memory (the request limit of §7.4.1; the 15 MB file limit is checked after the read); a file's content is not checked against its declared type | As built (`OI-33`) | `api/app/documents.py`, `docs/REVIEW.md` (§3) |
| LIM-27 | A lost executor's running scans are closed out, not taken over by another executor | The scan must be planned and approved again | As built | `api/app/scanning/monitor.py`, `docs/REVIEW.md` (§3, "Not started") |

**Sources:** as listed per row

### 10.2 Planned or proposed work (not in this version)

| LIM-NN | Limitation or planned item | Impact | Status | Sources |
|---|---|---|---|---|
| LIM-28 | Administrator rollback and pinning of definition releases (requirements ACT-06, UPD-10) | A vendor revocation falls back to the newest retained release, but an administrator cannot choose a release | Planned: rollback in Phase 1, pinning in Phase 3 | `UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§12), `api/app/offline/packages.py` |
| LIM-29 | Definition provenance on scans, APK analyses, findings and reports (AUD-02, UI-04) | A finding does not record which definition releases produced it | Planned: Phase 1 remainder | Requirements §12 (status note), `api/app/models.py` |
| LIM-30 | Finding continuity across definition updates (requirements §7.10) | Not guaranteed by a dedicated mechanism yet | Planned: Phase 1 remainder | Requirements §12 (status note) |
| LIM-31 | Deltas, staged rollout with automatic pause, an urgent release path and approval mode for definition updates | Each update is a full package; every eligible installation receives a release at once | Planned: Phase 3 | Requirements §12; `UpdateServer/README.md` ("Not built yet") |
| LIM-32 | Separate key roles and key lists for definition packages (PKG-09); KMS-held keys on the Update Server | v2 packages verify against the same vendor keys as licenses | Planned: Phase 3 | Requirements §12; `UpdateServer/README.md` ("Not built yet"); `api/app/offline/packages.py` |
| LIM-33 | Automatic CVE ingestion (NVD, CVE List, OSV) on the Update Server | The `cve-db` package is built from uploaded records; its freshness depends on the vendor's process | Planned (Update Server) | `UpdateServer/README.md` ("Not built yet") |
| LIM-34 | KEV and EPSS enrichment, re-matching stored evidence, an on-premises mirror | Not available | Planned: Phase 4 | Requirements §12 |
| LIM-35 | Time zones for schedules; a UI to test a tracker connection | See `LIM-08`; tracker settings are verified only when used | Not started | `docs/REVIEW.md` (§3, "Not started") |
| LIM-36 | TLS termination in the scope proxy with a per-run CA; a crawl that renders JavaScript | Would close `LIM-02` and `LIM-09` | Proposed by the scanner review; not scheduled | `docs/scanner-review-2026-11-13.md` (§0, §5.5) |
| LIM-37 | Fixtures shipped in a definition package are not run before the package is activated (requirements DEF-10, ACT-02, AC-08) | A package that parses but holds wrong rules installs; the remaining safeguards are the vendor's pipeline and revocation | Planned: Phase 1 remainder | `api/app/offline/defs.py` (`_yaml_files`), `api/app/offline/packages.py` (`_validate`), Requirements §12 (status note) |
| LIM-38 | No definitions status for every user, and no notifications about definitions or license dates (requirements UPD-06, UI-02, AUD-04, LIC-08) | There is no Out of date or Frozen state and no badge or banner outside the Admin-only **Licensing & Offline** page; failed updates, revocations, staleness and the end of a subscription are not notified | Planned: status UI in Phase 1, expiry reminders in Phase 3 | `api/app/notify.py` (`EVENTS`), `web/src/features/licensing/LicenseBanner.tsx`, Requirements §12 |
| LIM-39 | Text in definitions is read in one language: the English and Bahasa Indonesia fields of requirement DEF-08 are ignored | Vendor text is read in one language; report translations still come from code | Not built; no phase named in requirements §12 | `api/app/offline/defs.py` (`_header_rules`), `api/app/reporting/i18n.py` |
| LIM-40 | RiftScope reads no signal that its engine is outside the vendor's support window, and shows none (requirement PKG-07) | An installation outside the window is not told why no newer definitions arrive | Not built; no phase named in requirements §12 | `api/app/offline/updates.py` (`read_catalog`), Requirements §13 (D14) |
| LIM-41 | No bandwidth limit and no download window for definition downloads (requirement UPD-11) | Only a time budget bounds a check: 240 seconds for a manual check, 30 minutes for an automatic one | Not built; no phase named in requirements §12 | `api/app/offline/updates.py` (`DOWNLOAD_BUDGET_SECONDS`), `api/app/offline/agent.py` (`AUTOMATIC_BUDGET_SECONDS`) |
| LIM-42 | RiftScope exports no state file (license ID, installed versions, engine version) from which a delta bundle could be built (requirement OFF-04) | Bundles for an air-gapped installation carry full packages; delta bundles would also need deltas (`LIM-31`) | Not built; no phase named in requirements §12 | `api/app/routers/offline.py`, Requirements §7.7 |

**Sources:** as listed per row

## Appendix A. Requirements traceability matrix

This appendix traces the RiftScope requirements of the definitions and update service to the design in this document, to the code at the documented build, and to automated tests. It covers every ID in §7 of the requirements document (76 IDs), the non-functional requirements NFR-01 to NFR-08, the acceptance scenarios AC-01 to AC-16, and the four non-negotiable invariants of the product.

### A.1 Method

#### A.1.1 Sources

| Source | Location | Used for |
|---|---|---|
| Requirements document | `UpdateServer/docs/requirements/scan-definitions-and-updates.md`, version 0.2 (2026-11-12) | §7 (the 76 RiftScope requirement IDs), §9 (NFR-01 to NFR-08), §10 (AC-01 to AC-16). §3, §11, §13 and Appendices A to E were read for context. |
| Product invariants | `README.md`, section "Non-negotiable invariants" | A.2 |
| Code | `api/app/` and `web/src/` at RiftScope commit `814d332` (2026-11-14) | Status and implementation evidence |
| Tests | `api/tests/` and the Vitest files under `web/src/` at commit `814d332` | Verification evidence |
| Licensing contract | `docs/licensing.md` | The editions model that the requirements document's §13 note says now decides D1, D6 and license expiry |

The requirements document is identical at Update Server commit `67bec1e` and at the head of the local Update Server checkout: `git diff` shows no change under `UpdateServer/docs/requirements/`. Its text was checked against an older RiftScope commit (`3005828`), and its §12 status note (2026-11-12) predates the code documented here. Where the two disagree, this appendix follows the code (OI-38).

#### A.1.2 Status definitions

| Status | Meaning |
|---|---|
| Implemented | The documented build does what the requirement asks. Where the requirements document records a later decision (its §13 notes), the requirement is read as amended. A difference in a name or a code only is listed in Notes and logged in A.7. |
| Partially implemented | Part of the requirement exists, or it exists with a difference in behaviour. Notes say what is missing or different. |
| Not implemented | Nothing at the documented build meets the requirement. These are known limitations or planned work (§10). |
| Not applicable | The requirement binds the Update Server only. The Update Server's own matrix is US-TSD Appendix A (UpdateServer repository, `docs/tsd/TSD.en.md`). |

#### A.1.3 How evidence was verified

1. Status was judged from the code at commit `814d332`, not from READMEs or from the requirements document's status note.
2. Every path cited in this appendix was checked to exist, and every function, class or constant named beside a path was found by a scripted text search of that file.
3. Every test in the Verification evidence column was found the same way: a `def` line for pytest, an `it("…")` title for Vitest (96 pytest and 9 Vitest references). Pytest tests are written `api/tests/<file>::<function>`. Vitest tests are written `web/src/<path>.test.tsx::"<test title>"`.
4. "No automated test" means that no test covering the requirement was found. No test was run for this appendix: it is a desk check. CI runs the suites on every push to `main` and every pull request (`.github/workflows/ci.yml`, see §8.5).
5. A script extracted the IDs from the requirements document and from this appendix and compared them. The result is in A.6.

#### A.1.4 Columns

| Column | Content |
|---|---|
| Req ID | The ID from the requirements document. Invariants are numbered as in `README.md`. |
| Requirement | A one-line paraphrase. (M), (S) or (C) is the priority the requirements document gives: must, should, could. |
| Status | One of the four statuses in A.1.2. |
| Design ref | The sections of this document that describe the design. §10 means the gap belongs to Known limitations; the `LIM-NN` in brackets names its entry there. |
| Implementation evidence | Repository-relative paths, with the function, class or constant names that carry the behaviour. |
| Verification evidence | Tests that exercise the behaviour, or "No automated test". |
| Notes | What is missing or different, the decisions of requirements §13 (D1 to D15) it depends on, and the open items (`OI-NN`, see A.7). |

**Sources:** `UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§3, §7, §9 to §13, Appendices A to E); `README.md`; `docs/licensing.md`; `.github/workflows/ci.yml`

### A.2 Non-negotiable invariants

`README.md` lists four invariants that hold in every phase of the build (see §2.3). They are not requirements of the definitions service, but DEF-05 requires that no definition can weaken them, so they are traced here.

| Req ID | Requirement | Status | Design ref | Implementation evidence | Verification evidence | Notes |
|---|---|---|---|---|---|---|
| Invariant 1 | Authorized targets only: ownership is verified and a signed RoE is on file before any target is acted on. | Implemented | §2.3, §4.2 | `api/app/gate.py` (`evaluate_target`, `assert_actionable`); `api/app/models.py` (`Target`, constraint `ck_target_ready_verified`); `api/app/verification.py` (`check_dns_txt`, `check_well_known`) | `api/tests/test_gate.py::test_unverified_target_is_blocked`; `api/tests/test_gate.py::test_window_closed_is_blocked`; `api/tests/test_gate.py::test_preflight_blocks_unverified_target` | The gate also requires an active project and an open authorization window. A mobile app target is never actionable. No package content is read by the gate. |
| Invariant 2 | AI proposes, human approves, engine acts: the AI never sends traffic to a target. | Implemented | §2.3, §4.6 | `api/app/ai/service.py` (`propose`, `approve`); `api/app/routers/ai.py` (`approve_proposal`) | `api/tests/test_ai.py::test_planner_approve_creates_awaiting_scan`; `api/tests/test_ai.py::test_developer_can_propose_but_not_approve`; `api/tests/test_ai_console.py::test_batch_proposes_for_the_most_urgent_first_and_approves_nothing` | An approved planner proposal becomes a scan in `awaiting_approval`, which then needs its own approval. AI prompts and models are out of scope of the definitions service (requirements §4). |
| Invariant 3 | Non-destructive by default: data-modifying and brute-force tests need an explicit, separately authorized opt-in. | Implemented | §2.3, §4.3, §7.4 | `api/app/scanning/transport.py` (`ScopedHttpClient`, `SAFE_METHODS`, `NonDestructiveViolation`); `api/app/scanning/destructive.py` (`run_destructive_check`, `is_implemented`); `api/app/scanning/engines.py` (`NucleiEngine.command`); `api/app/scanning/nuclei_screen.py` (`EXCLUDED_TAGS`) | `api/tests/test_destructive.py::test_transport_blocks_state_changing_methods_by_default`; `api/tests/test_destructive.py::test_grant_requires_signed_roe`; `api/tests/test_destructive.py::test_destructive_scan_refused_without_project_grant` | No package can switch the guard off (DEF-05). Whatever a `nuclei-templates` package holds, Nuclei runs HTTP templates only, without the `intrusive`, `dos` and `fuzz` tags, DAST or interactsh. |
| Invariant 4 | Scope enforced below the AI: an egress proxy constrains the engine, which cannot reach anything the proxy does not allow. | Implemented | §2.3, §4.4, §7.7 | `api/app/scanning/policy.py` (`evaluate`, `EgressContext`); `api/app/scanning/egress_proxy.py` (`EgressProxy`); `api/app/scanning/transport.py` (`ScopedHttpClient`) | `api/tests/test_egress.py::test_out_of_scope_host_is_denied`; `api/tests/test_egress.py::test_metadata_ip_denied_even_when_private_allowed`; `api/tests/test_scope_hardening.py::test_proxy_forwards_the_target_port_and_refuses_the_rest` | Probe-list entries from a package pass the operator-entry validators, so they stay in the target's path space (DEF-05). The update agent's calls to the Update Server are not scan traffic: they use their own client and never go to a target. |

**Sources:** `README.md`; `api/app/gate.py`; `api/app/models.py` (`Target`); `api/app/verification.py`; `api/app/ai/service.py`; `api/app/routers/ai.py`; `api/app/scanning/transport.py`; `api/app/scanning/destructive.py`; `api/app/scanning/engines.py`; `api/app/scanning/nuclei_screen.py`; `api/app/scanning/policy.py`; `api/app/scanning/egress_proxy.py`; `api/app/offline/online.py` (`_client`)

### A.3 RiftScope requirements

One table per group of requirements §7. Each table lists every ID of its group, in the order of the requirements document.

#### A.3.1 Definition format (DEF)

| Req ID | Requirement | Status | Design ref | Implementation evidence | Verification evidence | Notes |
|---|---|---|---|---|---|---|
| DEF-01 | (M) Every definition file is YAML with one envelope: `apiVersion`, `kind`, `metadata`, `spec`. | Implemented | §4.8, §6.3 | `api/app/offline/defs.py` (`parse_dir`, `safe_load`); `api/app/offline/package.py` (`API_VERSION`) | `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed`; `api/tests/test_definitions.py::test_definitions_ignore_fields_this_engine_does_not_know` | `apiVersion` must be `defs.riftscope/v1`, `kind` must be known and `spec` must be a mapping. `metadata` is not validated. A file with more than one YAML document is refused. |
| DEF-02 | (M) The nine v1 kinds; a new kind needs an engine release, new content for a known kind does not. | Partially implemented | §4.8, §6.3 | `api/app/offline/defs.py` (`KINDS`, `READ`, `Definitions.unused_kinds`) | `api/tests/test_definitions.py::test_the_import_says_what_a_package_carries_that_is_not_read`; `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed`; `api/tests/test_definitions.py::test_apk_rules_take_the_vendors_classification_under_the_operators` | All nine kinds are recognised. Only `HeaderRuleSet`, `ProbeList` and `ApkRuleSet` are read. A package carrying `PageSignatureSet`, `CheckCatalog`, `SecretPatternSet`, `LibrarySignatureSet`, `Taxonomy` or `RemediationGuideSet` installs, and the result names those kinds as not read; their content stays in code. An unknown kind is refused with `schema`. |
| DEF-03 | (M) Every rule, pattern and guide has a stable ID that is never reused; a removal leaves a tombstone (`deprecated`, optional `replaced_by`); overrides, findings, suppressions and history key on the ID. | Partially implemented | §4.8, §5.1 | `api/app/offline/defs.py` (`_header_rules`, `_apk_rules`, `_probe_list`); `api/app/scanning/header_rules.py` (`load`); `api/app/scanning/wordlists.py` (`load`) | `api/tests/test_definitions.py::test_an_override_of_a_rule_the_vendor_removed_is_kept_but_not_used`; `api/tests/test_definitions.py::test_probe_lists_take_the_vendors_entries_category_by_category` | Header rules key on the header name; a definition's `id` (`hdr.<header>`) is not read. APK rules keep today's IDs, probe entries key on category plus value, CVE records on the CVE ID. `deprecated: true` is honoured for header and APK rules; `replaced_by` is not read. Secret patterns and remediation guides are not read. Findings and suppression rules carry no rule ID (FND-01, FND-03). |
| DEF-04 | (M) A JSON Schema per kind and `apiVersion`; RiftScope validates again on install and ignores unknown optional fields with a warning; an unknown kind or major version makes the package incompatible. | Partially implemented | §4.8, §6.3, §7.4 | `api/app/offline/defs.py` (`_header_rules`, `_probe_list`, `_apk_rules`, `DefinitionError`); `api/app/offline/packages.py` (`_validate`) | `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed`; `api/tests/test_definitions.py::test_definitions_ignore_fields_this_engine_does_not_know` | Validation on install is hand-written code per kind, not JSON Schema. Unknown fields are ignored without a warning. An unknown kind, `apiVersion` or probe-list category is refused with `schema`. Strict validation at build time is server-side (US-TSD Appendix A). |
| DEF-05 | (M) Definitions are data: no code, expressions, shell, fetched URLs or paths outside the package; the engine's hard limits stay in code. | Implemented | §2.3, §4.8, §7.4 | `api/app/offline/defs.py` (`_probe_list`, `_header_rules`); `api/app/scanning/wordlists.py` (`clean_value`); `api/app/offline/bundle.py` (`_safe_content_path`); `api/app/scanning/transport.py` (`SAFE_METHODS`); `api/app/scanning/settings.py` (`MAX_RATE`); `api/app/scanning/killswitch.py` (`is_halted`); `api/app/scanning/engines.py` (`NucleiEngine.command`) | `api/tests/test_definitions.py::test_probe_lists_take_the_vendors_entries_category_by_category`; `api/tests/test_destructive.py::test_transport_blocks_state_changing_methods_by_default` | Package values pass the same validators as an operator's own entries: a probe path that would leave the target's path space is refused with `validation`. None of the listed limits is read from a package. |
| DEF-06 | (M) YAML is parsed safely: no custom tags, bounded alias expansion, bounded size and depth, UTF-8 only. | Implemented | §4.8, §7.4 | `api/app/offline/defs.py` (`safe_load`, `MAX_YAML_BYTES`, `MAX_DEPTH`, `MAX_FILES`) | `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed` | Stricter than required: anchors and aliases are refused outright. Limits: 2 MiB per file, nesting depth 40, 2,000 definition files per package, one document per file. |
| DEF-07 | (M) Regular expressions in definitions run on Python `re`, are checked for catastrophic backtracking at build time, carry literal anchors when they scan binary content, and run over bounded input. | Not implemented | §4.8, §7.4, §10 (LIM-21) | None: `api/app/offline/defs.py` (`READ`) does not read `SecretPatternSet`, `LibrarySignatureSet` or `PageSignatureSet` | No automated test | No kind that carries a regular expression is read, so no vendor pattern runs. The patterns stay in code (`api/app/secret_patterns.py`). The build-time check is server-side (US-TSD Appendix A). |
| DEF-08 | (S) Text that reaches reports carries English and Bahasa Indonesia; English is required, a missing translation falls back to English. | Not implemented | §4.7, §4.8, §10 (LIM-39) | None: `i18n` fields are ignored by `api/app/offline/defs.py` (`_header_rules`) | `api/tests/test_definitions.py::test_definitions_ignore_fields_this_engine_does_not_know` (shows that `i18n` is ignored) | Vendor text is read in one language. Report translations still come from code (`api/app/reporting/i18n.py`). |
| DEF-09 | (M) The CVE database keeps today's entry fields, adds `published`, `modified`, `references`, `purl`, `kev`, `epss`, counts an unknown severity as high, and still imports a feed in today's format. | Partially implemented | §4.8, §6.3 | `api/app/scanning/cve_feed.py` (`_well_formed`, `_severity`, `_read_entries`, `active_path`); `api/app/offline/packages.py` (`CVE_FILE`, `_validate`) | `api/tests/test_cve_feed.py::test_entries_that_are_not_in_the_format_never_reach_the_matcher`; `api/tests/test_cve_feed.py::test_a_severity_nobody_stated_is_not_high`; `api/tests/test_definitions.py::test_the_later_of_a_package_and_a_v1_bundle_is_the_feed_in_use`; `api/tests/test_definitions.py::test_a_v1_bundle_still_imports` | Today's fields are read from the package's `cve-db.jsonl` (plain JSON Lines inside the signed package, not zstd) and from a v1 bundle's `nvd_cve` JSON. The new fields are accepted and not used. An entry without a known severity word takes its CVSS band, else Medium, not High (OI-39). |
| DEF-10 | (S) A package may carry fixtures, which RiftScope runs against its own engine before activating the package. | Not implemented | §4.8, §10 (LIM-37) | None: `api/app/offline/defs.py` (`_yaml_files`) skips files under `tests/` | No automated test | The code says fixtures are "for a self-test this engine does not run yet". See ACT-02 and AC-08. |

#### A.3.2 Packages, versions and signing (PKG)

| Req ID | Requirement | Status | Design ref | Implementation evidence | Verification evidence | Notes |
|---|---|---|---|---|---|---|
| PKG-01 | (M) One package per content domain, each versioned and updated on its own. | Partially implemented | §4.8, §5.1 | `api/app/offline/packages.py` (`SUPPORTED`, `standing`, `_install_one`); `api/app/models.py` (`DefinitionPackage`) | `api/tests/test_definitions.py::test_a_v2_bundle_installs_each_package_and_says_what_it_did`; `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone` | Five packages are read: `cve-db`, `web-rules`, `probe-lists`, `apk-rules` and `nuclei-templates`, each with its own sequence and active release. `remediation-kb` and `taxonomy` are refused with `unsupported`; their content stays in code. |
| PKG-02 | (M) A package is an archive with a signed manifest (package, version, sequence, release and build dates, schema, engine range, requires, entitlement, files, counts, notes, key ID) that names no channel. | Partially implemented | §6.3 | `api/app/offline/package.py` (`check_package_manifest`, `verify_package`, `PACKAGE_FORMAT`) | `api/tests/test_definitions.py::test_a_tampered_package_is_refused`; `api/tests/test_definitions.py::test_engine_versions_compare_by_number` | Checked: `format` (`riftdef/1`), `package`, `version`, `sequence`, `released_at`, `min_engine`, `max_engine`, `schema`, `files`, `counts`, `key_id`. `entitlement` is only checked to be an object; `requires` and `created_at` are not read. Field-level format: US-TSD §6. |
| PKG-03 | (M) Verification builds on today's bundle verifier: signature over the canonical manifest before unpacking, reads bounded by the manifest, only listed regular files held to size and hash; absolute paths, `..`, links, devices and unlisted entries reject the package. | Implemented | §4.8, §6.3, §7.4, §7.5 | `api/app/offline/bundle.py` (`verify`, `_BoundedReader`, `_member_name`, `_extract_listed`, `_safe_content_path`); `api/app/offline/package.py` (`_verify`) | `api/tests/test_offline.py::test_bundle_signature_is_checked_before_content_is_read`; `api/tests/test_offline.py::test_bundle_cannot_expand_beyond_what_its_manifest_declares`; `api/tests/test_offline.py::test_bundle_rejects_files_the_manifest_does_not_list`; `api/tests/test_offline.py::test_bundle_rejects_repeated_missing_and_resized_content`; `api/tests/test_definitions.py::test_a_tampered_package_is_refused` | v2 bundles and packages reuse the v1 code paths. Each package carries its own signature, tried against every trusted vendor key. |
| PKG-04 | (M) A full package is always available. (S) `cve-db` and `nuclei-templates` also ship as deltas, with fallback to the full package. | Partially implemented | §4.8, §6.2 | `api/app/offline/updates.py` (`_download`) | `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back` | RiftScope downloads full packages only (`GET /v1/packages/{name}/{sequence}`) and has no delta support. Keeping full packages available is server-side (US-TSD Appendix A). |
| PKG-05 | (M) The definition set is the set of active package versions; its ID is a hash of the sorted `package@sequence` list; each change increments a generation counter. | Partially implemented | §4.8, §5.1 | `api/app/offline/updates.py` (`definition_set_id`, `report`); `api/app/offline/packages.py` (`active`) | `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back` (the report carries `definition_set_id`) | The ID (the first 32 hex digits of a SHA-256 over the list) is computed only for the status report. There is no generation counter, and the set is neither stored nor recorded on scans (AUD-02). |
| PKG-06 | (M) Refuse a package whose `min_engine` is above the engine's version, or whose schema major version is unsupported, and say an engine upgrade is required; the catalog offers each engine the newest compatible version. | Implemented | §4.8, §6.4 | `api/app/offline/packages.py` (`_install_one`); `api/app/offline/package.py` (`engine_supports`, `version_key`, `API_VERSION`); `api/app/offline/updates.py` (`check`) | `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone`; `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed`; `api/tests/test_definitions.py::test_engine_versions_compare_by_number` | Refusal codes `engine` (also used for `max_engine`) and `schema`. The message says "Upgrade RiftScope to receive newer definitions" rather than "engine upgrade required". The catalog request sends `X-RiftScope-Engine`; choosing the version is server-side. |
| PKG-07 | (S) The vendor publishes for the current engine release and the two previous minor releases (D14); outside that window the catalog says the engine no longer receives definitions. | Not implemented | §6.4, §10 (LIM-40) | None | No automated test | The publishing window is a vendor obligation (US-TSD Appendix A). RiftScope reads no out-of-window signal from the catalog and shows none. |
| PKG-08 | (M) The offline file becomes `.riftbundle` v2: packages plus a signed index naming the license, creation time and a cumulative revocation list; v1 bundles stay importable, mapped to `cve-db`, `nuclei-templates` and `taxonomy`. | Partially implemented | §4.8, §6.3, §6.4 | `api/app/offline/package.py` (`BUNDLE_FORMAT`, `check_index`, `verify_bundle`, `bundle_format`); `api/app/routers/offline.py` (`_import_any`); `api/app/offline/service.py` (`import_bundle_file`) | `api/tests/test_definitions.py::test_a_v2_bundle_installs_each_package_and_says_what_it_did`; `api/tests/test_definitions.py::test_a_v1_bundle_still_imports`; `api/tests/test_definitions.py::test_a_bundle_may_carry_revocations_and_no_package` | v2 is implemented as specified. v1 bundles still import, but into `offline_bundles`, not as packages: the later-dated of v1 content and the package is used, and v1 `cwe_owasp` content has no reader (OI-42). |
| PKG-09 | (S) Key roles: an offline root key signs a key list naming the content, catalog and license keys; RiftScope pins the root. | Not implemented | §7.5, §10 (LIM-32) | `api/app/offline/trust.py` (`trusted`, `built_in`) | `api/tests/test_trust.py::test_built_in_keys_cannot_be_added_to_or_replaced`; `api/tests/test_trust.py::test_a_license_verifies_against_any_trusted_key` | One set of trusted vendor keys verifies licenses, bundles, packages and catalogs. Keys built into the image are pinned, and several keys may be trusted side by side for rotation, but there is no root key, key list or role separation (D9). |

#### A.3.3 Update agent (UPD)

| Req ID | Requirement | Status | Design ref | Implementation evidence | Verification evidence | Notes |
|---|---|---|---|---|---|---|
| UPD-01 | (M) Modes `off`, `manual` and `automatic`; `RS_AIR_GAPPED=true` forces `off`; the default for connected installs is D2. | Implemented | §4.8 | `api/app/offline/agent.py` (`MODES`, `mode`, `forced_off`, `configure`); `api/app/models.py` (`DefinitionUpdateState`) | `api/tests/test_update_agent.py::test_a_new_install_checks_only_when_asked`; `api/tests/test_update_agent.py::test_air_gapped_or_no_server_is_off_whatever_was_chosen`; `api/tests/test_update_agent.py::test_switched_off_nothing_is_asked_of_the_vendor` | The default is `manual`, as D2 recommends. An unset `RS_UPDATE_SERVER_URL` also forces `off`. `automatic` cannot be chosen where `off` is forced. |
| UPD-02 | (M) The agent talks only to the configured Update Server URL, over HTTPS with TLS 1.2 or later, and honours HTTPS proxy settings and an optional custom CA bundle. | Implemented | §6.2, §7.7 | `api/app/offline/online.py` (`base_url`, `problem`, `_client`); `api/app/main.py` (`create_app`); `api/app/config.py` (`Settings`) | `api/tests/test_online_activation.py::test_the_address_must_be_https_outside_development`; `api/tests/test_online_updates.py::test_no_check_when_online_is_off` | One configured address; `https://` is required outside development and redirects are not followed (OI-49). TLS 1.2, the proxy (`HTTPS_PROXY`, `ALL_PROXY`) and the CA bundle (`SSL_CERT_FILE`, `SSL_CERT_DIR`) come from the defaults of httpx 0.28.1 and Python (3.12 in `api/Dockerfile`, 3.13 in `deploy/Dockerfile.api`), not from a RiftScope setting; the compose files do not pass them (OI-44). |
| UPD-03 | (M) In `automatic` mode, a check every 6 hours by default with random jitter; Check now always available; exponential back-off after failures; `Retry-After` honoured. | Implemented | §4.8, §8.3 | `api/app/offline/agent.py` (`DEFAULT_INTERVAL_HOURS`, `INTERVAL_JITTER`, `backoff_seconds`, `claim`, `tick_in_background`); `api/app/offline/online.py` (`retry_after`); `api/app/routers/offline.py` (`check_for_updates`) | `api/tests/test_update_agent.py::test_a_new_release_installs_without_anyone_pressing_a_button`; `api/tests/test_update_agent.py::test_a_failed_check_is_remembered_and_backs_off`; `api/tests/test_update_agent.py::test_the_servers_retry_after_is_honored`; `api/tests/test_update_agent.py::test_the_wait_is_spread_and_never_short` | Interval 1 to 168 hours, jitter ±10 %. Back-off starts at 5 minutes and doubles up to 24 hours, ±20 %. **Check for updates** works in `manual` and `automatic`; in `off` the route answers 409 by design (UPD-01). |
| UPD-04 | (M) One check: fetch the signed catalog; choose packages that are entitled, compatible, newer, not revoked and not pinned; download resumably; verify; stage; validate; activate; report. | Partially implemented | §4.8 | `api/app/offline/updates.py` (`check`, `read_catalog`, `_download`, `report`); `api/app/offline/packages.py` (`withdraw`, `standing`, `apply`, `_place`) | `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back`; `api/tests/test_online_updates.py::test_a_catalog_that_is_not_the_vendors_or_not_ours_installs_nothing`; `api/tests/test_online_updates.py::test_a_download_that_is_not_the_listed_file_is_refused_on_its_own` | Each check also asks for the license first (LIC-07). The catalog must verify, name this license and installation, and not be expired; its revocations are read under the key `package` (OI-50). Downloads are not resumable: a download that runs out of time starts again at the next check. There is no pinning. Entitlement and engine are checked at install, after the download. Validation runs no fixtures (ACT-02). |
| UPD-05 | (M) Exactly one updater per deployment, enforced by a database lock; workers only read the store; package files on the shared `content-data` volume; the new settings reach the offline and Coolify compose files. | Partially implemented | §3.4, §4.8, §8.2 | `api/app/offline/agent.py` (`_exclusive`, `claim`, `_LOCK_KEY`); `api/app/offline/packages.py` (`apply`, `withdraw`); `api/app/scanning/dispatch.py` (`ExecutorLoop.tick_updates`); `compose.yaml`; `deploy/docker-compose.coolify.yml`; `deploy/docker-compose.offline.yml` | `api/tests/test_update_agent.py::test_a_due_check_is_claimed_once`; `api/tests/test_update_agent.py::test_one_check_at_a_time_across_processes` | One check at a time: a row claim (`FOR UPDATE SKIP LOCKED`) plus a PostgreSQL advisory lock, and imports take a second advisory lock. With `RS_SCAN_WORKER=external` the process that claims the check may be a worker, so a worker can write the store (OI-43). `RS_UPDATE_SERVER_URL` is in `compose.yaml` and the Coolify file; the offline file sets `RS_AIR_GAPPED`. |
| UPD-06 | (M) Per package: installed version and release date, source, last check, last success, last error, newer version available, pinned. Overall status: Up to date, Update available, Out of date, Frozen or Update failed. | Partially implemented | §4.8, §5.1 | `api/app/models.py` (`DefinitionPackage`, `DefinitionPackageStatus`, `DefinitionUpdateState`); `api/app/routers/offline.py` (`_update_status_out`, `list_definitions`) | `api/tests/test_update_agent.py::test_a_new_release_installs_without_anyone_pressing_a_button`; `api/tests/test_update_agent.py::test_a_manual_check_leaves_its_result_for_the_page` | Kept: version, release date, last check, last success, last error and "update available". Not kept: source (baseline, online or file) and pin. No overall status is computed, so there is no Out of date or Frozen state; the page shows the last outcome (`ok`, `partial` or `failed`). |
| UPD-07 | (M) A request carries only the license ID, instance ID and token, engine version, installed package versions, channel and error codes; never targets, hostnames, scans, findings, users or file contents. | Implemented | §4.8, §6.2, §7.7 | `api/app/offline/online.py` (`register`); `api/app/offline/updates.py` (`check`, `_authorized`, `report`) | `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back`; `api/tests/test_update_agent.py::test_a_new_release_installs_without_anyone_pressing_a_button` | Registration sends the signed license document, the installation ID and the engine version. Every other request sends the bearer token; the catalog request and the status report also send `X-RiftScope-Engine`. The status report sends `installed`, `definition_set_id`, `errors` and `mode`. No channel is sent, and `mode` is not in the requirement's list (OI-45). |
| UPD-08 | (M) After each attempt the agent reports its state (the UPD-07 fields), so the vendor can see failed activations. | Partially implemented | §4.8, §6.2 | `api/app/offline/agent.py` (`check`); `api/app/offline/updates.py` (`report`) | `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back`; `api/tests/test_online_updates.py::test_a_download_that_is_not_the_listed_file_is_refused_on_its_own` | The report is best effort and follows every check that reached the catalog, with the refusal code of each package. A check that fails earlier (catalog signature, catalog expiry, revoked license) sends no report. |
| UPD-09 | (S) Approval mode: downloaded packages wait for an admin, who sees a change summary and approves or skips each one. | Not implemented | §4.8, §10 (LIM-31) | None | No automated test | Every package that passes the checks installs at once. |
| UPD-10 | (S) Pin: an admin holds a package at its version, optionally until a date; newer versions download but do not activate. | Not implemented | §4.8, §10 (LIM-28) | None | No automated test | — |
| UPD-11 | (C) Bandwidth limit and download window. | Not implemented | §4.8, §10 (LIM-41) | None | No automated test | Only a time budget per check exists: 240 seconds for a manual check, 30 minutes for an automatic one (`api/app/offline/updates.py` `DOWNLOAD_BUDGET_SECONDS`, `api/app/offline/agent.py` `AUTOMATIC_BUDGET_SECONDS`). |

#### A.3.4 Activation, rollback and scans (ACT)

| Req ID | Requirement | Status | Design ref | Implementation evidence | Verification evidence | Notes |
|---|---|---|---|---|---|---|
| ACT-01 | (M) Package files go into a new versioned directory; activation is one database transaction that switches the set and increments the generation; nothing is modified in place; archives are unpacked at install. | Partially implemented | §4.8, §5.5 | `api/app/offline/packages.py` (`release_dir`, `_place`, `_install_one`, `_validate`) | `api/tests/test_definitions.py::test_nuclei_templates_come_from_the_package_and_an_upload_hides_them` | Each release is staged beside its target and moved whole into `packages/<name>/<sequence>/` under `RS_OFFLINE_DATA_DIR`. The active flags change in the import's transaction. There is no generation counter. Nuclei templates are unpacked at install. |
| ACT-02 | (M) Before activating, load the candidate as a scan would (parse every file, build the CVE index, run the fixtures); on failure discard it, keep the current set and show Update failed: validation. | Partially implemented | §4.8 | `api/app/offline/packages.py` (`_validate`); `api/app/offline/defs.py` (`parse_dir`); `api/app/scanning/cve_feed.py` (`usable_entries_file`); `api/app/scanning/nuclei.py` (`extract_archive`) | `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed` | Rule packages are parsed into engine objects, `cve-db` must hold at least one usable record and the Nuclei archive must unpack. The CVE index is not built and no fixtures run. A failure is refused with `validation` and the release in use stays; the page shows the refusal per package, not "Update failed: validation". |
| ACT-03 | (M) A scan or APK analysis resolves the whole definition set when it starts and keeps it to the end; external workers pick up a new set on their next claim without a restart. | Implemented | §4.3, §4.5, §4.8 | `api/app/scanning/runner.py` (`_run_scan`); `api/app/routers/apk.py` (`_inputs`); `api/app/offline/packages.py` (`layer`, `_prune`) | No automated test | A scan resolves the probe lists, header rules, CVE feed and Nuclei template directory once, before any traffic. An APK analysis reads its rules and CVE feed before the analysis starts. Each run reads the active rows, so workers need no restart. A release directory is pruned only when it is not active and at least four newer releases are on disk. |
| ACT-04 | (M) Last known good: keep the previous 3 versions of each package (configurable); a set that fails to load in a worker falls back to the previous set and admins are alerted. | Partially implemented | §4.8, §5.5, §8.3 | `api/app/offline/packages.py` (`KEEP_RELEASES`, `_prune`, `_withdraw`, `layer`) | `api/tests/test_definitions.py::test_an_older_release_is_refused_and_a_withdrawn_one_falls_back`; `api/tests/test_definitions.py::test_the_newest_release_left_installs_after_a_later_one_is_withdrawn` | Four releases per package stay on disk (the active one and three before it), fixed in code. A withdrawn release falls back to the newest retained one. A release that cannot be read at run time falls back to the built-in rules, not to the previous release, with a log line and no alert. |
| ACT-05 | (M) Anti-rollback: refuse a `sequence` lower than the highest installed (`downgrade`), except an audited admin rollback or a vendor revocation; re-importing the installed version is a no-op. | Implemented | §4.8, §7.5 | `api/app/offline/packages.py` (`_standing`, `standing`) | `api/tests/test_definitions.py::test_an_older_release_is_refused_and_a_withdrawn_one_falls_back`; `api/tests/test_definitions.py::test_the_newest_release_left_installs_after_a_later_one_is_withdrawn`; `api/tests/test_definitions.py::test_a_v2_bundle_installs_each_package_and_says_what_it_did` | The highest sequence counts only releases the vendor has not withdrawn, which is how the revocation exception works. A re-import answers `unchanged`. The admin-rollback exception does not exist (ACT-06). |
| ACT-06 | (M) An admin can roll a package back to any retained version and must give a reason. | Not implemented | §4.8, §10 (LIM-28) | None: no rollback route in `api/app/routers/offline.py` | No automated test | Retained releases are used only as fallbacks after a revocation. |
| ACT-07 | (M) Every image ships a baseline set; an instance with nothing downloaded runs on it; a newer installed package supersedes it. | Partially implemented | §4.8 | `api/app/scanning/header_rules.py` (`BUILT_IN`, `DEFAULT_HEADER_RULES`); `api/app/scanning/wordlists.py` (`BUILT_IN`, `DEFAULTS`); `api/app/apk/rules.py` (`base_rules`); `api/app/scanning/checks.py` (`_BUILTIN_FEED`) | `api/tests/test_header_rules.py::test_load_defaults_when_no_rows`; `api/tests/test_wordlists.py::test_load_defaults_when_no_rows`; `api/tests/test_definitions.py::test_an_older_release_is_refused_and_a_withdrawn_one_falls_back` | Fresh, unlicensed and air-gapped installs behave as before. The baseline is the constants in code, not a versioned YAML set (requirements MIG-01), so it has no version and no part in a set ID. Any installed release supersedes it. There are no baseline Nuclei templates and no baseline CVE database beyond a few built-in entries. |
| ACT-08 | (S) When `cve-db` changes, re-match stored software evidence without rescanning and list new matches as suggestions. | Not implemented | §4.8, §10 (LIM-34) | None | No automated test | Phase 4 of the requirements. New matches appear only when a scan or an APK analysis runs again. |

#### A.3.5 License and entitlement (LIC)

| Req ID | Requirement | Status | Design ref | Implementation evidence | Verification evidence | Notes |
|---|---|---|---|---|---|---|
| LIC-01 | (M) License v2 adds a signed `updates` block (`until`, `packages` or `tier`, `channels`, `max_instances`); every v1 field and the wrapper keep their meaning. | Partially implemented | §4.9, §6.3 | `api/app/offline/license.py` (`License`, `_updates_until`, `_parse_payload`, `FORMAT_V2`) | `api/tests/test_offline.py::test_license_v2_fields_round_trip_and_unknown_values_are_kept` | RiftScope reads `updates.until` only; `packages`, `tier`, `channels` and `max_instances` are ignored and left to the Update Server. Wrapper and v1 fields are unchanged. Field-level format: US-TSD §6. |
| LIC-02 | (M) Product use and updates are separate: product use keeps expiry, the 14-day grace and its refusal codes; `updates` only decides which definitions install. | Implemented | §4.9 | `api/app/offline/license.py` (`verify`, `GRACE_DAYS`); `api/app/entitlements.py` (`current`, `from_license`); `api/app/offline/packages.py` (`_install_one`) | `api/tests/test_offline.py::test_grace_period_still_allows`; `api/tests/test_offline.py::test_expired_license_falls_back_to_community`; `api/tests/test_entitlements.py::test_bundles_need_updates_and_freeze_at_the_update_end` | Read as amended by editions (requirements §13 note, `docs/licensing.md` §5): past grace the install runs as Community instead of blocking mutations, and the refusal codes are `feature`, `limit` and `entitlement` instead of `expired`, `cap` and `module` (OI-41). |
| LIC-03 | (M) Entitlement is enforced twice: the Update Server serves only entitled packages, and RiftScope refuses an unentitled package, online or from a file (`entitlement`). | Partially implemented | §4.8, §4.9 | `api/app/offline/packages.py` (`import_file`, `_install_one`); `api/app/offline/updates.py` (`_entitled`); `api/app/offline/service.py` (`assert_content_entitled`) | `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone`; `api/tests/test_online_updates.py::test_a_release_from_after_the_update_subscription_is_refused`; `api/tests/test_definitions.py::test_only_an_admin_with_a_license_for_updates_imports` | RiftScope checks the `content.updates` feature and the release-date rule (LIC-04). It does not check a package against the license's `updates.packages` list or its modules (LIC-12). The server side is in US-TSD Appendix A. |
| LIC-04 | (M) A package installs only if its signed `released_at` is on or before the license's signed `updates.until`; no trusted clock is needed; earlier packages stay usable. | Implemented | §4.8, §4.9, §7.5 | `api/app/offline/packages.py` (`_install_one`); `api/app/offline/service.py` (`assert_content_entitled`) | `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone`; `api/tests/test_online_updates.py::test_a_release_from_after_the_update_subscription_is_refused`; `api/tests/test_entitlements.py::test_bundles_need_updates_and_freeze_at_the_update_end` | Refused with `entitlement`; the message names both dates. A package released on the last day installs. A v1 bundle is held to its signed `created_at`. Nothing installed is removed when the subscription ends. |
| LIC-05 | (M) v1 licenses (D4): treat them as `updates.until = expires_at`, with all packages of the licensed modules on `stable`. | Implemented | §4.9 | `api/app/entitlements.py` (`from_license`, `_LEGACY_MODULES`) | No automated test of the `expires_at` fallback | A license without `updates` gets `expires_at` as its update end, except a perpetual license, which gets none (OI-47). `content.updates` comes with the `scanning` module or an empty module list. Channel selection is server-side. |
| LIC-06 | (M) Unlicensed instances (D3): baseline only, no online updates, file imports refused with `entitlement`. | Implemented | §4.8, §4.9 | `api/app/entitlements.py` (`EDITION_FEATURES`, `require_feature`); `api/app/routers/offline.py` (`import_bundle`, `check_for_updates`); `api/app/offline/agent.py` (`configure`) | `api/tests/test_entitlements.py::test_bundles_need_updates_and_freeze_at_the_update_end`; `api/tests/test_online_updates.py::test_only_an_admin_with_a_license_for_updates_checks`; `api/tests/test_update_agent.py::test_automatic_needs_a_license_that_includes_updates` | Community lacks `content.updates`, so an import, a check and `automatic` mode are refused. The refusal is HTTP 403 with code `feature` (`content.updates`), not `entitlement` (OI-41). Trial licenses are issued server-side. |
| LIC-07 | (S) In `manual` and `automatic` modes the agent fetches the newest license issued for its registration. | Implemented | §4.9 | `api/app/offline/updates.py` (`check`, `_refresh_license`); `api/app/offline/service.py` (`install_license`) | `api/tests/test_online_updates.py::test_a_renewed_license_arrives_with_the_check`; `api/tests/test_update_agent.py::test_a_renewed_license_arrives_with_an_automatic_check` | Each check asks `GET /v1/license` first and installs a newer document after full local verification. A document that does not verify changes nothing and the check goes on. |
| LIC-08 | (S) Notifications 30, 14, 7 and 1 days before `updates.until` and before `expires_at`. | Not implemented | §4.10, §10 (LIM-38) | None: `api/app/notify.py` (`EVENTS`) has no license event | No automated test | The web app shows a license banner (grace, expired, invalid, activation due, limits near) but no notification is sent (`web/src/features/licensing/notice.ts`, `licenseNotice`). |
| LIC-09 | (S) The Update Server enforces `max_instances` through registrations; an admin can release a registration when moving an install. | Partially implemented | §4.9, §6.2 | `api/app/offline/online.py` (`register`, `_refusal`) | `api/tests/test_online_activation.py::test_refusals_are_said_plainly` | Enforcement is server-side (US-TSD Appendix A). RiftScope registers and explains `registration_limit` in plain words, but has no action to release its own registration. |
| LIC-10 | (M) Revoking a license on the Update Server stops updates only; it never locks the product remotely. | Implemented | §4.9 | `api/app/offline/updates.py` (`check`) | `api/tests/test_online_updates.py::test_a_catalog_that_is_not_the_vendors_or_not_ours_installs_nothing` | A revoked license (catalog `license_status`, or code `revoked` from `/v1/license`) ends the check with "What is installed stays in use". The installed license stays in force; only a newer vendor-signed license document can replace it (D5). |
| LIC-11 | (S) The newest `released_at` of installed packages and the signed catalog time feed the clock high-water mark; admins get an audited reset. | Not implemented | §4.9, §7.5, §10 (LIM-11) | None: `api/app/offline/service.py` (`observe_date`) folds in the system date only | No automated test | A mark pushed forward still needs database access to reset. |
| LIC-12 | (M) Packages map to modules (D1, D6); a package that needs a module the license lacks is neither offered nor installable. | Partially implemented | §4.8, §4.9 | `api/app/entitlements.py` (`Feature`, `_LEGACY_MODULES`); `api/app/offline/package.py` (`check_package_manifest`) | No automated test | There is no per-package module check: a manifest's `entitlement` is only checked to be an object. The five packages read are all `scanning` content (D6 keeps `apk-rules` under `scanning`), and `content.updates` gates them together. Not offering them is server-side. |

#### A.3.6 Operator configuration and overrides (OVR)

| Req ID | Requirement | Status | Design ref | Implementation evidence | Verification evidence | Notes |
|---|---|---|---|---|---|---|
| OVR-01 | (M) Layers matched by stable ID, each over the one before: vendor definitions, operator overrides, per-target settings, per-scan options. | Implemented | §4.3, §4.8 | `api/app/scanning/header_rules.py` (`base`, `load`, `merged`); `api/app/scanning/wordlists.py` (`base`, `load`); `api/app/apk/rules.py` (`base_rules`, `effective`); `api/app/scanning/target_settings.py` (`TargetScanSettings`) | `api/tests/test_definitions.py::test_an_override_keeps_its_fields_and_follows_the_vendor_on_the_rest`; `api/tests/test_definitions.py::test_probe_lists_take_the_vendors_entries_category_by_category`; `api/tests/test_definitions.py::test_apk_rules_take_the_vendors_classification_under_the_operators` | The active release, or the built-in rules, is the base; operator rows store only what differs. Per-target settings and per-scan options narrow traffic and choose checks; they do not edit definition fields. Header rules key on the header name. |
| OVR-02 | (M) Updates never change operator overrides or operator-made content. (S) Operator Nuclei templates run alongside the vendor's; until then the UI says when an upload or mount hides vendor updates. | Partially implemented | §4.8 | `api/app/offline/packages.py` (`_install_one`); `api/app/scanning/nuclei.py` (`resolve_templates_dir`, `availability`); `web/src/features/system/ScanConfigurationPage.tsx` | `api/tests/test_definitions.py::test_an_override_keeps_its_fields_and_follows_the_vendor_on_the_rest`; `api/tests/test_definitions.py::test_nuclei_templates_come_from_the_package_and_an_upload_hides_them`; `web/src/features/system/ScanConfigurationPage.test.tsx::"says when an upload hides the vendor's Nuclei templates"` | The (M) part is met: an install writes only `definition_packages` rows and package files. The (S) part is not: a mounted or uploaded template set replaces the vendor's. The interim notice is shown (`vendor_hidden`). |
| OVR-03 | (M) When the vendor changes a field the operator overrode, the override stays and the item is flagged **Vendor changed since your override** with old base, new base, override, keep mine and take vendor's; each override records `based_on`. | Partially implemented | §4.8, §5.1 | `api/app/scanning/header_rules.py` (`made_against`, `merged`, `drift`, `is_override`); `api/app/routers/system.py` (`put_header_rule`, `_header_rules_payload`); `web/src/features/system/ScanConfigurationPage.tsx` | `api/tests/test_definitions.py::test_an_override_keeps_its_fields_and_follows_the_vendor_on_the_rest`; `api/tests/test_definitions.py::test_an_override_from_before_packages_is_read_against_the_built_in_rule`; `web/src/features/system/ScanConfigurationPage.test.tsx::"flags a field the vendor changed under an override, and settles it either way"` | Done for header rules, with **Keep mine** and **Take vendor's**; rows saved before this column existed are read against the built-in rule (requirements MIG-03). APK-rule overrides keep their CWE and OWASP values but record no base and show no drift. |
| OVR-04 | (M) An override whose ID the vendor deprecated is kept but inactive, flagged, and points to `replaced_by`. | Partially implemented | §4.8 | `api/app/scanning/header_rules.py` (`is_retired`, `load`); `api/app/routers/system.py` (`_header_rules_payload`) | `api/tests/test_definitions.py::test_an_override_of_a_rule_the_vendor_removed_is_kept_but_not_used`; `web/src/features/system/ScanConfigurationPage.test.tsx::"keeps an override of a rule the vendor removed, out of use, with only a way to delete it"` | Header rules: origin `retired`, badge **removed by vendor**, kept and not used. `replaced_by` is not read. A package cannot remove an APK rule. |
| OVR-05 | (M) A check or rule the operator disabled stays disabled across updates; a new vendor rule arrives enabled unless its package says `default_enabled: false`. | Partially implemented | §4.8 | `api/app/offline/defs.py` (`VendorHeaderRule`, `_probe_list`); `api/app/scanning/header_rules.py` (`Base`, `load`); `api/app/apk/rules.py` (`base_rules`) | `api/tests/test_definitions.py::test_a_rule_the_vendor_ships_switched_off_stays_off_until_turned_on`; `api/tests/test_definitions.py::test_probe_lists_take_the_vendors_entries_category_by_category` | Operator switch-offs persist for header rules, probe entries and APK rules. `default_enabled: false` works for header rules, and `enabled: false` drops a probe entry. For APK rules it is parsed but ignored. Approval mode (UPD-09) does not exist. |
| OVR-06 | (S) Scan-configuration export and import gain YAML and keep JSON; the document holds only the operator layer plus `based_on`; importing it onto another set reports the drift. | Partially implemented | §4.8, §6.1 | `api/app/routers/system.py` (`export_scan_config`, `import_scan_config`, `_based_on`, `_rule_base`); `web/src/features/system/ScanConfigurationPage.tsx` | `api/tests/test_definitions.py::test_export_and_import_carry_what_the_edits_were_made_over`; `web/src/features/system/ScanConfigurationPage.test.tsx::"warns before importing a configuration made over other vendor rules"` | JSON only (`version: 1`). `based_on` and each header rule's `base` are carried. The web app warns before an import made over other packages, and the `scan_config.import` audit entry records both sets; the API response does not report the drift. |
| OVR-07 | (M) Configuration history records definition updates as entries of their own; reverting configuration never reverts definitions, and rolling definitions back never touches configuration. | Implemented | §4.8, §7.6 | `api/app/scan_config_history.py` (`ACTION_PREFIXES`, `ACTION_LABELS`, `note_audit`); `api/app/routers/system.py` (`export_scan_config`) | `api/tests/test_definitions.py::test_export_and_import_carry_what_the_edits_were_made_over`; `api/tests/test_scan_config_history.py::test_revert_goes_through_import_validation` | Installing or withdrawing a rule package creates a version labelled "Definitions updated" or "Definitions withdrawn by the vendor". A revert goes through the import path, which never touches packages. There is no admin rollback (ACT-06); a revocation fallback does not touch operator rows. |

#### A.3.7 Offline and air-gapped (OFF)

| Req ID | Requirement | Status | Design ref | Implementation evidence | Verification evidence | Notes |
|---|---|---|---|---|---|---|
| OFF-01 | (M) A file import goes through the same checks as a download: signature, hashes, schema, compatibility, anti-rollback, entitlement and validation. | Implemented | §4.8 | `api/app/offline/packages.py` (`import_file`, `apply`, `_install_one`); `api/app/offline/updates.py` (`check`) | `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone`; `api/tests/test_definitions.py::test_a_tampered_package_is_refused`; `api/tests/test_definitions.py::test_an_older_release_is_refused_and_a_withdrawn_one_falls_back` | A bundle import and an online check both end in `packages.apply`, with the same refusal codes; a failed download adds `download`. A v1 bundle has its own, coarser checks (`api/app/offline/service.py` `import_bundle_file`). |
| OFF-02 | (M) Import goes through the existing chunked upload and the API; each package in a bundle installs or is refused on its own, and the result is reported per package. | Implemented | §4.8, §6.1 | `api/app/routers/offline.py` (`import_bundle`, `_definitions_out`); `api/app/uploads.py` | `api/tests/test_offline.py::test_a_bundle_sent_in_pieces_is_imported_like_one_sent_whole`; `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone`; `web/src/features/system/OfflinePage.test.tsx::"lists what each package of a v2 bundle did, and the releases in use"` | `POST /api/system/bundles` takes a file or the ID of a finished upload. One audit entry is written per package. |
| OFF-03 | (S) A v2 bundle is built for one license and its index names the `license_id`; RiftScope imports only bundles built for its installed license. | Implemented | §4.8, §6.3 | `api/app/offline/packages.py` (`import_file`) | `api/tests/test_definitions.py::test_a_bundle_built_for_another_license_is_refused_whole`; `api/tests/test_definitions.py::test_a_package_bundle_needs_the_license_it_was_built_for` | The whole bundle is refused before any package is read. |
| OFF-04 | (S) RiftScope exports a small state file (license ID, installed versions, engine version) so the portal can build a delta bundle. | Not implemented | §4.8, §10 (LIM-42) | None | No automated test | — |
| OFF-05 | (C) An on-prem mirror syncs from the Update Server, holds no signing keys and serves internal instances, which verify vendor signatures end to end. | Not implemented | §4.8, §6.2, §10 (LIM-34) | None | No automated test | No mirror exists. RiftScope already verifies the catalog and every package against vendor keys (`api/app/offline/updates.py` `read_catalog`), so the server it talks to is not trusted for content. |

#### A.3.8 User interface (UI)

| Req ID | Requirement | Status | Design ref | Implementation evidence | Verification evidence | Notes |
|---|---|---|---|---|---|---|
| UI-01 | (M) **Licensing & Offline** becomes "Licensing & Updates", with definitions status, a package table (version, release date, age, source, status, pin; roll back and pin), update settings (mode, schedule, server URL, proxy, approval), update history, the subscription on the license card, and v1 and v2 import. | Partially implemented | §3.3, §4.8 | `web/src/features/system/OfflinePage.tsx` (`OfflinePage`, `DefinitionPackages`, `UpdateSettings`, `LastCheck`, `LicenseDetails`); `web/src/lib/nav.ts` | `web/src/features/system/OfflinePage.test.tsx::"lists what each package of a v2 bundle did, and the releases in use"`; `web/src/features/system/OfflinePage.test.tsx::"says what the last check did, and switches automatic on only after saying what it sends"`; `web/src/features/system/OfflinePage.test.tsx::"calls out a perpetual license: it never expires, updates run to a date, and its add-ons"` | The page and the navigation entry are still titled **Licensing & Offline**. Present: the last-check status, the **Definition packages** table (**Package**, **Release** with its date, **Signing key**, **Imported**, **State**), the mode (**Off**, **Manual**, **Automatic**) and interval, **Updates until** on the license card, and **Import bundle** for v1 and v2. Missing: age, source, pin and roll back; server URL, proxy and approval settings; update history; packages and channel on the license card. |
| UI-02 | (M) A status badge visible to every signed-in user, and a banner when definitions are Out of date, Frozen or Update failed. | Not implemented | §3.3, §4.8, §10 (LIM-38) | None: `web/src/features/licensing/LicenseBanner.tsx` (`LicenseBanner`) covers license states only | No automated test | The definitions status is shown only on the Admin-only page. |
| UI-03 | (M) Scan configuration shows where each item comes from (`vendor · <package> <version>`, overridden, custom) with the drift flag; the Nuclei source shows the package version and whether an upload or mount hides it. | Implemented | §3.3, §4.8 | `web/src/features/system/SourceBadge.tsx` (`SourceBadge`); `web/src/features/system/ScanConfigurationPage.tsx`; `api/app/routers/system.py` (`_source_out`); `api/app/scanning/nuclei.py` (`availability`) | `api/tests/test_definitions.py::test_the_page_says_where_the_rules_come_from`; `web/src/features/system/ScanConfigurationPage.test.tsx::"names the vendor's package, or says the rules are built in"`; `web/src/features/system/ScanConfigurationPage.test.tsx::"says when an upload hides the vendor's Nuclei templates"` | The source is shown per section (header rules, probe lists, APK rules) as `vendor · <package> <version>` or `built-in`, with an origin badge per header rule (**edited**, **disabled**, **custom**, **removed by vendor**). |
| UI-04 | (M) Scan details, APK analyses and every report show the definition set; a finding shows the rule ID that raised it and the package version. | Not implemented | §4.5, §4.7, §10 (LIM-29) | None | No automated test | Depends on AUD-02. |
| UI-05 | (M) Replace "RiftScope never phones home" with a statement that is true for the configured mode and names what is sent. | Implemented | §3.3, §4.8 | `web/src/features/system/OfflinePage.tsx` (`vendorContact`, `SENT`) | `web/src/features/system/OfflinePage.test.tsx::"says what the last check did, and switches automatic on only after saying what it sends"`; `web/src/features/system/OfflinePage.test.tsx::"does not offer a check on an air-gapped install"` | Where no Update Server can be reached (air-gapped, or no URL), the page still says "RiftScope never phones home", which is true there. In `off`, `manual` and `automatic` it says when the vendor is contacted and what is sent. |
| UI-06 | (M) Changing update settings, importing, approving, pinning and rolling back need `system:manage`. | Implemented | §7.3 | `api/app/routers/offline.py` (`Admin`, `set_update_settings`, `import_bundle`, `check_for_updates`); `api/app/rbac.py` (`Permission`) | `api/tests/test_update_agent.py::test_an_administrator_switches_automatic_on_and_it_is_audited`; `api/tests/test_definitions.py::test_only_an_admin_with_a_license_for_updates_imports`; `api/tests/test_online_updates.py::test_only_an_admin_with_a_license_for_updates_checks` | Every action that exists needs `system:manage`, which only Admin holds. Approve, pin and roll back do not exist (UPD-09, UPD-10, ACT-06). |

#### A.3.9 Provenance, audit and notifications (AUD)

| Req ID | Requirement | Status | Design ref | Implementation evidence | Verification evidence | Notes |
|---|---|---|---|---|---|---|
| AUD-01 | (M) The hash-chained audit log records `definitions.install`, `.activate`, `.rollback`, `.revoked`, `.pin`, `.approve`, `definitions.reject` with its reason, `updates.settings`, `license.refresh` and `license.clock_reset`. | Partially implemented | §7.6 | `api/app/audit.py` (`record`, `verify_chain`); `api/app/offline/agent.py` (`audit_results`, `_audit_check`, `configure`) | `api/tests/test_definitions.py::test_a_v2_bundle_installs_each_package_and_says_what_it_did`; `api/tests/test_update_agent.py::test_an_administrator_switches_automatic_on_and_it_is_audited`; `api/tests/test_online_updates.py::test_a_renewed_license_arrives_with_the_check`; `api/tests/test_audit.py::test_tampering_breaks_the_chain` | Recorded: `definitions.install` (install and activation are one step), `definitions.reject` (reasons `signature`, `hash`, `revoked`, `engine`, `schema`, `entitlement`, `downgrade`, `validation`, `unsupported`, `download`), `definitions.revoked`, `definitions.check`, `updates.settings`, and `license.install` with `via: update_check` in place of `license.refresh`. Not recorded: activate, rollback, pin, approve and `license.clock_reset` (OI-46). |
| AUD-02 | (M) Each scan and APK analysis stores its definition set ID; each finding stores the stable ID of the rule that raised it (`rule_ref`). | Not implemented | §4.3, §4.5, §5.1, §10 (LIM-29) | None: `api/app/models.py` (`Scan`, `ApkAnalysis`, `Finding`) have no such columns | No automated test | Which release a result came from cannot be told after the fact. |
| AUD-03 | (M) A retest uses the current definition set. | Implemented | §4.3 | `api/app/scanning/retest.py` (`retest_finding`) | `api/tests/test_scan_engine.py::test_retest_uses_the_operator_probe_lists`; `api/tests/test_triage.py::test_a_retest_does_not_close_a_header_finding_because_its_rule_was_edited` | A retest loads the probe lists, header rules and CVE feed in force when it starts. FND-04 covers findings it no longer reports. |
| AUD-04 | (M) Notifications for update installed (daily digest), update failed, rollback or revocation applied, definitions out of date, subscription ending or ended, and engine upgrade required. | Not implemented | §4.10, §10 (LIM-38) | None: `api/app/notify.py` (`EVENTS`) | No automated test | Only the five scan, finding and risk-acceptance events and the test event exist. |

#### A.3.10 Finding continuity (FND)

| Req ID | Requirement | Status | Design ref | Implementation evidence | Verification evidence | Notes |
|---|---|---|---|---|---|---|
| FND-01 | (M) A definitions update never splits a finding: each finding carries `rule_ref` and is matched on target, test class, `rule_ref`, endpoint and param. | Partially implemented | §4.3, §5.1 | `api/app/scanning/runner.py` (`_find_existing`, `_rule_keyed`, `_RULE_KEYED_ENGINES`); `api/app/scanning/checks.py` (`check_banner_disclosure`: CVE findings filed under `CWE-1395`) | `api/tests/test_review_store.py::test_a_cwe_added_by_an_update_keeps_the_finding_and_its_triage`; `api/tests/test_scan_engine.py::test_changing_a_rule_cwe_keeps_the_same_finding`; `api/tests/test_apk_api.py::test_changing_a_rules_cwe_keeps_the_finding_and_its_history` | There is no `rule_ref`. When the fingerprint (target, endpoint, param and CWE) is not on file, the runner takes the one finding with the same check, engine, param and place, for every check; outside security headers and the Nuclei, ZAP and APK engines the title must match too. Banner CVE findings use param `banner:<product>` and a fixed CWE, so a CWE that NVD reassigns does not touch them. A title and CWE change together on a check whose title must match would still split the finding. |
| FND-02 | (M) On re-detection, severity (unless a human confirmed it), CVSS, CVE IDs, evidence, remediation and references follow the definitions; title and description stay as first reported. | Partially implemented | §4.3 | `api/app/scanning/runner.py` (`upsert_findings`, `_refresh`) | `api/tests/test_review_store.py::test_a_priority_a_person_chose_and_a_confirmed_severity_stand`; `api/tests/test_apk_api.py::test_a_human_confirmed_severity_survives_the_next_build`; `api/tests/test_review_store.py::test_a_description_that_names_what_was_seen_follows_the_evidence` | Every listed field follows and the title stays. The description is replaced on re-detection (OI-40). |
| FND-03 | (M) Suppression rules store `rule_ref` and match on it with test class and param, instead of the exact title and CWE. | Not implemented | §4.3, §5.1, §10 (LIM-30) | None: `api/app/suppressions.py` (`_matching`, `_describes`, `create_rule`) still match test class, CWE, param and exact title | No automated test | A vendor that rewords a rule's title lets new findings through a false-positive rule (AC-16). |
| FND-04 | (M) A finding not reported again because an update removed, disabled or changed its rule is not marked fixed, and the retest says why. | Partially implemented | §4.3 | `api/app/findings_scope.py` (`could_reobserve`, `_asked_about`, `latest_run`); `api/app/scanning/runner.py` (`_absent_templates`); `api/app/scanning/retest.py` (`_narrowed`, `_is_the_finding`) | `api/tests/test_review_store.py::test_a_rule_or_probe_switched_off_does_not_make_its_findings_gone`; `api/tests/test_review_wiring.py::test_a_nuclei_run_records_the_templates_of_earlier_findings_it_did_not_have`; `api/tests/test_review_flow.py::test_a_retest_of_a_path_no_longer_in_the_lists_is_no_verdict`; `api/tests/test_triage.py::test_a_retest_does_not_close_a_header_finding_because_its_rule_was_edited` | Scans: such a finding reads "not checked", never "no longer observed" (header rule off or removed, probe path removed, Nuclei template gone from the library). Retests: a removed probe path gives no verdict, with the reason; a header rule whose CWE changed still reproduces. By code reading, a retest of a header finding whose rule is switched off or removed closes it as fixed (OI-48). |

**Sources:** `api/app/offline/agent.py`, `api/app/offline/updates.py`, `api/app/offline/online.py`, `api/app/offline/packages.py`, `api/app/offline/package.py`, `api/app/offline/bundle.py`, `api/app/offline/defs.py`, `api/app/offline/license.py`, `api/app/offline/service.py`, `api/app/offline/trust.py`, `api/app/routers/offline.py`, `api/app/routers/system.py`, `api/app/routers/apk.py`, `api/app/entitlements.py`, `api/app/audit.py`, `api/app/notify.py`, `api/app/suppressions.py`, `api/app/findings_scope.py`, `api/app/scan_config_history.py`, `api/app/models.py`, `api/app/config.py`, `api/app/scanning/runner.py`, `api/app/scanning/retest.py`, `api/app/scanning/header_rules.py`, `api/app/scanning/wordlists.py`, `api/app/scanning/cve_feed.py`, `api/app/scanning/nuclei.py`, `api/app/scanning/checks.py`, `api/app/scanning/dispatch.py`, `api/app/apk/rules.py`, `web/src/features/system/OfflinePage.tsx`, `web/src/features/system/ScanConfigurationPage.tsx`, `web/src/features/system/SourceBadge.tsx`, `web/src/features/licensing/LicenseBanner.tsx`, `web/src/features/licensing/notice.ts`, `web/src/lib/nav.ts`, `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`

### A.4 Non-functional requirements

Requirements §9 applies to both products. A requirement that binds only the Update Server is marked Not applicable here.

| Req ID | Requirement | Status | Design ref | Implementation evidence | Verification evidence | Notes |
|---|---|---|---|---|---|---|
| NFR-01 | Security: nothing unsigned is used in production and development keys are refused; TLS 1.2 or later; instance tokens encrypted at rest; defensive unpacking, YAML and regular expressions; pinned upstream sources; no scan data on the Update Server. | Implemented | §7.5, §7.7, §7.8 | `api/app/offline/trust.py` (`trusted`, `problem`); `api/app/main.py` (`create_app`); `api/app/offline/online.py` (`_store_token`, `_stored_token`, `problem`); `api/app/crypto.py` (`encrypt_bytes`); `api/app/offline/bundle.py` (`verify`); `api/app/offline/defs.py` (`safe_load`) | `api/tests/test_trust.py::test_the_development_key_must_be_asked_for_and_only_in_development`; `api/tests/test_startup_guards.py::test_the_app_does_not_start_on_a_bad_key_or_the_development_vendor_key`; `api/tests/test_online_activation.py::test_the_address_must_be_https_outside_development`; `api/tests/test_offline.py::test_bundle_signature_is_checked_before_content_is_read` | RiftScope parts only. Every vendor license, bundle, package and catalog must verify against a trusted key; Nuclei templates an operator uploads or mounts are operator content and are not signed (OVR-02). The instance token is stored Fernet-encrypted under a key derived from `RS_SECRET_KEY`. TLS 1.2 is the library default (OI-44). No vendor regular expression runs (DEF-07). Pinned upstream sources and the server's data scope are not applicable to RiftScope; see US-TSD Appendix A. |
| NFR-02 | Reliability: an update never interrupts a running scan; a failed update leaves the previous set active; an instance always has a valid set; RiftScope keeps working and retries when the server is unreachable. | Implemented | §4.8, §8.3 | `api/app/offline/agent.py` (`tick_in_background`, `backoff_seconds`); `api/app/offline/packages.py` (`apply`, `_place`, `layer`); `api/app/scanning/runner.py` (`_run_scan`) | `api/tests/test_online_updates.py::test_a_vendor_that_cannot_be_reached_changes_nothing`; `api/tests/test_update_agent.py::test_a_failed_check_is_remembered_and_backs_off`; `api/tests/test_update_agent.py::test_the_executor_loop_makes_the_check_in_a_thread_of_its_own`; `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed` | A check runs in a thread of its own, so the executor loop keeps carrying the kill switch and Stop. A refused package leaves the release in use, and the built-in rules are the floor. No automated test activates a release during a running scan (OI-51). |
| NFR-03 | Performance targets: full `cve-db` ≤ 150 MB compressed, daily delta ≤ 5 MB, validate and activate a full `cve-db` ≤ 2 minutes, CVE lookup ≤ 5 ms at p95, activate a rule package ≤ 10 seconds. | Partially implemented | §8.1 | `api/app/scanning/cve_feed.py` (`CveFeed`, `load_path`) | `api/tests/test_cve_feed.py::test_the_index_gives_the_answers_a_full_pass_gave`; `api/tests/test_cve_feed.py::test_the_same_question_is_answered_once` | Each loaded feed builds an in-memory index at its first question and remembers answers; there is no SQLite index (D10), and each scan, retest and APK analysis loads the whole file. No measurement against these targets exists at this build. Package sizes are server-side. |
| NFR-04 | Availability of the Update Server: catalog and downloads at 99.9 % a month, served from a CDN; pipeline recovery within 24 hours. | Not applicable | — | — | — | Not applicable to RiftScope; see US-TSD Appendix A. |
| NFR-05 | Scale: 10,000 instances checking every 6 hours without strain; jitter and the CDN absorb release peaks. | Not applicable | — | — | — | Not applicable to RiftScope; see US-TSD Appendix A. RiftScope's share is the ±10 % jitter on the check interval (`api/app/offline/agent.py` `INTERVAL_JITTER`, UPD-03). |
| NFR-06 | Privacy and terms: data minimized as in UPD-07 and documented; status reports kept 13 months or less; third-party attribution and terms ship with packages and are shown in the product. | Partially implemented | §4.8, §6.2 | `api/app/offline/updates.py` (`report`); `web/src/features/system/OfflinePage.tsx` (`vendorContact`, `SENT`) | `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back`; `web/src/features/system/OfflinePage.test.tsx::"says what the last check did, and switches automatic on only after saying what it sends"` | Data is minimized and the page says what is sent. Attribution and terms of third-party content (including the NVD notice) are neither read from packages nor shown. Report retention and legal review are server-side or business decisions (US-TSD Appendix A; D13, D15). |
| NFR-07 | Compatibility: v1 bundles and licenses accepted for at least two releases after v2 ships; definitions support window as in PKG-07. | Implemented | §6.4 | `api/app/routers/offline.py` (`_import_any`); `api/app/offline/service.py` (`import_bundle_file`); `api/app/entitlements.py` (`from_license`) | `api/tests/test_definitions.py::test_a_v1_bundle_still_imports`; `api/tests/test_entitlements.py::test_licenses_from_before_editions_keep_their_meaning` | v1 bundles and v1 licenses are accepted at this build. "Two releases after v2" is a release-policy commitment that one build cannot show. The support window is PKG-07 (Not implemented). |
| NFR-08 | Testability: RiftScope CI runs an end-to-end test against a stub Update Server covering install, delta, validation failure, rollback, revocation, entitlement refusal, offline import and finding continuity. | Partially implemented | §8.5 | `api/tests/test_online_updates.py` (`Vendor`); `.github/workflows/ci.yml` (job `api`, step "Pytest") | `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back`; `api/tests/test_online_updates.py::test_a_check_applies_the_vendors_revocations`; `api/tests/test_online_updates.py::test_a_release_from_after_the_update_subscription_is_refused`; `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed`; `api/tests/test_review_store.py::test_a_cwe_added_by_an_update_keeps_the_finding_and_its_triage` | CI runs an in-process stub Update Server (`httpx.MockTransport`) for install, revocation, entitlement refusal and signature and hash refusal; bundle tests cover offline import and validation failure; store tests cover finding continuity. Not covered: deltas and admin rollback, which do not exist, and a networked end-to-end run. |

**Sources:** `UpdateServer/docs/requirements/scan-definitions-and-updates.md` §9; `api/app/offline/trust.py`; `api/app/main.py`; `api/app/offline/online.py`; `api/app/crypto.py`; `api/app/offline/agent.py`; `api/app/offline/packages.py`; `api/app/scanning/cve_feed.py`; `api/app/offline/updates.py`; `web/src/features/system/OfflinePage.tsx`; `api/uv.lock` (httpx 0.28.1); `api/Dockerfile` (Python 3.12 image); `deploy/Dockerfile.api` (Python 3.13 image); `.github/workflows/ci.yml`

### A.5 Acceptance scenarios

Each row restates the scenario of requirements §10 in one line. Status says whether the documented build would pass it.

| Req ID | Requirement | Status | Design ref | Implementation evidence | Verification evidence | Notes |
|---|---|---|---|---|---|---|
| AC-01 | In `automatic` mode with an entitled license, a new `cve-db` on `stable` is downloaded as a delta, verified, validated and activated within one interval; new scans record the new set, running scans finish on the old one, and the audit log shows `definitions.activate`. | Partially implemented | §4.3, §4.8 | `api/app/offline/agent.py` (`claim`, `run_claimed`); `api/app/offline/updates.py` (`check`); `api/app/scanning/runner.py` (`_run_scan`) | `api/tests/test_update_agent.py::test_a_new_release_installs_without_anyone_pressing_a_button` | Met: the release installs within one interval after verification and validation, and running scans keep what they loaded at start. Not met: deltas (a full package is fetched), the set recorded on scans (AUD-02), and the audit action name (`definitions.install`). |
| AC-02 | On an air-gapped install, an admin uploads a v2 bundle built for the license: newer packages are verified and activated, unentitled ones skipped with `entitlement`, and no network connection is attempted. | Partially implemented | §4.8, §4.9 | `api/app/offline/packages.py` (`import_file`, `apply`); `api/app/offline/online.py` (`base_url`) | `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone`; `api/tests/test_update_agent.py::test_air_gapped_or_no_server_is_off_whatever_was_chosen` | Met for the release-date rule, and an air-gapped install makes no call. A package outside the license's package list or modules is not refused by RiftScope (LIC-12). |
| AC-03 | With `updates.until` 2027-06-30, importing a `cve-db` released 2027-07-15 is refused with `entitlement`; scans continue on the installed release; the UI shows "Frozen". | Partially implemented | §4.8, §4.9 | `api/app/offline/packages.py` (`_install_one`) | `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone`; `api/tests/test_entitlements.py::test_bundles_need_updates_and_freeze_at_the_update_end` | The refusal and the freeze are met, and the message says the package was released after the subscription ended. There is no "Frozen" status (UPD-06, UI-02). |
| AC-04 | As AC-03, with the system clock set back to 2027-06-01: same result, because only signed dates count. | Implemented | §4.9, §7.5 | `api/app/offline/packages.py` (`_install_one`) | No automated test changes the clock for a package import; `api/tests/test_offline.py::test_clock_set_back_does_not_revive_a_license` covers the license | The rule compares the package's signed `released_at` with the license's signed update end; no clock is read (OI-51). |
| AC-05 | As AC-03, in `automatic` mode: after the vendor renews the license, the agent fetches it, then installs the latest `cve-db`, as a full package if no delta chain covers the gap. | Implemented | §4.8, §4.9 | `api/app/offline/updates.py` (`check`, `_refresh_license`, `_entitled`) | `api/tests/test_update_agent.py::test_a_renewed_license_arrives_with_an_automatic_check`; `api/tests/test_online_updates.py::test_a_renewed_license_arrives_with_the_check` | The license is refreshed before the catalog is read, and the new update end applies in the same check. Packages are always full. No single test combines a renewal with installing a release that was refused before (OI-51). |
| AC-06 | A package whose signature or a file hash does not verify is rejected (`signature` or `hash`); nothing reaches the store, the previous set stays, and an audit entry and an admin notification are created. | Partially implemented | §4.8, §4.10, §7.6 | `api/app/offline/packages.py` (`_install_one`, `_refusal`); `api/app/offline/agent.py` (`audit_results`) | `api/tests/test_definitions.py::test_a_bundle_signed_with_another_key_is_refused`; `api/tests/test_definitions.py::test_a_tampered_package_is_refused`; `api/tests/test_online_updates.py::test_a_download_that_is_not_the_listed_file_is_refused_on_its_own` | All met except the admin notification (AUD-04). |
| AC-07 | When the vendor revokes the active `web-rules`, the next catalog fetch reactivates the newest retained release that is not revoked, admins are notified, and `definitions.rollback` is recorded with "revoked by vendor"; an air-gapped install applies it with any later bundle. | Partially implemented | §4.8, §7.6 | `api/app/offline/packages.py` (`_withdraw`, `withdraw`); `api/app/offline/agent.py` (`audit_results`) | `api/tests/test_online_updates.py::test_a_check_applies_the_vendors_revocations`; `api/tests/test_definitions.py::test_an_older_release_is_refused_and_a_withdrawn_one_falls_back` | The fallback is met online and by bundle, down to the built-in rules when nothing is retained. It is recorded as `definitions.revoked`, with the vendor's reason and the version now in use (OI-46). No notification is sent. |
| AC-08 | A package that passes the signature checks but fails its fixture self-test is not activated; the status shows Update failed: validation, and the error code goes to the Update Server. | Not implemented | §4.8, §10 (LIM-37) | `api/app/offline/packages.py` (`_validate`); `api/app/offline/updates.py` (`report`) | `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed` (parse failures only) | Fixtures are not run (DEF-10), so such a package would install. Content that cannot be parsed is refused with `validation`, and the code is reported to the server. |
| AC-09 | An admin raised `hdr.content-security-policy` to `high`; a `web-rules` update that changes only description and CVSS keeps `high` and applies the rest with no drift flag; a vendor severity change would raise the flag. | Implemented | §4.8 | `api/app/scanning/header_rules.py` (`merged`, `drift`) | `api/tests/test_definitions.py::test_an_override_keeps_its_fields_and_follows_the_vendor_on_the_rest` | The test is this scenario. The rule is keyed `content-security-policy`, not `hdr.content-security-policy` (DEF-03). |
| AC-10 | With the engine below a package's `min_engine`, the catalog offers the newest compatible version, or none outside the support window, and the UI says an engine upgrade is required. | Partially implemented | §4.8, §6.4 | `api/app/offline/updates.py` (`check`); `api/app/offline/packages.py` (`_install_one`) | `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone` | RiftScope sends its version (`X-RiftScope-Engine`) and the server chooses. An incompatible package is refused with `engine` and "Upgrade RiftScope to receive newer definitions", shown per package. There is no out-of-window message (PKG-07). |
| AC-11 | With `cve-db` sequence 412 installed, importing sequence 405 is refused with `downgrade`, unless it is an audited admin rollback (ACT-06). | Implemented | §4.8 | `api/app/offline/packages.py` (`_standing`) | `api/tests/test_definitions.py::test_an_older_release_is_refused_and_a_withdrawn_one_falls_back` | The rollback exception does not exist (ACT-06). |
| AC-12 | A generated report lists the definition set of every included scan and APK analysis, and each CVE finding shows the `cve-db` version that matched it. | Not implemented | §4.7, §10 (LIM-29) | None | No automated test | Depends on AUD-02 and UI-04. |
| AC-13 | With no license installed, the instance runs on the baseline, online updates are unavailable, and a file import is refused with `entitlement`. | Implemented | §4.8, §4.9 | `api/app/entitlements.py` (`EDITION_FEATURES`, `require_feature`); `api/app/routers/offline.py` (`import_bundle`, `check_for_updates`) | `api/tests/test_entitlements.py::test_bundles_need_updates_and_freeze_at_the_update_end`; `api/tests/test_online_updates.py::test_only_an_admin_with_a_license_for_updates_checks` | The refusal code is `feature` (`content.updates`), not `entitlement` (OI-41). The baseline is the constants in code (ACT-07). |
| AC-14 | In `automatic` mode, captured requests to the Update Server contain only the UPD-07 fields. | Implemented | §4.8, §6.2, §7.7 | `api/app/offline/updates.py` (`check`, `report`); `api/app/offline/online.py` (`register`) | `api/tests/test_update_agent.py::test_a_new_release_installs_without_anyone_pressing_a_button`; `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back` | The tests assert the keys of the status report and of the registration. By code reading, the license and package requests carry only the bearer token, and the catalog request carries the bearer token and the engine header. The report adds `mode` (OI-45). |
| AC-15 | A `cve-db` update that changes a CVE's CWE updates the same banner finding at the next scan: no second finding, history kept. | Implemented | §4.3 | `api/app/scanning/checks.py` (`check_banner_disclosure`); `api/app/scanning/runner.py` (`_find_existing`) | No automated test for this exact case; `api/tests/test_review_store.py::test_a_cwe_added_by_an_update_keeps_the_finding_and_its_triage` covers a CWE change on a Nuclei finding | The banner finding's fingerprint does not contain the CVE's CWE (param `banner:<product>`, CWE fixed), so it does not change. The mechanism is not `rule_ref` (FND-01; OI-51). |
| AC-16 | A suppression rule marks a header finding false positive; after a `web-rules` update rewords the rule's title, a new finding for the same missing header is suppressed too. | Not implemented | §4.3, §10 (LIM-30) | None: `api/app/suppressions.py` (`_describes`) matches the exact title | No automated test | The reworded finding does not match the rule (FND-03). |

**Sources:** `UpdateServer/docs/requirements/scan-definitions-and-updates.md` §10; `api/app/offline/agent.py`; `api/app/offline/updates.py`; `api/app/offline/packages.py`; `api/app/offline/online.py`; `api/app/entitlements.py`; `api/app/routers/offline.py`; `api/app/scanning/header_rules.py`; `api/app/scanning/checks.py`; `api/app/scanning/runner.py`; `api/app/suppressions.py`

### A.6 Coverage summary

#### A.6.1 Counts by status

| Group | IDs | Implemented | Partially implemented | Not implemented | Not applicable |
|---|---|---|---|---|---|
| DEF: definition format | 10 | 3 | 4 | 3 | 0 |
| PKG: packages, versions and signing | 9 | 2 | 5 | 2 | 0 |
| UPD: update agent | 11 | 4 | 4 | 3 | 0 |
| ACT: activation, rollback and scans | 8 | 2 | 4 | 2 | 0 |
| LIC: license and entitlement | 12 | 6 | 4 | 2 | 0 |
| OVR: operator configuration and overrides | 7 | 2 | 5 | 0 | 0 |
| OFF: offline and air-gapped | 5 | 3 | 0 | 2 | 0 |
| UI: user interface | 6 | 3 | 1 | 2 | 0 |
| AUD: provenance, audit and notifications | 4 | 1 | 1 | 2 | 0 |
| FND: finding continuity | 4 | 0 | 3 | 1 | 0 |
| **Requirements §7, total** | **76** | **26** | **31** | **19** | **0** |
| NFR: non-functional requirements | 8 | 3 | 3 | 0 | 2 |
| AC: acceptance scenarios | 16 | 7 | 6 | 3 | 0 |
| Non-negotiable invariants | 4 | 4 | 0 | 0 | 0 |

By priority, the 60 must (M) requirements of §7 are 24 Implemented, 29 Partially implemented and 7 Not implemented (DEF-07, ACT-06, UI-02, UI-04, AUD-02, AUD-04, FND-03). Of the 14 should (S) requirements, 2 are Implemented, 2 Partially implemented and 10 Not implemented. Both could (C) requirements (UPD-11, OFF-05) are Not implemented.

#### A.6.2 Identifier check

A `python3` script read the requirements document and this appendix. It took the IDs of §7 from the bold `**<ID> (M|S|C)**` markers, those of §9 from the bold `**NFR-NN` markers, and those of §10 from the first column of its table. It then took the ID in the first column of every row of A.3 to A.5.

- Requirements document: 76 IDs in §7 (DEF 10, PKG 9, UPD 11, ACT 8, LIC 12, OVR 7, OFF 5, UI 6, AUD 4, FND 4), 8 in §9 and 16 in §10, with no repeats.
- This appendix: 100 rows in A.3 to A.5, 100 distinct IDs.
- Missing: none. Extra: none. Repeated: none. Result: passed.
- The priority shown for each §7 ID matches the requirements document (60 M, 14 S, 2 C).

#### A.6.3 Most important gaps

1. **No provenance on results.** No definition set is stored on a scan or an APK analysis, and no rule reference on a finding; reports show neither (AUD-02, UI-04, AC-12, LIM-29; the set ID of PKG-05 exists only in the status report). Nobody can tell afterwards which release produced a result.
2. **No stable rule identity for findings and false-positive rules.** Findings keep their identity through CWE changes by a different mechanism (FND-01), but suppression rules still match the exact title (FND-03). A vendor that rewords a rule's title brings back findings marked false positive (AC-16, LIM-30).
3. **No admin rollback and no pinning.** Retained releases serve only as fallbacks after a vendor revocation (ACT-06, UPD-10, LIM-28). A bad release that the vendor has not revoked can be replaced only by a newer one.
4. **No self-test before activation.** Fixtures are not run and the CVE index is not built at install (DEF-10, ACT-02, AC-08, LIM-37). A package that parses but holds wrong rules installs; the remaining safeguards are the vendor's pipeline and revocation.
5. **No definitions status for users and no notifications.** There is no Out of date or Frozen state, no badge or banner for every user, and no notification of failures, revocations, staleness or the end of a subscription (UPD-06, UI-02, AUD-04, LIC-08, LIM-38). An update that fails while nobody watches is visible only on the Admin page.
6. **Detection content still in code.** Six of the nine kinds and two of the seven packages are not read: secret patterns, library and page signatures, the check catalog, taxonomy and remediation guides change only with a RiftScope release (DEF-02, DEF-07, DEF-08, PKG-01, LIM-21, LIM-39).
7. **A retest can close a finding whose rule was switched off or removed** (FND-04, OI-48). Scans handle this case; retests of header findings do not.
8. **One key set for licenses and content.** There is no root key or key list (PKG-09, LIM-32); rotating the vendor key means re-signing licenses and content alike.
9. **Client-side entitlement is coarse.** RiftScope enforces the `content.updates` feature and the release-date rule, not the license's package list or modules; it relies on the Update Server for those (LIC-03, LIC-12, AC-02).

**Sources:** this appendix (A.3 to A.5); `UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§7, §9, §10)

### A.7 Appendix A open items

Open items raised while building this appendix are listed in Appendix C as OI-38 to OI-51.

## Appendix B. Glossary

| Term | Definition |
|---|---|
| Activation | Binding a license to one installation. The installation's activation request goes to the vendor, who returns an activation key; an installation that can reach the Update Server can do the same with **Activate online**. A license that requires activation works for 30 days after it is first installed |
| Activation key | The license re-signed by the vendor with `instance` set to one installation, delivered as an `RSK1-…` key and as a `.riftlicense` file |
| Activation request | An `RSR1-…` text that an installation produces for offline activation. It is not signed; a CRC-32 catches typing errors |
| Admission control | The limit on how many requests one API process serves at once, with a bounded queue and `503` answers beyond it (`app.admission`) |
| Air-gapped | An installation with no route to the vendor. `RS_AIR_GAPPED=true` marks it: RiftScope then makes no call to the Update Server and refuses a hosted AI model |
| API token | A personal bearer token (`rs_…`) that lets automation act as its owner, optionally read-only, and never approve or grant |
| apktool | A third-party decompiler for Android resources and manifests, run in the APK deep analysis |
| APK deep analysis | The background stages after an APK upload: MobSF, decompiling with jadx and apktool, and an AI code review |
| Argon2id | A memory-hard password hashing function; RiftScope hashes passwords with it |
| Audit log | The append-only, hash-chained record of security-relevant actions (§7.6) |
| Authorization gate | The single decision (`app.gate`) whether a target may be acted on: ready, verified, in an active project with a signed RoE, inside the authorization window |
| Authorization window | The start and end time of a project within which its targets may be scanned |
| Bundle | A signed `.riftbundle` archive of definitions content imported by file. Version 1 carries content feeds; version 2 carries definition packages built for one license |
| Catalog | The Update Server's list of definition releases offered to an installation; its format is in US-TSD §6 |
| Client viewer | The `ClientViewer` role: pinned to one organization, with read-only access to that organization's projects, findings, reports and documents |
| Clock high-water mark | The latest date an installation has observed (`system_state.clock_high_water`); license expiry is judged against the later of it and the wall clock |
| Community | The edition an installation runs as when no license is in force: 2 tester seats, 5 active targets, 1 concurrent scan |
| `CONNECT` tunnel | The HTTP method by which a client asks a proxy for a raw TCP tunnel, used for HTTPS; the proxy then sees only the host and port |
| Container (`C-NN`) | A service of the compose deployment: `C-01 db`, `C-02 api`, `C-03 worker`, `C-04 mobsf`, `C-05 web` |
| CSP | Content Security Policy: a response header that restricts what a web page may load and run |
| CSRF | Cross-site request forgery: a foreign page making the browser send a state-changing request with the user's cookie |
| Dead-man's switch | An executor ending its own running scans when it has not been able to read the kill switch and stop requests for `RS_SCAN_SIGNAL_GRACE_SECONDS` |
| Definitions | Detection content that changes without a code release: probe lists, security-header rules, Nuclei templates, the CVE database and APK rule classification |
| Definition package | One versioned, signed content domain (`cve-db`, `web-rules`, `probe-lists`, `apk-rules`, `nuclei-templates`), installed from a v2 bundle or from the Update Server |
| Destructive testing | Tests that modify data or attack a target (injection, brute force, upload abuse). They need the two-key destructive authorization; in this build the classes are stubs |
| Development key | The Ed25519 vendor key whose private half is in the repository (`deploy/dev-keys/`); trusted only in a development environment, on request |
| DNS rebinding | An attack in which a name resolves to an allowed address when checked and to an internal address when connected; prevented by connecting only to the vetted address |
| Edition | The license's feature and limit set: Community, Standard, Professional or Enterprise |
| Egress policy | The deny-by-default rules that decide each scan connection: host, port, authorization window and resolved address (`app.scanning.policy`) |
| Egress proxy | The per-scan forward proxy through which Nuclei and ZAP must send their traffic, applying the egress policy (`app.scanning.egress_proxy`); also called the scope proxy |
| Embedded mode | `RS_SCAN_WORKER=embedded`: the API process runs scans in its own threads |
| Entitlement | What the license in force allows: features and limits, computed in `app.entitlements` |
| Evidence | Request and response excerpts stored with a finding, redacted before storage |
| Executor (scan executor) | The process that runs scans: `C-03 worker` in external mode, `C-02 api` in embedded mode |
| External mode | `RS_SCAN_WORKER=external`: the API only queues approved scans and a worker runs them |
| Fernet | An authenticated symmetric encryption format (AES-128-CBC with HMAC-SHA256) from the `cryptography` library; used for stored secrets |
| Finding | A security issue recorded against a target by a scan, an APK analysis or a person, with a severity, a status and evidence |
| Fingerprint | The identity of a finding used to match it across runs; a retest compares by fingerprint |
| Focus scan | A scan profile limited to the approved functions of an uploaded API specification |
| Four-eyes rule | A requirement that a second person approve: always for ownership letters, and for scans when the `second_approver` policy asks for it |
| Grace period | The days an expired license keeps working (default 14) before the installation runs as Community |
| Hash chain | A sequence in which each entry's hash covers the previous entry's hash, so changing one entry breaks every later link |
| Heartbeat | The row an executor writes to `scan_executors` on every poll, which shows that it is alive |
| HKDF | HMAC-based key derivation function (RFC 5869); RiftScope derives its encryption key from `RS_SECRET_KEY` with HKDF-SHA256 |
| Human-only route | A route that refuses requests authenticated by an API token (`app.deps.require_human`) |
| Installation id | The identifier of one RiftScope installation, `rsi_` followed by 32 hexadecimal characters |
| Intensity | How hard a scan works: `passive`, `active` or `thorough` (`safe` is read as `active`); it sets the default request rate |
| jadx | A third-party decompiler from Android bytecode to Java, run in the APK deep analysis |
| Kill switch | The global halt of all scanning, persisted in `system_state` and checked before every request |
| License | A signed document stating the edition, term, limits and dates, installed as a `.riftlicense` file or an `RSK1-…` license key |
| License key | A license as one pasteable text, `RSK1-…`, carrying the same signed payload as the file |
| MobSF | Mobile Security Framework, a third-party program that `C-04 mobsf` runs for APK deep analysis |
| Mobile app target | A target analysed from its APK; it has no address and is never scanned over the network |
| Nonce fence | The per-call random delimiter around untrusted data in an AI prompt, which the model is told to treat as data only |
| Nuclei | A third-party, template-based scanner run by the executor through the egress proxy |
| Nuclei template screen | The check (`app.scanning.nuclei_screen`) that hands Nuclei only templates that speak HTTP alone, to in-scope ports, with permitted methods |
| OIDC | OpenID Connect: the single sign-on protocol RiftScope supports, with the authorization-code flow and PKCE |
| Organization | A client organization that owns projects; staff can be pinned to one, and a client viewer must be |
| Ownership verification | Proof that the target may be assessed: a DNS TXT record, a well-known challenge file, or a signed letter approved by a second person |
| Permission | A named capability that code checks, such as `scans:run` or `audit:read` |
| PKCE | Proof Key for Code Exchange (RFC 7636), which binds an OIDC authorization code to the client that asked for it; RiftScope uses the `S256` method |
| Preflight | An audited check that asks the authorization gate whether a target is actionable, without sending traffic |
| Profile | What a scan covers: `quick` (High and Critical findings only), `full` or `focus` |
| Project | An engagement for one organization, with its RoE, authorization window, criticality and targets; status `draft`, `active` or `closed` |
| Proposal | A stored suggestion from an AI agent (for example triage, remediation, report text, a scan plan, an APK code review) that a person approves or rejects |
| Read-only token | An API token that may only make `GET`, `HEAD` and `OPTIONS` requests |
| Redaction | Replacing a secret or personal data in captured text with a typed placeholder such as `[REDACTED:bearer_token]` |
| Request budget | The most requests one scan may send (`max_requests_per_scan`) |
| Retest | Re-running the check behind one finding to see whether it is still present |
| Revocation (definitions) | The vendor's withdrawal of a definition release; an installation then falls back to the newest retained release |
| Risk acceptance | A recorded, human-only decision to accept a finding's risk until a date |
| RoE (Rules of Engagement) | The signed document that authorizes the assessment of a project; it must be on file before any target is actionable |
| Role | One of `Admin`, `Lead`, `Tester`, `Developer` and `ClientViewer`, each with a fixed set of permissions |
| Scan | One run of the scan engine against a target, from plan and approval to its end (`completed`, `failed`, `killed`, `cancelled`, `rejected` or `blocked`) |
| Scan configuration | Global scan settings stored in the database (rates, budget, concurrency, engines, approval policy), edited under **System → Scan configuration** |
| Scan plan | The deterministic description of what a scan will do (checks, rate, budget), shown to the approver |
| Schedule | A standing approval to run a scan plan at set times, in UTC |
| Scope | What a scan may reach: the target's host name, its own port plus 80 and 443, within the project's authorization window |
| Seat (tester seat) | A user who can run scans (`Admin`, `Lead`, `Tester`), counted against the license |
| Session version | A per-user counter carried in session tokens; incrementing it revokes all of the user's sessions |
| SSRF | Server-side request forgery: making a server send requests to a destination of the attacker's choosing, such as an internal service |
| STRIDE | A threat classification: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege |
| Suppression rule | A false-positive rule that marks matching new findings as false positives within its scope, never High or Critical ones by itself |
| Target | An address in a project to be assessed (web app, API or host), or a mobile app analysed from its APK |
| Target scan settings | Per-target settings: excluded paths, extra headers, a rate ceiling and an accepted certificate |
| Trust root | The set of vendor public keys trusted to verify licenses and bundles (`app.offline.trust`) |
| Two-key destructive authorization | The project's destructive grant plus the scan's own opt-in, both required before any state-changing request |
| Update agent | The component that decides when RiftScope checks the Update Server for definitions: `off`, `manual` or `automatic` (`app.offline.agent`) |
| Update Server | The vendor-side service that builds, signs and distributes definitions and issues licenses (US-TSD) |
| Vendor key | The vendor's Ed25519 key pair; the private half stays with the vendor (KMS or HSM), the public half verifies in RiftScope |
| Well-known challenge | The token file `/.well-known/riftscope-challenge.txt` used for ownership verification |
| Worker | `C-03 worker`, the process started with `python -m app.worker` that runs scans, schedules and APK deep analysis in external mode |
| ZAP | A third-party web scanner; RiftScope runs its passive scan, one process per scan, through the egress proxy |

**Sources:** `api/app/rbac.py`, `api/app/enums.py`, `api/app/gate.py`, `api/app/offline/license.py`, `api/app/offline/licensekey.py`, `api/app/offline/agent.py`, `api/app/offline/packages.py`, `api/app/scanning/policy.py`, `api/app/scanning/settings.py`, `api/app/scanning/target_settings.py`, `api/app/suppressions.py`, `api/app/redaction.py`, `api/app/ai/prompts.py`, `README.md`, `docs/licensing.md`, `deploy/README.md`

## Appendix C. Open items and discrepancies

Open items of the whole document: OI-01 to OI-19 were raised while writing §1–§6, OI-20 to OI-37 while writing §7–§10 and Appendices B and D, and OI-38 to OI-51 while building Appendix A. OI-52 and OI-53 were raised by the independent review of §7–§10 and Appendices A–D. Items raised later continue the sequence. An item that a later code change resolved keeps its ID and has the type Resolved.

| ID | Type | Description | Sources | Suggested action |
|---|---|---|---|---|
| OI-01 | Discrepancy | `deploy/Dockerfile.api` sets `RS_AIR_GAPPED=true` in the image. The Coolify compose file builds that image and does not override it, so on Coolify **Activate online**, **Check for updates**, automatic updates and `RS_AI_MODE=anthropic` are all unavailable. The Coolify file's comments and the deploy README ("Deploy on Coolify") say they work once `RS_UPDATE_SERVER_URL` or `RS_AI_MODE` is set | `deploy/Dockerfile.api`, `deploy/docker-compose.coolify.yml`, `deploy/README.md`, `api/app/offline/online.py` (`base_url`), `api/app/ai/providers/__init__.py` (`current_mode`) | Set `RS_AIR_GAPPED: "false"` (or pass it through) in the Coolify file, or correct the comments; confirm on a live Coolify deployment |
| OI-02 | Gap | The hosted AI provider imports the optional `anthropic` package, which is in neither `api/pyproject.toml` nor `api/uv.lock`; neither API image installs it, so `RS_AI_MODE=anthropic` fails at the first call ("the 'anthropic' package is required"). The deploy README offers this mode | `api/pyproject.toml`, `api/uv.lock`, `api/app/ai/providers/anthropic.py`, `deploy/README.md` | Add the dependency, or document that hosted mode needs a custom image |
| OI-03 | Discrepancy | With an external worker, C-02 still sends traffic to targets: retests (thread in the API process), test logins and the well-known ownership check. The deploy README ("Network posture") and the `compose.yaml` comments place target egress where the engines run and advise firewalling that container only | `api/app/scanning/retest.py` (`launch_retest`), `api/app/routers/findings.py`, `api/app/routers/targets.py` (`test_target_auth`), `api/app/verification.py`, `deploy/README.md`, `compose.yaml` | Document C-02's target egress in RS-AM (network flows, hardening), or route retests and test logins through the executor |
| OI-04 | Question | The two API Dockerfiles diverge: Python 3.12 against 3.13; `USER` against an entrypoint that drops root; uvicorn without and with `exec`; image defaults `RS_ENV=production`, `RS_AIR_GAPPED=true`, `UV_OFFLINE=1` only in the deploy image. `api/Dockerfile` says it "Mirrors deploy/Dockerfile.api" | `api/Dockerfile`, `deploy/Dockerfile.api` | Decide which image is the reference build and align the other, or record the differences as intended |
| OI-05 | Gap | MobSF is pulled as `opensecurity/mobile-security-framework-mobsf:latest`, not pinned. Builds are not reproducible, and a MobSF release can change the REST behaviour `api/app/apk/mobsf.py` relies on (written against MobSF 4.x) | `compose.yaml`, `deploy/docker-compose.coolify.yml`, `api/app/apk/mobsf.py`, `docs/review-2026-11-12.md` §4 | Pin a version or digest and test it in the CI smoke job |
| OI-06 | Gap | Invariant test gaps: no test drives the database CHECK constraints (`ck_target_ready_verified`, `ck_project_active_has_roe`, `ck_project_destructive_requires_roe`) directly, only through the API; no test asserts that `api/app/ai/` cannot import or reach the scan transport, scope proxy or engines | `api/app/models.py`, `api/app/ai/`, `api/tests/` | Add a constraint test and an import-boundary test |
| OI-07 | Gap | No time-based retention exists. Scan request logs, notification deliveries, reports, documents, AI proposals, license records, verification attempts and inactive v1 bundle directories grow until the project, target or channel is deleted | `api/app/models.py`, `api/app/routers/projects.py`, `api/app/offline/service.py`, `docs/review-2026-11-12.md` §4 | Decide retention per data class (RS-TSD §10, RS-AM §9) |
| OI-08 | Gap | `RS_SECRET_KEY` cannot be rotated without loss: there is no re-encryption tool and no support for an old key beside a new one. Target credentials, webhook secrets, tracker tokens and the Update Server instance token become unreadable (§5.4) | `api/app/crypto.py`, `api/app/target_auth.py`, `api/app/notify.py`, `api/app/trackers/service.py`, `api/app/offline/online.py` | Provide a re-encryption command, or document the re-entry procedure in RS-AM §9.7 |
| OI-09 | Discrepancy | README "Repository layout" lists `compose.yaml` as `web + api + db` and `features/` as `auth, users`; the code has five services and 15 feature folders. README "Build phases" still marks Phase 0 "(current)" | `README.md`, `compose.yaml`, `web/src/features/` | Update the README |
| OI-10 | Discrepancy | `docs/REVIEW.md` §3 says a separate worker has no heartbeat and lists heartbeat and takeover as "Not started". The code has a heartbeat (`scan_executors`), a reaper and a duplicate-ID refusal | `docs/REVIEW.md`, `api/app/scanning/monitor.py`, `api/app/worker.py` (`other_worker_problem`) | Mark the heartbeat resolved; takeover is still not built (`LIM-27`) |
| OI-11 | Discrepancy | The requirements document §3 ("RiftScope today", checked at commit `3005828`) no longer describes the documented build: for example "Nothing is enforced while unlicensed", "Any validly signed bundle installs on any instance", "There is no rollback", "`RS_AIR_GAPPED` only informs the UI". Its Appendix B.2 shows catalog revocations keyed `name`; RiftScope reads, and the Update Server writes, `package` | `UpdateServer/docs/requirements/scan-definitions-and-updates.md` §3, Appendix B.2, `UpdateServer/server/app/services/instances.py`; `api/app/entitlements.py`, `api/app/offline/packages.py`, `api/app/offline/updates.py` (`read_catalog`) | Mark §3 as historical and correct the Appendix B.2 example |
| OI-12 | Discrepancy | `ScanStatus.QUEUED` is commented "retained for back-compat" but the dispatcher uses it actively; `TargetStatus.RETIRED` is defined but no code sets it | `api/app/enums.py`, `api/app/scanning/dispatch.py` | Correct the comment; implement or remove `retired` |
| OI-13 | Question | The default approval policy is `second_approver = "off"`: the person who planned a scan may approve it. Four-eyes approval is opt-in in Scan configuration | `api/app/scanning/settings.py`, `api/app/routers/scans.py` (`approve_scan`) | Confirm the default is intended and record the decision (§9) |
| OI-14 | Unverified | The engine version is the constant `0.1.0` in `api/app/__init__.py` (and in `pyproject.toml` and `package.json`). Packages are filtered and refused by it (`min_engine`, `max_engine`, `X-RiftScope-Engine`). No release rule says when it changes; a package with `min_engine` above `0.1.0` (the requirements example uses `1.3.0`) is refused with `engine` | `api/app/__init__.py`, `api/app/offline/package.py`, `api/app/offline/updates.py`, `UpdateServer/docs/requirements/scan-definitions-and-updates.md` Appendix B.1 | Define the engine-versioning rule for releases and check it against US-TSD §6.5 |
| OI-15 | Unverified | Statements about these integrations rest on code reading and fakes only: Jira and GitHub against the real services, SMTP implicit TLS (port 465), real chat webhooks, the AI providers, OIDC against a real identity provider, and two workers running at once (`docs/REVIEW.md` §3, "Not exercised against the real thing") | `docs/REVIEW.md`, `api/app/trackers/jira.py`, `api/app/trackers/github.py`, `api/app/notify.py`, `api/app/ai/providers/`, `api/app/routers/oidc.py` | Run live acceptance tests and record them in Appendix D |
| OI-16 | Discrepancy | In `deploy/docker-compose.offline.yml` the `environment:` entries for `RS_PUBLIC_URL`, `RS_CORS_ORIGINS`, `RS_COOKIE_SECURE`, `RS_DATABASE_URL`, the database's `POSTGRES_PASSWORD` and the published port take their values from Compose interpolation (the shell, or a `.env` file in the project directory), and `environment:` takes precedence over `env_file:`. Values set only in `deploy/offline.env`, as deploy README §3 instructs, are therefore not used for these keys, and the defaults (`http://localhost:8080`, password `riftscope`, port 8080) apply | `deploy/docker-compose.offline.yml`, `deploy/offline.env.example`, `deploy/README.md` §3–§4, `docs/review-2026-11-12.md` §4 | Confirm on a live host; drop the duplicated keys or document `--env-file deploy/offline.env` |
| OI-17 | Question | `GET /api/docs` and `GET /api/openapi.json` are served without authentication (FastAPI defaults), so anyone who reaches C-05 can read the full route list | `api/app/main.py` (`create_app`) | Decide whether to keep, protect or disable them in production (§7) |
| OI-18 | Discrepancy | Uploads sent in pieces are staged in the container's temporary directory (`<temp>/riftscope-uploads`), not on a shared volume. `api/app/staging.py` says it "does not matter which worker of the API gets which piece", and the deploy README suggests running more API containers behind `web`; with several API containers the pieces of one upload can reach different containers and the upload fails | `api/app/staging.py` (`root`), `deploy/README.md` (Capacity of the API process), `deploy/nginx.conf` | Stage uploads on the shared content volume, or document that pieces need one API container; confirm live |
| OI-19 | Gap | A Nuclei templates archive uploaded by an administrator is extracted with no limit on its expanded size (only the 300 MB upload cap applies), unlike bundles and packages, whose extraction is held to signed sizes | `api/app/scanning/nuclei.py` (`_extract`, `store_uploaded_archive_file`), `api/app/uploads.py` (`MAX_TEMPLATES_BYTES`) | Bound the extracted size and file count (§7.4) |
| OI-20 | Resolved | `docs/review-2026-11-12.md` (§2.6 and its status table) reports "Reactivating a user brings back their API tokens" as fixed. At `814d332` the code did not revoke tokens on deactivation: `update_user` only incremented `session_version`, and `authenticate` refused a token only while its user was inactive, so reactivating a user re-enabled every unexpired, unrevoked token (`LIM-19`); the module docstring of `app.api_tokens` ("deactivating the user turns every token off") held only while the user stayed inactive. Resolved by `4a246de`, which revokes a user's working tokens on deactivation, and `8dd5ece`, which on reactivation revokes any token that an account disabled before `4a246de` still holds; each revocation is audited as `api_token.revoke` with a `reason` | `docs/review-2026-11-12.md`, `api/app/routers/users.py` (`update_user`), `api/app/api_tokens.py` (`authenticate`, `revoke_all`), `api/tests/test_api_tokens.py` (`test_invalid_revoked_expired_tokens_and_deactivated_users`, `test_disabling_a_user_revokes_their_tokens_and_enabling_them_does_not_bring_them_back`, `test_enabling_an_account_disabled_before_tokens_were_revoked_revokes_them_then`) | None: the review's statement now matches the code |
| OI-21 | Gap | The audit hash chain is plain SHA-256 with no key and no external anchor. The database account that runs the migrations owns `audit_log` and can drop the append-only triggers (the downgrade of migration 0002 does exactly that), then rewrite rows and recompute every later hash; `/api/audit/verify` would report a clean chain. The `app.audit` docstring says such a bypass "would still" be detected, which holds only for partial edits | `api/app/audit.py`, `api/alembic/versions/0002_phase1_engagement_authorization_core.py`, `api/Dockerfile` (start command) | Decide on an anchor (periodic export of the head hash, an HMAC key outside the database, or a least-privilege runtime database role); correct the docstring |
| OI-22 | Unverified | Password-hashing parameters are `argon2-cffi` library defaults (`PasswordHasher()` with no arguments); RiftScope does not pin them and does not rehash when they change. The values in §7.2.1 come from the library's documentation for the locked version 25.1.0, not from repository code | `api/app/security.py`, `api/uv.lock` | Pin the parameters in code and rehash on sign-in when `check_needs_rehash` says so |
| OI-23 | Gap | No automated test covers the browser and API security headers (CSP, `X-Frame-Options`, `nosniff`, `Referrer-Policy`, `Cache-Control: no-store`) or the session cookie's `SameSite=Lax` attribute (`SEC-38`, `SEC-03`) | `deploy/nginx.conf`, `web/nginx.conf`, `api/app/main.py`, `api/app/sessions.py`, `api/tests/` | Add API tests for the middleware headers and cookie attributes, and a CI check of the nginx headers in the `compose` job |
| OI-24 | Gap | No automated test proves the network isolation of MobSF (`mobsf` internal network) or of the database (`data` internal network); the CI `compose` job proves only that the worker reaches MobSF (`SEC-39`) | `compose.yaml`, `deploy/docker-compose.offline.yml`, `.github/workflows/ci.yml` | Add a smoke step that shows MobSF cannot open an outbound connection |
| OI-25 | Gap | The OIDC redirect and callback (PKCE `S256`, state, nonce) have no automated test; only `resolve_sso_user` is tested, and `docs/REVIEW.md` §3 says OIDC was not run against an identity provider (`SEC-06`) | `api/app/routers/oidc.py`, `api/tests/test_oidc.py`, `docs/REVIEW.md` | Add a test against a stub identity provider |
| OI-26 | Gap | Build-time checksum verification has no test; jadx and apktool are downloaded without checksum verification, and MobSF is pulled as `latest` (`SEC-40`, `LIM-16`). `docs/scanner-review-2026-11-13.md` §0 records that the published checksums could not be fetched | `api/Dockerfile`, `deploy/Dockerfile.api`, `compose.yaml`, `docs/scanner-review-2026-11-13.md` | Pin jadx and apktool checksums and a MobSF image digest |
| OI-27 | Gap | The database `CHECK` constraints that back the authorization gate (`ck_target_ready_verified`, `ck_target_verified_evidence`, `ck_project_active_has_roe`, `ck_project_destructive_requires_roe`) are not exercised directly by any test; the gate is tested at the API level (`SEC-12`, `SEC-19`). The same gap is part of OI-06 | `api/app/models.py`, `api/tests/` | Add tests that attempt the forbidden states directly and expect an integrity error |
| OI-28 | Discrepancy | `deploy/README.md` (Network posture) places target traffic where "the engines run (the `worker`, or the `api` without one)". In the code, retests, target test logins and ownership checks run in the API process even when a worker runs scans, so the API container also needs the target allowances and the same egress scrutiny (`LIM-07`). Same discrepancy as OI-03 | `deploy/README.md`, `api/app/routers/findings.py`, `api/app/routers/targets.py`, `api/app/scanning/target_rate.py` | State in `deploy/README.md` and RS-AM that the API also sends traffic to targets |
| OI-29 | Discrepancy | `docs/REVIEW.md` §3 ("Known limits") is partly stale: it says a separate worker has no heartbeat (the code has heartbeats in `scan_executors` and a reaper in `app.scanning.monitor`) and that `PATCH /findings/{id}` accepts a client viewer as assignee (tests require active staff with the triage permission). The heartbeat part repeats OI-10 | `docs/REVIEW.md`, `api/app/scanning/monitor.py`, `api/tests/test_access_control.py` (`test_assignees_are_active_staff_only`, `test_assignees_need_the_triage_permission`) | Update `docs/REVIEW.md` |
| OI-30 | Discrepancy | The Update Server's `README.md` ("Not built yet") says RiftScope has no scheduled update agent and "does not check by itself on a schedule", and the status note in requirements §12 lists "the online agent (7.3)" as not yet built. RiftScope has `off`, `manual` and `automatic` modes, with a check every 6 hours by default in automatic mode | `UpdateServer/README.md`, `UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§12), `api/app/offline/agent.py`, `api/tests/test_update_agent.py` | Update both Update Server documents |
| OI-31 | Discrepancy | `deploy/README.md` §8 describes a key's `key_id` as "SHA-256 of the public key"; the code uses the first 16 hexadecimal characters of the SHA-256 of the PEM encoding | `deploy/README.md`, `api/app/offline/signing.py` (`key_id`) | Correct the README |
| OI-32 | Discrepancy | `deploy/README.md` (Network posture) says "The `data` network is already `internal: true`". That holds for `deploy/docker-compose.offline.yml`; the root `compose.yaml` has no `data` network and puts the database on the default network | `deploy/README.md`, `compose.yaml`, `deploy/docker-compose.offline.yml` | Say which compose file the statement applies to |
| OI-33 | Question | Document uploads are accepted on the declared `Content-Type` alone; the content is not inspected, and the extension map in `ALLOWED_TYPES` is not used (`LIM-26`) | `api/app/documents.py` | Decide whether to check magic bytes or extensions |
| OI-34 | Question | The interactive API documentation (`/api/docs`) and the schema (`/api/openapi.json`) are served without sign-in. Same question as OI-17 | `api/app/main.py` (`create_app`) | Decide whether to disable or protect them in production |
| OI-35 | Unverified | The load-test figures in §8.1 were measured at commit `1dfa8b2` (report §1–§6) and after later fixes at an unnamed commit (report §8), not at the documented build `814d332` | `docs/load-test-2026-11-13.md` | Repeat the ramps on the release build and record its commit |
| OI-36 | Discrepancy | `README.md` (Checks) summarises CI as the listed commands "plus a Docker Compose smoke test"; `ci.yml` also runs `ruff format --check`, a migrations round-trip and the `airgapped-image` job. The README also says CI runs "on every push"; `ci.yml` runs on pushes to `main`, on pull requests and by hand | `README.md`, `.github/workflows/ci.yml` | Update the README summary |
| OI-37 | Gap | The 12-character minimum for passwords of created users and for changed passwords is enforced by schema validation only; no test exercises it (the seeded administrator's check is tested) (`SEC-01`) | `api/app/schemas.py` (`UserCreateIn`, `PasswordChangeIn`), `api/tests/test_auth.py` | Add tests for short passwords on both routes |
| OI-38 | Discrepancy | The requirements document's §12 status note (2026-11-12) lists the online agent (§7.3) and license refresh as not yet built. At commit `814d332` the agent exists, with `off`, `manual` and `automatic` modes, scheduled checks with back-off, license refresh and status reports. The same discrepancy is part of OI-30. | `UpdateServer/docs/requirements/scan-definitions-and-updates.md` §12; `api/app/offline/agent.py`; `api/app/offline/updates.py` | Update the status note in the requirements document. |
| OI-39 | Discrepancy | DEF-09 says an unknown CVE severity counts as high, "as today". The code rates such an entry by its CVSS band, else Medium, and a test asserts that it is not High. | `api/app/scanning/cve_feed.py` (`_severity`); `api/tests/test_cve_feed.py::test_a_severity_nobody_stated_is_not_high` | Product owner decides; then align DEF-09 or the code. |
| OI-40 | Discrepancy | FND-02 says title and description stay as first reported. On re-detection the runner replaces the description with the engine's current one; the title stays. | `api/app/scanning/runner.py` (`_refresh`); `api/tests/test_review_store.py::test_a_description_that_names_what_was_seen_follows_the_evidence` | Product owner decides; then align FND-02 or the code. |
| OI-41 | Discrepancy | LIC-02 names the refusal codes `expired`, `cap` and `module`, and LIC-06 and AC-13 expect `entitlement` for an import on an unlicensed install. The code uses `feature`, `limit` and `entitlement`, and an unlicensed (Community) install is refused an import or a check with HTTP 403 code `feature` (`content.updates`). | `api/app/entitlements.py` (`require_feature`, `assert_limit`); `api/app/offline/service.py` (`LicenseBlock`); `docs/licensing.md` §5; `api/tests/test_entitlements.py::test_bundles_need_updates_and_freeze_at_the_update_end` | Update LIC-02, LIC-06 and AC-13 to the editions contract in `docs/licensing.md`. |
| OI-42 | Discrepancy | PKG-08 says v1 bundle kinds map to the `cve-db`, `nuclei-templates` and `taxonomy` packages. The code keeps v1 bundles in `offline_bundles` and uses whichever of v1 content and the package is dated later; v1 `cwe_owasp` content has no reader. | `api/app/scanning/cve_feed.py` (`active_path`); `api/app/scanning/nuclei.py` (`vendor_templates`); `api/app/offline/bundle.py` (`KINDS`) | Update PKG-08 and MIG-05, or plan the mapping as work in §10. |
| OI-43 | Discrepancy | UPD-05 says workers only read the definition store. With `RS_SCAN_WORKER=external`, any process that executes scans, a worker included, may claim and run the automatic check; one check at a time is still enforced. | `api/app/offline/agent.py` (module docstring, `claim`); `api/app/scanning/dispatch.py` (`ExecutorLoop.tick_updates`) | Decide whether the requirement or the design changes, and state the choice in §4.8. |
| OI-44 | Unverified | UPD-02 and NFR-01: TLS 1.2, the HTTPS proxy and a custom CA bundle come from the defaults of httpx 0.28.1 (`HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `SSL_CERT_DIR`) and Python (3.12 in `api/Dockerfile`, 3.13 in `deploy/Dockerfile.api`), not from a RiftScope setting. No test exercises them, and the compose files do not pass these variables. | `api/app/offline/online.py` (`_client`); `api/uv.lock`; `api/Dockerfile`; `deploy/Dockerfile.api`; `compose.yaml` | Test checks through a proxy and against a private CA; document the variables in RS-AM §5. |
| OI-45 | Discrepancy | UPD-07 lists the channel among the fields a request carries and allows nothing else. RiftScope sends no channel (the server decides), and its status report adds `mode` (whether the check was automatic). `definition_set_id` is listed in requirements Appendix D. | `api/app/offline/updates.py` (`report`, `check`) | Add `mode` to UPD-07, or stop sending it; confirm that channel selection is server-side. |
| OI-46 | Discrepancy | AUD-01 and AC-07 name `definitions.activate`, `definitions.rollback` (reason "revoked by vendor") and `license.refresh`. The code records `definitions.install` (install and activation are one step), `definitions.revoked` with the vendor's reason and the version now in use, `license.install` with `via: update_check`, and a `definitions.check` entry per check. | `api/app/offline/agent.py` (`audit_results`, `_audit_check`) | Align the action names in the requirements or in the code before auditors build queries on them. |
| OI-47 | Question | A perpetual license without `updates.until` has no update end date in RiftScope, so every later release installs. `docs/licensing.md` §7 says the issuer requires `updates.until` for a perpetual term, but RiftScope does not enforce it. | `api/app/entitlements.py` (`from_license`); `docs/licensing.md` §4, §7 | Owner decides whether RiftScope should refuse content updates under such a license, or treat a missing date as no entitlement. |
| OI-48 | Gap | By code reading (not executed), a retest of a security-header finding whose rule is switched off, or removed by a vendor update, uses only the rules in force, does not see the header reported, and closes the finding as verified fixed. FND-04 requires such a finding not to be marked fixed, with the retest saying why. A removed probe-list path is handled (`_narrowed`). | `api/app/scanning/retest.py` (`retest_finding`, `_is_the_finding`, `_finish`); `api/app/scanning/header_rules.py` (`load`) | Make such a retest inconclusive with a reason, and add a test. |
| OI-49 | Question | Requirements Appendix D and SRV-13 have package downloads answer `302` to a short-lived CDN URL. RiftScope's client does not follow redirects and refuses any answer other than `200`. The Update Server at its documented build serves the file directly, so nothing fails today; a move to CDN redirects would break RiftScope downloads. | `UpdateServer/docs/requirements/scan-definitions-and-updates.md` Appendix D; `api/app/offline/online.py` (`_client`); `api/app/offline/updates.py` (`_download`); `UpdateServer/server/app/routers/v1.py` (`download`) | Decide before any CDN change; record the rule in §6.4 and in US-TSD §6. |
| OI-50 | Discrepancy | Requirements Appendix B.2 shows catalog revocations as `{"name", "sequence", "reason"}`. RiftScope reads `package`, which is also what the Update Server emits. The same discrepancy is part of OI-11. | `UpdateServer/docs/requirements/scan-definitions-and-updates.md` Appendix B.2; `api/app/offline/updates.py` (`read_catalog`); `UpdateServer/server/app/services/instances.py` (`_revocations`) | Correct Appendix B.2 of the requirements document. |
| OI-51 | Unverified | Some behaviour marked Implemented rests on code reading, with no test of the exact case: a release activating during a running scan (ACT-03, NFR-02), a clock set back during a package import (AC-04), the `expires_at` fallback for a v1 license (LIC-05), a renewal followed by a release that was refused before (AC-05), and a banner CVE finding across a CWE change (AC-15). | `api/tests/test_definitions.py`; `api/tests/test_update_agent.py`; `api/tests/test_online_updates.py`; `api/tests/test_entitlements.py`; `api/tests/test_review_store.py` | Add targeted tests, then update this matrix. |
| OI-52 | Discrepancy | `docs/load-test-2026-11-13.md` §5 says the test ran on Python 3.13 and that "the images use 3.12". `deploy/Dockerfile.api`, the image of the offline and Coolify deployments, uses `python:3.13-slim`, as it already did at the tested commit `1dfa8b2`; only `api/Dockerfile` uses 3.12. §8.1.3 states both | `docs/load-test-2026-11-13.md`; `api/Dockerfile`; `deploy/Dockerfile.api` | Correct the sentence in the report. |
| OI-53 | Discrepancy | `docs/review-2026-11-12.md` §2 ("Solid") says `HumanOnly` covers "all 15 approval routes". At commit `814d332`, `require_human` guards 19 routes, and `api/tests/test_api_tokens.py` (`HUMAN_ONLY`) pins exactly those 19 (§7.3.4). | `docs/review-2026-11-12.md`; `api/app/deps.py` (`require_human`); `api/tests/test_api_tokens.py` (`HUMAN_ONLY`) | Update the review, or name the test as the authority for the list. |
| OI-54 | Gap | The import boundary of the AI package holds only for direct imports. No module in `api/app/ai/` imports `app.scanning.transport`, `app.scanning.egress_proxy` or `app.scanning.engines`, but the planner agent imports `app.scanning.planner`, which takes constants from `app.scanning.transport` and imports `checks`, `crawl`, `tls_check` and `destructive`, which import the transport as well. No code that sends traffic is called (§2.3.2), but an import-boundary test as proposed in OI-06 would fail unless it is limited to direct imports | `api/app/ai/agents/planner.py`, `api/app/scanning/planner.py`, `api/app/scanning/transport.py` | Move the shared constants out of `app.scanning.transport` and test the full import graph, or record that the boundary covers direct imports only |
| OI-55 | Gap | The root `compose.yaml` passes no `RS_AI_*` setting to `api` or `worker`, and `deploy/docker-compose.coolify.yml` passes only `RS_AI_ENABLED` and `RS_AI_MODE` (not `RS_AI_BASE_URL`, `RS_AI_API_KEY` or `RS_AI_MODEL`). Compose reads `.env` only to fill in the compose file, and `api/.dockerignore` keeps `.env` out of the image, so a value set only in `.env` never reaches the containers and the AI layer stays on the built-in proposer. With a separate worker, the worker runs the APK review stage and needs the same values as the API. `deploy/README.md` ("Deploy on Coolify") says that setting `RS_AI_MODE` with `RS_AI_BASE_URL` or `RS_AI_API_KEY` is enough. Only the offline file passes them, through `env_file` | `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `api/.dockerignore`, `deploy/README.md`, `api/app/config.py` | Pass the `RS_AI_*` settings through to `api` and `worker` in both compose files, or document the edit in RS-AM; confirm Coolify's behaviour on a live deployment |
| OI-56 | Question | The module docstring of `app.verification` says the well-known file must equal the token (`== token`). `check_well_known` accepts any `200` answer whose body, cut to 4,096 characters, contains the token; the DNS check likewise accepts a TXT record that contains it | `api/app/verification.py` (`check_well_known`, `check_dns_txt`) | Security owner decides whether containment is intended; align the docstring or the check |
| OI-57 | Discrepancy | The module docstring of `app.offline.packages` lists the refusal checks with `schema` after `entitlement` and `downgrade`. `_install_one` checks `schema` right after `engine`, before `entitlement` and `downgrade`; §4.8 and IF-43 follow the code | `api/app/offline/packages.py` (`_install_one`) | Correct the docstring |
| OI-58 | Gap | `deploy/Dockerfile.api` builds from the repository root and copies `api/` whole, after it has created the virtual environment. The repository has no root `.dockerignore` (only `api/.dockerignore`, which applies when `api/` is the build context, as in `compose.yaml`). A local `api/.env` (the file `api/.env.example` describes for local development), `api/.venv` and `api/tests` are therefore copied into the deploy image: a local `.venv` is merged over the image's virtual environment, and the settings loader reads `/app/.env` for any `RS_*` value that the environment does not set | `deploy/Dockerfile.api`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `api/.dockerignore`, `api/.env.example`, `api/app/config.py` (`Settings`) | Add a `.dockerignore` for the repository-root build context that excludes `.env`, `.venv` and `tests`; build release images from a clean checkout |
| OI-59 | Question | The kill switch does not stop well-known ownership checks. `_run_check` (`POST /api/targets/{id}/verify/well-known`) consults neither the kill switch nor the gate (the target is not verified yet) and applies only the address categories of `verification.address_allowed`, not the authorization window or the port scope. The kill switch is meant to halt all scanning (`engage_kill_switch`), and retests and test logins are refused while it is engaged | `api/app/routers/targets.py` (`_run_check`, `verify_well_known`), `api/app/verification.py` (`HttpxFetcher`, `address_allowed`), `api/app/routers/system.py` (`engage_kill_switch`) | Owner decides whether ownership checks are refused while the kill switch is engaged; record the decision |

**Sources:** as listed per row

## Appendix D. Verification record

### D.1 Desk verification performed

| Date | Method | Scope | Result |
|---|---|---|---|
| 2026-11-15 | Desk check of every statement against source at commit `814d332` (code first; READMEs, reviews and the load-test report second) | §7, §8, §9, §10, Appendices B and C | Done; exceptions listed in Appendix C |
| 2026-11-15 | Script check that every cited test function exists by name (`file::function`, 220 references) | §7.8 Tests column | Done; all found |
| 2026-11-15 | Script comparison of the audit actions in §7.6.1 with the action literals in `api/app/` (literal, conditional and dictionary-based `audit.record` calls) | §7.6.1 | Done; no action in the code is missing from the table |
| 2026-11-15 | UI labels in bold compared with `web/src` (`lib/nav.ts`, `features/licensing/ActivationPanel.tsx`, `features/system/OfflinePage.tsx`) | §7–§10, Appendix B | Done |
| 2026-11-15 | Existence check of every path named in a `**Sources:**` line | §7–§10, Appendices B–D | Done |
| 2026-11-15 | Delta review for commits `4a246de` (disabling an account revokes its API tokens) and `8dd5ece` (enabling an account revokes any token it kept from before): `git diff 814d332 8dd5ece -- api web deploy` read (it changes `api/app/api_tokens.py`, `api/app/routers/users.py`, `api/tests/test_api_tokens.py` and `web/src/features/users/UsersPage.tsx`, and no other file under `api`, `web` or `deploy`); every passage on deactivation, reactivation and API tokens checked against `update_user`, `revoke_all`, `authenticate` and the tests `test_disabling_a_user_revokes_their_tokens_and_enabling_them_does_not_bring_them_back` and `test_enabling_an_account_disabled_before_tokens_were_revoked_revokes_them_then`; the §7.8 test names checked again by script (222 references) and the `audit.record` call sites recounted (122); `python3 tools/docs/check_docs.py --doc TSD` run | Front matter, §1.4, §4.1, §7.1.4, §7.2.5, §7.6.1, §7.8 (SEC-10), §10 (LIM-19), Appendix C (OI-20), Appendix A checked (no row concerns API tokens) | Done; documented build moved to `8dd5ece`; LIM-19 and OI-20 resolved; every check passes, with no warning; no open item added |

**Sources:** `api/tests/`, `api/app/` (`audit.record` call sites), `web/src/lib/nav.ts`, `web/src/features/licensing/ActivationPanel.tsx`, `web/src/features/system/OfflinePage.tsx`

### D.2 Acceptance criteria for this document

| ID | Criterion | Method | Status | Evidence |
|---|---|---|---|---|
| AC-TSD-01 | Every compose service appears in §3.1 | Compare the services of `compose.yaml`, `deploy/docker-compose.offline.yml` and `deploy/docker-compose.coolify.yml` with §3.1 | Passed | Independent review, 2026-11-15: a script read the services of the three files (root: `db`, `api`, `worker`, `mobsf`, `web`; offline and Coolify: `db`, `api`, `web`) and found each in the §3.1 table as `C-01` to `C-05`; the Coolify file's commented `mobsf` block is `C-04`. Re-check if §3.1 changes |
| AC-TSD-02 | Each invariant maps to a mechanism, code and a test (§2.3) | Trace each invariant in §2.3 to `SEC-NN` rows | Passed | Independent review, 2026-11-15: each of the four invariants in §2.3 has mechanisms with code and tests; a script found all 73 test references of §2.3 (72 distinct tests) in `api/tests/` and every code name beside its path. One mechanism, the AI import boundary, has no test (OI-06). §7.8.1 maps each invariant to `SEC-NN` controls, each with code and tests |
| AC-TSD-03 | Every control in §7.8 names code and tests, or is flagged | Desk check of the register; script check of test names | Passed | 40 controls; 38 name automated tests (for `SEC-40` a CI job only); `SEC-38` and `SEC-39` are marked "No automated test" and logged as `OI-23` and `OI-24`; partial test gaps logged as `OI-20`, `OI-25`, `OI-26`, `OI-27`, `OI-37` |
| AC-TSD-04 | Every requirement ID is mapped in Appendix A | Compare requirement IDs with Appendix A | Passed | Independent review, 2026-11-15: a script built on `tools/docs/check_docs.py` took the 100 IDs of the requirements document (76 in §7, NFR-01 to NFR-08, AC-01 to AC-16) and found a row for each in Appendix A, in English and in Indonesian; the priorities match (A.6.2) |
| AC-TSD-05 | A new senior engineer can trace a scan from Start to a stored finding using only the TSD | Walkthrough by a reviewer who has not read the code | Pending | Needs a reviewer |
| AC-TSD-06 | A security reviewer can build a threat model from the TSD without reading code | Independent threat-modelling exercise using §2, §3, §4 and §7 only | Pending | Needs a reviewer; §7.1 gives assets, actors, boundaries and a STRIDE table |
| AC-TSD-07 | The diagrams agree with the compose files and the code | Desk check of each diagram against `compose.yaml`, `deploy/docker-compose.offline.yml` and the code | Passed | Independent review, 2026-11-15: all 20 diagrams (19 in §2–§5, one in §7.1.3) were checked against the compose files and the code: services, networks, ports and volumes; routes and redirects; scan statuses; table names; and the OIDC, scan, APK, bundle, update-check, activation and notification flows. No disagreement found |

**Sources:** `compose.yaml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `.github/workflows/ci.yml`, `api/tests/`, `api/app/`, `tools/docs/check_docs.py`, `UpdateServer/docs/requirements/scan-definitions-and-updates.md`

### D.3 Independent review

| Date | Reviewer | Scope | Result |
|---|---|---|---|
| 2026-11-15 | Independent AI-assisted review (Claude Code) | Part A (front matter, §1–§6): about 575 claims, about 338 of them reference-table rows and about 237 narrative; all 339 cited paths resolved | 26 corrected; 6 open items added (OI-54 to OI-59) |
| 2026-11-15 | Independent AI-assisted review (Claude Code) | Part B only (§7–§10, Appendices A–D), against commit `814d332`: the 40 controls of §7.8 with their mechanisms, code and 220 test names; 52 of the 104 Appendix A rows by hand, and all 100 requirement IDs, 76 priorities and 105 test references by script; §7.2–§7.7, the §8 figures against the load-test report and `ci.yml`, the 13 decisions, LIM-01 to LIM-36, 30 glossary entries and 30 open items; every cited path and code name by script. The former OI-52 (no `LIM-NN` in Appendix A) is resolved and its number reused: Design refs now name their `LIM-NN`, and LIM-37 to LIM-42 were added for Not implemented requirements that §10 did not list | 340 claims checked, 21 corrected, 2 open items added |
