# RiftScope Technical Specification Document (TSD)

| Field | Value |
|---|---|
| Document ID | RS-TSD |
| Title | RiftScope Technical Specification Document |
| Product | RiftScope |
| Documented build | `AppTerrace/RiftScope` commit `814d332` (2026-11-14) |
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
| 0.9 | 2026-11-15 | Drafted with AI assistance (Claude Code), pending human review | First complete draft, verified against commit `814d332` |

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
Appendix A. Requirements traceability matrix
Appendix B. Glossary
Appendix C. Open items and discrepancies
Appendix D. Verification record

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

**Documented build.** `AppTerrace/RiftScope` commit `814d332` ("Merge pull request #62", 2026-11-14 19:44 +0700). The checkout used is branch `claude/jolly-bohr-bkk78o`, identical to `main` at that commit.

**Method.** Every statement in this document was checked at the desk against the source code at commit `814d332`:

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
| The AI package calls no code that sends target traffic. No module in `api/app/ai/` imports `app.scanning.transport`, `app.scanning.egress_proxy` or `app.scanning.engines` directly; the planner agent loads `app.scanning.transport` only indirectly, through the deterministic planner (`app.scanning.planner`), which reads constants from it. Its providers call only the configured model endpoint | `api/app/ai/providers/self_hosted.py`, `api/app/ai/providers/anthropic.py`, `api/app/ai/agents/planner.py` (desk check by `grep` of imports) | None. No test asserts the import boundary (OI-06, OI-RA-01) |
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

**The two API images differ** (OI-04). `api/Dockerfile` runs as `USER riftscope` (uid 10001) and starts uvicorn without `exec`. `deploy/Dockerfile.api` adds `postgresql-client`, sets `RS_ENV=production`, `RS_AIR_GAPPED=true` and `UV_OFFLINE=1` in the image, starts through `deploy/api-entrypoint.sh` (which hands `/data/offline` to the service user and then drops root with `setpriv`), and starts uvicorn with `exec` so it receives the stop signal. Only the `api/Dockerfile` build has `api/.dockerignore` in effect; `deploy/Dockerfile.api` copies `api/` from the repository root (OI-RA-05). Both images install Node 22, Chromium from the Debian archive, Playwright 1.49.1, Nuclei 3.11.1 and ZAP 2.17.0 (each checked against its published SHA-256), jadx 1.5.1 and apktool 2.11.1 (no checksum), all best-effort.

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

**API tokens** (`api/app/api_tokens.py`). A token is `rs_` followed by 43 URL-safe characters (256 random bits). It is shown once. The database stores its SHA-256 hash and an 11-character display prefix. Expiry defaults to 90 days and is at most 365; a user has at most 25 active tokens. A token acts as its user with the user's current role; a read-only token may only send `GET`, `HEAD` and `OPTIONS`. A token stops working when it is revoked, when it expires or when its user is deactivated; a password change, a lockout or disabled password sign-in does not affect it. Tokens are refused on every human-only route (`deps.require_human`): approving or rejecting a scan plan or an AI proposal, promoting a proposal to the library, approving a schedule or running it now, approving a letter or a function catalog (and deciding single functions, checked in the handler), accepting a risk, granting destructive testing, resuming after the kill switch, creating, changing or deleting users, creating tokens, changing one's password and deleting a project. Creating a token needs a person and the license feature `api_tokens`.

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
3. `well_known`: `GET <origin>/.well-known/riftscope-challenge.txt` must answer `200` with a body that contains the token (OI-RA-03). The fetcher resolves the host, refuses private, loopback, link-local, reserved and metadata addresses unless the project authorizes them (the same categories as the scan egress policy), connects only to the vetted address and reads at most 4,096 characters.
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

**Traffic to targets outside this path.** Three API routes send traffic to a target from C-02 itself, even when C-03 executes scans: retests (`POST /api/findings/{id}/retest`, run in a thread of the API process), test logins (`POST /api/targets/{id}/auth/test`) and the well-known ownership check. Retests and test logins pass the gate, the kill switch and the same egress policy. The well-known check runs before the target is verified, so it passes neither the gate nor the kill switch; it applies only the address rules of §4.2 (OI-03, OI-RA-06). MobSF (C-04) is not behind the scope proxy at all; the root layout isolates it on an internal network.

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

**v2 install** (`packages.import_file`, `packages.apply`). The index must name the installed license's ID, or the whole bundle is refused. Under a PostgreSQL advisory lock (one import or check at a time) the revocation list is applied first, then each package is decided on its own. In code order (OI-RA-04), a package is refused with a code when:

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
| IF-33 | Self-hosted AI model | Outbound HTTP(S) `POST {RS_AI_BASE_URL}/chat/completions` (OpenAI-compatible), temperature 0, JSON object requested, optional `Authorization: Bearer` | A person asks for a proposal or a batch; the APK review stage | `RS_AI_MODE=self_hosted`, `RS_AI_BASE_URL`, `RS_AI_MODEL`, `RS_AI_API_KEY`; license `ai.models` (the root and Coolify compose files do not pass all of these to the containers, OI-RA-02) | C-02; executor (APK review) |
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

### Part A review open items (coordinator merges into Appendix C)

Open items raised by the independent review of the front matter and §1–§6. Identifiers are temporary (`OI-RA-NN`); they are renumbered into the `OI-NN` sequence when this table is merged into Appendix C, and the references to them in §2.3.2, §3.4, §4.2, §4.4, §4.8 and §6.2 are renumbered with them.

| ID | Type | Description | Sources | Suggested action |
|---|---|---|---|---|
| OI-RA-01 | Gap | The import boundary of the AI package holds only for direct imports. No module in `api/app/ai/` imports `app.scanning.transport`, `app.scanning.egress_proxy` or `app.scanning.engines`, but the planner agent imports `app.scanning.planner`, which takes constants from `app.scanning.transport` and imports `checks`, `crawl`, `tls_check` and `destructive`, which import the transport as well. No code that sends traffic is called (§2.3.2), but an import-boundary test as proposed in OI-06 would fail unless it is limited to direct imports | `api/app/ai/agents/planner.py`, `api/app/scanning/planner.py`, `api/app/scanning/transport.py` | Move the shared constants out of `app.scanning.transport` and test the full import graph, or record that the boundary covers direct imports only |
| OI-RA-02 | Gap | The root `compose.yaml` passes no `RS_AI_*` setting to `api` or `worker`, and `deploy/docker-compose.coolify.yml` passes only `RS_AI_ENABLED` and `RS_AI_MODE` (not `RS_AI_BASE_URL`, `RS_AI_API_KEY` or `RS_AI_MODEL`). Compose reads `.env` only to fill in the compose file, and `api/.dockerignore` keeps `.env` out of the image, so a value set only in `.env` never reaches the containers and the AI layer stays on the built-in proposer. With a separate worker, the worker runs the APK review stage and needs the same values as the API. `deploy/README.md` ("Deploy on Coolify") says that setting `RS_AI_MODE` with `RS_AI_BASE_URL` or `RS_AI_API_KEY` is enough. Only the offline file passes them, through `env_file` | `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `api/.dockerignore`, `deploy/README.md`, `api/app/config.py` | Pass the `RS_AI_*` settings through to `api` and `worker` in both compose files, or document the edit in RS-AM; confirm Coolify's behaviour on a live deployment |
| OI-RA-03 | Question | The module docstring of `app.verification` says the well-known file must equal the token (`== token`). `check_well_known` accepts any `200` answer whose body, cut to 4,096 characters, contains the token; the DNS check likewise accepts a TXT record that contains it | `api/app/verification.py` (`check_well_known`, `check_dns_txt`) | Security owner decides whether containment is intended; align the docstring or the check |
| OI-RA-04 | Discrepancy | The module docstring of `app.offline.packages` lists the refusal checks with `schema` after `entitlement` and `downgrade`. `_install_one` checks `schema` right after `engine`, before `entitlement` and `downgrade`; §4.8 and IF-43 follow the code | `api/app/offline/packages.py` (`_install_one`) | Correct the docstring |
| OI-RA-05 | Gap | `deploy/Dockerfile.api` builds from the repository root and copies `api/` whole, after it has created the virtual environment. The repository has no root `.dockerignore` (only `api/.dockerignore`, which applies when `api/` is the build context, as in `compose.yaml`). A local `api/.env` (the file `api/.env.example` describes for local development), `api/.venv` and `api/tests` are therefore copied into the deploy image: a local `.venv` is merged over the image's virtual environment, and the settings loader reads `/app/.env` for any `RS_*` value that the environment does not set | `deploy/Dockerfile.api`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `api/.dockerignore`, `api/.env.example`, `api/app/config.py` (`Settings`) | Add a `.dockerignore` for the repository-root build context that excludes `.env`, `.venv` and `tests`; build release images from a clean checkout |
| OI-RA-06 | Question | The kill switch does not stop well-known ownership checks. `_run_check` (`POST /api/targets/{id}/verify/well-known`) consults neither the kill switch nor the gate (the target is not verified yet) and applies only the address categories of `verification.address_allowed`, not the authorization window or the port scope. The kill switch is meant to halt all scanning (`engage_kill_switch`), and retests and test logins are refused while it is engaged | `api/app/routers/targets.py` (`_run_check`, `verify_well_known`), `api/app/verification.py` (`HttpxFetcher`, `address_allowed`), `api/app/routers/system.py` (`engage_kill_switch`) | Owner decides whether ownership checks are refused while the kill switch is engaged; record the decision |

**Sources:** as listed per row
