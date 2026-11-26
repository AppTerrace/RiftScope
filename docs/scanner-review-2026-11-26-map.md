# RiftScope scanner review — Phase 1: map

Read-only. Nothing was run, sent or changed.

- **Code read:** `appterrace/riftscope` at `73b94d0` (26 Nov 2026), `appterrace/updateserver` at `ca03ad0` (for the template pack RiftScope imports).
- **How it was read:** I traced the core path myself (plan, approval, dispatch, run, store, report). Five parallel readers inventoried the checks, engines and AI layer file by file. I compared every one of the 109 finding constructors they listed against the code (line, title, CWE, severity) and checked the key engine and AI claims at the cited lines. Anything I did not check myself is marked *reader's reading*.
- **Paths** are relative to `api/app/` unless they start with another folder.

## 0. What the brief left open

| Placeholder in the brief | What the code says |
|---|---|
| Stack | Python 3.12, FastAPI, SQLAlchemy 2, PostgreSQL 16. No message broker: the queue is the `scans` table, claimed with `FOR UPDATE SKIP LOCKED` (`scanning/dispatch.py:193`). Executor is a separate `python -m app.worker` (`worker.py:103`) or threads inside the API, chosen by `RS_SCAN_WORKER`. Web app: React + Vite. Browser: Chromium driven by `scanning/render_page.cjs`. External engines: Nuclei 3.11.1 (pinned in `deploy/Dockerfile.api`) and OWASP ZAP. |
| AI provider | Three modes (`config.py:211-213`): `heuristic` (the default — no model is called), `self_hosted` (an OpenAI-compatible `/chat/completions` URL), `anthropic` (default model id `claude-opus-5-5`). The `anthropic` package is not in `api/pyproject.toml` or `api/uv.lock`, so hosted mode cannot run from the shipped image. |
| Scanner code | `api/app/scanning/` (about 45,000 lines), plus `routers/scans.py`, `gate.py`, `specs/`, `reporting/`, `ai/`, `pentests.py`. |
| Scan modes | `ScanProfile` = `quick`, `full`, `focus` (`enums.py`). See section 2: a profile is one of three independent choices. |
| Test target | **Not given.** Phase 3 needs it. The repo's own benchmark (`tools/benchmark/`) has container definitions and answer keys for Juice Shop and DVWA. |

## 1. Pipeline map

| # | Stage | What happens | File and function |
|---|---|---|---|
| 1 | Target intake | A target is a base URL (or a CIDR) in a project. The URL is normalised and stored with a verification token. | `routers/targets.py:265 create_target`, `:313 _address` |
| 1a | Ownership proof | DNS TXT record, a well-known file, or a signed letter approved by a second person. | `routers/targets.py:1215 verify_dns`, `:1222 verify_well_known`, `:1291 approve_letter`; `verification.py:169 check_dns_txt`, `:179 check_well_known` |
| 1b | Login and accounts | Header, cookie, API key, form login or browser login; further accounts for the access checks. Secrets are stored encrypted. | `routers/targets.py:546 set_target_auth`, `:787 add_target_identity`; `scanning/auth.py` |
| 1c | Spec intake (Focus) | Markdown, OpenAPI, Postman, DOCX, PDF or HAR is parsed by deterministic code into catalog functions (`PENDING`). Markdown is mined by regex for `METHOD /path` lines and table rows. A person (optionally from an AI proposal) approves or excludes each function. | `routers/specs.py:52 _ingest`; `specs/parsers.py:1103 detect_and_parse`, `:905 parse_prose`, `:490 parse_openapi`; `routers/specs.py:368 update_function`, `:425 approve_catalog` |
| 2 | Scope and authorization check | **The gate**: target ready and verified, project active, signed Rules of Engagement on file, inside the window, RoE covers private addresses or port scans where needed. Asked at plan, at approval, at start, and every poll while running. | `gate.py:122 evaluate_target`, `:150 assert_actionable`; `routers/scans.py:101 _admit`, `:143 plan_scan`; `scanning/approval.py:68 approve`; `scanning/dispatch.py:354 _start_refusal`, `:382 enforce_gate` |
| 2a | Human approval | A plan waits in `awaiting_approval`. Approval is refused to API tokens (`HumanOnly`), re-checks the gate, the licence, the destructive grant, whether the plan is stale, and an optional second-person rule. A schedule runs under a recorded standing approval. | `routers/scans.py:382 approve_scan`; `scanning/approval.py:68`; `scanning/plan_basis.py:365 refusal`; `scanning/schedules.py` |
| 2b | Per-request scope | Every request of the built-in client passes: halt check, logout and "action" links, excluded paths, method (GET/HEAD/OPTIONS unless two-key), DNS resolution, egress policy (host, port, window, resolved address class), request budget, rate limit. The connection is pinned to the vetted address. Redirects are never followed by the HTTP library. | `scanning/transport.py:1434 request`, `:1849 _vet`, `:820 pinned_send`; `scanning/policy.py:146 evaluate`, `:112 ip_category` |
| 2c | Engine scope | Nuclei and ZAP are pointed at a local forward proxy that applies the same policy per connection. | `scanning/egress_proxy.py:96 EgressProxy`; `scanning/proxy_thread.py:19`; started at `scanning/runner.py:573` |
| 3 | Discovery | Opt-in crawl: same origin, GET only, breadth-first, page and depth caps, robots and sitemap seeds. Optional rendering in Chromium adds script-built links and the API calls scripts make. Every page also feeds an input inventory. A Focus scan never crawls. | `scanning/crawl.py:122 Crawler`, `:190 run`, `:301 _seed`, `:354 _consider`; `scanning/render.py`; `scanning/inputs.py:169 Inventory`; `scanning/seen_api.py`; `scanning/planner.py:737` |
| 4 | Check selection | A pure function, no AI: intensity picks the built-in checks, profile sets the severity floor, options add crawl, engines, port scan and two-key classes; Scan configuration can switch checks off. The plan is frozen and fingerprinted. | `scanning/planner.py:626 build_plan` (`:132 _INTENSITY_CHECKS`, `:140 _PROFILE_FLOOR`); `scanning/focus.py:46 focus_scope_endpoints`; `scanning/destructive.py:113 planned`; `scanning/plan_basis.py:304 stamp` |
| 4a | Pentest rounds | A "pentest" is a chain of ordinary scans. Round 1 is a reconnaissance; later rounds are chosen from a fixed list of families by the round designer (model or built-in rules) and approved by a person. | `pentests.py:435 plan_round`; `scanning/families.py`; `ai/agents/rounds.py` |
| 5 | Execution | Dispatcher claims the scan, a thread runs it: login, crawl, built-in checks one by one, engines through the proxy, then two-key classes. One failed check or engine is recorded and the run goes on. | `scanning/dispatch.py:446 submit`, `:193 _claim`, `:474 _run`; `scanning/runner.py:2961 execute`, `:1089 _run_scan`, `:1534 run_baseline`, `:491 _run_engines`; `scanning/checks.py:3631 CHECKS`, `:3660 iter_check`; `scanning/destructive.py:124 run_destructive_check`, `:149 run_api_check` |
| 6 | AI analysis | **None in the run.** `runner.py` and `dispatch.py` do not import the AI layer. A model is involved only before a scan (proposals that become plans a person approves) and after it (triage, remediation and compliance proposals on stored findings). See section 4. | `ai/service.py:191 propose`, `:170` (the one model call) |
| 7 | Evidence capture | Every request and answer of the client is kept as an `Exchange` (last 48). A finding carries the exchange its check named, else the last one at its address. Stored masked and cut to size: 3 exchanges a finding, 8 kB request, 16 kB response. Request log row per request. Optional screenshot. Engine findings: ZAP carries request and response; Nuclei carries none in a scan (`-omit-raw`). | `scanning/transport.py:1692 _dispatch`; `scanning/runner.py:1349 keep`, `:685 RequestLog`, `:2874 _keep_proof`; `scanning/exchanges.py:132 observed`, `:251 stored`; `scanning/normalize.py:113 redact` |
| 8 | Dedup | Fingerprint = SHA-256 of target, endpoint, parameter, CWE. In a run: one finding per fingerprint (higher severity, then confidence, wins), then one per check + parameter + place + title. Across runs: the same fingerprint, or the same check and rule at the same place, refreshes the stored row. Findings belong to the target, not to a scan. Site-wide facts (a missing header) are filed for the first page only. | `scanning/normalize.py:84 fingerprint`; `scanning/runner.py:2126-2136`, `:2448 _same_finding_key`, `:2454 _find_existing`, `:2719 upsert_findings`, `:2612 _refresh`; `scanning/checks.py:452 _site_fact_is_new` |
| 9 | Severity scoring | Each rule states its own severity and a CVSS 3.1 vector in code; the score is computed from the vector. Findings below the profile's floor are dropped here, after execution, and counted per check as `below_floor`. A CVSS 4.0 vector and a priority (P1-P4) are proposed by code. Nuclei: the template's severity. ZAP: risk 0-3 mapped to Info-High. | `scanning/runner.py:2093-2104`, `:469 _meets_floor`, `:2785`; `scanning/normalize.py:209 normalize`; `triage.py:82 propose_priority`; `scanning/engines.py:361`; `scanning/zap.py:600` |
| 10 | Scan result | The scan row gets coverage per check (requests, findings, complete or not, why), a stage timeline, a change summary against the previous run, and a status. | `scanning/runner.py:2177-2301`, `:3052-3121`; `scanning/stages.py` |
| 11 | Report | A separate, manual step per project (optionally per target): executive, technical, tracker, delta or closure, as PDF, DOCX, SARIF, JSON, CSV, XLSX or Jira. It is built from the target's stored findings as they stand after the latest run, not from one scan. Fix guidance is chosen by code from six sources (header, CVE component, per-check playbook, CWE library, engine text, generic). | `routers/reports.py:112 create_report`; `reporting/generate.py:126 generate`; `reporting/dataset.py:598 build_dataset`; `reporting/mitigation.py` |

## 2. Scan modes as the code has them

A scan is three independent choices plus options. The brief's "Quick / Full / Focus" is the first of them.

### 2.1 Profile: what is kept

| Profile | Severity floor | Effect on what runs |
|---|---|---|
| `quick` | High | None on the built-in checks or ZAP: they run in full and findings below High are dropped at store (`runner.py:2102`). Nuclei is the exception: it is started with `-severity high,critical` and the template screen holds lower templates back (`engines.py:500`). |
| `full` | Info | — |
| `focus` | Info | No crawl (`planner.py:737`). Per-URL checks also run on each approved function path. |

- "Focus (Quick or Full)" does not exist as such. In the web app Focus is a third profile with Full's floor (`web/src/features/scans/useScanForm.ts:185`). The API accepts `function_ids` with any profile, so `quick` + `function_ids` works when called directly (`routers/scans.py:344`).
- The API does not require `function_ids` for `focus`; only the web form does (`useScanForm.ts:172`).

### 2.2 Intensity: which built-in checks run

Default is `active`. `planner.py:84-137`.

| Intensity | Checks | Default rate |
|---|---|---|
| `passive` | security_headers, banner_disclosure, insecure_cookies, cors_misconfig, transport_security, tls_certificate, well_known_files, page_content, client_scripts | 2 req/s |
| `active` | passive + verbose_errors, input_reflection, open_redirect, http_methods, api_exposure, host_header, injection_probes, graphql; **out_of_band** only with a callback address configured; **access_matrix** and **session_management** only when the target has a login | 4 req/s |
| `thorough` | active + directory_listing, sensitive_files | 8 req/s |

### 2.3 Options and preconditions

| Option | Adds | Needs |
|---|---|---|
| `checks` | a custom selection instead of the intensity's list | — |
| `crawl` | discovery; per-page checks on each page found (30 pages, depth 2 by default) | not Focus |
| `render` | Chromium on each crawled page; browser confirmation of reflected XSS; DOM XSS check | crawl, Chromium installed |
| `use_nuclei` | Nuclei | binary and an imported template set (none ships in the image) |
| `use_zap` | ZAP passive: spider + passive rules, or one GET per approved function in a scoped scan | ZAP installed |
| `zap_active` | ZAP's 52 vetted attack rules on seeded requests | `use_zap` + two keys |
| `port_scan` | network_services | project's "Allow port scans" |
| `destructive` (two keys: project grant + scan opt-in) | POST/PUT/PATCH/DELETE allowed; classes active_sql_injection, brute_force, command_injection, file_upload_abuse; with approved functions also api_access_control and api_input_validation; Nuclei templates that write or are tagged `intrusive`; GraphQL by POST | project `allow_destructive` |
| `input_tests_from` | input_validation, and nothing else | an approved input-test plan |
| `flow_id` | business_flow, and nothing else | two keys, a recorded flow (approved, for testing) |

### 2.4 Where each check is run

`runner.py:1534-1575`, `checks.py:223`.

- **Every check runs on the base URL first, in every profile.**
- **Host-level checks** run once and ask fixed paths under the origin: verbose_errors, directory_listing, sensitive_files, transport_security, tls_certificate, well_known_files, api_exposure, host_header, graphql, input_validation, access_matrix, session_management, and the two network checks.
- **Per-URL checks** then run on each approved function path and each crawled page: security_headers, banner_disclosure, input_reflection, insecure_cookies, open_redirect, cors_misconfig, http_methods, page_content, client_scripts, injection_probes, out_of_band.
- A function path with a placeholder (`/users/{id}`) is skipped by the built-in checks and listed as `skipped_paths` (`runner.py:1545`). Only the two-key API classes fill placeholders in.
- Engines are given the base URL plus up to 50 approved function addresses; crawled pages are not handed to Nuclei.

### 2.5 What a default run of each mode contains

Web-app defaults: profile Full, intensity Active, no crawl, no engines, not destructive.

| Mode at defaults | Runs | Does not run |
|---|---|---|
| Quick | the 17 to 20 active checks on the base URL (20 with a login and a callback address); keeps High and Critical | crawl, engines, directory_listing, sensitive_files, every two-key class, input_validation |
| Full | the same checks; keeps everything | the same list |
| Focus | the same checks on the base URL; the 11 per-URL checks on each approved function without a placeholder; keeps everything | crawl (never), the rest as above |

## 3. Inventory of checks and detection rules

109 finding constructors in `scanning/` (some hold several conditions: one for 13 TLS conditions, one for five CORS cases, one for eight header rules), plus 14 Nuclei templates and 55 ZAP attack rules.

**Columns.** *Runs when*: P, A, T = from passive, active or thorough intensity up. `+login`, `+callback`, `+render`, `+functions` = extra precondition. **2K** = only with the two-key destructive authorization. *Quick*: whether the rule's highest severity reaches High, so a Quick scan can ever report it. *A/P*: active (sends something crafted) or passive (reads a normal answer).

### 3.1 Built-in checks (`scanning/checks.py` unless stated)

| ID | Check (TestClass) | Rule (title) | Class | CWE | A/P | Max severity | Runs when | Quick | Line |
|---|---|---|---|---|---|---|---|---|---|
| B01 | security_headers | Missing security header: {header} (8 default rules: CSP, HSTS, XFO, XCTO, Referrer-Policy, Permissions-Policy, COOP, CORP) | missing hardening header | rule's (1021, 319, 693, 200) | P | Medium | P | no | 939 |
| B02 | security_headers | Weak security header: {header} (HSTS, XCTO, XFO, Referrer-Policy, CSP) | ineffective header value | rule's | P | Medium | P | no | 893 |
| B03 | security_headers | Weak security header: content-security-policy (in `<meta>`) | weak CSP | rule's | P | Medium | P | no | 919 |
| B04 | banner_disclosure | Known-vulnerable version: {product} ({CVE}) | outdated server component | 1395 | P | feed's (to Critical) | P | yes | 989 |
| B05 | banner_disclosure | Version disclosure in {header} header | information disclosure | 200 | P | Medium | P | no | 1024 |
| B06 | verbose_errors | Verbose error message exposes internals | stack trace / framework error | 209 | A | Medium | A | no | 1076 |
| B07 | directory_listing | Directory listing enabled at {dir} | auto-index | 548 | A | Medium | T | no | 1136 |
| B08 | input_reflection | Unescaped reflection of parameter '{p}' → "Reflected XSS in parameter '{p}' (confirmed in a browser)" with `+render` | reflected XSS | 79 | A | Medium (stays Medium when confirmed) | A | no | 1196 |
| B09 | input_reflection | Parameter '{p}' causes a database error (possible SQL injection) | SQL injection lead | 89 | A | High | A | yes | 1345 |
| B10 | input_reflection | Verbose error message exposes internals: parameter '{p}' | error disclosure | 209 | A | Medium | A | no | 1404 |
| B11 | input_reflection | Parameter '{p}' triggers a server error | unhandled input | 20 | A | Low | A | no | 1425 |
| B12 | input_reflection | …special characters in any parameter (two titles) | request-wide error or filter | 209 / 20 | A | Medium | A | no | 1457 |
| B13 | insecure_cookies | Cookie set without Secure/HttpOnly/SameSite flags | cookie attributes | 614 / 1004 / 1275 | P | Medium | P | no | 1615 |
| B14 | sensitive_files | Sensitive file exposed: {path} / Application metrics are served to anyone | exposed config, VCS, backup | 538 / 497 | A | High | T | yes | 1757 |
| B15 | open_redirect | Open redirect via parameter '{p}' | open redirect | 601 | A | Medium | A | no | 1887 |
| B16 | cors_misconfig | CORS policy trusts any origin / wildcard / null origin / look-alike origin / own origin over HTTP | CORS misconfiguration | 942 | A | High (with credentials) | P | yes | 1994 |
| B17 | http_methods | TRACE/TRACK method enabled | cross-site tracing | 693 | A | Low | A | no | 2214 |
| B18 | http_methods | State-changing HTTP methods advertised | methods advertised | 650 | A | Info | A | no | 2232 |
| B19 | transport_security | Site served over cleartext HTTP | cleartext transport | 319 | P | Medium | P | no | 2281 |
| B20 | transport_security | HTTP is not redirected to HTTPS | missing HTTPS redirect | 319 | P | Medium | P | no | 2343 |
| B21 | well_known_files | security.txt has expired | hygiene | 0 | P | Info | P | no | 2473 |
| B22 | well_known_files | No security.txt published | hygiene | 0 | P | Info | P | no | 2494 |
| B23 | well_known_files | robots.txt discloses sensitive-looking paths | information disclosure | 200 | P | Info | P | no | 2520 |
| B24 | page_content | Mixed content: HTTPS page loads resources over HTTP | mixed content | 319 | P | Medium | P | no | 2630 |
| B25 | page_content | Cross-origin scripts or styles loaded without Subresource Integrity | missing SRI | 353 | P | Low | P | no | 2675 |
| B26 | page_content | Form submits without an anti-CSRF token | CSRF indicator | 352 | P | Low | P | no | 2717 |
| B27 | page_content | Authenticated page served without Cache-Control: no-store | cacheable private page | 525 | P | Low | P +login | no | 2743 |
| B28 | api_exposure | API documentation exposed: {path} | API description disclosure | 200 | A | Low | A | no | 2845 |
| B29 | api_exposure | GraphQL introspection is enabled (by GET) | schema disclosure | 200 | A | Low | A | no | 2885 |
| B30 | client_scripts | Known-vulnerable JavaScript library: {lib} {version} (9 libraries fingerprinted) | outdated client library | 1395 | P | feed's | P | yes | 3170 |
| B31 | client_scripts | Source map exposed: {path} | source disclosure | 540 | P | Low | P | no | 3231 |
| B32 | client_scripts | {Credential kind} exposed in page / script / source map (23 patterns) | hard-coded credential | 798 | P | Critical | P | yes | 3281 |
| B33 | host_header | Forwarded host header is trusted | forwarded-host injection | 644 | A | Medium | A | no | 3405 |
| B34 | host_discovery | {n} host(s) answer in {network} | host inventory | 200 | A | Info | range targets only | no | 3484 |
| B35 | network_services | {n} open TCP port(s) on {host} | port inventory | 200 | A | Info | `port_scan` | no | `netscan.py:502` |
| B36 | network_services | {Exposure}: {service} on {host}:{port} | risky service reachable | 319 / 306 / 668 | A | High | `port_scan` | yes | `netscan.py:531` |
| B37 | network_services | Known-vulnerable version: {product} ({CVE}) | outdated service | 1395 | A | feed's | `port_scan` + imported CVE feed | yes | `netscan.py:559` |
| B38 | tls_certificate | 13 conditions: expired, not yet valid, expiring, hostname mismatch, untrusted chain, chain expired, chain not yet valid, weak signature, weak key, weak ciphers only, TLS 1.0, TLS 1.1, legacy only | certificate and protocol weakness | 324, 297, 295, 328, 326, 327 | A (handshakes) | High (weak key under 1024 bits, broken ciphers only, legacy only) | P, https only | three of 13 | `tls_check.py:209` |
| B39 | input_reflection (browser) | Page's own script writes parameter '{p}' into the page as markup | DOM XSS, executed | 79 | A | High | A +crawl +render | yes | `dom_xss.py:113` |

### 3.2 Probes, GraphQL and account checks

| ID | Check | Rule (title) | Class | CWE | A/P | Max severity | Runs when | Quick | Line |
|---|---|---|---|---|---|---|---|---|---|
| P01 | injection_probes | Parameter '{p}' is evaluated as a template expression | SSTI | 1336 | A | High | A | yes | `active_probes.py:146` |
| P02 | injection_probes | Parameter '{p}' can add a header to the response | CRLF injection | 113 | A | Medium | A | no | `active_probes.py:169` |
| P03 | injection_probes | Parameter '{p}' reads files outside the application | path traversal | 22 | A | High | A | yes | `active_probes.py:194` |
| P04 | out_of_band | Server fetches the address in {header or parameter} | blind SSRF | 918 | A | High | A +callback | yes | `active_probes.py:286` |
| P05 | graphql | GraphQL console is served to anyone | exposed dev console | 489 | A | Low | A | no | `graphql_check.py:268` |
| P06 | graphql | GraphQL errors give field names away although introspection is off | schema disclosure | 200 | A | Low | A | no | `graphql_check.py:669` |
| P07 | graphql | GraphQL introspection is enabled (by POST) | schema disclosure | 200 | A | Low | A, 2K | no | `graphql_check.py:704` |
| P08 | graphql | GraphQL argument '{a}' of '{f}' causes a database error | SQL injection lead | 89 | A | High | A | yes | `graphql_check.py:742` |
| P09 | graphql | GraphQL errors expose a stack trace | verbose error | 209 | A | Medium | A | no | `graphql_check.py:779` |
| P10 | graphql | GraphQL endpoint accepts batched queries | batching | 799 | A | Low | A, 2K | no | `graphql_check.py:817` |
| P11 | graphql (mutations) | Value stored by the mutation '{m}' is written into a page as markup | stored XSS | 79 | A | Medium | 2K + mutation listed by an earlier run | no | `graphql_mutations.py:691` |
| P12 | graphql (mutations) | Mutation '{m}' fetches the address it is handed | SSRF | 918 | A | High | 2K + listed + callback | yes | `graphql_mutations.py:926` |
| P13 | graphql (mutations) | Command injection in the argument '{a}' of the mutation '{m}' | OS command injection | 78 | A | Critical | 2K + listed | yes | `graphql_mutations.py:1028` |
| P14 | access_matrix | Pages linked only after signing in are served without a session | missing authentication (unconfirmed) | 306 | A | Low | A +login | no | `access_matrix.py:268` |
| P15 | access_matrix | Page behind the login is served without a session | missing authentication | 306 | A | High | A +login | yes | `access_matrix.py:318` |
| P16 | access_matrix | Page of a higher account is served to a lower one | vertical access control | 862 | A | Medium | A +login +2nd account | no | `access_matrix.py:341` |
| P17 | access_matrix | Page of one account is served to another | IDOR | 639 | A | Medium | A +login +2nd account | no | `access_matrix.py:361` |
| P18 | access_matrix (objects) | Object of an account is served by the API without a session | missing auth on object | 306 | A | High | A +login +functions | yes | `api_objects.py:466` |
| P19 | access_matrix (objects) | Object of a higher account is served to a lower one by the API | broken function-level authorization | 862 | A | High | as P18 +2nd account | yes | `api_objects.py:480` |
| P20 | access_matrix (objects) | Object of one account is served to another by the API | BOLA / IDOR | 639 | A | High | as P19 | yes | `api_objects.py:493` |
| P21 | api_access_control | API function lets another account change an object that is not its own | BOLA on write | 306 / 862 / 639 | A | High | 2K +functions +2nd account | yes | `api_objects.py:758` |
| P22 | api_access_control | API function lets one account set another account's password | account takeover | 639 | A | Critical | as P21 | yes | `api_objects.py:853` |
| P23 | api_access_control | API function lets another account remove an object that is not its own | BOLA on delete | 306 / 862 / 639 | A | High | as P21 | yes | `api_objects.py:964` |
| P24 | api_access_control | API function sets properties its specification does not offer | mass assignment | 915 | A | High | as P21 + noted by an earlier run | yes | `api_properties.py:477` |
| P25 | session_management | Session token is not signed | JWT `alg: none` | 347 | P | Critical | A +login | yes | `session_checks.py:346` |
| P26 | session_management | Session token is signed with a well-known secret | weak JWT secret | 321 | P | Critical | A +login | yes | `session_checks.py:367` |
| P27 | session_management | Session token carries no expiry | no expiry | 613 | P | Low | A +login | no | `session_checks.py:386` |
| P28 | session_management | Account signs in with a default password | default credentials | 1392 | P | High | A +login | yes | `session_checks.py:425` |
| P29 | session_management | Session is not renewed at sign-in | session fixation | 384 | A | Medium | A +form login | no | `session_checks.py:462` |
| P30 | session_management | Session is still accepted after logout | logout does not invalidate | 613 | A | Medium | A +login +logout link | no | `session_checks.py:515` |
| P31 | session_management | Signed-in pages are served before the one-time code is given | second-factor bypass | 304 | A | High | A +login with TOTP step | yes | `session_checks.py:565` |

### 3.3 Two-key classes and input tests

All active, all state-changing or attack traffic. **2K** throughout unless stated.

| ID | Class | Rule (title) | Class | CWE | Max severity | Extra precondition | Quick | Line |
|---|---|---|---|---|---|---|---|---|
| D01 | active_sql_injection | Parameter '{p}' causes a database error (possible SQL injection) | SQLi, error-based lead | 89 | High | — | yes | `attacks.py:676` |
| D02 | active_sql_injection | SQL injection in parameter '{p}' (boolean blind, 6 rounds) | SQLi, boolean | 89 | Critical | — | yes | `attacks.py:676` |
| D03 | active_sql_injection | SQL injection in parameter '{p}' (time blind: MySQL, PostgreSQL, SQL Server) | SQLi, time | 89 | Critical | client timeout ≥ 5 s | yes | `attacks.py:676` |
| D04 | active_sql_injection | SQL injection in the sign-in's field '{f}' / …causes a database error | SQLi at login | 89 | Critical | form login | yes | `signin_tests.py:786` |
| D05 | command_injection | Command injection in parameter '{p}' (echoed arithmetic, or 3 s pause) | OS command injection | 78 | Critical | — | yes | `attacks.py:879` |
| D06 | brute_force | Login accepts default credentials ({user}) (12 pairs) | default credentials | 1392 | Critical | a login form found | yes | `attacks.py:1162` |
| D07 | brute_force | Login does not limit repeated failed attempts | missing rate limit | 307 | Medium | as D06 | no | `attacks.py:1191` |
| D08 | brute_force (API) | Login accepts default credentials ({user}) | default credentials | 1392 | Critical | +functions | yes | `api_attacks.py:620` |
| D09 | brute_force (API) | Login does not limit repeated failed attempts | missing rate limit | 307 | Medium | +functions | no | `api_attacks.py:653` |
| D10 | brute_force | Sign-in tells an existing user name from one that does not exist | user enumeration | 204 | Medium | +login | no | `signin_tests.py:360` |
| D11 | brute_force | Sign-in takes longer for a user name that exists | timing enumeration | 208 | Low | +login | no | `signin_tests.py:393` |
| D12 | brute_force | Sign-in does not limit wrong passwords for one account | missing lockout | 307 | Medium | +2nd account with form login | no | `signin_tests.py:469` |
| D13 | brute_force | One-time code is not checked | broken second factor | 304 | Critical | TOTP step | yes | `signin_tests.py:537` |
| D14 | brute_force | One-time code can be tried again without limit | missing attempt limit | 307 | Medium | TOTP step | no | `signin_tests.py:577` |
| D15 | brute_force | Password reset tells an existing account from one that does not exist | user enumeration | 204 | Medium | reset form named in target settings | no | `signin_tests.py:670` |
| D16 | file_upload_abuse | Uploaded script is executed by the server | unrestricted upload, code execution | 434 | Critical | an upload form found | yes | `attacks.py:1380` |
| D17 | file_upload_abuse | Uploaded HTML is served from the application's own origin | stored XSS via upload | 434 | Medium | as D16 | no | `attacks.py:1399` |
| D18 | file_upload_abuse | Upload accepts and serves files with a script extension | unrestricted upload | 434 | Low | as D16 | no | `attacks.py:1418` |
| D19 | api_access_control | API function answers without authentication | missing authentication | 306 | High | +functions | yes | `api_attacks.py:862` |
| D20 | api_access_control | Objects of other accounts are served by number ('{name}') | BOLA / IDOR | 639 | High | +functions | yes | `api_attacks.py:923` |
| D21 | api_access_control | API accepts a session token with a forged signature / …that declares itself unsigned | JWT signature not verified | 347 | Critical | +functions, JWT session | yes | `api_attacks.py:1014` |
| D22 | api_access_control | Registration takes a property it does not offer ('{name}') | mass assignment at sign-up | 915 | Critical | +functions with a registering POST | yes | `api_registration.py:326` |
| D23 | api_input_validation | API function accepts values its specification forbids in field '{f}' | missing server-side validation | 1284 / 1287 | Medium | +functions with a stated body | no | `api_attacks.py:1382` |
| D24 | api_input_validation | Parameter '{f}' causes a database error | SQLi lead | 89 | High | as D23 | yes | `api_attacks.py:1423` |
| D25 | api_input_validation | Parameter '{f}' triggers a server error | unhandled input | 20 | Low | as D23 | no | `api_attacks.py:1445` |
| D26 | business_flow | Flow completes with a step left out | workflow bypass | 841 | High | a recorded, reviewed flow | yes | `flows.py:1265` |
| D27 | business_flow | Step that should happen once is taken twice | replay | 837 | Medium | as D26 | no | `flows.py:1302` |
| D28 | business_flow | Flow completes with a settled value changed | client-controlled price or quantity | 472 | High | as D26 | yes | `flows.py:1341` |
| D29 | business_flow | Step that should happen once is taken twice when sent at the same instant | race condition | 362 | Medium | as D26 | no | `flows.py:1384` |
| D30 | input_validation | Stored value of '{f}' is written back unescaped | stored XSS | 79 | Medium | approved input-test plan; POST forms need 2K | no | `input_tests.py:2227` |
| D31 | input_validation | Form is taken when another site sends it | CSRF | 352 | Medium | as D30, signed-in scan | no | `input_tests.py:3089` |
| D32 | input_validation | Server accepts values the page refuses in field '{f}' (26-test catalog) | client-side-only validation | 602 | Medium | approved plan (GET forms without 2K) | no | `input_tests.py:3396` |
| D33 | input_validation | Field '{f}' takes values outside what it holds | business-value lead | 1284 | Low | as D32 | no | `input_tests.py:3485` |
| D34 | input_validation | Server takes a changed value for field '{f}', which its page fixes | hidden-field tampering | 472 | Medium | as D32 | no | `input_tests.py:3536` |
| D35 | input_validation | Parameter '{f}' causes a database error | SQLi lead | 89 | High | as D32 | yes | `input_tests.py:3578` |
| D36 | input_validation | Verbose error message exposes internals: parameter '{f}' | information exposure | 209 | Medium | as D32 | no | `input_tests.py:3601` |
| D37 | input_validation | Parameter '{f}' triggers a server error | unhandled input | 20 | Low | as D32 | no | `input_tests.py:3622` |
| D38 | input_validation | Unescaped reflection of parameter '{f}' | reflected XSS | 79 | Medium | as D32 | no | `input_tests.py:3649` |

### 3.4 Nuclei

- **Templates in the RiftScope image: none.** A scan with Nuclei reports "no Nuclei templates available" until a signed pack is imported, a directory is mounted or an operator uploads a set (`scanning/nuclei.py:258-270`).
- **The pack the Update Server ships** (`UpdateServer/content/nuclei-templates/active/http/`): 14 templates, all active.

| ID | Template | Class | CWE | Severity | Runs when | Quick |
|---|---|---|---|---|---|---|
| N01 | riftscope-active-sqli-error | SQLi, error-based | 89 | High | any scan with Nuclei | yes |
| N02 | riftscope-active-xss-reflected | reflected XSS | 79 | Medium | any | no (not started) |
| N03 | riftscope-active-path-traversal | path traversal | 22 | High | any | yes |
| N04 | riftscope-active-ssti | SSTI | 1336 | Critical | any | yes |
| N05 | riftscope-active-open-redirect | open redirect | 601 | Medium | any | no |
| N06 | riftscope-active-crlf-injection | CRLF injection | 93 | Medium | any | no |
| N07 | riftscope-active-command-injection | OS command injection | 78 | Critical | 2K (`intrusive`) | yes |
| N08 | riftscope-active-sqli-time | SQLi, time-based | 89 | High | 2K | yes |
| N09 | riftscope-active-ssrf-metadata | SSRF to cloud metadata | 918 | Critical | 2K | yes |
| N10 | riftscope-active-shellshock | Shellshock (CVE-2014-6271) | 78 | Critical | 2K | yes |
| N11 | riftscope-active-put-upload | PUT upload | 650 | High | 2K | yes |
| N12 | riftscope-active-tomcat-default-login | default credentials | 1392 | Critical | 2K | yes |
| N13 | riftscope-active-grafana-default-login | default credentials | 1392 | Critical | 2K | yes |
| N14 | riftscope-active-xxe | XXE | 611 | High | 2K (POST) | yes |

- **Selection** (`scanning/nuclei_screen.py:588 judge`): HTTP-only templates; no `dos` or `fuzz`; `intrusive` and any non-GET method only with two keys; nothing addressed to another host, another port or an excluded path; nothing below the profile's floor.
- **Finding mapping** (`scanning/engines.py:361`): title = template name; severity = template's; confidence always Medium; CWE from the template or `CWE-0`; parameter = template id.

### 3.5 ZAP

- **Passive** (`use_zap`): spider (depth 5, no POST forms, logout avoided) then ZAP's passive rules; in a scoped scan one GET per approved function and no spider. One finding per alert type across all URLs. Information-level alerts are listed with the run, not filed.
- **Active** (`zap_active`, 2K): no spider; up to 150 seeded requests; 52 vetted rules at Medium strength (`scanning/zap_rules.py:43`): SQLi (40018 and six time-based variants), NoSQL (40033, 90039), reflected XSS (40012), OS command injection (90020, 90037), code injection (90019), SSTI (90035, 90036), EL injection (90025), SSI (40009), XPath (90021), XSLT (90017), XXE (90023), LDAP (40015), CRLF (40003), path traversal (6), remote file inclusion (7), source disclosure (43), external redirect (20019), parameter tampering (40008), HPP (20014), padding oracle (90024), Shellshock (10048), CVE-2012-1823 (20017, 20018), Spring4Shell (40045), and 19 read-only rules (directory browsing, .git, .env, backup files, actuator, CORS, anti-CSRF, 403 bypass and others).
- **Gated**: persistent XSS (40014, 40016, 40017) behind an Admin setting. **Never**: 13 rules that exhaust or crash the target, read memory, send DELETE or PUT, upload files or need an outside service.
- **Finding mapping** (`scanning/zap.py:600 parse_report`): risk 0-3 → Info, Low, Medium, High (never Critical); confidence from ZAP's; CWE from the alert; no CVSS vector. Time-based alerts are re-sent by RiftScope's own client, up to 6 of them (`zap.py:853 reask`).
- **Quick**: ZAP ignores the floor and runs in full; findings below High are dropped at store.

### 3.6 What no ordinary mode reaches

A plain Quick, Full or Focus scan, whatever its intensity, never runs these. Each needs its own route in.

| Rule(s) | Only reached by |
|---|---|
| D30-D38 input_validation | a proposal of input tests (from a crawl's inventory) approved by a person, then a scan approved by a person |
| D26-D29 business_flow | a flow recorded by a person, walked once by a two-key scan, reviewed, then a two-key test scan |
| P11-P13 GraphQL mutations | an earlier run that noted the mutations, then a two-key plan that lists them |
| P24 unoffered properties | an earlier access-matrix run on approved functions, then a two-key scoped plan with a second account |
| B34 host_discovery | a target of type network range |
| B37 service CVEs | an imported CVE feed (the built-in list has no product a port banner yields) |
| N01-N14 | an imported or mounted template set |

Unreachable code paths found while listing (all reader's reading, to confirm in Phase 2): the Low branch of P15 (`access_matrix.py:329`), the High branch of D22 (`api_registration.py:338`), the Low-confidence branch of D28 (`flows.py:1351`).

## 4. Where a model is called

There is **one** call site: `provider.generate(...)` at `ai/service.py:170`, reached only from `propose` (`:191`). Nothing in `scanning/runner.py` or `scanning/dispatch.py` imports the AI layer. With the default mode (`heuristic`) no model is called at all: built-in rules produce the same proposal objects.

**Common to every call**

- **Entry:** `POST /api/ai/proposals` and `POST /api/ai/batch` (permission `ai:propose`), and one automatic path: the APK/IPA deep-analysis job (`apk/pipeline.py:425`).
- **Prompt:** a fixed system prompt (`ai/prompts.py:20-39`) that says the model is advisory and that fenced text is untrusted data; then the task; then data in `<<<DATA:{nonce} …>>> … <<<END:{nonce}>>>` fences with a fresh 12-hex nonce per prompt. No tools, no function calling, single turn.
- **Redaction:** pattern rules on every data block (`redaction.py`), then exact masking of every stored credential of the project's targets in the finished prompt (`ai/service.py:166-167`, `:210-211`).
- **Output handling:** JSON object parsed (`ai/providers/base.py:107`), validated against the agent's Pydantic model, then the agent's own `finalize` rules. Stored as a `PENDING` proposal. **Nothing else changes until a person approves it** (`ai/service.py:653 approve`, from human-only routes).
- **Limits:** 60 s a call, 240 s a proposal; self-hosted `temperature: 0`; Anthropic one retry; no per-user or per-organization token or cost cap. Prompts and raw completions are not stored.
- **Air gap:** `anthropic` mode is refused in code when `RS_AIR_GAPPED` is set (`ai/providers/__init__.py:60-65`). `self_hosted` sends to whatever `RS_AI_BASE_URL` names; that URL is not checked.

**Per agent** (reader's reading; call site, guard and approval path checked by me)

| Agent | Subject | What goes into the prompt | What comes out | Checks on the output | What approval does |
|---|---|---|---|---|---|
| Spec (`ai/agents/spec.py`) | an uploaded spec's pending functions | each function's id, name, method, path, parameter list (40 a call). Not the raw spec text. | approve / exclude and a sensitivity per function id | only ids that were asked, once each; only functions still pending | sets catalog status and sensitivity — which is what scopes a Focus scan |
| Planner (`ai/agents/planner.py`) | a target | target type, tech stack, two counts | profile, intensity, notes | enums | builds a plan with the deterministic planner; scan waits for approval |
| Input tests (`ai/agents/input_tests.py`) | a scan's input inventory | per form: field names, types, labels, placeholders, stated rules, options — text the scanned page wrote | which catalog test for which field, and at most a 64-character value for two test kinds | field must be in the inventory; test must be in the catalog and apply; a value must match a fixed character set and break exactly the stated rule; 20 forms, 160 cases | plans an input-test scan that waits for approval |
| Round designer (`ai/agents/rounds.py`) | a pentest | crawled paths and parameter names, forms and field names, approved functions, finding titles and endpoints, last round's coverage text | family names and page or form references | families must be on the fixed list and available; references must be known ones; the model writes no URL and no value | plans the next round; scan waits for approval (or one-step approve-and-start by a person) |
| Triage (`ai/agents/triage.py`) | a finding | title, description, endpoint, parameter, **stored evidence** (6,000 characters), CWE, current rating | CVSS 4.0 vector, severity, confidence, priority, false-positive flag, rationale | score and severity recomputed from the vector; lifecycle rules; refused if a person already confirmed the severity | sets the finding's rating, or marks it false positive |
| Remediation (`ai/agents/remediation.py`) | a finding | title, description, CWE, stack, the app's own guidance | fix text and references | length caps | appends to the finding's fix note |
| Compliance (`ai/agents/compliance.py`) | a finding | title, description, control catalog text | control ids | only controls in the catalog | replaces the finding's control mapping |
| Reporter (`ai/agents/reporter.py`) | a project | names, counts, up to 8 finding titles | summary text | length caps | nothing; the text is not used by report generation |
| APK/IPA review (`ai/agents/apk_review.py`) | an app analysis | decompiled code excerpts (40 files × 6,000 characters) | up to 60 findings with file and line | dropped if the file was not shown; evidence replaced by the stored line when the line is in the excerpt | **creates or refreshes finding rows** |

**The two questions the brief asks**

- *Can a model invent a web-scan finding?* No path exists. Web findings are built only by check code from an observed answer. The one agent that creates findings is the mobile-app review, after a person approves, and its evidence is tied to code the model was shown.
- *Is target content in a prompt?* Yes, in three agents: triage (stored evidence, which holds response excerpts), input tests (labels and field names from scanned pages) and the round designer (paths, field names, finding titles, coverage text). None of them is in the scan run.
