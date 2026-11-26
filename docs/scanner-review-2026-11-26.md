# RiftScope scanner review — code review and test runs

26 November 2026. Code reviewed: `appterrace/riftscope` at `73b94d0`. The Phase 1 map (pipeline, every rule, every AI call point) is the companion file `scanner-review-2026-11-26-map.md`.

No code was changed. The only host scanned was a local OWASP Juice Shop container on `127.0.0.1:5105`.

## 1. Verdict

The scanner is carefully built where it sends traffic and weak where it decides what to look at and what to tell the reader.

- **The safety core held.** Every request the scanner sent in nineteen scans went to the test target. Stop worked in 2 to 3 seconds and kept its findings. The same scan run twice gave identical findings.
- **Detection at defaults is close to nothing on a modern single-page application.** Quick kept 0 findings. Full kept 10 hygiene findings and none of the 21 known weaknesses in reach of a scan. With every non-destructive option on it found 3 of 21; with both keys, 4 of 21 on a full scan with ZAP attacking and 6 of 21 on a Focus scan with a hand-written spec. Across all runs: 8 of 21.
- **The three modes do not mean what their names say.** Quick filters after it has run everything. Full at defaults tests one page. Focus tests more than its functions, trusts a parser that loses common spec shapes, and scans functions that do not exist without saying so.
- **The report under-reports.** High-severity results the engine is not sure of are "leads", left out of the body and the risk rating. The everything-on run's report showed no High finding, although the run found a SQL injection. A fixed paragraph claims every finding was confirmed by a person.
- **Three concrete safety defects.** A credential sent in a URL is written in clear to the worker's log on every request. Nuclei ran at five times the approved rate. The switches that open private addresses to a project are set by one user with no second person.
- **A crash loses the run.** A killed worker lost every finding and the scan read "running" for 259 seconds. The scan's browser fails to sign in at the Thorough rate on a page that long-polls.
- **The AI layer is soundly shaped and was not exercised.** No model is called during a scan, and the default mode calls no model at all. Proposals are validated and wait for a person.

## 2. Scores

| Area | Score | Reason |
|---|---|---|
| Scan modes | 4 / 10 | The names promise more than the modes do: Quick filters after execution, Full at defaults tests one page, Focus leaks and its parser loses headings, query names and base paths. |
| Detection quality | 4 / 10 | What the checks reach they judge well (no strict false positive outside one parser-caused group), but they reach little: 0 of 21 at defaults, query parameters only, shallow discovery on a single-page app. |
| AI layer | 7 / 10 | One call site, propose-only, validated output, human approval, off by default. Missing quotas, an organization check on approval and an air-gap rule for the self-hosted URL. Not tested with a model. |
| Safety | 6 / 10 | Strong per-request scope control and a non-destructive default; weakened by secrets in logs, an engine that ignores the approved rate, self-service scope switches and nothing enforcing the proxy below the engines. |
| Engine reliability | 5 / 10 | Clean stop, honest partial results, exact repeatability; but findings live in memory until the end, there is no resume, a dead worker takes over four minutes to notice, and browser sign-in stalls on a long-poll. |
| Findings and reporting | 4 / 10 | Duplicates dominate (two facts were 45 of 56 findings), the most serious results are hidden as leads, the method text is not true of the runs, there are no reproduction steps. |
| Tests | 6 / 10 | A large, well-designed suite (2,449 tests, real sockets, "must not report" twins) that nothing runs: CI last ran on 22 November, failed within three seconds, and has no run for the reviewed commit. Gaps on the proxy path, tenancy and determinism. |

## 3. What the runs showed (Phase 3)

**Setup.** RiftScope from the reviewed commit: API, a separate worker, PostgreSQL, Chromium, Nuclei 3.11.1 with the Update Server's 14-template pack, ZAP 2.17.0 (both downloads matched the checksums the project pins). Target: the Juice Shop image the repo's own benchmark pins by digest. Two accounts set as that benchmark sets them: a browser sign-in and a JSON sign-in. The session's outbound proxy was removed from the stack's environment, so its processes had no route off the host. Each run had its own project and target, so its findings are its own.

### 3.1 Runs, duration, requests, AI tokens

| Run | Mode and settings | Result | Time | Requests by the scanner | Engine requests | Findings | Of which "leads" |
|---|---|---|---|---|---|---|---|
| R1 | Quick, defaults (Active) | completed | 37 s | 122 | — | 0 (10 made, dropped below the floor) | — |
| R2 | Full, defaults | completed | 36 s | 119 | — | 10 | 3 |
| R2b | R2 again | completed | 36 s | 119 | — | 10 | 3 |
| R3 | Focus, defaults, 30 functions from a Markdown spec | completed | 252 s | 979 | — | 56 | 24 |
| R4 try 1, 2 | Full, Thorough, crawl, rendering, Nuclei, ZAP (rate 8/s) | **failed at sign-in** | 12 s | 23 | — | 0 | — |
| R4 | The same at 4 requests/second | completed, partial | 261 s | 826 | Nuclei 216, ZAP 73 connections | 44 | 19 |
| R4b | R4 again | completed, partial | 260 s | 829 | 216, 73 | 44 | 19 |
| R5b | Focus with both keys (six attack classes) | completed | 349 s | 1,367 | — | 67 | 27 |
| R5a | Full with both keys: Thorough at 4/s, crawl, rendering, Nuclei (all 14 templates), ZAP attacking, four attack classes | completed, partial | 835 s | 1,040 | Nuclei 415, ZAP 2,128 connections | 46 | 21 |

- **AI token use: 0 in every run.** The stack ran in the default `heuristic` mode; no model is called in a scan in any mode.
- **Requests against the plan's estimate:** 122 against 4,954 (R1), 979 against 7,954 (R3), 826 against 83,200 (R4).
- **Engine traffic is not in the request log.** In R5a, 2,543 of 3,583 requests (71%) came from Nuclei and ZAP.
- **The engines added no finding of their own on this target.** Nuclei: 0 findings from 216 requests (R4) and 415 (R5a). ZAP's attack: nine minutes, 2,128 connections, two low-value alerts; it did not report the SQL injection the built-in class proved on the same parameter.
- **Where requests went:** every sent request was to `127.0.0.1`. One per run went to port 443 (the transport check asks the other scheme); the rest to port 5105. In R4 the browser wanted 40 off-origin resources and 22 state-changing requests; none was sent.

### 3.2 Detection scorecard

The known-vulnerability list is the repo's own answer key for this Juice Shop build (`tools/benchmark/truth/juice-shop.yaml`): 21 weaknesses in reach of a scan, scored with the repo's scorer. I count one finding for one weakness; the project's scorer counted the search SQL finding twice ("scorer only" below).

**found** = filed at High confidence. **lead** = filed below High confidence, so outside a report's body.

| Known weakness | R1 Quick | R2 Full | R3 Focus | R4 Full, all on | R5b Focus, two keys | R5a Full, two keys |
|---|---|---|---|---|---|---|
| SQL injection in the sign-in's e-mail | — | — | — | — | lead | lead |
| SQL injection in the product search | — | — | lead | lead | lead | found |
| A query operator in a review's id changes every review | — | — | (scorer only) | (scorer only) | (scorer only) | (scorer only) |
| The search page writes its query into the page as markup | — | — | — | — | — | — |
| The /ftp folder lists and serves internal files | — | — | — | found | — | found |
| Prometheus metrics are served to anyone | — | — | — | lead | — | lead |
| The server's access logs are listed and served | — | — | — | — | — | — |
| An unexpected request is answered with the error and its stack | — | — | — | — | — | — |
| /redirect goes wherever its allowlist can be talked into | — | — | — | — | — | — |
| A basket is served to a customer who does not own it | — | — | — | — | found | — |
| What the administration page shows is served to any customer | — | — | found | — | found | — |
| A product can be changed without being an administrator | — | — | — | — | — | — |
| Registering with "role" in the body makes an administrator | — | — | — | — | — | — |
| Registration takes what its own page refuses | — | — | — | — | — | — |
| A basket item is taken with a negative quantity | — | — | — | — | — | — |
| The complaint upload takes files of a kind and size its page refuses | — | — | — | — | — | — |
| A session token is accepted unsigned, or signed with the public key | — | — | — | — | found | — |
| The profile form changes the user name without a token of its own | — | — | lead | — | lead | — |
| A test account's password is in the application's script | — | — | — | — | — | — |
| The profile image is fetched from any address the user gives | — | — | — | — | — | — |
| A library with known vulnerabilities is shipped | — | — | — | — | — | — |
| **Found or lead, of 21** | **0** (0 found) | **0** (0 found) | **3** (1 found) | **3** (1 found) | **6** (3 found) | **4** (2 found) |
| Project's own scorer | 0 | 0 | 4 | 4 | 7 | 5 |

### 3.3 True positives, false positives and misses per mode

| Run | Findings | Distinct titles | On the known list (of 21) | True, beside the list | False positives | Same title at another address | Missed (of 21) |
|---|---|---|---|---|---|---|---|
| R1 Quick, defaults | 0 | 0 | 0 | 0 | 0 | 0 | 21 |
| R2 Full, defaults | 10 | 9 | 0 | 10 | 0 | 1 | 21 |
| R3 Focus, defaults | 56 | 13 | 3 (1 found, 2 leads) | 53 | 0 | 43 | 18 |
| R4 Full, everything on | 44 | 16 | 3 (1 found, 2 leads) | 41 | 0 | 28 | 18 |
| R5b Focus, both keys | 67 | 19 | 6 (3 found, 3 leads) | 56 | 5 | 48 | 15 |
| R5a Full, both keys | 46 | 18 | 4 (2 found, 2 leads) | 42 | 0 | 28 | 17 |

- **True positives worth naming:** the SQL injection in the product search (a lead in R3, R4 and R5b; proven and filed Critical in R5a by the two-key class); one account reading another's user object (R3, R5b); another account's basket by number, and a session token accepted unsigned (R5b); the `/ftp` listing and `/metrics` (R4 and R5a, Thorough only).
- **The five false positives in R5b** are "API function answers without authentication", High severity and High confidence, on `/api/Challenges`, `/api/SecurityQuestions`, `/rest/admin/application-version`, `/rest/admin/application-configuration` and `/rest/memories`. The application serves these to anyone on purpose. They were filed because the Markdown parser gave every function under the heading "Administration and misc" the role `admin` (MOD-7), and the access check trusts that role.
- **Findings on things that are not there:** in R3 three CORS findings sit on `/api/DoesNotExist`, `/rest/legacy/users/:id` and a GET of the POST-only sign-in — error pages (MOD-6). Counted above in the "same title" column.
- **Why the misses:** the sign-in SQL injection, registration and basket-quantity flaws live in JSON bodies (DET-1); the DOM XSS and upload are behind routes the crawl never opens (DET-2); the password in the script is past the 1 MiB cut (DET-5); the stack traces are on paths that always fail (DET-6); the redirect needs an allow-listed value (DET-8).

### 3.4 The same scan twice

| Pair | Findings | Only in one run | Rated differently | Requests |
|---|---|---|---|---|
| R2 and R2b (Full, defaults) | 10 and 10 | 0 | 0 | 119 and 119 |
| R4 and R4b (everything on) | 44 and 44 | 0 | 0 | 826 and 829 |

The only differences were three evidence texts in R4/R4b, which quote the run's random marker. The scan path is deterministic on this target.

### 3.5 Failure cases

| Case | What I did | What happened |
|---|---|---|
| F1 Stop during the checks | Stopped a Full scan with crawl and rendering at request 125 | `cancelled` 3.0 s later; 36 findings kept; later stages marked "not run — stopped by a user"; no browser process left. |
| F1b Stop during ZAP | Stopped 25 s into ZAP's stage | `cancelled` 2.0 s later; 5 findings kept; the ZAP process gone. |
| F2 Kill a worker | `SIGKILL` to the worker at about 150 requests | Scan read `running` for 259 s; live progress vanished after 30 s. Then `failed`: "the scan executor 'worker-1' stopped responding". **0 findings stored**; 158 request-log rows kept; the row says 0 requests. No orphaned browser. Restarting the worker did not resume it. |
| F3 Target goes offline mid-scan | Stopped the container at request 41 | `completed` 13 s later with a partial reason naming six checks; 7 findings kept; 13 of 19 checks marked complete. |
| F3b Target offline from the start | Planned and approved with the container down | `failed` after 73 requests and 25 s: "The target did not answer any request (Connection refused). Nothing was tested." Correct, but every check was tried first. |
| F4 Invalid Focus spec | 12 bad specs and 5 bad plans, no target traffic | Empty, whitespace, no functions, bad JSON, binary: 400 or 422 with a clear message. YAML alias bomb: refused in 0.2 s. 120,000 functions: accepted in 1.0 s, **silently cut to 1,000**. Heading-style endpoints and pasted YAML: **refused** as "no functions". Focus plan with no valid function: **accepted** with 0 scoped endpoints. |
| F5a Invalid token, login check set | Bearer token with a bad signature | `failed` in 1 s: "logged-in check still unauthenticated (HTTP 401)". |
| F5b Invalid token, no login check | The same token, no check | `completed`, 79 requests, 9 findings; coverage says authenticated, session "unverified"; **no partial reason**. |
| F6 Credential in the URL | API key as a query parameter | Request log masks it. **The worker's log holds it in clear on every request.** |
| F3c Credential in the URL, login check fails | The same, with the target down | **`scan.error` and the timeline hold the key in clear**; the login-test endpoint masks the same text. |
| Sign-in at the Thorough rate | R4 tries 1 and 2 | Browser sign-in failed twice; passed 10 of 10 times at 4 requests/second (REL-4). |

Not tested here: an expired session that is then renewed (Juice Shop's tokens carry no expiry and cannot be revoked) — see section 8.

## 4. Issue table

**How to read the evidence column.** "Run" entries are things I observed in Phase 3 (run ids are defined in section 3.1). File references are relative to `api/app/`. A dagger (†) marks a line that a parallel reviewer read and reported and that I did not re-read myself; everything else I checked at the cited line or saw in a run. Effort: S = hours, M = days, L = a week or more.

### Scan modes

| ID | Issue | Evidence | Severity | Recommended fix | Effort |
|---|---|---|---|---|---|
| MOD-1 | Quick's "Critical and High only" is applied when findings are stored, not before checks run. A Quick scan costs the same traffic as Full. | Run R1: 20 checks, 122 requests, 10 findings made and dropped (`below_floor`), 0 kept. `scanning/runner.py:2102`; checks are chosen by intensity alone, `scanning/planner.py:711`. | Medium | Skip rules whose highest severity is under the floor. Show "N results below the floor were not kept" on the result. | S-M |
| MOD-2 | Quick cannot report several serious classes because their rules stop at Medium: reflected XSS even after a browser confirmed it, stored XSS, CSRF, open redirect. | Map section 3 (B08, B15, D30, D31); `scanning/xss_confirm.py:97-112`†. | High | Rate browser-confirmed and stored XSS High. Derive severity from each rule's vector (FND-6). | S |
| MOD-3 | "Full" at defaults tests one page. Crawl, rendering, Nuclei, ZAP, Thorough's two checks and every two-key class are opt-in. | Run R2: 119 requests, all to `/` and fixed paths; 10 hygiene findings; 0 of 21 known weaknesses. `scanning/planner.py:626-657`; `schemas.py:535-585`. | High | Make crawl (and rendering where a browser is installed) part of Full. On every result, list what the chosen mode did not run. | M |
| MOD-4 | A Focus scan is not confined to its functions: every check tests the base URL first, and 11 host-level checks ask fixed paths. With two keys the attack classes also take forms and links found on the pages. | Run R3: 102 of 979 requests to paths not in the spec (`/` 38 times, 23 API-doc guesses, 12 GraphQL paths, robots, sitemap, scripts, sign-in traffic). `scanning/runner.py:1537-1541`; `scanning/checks.py:223`; `scanning/runner.py:1577-1591`. Run R5b (both keys): 40 of 388 attack requests went to paths not in the spec — 24 POSTs to `/profile/image/url` and 5 to `/profile/image/file` (forms found on the approved `/profile` page; an uploaded `.php` file was left there) and six guessed sign-in paths (`/login`, `/admin`, `/wp-login.php` …). | High | A strict Focus option, on by default: only approved method + path, plus sign-in. Host-level checks by explicit choice. | M |
| MOD-5 | A Focus plan with no usable function is accepted and becomes a base-URL scan with no warning. | F4 cases 13-16: empty list, another target's function id, a made-up id, a function still pending — each HTTP 200 with 0 scoped endpoints. `routers/scans.py:344-348`; `scanning/focus.py:52-60`. | Medium | Refuse (422) a Focus plan that resolves to no function; name the ids that were dropped. | S |
| MOD-6 | A function that does not exist is scanned like one that does. Findings are filed on its error page and nothing reports it as missing. | Run R3: `/api/DoesNotExist` and `/rest/legacy/users/:id` got 37 requests each, 36 answered HTTP 500; a CORS finding was filed on each; every check read "complete". `scanning/runner.py:1543-1554`. | High | Ask each function once before the checks. Keep a state per function (answered, not found, wrong method, refused). Skip per-URL checks on 404, 405 and 5xx. | M |
| MOD-7 | The Markdown parser loses common ways of writing a spec. | Runs (F4 and R3): endpoints written as headings (`### GET /users/{id}`) → 422 "No API functions were found"; query names dropped (`/rest/products/search?q=apple` stored with no parameters); a line with a full URL dropped silently; `:id` kept and requested literally; role taken from the section heading — all ten functions under "Administration and misc" became role `admin`, including `/ftp` and `/redirect`. In R5b that guess produced five High, High-confidence findings "API function answers without authentication" on functions the application serves to anyone on purpose. `specs/parsers.py:878-992`. | High | Read heading lines for endpoints. Keep query names. Turn `:id` and `<id>` into `{id}`. Accept full URLs and keep the path. Infer role from the function's own line only. | M |
| MOD-8 | An OpenAPI base path in `servers` is ignored, so every function is requested at the wrong address. | F4 case 7: `servers: http://…/api` with path `/Products` stored as `/Products`. No read of `servers` or `basePath` in `specs/parsers.py:490-531`†. | High | Apply the server path relative to the target's base URL; warn when the spec's host is not the target's. | S-M |
| MOD-9 | YAML pasted under the form's default `.md` name is refused. | F4: a valid YAML OpenAPI document → 422. Detection is by extension, `specs/parsers.py:1149-1150`†. | Medium | Sniff `openapi:`, `swagger:` or `paths:` in the text. | S |
| MOD-10 | A huge spec is cut to 1,000 functions without saying so. | F4 case 6: 120,000 functions in 4.6 MB → 201, 1,000 kept, no notice. `routers/specs.py:134`. | Low | Return parsed, kept and dropped counts. | S |
| MOD-11 | Functions with a placeholder (`/users/{id}`) are skipped by the non-destructive checks. | Run R3: 5 of 30 functions skipped and listed. `scanning/runner.py:1545`. Only the object-access check filled ids in. | Medium | Fill placeholders from examples, list functions or the accounts' own objects for the per-URL checks too. | M |
| MOD-12 | The request estimate is 40 to 100 times the traffic, and it triggers a false "will exceed the budget" note. | R1: 4,954 estimated, 122 sent. R3: 7,954 against 979 (budget 5,000). R4: 83,200 against 826 + 216. `scanning/planner.py:213-325`, `:1441`. | Low | Show an expected figure beside the upper bound. | S |
| MOD-13 | "Focus (Quick or Full)" as the brief describes it does not exist. Focus is a third profile with Full's floor. | `scanning/planner.py:140-144`; `web/src/features/scans/useScanForm.ts:185`. The API accepts function ids with any profile; the web app does not send them. | Low | Decide the intended behaviour; if wanted, a floor choice on Focus. | S |
| MOD-14 | One regex in the Postman parser is quadratic, and parsing has no time limit. | Offline timing of `_HOSTLIKE_RE` (`specs/parsers.py:538`): 5,000 characters 0.19 s, 10,000 0.57 s, 20,000 2.5 s. Uploads may be 15 MB. | Medium | Cap the string length before matching; parse in a process that can be killed. | S |
| MOD-15 | A Markdown spec cannot state a request body, so the classes that need one never run on it. | Run R5b: `api_input_validation` sent 0 requests ("one whose body the specification does not state"); the registration and write-as-another-account tests did not run; the known registration and basket-quantity flaws were missed. `scanning/api_attacks.py:1190`†. | Medium | Let a prose spec state fields (a table or a JSON example under the endpoint), or take the body shape from calls the scan's browser saw. | M |

### Detection quality

| ID | Issue | Evidence | Severity | Recommended fix | Effort |
|---|---|---|---|---|---|
| DET-1 | Without two keys, injection checks test GET query parameters only. JSON and form bodies, path segments, headers and cookies are untested. | `scanning/checks.py:1323-1326`†; `scanning/crawl.py:275`†. On Juice Shop this left the sign-in SQL injection, the review NoSQL injection and every JSON function untested in R1-R4. | High | Probe body fields of requests the browser saw on read-only calls (search, list, filter), and path segments, with the same benign markers. | L |
| DET-2 | Discovery on a single-page application is shallow. Without rendering the crawl sees `/`. With rendering it reads the first view and clicks nothing. Script bundles are not read for routes or API paths. | R2: every per-URL check ran on `/` only. R4: 1 page rendered, 17 addresses found, the search route and its DOM XSS not reached. No bundle-mining code in `scanning/`. | High | Read bundles for route and endpoint strings (as unapproved candidates); bounded click exploration; visit hash routes found later. | L |
| DET-3 | What a scan discovers is not used by the same scan. API calls the browser saw and a served API description wait for a person to import and approve them. | R4 kept 14 API calls "by their shape" and tested none as objects; the basket IDOR was missed, while R3 (functions approved) found the user-object one. `routers/specs.py:251-320`. | Medium | Feed read-only GET calls seen in the run to the object-access check automatically. | M |
| DET-4 | Nuclei is given the base URL and approved functions, never the crawled pages. | R4: 6 templates sent 216 requests to `/` and found nothing; the built-in check found the SQL error at `/rest/products/search?q=`. `scanning/runner.py:1005-1036`, `:1874`. | Medium | Hand crawled pages with parameters to Nuclei, within a bound. | S-M |
| DET-5 | Scripts over 1 MiB are cut before they are read for secrets and library versions. | Juice Shop's `main.js` is 1,805,586 bytes; its hard-coded test password sits at byte 1,507,865. `MAX_SCRIPT_BYTES`, `scanning/checks.py:2913`. R4: 3 script requests, 0 findings. | Medium | Scan scripts in a stream, or raise the cap for the secret and version patterns. | S |
| DET-6 | A path that always answers with a stack trace is never reported. | R3 received 150 HTTP 500 answers carrying an Express stack trace whose signatures are on the list (`scanning/wordlists.py:220-222`). No finding. The host-level probe asks a made-up root path (the application serves its shell there); the per-parameter check ignores a signature the unprobed page also has. | Medium | Report an error signature on any answered page, once per site. | S |
| DET-7 | A SQL injection found without two keys stays a "possible" lead at Medium confidence even when the database error is unambiguous. | R3, R4: `Parameter 'q' causes a database error (possible SQL injection)`, High, confidence Medium. `scanning/checks.py:1345-1358`. Even with two keys the sign-in injection stayed a lead in R5b (`Sign-in field 'email' causes a database error`): the sign-in test has no boolean step and its timing step has no SQLite form (`scanning/signin_tests.py:786`†). | Medium | Confirm with a paired control (`''`), then file at High confidence. | S |
| DET-8 | An open redirect behind an allow-list is missed. | R3, R4: `/redirect?to=` tested, nothing found. Only the marker host and two prefix forms are sent, `scanning/checks.py:1823-1824`. | Low | Where the spec or crawl shows an example value, try it as a suffix or parameter of the marker address. | S |
| DET-9 | False-positive paths visible in the code (not seen in my runs). | "Site served over cleartext HTTP" for any `http://` base, `scanning/checks.py:2278-2303`†. Database-error branch has no control request, `:1339-1370`†. Template injection needs only the product to appear in the body, no baseline, `scanning/active_probes.py:245-248`†. Upload "served" is satisfied by an echo of the file name, `scanning/attacks.py:1369`†. "Flow value changed" fires on any differing number, `scanning/flows.py:1341`†. | Medium | Add a control or baseline to each. | M |
| DET-10 | Classes with no check at all: insecure deserialization, resource limits beyond sign-in, request smuggling, cache poisoning, JWT algorithm confusion, OAuth/OIDC flaws, subdomain takeover, WebSockets, old API versions, prototype pollution. XXE, LDAP, XPath, NoSQL and remote file inclusion exist only in ZAP's attack mode or two-key templates. | Phase 1 map, section 3; coverage tables in section 5.2. | Medium | Prioritise by customer profile; deserialization and resource limits first (both are on the standard lists). | L |
| DET-11 | Authenticated scanning: no token refresh; a static credential without a login check is never verified; a session lost late may go unreported. | F5b: a dead token with no check → scan "completed", coverage says authenticated / unverified, no partial reason. `scanning/auth.py:1100`†; `scanning/transport.py:1523-1525`†. | Medium | Require or strongly warn on a missing check; read a token's expiry; re-check the session after each stage and engine. | M |
| DET-12 | The crawl keys pages by path, so sites routed by a query parameter collapse to one page. | `scanning/crawl.py:375`. | Medium | Key by path plus routing parameter. | M |
| DET-14 | On this target the engines added cost and no finding of their own. | R4: Nuclei 216 requests, 0 findings. R5a: Nuclei 415 requests, 0 findings; ZAP's attack ran 544 s over 17 seeded requests with 52 rules (2,128 connections) and reported two low-value alerts, not the SQL injection the built-in class proved on `q`. Cause not determined. | Low | Check what the seeds carry (parameters, session) before counting an engine run as coverage; show each engine's yield in the result. | M |
| DET-13 | A served API description larger than 64 KiB is truncated and never kept. | `scanning/checks.py:2831` with `MAX_BODY_BYTES`, `scanning/transport.py:77`. | Medium | Fetch it with the larger limit. | S |

### AI layer

| ID | Issue | Evidence | Severity | Recommended fix | Effort |
|---|---|---|---|---|---|
| AI-1 | Approving, rejecting or promoting a proposal does not check the organization. | `routers/ai.py:243-258`, `:307-361`, `:395-405`; `ai/service.py:653-697` — none calls `visible_to`; the read route does (`:235`). Latent today: these need Lead or Admin, who cannot be pinned to an organization. | Medium | Add the visibility check to the four routes. | S |
| AI-2 | The mobile-app review can store evidence the model wrote. | `ai/agents/apk_review.py:712-718`: when the model's line is not in the excerpt, confidence is lowered but `evidence` is kept as written. | Medium | Blank the evidence in that branch. | S |
| AI-3 | No quota, token cap or rate limit per user or organization; a model call runs inside the web request for up to 240 s. | `config.py:216-219`, `:264`†; `ai/service.py:150-175`†. | Medium | Per-organization budgets; run calls as background jobs. | M |
| AI-4 | Air-gapped mode refuses only the hosted provider. The self-hosted URL is used as given and labelled local; its client honours proxy variables. | `ai/providers/__init__.py:60-65`; `ai/providers/self_hosted.py:84-87`†. | Medium | In air-gapped mode require a private address; set `trust_env=False`. | S |
| AI-5 | Target-written text reaches three prompts (triage evidence, page labels, paths and titles). Fences and output checks bound what a reply can do, but a page can argue for "false positive" inside quoted evidence. | `ai/agents/triage.py:75-83`†; `ai/prompts.py:20-79`†. Not tested: no model was available. | Medium | Show the approver the exact text the model saw; flag inputs that read like instructions; never approve false-positive proposals in a batch. | M |
| AI-6 | A failed model call leaves no audit entry although the prompt was sent. | `ai/service.py:218-223` against `:253`†. | Low | Audit the attempt. | S |
| AI-7 | The hosted mode cannot start from the shipped image. | `anthropic` is in neither `api/pyproject.toml` nor `api/uv.lock`. | Low | Add it as an optional dependency, or document the step. | S |
| AI-8 | Webhooks, mail, trackers, single sign-on and DNS ownership checks ignore the air-gap flag. | Readers' table†: `notify.py:349-360`, `trackers/service.py:47`, `routers/oidc.py:27-34`, `verification.py:72-84`. | Low | In air-gapped mode refuse public destinations. | S-M |

### Safety

| ID | Issue | Evidence | Severity | Recommended fix | Effort |
|---|---|---|---|---|---|
| SAF-1 | The worker writes every request URL, unmasked, to its process log. A credential that travels in the URL is logged on every request. | F6: API key as a query parameter → the key in clear in `worker.log` (2 lines for 2 requests); the request log masks the same URL. `worker.py:104` sets the root logger to INFO, so the HTTP library logs each request line. Also reaches GET form logins, `scanning/auth.py:641-643`. | High | Set the HTTP library's loggers to WARNING in worker and API. Add a test that greps the log. | S |
| SAF-2 | A failed login check writes the unmasked address into the scan's error text and timeline. | F3c: `scan.error` = `…/rest/user/whoami?api_key=<key> failed: Connection refused`. The login-test endpoint masks the same text. `scanning/runner.py:1303-1304`; `scanning/transport.py:1914-1918`. | Medium | Pass these strings through the run's mask. | S |
| SAF-3 | A proxy in the worker's environment switches off address pinning: the proxy resolves the name again. | `scanning/transport.py:322-335`, `:863-864`, `:906-909`. This review's own host had `HTTPS_PROXY` set; I removed it for the test stack. | Medium | Refuse to scan through an environment proxy unless explicitly configured; show it in the system check. | M |
| SAF-4 | Nuclei ignores the plan's request rate, and its traffic is outside the request budget and the request log. | R4: plan approved at 4 requests/second; Nuclei sent 216 requests in 10.5 s (about 20 a second); R5a: 415 in 20.5 s. In R5a 71% of all traffic was engine traffic the request log does not hold. `scanning/settings.py:56`; `scanning/runner.py:1869`. | High | Cap Nuclei at the plan's rate (the retest already does, `scanning/retest.py:653`). Log proxy connections per scan. | S |
| SAF-5 | The switches that widen scope — private addresses, the cloud metadata address, port scans — are set by one Lead with a PATCH: no second person, and an API token can do it. With a DNS proof of a name the user controls, the scanner can be pointed at internal addresses of whoever operates it. | `routers/projects.py:154-189` (no `HumanOnly`; it appears only at `:294` and `:383`); `scanning/policy.py:176-183`. | Critical in a shared SaaS; Low on a single-team install | An operator-level deny list that no project can override when running as a service; a second person and human-only for the switches. | M |
| SAF-6 | Ownership is proven once and never again. The proven name may later resolve elsewhere, and scans follow it. | Verification is written only at `routers/targets.py:1086`†; `scanning/policy.py:160-188` accepts whatever the name resolves to. | High as a service; Medium on-prem | Repeat the proof at approval and start; expire it; record the resolved addresses and stop when they change. | M |
| SAF-7 | One Lead can upload any file as Rules of Engagement, verify by DNS, grant destructive testing, plan and approve — alone. | `second_approver` defaults to "off", `scanning/settings.py:85`. Documents are stored unparsed, `documents.py:36-56`†. | High | Default the policy to "destructive" at least; require a second person for activation and grants. | M |
| SAF-8 | Admin, Lead and Tester cannot be limited to an organization and see all of them; settings, queue, kill switch, audit log and notification channels are instance-wide. | `routers/users.py:27`, `:51-53`. | Critical if one instance serves several customers' own staff; not an issue with one instance per customer | State the model and enforce it: one instance per customer, or make every role pinnable and scope the instance-wide parts. | M-L |
| SAF-9 | Nuclei, ZAP and the browser are told to use the scope proxy; nothing below them enforces it. The firewall script is manual, IPv4 only and not applied by any compose file. | `scanning/engines.py:460-461`; `deploy/worker-egress.sh:16-29`†. No bypass was demonstrated. | Medium | Run engines and browser in a network namespace whose only route is the proxy. | L |
| SAF-10 | ZAP's spider is not held to the "state-changing link" and logout rules the built-in crawl keeps. | `scanning/zap.py:335-345`†; `scanning/egress_proxy.py:373-390`†. | Medium | Put the action words and logout markers into ZAP's exclusions and the proxy. | S-M |
| SAF-11 | The list of "do not request" link words is 18 English words. GET forms are crawled and probed about 40 times per parameter. | `scanning/actions.py:23-44`; `scanning/crawl.py:274-277`†. A GET newsletter or reset form would send one mail per probe. | Medium | A longer list, editable per target; no probing of GET forms with email or message fields. | M |
| SAF-12 | Withdrawing the destructive grant does not stop a destructive scan that is already running. | `scanning/dispatch.py:371-380` ("a run keeps the grant it started with"). | Medium | Ask for the grant in the per-poll gate check. | S |
| SAF-13 | The transport check asks ports 80 and 443 of the host whatever port was proven. | R1: `GET https://127.0.0.1/` for a target on port 5105. `scanning/policy.py:77-85`. | Low | Limit a single-port proof to that port. | S |
| SAF-14 | Over HTTPS a Nuclei template can name another virtual host on the target's address. | `scanning/nuclei_screen.py:485-509`†: the Host header is read for its port only. | Medium | Hold back templates whose Host is not the target's. | S |
| SAF-15 | The two-key classes fill form fields with a real third-party host: `http://example.com/` for URL fields and `riftscope@example.com` for e-mail fields. A form that fetches or mails what it is given makes the target contact that host. | `scanning/attacks.py:398-404`. Not seen to happen in my runs. | Low | Use `.invalid` names, or the scan's own callback address. | S |

### Engine reliability

| ID | Issue | Evidence | Severity | Recommended fix | Effort |
|---|---|---|---|---|---|
| REL-1 | Findings exist only in the worker's memory until one write at the end. A crash loses all of them. | F2: worker killed at about 150 requests → 0 findings stored; the scan row says 0 requests although the request log has 158 rows. `scanning/runner.py:1344`, `:2145`. | High | Store findings as each stage ends. | L |
| REL-2 | A dead worker is noticed late. | F2: the scan read "running" for 259 s after the kill; live progress vanished after 30 s. `config.py:146` (180 s) plus two housekeeping passes. | Medium | A shorter default; show "executor silent for N s" on the scan. | S |
| REL-3 | There is no pause and no resume. An interrupted scan must be planned and approved again and re-sends everything. | F2 after the worker restarted: still failed. `enums.py:59-71`; `scanning/runner.py:3124-3150`. | Medium | Re-queue an interrupted scan from its last finished stage (needs REL-1). | L |
| REL-4 | The scan's browser has its requests served one at a time, so one long-poll blocks the page. Browser sign-in then fails. | R4 attempts 1 and 2 (Thorough, 8 requests/second): "step 2 (click) could not be repeated" both times, after `GET /socket.io/` hung for the 8 s request timeout — the same 8 s as the click timeout (`scanning/render_page.cjs:1134`). The same login passed 10 of 10 times at 4 requests/second. R4 also lost 6 of 309 reflection requests this way. | High | Serve browser requests concurrently; give long-polls their own short timeout; make the step timeout longer than the request timeout. | M |
| REL-5 | No circuit breaker. A scan of a dead target tries everything before it fails. | F3b: 73 requests in 25 s to a closed port, then "Nothing was tested". With a host that drops packets each would wait 8 s (not tested). `scanning/runner.py:1822`. | Medium | Stop a check after N unanswered requests in a row; re-probe before each stage. | M |
| REL-6 | No back-off on 429 or 503 and no reading of `Retry-After`. | No match for either in `scanning/`. Not tested live. | Medium | Slow the limiter on repeated 429/503; honour a capped `Retry-After`. | M |
| REL-7 | The store is one transaction with no retry. If the database is unreachable the scan ends itself and then cannot store. | `scanning/runner.py:1147`, `:2145`, `:3027-3033`†. | High | Retry the store with back-off; commit findings before bookkeeping. | M |
| REL-8 | No overall time limit per scan. | Only per request (32 s), per engine and the authorization window; `scanning/settings.py:53-72`. | Medium | A plan-level maximum duration that ends the scan as partial. | S |
| REL-9 | Memory grows with the target: every request record is kept; fetched pages (up to 1 MiB each) are never evicted. | `scanning/transport.py:1232`; `scanning/checks.py:435`†. | Medium | Counters instead of records; a bounded page cache. | M |
| REL-10 | The request log does one INSERT and COMMIT per request and is never pruned. | `scanning/runner.py:712-725`†. | Medium | Batch writes; retention by age. | M |
| REL-11 | A worker restarted under the same id closes its scans with status and error only: no stages, audit entry or notification. | `scanning/runner.py:3124-3150`. | Medium | Reuse the reaper's close-out. | S |
| REL-12 | In embedded mode, startup recovery shares a try block with seeding; when that fails, scans stay "running". | `main.py:173-193`†. | Medium | Run recovery in its own transaction with retry. | S |
| REL-13 | Shutdown allows 20 s; one request can take 32 s and a browser wait 57 s. The offline compose file sets no stop grace period. | `config.py:151`†; `deploy/docker-compose.offline.yml`†. | Medium | Set a stop grace period above the drain; abort the in-flight request on drain. | S |
| REL-14 | In a two-key scan, a POST is sent again after a re-login. | `scanning/transport.py:1535`. | Medium | Do not replay requests with a body. | S |
| REL-15 | Progress is "step N of M" with equal-weight stages; there is no percentage. While a scan runs, its row says 0 requests. | R3 mid-run: `sent 635`, `step 13 of 22`; `requests_made` on the row 0. `web/src/features/scans/ScanStages.tsx:146-173`†. | Low | Weight stages by planned requests; update the row's counter while running. | S |
| REL-16 | A block page or a 403 counts as an answer; the check reads "complete". | `scanning/runner.py:783-815`†. | Medium | Compare a control request per stage with the baseline page. | M |

### Findings and reporting

| ID | Issue | Evidence | Severity | Recommended fix | Effort |
|---|---|---|---|---|---|
| FND-1 | One weakness on N addresses is N findings. | R3: 24 "Permissive CORS policy" + 21 "served without Cache-Control: no-store" = 45 of 56 findings. R4: 15 + 14 = 29 of 44, and the missing CSP filed twice (built-in and ZAP). Site-wide folding covers headers, banners, cookies, SRI and libraries only (callers of `_site_fact_is_new`, `scanning/checks.py:884-3164`). | High | One finding per rule and parameter with a list of affected addresses; extend folding to CORS and cache; map ZAP alerts onto built-in rules. | M-L |
| FND-2 | The report leaves the most serious results out of its body, statistics and risk rating when the engine's confidence is below High. | R4's report: 25 findings in the body, none High, risk rating "medium". The SQL injection — the run's only High — is one of 19 "leads", listed without proof. Every Nuclei result is Medium confidence (`scanning/engines.py:395`). `triage.py:108-118`. | High | Show High and Critical leads in the body as "unconfirmed" and count them in the rating. | M |
| FND-3 | The report's method paragraph states things that did not happen. | Fixed text, `reporting/i18n.py:166-185`: "The AI assistant proposed checks and ratings; a human reviewer approved each scan and confirmed each finding … all requests were scope-enforced at an egress proxy." In these runs no model ran and nobody confirmed a finding; the report still counts `confirmed: 25`. | High | Build the paragraph from facts of the runs it covers. | S |
| FND-4 | A finding that a full scan no longer saw returns as current after any later, narrower scan: only the latest run decides. | `findings_scope.py:383-393`. Not run. | High | Decide per finding from the newest run that could have seen it. | M |
| FND-5 | There are no reproduction steps, and checks do not name their proof. The run attaches the last exchange at the finding's address. | The word "proof" does not occur in `checks.py`, `attacks.py`, `active_probes.py`, `input_tests.py` or `session_checks.py`. `scanning/runner.py:1349-1362`. Nuclei findings carry none (`scanning/engines.py:516`). | High | Each check returns the request that showed it and the one it was compared with; generate steps from them. | M-L |
| FND-6 | Severity and CVSS disagree. | 13 rules are outside the band of their own vector (e.g. `scanning/api_objects.py:853` Critical with an 8.1 vector)†. In R4's report "Site served over cleartext HTTP" is Medium with a proposed CVSS 4.0 of 8.3, and a missing Referrer-Policy is Low with 6.3. | Medium | Derive severity from the vector; label the 4.0 vector as proposed. | S |
| FND-7 | The same weakness is rated differently by different rules and engines, and cross-engine duplicates are not merged. | Default credentials: High (P28) or Critical (D06). Template injection: High (P01) or Critical (N04). | Medium | One severity table per weakness class. | M |
| FND-8 | Fix advice is generic for template injection, CRLF, GraphQL console and batching, `/metrics` and two TLS rules, and CWE-level only for traversal, SSRF, command injection, upload, IDOR and token flaws. The verify command is always a GET. | `reporting/mitigation.py:1359-1482`†, `:363-442`†. The target's stack is typed by hand and defaults to generic. | Medium | Key playbooks by check and CWE; add the missing ones; build the verify command from the stored request. | M |
| FND-9 | The finding has no HTTP method; `param` holds parameters, rule ids, template ids and banner names; OWASP is the 2021 web list only and empty on engine findings. | `models.py:631-660`†; `scanning/zap.py:682`†; `scanning/engines.py:397`†. | Medium | Add `method` and `rule_id`; map OWASP from CWE, including the API list. | M |
| FND-10 | A scan does not end in a report. Reports are made by hand, per project or target, never per scan. | `routers/reports.py:112`; `schemas.py:1481-1490`†. | Medium | A per-scan report option, offered when a scan completes. | M |
| FND-11 | Two SARIF builders with different rule ids; the report one has no fingerprints. | `sarif.py:60-62`†; `reporting/machine.py:47-61`†. | Low | One builder with stable fingerprints. | S-M |
| FND-12 | "Session token carries no expiry" is filed once per account. | R2, R3, R4: twice each, at `/` and `/rest/user/login`. | Low | One finding naming the accounts. | S |

### Tests

| ID | Issue | Evidence | Severity | Recommended fix | Effort |
|---|---|---|---|---|---|
| TST-1 | CI does not run. | GitHub Actions API, checked 26 Nov: the last three CI runs (22 Nov) failed within 3 seconds; no CI run exists for the reviewed commit; today's dependency-update runs ended `startup_failure`. | High | Fix the account or workflow start-up problem; block merges on CI. | S |
| TST-2 | No test covers the outbound-proxy path. | Every transport test forces `_outbound_proxy_applies` to False, e.g. `tests/test_kept_connections.py:44-46`†. | Medium | A test with the proxy variables set. | S |
| TST-3 | Tenant isolation is spot-tested on about eight routes. | `tests/test_access_control.py:99-133`†; about 230 routes exist. | Medium | A walk over every id-taking route as a pinned user. | M |
| TST-4 | No test for determinism, for FND-4, for severity against vector over every rule, or for site-wide dedup over three or more pages. | Readers' inventory†. | Medium | Add them; the last two are table-driven. | M |
| TST-5 | The project's benchmark measures two-key pentest rounds only, and its scorer can count one finding for two weaknesses. | R3 and R4: the single search-SQL finding satisfied both `js-sql-injection-search` and `js-nosql-injection-reviews` (`tools/benchmark/truth/juice-shop.yaml`). Default Quick, Full and Focus are never measured. | Medium | Score default modes too; one finding counts for one weakness. | S |
| TST-6 | No test of a browser sign-in against a long-polling page or at the Thorough rate (REL-4), and none that request URLs stay out of process logs (SAF-1). | Phase 3 found both on the first try. | Medium | Add both. | S |
| TST-7 | The real Nuclei and ZAP run only in a compose smoke job against plain-HTTP targets. | `.github/smoke-nuclei/check_nuclei.py:95`†; `.github/smoke-zap/check_zap.py:54`†. | Low | One HTTPS target in the smoke job. | M |

## 5. Phase 2 answers, area by area

Short answers to each question in the brief. IDs point at the issue table.

### 5.1 Scan modes

- **Quick: is it limited to Critical and High, and when?** Only at the end. Quick runs the same built-in checks as Full and drops what is below High when it stores (`scanning/runner.py:2102`). Nuclei is the one part filtered before it starts (`-severity high,critical`, `scanning/engines.py:500`). ZAP ignores the floor. In R1, Quick sent 122 requests, produced 10 findings and kept none (MOD-1).
- **Full: does it run every check?** No. A Full scan at defaults runs 17 to 20 of the built-in checks against the base URL and nothing else. Directory listing and sensitive files need Thorough; crawl, rendering, Nuclei, ZAP, port scan and the two-key classes are opt-in (MOD-3).
- **Checks no mode reaches:** input tests (D30-D38), business-flow tests (D26-D29), GraphQL mutation tests (P11-P13) and the unoffered-property test (P24) each need their own approved route. Three finding branches are unreachable code (map, section 3.6).
- **Focus: how is the spec parsed?** By deterministic code, not a model: regex mining for `METHOD /path` in prose and table rows; structured parsers for OpenAPI, Postman and HAR. A person approves each function.
- **Malformed, empty, huge spec:** handled without a crash. Empty: 400/422. No functions: 422. Bad JSON: 422. YAML alias bomb: refused in 0.2 s. Binary: 422. Huge (120,000 functions, 4.6 MB): accepted in 1.0 s and silently cut to 1,000 (MOD-10). One real weakness: a Postman URL regex is quadratic (20,000 characters took 2.5 s offline; `specs/parsers.py:538`) (MOD-14).
- **A function that does not exist:** scanned like any other. Findings are filed on its error page and nothing reports it as missing (MOD-6).
- **Can a Focus scan leave the listed functions?** Yes. Every check tests the base URL first and 11 host-level checks ask fixed paths. In R3, 102 of 979 requests went to paths outside the spec. With two keys the attack classes also take forms and links found on the pages (MOD-4).

### 5.2 Detection quality

**Coverage against the standard lists**

| OWASP Top 10 (2021) | Coverage | What is missing |
|---|---|---|
| A01 Broken access control | Partly: page and object access between accounts, traversal on file-like parameters, wordlist paths | Needs a login, a second account and, for objects, approved functions; nothing automatic in a plain Full scan |
| A02 Cryptographic failures | Good for transport: TLS, cleartext, cookies, unsigned or weakly signed tokens | Padding oracle only through ZAP's attack mode |
| A03 Injection | Partly: reflected and DOM XSS, SQL error leads, template injection, CRLF; proven SQL and command injection with two keys | Bodies, JSON, headers and cookies untested without two keys; NoSQL, LDAP, XPath, XXE only through ZAP's attack mode or two-key templates |
| A04 Insecure design | Narrow: recorded-flow tests and input tests, each by its own route | Nothing in an ordinary scan |
| A05 Security misconfiguration | Strong: headers, CORS, methods, listings, exposed files, API docs, GraphQL | Error pages on paths that always fail (DET-6) |
| A06 Vulnerable components | Thin: server banners (5 built-in CVEs unless a feed is imported), 9 JavaScript libraries | Large bundles are cut at 1 MiB (DET-5) |
| A07 Authentication failures | Partly, mostly two-key: default passwords, lockout, user enumeration, fixation, logout, one-time code | Password policy, reset tokens, OAuth and OIDC flaws |
| A08 Integrity failures | Minimal: subresource integrity only | Insecure deserialization: no check |
| A09 Logging failures | Not testable from outside | — |
| A10 SSRF | Conditional: out-of-band probe (needs a callback address), GraphQL mutation test, a two-key template | In-band SSRF |

| OWASP API Top 10 (2023) | Coverage |
|---|---|
| API1 Object-level authorization | Yes, with two accounts and approved functions (P18-P23, D20) |
| API2 Authentication | Token checks, default passwords, lockout (mostly two-key) |
| API3 Property-level authorization | Mass assignment (P24, D22), two-key only; excessive data exposure only as a side signal |
| API4 Resource consumption | Login attempt limits and GraphQL batching only — **gap** |
| API5 Function-level authorization | P19, D19; depends on the role the spec states (mis-inferred from Markdown headings, MOD-7) |
| API6 Sensitive business flows | Recorded flows only |
| API7 SSRF | As A10 |
| API8 Misconfiguration | Strong |
| API9 Inventory management | Exposed API docs only; no old versions or forgotten hosts — **gap** |
| API10 Unsafe consumption of APIs | None |

**CWE Top 25:** covered in some mode: 79, 89, 22, 78, 352, 862, 863, 639, 434, 94, 20, 287, 306, 200, 918, 798. **No check:** 502 (deserialization), 400 (resource consumption). Memory-safety entries (787, 125, 416, 476, 190, 119) do not apply to a web scanner.

**Other classes with no check:** request smuggling, web cache poisoning, JWT algorithm confusion, OAuth/OIDC flaws, subdomain takeover, WebSockets, prototype pollution.

**Per-check signals, false positives and false negatives:** the Phase 1 map lists each rule. The parallel readers recorded the hit signal and the plausible false positive and false negative for all 109 rules; the ones that matter are in the issue table as DET-6 to DET-9. In my runs I saw no false positive in the strict sense; I saw duplicates (FND-1) and findings filed on error pages of functions that do not exist (MOD-6).

**Authenticated scanning**

- **Login handling:** five kinds (header, cookie, API key, form, browser). A failed login fails the scan loudly instead of scanning anonymously (seen in R4 attempts 1 and 2, and F5a).
- **Session expiry:** detected from 401 (configurable), a redirect to a login path, or a login form in a 2xx answer; then up to 5 re-logins. A JSON "unauthenticated" answer with status 200, an SPA shell, or an off-site identity provider is missed.
- **Token refresh:** none. A static token that dies mid-scan is not noticed unless a login check is configured; without one the scan runs on and reports "authenticated, unverified" (F5b; DET-11).
- **Browser login reliability:** fails at the Thorough rate on a long-polling page (REL-4).

**Discovery**

- **JS-rendered routes:** only with `render`. It reads links and hash routes of the first view and the calls scripts make. Nothing is clicked. In R4 one page was rendered and 17 addresses found; the search route with its DOM XSS was not reached (DET-2).
- **API endpoints:** from an uploaded spec, a served API description, or calls the browser saw — the last two only after a person imports and approves them (DET-3). No extraction from script bundles.
- **Parameters:** query names from links, GET forms, the spec and two wordlists (18 reflection names, 16 redirect names). Body fields, JSON, path segments, headers and cookies are not probed without two keys (DET-1).

### 5.3 AI layer

- **Can the model invent a finding?** Not for a web scan: no model is called in the run, and check code builds every finding from an answer it received. The mobile-app review is the one agent that creates findings, after a person approves; one branch keeps model-written evidence (AI-2).
- **Is every AI-reported finding tied to evidence?** For the mobile review, a finding is dropped when its file was not shown to the model, and evidence is replaced by the stored line when the line is in the excerpt.
- **Prompt injection:** target text reaches the triage, input-test and round-design prompts. It is fenced with a per-prompt nonce; the model has no tools; output is validated against fixed lists; a person approves. What remains is persuasion: a page can argue, inside quoted evidence, for "false positive" (AI-5). Not tested: no model was available.
- **Determinism:** the scan itself is deterministic (section 3.4). Proposals are not guaranteed to be: the hosted provider sets no temperature, the self-hosted one sets 0 without a seed, and nothing is cached.
- **Limits:** 60 s a call, 240 s a proposal, one retry (hosted). No token, cost or rate cap per user or organization (AI-3). A failed call returns HTTP 502 and stores nothing; there is no fallback to the built-in rules.
- **Air-gapped mode:** the hosted provider is refused in code. The self-hosted URL is not checked (AI-4). Webhooks, mail, trackers, single sign-on and DNS ownership checks do not consult the flag (AI-8). Nuclei runs with update checks and its callback service off; ZAP's traffic goes through the scope proxy.
- **AI token use in Phase 3:** zero in every mode. The stack ran in the default `heuristic` mode, in which no model is called.

### 5.4 Safety

- **Scope enforcement.** For the built-in client, with no proxy in the environment, I found no way to reach another host: exact host match, every resolved address judged, the connection pinned to the judged address, no automatic redirects, each manual hop re-checked. In all Phase 3 runs every sent request went to `127.0.0.1` (port 5105, plus one probe of port 443 by the transport check). The browser asked for 40 off-origin resources in R4; none was sent.
- **Where "never" does not hold:** with a proxy in the environment (SAF-3); for anything an engine or the browser might send past its proxy, since nothing below them enforces it (SAF-9); sign-in hosts named in a browser login, by design; another virtual host over HTTPS from a Nuclei template (SAF-14); and when the proven name later resolves elsewhere (SAF-6).
- **State-changing requests:** blocked by default in the client, the browser and (on plain HTTP) the proxy. Exempt: logins. A non-destructive scan can still change state through GET links and GET forms outside an 18-word list (SAF-11), and ZAP's spider is not held to that list at all (SAF-10).
- **Rate limiting and concurrency:** a fixed interval per target and process; two scans at once by default, one per target, enforced in the database. Nuclei ignores the plan's rate (SAF-4). No slow-down on 429 (REL-6).
- **Secrets:** masked in the request log, evidence and stored proof (seen in the R4 report: `Authorization: Bearer [REDACTED:credential]`). Leaked in the worker's process log (SAF-1) and in the scan's error text (SAF-2).
- **Authorization before a scan:** the gate is asked at plan, approval, start and every poll, and is backed by database constraints. What it checks is weak as proof of consent: a name proven once, unparsed documents, and switches one Lead sets alone (SAF-5, SAF-6, SAF-7).
- **Tenant isolation:** restricted roles (client viewer, pinned developer) are scoped on every id-taking route the readers walked. Staff roles cannot be pinned and see every organization, and all settings are instance-wide (SAF-8). Whether that is a defect depends on whether the SaaS runs one instance per customer — I could not determine that from the code.

### 5.5 Engine reliability

- **Concurrency:** one thread per scan; checks run one after another; engines and the browser are child processes. Claiming is safe across workers (advisory lock plus `SKIP LOCKED`).
- **Timeouts and retries:** 8 s per request with a 32 s wall-clock cap; one retry of a page fetch; no overall limit per scan (REL-8).
- **Cancel:** Stop ended a scan in 3.0 s during the checks and 2.0 s during ZAP, kept the findings so far (36 and 5), and left no child process (F1, F1b).
- **Pause and resume:** neither exists. An interrupted scan is failed and must be planned and approved again (REL-3).
- **Crash:** a killed worker lost every finding; the scan read "running" for 259 s (F2; REL-1, REL-2). No orphaned browser or engine was left.
- **Error handling:** an unreachable target from the start fails with a clear message, but only after all 73 requests were tried (F3b). A target lost mid-scan gives a completed, partial result with 7 findings kept and the six unfinished checks named (F3). TLS errors, 429 storms and malformed answers were not tested live; the code has no back-off (REL-6).
- **Progress:** there is no percentage. The live view is "step N of M" with equal-weight stages plus requests sent against the budget. While R3 ran, the scan row said 0 requests with 635 sent (REL-15).

### 5.6 Findings and reporting

- **Schema:** title, severity, confidence, CWE, OWASP category, CVSS 3.1 and a proposed 4.0 vector, endpoint, parameter, evidence, up to three request/answer pairs, status. Missing: HTTP method, reproduction steps, a list of affected addresses (FND-5, FND-9).
- **Severity:** stated per rule in code, the same in every mode. It disagrees with the rule's own vector in 13 rules and with the proposed 4.0 score in reports (FND-6).
- **Dedup:** by target, endpoint, parameter and CWE. The same weakness on N addresses is N findings; two facts made up 45 of 56 findings in R3 (FND-1).
- **Mitigation:** specific and good where a playbook exists (headers, cookies, CORS, TLS, exposed files, access between accounts) — it names the header, cookie or origin found and gives a command to verify. Generic or CWE-level for template injection, CRLF, traversal, SSRF, command injection, upload and token flaws (FND-8).
- **Report:** not produced by a scan; made by hand per project or target (FND-10). It leaves High-severity leads out of the body and the risk rating (FND-2) and carries a fixed method paragraph that is not true of these runs (FND-3).

### 5.7 Tests

- **What exists:** 133 test files, 2,449 tests. Checks are tested against stand-in applications on real loopback sockets, each with a "must not report" twin; the scope proxy is tested with real CONNECT traffic; store, dedup, floor, kill switch, lost executor and double claim are covered.
- **What does not run:** CI. The last three CI runs, on 22 November, failed within three seconds, and none exists for the reviewed commit (TST-1).
- **Critical paths with no test:** the outbound-proxy path (TST-2); tenant isolation beyond about eight routes (TST-3); determinism; the "no longer observed" resurrection; severity against vector for every rule; site-wide dedup over three or more pages (TST-4); a browser login on a long-polling page and request URLs in process logs (TST-6).
- **Benchmark:** honest about its misses, but it measures two-key pentest rounds only, and its scorer can count one finding for two weaknesses (TST-5).

## 6. Top 10 fixes

Ranked by effect on accuracy and safety, with effort in brackets.

1. **Keep credentials out of logs and error text** (SAF-1, SAF-2) [S]. One logger setting and one mask call; today a key in a URL is written on every request.
2. **Put the scope switches under operator control and a second person** (SAF-5, SAF-7, SAF-6) [M]. A deny list no project can override when run as a service; second person for private-address, metadata, port-scan and destructive grants; ownership re-proved at approval.
3. **Hold Nuclei to the approved rate and record engine traffic** (SAF-4) [S]. It ran at five times the plan's rate and none of its requests are in the request log.
4. **Make the report say what happened** (FND-2, FND-3, DET-7) [S-M]. High and Critical leads in the body as unconfirmed and in the risk rating; the method paragraph built from the runs it covers; SQL error leads confirmed with a control request.
5. **Make Full cover the application** (MOD-3, DET-2, DET-3, DET-4) [L]. Crawl and rendering by default, routes and API paths read from script bundles, calls the browser saw fed to the object and injection checks, crawled pages handed to Nuclei. This is the largest detection gain: defaults found 0 of 21.
6. **Fix Focus** (MOD-4 to MOD-8) [M]. Parser losses (headings, query names, base path, `:id`), one preflight per function with a state, and a strict scope that stays on approved method and path.
7. **One finding per weakness, with its addresses** (FND-1) [M-L]. Two facts were 45 of 56 findings in the Focus run.
8. **Serve the browser's requests concurrently** (REL-4) [M]. A long-poll currently stalls sign-in at the Thorough rate and loses confirmation requests.
9. **Store findings as stages finish; notice a dead worker sooner** (REL-1, REL-2) [L, S]. A crash at minute 55 should cost one stage, not the run.
10. **Get CI running and add the missing tests** (TST-1, TST-2, TST-4, TST-6) [S-M]. The suite is large and well built, and nothing runs it.

Next after these: apply Quick's floor before checks run and fix the severity table (MOD-1, MOD-2, FND-6); a circuit breaker and back-off (REL-5, REL-6); the AI items (AI-1 to AI-4).

## 7. What works well and should stay

- **The gate.** Asked at plan, approval, start and every poll, backed by database constraints (`gate.py:122`, `scanning/approval.py:68`, `scanning/dispatch.py:354-398`). A target's address cannot be changed after creation.
- **A person approves every plan**, API tokens cannot, and a plan that no longer says what would run is refused (`scanning/plan_basis.py:365`).
- **One choke point for the built-in client**, with the connection pinned to the address that was judged, no automatic redirects and every manual hop re-checked (`scanning/transport.py:1849-1885`, `:820-877`). In all runs every sent request went to the target's host.
- **The egress policy** on every resolved address, with a cloud-metadata list (`scanning/policy.py:146`).
- **The browser design:** a dead-end proxy plus ask-first interception. In R4 it wanted 40 off-origin resources and 22 state-changing requests; none was sent.
- **Non-destructive by default, enforced in the transport** (`scanning/transport.py:1486-1492`), and the two-key rule for anything that writes.
- **It fails loudly rather than quietly:** a failed sign-in fails the scan (R4 attempts 1 and 2, F5a); a target that never answers fails with "Nothing was tested" (F3b).
- **Honest accounting of incomplete work:** coverage per check with a reason, and a partial reason on the scan (F3 named the six checks that went unanswered).
- **Stop:** 2 to 3 seconds, findings kept, no child process left (F1, F1b). No orphans after a SIGKILL either (F2).
- **Determinism:** the same scan twice gave the same findings with the same ratings, at defaults and with everything on (R2/R2b, R4/R4b).
- **Masking** in the request log, evidence and stored proof (F6's request log; R4's report).
- **Spec intake hardening:** alias bombs refused, bad input answered with 422, never a server error (F4).
- **The AI layer's shape:** one call site, propose-only, validated output, a person approves, off by default, hosted provider refused when air-gapped.
- **The Nuclei screen** that refuses what it does not recognise and hands over copies; signed definition packs. **ZAP's** vetted rule list, never-run list and re-check of timing results.
- **Test design:** stand-in applications on real sockets, each with a "must not report" twin.
- **The benchmark:** answer keys, hardened twins, a sound application, and a dated log of every tuning change.
- **Fix advice where a playbook exists:** it names the header, cookie or origin found and gives a command to verify.

## 8. Not tested

- **Model-backed AI modes.** No model endpoint was available, and the hosted mode cannot start from this build. Prompt injection, determinism and limits of the model path are from reading only.
- **A session that expires mid-scan and is renewed.** Juice Shop's tokens carry no expiry and cannot be revoked. I tested a dead token with and without a login check instead.
- **TLS errors, 429 storms, malformed answers, a host that drops packets.** Only refused connections were tested.
- **DNS rebinding and redirects to other hosts, live.** The target is an address on loopback. These are from reading.
- **Tenant isolation, live.** One administrator account was used.
- **Whether an engine or the browser sends anything past the scope proxy.** I had the request log and the proxy's counts, not a packet capture.
- **DVWA, port scans, network ranges, input-test plans, recorded flows, GraphQL checks** (Juice Shop has no GraphQL endpoint).
- **Pause and resume:** they do not exist.
