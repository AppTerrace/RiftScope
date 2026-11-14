# Review of the scanners, and how to improve them — 13 November 2026

`AppTerrace/RiftScope` at `3a13a52`. Every scanner was read in full, in six
parallel tracks:

1. the built-in web checks (`scanning/checks.py`, `reflection.py`, `markup.py`, `destructive.py`);
2. the data-driven detectors (TLS, header rules, JS libraries, CVE feed, credential catalogue, redactor, CVSS);
3. how a scan reaches the target (transport, egress policy, scope proxy, crawler, login);
4. the Nuclei and ZAP adapters and the planner;
5. the APK analysis (`app/apk/`, MobSF client, decompilers, AI code review selection);
6. orchestration and the finding lifecycle (runner, dispatch, retest, schedules, suppressions).

What `docs/REVIEW.md` and `docs/review-2026-11-12.md` already list as fixed or
open is left out; this is what is new.

**How far each claim was taken**

- *Reproduced*: run against the code, mostly with a local server on 127.0.0.1
  or a crafted APK. This is the default below.
- *Read*: seen in the code, not run. Marked "(read)".
- *Tool behaviour*: depends on how Nuclei, ZAP, jadx, apktool or MobSF behave.
  None of them is installed here and there is no Docker, so these rest on
  knowledge of the tools (Nuclei about v3.0–3.5; the image pins 3.11.1) and
  must be checked against the real binary. Marked "(tool)".

The proof scripts are not in the repository. When the review was written,
nothing in the repository was changed besides this file; §0 says what has
been fixed since.

## 0. Status after the fixes — 14 November 2026

Everything below this section is the review as it was written, against
`3a13a52`. This section says what has since been fixed on this branch. Each
fix has a test that fails without it; the new tests are in
`api/tests/test_review_*.py` and in the existing test files of each area.

### The twenty of §2

| # | Finding | Now |
|---|---|---|
| 1 | A 429/503/401 answer makes a check "complete" | Fixed. A rate-limited request, a wall of gateway errors, or logged-out answers on a scan that carries a session leave the check incomplete and the scan partial; a retest answered that way is inconclusive. |
| 2 | Nuclei not held to safe methods | Fixed on both sides: the screen reads each template's requests and holds back anything but GET/HEAD/OPTIONS (unless the scan has both destructive keys), and the scope proxy refuses other methods on plain HTTP. Checked with Nuclei 3.11.1. Inside an HTTPS tunnel the proxy still cannot see methods; the screen is what holds there. |
| 3 | A line break in a template's file name | Fixed. Nuclei is handed copies of the screened templates under generated names, never the library's own paths; such names are refused at upload. Checked end to end with Nuclei 3.11.1. |
| 4 | Authenticated scans that run anonymous | Fixed. A refused login is recognised; every credential kind can have a logged-in check, run before the scan and in Test login; a session lost mid-run makes the scan partial and says at which request. |
| 5 | What runs is not what was approved | Fixed. A plan carries a fingerprint of the probe lists, header rules, target settings, credentials (kind and date, never the secret), network flags and template set it was made from; a difference at approval or at start blocks the scan. A schedule's standing approval lapses on a changed fingerprint or more than twice the estimate. `POST /schedules/{id}/run` is held to a person. |
| 6 | One NUL byte loses the scan | Fixed. Unstorable characters are removed; each finding is stored in its own savepoint; a failed store still records the failure, the request count and the timeline. |
| 7 | APK: name-only manifest attributes | Fixed. |
| 8 | APK: exported component "guarded" by `INTERNET` | Fixed, with a table of platform permissions and their protection levels (from memory of AOSP — see below). |
| 9 | False-positive rules wider than the decision | Fixed. A rule has a scope (target by default, project, organization) and an optional endpoint prefix; High and Critical matches stay open with a note; an expired rule gives back what it marked; APK credentials are one finding per distinct credential. Existing rules keep their organization-wide reach. |
| 10 | Retests | Fixed: the page's own query is asked for, a decision made meanwhile stands, the reason for an inconclusive result is recorded, one rate limiter per target, a request budget, no database connection held, refused while a scan runs on the target. The query is recovered from the scan's request log; where that is gone a 404 is inconclusive, not "fixed". |
| 11 | Pages read to 64 kB | Fixed: 1 MB, and a gap when a body reaches the cap. |
| 12 | Excluded paths bypassed | Fixed (17 spellings, case-insensitive). |
| 13 | The Nuclei process | Fixed: minimal environment, no stdin, its own process group, session headers in a 0600 file. Checked with Nuclei 3.11.1. |
| 14 | Engine runs that read as complete | Fixed: errors, refusals, unreachable upstreams and a missing engine or template set make the run partial. |
| 15 | TLS: legacy-only servers, "could not ask" | Fixed, with two new findings (`legacy-only`, `weak-ciphers-only`), weak keys, the certificate at fault named, and each vetted address asked. |
| 16 | Quadratic regexes on headers | Fixed (64 kB header: 0.1 s). |
| 17 | Scope proxy socket leak | Fixed; tunnels are closed on a halt. |
| 18 | APK: lone splits, files never searched | Fixed: a lone split is refused; a base that needs its splits is marked incomplete; assemblies (LZ4 included), UTF-16 strings, `res/xml`, nested archives and second-ABI libraries are searched. |
| 19 | Executor loop, schedule starvation | Fixed; plus a misfire grace and a maximum queue age (two new settings, `deploy/README.md`). |
| 20 | Destructive stubs presented as run | Fixed: shown as not implemented, out of the estimate. |

The smaller findings of §3–§8 are fixed as well, with the exceptions below.

### Checked against the real Nuclei

The pinned release (3.11.1, checksum verified) was run on 127.0.0.1 inside a
network namespace with only loopback, through RiftScope's own engine adapter
and scope proxy. Every option the adapter passes is accepted; headers given by
file arrive; the plan's User-Agent replaces Nuclei's random one; POST, DELETE,
mixed-protocol, self-contained and payload-file templates are not run; the
line-break file name runs only the harmless template. Nuclei connected to
nothing but the proxy. One assumption was wrong and is corrected: Nuclei loads
one template per id, and refuses templates without a name, an author or a
valid severity — the screen now holds those back, so "loaded fewer than
handed" is not reported for them. The same script is a CI step
(`.github/smoke-nuclei`); the CI step itself has not run.

### Not fixed, or only partly

- **Checksums for jadx and apktool** in the Dockerfiles: the published values
  could not be fetched, and none were invented. Nuclei's is in.
- **ZAP** behaviour the fixes rely on (`failOnError: false` reaching the
  report job, the replacer's URL pattern) is unverified here; the CI smoke
  (`.github/smoke-zap`) has a failing address added to prove it, unrun.
- **Retests** are not yet a queued executor job: their requests are summarised
  in the audit entry, not written to the request log; the rate limiter is per
  process, so the API and an external worker each have their own.
- **Findings are still stored at the end of a run**, not per stage (a dead
  executor still loses them), and duplicates filed before these fixes are not
  merged.
- **`held_back_templates`** in a Nuclei coverage entry can now be a few
  thousand ids with a public library; `absent_templates` (only the ids the
  target's own findings name) would do the same work.
- **Two embedded APIs** both named `api`; a decompiler after `SIGKILL`.
- The CVE feed's `skipped_lines` is counted but shown nowhere in a scan.
- Remediation text has no variant yet for the new TLS findings, and the
  resolution library has a guide for CWE-614 only (cookie findings can now be
  CWE-1004 or CWE-1275).
- The detection-depth items of §10 (third list) beyond those named above:
  Focus `in: query` names, the doubled-quote confirmation, more sensitive
  paths, library detection by content, the DEX-wide call-site pass (only
  `Cipher.getInstance` is read at its call site), TLS cipher enumeration,
  a rendering crawl, TLS termination in the scope proxy.

### From memory, to be checked

- `TARGET_SDK_REQUIRED = 35` (`apk/checks.py`) against Google Play's current
  policy.
- The platform-permission table (`apk/permissions.py`) against AOSP's
  manifest; uncertain ones are left "not judged".

### What an operator will notice

- **Findings filed again once.** Identity changed for: hard-coded credentials
  in an APK (one per credential), approved AI-review findings, banner CVEs
  (one finding per product and version), cookie findings whose gap is not
  Secure (CWE-1004/1275), script and source-map findings on hashed bundles
  (`vendor.*.js`), Nuclei findings whose matched URL had a query. The old
  ones read "no longer observed"; decisions made on them stay on them.
- **More scans end partial**, each saying why: a target that rate-limits or
  is down, a lost session, an engine that is missing or whose requests mostly
  failed, a page over 1 MB, a base APK that needs its splits.
- **Fewer Nuclei templates run** on a non-destructive scan; the coverage says
  how many were held back and why. Nuclei names itself with the plan's
  User-Agent.
- **Plans can be blocked**: editing probe lists, header rules, a target's
  settings or credentials, or the template set blocks waiting plans that read
  them and lapses schedules that use them. A schedule that runs Nuclei lapses
  on every template update.
- **Estimates are larger**: with Nuclei, its rate times its time limit; a
  form-login target adds its logins; a TLS check may make up to 11 handshakes.
- **Logins that used to "pass" may be refused** (form shown again, an error
  page, JSON `success: false`). The username is no longer masked in logs.
- **Engines over plain HTTP** get 403 from the scope proxy for POST, PUT,
  DELETE and PATCH unless the scan has both destructive keys.
- **Action links** (`/cart/add`, `?delete=1`) are neither crawled nor probed
  without the destructive authorization.
- **Uploads**: a lone split APK and a template archive with a control
  character in a member's name are refused.
- **New settings**: `RS_SCAN_APPROVAL_MAX_AGE_HOURS`,
  `RS_SCHEDULE_MISFIRE_GRACE_HOURS`; the executor refuses to start with a
  dead-man grace that is off or not shorter than the executor timeout.
- **Migrations** `0039` (finding and rule columns) and `0040` (a schedule's
  approval basis).

### Checks on this branch

| Check | Result |
|---|---|
| API: `ruff check`, `ruff format --check`, `mypy app` | pass |
| API: `pytest`, the whole suite on the merged tree | 2326 passed, 1 skipped (the local OpenSSL refuses SHA-1 signing) |
| API: `alembic heads` / `alembic check` | one head (`0040`); `check` reports only the three indexes that exist only in migrations, as on `main` |
| Web: `pnpm lint`, `tsc -b`, `pnpm test`, `pnpm build` | pass (338 tests) |
| Nuclei 3.11.1, the real binary, through the engine adapter and scope proxy | pass |

The first run of the whole suite on the merged tree failed twelve tests, all
where two of the seven fix tracks met. Two were real gaps and are fixed: the
request estimate did not count the logins the client now repeats for a path
that answers every session as logged out, and a retest probed the other
parameters its page shows. The rest were tests that expected a finding per
page for what every page shows alike.

`tests/test_scope_hardening.py::test_a_slow_lookup_does_not_hold_up_the_proxy`
is sensitive to load: it failed now and then while seven suites ran at once,
on `main`'s code as well. It passes in the runs above.

## 1. Summary

The scope boundary held. No request by the built-in client or through the
scope proxy reached another host, port or address: redirects are never
followed, userinfo and Host tricks are refused, NAT64/6to4/mapped forms are
refused, hostile crawl links stay on the origin. No scan of one target touches
another target's findings. The queue does not run a scan twice. The parsers of
the APK analysis survived 4,000 mutated files without an escaping exception.

What is weak falls into five patterns, and most findings are one of them:

1. **An answer is taken for a look.** A check counts as complete when its
   requests were *answered* — by a 429, a 503, a 401, the first 64 kB of a
   page, a redirect it did not follow, an engine whose every request failed.
   Because "no longer observed" and retest verdicts are derived from
   completeness, this does more than miss findings: it makes earlier findings
   read as gone and lets a retest close a finding that is still there.
2. **What runs is wider than what was approved.** Nuclei is approved under a
   note that says GET/HEAD/OPTIONS and is not held to it; wordlists,
   credentials, templates and engine settings are read at run time, after
   approval; a schedule's standing approval survives a tenfold larger plan.
3. **A session that is not there.** A failed login is accepted as success in
   five common shapes, static credentials are never verified, and a session
   lost mid-run is not reported — the scan runs anonymous and says
   "authenticated".
4. **Finding identity drifts.** The fingerprint contains raw paths, queries
   and the CWE: hashed bundle names, `;jsessionid`, a trailing slash, a random
   token in a Nuclei URL or a CWE added by a definitions update each file the
   same issue again. Site-wide facts are filed once per page.
5. **Hostile responses cost more than they should.** A 90 kB `Server` header
   holds the executor for 37 s; a 5,000-digit version or a malformed
   `Location` ends a check; one NUL byte in one piece of evidence loses the
   whole scan's findings; a 587 kB APK runs the analysis to 209 s.

Detection depth is the sixth theme: it is covered per scanner in §3–§8 and
ranked in §10.

## 2. What to fix first

| # | Sev | Finding | Where | § |
|---|---|---|---|---|
| 1 | High | A 429/503/401 answer makes a check "complete": earlier findings read as no longer observed, and a retest closes a live finding | `runner.py:542` `_unseen`, `findings_scope.py`, `retest.py` | 3.1, 8.1 |
| 2 | High | Nuclei is not held to safe methods: the screen reads top-level keys only and the scope proxy forwards any method on plain HTTP | `nuclei_screen.py:104`, `egress_proxy.py:188`, `planner.py:349` | 6.1 |
| 3 | High | A line break in a template's file name gets refused (mixed-protocol) templates past the screen — the 12 November scope hole reopened for whoever supplies templates | `engines.py:290`, `nuclei_screen.py:141` | 6.2 |
| 4 | High | Authenticated scans run anonymous without saying so: refused logins accepted, static credentials never verified, a lost session not reported | `auth.py:286-620`, `transport.py:939` | 5.2 |
| 5 | High | What runs is not what was approved: probe lists, credentials, templates and settings are read at run time; a schedule's approval survives a plan ten times larger | `runner.py:698-799`, `schedules.py:55,273` | 8.2 |
| 6 | High | One NUL byte in one finding's evidence fails the store: scan `failed`, no findings, no timeline | `normalize.py:94`, `runner.py:1261` | 8.3 |
| 7 | High | APK: a manifest attribute with a framework *name* but no id is read as the real one — `exported="false"` that Android ignores hides an exported component | `apk/axml.py:329` | 7.1 |
| 8 | High | APK: an exported component guarded by `INTERNET`, or by a permission nobody declares, is reported as protected | `apk/checks.py:232` | 7.1 |
| 9 | High | A false-positive rule is wider than the decision: one sample AWS key marks every other AWS key false positive, in every app; one XSS rule covers every target of the organization | `suppressions.py:44`, `apk/checks.py:1341` | 8.5 |
| 10 | Medium | Retests: the page's query is dropped (a live finding is closed on a 404), a human decision made meanwhile is overwritten, and the target's rate ceiling and request log are bypassed | `retest.py:55-182` | 8.4 |
| 11 | Medium | Pages and crawl pages are read to 64 kB; scripts, forms and links after that are never seen, with no gap recorded | `transport.py:60`, `checks.py:216` | 3.1 |
| 12 | Medium | Excluded paths are bypassed by `//admin`, `/Admin`, `/%2fadmin`, `/;x/admin` | `transport.py:757` | 5.1 |
| 13 | Medium | The Nuclei child gets the whole environment (`RS_SECRET_KEY`, database URL), the parent's stdin, and the session cookie on its command line | `engines.py:130,269,306` | 6.3 |
| 14 | Medium | An engine whose requests all failed or were refused, or whose binary or templates were missing, reads as a complete run | `runner.py:575-592`, `engines.py:342` | 6.4 |
| 15 | Medium | TLS: a server that speaks only TLS 1.0/1.1 or only weak suites gets no finding; a scanner that cannot offer TLS 1.0 reports "complete" | `tls_check.py:165,297` | 4.1 |
| 16 | Medium | Quadratic regexes on response headers hold the executor (and, embedded, the API and kill switch): 90 kB header, 37 s | `cve_feed.py:45`, `checks.py:107` | 4.2 |
| 17 | Medium | The scope proxy leaks one socket to the target per unanswered plain-HTTP request, and they outlive the run and the window | `egress_proxy.py:255`, `proxy_thread.py:48` | 5.3 |
| 18 | Medium | APK: a split uploaded alone is analysed as the whole app (five false findings, the real build's findings "no longer observed"); Xamarin assemblies, UTF-16 strings, `res/xml`, nested zips and second-ABI libraries are never searched, and the checks say complete | `apk/analyzer.py:56`, `apk/content.py:530` | 7.2 |
| 19 | Medium | One exception ends the executor loop and disarms the dead-man's switch; one failing schedule starves all others | `dispatch.py:694,763`, `schedules.py:366` | 8.6 |
| 20 | Medium | The destructive classes are empty stubs, yet the plan counts them, the timeline records them `done`, and they are a licensed feature | `destructive.py`, `planner.py:401`, `runner.py:1059` | 3.4 |

## 3. Built-in web checks

Seventeen classes, GET/OPTIONS only. Passive: security headers (eight editable
rules), banner disclosure, cookies, CORS, transport security, TLS certificate,
well-known files, page content, client scripts. Active adds verbose errors,
input reflection (with database syntax errors), open redirect, HTTP methods,
API exposure, forwarded host. Thorough adds directory listing (26 directories)
and sensitive files (25 paths).

### 3.1 Complete without having looked

- **Any status is an answer** (`runner.py:542-568`). A site that answers
  `429 Retry-After: 120` after 30 requests: directory listing 26×429,
  sensitive files 25×429, open redirect 5×429 — zero findings, all three
  recorded complete. With 503 for everything, a second scan lists reflected
  XSS, `/.env` and two CVE banners as no longer observed.
  *Fix:* 429, 503 and (for a path seen 200 before) 401/403 are "could not
  look": a gap for the check, the scan partial. Honour `Retry-After` once,
  then stop the check and say so.
- **64 kB** (`transport.py:60`). On a 76 kB page with its form, its
  `<script src>` and its search echo at the end: page content 0, client
  scripts 0 (the tag was never seen), reflection 0, no gap. The crawl has the
  same cap and missed `/late-admin-console` on a 70 kB page. Scripts before
  `</body>` are the normal layout.
  *Fix:* read HTML with `max_body` of 1–2 MB (the mechanism exists), raise
  `markup.MAX_TAGS` to match, and record a gap when a body reaches the cap.
- **A base URL that redirects** (`checks.py:804,1522,1923`). `/` → 302
  `/login`: security headers follow it (8 findings); cookies, page content and
  client scripts read the 302 and report nothing. Without a crawl that is the
  whole scan of such a site. *Fix:* cache `_landing_page` in the context and
  let all four use it.
- **The session cookie of an authenticated scan is never judged**
  (`auth.py` `_store_cookies` keeps name and value only). *Fix:* keep the raw
  `Set-Cookie` lines of the login and pass them through `_cookie_gaps`.
- **A Focus endpoint with a placeholder** is requested as
  `/users/%7Bid%7D/orders` and the 404's seven header findings are filed under
  the function (`runner.py:906`). *Fix:* fill from the catalog's examples, or
  skip with a coverage note.

### 3.2 False findings

- **Sensitive files** (`checks.py:847-863`): a WAF answering 200 "Access
  denied" for dot-paths gives eight High "Sensitive file exposed" findings.
  The catch-all is asked at one `.txt` path only. *Fix:* ask the catch-all in
  the shape of the probe (a random dot-name, same directory and extension) and
  give signature-less entries a content test (`KEY=value` for `.env`,
  `user:hash` for `.htpasswd`, `Bud1` for `.DS_Store`). Rate per entry: not
  every file is High.
- **Verbose errors** (`checks.py:581`): a single-page-app shell with
  `Error.captureStackTrace` in an inline handler, or a 404 with a link reading
  `java.lang.String`, is a Medium finding. *Fix:* drop a signature the base
  page also contains.
- **A WAF that answers 5xx to a quote** gives six "triggers a server error"
  findings and uses up the cap, so twelve parameters are never probed
  (`checks.py:678,723`). *Fix:* one control request with the probe in a
  parameter that cannot exist.
- **Headers on responses nothing renders**: a JSON 200, a 204, an image and a
  401 each get seven or eight "missing header" findings including CSP and
  X-Frame-Options. *Fix:* document-only rules on HTML only; HSTS, nosniff and
  CORP everywhere.
- **Site-wide facts once per page**: five pages give 60 findings for 12
  issues; a feed with 40 CVEs for one nginx version gives 41 findings per
  page. *Fix:* group in the store step, one finding per (check, rule) per
  target with the affected pages, as `zap.parse_report` already does.
- Smaller: `Max-Age=-1` (a deletion) reported as a cookie being set; a cookie
  on an `http://` site reported "missing Secure" against the code's own
  comment; `/secretary-of-state/` flagged by robots (prefix "secret") and
  `/db_backup.sql` not; every cookie gap is CWE-614 also when only HttpOnly
  (CWE-1004) or SameSite (CWE-1275) is missing (read); a version banner is
  Medium while exposed API documentation is Low.

### 3.3 Missed

- **Input reflection** (`reflection.py`): no finding when the application
  lower-cases the value (the marker is mixed case, searched case-sensitively),
  truncates it, writes it into `onclick="f('VALUE')"` with only `'` raw, into
  an unquoted attribute, into bare script code (`var page = VALUE;`), or as
  the whole of `href`. *Fix:* a lower-case marker searched case-insensitively;
  record the attribute name (event handlers, `href`/`src`/`action`); a script
  context outside any string breaks out whatever survived.
- **Open redirect**: `"https:\/\/…"` as `json_encode` writes it, a `Refresh:`
  response header, and `var dest=…; location = dest`.
- **Directory listing** knows Apache, nginx and Python only: Tomcat, IIS and
  Jetty listings give nothing.
- `frame-ancestors *` suppresses the X-Frame-Options finding and is not
  itself reported; `script-src 'self' https://*` and
  `script-src 'self'; script-src-elem *` are judged sound;
  `upgrade-insecure-requests` in a `<meta>` policy is ignored; a source map is
  read to 64 kB and not searched for credentials; a POST-only GraphQL endpoint
  gives no finding and no gap; a security.txt expired since 2021 counts as
  published.

### 3.4 Safety and honesty

- **Destructive classes are stubs** (`destructive.py`, by design and said so
  in the module). But the plan adds "Destructive: 4 authorized attack
  class(es)" and 50 requests, the runner records each as a stage that ended
  `done`, and `scan.destructive` is licensed. *Fix:* show them as "not
  implemented in this build", out of the estimate. `run_destructive_check`
  also builds a list, so a filled-in class cut short by a halt would keep
  nothing; yield as `iter_check` does.
- **Probes repeat a crawled link's side effect.** `_with_query` keeps the
  page's own parameters, so a crawled `/cart/add?item=5` receives 43 requests,
  41 still carrying `item=5`. On an authenticated crawl that is 41 cart
  additions (or votes, or deletions by GET) without the destructive opt-in.
  Only logout links are skipped. *Fix:* an editable list of action words
  (add, delete, remove, vote, cancel, unsubscribe…) next to the logout
  markers, applied to the crawl and to parameter probes, and stated in the
  plan.
- **Forwarded-host probe and caches (read).** The probe relies on a random
  query parameter to stay out of a cache. Where a cache keys on the path only
  and the application reflects the header, this one request stores a page
  whose links point at `riftscope-oob.example` for every visitor. *Fix:* skip
  with a gap when a plain request shows a cache hit (`Age`, `X-Cache`,
  `CF-Cache-Status`); re-read the plain page afterwards.
- **The estimate is not an upper bound on a form-authenticated scan**: 36
  sent against 29 estimated (passive), 105/93, 156/145. No term for the login
  and re-logins.
- **Hostile headers end a check**: `Location: //[oops` raises out of the
  security-headers check; `max-age=` with 5,000 digits likewise; on a
  form-login scan a malformed `Location` on any probed path ends that check
  for the rest of the run (`auth.py:427`).
- 47,000 key-shaped strings in one script cost 13 s (list membership,
  `checks.py:1823`), with no halt check inside.

### 3.5 Improvements

1. **Probe the parameters the engine already knows**: the base page's GET-form
   fields and link queries, and for Focus the catalog's `in: query` names
   (dropped today in `focus.py:40`). Probe with the original value kept
   (`id=5'…`): replacing it often fails validation before the query runs.
2. **Confirm what the quote found**: one more GET with the quote doubled;
   error gone → High confidence. Apply the error signatures to every probe
   response at no extra cost.
3. **Sensitive files as data with validators**, and more of them:
   `/actuator/env`, `/actuator/heapdump` (HEAD), `/.git/index` (`DIRC`),
   `/.svn/wc.db`, `/web.config`, `/server-info`, `/elmah.axd`, `/_profiler`,
   `/debug/pprof/`, host-named backup archives by HEAD. Request the
   sensitive-looking `Disallow` paths once each.
4. **Read more from what is already fetched**: credentials in source maps;
   DOM-XSS source/sink pairs in scripts at low confidence; JSONP callbacks;
   session ids in links; private addresses; `<meta name="generator">`.
5. **Open-redirect allow-list bypasses** (`https://{host}.oob/`,
   `https://{host}@oob/`), only on a parameter that steers.
6. **API exposure**: `Apollo-Require-Preflight: true` on the introspection
   GET; hand a discovered OpenAPI document to the existing spec import.
7. **Template-injection and CRLF flags** with one more benign value per
   parameter (`rs{{191*7}}${191*7}` → `1337`).

## 4. Data-driven detectors

### 4.1 TLS

Today: four handshakes — expiry, name, chain trust, weak leaf signature, TLS
1.0 and 1.1 accepted. Not tested: TLS 1.2/1.3 presence, cipher suites, key
size, the chain's contents, lifetime, revocation, other addresses.

- **The worst servers get no finding** (`tls_check.py:165-177`). The first
  handshake uses a modern context; when it fails without a verify code the
  check returns before the legacy probes. A TLS 1.0-only server, a TLS
  1.1-only server and a server offering only `AES128-SHA`, NULL or anonymous
  suites each give no finding and a gap.
- **"Could not ask" reads as clean** (`tls_check.py:297-305`,
  `runner.py:553`). Where the scanner's OpenSSL cannot offer TLS 1.0/1.1 the
  probes are skipped with no gap and the check is complete, so an earlier
  `tls1.0` finding reads as fixed.
- **Every verification error is "issuer private or unknown"**. A 1024-bit key
  from a trusted CA (OpenSSL code 66) is reported as an untrusted chain with
  no key-size finding; a SHA-1 leaf gives two findings; a SHA-1 intermediate
  is never named; an expired intermediate is reported next to the leaf's
  in-date validity.
- Only the first reachable address is inspected: a good certificate on one
  address and an expired one on the next gives nothing. `*.com` matches
  `example.com`. A certificate `cryptography` cannot read ends the check.

*Improve:* extend `tls_probe(version=, ciphers=)`; after a failed default
handshake run the legacy probes and one permissive probe; one probe per weak
suite class the local OpenSSL has, with a gap where it has not; read the
presented chain (`get_unverified_chain()`, public in 3.13) and name the
certificate at fault; map codes 66/67/68; one handshake per vetted address;
key size, curve, lifetime over 398 days; HSTS `includeSubDomains`/`preload`.
For what Python's `ssl` cannot see (stapling, renegotiation, compression, DH
size), an optional sslyze engine through the scope proxy's CONNECT.

### 4.2 Banner, JS libraries, CVE feed

- **Quadratic regexes** (`cve_feed.py:45` `_TOKEN_RE`, `checks.py:107`
  `_VERSION_RE`). A `Server` header of 30 kB costs 4 s, 90 kB 37 s, per
  header, per page, holding the GIL: with the embedded executor the API, the
  kill switch and heartbeats stall. *Fix:* cut the value to 512 characters;
  anchor and bound the runs.
- **A 4,300-digit version** raises out of the banner and client-scripts
  checks (`int()` on unbounded digits, `cve_feed.py:73`, `jslibs.py:310`), so
  a target can switch both off for itself. *Fix:* `\d{1,9}`.
- **First-word product match** (`cve_feed.py:213`): jQuery 1.12.4 is given
  "jquery ui" and "jquery validation" CVEs. The banner path already refuses
  this.
- **Feed matching is a full scan per input**: 0.54 s per banner at 250k
  entries, repeated per page — 22 s of CPU over a 30-page crawl for identical
  inputs. *Fix:* index by token at load; memoise per feed.
- **Feed data that changes verdicts**: an empty or `-` lower bound matches
  every version; `moderate`, `important` or an unknown severity word becomes
  High; one bad line in a `.jsonl` feed drops the whole feed with no note in
  the scan (read).
- Pre-release ordering: `1.9.0b1`, `-canary.5`, `-next.1` sort equal to their
  release. `Jetty(9.4.43.v20210629)` yields no version; `Apache-Coyote/1.1`
  and `1.1 varnish` are Medium "version disclosure" although neither is a
  software version.
- The built-in ranges for all nine libraries were checked against the real
  CVEs and are correct.

*Improve:* identify libraries by content as retire.js does (comment-stripped
bundles, `jquery-3.4.1.min.abc123.js` and `/bootstrap-3.3.7-dist/` are missed
today), shipped as data in the `web-rules` package; an end-of-life flag
(AngularJS 1.8.3 and Bootstrap 3.4.1 report nothing); quote the highest
`fixed_in`, not the top CVE's.

### 4.3 Credential catalogue and redactor

- **Placeholders are reported as real**, High or Critical with high
  confidence: `sk_live_xxxxxxxxxxxxxxxxxxxxxxxx`, `AKIAXXXXXXXXXXXXXXXX`,
  Slack's documented sample webhook, `https://username:yourpassword@…`. Only
  the word `EXAMPLE` is recognised. *Fix:* drop a match whose variable part
  has fewer than about six distinct characters. Precision is otherwise good:
  169 MB of real JS/JSON/HTML gave six hits, all test keys.
- **The "one redactor" does not know 11 kinds of the catalogue**: an Azure
  storage key, SendGrid, Shopify, Square, Telegram, Slack webhook and others
  survive `normalize.redact` whole; seven also survive the model-input
  redactor. *Fix:* one redaction rule that runs the catalogue's patterns, so a
  kind added to one is closed in the other.
- **The redactor erases the cookie finding's evidence**:
  `Set-Cookie csrftoken: missing Secure…` is stored as
  `Set-Cookie csrftoken: [REDACTED:secret]`.
- The redactor is quadratic on a line of `"token":[` with no `]` (1 s at
  80 kB); bounded today by callers' caps.

*Improve recall:* passwords in `mongodb+srv://`, `postgres://`, `redis://`,
`amqps://` URLs; keyword-plus-entropy assignments at Low confidence; an AWS
secret next to its key ID; Twilio, Mailgun, Discord, Hugging Face, PyPI,
Vault, Stripe `whsec_`; a PEM key concatenated in JS.

### 4.4 CVSS

3.1 scoring agrees with the `cvss` library on all 2,592 base vectors. The 4.0
fallback vector for **Low** scores 6.3 (Medium) (`cvss4.py:30`). A vector with
a trailing newline, or a 4.0 vector from Nuclei, scores 0.0 without a note
(`normalize.py:131`). The weak-HSTS finding is rated Low on a vector that
scores 4.8.

## 5. Reaching the target: transport, proxy, crawler, login

### 5.1 Scope

No escape was found. Three gaps at the edge:

- **Excluded paths** (`transport.py:757`): `path_is_excluded` returns None for
  `//admin/x`, `/Admin/x`, `/;x/admin/`, `/%2fadmin/x`; the server received
  `GET //admin/x` while `/admin/x` was refused, and the crawler follows such
  links. Most servers merge slashes; IIS and many frameworks ignore case.
  *Fix:* collapse slashes, strip `;params` per segment, compare a case-folded
  form as well.
- **Address policy** (`policy.py`): `fec0::1` (site-local) and
  `168.63.129.16` (Azure's platform address) are classed public;
  `169.254.170.2` and `fd00:ec2::23` (ECS credential endpoints) are reachable
  by a project that allows private addresses, without the metadata grant.
- **Scope proxy headers** (`egress_proxy.py:232`): `Host :` and a folded
  ` Host:` pass after the pinned `Host`; duplicate `Content-Length` is
  forwarded; a header line over 64 KiB raises uncaught. Whether a target acts
  on these is unproven.

### 5.2 The session

- **A refused login is accepted** when no logged-in check is set
  (`auth.py:286-309,572-620`): a 200 with the form again plus a
  load-balancer cookie; an error page with no form; JSON `{"success": false}`
  with any `Set-Cookie`; a JSON error holding `{"csrf":{"token":…}}` (sent
  afterwards as `Bearer`); `rememberMe=deleteMe; Max-Age=0` stored as a
  cookie.
- **Static credentials are never verified** (`auth.py:189,413`): an expired
  pasted cookie — 20 of 20 requests 401, nothing flagged, and *Test login*
  reports ok because the public home page answers 200.
- **One failed re-login switches session handling off** for the rest of the
  scan (`transport.py:939-953`): 39 further 401s, `session_unstable=False`,
  the scan completes with no partial reason.
- **Session loss answered with 200 and the login page** is not noticed;
  **cookies renewed by ordinary responses** are ignored (a sliding session
  burns all five re-logins).
- **With two password forms on the page the credentials go to the first** —
  a sign-up form at `/register` received `username=alice&password=…`, a
  state-changing request to an endpoint the operator never named
  (`auth.py:654-722`).
- A kill switch, Stop or spent budget during login ends the scan as "failed:
  authentication failed" (`auth.py:401` wraps `ScanHalted`); a GET login sends
  the credentials as a request body; a non-ASCII cookie value from the login
  makes every later request fail locally; the username `admin` is masked
  wherever the word appears (`/wp-[REDACTED:credential]`); an API key in the
  query is not given to Nuclei or ZAP, which then run anonymous.

*Improve:* make the session something the scan verifies and reports. A
logged-in check (URL plus marker) for **every** credential kind, run at start,
at each stage boundary and every N requests; a logged-out marker; cookie
updates from ordinary responses; coverage that says verified, unverified or
lost at request N; `authenticated` recorded on the finding so a later
anonymous run cannot call it gone. Then: CSRF tokens from `<meta>` and from a
cookie echoed as a header; a configurable token location; multi-step logins as
a recorded sequence; refresh tokens; HTTP Basic; TOTP.

### 5.3 Robustness

- **Scope proxy socket leak**: 100 unanswered plain-HTTP requests left 100
  upstream sockets open after the client left and after
  `ProxyThread.__exit__` (`stop()` is scheduled and never awaited). They
  outlive the scan and the window.
- **Body decoding** (`transport.py:517`): `charset=punycode` decodes
  quadratically — 1 MB took 29 s, outside the request deadline and not
  interruptible; `charset=idna` turns an answered request into a failure;
  raw-deflate bodies come back as 200 with empty text.
- **A hostile target can answer the next request in advance** on a kept
  connection; evidence then lands under the wrong check. *Fix:* drop the
  connection when bytes remain after a finished response.
- Login-page regexes are quadratic (2.1 s per pass at 64 kB).

### 5.4 Crawler

- Stops dead when `/` redirects to `/?lang=en` (the path is already known, so
  it is never fetched): only `/`, robots and the sitemap are requested.
- A listing of 200 `/product/N` links takes all 30 pages; `/search`,
  `/account/settings` and `/admin/login` are never fetched.
- Not followed: `iframe`, meta refresh, `link rel=next`, `data-href`, POST
  form actions, URLs in inline scripts, hash routes. A sitemap index's
  children are fetched as pages.

*Improve:* fold numeric and UUID segments into templates with a cap each;
identify a page by path plus sorted parameter names; queue by priority (forms
and parameterised URLs first); add the missing sources in `markup.py`; take
paths from the scripts the client-scripts check already downloads; feed a
discovered OpenAPI document's GET paths to the crawl. A rendering crawl
(Playwright is already in the image) is the larger step for single-page apps.

### 5.5 The scope proxy as an enforcement point

Today it filters by host, port, window and address only. It could hold both
engines to a hard rate and connection ceiling, write their requests into the
scan's request log (which gives ZAP a request count), refuse unsafe methods
and excluded paths on plain HTTP, close tunnels on a halt, and require a
per-run password. Terminating TLS with a per-run CA would apply the same rules
inside CONNECT and close four known limits at once (methods, excluded paths,
budget, engine request log).

## 6. Nuclei and ZAP

Pinned: Nuclei 3.11.1 (no checksum, `linux_amd64` hard-coded), ZAP 2.17.0
(checksum). CI runs the real ZAP and never the real Nuclei; comments in
`engines.py` cite `nuclei -h` of v3.3.5.

### 6.1 Nuclei under a "GET/HEAD/OPTIONS only" plan

`planner.py:349` notes the plan as safe-methods only. Nothing in RiftScope
holds Nuclei to it:

- `nuclei_screen.refusal()` returns None for an HTTP template with
  `method: DELETE`, one with `PUT` and a body, and a raw `POST /login` with
  `admin`/`admin`.
- The scope proxy forwarded `DELETE /api/users/1`, `POST /login` and
  `PUT /admin/x.txt` on plain HTTP with `allow_destructive=False`, session
  cookie included (the unfixed half of 12 November §3.5).
- `-etags intrusive,dos,fuzz` filters by a tag authors apply by hand. (tool)
  In the public library, `http/default-logins/` and many CVE proofs send
  POST/PUT without it — count them with
  `grep -rlE '^\s*(- )?method:\s*(POST|PUT|PATCH|DELETE)' http/`.

*Fix:* parse the `http:` block in the screen and hold back templates whose
method or raw request line is not GET/HEAD/OPTIONS unless the scan carries
both destructive keys; refuse unsafe methods in `_handle_http`; make the plan
note engine-specific until both are in.

### 6.2 A line break in a template's file name

`engines.py:290` writes the allowed paths one per line; the screen never
checks the path. An uploaded archive with a refused http+tcp template at
`a/evil.yaml` and a harmless template named `"a\nb.yaml"` was accepted; the
list handed to Nuclei then held the line `a` — the directory with the refused
template. (tool) Nuclei loads a directory line recursively and runs the tcp
block past the proxy. Whoever supplies the library can do this: an Admin
upload, a third-party pack, a vendor package. *Fix:* refuse such names (the
targets file already does, `engines.py:299`); better, copy the allowed
templates into the run's own directory under generated names, which also
closes the gap between screening a file and Nuclei reading it.

### 6.3 The Nuclei process

`env = {**os.environ, …}`: `RS_SECRET_KEY` and `RS_DATABASE_URL` reach the
child (184 variables). No `stdin=`: the child inherits the parent's. The
session is on the command line (`-H "Cookie: sid=…"`), readable in the process
list for up to an hour. The ZAP adapter avoids all three. *Fix:* ZAP's minimal
environment, `stdin=DEVNULL`, headers from a file in the run's 0700 directory.
Also `start_new_session` and a group kill, a parent-death signal for both
engines, and a checksum for the Nuclei download.

### 6.4 Engine runs that read as complete

- All requests failed (`errors 300` of 300), or all refused by the scope
  proxy: coverage says "N templates run", ran fully, no partial reason — and
  every earlier Nuclei finding becomes "no longer observed".
- The binary or the templates are missing at run time: `completed`, no
  partial reason, timeline `skipped`.
- ZAP that wrote its report and then hung: the findings are kept and the
  detail says it stopped "before it wrote its report".

### 6.5 Plan values the engines ignore

- **User-Agent** is never passed to Nuclei. (tool) It then sends a random
  browser User-Agent per request, so the bulk of a scan's traffic is not
  recognisable as RiftScope's.
- A target ceiling of 0.2 req/s gives Nuclei 1 req/s (floored), with no
  warning; ZAP gets one. The per-scan rate does not touch Nuclei at all.
- `-timeout 8` is hard-coded; concurrency is left at Nuclei's default.
- **The estimate**: 183 where the same plan lets Nuclei send 72,000. The
  budget does not apply to Nuclei and only ZAP's note says so.
- A Quick scan runs the whole library and then drops everything below High;
  pass the floor as `-severity`.
- Templates are not part of the plan: what was approved names no template set.
- An approved function under an excluded path is handed to Nuclei as a base
  address (ZAP's plan filters these); the 50-address cap cuts silently.

### 6.6 Output

- Nuclei's output is held in memory without limit: 150 result lines of 1 MB
  took the process from 81 to 532 MB. (tool) v3 includes request and response
  in every JSONL line by default; pass `-omit-raw -omit-template` or cut each
  line.
- One malformed line (`info: null`) raises and loses the run's other results.
- `cwe-id` as a string gives `cwe='C'`; evidence is a Python list repr or
  just the URL; `cvss-score`, `epss-score`, `cpe`, tags and `verified` are not
  read; confidence is always Medium.
- **ZAP `failOnError: true`** (`zap.py:169`). (tool) One failing requestor in
  a Focus scan ends the plan before the report job, and every alert from the
  other addresses is lost — against the stated intent at `zap.py:128`.
- `parse_report` merges every `site` in the report: an alert under a CDN host
  is filed under the target. The replacer rules carry `url: ''`, so the
  session header goes on every request ZAP sends.
- (tool, moderate confidence) Templates with payload files probably do not
  load, since `HOME` is a fresh directory and the library is elsewhere;
  compare the stats `templates` figure with the screened count to detect it.

### 6.7 Improvements

1. **A CI smoke for the real Nuclei** like `.github/smoke-zap`: every flag
   accepted, the list file read as a list, a mixed-protocol and a POST
   template not run, a payload-file template loads, the rate kept. Most of
   the "(tool)" items above are settled by this one job.
2. **Screen by what a template does**, with an operator policy
   (`nuclei_exclude_tags`, `nuclei_severities`) frozen into the plan and a
   note such as "9,412 templates will run; 480 held back: send POST/PUT".
3. **Template selection by technology** from what the built-in checks
   detected, so a typical run drops from tens of thousands of requests to a
   few thousand and the estimate means something.
4. **Evidence and grouping**: a bounded, redacted request line, status and
   matched snippet per finding; one finding with instances for an info
   template that matches on many addresses.
5. **De-duplication across engines**: a small equivalence table (ZAP
   `alertRef` / Nuclei template → the built-in check and parameter) for
   headers, cookies, CORS, banners. `normalize.py` promises it; it never
   happens today.
6. **ZAP progress and findings that survive a timeout**: feed the plan's
   `progressToStdout` lines to `on_progress`; or run ZAP as a daemon and poll
   alerts. Optionally the AJAX spider for script-heavy sites.
7. **A logged-in probe after each engine**, since `engine_headers()` is a
   snapshot taken before an hour-long run.

Do not add blindly: `-lna` (the scope proxy is on 127.0.0.1), `-nss`, `-ev`,
`-lfa`, `-code`, `-headless`, `-dast`.

## 7. APK analysis

53 built-in rules: manifest (11), network (6), signing (5), secrets (24),
code (6), components (1); then MobSF, jadx/apktool and the AI code review.

### 7.1 What the manifest checks get wrong

- **Name-only attributes** (`axml.py:329-340`). The comment says such an
  attribute "does not stand in for the real one"; the code skips it only when
  it carries *another* id. With id 0: `exported="false"` or `permission=…`
  hides an exported service; `allowBackup="false"` and
  `usesCleartextTraffic="false"` hide those findings; `debuggable="true"` is a
  false High. Android reads by id and sees none of them. *Fix:* in the
  manifest, drop attributes whose name is a framework name and whose id is 0.
- **Permission guard** (`checks.py:232`): `_guard` returns "ok" for any
  permission the app does not declare itself. Services guarded by `INTERNET`,
  `CAMERA` or an undeclared permission in the app's own namespace are not
  reported. *Fix:* a table of platform permissions with their protection
  level; report an undeclared own-namespace permission as its own case.
- **Three more parser differentials** (analyzer side reproduced; platform
  side from AOSP, not run on a device): `@bool/flag` false by default and true
  under `values-en`; two `<uses-sdk>` elements (first wins here, last on
  Android ≤ 13); `cleartextTrafficPermitted="false"` stored as a string (the
  platform reads its default, true).
- **Janus** is reported only for v1-only signing; a v1+v2 app with
  minSdk < 24 is still exposed on API 21–23.
- **Thresholds are dated**: `target_sdk` fires only below 31. Google Play's
  requirement is now well above that (check the current policy page; make the
  threshold a setting). Sensitive permissions are matched by last segment
  (`com.vendor.sdk.permission.CAMERA` is "the camera") and miss
  `READ_MEDIA_IMAGES`, `ACCESS_COARSE_LOCATION`, `BLUETOOTH_SCAN` and others.
- Six rules rate a finding outside the band of its own CVSS vector
  (`allow_backup` low, `cleartext_domains`, `target_sdk` <28,
  `user_ca_trusted` low, `v1_only` low, `webview_javascript_interface` low).

### 7.2 What is never read

- **Split APKs** (`analyzer.py:56`). A config split uploaded alone gives five
  false findings ("targetSdkVersion 1"), all checks complete, and is stored as
  the next build of the package, so the real build's findings become "no
  longer observed". A base with `isSplitRequired="true"` is complete with no
  native code seen. `.apks`/`.xapk` are refused with "unpack it and upload the
  base APK" — advice that leads straight here. *Fix:* refuse a lone split;
  mark code, secrets and network incomplete for a base that requires splits;
  better, accept a set and analyse it as one corpus.
- **Whole classes of files** (`content.py:530`): the same AWS key, Stripe key
  and host are found in `assets/config.bin` and not in Xamarin
  `assemblies/*.dll`, UTF-16 strings, `res/xml/*.xml`, `assets/www.zip`, a
  library present in a second ABI only, or a root-level `secrets.bin` — with
  secrets, network and code all complete. A hybrid app comes back clean.
- **The AI review sees only code under the manifest's package**
  (`decompile.py:378`): of `MainActivity`, an empty TrustManager in
  `a2/b.java`, a `rawQuery` concatenation in `defpackage/` and a second module
  root, one file is selected. (Selection logic reproduced on a synthetic tree;
  real jadx/R8 output not run.)
- **Weak ciphers**: `"AES"` (ECB by default), `"RSA/NONE/NoPadding"` and
  `"PBEWithMD5AndDES"` are not flagged; any DEX string that is exactly `DES`
  or `RC4` is.
- **Endpoints**: a TLD allow-list drops `api.bank.swiss` and `api.shop.berlin`
  from hosts, endpoints and the cleartext check; `ws://`/`wss://` are never
  found; the jadx/MobSF path accepts `java.sun.com` and `example.org` as
  backends; Retrofit relative paths lose their base path (`/mobile/v2/` +
  `users/{id}` is imported as `/users/{id}`).

### 7.3 Cost

- A 587 kB APK whose DEX files are 96 MB of `http://a.co/x ` runs 209 s
  against the 120 s limit (`content.py:338`: the deadline is asked per file,
  not per match). Two slots, so two uploads block APK analysis for everyone.
- A 242 kB APK with a 95 MB UTF-16 string pool costs 533 MB of memory.
- 38,000 `<data>` schemes take 4.8 s (list membership, `manifest.py:277`).
- A decompiler outlives its worker after SIGTERM (reproduced with a stand-in
  for jadx): own session, daemon thread, no kill on shutdown.

### 7.4 Identity

- An approved AI-review finding is keyed on the file path: `a2/b.java` →
  `a2/c.java` in the next R8 build is a new finding; two findings with one
  title in one file merge.
- MobSF's `debuggable` and exported-component findings duplicate the built-in
  ones with no link. `delete_scan` goes by MD5, so it removes the same file's
  scan from a shared MobSF (read).

### 7.5 Improvements

1. **A DEX call-site pass**: one bounded walk recording which method invokes
   which API with which constant. It gives the cipher or digest name at the
   call, `setJavaScriptEnabled(true)`, `setWebContentsDebuggingEnabled(true)`,
   constant IVs and keys, `PendingIntent` without `FLAG_IMMUTABLE`,
   `MODE_WORLD_READABLE`, callers of `DexClassLoader`/`rawQuery`/`exec` — and
   *who calls it* as evidence. Today these exist only as 14 regexes over
   AI-review excerpts, which need jadx and a person's approval.
2. **Framework awareness**: detect Flutter, React Native/Hermes,
   Xamarin/.NET, Cordova/Capacitor, Unity; read each the way it stores
   strings; say on the page which it is and what was not read.
3. **Native library hardening** from ELF headers already in memory (NX,
   RELRO, stack protector, FORTIFY, RPATH, 16 kB alignment) — today only
   through MobSF.
4. **Missing manifest checks**: task hijacking (`taskAffinity`, `launchMode`),
   the contents of `dataExtractionRules`, custom permissions declared normal
   or dangerous, accessibility / notification-listener / device-admin
   services, `debug-overrides`.
5. **Signature depth**: verify digests as apksigner does (a block with only a
   certificate reads as "signed" today), the v3 rotation lineage, test keys by
   fingerprint.
6. **SDK and tracker inventory, packer signatures**, so a packed thin shell is
   labelled rather than clean; MASVS controls on the rules (only Mobile Top 10
   ids today).
7. **Read more of MobSF's report** (`file_analysis`, `apkid`, trackers) and
   map its rule ids to the built-in ones as corroboration.

## 8. Orchestration and the finding lifecycle

### 8.1 "No longer observed" and what it rests on

Nothing is ever closed by a scan; "no longer observed" is computed at read
time from coverage. Besides §3.1, it is wrong when:

- a human raised the severity above the profile's floor (the floor is
  compared with the finding's current severity, the store with the engine's);
- a header rule or a wordlist entry was switched off (fixed for APK rules in
  part 5, not here);
- a Nuclei template was removed or renamed by a definitions update (read);
- a ZAP or Nuclei finding lies outside the addresses a Focus run covered;
- the earlier scan was authenticated and this one is not (§5.2).

*Fix — observation records instead of inference:* per scan, store for each
(check, location) the status class, whether authenticated, and the rule, probe
and template keys that ran. Derive "no longer observed" only from a usable
answer in the same mode. Consider two consecutive misses before a finding
leaves the report's figures.

### 8.2 What was approved, and what runs

The plan freezes rate, budget, timeouts, user agent, crawl caps, test classes
and scoped endpoints. Wordlists, header rules, the CVE feed, the template
directory, target credentials and target settings are read at run time.

- One scan: planned `sensitive_files`, estimate 26. Before it started, 150
  probe paths and a header credential were added. It sent 176 requests, all
  carrying the credential, `completed`, no note. The same window exists for
  any scan waiting in the queue.
- A schedule: after the standing approval, target credentials were added and
  Scan configuration raised. The next firing started under the same approval
  with an estimate of 33,852 against 2,162, 50 req/s against 8, 500 crawl
  pages against 30.
- (read) A Focus plan keeps functions whose approval was later withdrawn;
  `POST /schedules/{id}/run` is not human-only, so an API token can fire runs
  under a person's standing approval at any time.

*Fix:* put a configuration version (`scan_config_history` has versions), the
template-set id, the auth kind with its change time and a hash of the target
settings into the plan; at start, load that snapshot or block with
"configuration changed since approval". The same on a schedule's approval.

### 8.3 The store

- **NUL** (`normalize.py`, `runner.py:1261`): a `\x00` near a stack trace in
  an error page → `psycopg.DataError` at the single flush → the handler
  flushes the failed session → scan `failed`, 0 findings, `requests_made=0`,
  empty timeline. *Fix:* strip unstorable characters in `normalize()`; a
  savepoint per finding; `rollback()` before recording the failure.
- **Lock order** is reversed in two places (`suppressions.py:119,182`):
  against a concurrent triage request one side gets `DeadlockDetected` — and
  when the scan is the victim it loses its findings the same way.
- A re-scan updates severity and the CVSS 3.1 score but not priority or the
  CVSS 4.0 rating: a header rule raised to High gives `high p4 cvss 9.1
  cvss4 2.3` at the bottom of the queue. A risk-accepted finding's severity
  changes silently (read).
- A scan's reopen of a closed finding writes no audit entry for that finding.

*Improve:* store per stage, each in its own short transaction, findings of a
running scan marked provisional. That also closes the known "a dead executor
loses its findings", and allows a scan interrupted by drain or the reaper to
go back to `queued` with its approved plan and skip the stages it finished.

### 8.4 Retests

- The page's query is dropped (`retest.py:109`): XSS on `/item?id=5` is
  retested at `/item?q=…`, gets a 404, and is closed.
- The verdict overwrites a decision made meanwhile: a PATCH to `in_progress`
  during the retest returned 200 and the thread then set `closed`.
- An inconclusive retest leaves no reason anywhere.
- Limits: three retests at once sent 6 req/s against a 2 req/s ceiling; 71
  requests for three findings (36 for one XSS parameter); none of them in
  `scan_requests`; each holds a database connection idle in transaction.

*Fix:* run a retest through the executor as a small scan kind carrying the
finding, one check, the observed URL (with query) and the parameter. It then
inherits one-per-target, the request log, the gate, the kill switch and the
budget. Nuclei findings become retestable by running the one template at
`matched-at`.

### 8.5 Identity and suppression

Fingerprint: `sha256(target | endpoint | param | cwe)`.

- `;jsessionid=…` in links: a second crawl added 9 findings (30 → 39), and it
  grows every run. A link changing from `/docs` to `/docs/`: 7 new, 7 no
  longer observed.
- `vendor.3f9a1c2e.js` → `vendor.b71d0e44.js`: the library and source-map
  findings are filed again after every deploy and (known) never go away.
- Nuclei keeps the query in the endpoint; a random token in it files a new
  finding each scan.
- The CWE is part of the key: a feed or template that gains a CWE re-files
  the finding and orphans its triage — risk acceptances and false-positive
  marks included (read).
- `http://example.com` and `http://example.com:80` are two targets.
- **False-positive rules** match check + CWE + parameter + title across the
  organization. A rule from "Unescaped reflection of parameter 'q'" on target
  A created the same finding on target B, in another project, as
  `false_positive`; it never enters the queue. For APK credentials the
  parameter is `secret:{kind}`, so one sample key covers every key of that
  kind, and a second build's *new* key stays false positive with its evidence
  swapped. A rule that expires releases nothing.

*Fix — identity v2:* key on (target, check or engine, rule key, normalised
location), without the CWE; normalise the location (drop `;params`, one
trailing-slash form, content hashes in file names, Nuclei's query); a
`fingerprint_version` column and a migration that merges duplicates keeping
the oldest row's triage. *Suppressions:* a scope (target, project or
organization), an optional endpoint prefix, one finding per distinct
credential, a severity ceiling above which a match is suggested rather than
applied, expiry that reopens, and a count in the scan summary.

### 8.6 Executor and schedules

- `watch()` ends with an unguarded `dispatch` and `run_forever` calls it
  outside any `try`; its `finally` disarms the dead-man's switch. One
  exception there: embedded, the API runs on with no heartbeat, gate
  re-check, schedules or queue; in the worker there is no drain.
- An exception in one schedule's firing rolls back its `next_run_at`; the
  same row is picked first on every tick and no other schedule fires.
- A "daily at 22:00" schedule fired 11.7 hours late when the executor came
  back; an approved scan likewise starts whenever a worker appears. *Fix:* a
  misfire grace per schedule and a maximum queue age per approval.
- (read) Dead-man grace against reaper timeout is not validated; two workers
  with the default id fail each other's scans at start; live progress
  compares the worker's clock with the API's.

*Improve:* supervise the loop (a dead loop thread is fatal); default worker id
from host and pid; a wall-clock limit per scan (5,000 requests at 0.1 req/s
is 14 hours, bounded only by the window); budgets per stage, host-wide checks
first, so a crawl cannot starve them; one rate limiter per target shared by
scan, retest, test login and engines.

## 9. What held

- No request left scope: the client never follows a redirect; userinfo, Host
  and CONNECT tricks are refused by the proxy; 29 hostile link forms stayed on
  the origin; NAT64, 6to4, Teredo and mapped addresses are refused.
- An endless stream of 1xx responses and a dripped TLS handshake are cut; a
  body over the cap closes the connection; the rate limiter is correct under
  eight threads.
- The Nuclei screen held against 16 YAML forms (tabs, BOM, anchors, duplicate
  keys, odd line ends, second documents).
- Both engines run without a shell in per-run directories; ZAP gets a clean
  environment and a group kill; a halt ends Nuclei within a second.
- APK: ZIP tricks end in refusal or incomplete, never a clean result; 4,000
  fuzzed files raised nothing out of `analyze`; the decompilers get a minimal
  environment and a disk limit; MobSF is deleted in `finally`.
- No scan touches another target's findings; false-positive and risk-accepted
  findings are not reopened; a confirmed severity is kept; no double
  execution; schedule overlap is prevented; a departed approver voids the
  standing approval.
- CVSS 3.1 scoring is exact; the nine libraries' ranges are correct.
- No regex in the reflection reader, the markup parser or the credential
  catalogue backtracks badly.

## 10. Order of work

**First — what makes results wrong or wider than approved** (§2, rows 1–9).
Each is small on its own: status-aware completeness; the method screen and
proxy refusal for Nuclei; generated template names; a logged-in check for
every credential kind; a configuration version in the plan; NUL stripping and
per-finding savepoints; the id-0 attribute rule and the permission table;
suppression scope.

**Second — one structural change each, which closes several findings:**

| Change | Closes |
|---|---|
| Observation records per (check, location): status class, authenticated, keys run | §3.1, §5.2, §6.4, §8.1 |
| Finding identity v2, and grouping of site-wide findings in the store | §3.2, §8.5, known "script findings never go away" |
| Retest as a queued executor job | §8.4, known untracked threads |
| Store per stage | §8.3, known "dead executor loses findings" |
| The scope proxy as enforcement point (rate, methods, request log; later TLS termination) | §5.3, §5.5, §6.1, §6.5, four known limits |
| A real-Nuclei smoke job in CI | every "(tool)" item in §6 |

**Third — detection depth, by value for a tester:**

1. Parameters from forms, links and the catalog; original value kept; a
   confirmation request (§3.5).
2. Crawler templates, priorities and sources (§5.4).
3. TLS to sslyze level (§4.1).
4. The DEX call-site pass, and framework awareness (§7.5).
5. Technology-driven Nuclei template selection, and cross-engine
   de-duplication (§6.7).
6. Library detection by content and end-of-life flags; wider credential
   recall (§4.2, §4.3).
7. Login methods: CSRF header tokens, multi-step, refresh (§5.2).

## 11. Not done

- Nuclei, ZAP, jadx, apktool and MobSF were not run; there is no container
  runtime here. Every "(tool)" item needs the real binary.
- The platform side of the APK parser differentials is from AOSP source, not
  from a device.
- The forwarded-host cache case, the scope proxy's header forwarding against a
  real target, and file-descriptor exhaustion from the socket leak were not
  taken to the end.
- The web app's presentation of scans was not reviewed.
- Nothing was fixed. The proof scripts are not in the repository.
