# RiftScope review — November 2026

A review of the whole codebase (API, scan engine, reporting, AI layer, offline
bundles, web app), followed by implementing what it found and the features it
suggested. Part 1 is what was fixed, Part 2 the features added, Part 3 what is
still open — mostly limits of the new work that have not been exercised
against a real service or deployment.

## 1. Fixed

**Scan engine**
- Requests connect to the address the egress policy vetted (no second DNS
  lookup); response bodies are read up to a cap.
- The scope is host *and* port; Nuclei is held to HTTP templates, which are the
  only ones the scope proxy can see.
- IPv4-mapped IPv6 addresses are judged by their IPv4 form; shared address
  space (100.64.0.0/10) and Alibaba's metadata address are not public.
- Nuclei results are fingerprinted by template, so results without a CWE no
  longer collapse into one finding.
- The scope proxy looked each host up on its event loop, so every connection
  waited for every other one's lookup: Nuclei (a new connection per request)
  was held to about one request per lookup time — 4 a second, not its 20 —
  and ran out its hour. Lookups now run off the loop and a host's vetted
  addresses are reused for 30 s. A run stopped at its time limit that kept
  well below its rate says so, rather than advising a higher rate.
- A scan run by a separate worker showed "Scanning…" with no check and no
  Nuclei counters: live progress lived only in the worker's memory. The
  worker now publishes it to the database on each poll and the API reads it.
- A retest uses the operator's probe lists and header rules, probes the
  finding's own parameter, and is inconclusive when the target does not answer.
- A re-scan keeps a human-confirmed severity and reopens a finding that was
  closed as fixed and is seen again.
- A run cut short (kill switch, Stop, request budget, a failing check) keeps
  what it found and says why it is partial.
- Host-wide probes run once per scan, the header checks share one page fetch,
  and the request estimate is an upper bound.
- A Quick, Passive, Focus or partial scan no longer makes the findings it did
  not look for count as "no longer observed".
- Credential headers cannot be `Host` or other routing headers; Test login
  honours the kill switch.

**Access control and authentication**
- Client viewers are pinned to one organization; scoping fails closed.
- Document downloads are scoped to a visible project and survive non-ASCII
  filenames; the staff roster, organization notes and licence status are not
  returned to client viewers.
- The `/.well-known` ownership check obeys the egress address policy and
  returns fixed failure reasons.
- A signed letter must be approved by someone who neither uploaded it nor
  registered a target it covers; a failed DNS or well-known attempt no longer
  removes a letter from review.
- Login lockout is atomic and a locked account answers like a wrong password.
- The audit log's client address comes from `X-Real-IP`; user management and
  password changes are audited.
- Generating a report needs `reports:generate`.
- Explicit `null` and naive datetimes in project updates return 422, not 500.
- The first SSO login of an auto-provisioned user works.

**Offline, specs, reports, AI**
- Bundles: the signature is checked before anything is unpacked, and only
  files the signed manifest lists are installed. Uploads are read with a bound.
- Licence: expiry is judged against the latest date ever observed; an expired
  licence, or one issued before the active one, cannot be installed.
- Specs: YAML alias expansion is bounded; parser output is fitted to the
  catalog; malformed input is a 422.
- Delta report: net change is open-now minus open-in-base and every transition
  lands in exactly one group.
- SARIF rules are keyed by CWE and title; CSV/XLSX exports defuse formulas.
- One redactor serves stored evidence and model input and covers JSON and
  quoted forms; target credentials are masked before a model call.
- AI proposals obey the finding lifecycle, are refused when their subject has
  changed, and can be decided once. Approving a remediation no longer touches
  the shared resolution library; promotion is a separate, human-only action.
- Model errors (wrong shape, truncation, refusal, timeout) return 502 with the
  reason; large function catalogs are sent in batches.

**Web app**
- Manual, Nuclei and ZAP findings can reach Closed through a manual retest.
- A gate-blocked scan no longer crashes the page; an error boundary catches
  render errors.
- Panels refresh after project and verification changes; failed actions report
  themselves; file inputs can re-pick the same file.
- Approving a function catalog with nothing ticked excludes everything.
- Permission gates mirror the server for New finding, Retest, the Targets panel
  and Generate report.

## 2. Added

See the README for each: engine settings and the approval policy; probe-list
tools and configuration export/import; configuration history with revert; the
TLS certificate check and per-target certificate acceptance; per-target scan
settings; checks for security.txt/robots.txt, page content and API exposure;
an opt-in crawl; the scan queue with a concurrency limit and an optional
separate worker; scheduled scans; "what changed" and scan comparison; presets;
paged scan lists; notifications; risk-acceptance expiry; API tokens;
false-positive memory; Jira and GitHub issue sync.

## 3. Still open

**Not exercised against the real thing**
- Jira and GitHub issue sync were tested only with fakes. Untested assumptions:
  a Jira issue is "closed" when its status category is `done`; the description
  is sent as wiki-markup text; issue type "Bug" exists and the create screen
  has no required custom fields.
- Email delivery was tested with a fake SMTP class; the implicit-TLS path
  (port 465) has no test. No real chat webhook was tried.
- The AI providers were not called; `stop_reason` handling and token headroom
  follow the API documentation but are unexercised.
- OIDC was not run against an identity provider.
- The separate worker ran as a real process in a test, but not in Docker, and
  two workers were never run at once.
- `weak-signature` (SHA-1/MD5 certificate) is tested with a real certificate
  fed through a fake sender; no server served it.
- The page-content and API-exposure checks were not run against real
  applications (a real Swagger UI, a real GraphQL server).

**Known limits**
- A separate worker has no heartbeat: one that dies and never returns under
  the same `RS_SCAN_WORKER_ID` leaves its scans "running" and holding slots.
- The kill switch reaches worker-run scans within one poll (2 s), not at the
  next request; so does their live progress (the check at work, Nuclei's
  counters), which the worker publishes to `scan_live_progress` each poll.
- ~~Schedules are in UTC only.~~ A schedule names its time zone (26 November).
- Per-target excluded paths do not bind Nuclei (its HTTPS is a tunnel the proxy
  cannot see into); the plan says so.
- Per-target extra headers refuse `Authorization`, `Cookie` and `User-Agent`.
- Behind an outbound HTTP proxy, connections cannot be pinned and the TLS check
  cannot run (it is reported as not finished).
- The crawl does not render JavaScript, dedupes pages by path, and reads at
  most one extra sitemap.
- A risk acceptance stays in force for up to an hour past its date, until the
  hourly sweep runs.
- A false-positive rule matches new findings only; a matching finding that
  already existed and is seen again is not re-suppressed.
- A licence clock that once jumped forward by mistake stays binding until
  `system_state.clock_high_water` is cleared in the database; there is no UI.
- No `scan.finished` notification is sent for a scan closed out directly by
  Stop when its run was already gone, or failed by restart recovery.
- A full (not read-only) API token of an Admin can still change configuration.
- Behind a second proxy in front of nginx, audit addresses are that proxy's
  unless nginx is given `set_real_ip_from`.
- ~~`deploy/docker-compose.coolify.yml` does not pass `RS_SMTP_*` and
  `RS_NOTIFY_*`.~~ It does (26 November); the offline file reads everything
  from `offline.env`. Both still run scans in the api process by design:
  `RS_SCAN_WORKER*` is for an operator who adds the worker.
- ZAP's findings are one per alert rule: a rule that fires on a new, shorter
  path changes that finding's endpoint, and so its fingerprint.
- ZAP reports no request count, so a scan's coverage shows none for it.
- `PATCH /findings/{id}` accepts a client viewer as assignee.
- Document uploads (`api/app/documents.py`) still read the whole file — at
  most 16 MB of it now: the request is capped before it is read (part 5).

**Not started**
- Session-level heartbeat and takeover for workers.
- Time zones for schedules.
- A UI to test a tracker connection.

## 4. The mobile app (APK) analysis, end to end

A second pass over one feature: a small app with known weaknesses was built
with the Android SDK, signed, and taken through the web app — upload in
pieces, the built-in checks, jadx and apktool, the code review, approval, a
second build, the endpoints sent to a target's catalog. The parsers were run
on five apps from F-Droid and on crafted files; MobSF's client was read
against MobSF's own source.

**Fixed** — the three commits that follow this section's date say what, in
their messages: secrets and verdicts the checks got wrong, checks that called
themselves complete without having looked, files made to cost gigabytes or
minutes, the built-in review's rules against real jadx output, and what the
web app showed (or did not) while and after a build is analysed.

**Still open**
- MobSF itself was not run here (no container runtime): its stage is covered
  by tests against recorded reports, and by CI for reachability only.
- A finding about the network security configuration is filed under that
  file's path. A build whose resource paths are renamed (shortened by the
  build, differently) gets the same finding again under the new path.
- An app's URL with a port is marked as the project's target of that host
  name, whatever port the target is on.
- ~~Not searched for: encrypted private keys, PGP private key blocks, newer
  Slack token forms, and keys in the manifest's own `<meta-data>` values.~~
  Searched for since part 6.
- The masking of stored code excerpts is the shared redactor's, which reads
  `"password=" + x` as a credential and cuts into the line.
- ~~An archive with two `AndroidManifest.xml` entries is analysed (the last
  one) without a note~~ (since part 6 the checks that read a name listed
  twice are incomplete, and say why); a manifest whose file type word is not
  0x0003 is refused, where the platform reads it.
- Two retries of one upload piece arriving at once could both be appended;
  a lost answer to the request that uses an upload looks like a failure
  although the build was analysed.
- A Tester can add a build on the app's page but is not shown **Add
  targets**, where the README says a build can also be added.

## 5. The core functions, a second review

Every core area was read again by an independent reviewer per area —
authorization, the scan engine's egress and execution, the built-in checks,
findings and reports, the APK analysis, the AI layer with licences, bundles and
spec import, the web app, and the Update Server — with the suspicious cases run
against the code. What follows was confirmed and fixed; each fix has a test
that fails without it. The commits on this branch say the rest.

**Authorization**
- A running scan ended when it finished, whatever happened to its
  authorization. The gate is now asked again while it runs: revoking a
  target's verification, closing its project, moving the window, or the window
  running out ends the scan at its next request (engines included), keeping
  what it found.
- `POST /auth/password` took an API token and answered with a session, with no
  limit on guesses. It needs a signed-in person and counts towards the lock.
- Replacing the RoE of an active project withdraws its destructive grant.
- A window timestamp with no UTC form made the project list unreadable.
- A request body is capped before anything reads it (`app/body_limit.py`):
  without a session, any amount was written to disk before the 401.
- The placeholder secret key of the example files is refused; outside
  development a short or development key is; an unknown `RS_ENV` gets the
  production guards. Session cookies are Secure when the public URL is https.
- A saved Jira token is not carried to another server; a client viewer gets an
  assignee's name, not their address and role; two decisions on one plan are
  taken in turn; sign-in, sign-out and lockout are audited.

**Scan engine**
- Credentials go to the target's own origin only (the transport check sent
  them to `http://`).
- One request has a wall-clock limit and is ended by a halt; a compressed body
  is capped as it inflates.
- A check whose requests were refused or went unanswered is incomplete, and
  the scan partial: a target that went down half-way no longer reads as
  "completed" with the earlier findings "no longer observed".
- The scope proxy forwards request bodies, pins `Host` to the vetted
  authority, and tries each vetted address.
- Login: a form answered with the form again is a refusal; re-login is
  bounded; logout links are recognised in the query.

**Checks**
- Versions are matched by range, not by substring (`PHP/5.4.16` is not
  `PHP/5.4.1`); a banner's product word is not every product starting with it.
- Sensitive files: a catch-all page is not a file; the evidence no longer
  quotes the file.
- Headers are judged on the page a redirect leads to; a retest asks for the
  finding's own path and survives an edited rule.
- Each built-in finding's severity agrees with its own CVSS vector.

**Findings and reports**
- Per-target coverage was always empty for scanned targets.
- A second rendition of a delta used the first as its base.
- The closure letter accounts for every confirmed finding.
- The PDF renderer runs no script and fetches nothing.
- A finding is locked while it is changed; evidence cannot leave its code
  block in a filed issue.

**APK, AI, licence, specs**
- A crafted DEX, ZIP64 directory, YAML merge key, Markdown line or Word
  document no longer costs minutes or gigabytes.
- The decompilers have a disk limit; a switched-off rule does not make its
  findings read as gone.
- A plan drafted by the AI planner follows Scan configuration.
- The `scanning` licence module is enforced, and the licence is asked again at
  approval, at start and for a retest.
- Deciding on a catalog function needs a person and is audited.

**Web app and deployment**
- Both nginx configs send the same security headers and a
  Content-Security-Policy, revalidate the HTML shell, and limit request bodies
  per route.
- A password can be changed in the app; the scan request log follows a scan
  past 2000 requests; an AI proposal shows everything approving it applies.

**Still open** (found, and left for a decision or for want of the real thing)
- *Who may adjudicate.* `findings:triage` — held by Developer, the fixing
  party — covers accepting risk, rejecting as a false positive and closing by
  hand. Splitting it is a change of role policy, not a fix.
- *What a token may do.* A full API token of a Lead can still activate a
  project and replace its RoE; only approvals and grants are held to a person.
- A `/.well-known` proof on a non-standard port authorizes ports 80 and 443 of
  the same host as well (the scope is host plus those ports).
- The audit chain is unkeyed and the application's database role owns the
  table: someone with that role could rewrite it consistently.
- An approved AI code-review finding is identified by the model's own title
  and CWE, so a differently worded finding on the next build is filed again.
- The scope proxy cannot see methods inside an HTTPS tunnel: the external
  engines are held non-destructive by their own configuration (Nuclei's
  excluded tags, ZAP's passive plan), not by the proxy.
- MobSF's report is read whole, without a size cap; a scan whose upload answer
  was lost is not deleted from MobSF.
- The default X-Frame-Options rule's CVSS vector changed (AC:H) so that it
  agrees with its Low rating; an install that had overridden the rule keeps
  its own.
- Not run here: Docker (neither image was built), a real identity provider,
  real Jira/GitHub, real MobSF, jadx or apktool (`--no-assets` is from
  apktool's documentation), ZAP and Nuclei binaries.

## 6. What the two scan engines see: a third pass

Parts 1 to 5 were about what a scan may cost and what it may claim. This pass
is about what it *finds*: each built-in check of the web engine and of the APK
analysis was read for the cases it lets through, and widened where the answer
could be had without sending anything destructive. Nothing here changes the
invariants — every web probe is still a GET with a benign value, the APK
analysis still reads a file and sends nothing — and every finding still says
that a person confirms it.

**Web engine** (`api/app/scanning/`)
- *Input reflection* asked whether its whole marker came back unescaped. A
  page that encodes `<` and `>` and writes the value into `value="…"` or into
  a script string passed. The check now reads where each echo lands and which
  of `' " < >` survived there (`reflection.py`); the probe carries a closing
  half, so the page's own quote after a stripped value is not taken for ours.
- The same request now also shows a database driver's syntax error (MySQL,
  PostgreSQL, SQL Server, Oracle, SQLite) that the page does not show without
  the quote: *possible SQL injection*, High, with the line as evidence.
- The parameter probes stopped at their first hit, so the second reflecting
  parameter — or a database error on `id` behind an echo of `q` — was never
  reported until the first was fixed. They go on now, up to six findings a page.
- *Open redirect* read the `Location` header only. A meta refresh or a script
  that sets the location is a redirect too; and a parameter that steers a
  same-site redirect is asked again with `//host` and `/\host`.
- *CORS* asked with a foreign origin and with `null`. An allow-list compared by
  prefix or suffix, or one that trusts the site's own origin over `http://`,
  passed both. Three more origins are asked about, once per run.
- *New: JavaScript files.* Libraries with known vulnerabilities (by URL, and by
  banner for the target's own files), credentials in the page source and in the
  target's scripts, and source maps that are served. The transport can now read
  more than 64 kB of a body when a check asks (2 MB at most): a bundle's key is
  rarely in its first page.
- *New: forwarded host.* One request, to an address a cache will not serve to
  anyone else.
- *Page content* reports POST forms without a token field; a
  Content-Security-Policy given in a `<meta>` element is a policy, and its
  value is judged; a `__Host-` cookie with a `Domain` or another `Path` is
  reported.
- The plan's estimate counts all of it, and a test holds it to being an upper
  bound on a target built to draw the most requests out of every check.

**APK analysis** (`api/app/apk/`)
- Credentials: thirteen more kinds, the three forms the earlier pass listed as
  not searched for, and the manifest's own values. One catalogue
  (`app/secret_patterns.py`) now serves both engines. A Supabase key is
  reported only when its claims say `service_role`: the `anon` key of the same
  shape is public by design.
- A trust manager or hostname verifier written in Kotlin with non-null
  parameters starts with the compiler's null-checks; the "is this method
  empty?" test saw a method of eleven instructions and passed it.
- `https://` links claimed without `autoVerify`; a FileProvider whose paths
  file names a root; `android:sharedUserId`; a `<pin-set>` past its expiration.
- An archive that lists the manifest, the resource table or a DEX file twice
  is no longer analysed as if it listed it once.

Each change has tests that fail without it (`tests/test_web_depth.py`,
`tests/test_apk_depth.py`), among them a scan and its retests through the API
against a local server, vulnerable and then fixed.

**Still open**
- A finding filed under a script or a source map (not under a page) is never
  listed as "no longer observed" by a later scan: which page loaded it is not
  recorded, so a scan cannot say it looked. Retest answers for it.
- Scripts are read up to 1 MB and twelve to a run; what a larger bundle holds
  past that, or a thirteenth file, is not seen. Scripts added by other scripts
  at run time are not seen at all (nothing is executed).
- The built-in library list is short and dated; newer CVEs need the imported
  feed, whose product names must then match the library's (`jquery`,
  `bootstrap`, `lodash`, …).
- The CORS look-alike origins are asked at the first page of a run only; an
  API path with its own, different policy is not asked. The suffix look-alike
  is glued onto the host's last two labels, the one place it is certainly
  somebody else's domain: under a two-label public suffix (`example.co.uk`)
  that is no domain at all, and a suffix-matching policy there is not found.
- The redirect forms `//host` and `/\host` are tried only on a parameter that
  visibly steers a redirect, and on two of them per page.
- A form whose token travels in a request header set by script is reported as
  having none (Low, low confidence, and the text says so).
- The reflection reader splits a page the way a browser does, but it does not
  parse JavaScript: the string a value sits in is taken to be the one whose
  quote is nearest on both sides of it, on its line. A value concatenated
  between two strings (`'a' + VALUE + 'b'`) is read as inside one.
- A database error is reported as possible SQL injection only when it is a
  syntax error. An application that answers a broken query with a generic
  error page, or with its driver's class name and nothing else, is not found.
- Not run against the real thing: a real jQuery/Bootstrap deployment behind a
  CDN, a real cache in front of a forwarded-host probe, and an APK built by
  the Kotlin compiler — the null-check pattern (`const-string`, then
  `invoke-static Intrinsics.checkNotNullParameter`) is written out by hand in
  the test, not taken from a compiled app. A build shrunk by R8 renames the
  `Intrinsics` class or drops the checks; renamed, the empty method is still
  not recognised.
- The framework ids used for `android:autoVerify` and `android:resource` when
  a build strips attribute names are from the platform's public resource
  list; no stripped real-world manifest was at hand to confirm them.

### 6.1 What a second reader found in part 6

The code of part 6 was read by an independent reviewer after it was merged,
with every suspicion run against the code. Confirmed, and fixed with a test
each (`tests/test_web_depth.py`, `tests/test_apk_depth.py`, under "What a
second reader of this code found"):

- *Any* database error was reported as possible SQL injection — a
  parameterised query refusing `abc` for an integer, a database that is down.
  The signatures are now syntax errors only.
- The parameter probes replaced a page's own query string, so `/item?id=5`
  probed for `q` answered for its missing `id`, and `q` was blamed. The page's
  parameters are kept.
- The CORS suffix look-alike was glued onto the whole host, which makes it one
  more name under the site's own domain: a policy of "any subdomain of ours"
  was reported High.
- A port that is not one, in a `<script src>` or a form `action`, raised out
  of the check and ended it for the rest of the run.
- A page that refreshes to itself and keeps its query was three open
  redirects: the pattern found `url=` inside the probe's own parameter.
- A library named by a script's URL was reported although the target no
  longer served the file — so a retest of that finding could never close it.
- The reflection reader took a `>` inside an attribute for the end of its tag,
  an apostrophe in a script comment for the start of a string, and `a < b` in
  text for the start of a tag. It is now one pass over the page that knows
  tags, quoted values, comments and the elements whose content is not markup.
- One site written four ways (letter case, a default port) was asked about its
  look-alikes four times, past the plan's estimate.
- A host that one intent filter has verified was reported unverified because
  another filter (its `http://` twin) names it too.
- Library ranges: Bootstrap 4 pre-releases were outside their range;
  Handlebars 3.0.8 and jQuery 1.12.0-1.12.2 / 2.2.0-2.2.2 were inside one they
  are not in; Lodash below 3.7.0 likewise. The banner of jQuery 1.7/1.8 and
  file names with `.slim` or `.custom` after the version are recognised.
- A manifest listing tens of thousands of link hosts took seconds to read; a
  script shared by every page of a crawl was searched again for each page.
- A form with `action="javascript:…"` was reported as posting to the
  application.
- The credential catalogue's vector for High was a Critical one (9.1); every
  kind's vector now falls in the band of its severity, in both engines.

Also found by the first complete run of the test suite on the merged code: two
tests whose expectations the new checks had moved (a count of checks in the
presets; a helper that waited twenty seconds for a scan that now sends every
probe). Neither was an engine defect; both are corrected.

## Review of the web scan's core flow — November 2026

The path from an approved plan to stored findings, read end to end
(`routers/scans.py`, `scanning/dispatch.py`, `runner.py`, `transport.py`,
`worker.py`), with one question: when something around the scan goes wrong,
does the scan still end, say why, and keep what it found — and can anyone
tell from outside? The flow itself is drawn in [`scan-flow.md`](scan-flow.md).

**Fixed**
- A scan whose executor died stayed "running" for ever: it held a slot and its
  target, and Stop left it to a worker that was no longer there. Executors now
  report a heartbeat; the scans of one that is gone are closed out as
  interrupted by any other executor or by the API, and Stop closes such a scan
  at once.
- A worker that lost the database could not hear the kill switch and went on
  sending. After a grace period without a successful read of the signals it
  now ends its own scans.
- Stopping the worker or the API dropped its scans: the rows said "running"
  until the next start and everything found was gone. Shutdown is now a drain.
- An engine adapter that raised (Nuclei, ZAP, the scope proxy failing to
  start) failed the whole scan and discarded what the built-in checks had
  found; so did a destructive class that raised. Each is now marked failed in
  coverage and the run goes on, like a built-in check.
- Each running scan sat idle in a database transaction for its whole run and
  kept a pooled connection: Scan configuration allows 20 concurrent scans, the
  pool holds 15. The run now releases the connection before it sends anything.
- The wait for the rate limit (up to ten seconds at the slowest rate) ignored
  a halt, and a TLS handshake whose turn came after one was still made.
- A run whose thread ended without managing to record it (the database away
  at that moment) waited for the next restart to be closed out.
- The login phase of an authenticated scan was shown as an engine named "auth".

**Added**
- The stages of a run, live and stored (`Scan.timeline`), in the scan detail.
- `GET /api/system/scan-monitor` and the strip on the Scans page.
- The scan's start and end in the process log, with a handler for it under a
  server that configures only its own loggers.

**Open**
- An executor that dies loses the findings of the scans it was running: they
  are stored at the end of a run. Storing per stage would keep them, at the
  cost of findings that appear before their scan has a result.
- Two API processes in embedded mode still share the executor name "api" and
  would close out each other's scans at start. One process, or a worker.
- ZAP reports no progress while it works, so the monitor cannot tell a ZAP run
  that is stuck from one that is busy; its time limit is what ends it.
