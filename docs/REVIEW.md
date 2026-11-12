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
- Live "which check is running" is not shown for worker-run scans, and the
  kill switch reaches them within one poll (2 s), not at the next request.
- Schedules are in UTC only.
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
- `deploy/docker-compose.coolify.yml` and `docker-compose.offline.yml` do not
  pass the new `RS_SMTP_*`, `RS_NOTIFY_*` and `RS_SCAN_WORKER*` variables.
- ZAP's findings are one per alert rule: a rule that fires on a new, shorter
  path changes that finding's endpoint, and so its fingerprint.
- ZAP reports no request count, so a scan's coverage shows none for it.
- `PATCH /findings/{id}` accepts a client viewer as assignee.
- Document uploads (`api/app/documents.py`) still read the whole file.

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
- Not searched for: encrypted private keys, PGP private key blocks, newer
  Slack token forms, and keys in the manifest's own `<meta-data>` values.
- The masking of stored code excerpts is the shared redactor's, which reads
  `"password=" + x` as a credential and cuts into the line.
- An archive with two `AndroidManifest.xml` entries is analysed (the last
  one) without a note; a manifest whose file type word is not 0x0003 is
  refused, where the platform reads it.
- Two retries of one upload piece arriving at once could both be appended;
  a lost answer to the request that uses an upload looks like a failure
  although the build was analysed.
- A Tester can add a build on the app's page but is not shown **Add
  targets**, where the README says a build can also be added.
