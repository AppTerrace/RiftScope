# RiftScope review — November 2026

A review of the whole codebase (API, scan engine, reporting, AI layer, offline
bundles, web app), done alongside the "scan configuration and engine" change.
Part 1 lists what that change fixed. Part 2 lists what is still open, most
severe first, each with where it is and what to do. Part 3 suggests features.

Everything in Part 2 was traced through the code by a reviewer; items marked
*(spot-checked)* were re-read a second time while writing this. None of Part 2
has been exercised against a running system, so confirm each before fixing.

## 1. Fixed in this change

Scan engine

| Problem | Where |
| --- | --- |
| The built-in checks resolved a hostname for the egress policy and then let the HTTP client resolve it again, so a rebinding name could pass the policy with a public address and connect to an internal one. Requests now connect to the vetted address (Host and TLS SNI keep the name). | `scanning/transport.py` |
| A response body was read whole into memory before being cut to 64 KB. It is now read up to the cap. | `scanning/transport.py` |
| Nuclei results were fingerprinted without the template id. Most templates carry no CWE, so every such result at one URL collapsed into a single finding and the rest were dropped. | `scanning/engines.py` |
| A retest used the built-in probe lists and header rules, not the operator's. A finding from an added path or an edited rule could never reproduce and was closed as "verified fixed". | `scanning/retest.py` |
| A retest against a target that did not answer was read as "not reproduced" and closed the finding. It is now inconclusive and the finding returns to its previous status. | `scanning/retest.py` |
| A re-scan overwrote a severity a human had confirmed. | `scanning/runner.py` |
| A finding closed as fixed and then observed again stayed closed. It is now reopened and counted on the scan. | `scanning/runner.py` |
| A scan stopped by the kill switch, or failed by one check raising, lost everything it had found. Partial results are kept and the scan says why it is partial. | `scanning/runner.py` |
| Focus scans repeated the host-wide probes (directories, sensitive files, error page) for every scoped endpoint, and the four header-reading checks each fetched the page again. | `scanning/runner.py`, `checks.py` |
| The request estimate ignored Focus endpoints almost entirely. It is now an upper bound. | `scanning/planner.py` |
| The cookie check judged all cookies as one string: a flag on one cookie hid its absence on another, a cookie named `secure_x` counted as Secure, and cookie values after the first could land in evidence. | `scanning/checks.py` |
| The CORS check only saw a literal `*`. It now also detects a reflected Origin, the case browsers honour with credentials. | `scanning/checks.py` |
| "Verbose error" matched `nginx/` and `Warning: `, which appear on ordinary pages. The signatures are now specific and editable. | `scanning/wordlists.py` |
| Changing a header rule's CWE changed the finding's fingerprint, duplicating the finding and orphaning its triage. | `scanning/runner.py` |
| A Quick, Passive or Focus scan made every finding it did not look for count as "no longer observed", emptying reports and lowering the risk rating. | `findings_scope.py` |
| Scans left "running" by an API restart stayed that way forever. | `scanning/runner.py`, `main.py` |
| Nuclei ignored the scan's rate (fixed 20 req/s). | `scanning/engines.py` |
| A credential header could be named `Host`, steering scan traffic to an unverified virtual host. | `scanning/auth.py` |
| "Test login" ignored the kill switch. | `routers/targets.py` |

Scan configuration

| Problem | Where |
| --- | --- |
| Rates, timeout and User-Agent were hard-coded; there was no cap on a scan's requests, no way to switch a check off, and anyone could approve their own plan. All are now settings. | `scanning/settings.py`, `routers/system.py` |
| A probe-list value longer than its column, or a CVSS vector longer than the finding column, returned HTTP 500 (the latter on every later scan). Values are validated. | `routers/system.py`, `scanning/wordlists.py` |
| A built-in probe entry could only be switched off by adding it as a custom entry and then disabling that. | `ScanConfigurationPage.tsx` |
| The header-rule dialog kept the values from its previous visit after a save or reset, and could not set a title. | `ScanConfigurationPage.tsx` |
| No way to move configuration between installs. Export / import added. | `routers/system.py` |

Elsewhere

| Problem | Where |
| --- | --- |
| Opening a gate-blocked scan crashed the page (the plan is empty). | `ScanDetailDialog.tsx` |
| A target's scan list and findings did not refresh when a scan finished. | `ScansPanel.tsx` |
| Approving a function catalog with nothing ticked approved every function, widening Focus-scan scope. | `routers/specs.py`, `SpecCatalogDialog.tsx` |
| With `RS_ADMIN_PASSWORD` left blank (the README quick start), the admin was seeded with an empty password that login rejects. | `seed.py` |
| `test_lead_creates_project` hard-coded a November 2026 window and started failing on 1 November 2026. | `tests/test_projects.py` |

## 2. Still open

### High

1. **Client viewers see every client's data** *(spot-checked)*.
   `scoping.py` restricts a user only when `User.organization_id` is set, and
   no API can set it (`schemas.py` `UserCreateIn`/`UserUpdateIn`,
   `routers/users.py`, `routers/oidc.py`). A "Client viewer" created in the UI
   can read all projects, findings, reports and RoE documents.
   Fix: add `organization_id` to user create/update, require it for
   ClientViewer, and make scoping fail closed.
2. **Four-eyes letter approval can be done by the uploader.**
   `approve_letter` in `routers/targets.py` blocks only the target's creator;
   the shared-letter route is stricter. A second Lead can upload a letter and
   approve it alone. Fix: also reject when the letter's `uploaded_by` is the
   approver, in one helper used by both routes.
3. **Bundle import installs files the signature never covered**
   *(spot-checked)*. `offline/bundle.py` hash-checks only manifest-listed
   files, then `offline/service.py` copies the whole `content/` tree. A
   tampered bundle can add an unlisted `nuclei-templates/` directory that the
   next Nuclei scan runs. Fix: reject or skip files not in the manifest.

### Medium

4. **The `.well-known` ownership check is an SSRF** *(spot-checked)*.
   `verification.py` calls `httpx.get` on the target origin with no egress
   policy; a target may be `http://169.254.169.254` or any internal address,
   and the result is returned to the caller. Fix: apply
   `scanning.policy.ip_category` and send with `transport.pinned_send`.
5. **Bundles are extracted before the signature is checked**, with no size
   limit (`offline/bundle.py`). Read and verify the manifest first.
6. **AI redaction misses secrets in JSON form.** The `secret` rule in
   `ai/redaction.py` needs `:` or `=` straight after the key, so
   `{"password":"…"}` passes; manual-finding evidence reaches a hosted model
   with no other scrub.
7. **Approving an AI proposal skips the finding state machine**
   (`ai/agents/triage.py`, `ai/agents/spec.py`): a stale proposal can force a
   closed finding to false-positive, overwrite a confirmed severity, or
   approve a function a tester has since excluded.
8. **Approving one AI remediation overwrites the shared resolution guide** for
   that CWE in every project, and the finding's fix note
   (`ai/agents/remediation.py`).
9. **Delta report "net change" is wrong** (`reporting/delta.py`): findings
   that became false-positive or unobserved are not subtracted, and findings
   new-but-already-closed are added.
10. **A YAML alias bomb in an uploaded spec exhausts memory**
    (`specs/parsers.py`): `safe_load` shares aliases, then the parser
    stringifies them. Reachable by a Tester. Budget the node count.
11. **Tracker CSV/XLSX exports allow formula injection** from finding titles,
    endpoints and assignee names (`reporting/tracker.py`).
12. **Manual and Nuclei findings cannot be closed from the UI**
    (`FindingDetailDialog.tsx`): the only route to Closed is an automated
    retest those findings do not have.
13. **No global 401 handling in the web app** (`lib/api.ts`,
    `AuthContext.tsx`): a revoked or expired session leaves a shell of error
    panels. Sign-out also keeps the previous user's cached data
    (`invalidateQueries`, not `clear`).

### Lower

14. Login lockout counter is a read-modify-write race, and a locked account
    answers 423 where an unknown one answers 401 (`routers/auth.py`).
15. The audit log's client IP is the first `X-Forwarded-For` hop, which the
    client controls (`deps.py`, nginx configs). Use `X-Real-IP`.
16. Document download is not scoped to a project the caller may see, and
    returns 500 for non-Latin-1 filenames (`routers/documents.py`).
17. `/assignees` returns the whole staff roster to client viewers
    (`routers/findings.py`); organization `notes` are returned to them too.
18. Risk-acceptance expiry is stored and shown but never enforced.
19. Read-only roles can generate reports (`routers/reports.py` gates the POST
    on `reports:read`).
20. SARIF rules are keyed by CWE alone, so findings sharing a CWE share the
    first one's severity (`reporting/machine.py`).
21. Realistic specs return HTTP 500: OAuth scope lists longer than 100
    characters, long Postman methods/paths, NUL bytes (`routers/specs.py`,
    `specs/parsers.py`).
22. Model-backed AI mode returns 500 on ordinary model output (uncaught
    `ValidationError`, `content: null`); the spec agent's output budget is too
    small beyond roughly 30 functions (`ai/service.py`, `ai/providers/`).
23. Licence expiry trusts the wall clock, and an older validly signed licence
    replaces a newer one (`offline/license.py`).
24. OIDC auto-provisioning issues the session before the new user row is
    flushed, so the first SSO login fails and the second works
    (`routers/oidc.py`).
25. User create, role change and deactivation write no audit entry
    (`routers/users.py`).
26. Explicit `null` in several PATCH bodies returns 500 (`routers/projects.py`,
    `routers/specs.py`).
27. Web: permission gates that do not mirror the server (New finding, Retest
    for Testers, Targets panel for client viewers); project activate/close and
    failed ownership checks leave stale panels; several actions have no error
    handling; table rows cannot be opened by keyboard; "Add user" keeps the
    last password in state; no error boundary.
28. Scan engine, noted but not changed here:
    - Nuclei templates that are not HTTP (`dns`, `ssl`, `tcp`, `javascript`)
      do not go through the HTTP scope proxy. Consider restricting the run to
      HTTP templates; untested here because the Nuclei binary is not installed
      in this environment.
    - The scope allow-list is the hostname only, so an external engine may
      reach other ports on the same host.
    - A target whose certificate does not verify cannot be scanned at all, and
      nothing reports the certificate problem.
    - `GET /api/scans` returns every scan with no paging.
    - Scans run in threads of the single API process; the kill switch and
      progress are process-local, so the API cannot be scaled to two replicas.
    - ZAP is wired but its run is a stub.
    - Behind an outbound HTTP proxy the connection cannot be pinned (the proxy
      resolves the name); this is documented in `transport.py`.

## 3. Suggested features

Ordered by how much they would add for the effort.

1. **TLS and certificate check.** Expiry, hostname mismatch, weak protocol
   versions, plus a per-target "accept this certificate" option so targets
   with internal CAs can be scanned. Closes a blind spot the engine has today.
2. **Scheduled and recurring scans** inside the authorization window, with a
   "what changed since last run" summary. The regression reopening added here
   is the foundation.
3. **Crawl and endpoint discovery.** A scope-bounded, non-destructive crawl
   (links, forms, `robots.txt`, `sitemap.xml`) feeding the per-page checks,
   so coverage does not depend on someone uploading a spec.
4. **Notifications.** Email or webhook (Slack, Teams) when a scan finishes,
   awaits a second approver, or reopens a finding; and when a risk acceptance
   is about to expire.
5. **Scan presets.** Save a named combination of profile, intensity, checks
   and rate ("Weekly light", "Pre-release full") to pick in the Run dialog.
6. **Per-target scan settings.** Excluded paths, a lower rate, extra request
   headers, and maintenance windows for a fragile target, overriding the
   global engine settings.
7. **Scan queue and concurrency limits.** At most N scans at once and one per
   target, with a visible queue, and a worker process separate from the API so
   a restart does not end scans.
8. **Cancel one scan.** The kill switch stops everything; a per-scan stop
   (the `cancelled` status already exists) is the everyday need.
9. **Scan comparison.** Pick two scans of a target and see new, gone and
   changed findings side by side.
10. **False-positive memory.** A finding marked false positive with a reason
    could suppress the same fingerprint on the organization's other targets,
    with an audit trail.
11. **Issue-tracker sync.** Two-way Jira / GitHub Issues link per finding
    (today there is a one-way Jira export).
12. **More built-in checks:** `security.txt` and `robots.txt` review, HTTP
    methods (`OPTIONS`/`TRACE`), mixed content, subresource integrity,
    cache headers on authenticated pages, GraphQL introspection, exposed
    API documentation (`/swagger`, `/openapi.json`), and header *quality*
    (a CSP with `unsafe-inline`, HSTS with a short `max-age`) rather than
    presence alone.
13. **Configuration history.** The audit log already records each change;
    a "what changed and who changed it" view on the Scan configuration page,
    with one-click revert, would make it usable.
14. **API tokens** for CI, so a pipeline can plan a scan and read results
    (approval still by a human).
