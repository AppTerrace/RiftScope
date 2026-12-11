# RiftScope load-test notes

Everything here is local: API `http://127.0.0.1:8000`, Postgres `127.0.0.1:5432/riftscope`.
Legend: **[run]** = verified by executing it here; **[code]** = read from the source, not executed.

## 0. Files and how to run them

All under `/home/user/loadtest/riftscope/`. Run with the app's venv:

```
cd /home/user/RiftScope/api && . /home/user/loadtest/rs.env
.venv/bin/python /home/user/loadtest/riftscope/seed.py [--reset] [--users 200 --orgs 10 --projects 40 ...]
.venv/bin/python /home/user/loadtest/riftscope/sweep.py [--skip-kill-switch]
.venv/bin/python /home/user/loadtest/riftscope/run_local_scan.py --scans 4 --start-worker [--cleanup]
```

| file | what |
|---|---|
| `seed.py` | seeds the DB, writes `fixture.json`, prints row counts. `--reset` truncates like `tests/conftest.py` and re-creates the admin. Without `--reset` on a seeded DB it only rebuilds `fixture.json` (and re-mints the API tokens: their plaintext exists only in `fixture.json`). ~95 s. |
| `fixture.json` | `base_password`, `admin`, `users[{email,role,id,organization_id}]`, id lists (`organizations`, `projects`, `targets`, `mobile_targets`, `scans` = completed, `scans_awaiting_approval`, `scans_other`, `findings`, `findings_by_status`, `reports[{id,project_id,kind,format,size}]`, `documents`, `schedules`, `specs`, `catalog_functions`, `apk_analyses`, `ai_proposals`, `notification_channels`, `suppression_rules`, `scan_presets`, `tracker_projects`, `findings_with_issue`, `api_tokens[{token,...}]`, `audit{min_id,max_id}`), plus `by_project[pid] = {organization_id, target_ids, report_ids}` and `by_target[tid] = {project_id, scan_ids, completed_scan_ids, finding_ids}`. 2.2 MB. |
| `sweep.py` → `sweep_results.json` | calls all 178 OpenAPI operations; table + JSON (`operations` = one row per operation, `calls` = every request with a response excerpt). |
| `run_local_scan.py` | real scans against a 127.0.0.1 stub (section 7). |
| `common.py` | client helpers, the stub server, dev-signed license issuing. |
| `real_scan_template.json` | scan row + 29 findings + 60 request-log rows captured from one real scan of the stub; `seed.py` clones it. |

Auth facts **[run]**: cookie `rs_session` (HS256 JWT, 8 h) from `POST /api/auth/login`; every non-GET needs `X-RiftScope-CSRF: 1` (login included; 403 "Missing CSRF header" otherwise) unless the request authenticates with `Authorization: Bearer rs_…` and carries no session cookie. All seeded users share `fixture.base_password`. API tokens: read-only ones get 403 on non-GET; no token may call the "human only" routes (approve/reject a scan, letter approval, risk-accept, destructive authorization, resume, user management, token creation, password change, project delete, AI approve/reject/promote, spec approve) → 403.
Session shortcut **[code]** (`app/security.py`): a session cookie is `jwt.encode({"sub": user_id, "ver": user.session_version (0 for seeded users), "iat", "exp"}, RS_SECRET_KEY, "HS256")` — lets Locust skip the ~0.2 s argon2 login if you only want to load the data endpoints. `POST /auth/logout` and a password change bump `session_version` and so invalidate every cookie of that user.

Roles (`app/rbac.py`) — who can do what:

| permission | Admin | Lead | Tester | Developer | ClientViewer |
|---|---|---|---|---|---|
| projects:read, findings:read, reports:read | x | x | x | x | x (own organization only) |
| targets:read (targets, scans, schedules, specs lists) | x | x | x | x | – |
| scans:run (plan/approve/reject/stop, retest, preflight, schedules, scan-config pages, scan-monitor) | x | x | x | – | – |
| findings:write (manual finding), reports:generate | x | x | x | – | – |
| findings:triage (PATCH finding, confirm severity, risk-accept, assignees, suppression rules) | x | x | – | x | – |
| projects:manage, targets:manage, targets:verify, audit:read, users:read, ai:approve | x | x | – | – | – |
| users:manage, orgs:manage, system:manage, projects:delete | x | – | – | – | – |

Seeded users: 10 Admin, 30 Lead, 70 Tester, 60 Developer, 30 ClientViewer (`<role>NNN@loadtest.invalid`), plus the env admin. A ClientViewer sees 4 projects / ~1600 findings (its organization) **[run]**.

## 1. Payload cookbook (the operations the SPA's main pages use)

Paths are under `/api`. "UI params" = exactly what `web/src` sends **[code]**; every row was exercised by `sweep.py` **[run]** unless noted.

| # | op | UI params / minimal body | role |
|---|---|---|---|
| 1 | `GET /auth/config` | – | anonymous |
| 2 | `POST /auth/login` | `{"email","password"}` → sets `rs_session`, returns MeOut | anonymous (+CSRF header) |
| 3 | `GET /auth/me` | – | any |
| 4 | `POST /auth/logout` | – (204; revokes all that user's sessions) | any |
| 5 | `GET /health` | – (StatusBar, every 15 s) | anonymous |
| 6 | `GET /system/entitlements` | – | staff (not ClientViewer: 403) |
| 7 | `GET /projects` | none (unpaginated; 40 rows, 36 KB) | all |
| 8 | `GET /projects/{id}` | – | all |
| 9 | `GET /projects/{id}/targets` | – (10 rows with gate + open-finding counts) | targets:read |
| 10 | `GET /projects/{id}/reports` | – | reports:read |
| 11 | `GET /projects/{id}/tracker` | – (null when not connected) | projects:manage or findings:triage |
| 12 | `GET /projects/{id}/findings` | optional `severity`, `status`, `priority` (400 rows, 235 KB) | findings:read |
| 13 | `POST /projects` | `{"organization_id","name","window_start","window_end"}` (ISO with offset) | projects:manage |
| 14 | `PATCH /projects/{id}` | any of `name, description, pic, criticality, window_start, window_end, roe_signed_by, roe_signed_on, allow_private_ips, allow_metadata_ip` | projects:manage |
| 15 | `GET /targets` | none (unpaginated: 403 rows, 250 KB; UI pages client-side, 25/page) | targets:read |
| 16 | `GET /targets/{id}` | – | targets:read |
| 17 | `GET /targets/{id}/scans` | UI sends no params (server default `limit=200`); `X-Total-Count` header | targets:read |
| 18 | `GET /targets/{id}/findings` | – (~40 rows) | findings:read |
| 19 | `GET /targets/{id}/schedules` | – | targets:read |
| 20 | `GET /targets/{id}/verification`, `/attempts`, `/gate` | – | targets:read |
| 21 | `GET /targets/{id}/auth` | – | targets:manage |
| 22 | `GET /targets/{id}/specs`, `/catalog` | – | targets:read |
| 23 | `PATCH /targets/{id}` | `{"label"}` / `{"tech_stack":"python"}` | targets:manage |
| 24 | `POST /targets/{id}/preflight` | no body (gate check + audit row; sends nothing) | scans:run |
| 25 | `GET /scans` | Scans page: `?limit=200&offset=N*200`; Overview: no params (= limit 200). 755 KB/page | targets:read |
| 26 | `GET /scans/{id}` | – (7.7 KB) | targets:read |
| 27 | `GET /scans/{id}/findings` | – (30 rows) | findings:read |
| 28 | `GET /scans/{id}/requests` | `?after=0&limit=2000` (then `after=<last seq>`) | targets:read |
| 29 | `GET /scans/{a}/compare/{b}` | two scans of the same target | targets:read |
| 30 | `POST /targets/{id}/scans` | `{"profile":"quick"|"full","intensity":"passive"|"active"|"thorough"}` (+ optional `checks[]`, `rate_per_second` 0.1–50, `crawl`) → 201, status `awaiting_approval` | scans:run |
| 31 | `POST /scans/{id}/approve` / `/reject` | `{"note":""}`; a cookie session only | scans:run |
| 32 | `POST /scans/{id}/stop` | no body (409 unless approved/queued/running) | scans:run |
| 33 | `GET /findings` | UI sends **no params** → every visible finding (16 006 rows, 9.4 MB); filters exist: `severity`, `status`, `priority` | findings:read |
| 34 | `GET /findings/{id}` | – | findings:read |
| 35 | `GET /findings/{id}/remediation` | `?lang=en` (optional `stack`); `GET /findings/{id}/issue`; `GET /assignees` | findings:read / triage |
| 36 | `PATCH /findings/{id}` | any of `{"status","priority":"p1".."p4","assignee_id","triage_note","fix_note"}`. Transitions (`app/triage.py`): open→confirmed/false_positive; confirmed→assigned(needs assignee)/open/false_positive; assigned→in_progress/confirmed; in_progress→fix_claimed/assigned; fix_claimed→retest/in_progress; retest→closed/reopened/in_progress; closed→reopened; false_positive→open; reopened→assigned/in_progress. Illegal → 409. Notes/priority only never conflict. | findings:triage |
| 37 | `POST /findings/{id}/confirm-severity` | `{"cvss4_vector":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"}` | findings:triage |
| 38 | `POST /findings/{id}/risk-accept` | `{"until":"YYYY-MM-DD" (future),"reason"}`; cookie session only | findings:triage |
| 39 | `POST /targets/{id}/findings` | `{"title"}` (+ `severity, confidence, cwe, endpoint, param, evidence, description`) → 201 | findings:write |
| 40 | `POST /projects/{id}/reports` | `{"kind","format","lang":"en"|"id","base_report_id":null,"target_ids":null}`; kinds/formats: executive pdf/docx/json; technical pdf/docx/sarif/json; tracker csv/xlsx/jira/json; delta pdf/docx/json; closure pdf/docx. Synchronous → 201 ReportOut. **No delete endpoint for reports.** | reports:generate |
| 41 | `GET /reports/{id}`, `GET /reports/{id}/download` | download is a plain `<a href>` (attachment) | reports:read |
| 42 | `GET /audit` | `?limit=50&offset=0` (+ `q`, `action`, `entity_type`, `actor`, `since` ISO; page sizes offered in the UI are stored client-side, default 50, max 500); target page: `?target_id=<id>&limit=10&offset=0` | audit:read |
| 43 | `GET /audit/facets`, `GET /audit/verify` | – | audit:read |
| 44 | `GET /users`, `GET /roles`, `GET /organizations` | – | users:read / users:read / orgs:manage |
| 45 | `POST /users` / `PATCH /users/{id}` | `{"email","name","role","password"(≥12),"organization_id"(ClientViewer only)}` / `{"name"|"role"|"is_active"}`; cookie session only. No user delete. | users:manage |
| 46 | `GET /system/scan-state` | – (kill switch state) | targets:read |
| 47 | `GET /system/scan-monitor` | – | scans:run |
| 48 | `GET /system/scan-settings`, `/scan-wordlists`, `/scan-header-rules`, `/scan-engines`, `/scan-presets`, `/definitions`, `/scan-config/history?limit=50` | – | scans:run (`/scan-config/export`, and every write on these: system:manage) |
| 49 | `GET /notifications/meta`, `/channels`, `/deliveries?limit=50`; `GET /system/offline`, `/bundles`, `/license/activation` | – | system:manage |
| 50 | `GET /ai`, `/ai/agents`, `/ai/proposals?limit=200`; `POST /ai/proposals` `{"agent":"triage"|"remediation"|"reporter"|"planner"|"spec","subject_id"}` | heuristic mode: no model, no network | ai:propose |
| 51 | `GET /tokens`, `POST /tokens` `{"name","expires_in_days":1..365,"read_only"}`, `DELETE /tokens/{id}` | max 25 active tokens per user | any (create: cookie only) |

Uploads (multipart field `file`): `PUT /projects/{id}/roe`, `PUT /targets/{id}/verify/letter`, `PUT /projects/{id}/verify/letter` (+ repeated form field `target_ids`), `POST /targets/{id}/specs`, `POST /projects/{id}/apk`, `POST /targets/{id}/apk`, `POST /system/license`, `POST /system/bundles`, `POST /system/nuclei-templates`. Large files in pieces: `POST /uploads {"kind":"apk"|"bundle"|"nuclei_templates","filename","size"}` → `PUT /uploads/{id}?offset=N` (raw bytes, `application/octet-stream`) → send form field `upload=<id>` instead of `file`. See `sweep.py` for working examples of every one.

## 2. SPA pages → API calls on load **[code]** (`web/src`, not run in a browser)

react-query defaults: `staleTime` 0 (every mount refetches), no refetch on window focus, one retry except on 4xx. On every page (AppShell): `GET /auth/me` (stale 30 s), `GET /system/entitlements` (stale 60 s; staff only), `GET /health` **every 15 s**.

| page (route) | calls on load | polling |
|---|---|---|
| Login `/login` | `GET /auth/config`; submit → `POST /auth/login` | – |
| Overview `/` | `GET /projects`, `/targets`, **`/findings` (all)**, `/scans` (200 newest), `/system/scan-state`, `/auth/config`; + `/organizations` (Admin); + `/roles`, `/users` (Admin, Lead) | `/scans` every 2 s while any scan is approved/queued/running, every **15 s while any is awaiting approval** (the fixture has 40 such → the Overview polls a 755 KB list every 15 s) |
| Projects `/projects` | `GET /projects` (+ `/organizations` when the create dialog opens) | – |
| Project `/projects/:id` | `GET /projects/{id}`, `/projects/{id}/targets`, `/projects/{id}/reports`, `/projects/{id}/tracker` (manage/triage roles) | – |
| Target `/projects/:pid/targets/:tid` | `GET /targets/{id}`, `/projects/{pid}` (breadcrumb), `/targets/{id}/scans`, `/targets/{id}/schedules`, `/targets/{id}/findings`, `/audit?target_id=…&limit=10&offset=0` (audit:read), `/targets/{id}/verification`, `/targets/{id}/attempts`, `/targets/{id}/auth` (targets:manage), `/targets/{id}/specs` (scans:run); mobile app target: `/targets/{id}/apk` instead of scans/schedules/verification | scans list 1.5 s while one is live; schedules 30 s (2 s while its last scan is in flight) |
| Run-scan dialog | `GET /system/scan-settings`, `/system/scan-state`, `/projects/{pid}`, `/system/scan-presets`, (`/targets/{id}/catalog` for Focus) → `POST /targets/{id}/scans` → `POST /scans/{id}/approve` | – |
| Targets `/targets` | `GET /targets` | – |
| Findings `/findings` | `GET /findings` (all; filtering, sorting and paging are client-side) | – |
| Finding dialog | `GET /findings/{id}`, `/assignees` (triage roles), `/findings/{id}/issue`, `/findings/{id}/remediation` | `/findings/{id}` every 1.2 s while status = retest |
| Scans `/scans` | `GET /scans?limit=200&offset=0` (+ further pages on "load more"), `/system/scan-state`, `/system/scan-monitor` (scans:run) | scans: 1.5 s in flight, else 8 s; scan-state: **5 s**; scan-monitor: 15 s (3 s while something runs/waits/alerts) |
| Scan dialog | `GET /scans/{id}`, `/scans/{id}/requests?after=0&limit=2000`, `/scans/{id}/findings` | while in flight: scan 1.2 s, requests 1 s (100 ms while a page came back full) |
| Audit `/audit` | `GET /audit?limit=50&offset=0…`, `/audit/facets` (stale 60 s), **`/audit/verify`** (stale 5 min) | search debounced 300 ms |
| Users `/users` | `GET /users` (+ `/organizations` in dialogs) | – |
| Scan configuration | `GET /system/scan-settings`, `/scan-wordlists`, `/scan-header-rules`, `/scan-engines`, `/definitions`, `/scan-presets`, `/apk-rules`, `/apk-engines`, `/scan-config/history?limit=50` | – |
| Notifications | `GET /notifications/meta`, `/channels`, `/deliveries?limit=50` | deliveries 5 s while one is pending |
| Offline & license | `GET /system/offline`, `/bundles`, `/definitions`, `/license/activation` | – |
| AI console | `GET /ai`, `/ai/agents`, `/ai/proposals?limit=200`; "new proposal" dialog: `/findings` (all), `/projects`, `/targets` | – |
| Suppressions / Tokens / Organizations | `GET /suppression-rules` / `GET /tokens` (+ `/tokens/all` for Admin) / `GET /organizations` | – |
| Command palette (Ctrl-K) | `GET /projects`, `/targets`, `/findings` (stale 30 s) | – |

## 3. Slow / heavy operations **[run]**

Measured serially against the seeded data, API pinned to one core (`taskset -c 0`), admin session. "api-cpu" = CPU seconds the uvicorn process itself burned.

| operation | wall | api-cpu | response | note |
|---|---|---|---|---|
| `POST /projects/{id}/reports` technical/**pdf** (400 findings) | 15.0 s | 0.4 s | – | Chromium via node+playwright subprocess (children inherit the one-core affinity); ~3 s even for a near-empty project |
| … technical/**docx** | 7.8 s | 7.7 s | – | pure Python in the API process: holds the GIL for the whole time |
| … executive/pdf, delta/pdf, closure/pdf | 3.2 / 2.2 / 2.0 s | ~0.1 s | – | Chromium start-up dominated |
| … tracker/xlsx, executive/docx | 0.26 / 0.20 s | same | – | |
| … json / sarif / csv / jira | 0.10–0.19 s | ~0.08 s | stored body up to 1.8 MB | |
| `GET /findings` (no filter) | 1.35–1.7 s | 1.46 s | **9.4 MB** | loads every finding as an ORM object + all targets; process RSS went 138 MB → ~550 MB after one call and stays there |
| `GET /findings?status=open` / `?severity=critical` | 0.55 / 0.22 s | same | 4.1 MB / 0.7 MB | |
| `GET /scans?limit=1000` | 0.36–0.54 s | 0.40 s | 5.2 MB | max page size; default 200 → 80 ms, 755 KB |
| `GET /audit/verify` | 0.45 s | 0.47 s | – | recomputes all 20k SHA-256 links; linear in log size; the Audit page calls it on load |
| `POST /auth/login` | 0.16–0.2 s | – | – | argon2 verify, always spent (also for unknown/locked accounts) |
| `POST /auth/password`, `POST /users` (with password) | 0.36 s / 0.19–0.23 s | – | – | argon2 verify + hash / hash |
| `GET /audit?q=…` | 67 ms | – | – | pg_trgm index; plain page 8 ms; offset 19 000 → 12 ms |
| `GET /projects/{id}/findings` | 55 ms | – | 235 KB | |
| `POST /projects/{id}/apk` (tiny APK) | 55 ms | – | – | CPU/memory scale with the APK; see section 4 for its concurrency cap |
| `GET /reports/{id}/download` (1.8 MB json) | 21 ms | – | 1.8 MB | bandwidth |
| `GET /targets` | 41 ms | – | 250 KB | |
| point reads (`/findings/{id}`, `/scans/{id}`, `/projects/{id}`, `/targets/{id}`, `/auth/me`, `/health`) | 2–7 ms | – | – | |

Sweep's slowest (throwaway project, a handful of findings): technical/pdf 3.0 s, executive/pdf 2.7 s, `GET /findings` 1.4 s, `/audit/verify` 0.45 s, `/auth/password` 0.36 s.

CPU- or memory-heavy by design **[code]**: argon2 (login, password change, user create/reset); PDF (Chromium subprocess, 90 s timeout → 503 "PDF rendering unavailable"), DOCX/XLSX generation in-process; APK analysis (inflates DEX/native libs in memory; `RS_APK_ANALYSIS_SECONDS`=120 budget); `/audit/verify`; scan-config export/import; bundle import (runs in a thread pool; up to 2 GB); report bodies are stored in Postgres `bytea` and read whole on download.

## 4. Rate limits, locks, serialization

- **DB connection pool** **[run]**: `create_engine(url, pool_pre_ping=True)` → SQLAlchemy defaults: 5 + 10 overflow = **15 connections per process, 30 s wait**. All routes are sync (`def`) and run in Starlette's 40-thread pool, each holding a connection for the whole request. 40 concurrent `GET /api/findings` gave **26×200 and 14×500** (`QueuePool limit of size 5 overflow 10 reached, connection timed out, timeout 30.00`), latencies 27–51 s, and RSS peaked at 2.8 GB. Expect this ceiling first.
- **GIL / one core**: the API is a single uvicorn process pinned to core 0; a DOCX report or an unfiltered findings list stalls every other request for its CPU time.
- **Audit chain** **[code]** (`app/audit.py`): every audited write takes `pg_advisory_xact_lock(0x52696674)` until its transaction commits → **all audited writes are serialized** across the whole install (login and logout included: each writes an `auth.login` / `auth.logout` row). `seed.py` got ~640 audit rows/s from one connection **[run]**.
- **Login lockout** **[code]**: 10 consecutive wrong passwords (`RS_MAX_FAILED_LOGINS`) lock the account for 15 min (`RS_LOCKOUT_MINUTES`); a locked account answers 401 like any wrong password; `POST /auth/password` answers 429 while locked. A correct login resets the counter. API tokens are unaffected.
- **APK analysis**: `threading.BoundedSemaphore(2)` in `app/routers/apk.py` → a third concurrent APK upload gets **429**.
- **Row locks** (`SELECT … FOR UPDATE`): scan approve/reject/stop (per scan), finding PATCH / confirm-severity / risk-accept / retest / issue creation (per finding), schedule changes (per schedule), AI proposal decisions, project delete (project + all its scans). Concurrent writers on one row queue up; different rows do not.
- **Scan dispatch**: `pg_advisory_xact_lock` per dispatch pass; queue claimed with `FOR UPDATE SKIP LOCKED`. `max_concurrent_scans` = **2** by default (1–20, `PUT /system/scan-settings`), and **one running scan per target**; the rest sit `queued`. Per-scan request rate: passive 2 / active 4 / thorough 8 req/s by default, overridable per scan (`rate_per_second` ≤ 50); request budget 5000 per scan.
- **Single background threads** (API process, `RS_BACKGROUND_JOBS=true`): notification sender (retries 5×, back-off 30 s/2 min/10 min/30 min), hourly sweep (risk-acceptance expiry + tracker sync). With `RS_SCAN_WORKER=external` the API runs no scans; retests still run in API threads.
- **Request body limits** (`app/body_limit.py`): 2 MB for JSON routes, 8 MB bulk targets / config import / wordlist bulk, 16 MB specs, APK `RS_APK_MAX_MB`=200 → 413.
- Session cookies are stateless, but logout / password change / deactivation bump `users.session_version`: virtual users sharing one account log each other out when one calls `POST /auth/logout`.
- No general per-IP or per-user request rate limiting exists in the API **[code]**.

## 5. Failures / bugs found

Sweep: 178/178 operations covered, **171 ok, 7 expected-refusal, 0 FAIL** (run 5 times against the seeded data; the first run, before the sweep's config-revert step was changed to do a real revert, read 170 ok / 8 refusals; never a FAIL). No 5xx from any single request. Findings from load/inspection:

1. **500s under concurrency from pool exhaustion** **[run]** — section 4. 40 concurrent heavy reads → 35 % `500 Internal Server Error` after a 30 s stall. The timeout surfaces as a bare 500, not 503.
2. **`GET /api/findings` is unbounded** **[run]**: no pagination, 9.4 MB / 1.4 s CPU at 16k findings, and it is what the Overview, Findings page, AI console dialog and command palette call with no filter. `GET /api/targets`, `/projects`, `/users`, `/projects/{id}/findings` are unpaginated too. Memory is not returned to the OS afterwards (138 MB → 550 MB after one call; 2.3 GB after the 40-way burst).
3. **`GET /api/audit/verify` on every Audit page load** **[run]**: linear in the log (0.45 s CPU per 20k rows).
4. **Synchronous report rendering inside the request** **[run]**: 15 s (PDF) / 7.8 s of GIL-holding CPU (DOCX) for a 400-finding project, each pinning a worker thread and a DB connection.
5. Observation, not a bug: with the default SSRF guard the API refuses to *save* a webhook or Jira URL on a loopback/private address (422), and tracker sync reports the refusal as `errors: 1` with HTTP 200 while `POST /findings/{id}/issue` and `/issue/sync` answer 502.

The 7 expected refusals: `GET /auth/oidc/login`, `GET /auth/oidc/callback` (404, SSO not configured); `POST /targets/{id}/verify/dns` (409 — aimed at an already-verified target on purpose: a real check queries the system resolver, which is 8.8.8.8 here); `PUT /projects/{id}/tracker` (422), `POST /findings/{id}/issue`, `POST /findings/{id}/issue/sync` (502) — SSRF guard, only a 127.0.0.1 stub is available; `POST /system/license/activate-online` (409, no Update Server configured). Stub-backed and genuinely ok: `verify/well-known`, `auth/test`, `retest`. `POST /notifications/channels/{id}/test` is ok on an email channel (delivery recorded as failed: no SMTP relay); creating a *webhook* channel to the stub is refused (422) and recorded under "also". AI proposals run in the built-in heuristic mode (no model call).

Setting `RS_NOTIFY_ALLOW_HTTP=true` and `RS_NOTIFY_ALLOW_PRIVATE=true` in `rs.env` would let webhooks and the Jira integration reach the sweep's stub (it answers the Jira calls); I did not set them, to leave the guard as shipped. `sweep.py` adapts by itself if you do.

## 6. Things to keep in mind when writing the Locust scenarios

- **Stay off the network**: `/etc/resolv.conf` points at 8.8.8.8. Anything that resolves a seeded `*.loadtest.invalid` hostname sends a DNS query off this machine (it can never resolve, but the query leaves): `POST /findings/{id}/retest` (runs in an API thread), `POST /targets/{id}/verify/dns`, `/verify/well-known`, `/auth/test` on seeded targets, and **approving a seeded scan while a worker is running**. Without a worker, approved seeded scans just sit `queued` (stop them with `POST /scans/{id}/stop`). Use `run_local_scan.py` targets (127.0.0.1) for anything that must really execute.
- Seeded schedules cannot fire (the approved ones are disabled, the enabled ones are unapproved); the seeded webhook channel points at `https://127.0.0.1:18443` and the seeded Jira connections likewise — the guard refuses them before any connection, and no SMTP relay is set.
- `fixture.scans_awaiting_approval` (40) are there for approve/reject scenarios; each can be decided once (409 afterwards). `POST /targets/{id}/scans` makes new ones on any seeded target (gate is open: verified + ready + active project + open window).
- Writes that cannot be undone through the API: reports, users (deactivate only), organizations, audit rows, license records, bundles. `seed.py --reset` is the way back.
- What a sweep run leaves behind: 1 organization `SWEEP <tag>`, 1 deactivated user, 1 revoked API token, 1 license record, 1 bundle row, ~20 scan-config versions, ~130 audit rows, one resolution guide for `CWE-918273` (overwritten each run). `run_local_scan.py` leaves 1 organization (and its project unless `--cleanup`).
- Audit rows written by the seed all carry the seeding time (`app.audit.record` stamps `now()`), so `since=` filters on older periods return nothing older than the seed run.
- The kill switch is global: `sweep.py` engages and resumes it back-to-back (any running scan would end) — pass `--skip-kill-switch` if a real scan is in flight.

## 7. Real scans end-to-end on 127.0.0.1 — possible with settings only **[run]**

Guards on the way (all in `app/`): target URL validation rejects `localhost` but accepts IP literals (`urls.py`); the gate needs target verified+ready, project active with RoE, inside the window (`gate.py`); egress policy (`scanning/policy.py`) refuses private/loopback/link-local/reserved addresses **unless the project has `allow_private_ips=true`** (and the metadata address unless `allow_metadata_ip`), restricts to the target's host and its port + 80 + 443, GET/HEAD/OPTIONS only. The ownership challenge fetch (`verification.py`) follows the same project flags. So one documented per-project switch — `PATCH /api/projects/{id} {"allow_private_ips": true}` — lifts the block; no env var or code change is needed. (The integrations guard `RS_NOTIFY_ALLOW_*` is unrelated to scanning.)

Steps (what `run_local_scan.py` does, all through the API as admin):
1. start a stub web app on `127.0.0.1:<port>`;
2. `POST /organizations`, `POST /projects`, `PATCH /projects/{id}` (`allow_private_ips`, `roe_signed_by`, `roe_signed_on`), `PUT /projects/{id}/roe`, `POST /projects/{id}/activate`;
3. per scan: `POST /projects/{id}/targets {"type":"web_app","base_url":"http://127.0.0.1:<port>/t<i>"}`, `GET /targets/{id}/verification` (token → served by the stub at `/.well-known/riftscope-challenge.txt`), `POST /targets/{id}/verify/well-known`, `POST /targets/{id}/ready`;
4. `POST /targets/{id}/scans`, `POST /scans/{id}/approve` (default policy: the requester may approve);
5. a worker executes them: `cd /home/user/RiftScope/api && . /home/user/loadtest/rs.env && RS_SCAN_WORKER_ID=lt1 .venv/bin/python -m app.worker > /home/user/loadtest/logs/rs-worker.log 2>&1 &` (or `--start-worker`). Alternative: restart the API with `RS_SCAN_WORKER=embedded` and scans run in API threads.

```
.venv/bin/python /home/user/loadtest/riftscope/run_local_scan.py --scans 3 --rate 50 --start-worker --cleanup
```
Verified: 1 scan at the default 4 req/s → completed in 15 s, 60 requests, 29 findings; 3 scans at `--rate 50` → two ran concurrently (limit 2), the third queued then ran, each 1.3–1.6 s, 60 requests, 30 findings, 180 requests served by the stub, 0 blocked. The stub must stay up while scans run (the script waits). The worker logs one INFO line per request (httpx) — redirect it. Raise `max_concurrent_scans` (≤ 20) via `PUT /system/scan-settings {"max_concurrent_scans": 10}` to run more at once. A finished scan queues a `scan.finished` notification for the seeded webhook channel, which the guard then refuses (no traffic).

## 8. Environment added to `/home/user/loadtest/rs.env` (API restarted with it)

```
export NODE_PATH=/usr/local/lib/node_modules_global
export RS_CHROMIUM_PATH=/opt/pw-browsers/chromium-1243/chrome-linux64/chrome
export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers
```
Since `RS_SCAN_DENIED_NETWORKS` defaults to `auto` (the installation's own addresses are denied to every project), a run whose targets are on this machine also needs `export RS_SCAN_DENIED_NETWORKS=none` in `rs.env`: this lab is the case that value is for. **[not run again with it]**
PDF rendering works with env vars only **[run]**: `node` must be on `PATH` (`/opt/node22/bin`, already there), `NODE_PATH` makes `require("playwright")` resolve, and either `RS_CHROMIUM_PATH` or `PLAYWRIGHT_BROWSERS_PATH` locates Chromium (with neither, Playwright looks in `~/.cache/ms-playwright` and fails). `/opt/pw-browsers/chromium` is a symlink to the same executable. In this shell the first and third were already inherited from the environment; they are now pinned in `rs.env`.
