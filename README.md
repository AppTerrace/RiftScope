# RiftScope

A web platform for **authorized** penetration testing and security assessment.
RiftScope does a tester's passes over an application — look at it, try what
the look suggests, try again what the answers suggest — as rounds of scans,
and keeps a record of what was tested as well as what was found. A person
decides each step: every round is a plan somebody approves before anything is
sent, and what no scanner does (business logic, a flow of several steps) is
listed as theirs to test, not passed over.

> **Authorized use only.** Nothing is scanned until target ownership is verified
> and a signed Rules of Engagement is on file. Unauthorized scanning is illegal.

## Guides

- [Install and run RiftScope](docs/guide/install.md) — for whoever runs the
  server: a first installation, the system check, backups and upgrades.
- [Using RiftScope](docs/guide/using.md) — for testers and the people who read
  results: an assessment from its project to its report.
- [`deploy/README.md`](deploy/README.md) — every deployment setting, the
  air-gapped installation and Coolify.
- [`CHANGELOG.md`](CHANGELOG.md) and [`SECURITY.md`](SECURITY.md).

## Non-negotiable invariants

These hold in every phase of the build:

1. **Authorized targets only** — ownership is verified and a signed RoE is on
   file before any target can be acted on.
2. **AI proposes, human approves, engine acts** — the AI never sends traffic
   itself. Where a project's Rules of Engagement allow it and a person
   approves a round that asks for it, a model may *write* a request; the
   engine decides whether it is sent, sends it, and decides what the answer
   showed. A model never names a host, never approves, and nothing it says
   is a finding.
3. **Non-destructive by default** — data-modifying and brute-force tests require
   an explicit, separately-authorized opt-in.
4. **Scope enforced below the AI** — an egress proxy constrains the engine; it
   cannot reach anything the proxy does not allow.

## Stack

| Layer     | Technology                                        |
| --------- | ------------------------------------------------- |
| Frontend  | React + Vite + TypeScript + Tailwind v4 + Radix   |
| Backend   | Python FastAPI, SQLAlchemy 2, Alembic             |
| Database  | PostgreSQL 16                                     |
| Scan      | Baseline engine + Nuclei / ZAP adapters, egress proxy; static APK and IPA analysis |
| Packaging | Docker Compose                                    |

## Quick start (Docker)

```bash
cp .env.example .env
# Set RS_SECRET_KEY, RS_DATA_KEY, RS_DB_PASSWORD, RS_WORKER_DB_PASSWORD and
# RS_MOBSF_API_KEY, each a value of its own, e.g.  openssl rand -hex 32
docker compose up --build
```

There is one key per purpose: `RS_SECRET_KEY` signs every session and is
given to the API only, `RS_DATA_KEY` encrypts stored target credentials,
evidence (proof, screenshots, attachments, documents, reports) and backups and
is given to the API and the scanner, and the scanner connects to the database
with an account of its own (`RS_WORKER_DB_PASSWORD`) that cannot change user
accounts. The API refuses to start while a key is still the placeholder from
`.env.example` or equals another key (`docs/guide/install.md`, *Keys*).
Finding text stays searchable in the database and relies on an encrypted disk
(`docs/guide/install.md`, *Encryption at rest*).
`docker compose` does not start without `RS_DB_PASSWORD`: there is no
built-in database password. An install
whose database was created before this was required sets the password that
database has (`riftscope`, if none was ever set) and is told at every start to
change it — `deploy/README.md`, "Database password", says how.

`RS_ENV` is `production` unless `.env` says `development`, which is for a
developer's own machine.

- Web UI: http://localhost:8080
- API docs: http://localhost:8080/api/docs (after signing in)

`compose.yaml` starts five services: `db`, `api`, `web`, the scanner
(`worker`: it runs the scans and the deep analysis of uploaded APKs, so
restarting the api ends neither) and `mobsf` (MobSF, on an internal network
that only the api and the worker reach). The first start pulls the MobSF
image, which is large; it is a named release (`RS_MOBSF_IMAGE` to use
another), not `latest`.

Create the first administrator (`RS_ADMIN_EMAIL`) once the stack is up. The
password is generated, shown once on your terminal and written nowhere, the
log included:

```bash
docker compose exec api python -m app.seed first-admin
```

With a usable `RS_ADMIN_PASSWORD` in `.env` the account is created at the
first boot instead: remove the setting afterwards. Either way the first
sign-in asks for a password of your own before anything else, as does every
account an administrator gives a password to.

## Local development

**Backend** (needs a running Postgres; `uv` installs dependencies):

```bash
cd api
uv sync
export RS_SECRET_KEY=dev RS_DATABASE_URL=postgresql+psycopg://riftscope:riftscope@localhost:5432/riftscope
uv run alembic upgrade head
uv run python -m app.seed first-admin   # shows the administrator's password once
uv run uvicorn app.main:app --reload
```

**Frontend** (proxies `/api` to `http://localhost:8000`):

```bash
cd web
pnpm install
pnpm dev
```

Visit http://localhost:5173. The **Design system** page (`/gallery`) renders every
base component and token.

## Checks

The [runtime support calendar](docs/support-calendar.md) lists the image
support deadlines and the procedure for reviewing expiring exceptions.
The [three-year maintenance plan](docs/maintenance-plan.md) covers the
upgrade sequence, review responsibilities and evidence to keep.

Use a dedicated, disposable PostgreSQL database for tests. The test suite
drops and recreates it. Keep the development URL in the server shell. In a
separate shell set `RS_DATABASE_URL` to a database ending in `_test` and
clear `RS_MIGRATION_DATABASE_URL` so Alembic uses the same database.
The local gate reserves `riftscope_gate_m`, `riftscope_gate_q` and numbered
`riftscope_gate_N` databases for the migration check and test shards.

```bash
# API, from the repository root, using the local development PostgreSQL role
export RS_DATABASE_URL=postgresql+psycopg://riftscope:riftscope@localhost:5432/riftscope_test
export RS_MIGRATION_DATABASE_URL=
(cd api && uv run ruff check . && uv run mypy app && uv run pytest)

# Web
(cd web && pnpm lint && pnpm exec tsc -b && pnpm test && pnpm build)
```

CI (`.github/workflows/ci.yml`) runs all of the above plus a Docker Compose smoke
test on every push and pull request.

## Design language

RiftScope looks like an instrument, not a landing page.

- **Tokens first** (`web/src/styles/tokens.css`): warm paper / near-black ink neutrals,
  one phosphor-lime signal accent used only for the primary action, focus and active
  markers, and hue reserved for finding severity. Every text pair is AA in both themes;
  control borders clear 3:1.
- **Type**: Geist Sans for prose, Geist Mono for labels and machine values (hosts, IDs,
  timestamps); tabular figures everywhere data is shown.
- **Structure over decoration**: 1px hairlines, tight radii, dense tables, mono section
  labels, registration-mark framing on a few key surfaces. No gradients, glass or shadows
  on resting surfaces.
- **Keyboard-first**: `Ctrl/⌘ K` opens a command menu that also searches projects,
  targets and findings (by title, host, CWE or CVE); `g` + letter jumps between
  sections, `?` shows the shortcut sheet, `/` focuses the search on any list.
- **Lists you can link to**: search, sort and filters on Projects, Targets, Findings
  and Scans live in the URL, as does an opened finding, so a filtered view or a
  single finding can be bookmarked or shared. The Overview's *Needs attention* queue
  links straight into those filtered views.
- **Every state designed**: skeletons for loading, explicit empty and error states,
  confirmations for destructive actions, toasts for outcomes.

The `/gallery` page renders every token and component.

## Authentication & authorization

- **Email/password** (Argon2 hashing, account lockout) and **OIDC SSO**
  (authorization-code flow with PKCE). SSO is enabled when `RS_OIDC_ISSUER`,
  `RS_OIDC_CLIENT_ID`, and `RS_OIDC_CLIENT_SECRET` are set.
- **RBAC** with five roles — Admin, Lead, Tester, Developer, ClientViewer. The
  permission matrix lives in `api/app/rbac.py` and is enforced server-side; the
  frontend mirrors it (read-only) to hide what a user cannot do.
- A person changes their own password from the account menu; an API token
  cannot (the route answers with a session), and wrong guesses of the current
  password count towards the same lock as wrong sign-ins. Sign-ins, sign-outs
  and lockouts are in the audit log.
- Sessions are signed, HTTP-only cookies, each with a record on the server
  (`user_sessions`) and a per-user version: password changes, role or
  organization changes and deactivation end all of an account's sessions;
  signing out ends that browser's. A session ends after an hour without use
  and eight hours at most, and is listed and ended under **Account menu →
  Sessions** (`docs/guide/install.md`, *Sessions*).
  They are marked `Secure` when `RS_PUBLIC_URL` is https (`RS_COOKIE_SECURE`
  overrules that either way). A custom header guards against CSRF. Failed logins are counted atomically,
  and a locked account answers exactly like a wrong password.
- A **Client viewer** belongs to exactly one organization and sees only that
  organization's projects, findings, reports and documents. Scoping fails
  closed: a client viewer with no organization sees nothing, and SSO
  auto-provisioning never creates one. Staff roles see every organization.
- User creation, role and organization changes, activation, deactivation and
  password changes are written to the audit log. The recorded client address
  comes from the reverse proxy's `X-Real-IP`.
- Generating a report needs `reports:generate` (Admin, Lead, Tester). A
  generated report is a draft; releasing it needs `reports:release` (the same
  roles) and a signed-in person. A client viewer, and anybody pinned to a
  client's organization who cannot generate, sees released reports only.
- **API tokens** (`Authorization: Bearer rs_…`) act as their owner but can
  never approve or grant — see below.

## Licensing

RiftScope is sold by **edition** and **term**, metered by **tester seats** (users
who can run scans: Admin, Lead, Tester) with a pool of **active targets**
(targets in projects that are not closed) and a ceiling on **concurrent scans**.
The full model, the feature matrix and the license format are in
[`docs/licensing.md`](docs/licensing.md).

| | Community | Standard | Professional | Enterprise |
|---|---|---|---|---|
| License | none | signed | signed | signed |
| Seats / active targets / concurrent scans | 2 / 5 / 1 | 5 / 50 / 2 | 10 / 250 / 4 | as licensed |
| Adds | built-in checks, triage, retests, watermarked reports | authenticated scanning, Nuclei, ZAP, schedules, API tokens, notifications, definition updates, unwatermarked reports | Focus scans, issue-tracker sync, model-backed AI, SSO provisioning, client viewers, unlimited organizations | the Mobile module (an add-on below), every limit by contract |

Terms are `subscription`, `perpetual` (use never ends; updates run until the
maintenance date), `trial` (watermarked) and `engagement` (30 or 90 days, for one
assessment). Without a license in force — none installed, expired past its
14-day grace, or one that does not verify — the install runs as Community. The
authorization gate, the kill switch and every other safety control, and signing
in, are never gated; limits stop additions, never what exists.

Licenses are issued by hand on the Update Server and checked offline. Each comes
as a `.riftlicense` file or as a **license key** to paste (`RSK1-…`), the same
signed document as text. A license can require **activation**: within 30 days the
installation's request (`RSR1-…`, under **System → Licensing & Offline**) goes to
the vendor, whose activation key binds the license to that installation; no
network is needed on either side. An install that can reach the vendor's Update
Server (`RS_UPDATE_SERVER_URL`) can do the same with **Activate online**
(`docs/licensing.md` §8), and fetch the vendor's definitions (the CVE database,
Nuclei templates, header rules, probe lists and APK rules) with **Check for
updates** in place of importing a bundle file (`deploy/README.md` §6). Both
happen only when an administrator presses the button, unless an administrator
has switched **automatic updates** on: then RiftScope also checks for
definitions by itself, every 6 hours by default. That mode is off until
someone chooses it, and an air-gapped install never contacts the vendor.

Which vendor key signs them is settled by the build, not the configuration: a
key under `api/vendor-keys/` travels into the image and cannot be replaced by an
environment variable. A build from source takes it from `RS_VENDOR_PUBLIC_KEY`,
and with no key runs as Community. The development key in the repository is
trusted only when `RS_TRUST_DEV_VENDOR_KEY=true` in a development environment
(`deploy/README.md`, *Which key is trusted*).

`api/app/entitlements.py` holds the matrix. A route that starts gated work
declares the feature it needs, and `tests/test_entitlements.py` fails when a
route that changes state has no license decision. Work that starts later (an
approved scan, a schedule) is checked again when it starts.

## Build phases

- **Phase 0 — Foundation** *(current)*: scaffold, Docker Compose, CI, token-based
  design system + component gallery, app shell, SSO + password auth, RBAC,
  seeded admin.
- **Phase 1 — Project & authorization core** *(done)*: Organization,
  Project (RoE document, authorization window, criticality), Target and an
  append-only, hash-chained AuditLog. A project holds many targets (IPs,
  IP:port, hostnames or URLs, pasted in bulk), each with its own page of
  scans, findings and audit activity. Per-target ownership verification by DNS
  TXT, /.well-known token, or a four-eyes signed letter; one letter can cover
  several targets and is approved once for all of them. A target cannot reach
  `ready` until verified (enforced by a DB CHECK constraint), and a hard gate
  (`api/app/gate.py`) refuses any downstream action on a target that is not
  verified, ready, inside an active project with a signed RoE, and within
  its authorization window.
- **Phase 2 — Deterministic scan engine** *(done)*: a no-AI, non-destructive
  ScanRunner (`run(target, test_classes, intensity)`) wrapping built-in
  baseline checks plus Nuclei/ZAP adapters. ALL traffic passes through an
  egress boundary (`api/app/scanning/policy.py`) that enforces the scope
  allowlist and authorization window and denies RFC 1918 / loopback / metadata
  (169.254.169.254) by default unless the RoE authorizes them; a forward proxy
  applies the same policy to external engines and pins to the vetted IP.
  Findings normalize into one model (fingerprint = hash of
  target+endpoint+param+CWE, CVSS 3.1, severity/confidence/OWASP/CWE, redacted
  evidence), dedupe by fingerprint, and are rate-limited per target. The engine
  runs only on gate-cleared targets. Baseline checks (`scanning/checks.py`), all
  read-only (GET/OPTIONS) and flag-only:
  - **Security headers** — missing, *and present but ineffective*: an HSTS
    max-age that is zero or short, a CSP that still allows inline or any-origin
    script, a mistyped `nosniff`, an `X-Frame-Options` value browsers ignore.
  - **Cookie flags** — each `Set-Cookie` judged on its own, so one well-flagged
    cookie cannot hide a bare session cookie; values never enter the evidence.
  - **CORS** — probes as a foreign origin: a reflected or `null` origin (High
    with credentials) is told apart from a plain wildcard (Low).
  - **Transport** — cleartext HTTP, or HTTPS that does not redirect HTTP.
  - **HTTP methods** — TRACE/PUT/DELETE advertised by one OPTIONS request.
  - **Version disclosure / known-vulnerable banners**, **verbose errors**,
    **directory listing**, **sensitive files** (with a catch-all guard so an
    API that answers 200 for every path is not reported), **open redirect**
    (the `Location` host must be the off-site marker) and **input reflection**
    (HTML responses only; a human confirms).

  A run that got no answer from the target, or had every request refused by the
  egress policy, ends **failed** with the reason — never "completed, 0
  findings". A check that crashes is reported as incomplete in the scan's
  coverage and the rest of the run is kept. **Stop** ends one running scan at
  its next request (the kill switch still halts all of them); scans left
  running by a restart are closed out on startup.
- **Scan configuration** *(done)*: a page (**System → Scan configuration**,
  `api/app/routers/system.py`) that controls what every scan does without a
  code change — anyone who runs scans can read it, only an Admin can change it,
  and every change is audited and applies to the next planned scan. It is laid
  out in tabs (Engine, Presets, Nuclei templates, Header rules, Probe lists,
  APK rules, History); the open tab is in the URL (`?tab=…`). It covers:
  - **Engine settings** (`scanning/settings.py`): requests per second for each
    intensity, the request timeout, a **request budget** (a hard cap on what
    one scan sends: the built-in checks, and Nuclei and ZAP through the scope
    proxy), a **scan time limit** (four hours unless changed; at the limit
    the scan keeps what it found and is partial), the **User-Agent** (so a
    target's owner can recognise or
    allow-list assessment traffic), the most Nuclei may send a second (it
    keeps to a scan's own rate when that is lower) and its
    **time limit** (rate × limit is the most requests a Nuclei run can send; a
    run stopped at the limit keeps what it found, is reported as partial, and
    says how long a full run would need), built-in
    checks **switched off** for every scan, and the **approval policy** — anyone
    may approve, or a second person must (for destructive plans, or always).
    The values are frozen into each plan, so the reviewer approves exactly what
    runs. A single scan can still pick its own checks and rate in the Run-scan
    dialog (**Checks and rate**).
  - the external engine's templates (upload a Nuclei library);
  - the directory / file / parameter / error-signature **probe lists**
    (`scanning/wordlists.py`): add entries one at a time or many at once, and
    click a built-in entry to switch it off or back on. Values are validated
    (origin-relative paths, plain parameter names);
  - the **security-header rules** (`scanning/header_rules.py`): the "missing
    security header" checks are data, not code, so an operator can tune a
    rule's title, severity, CWE, OWASP category, CVSS vector or description,
    turn one off, add a new header rule, or reset an edited built-in. Changing
    a rule's CWE keeps the same finding (and its triage history).
  - **Export / Import**: the whole configuration as one JSON document, to move
    it between installs or keep it in version control. An import is validated
    in full first; if anything in it is invalid, nothing changes.
- **Engine behaviour worth knowing** (`scanning/runner.py`, `transport.py`,
  `checks.py`):
  - every request connects to the **exact address the egress policy vetted**
    (no second DNS lookup, so a rebinding name cannot swap in an internal
    address), and response bodies are read up to a fixed cap;
  - the header-reading checks share one fetch of each page, and host-wide
    probes (directories, sensitive files, error page, transport) run once per
    scan, not once per Focus endpoint — the plan's request estimate is an
    upper bound;
  - a run cut short by the **kill switch**, a **Stop** of that one scan, the
    request budget or a failing check **keeps what it found** and says why it
    is partial; each check's coverage records whether it ran to the end;
  - a re-scan never overwrites a **human-confirmed severity**, and a finding
    closed as fixed that shows up again is **reopened** (a regression);
  - a finding counts as "no longer observed" only when the latest scan could
    have seen it — a Quick, Passive, Focus or partial run does not make the
    findings it did not look for disappear from reports. A target's
    **Latest scan** lists what that run reported, as many findings as its
    own count; what it did not look for is under **All history**, marked
    *not re-checked* (and *earlier scan* what it looked for and no longer
    saw). Where the newest scan is a round of a pentest, the latest run is
    the pentest: **Latest pentest** lists what any of its rounds reported,
    unless a later round looked again and no longer saw it, and the scan
    list shows the pentest as one line that opens to its rounds;
  - a **retest** uses the same probe lists and header rules as a scan, and is
    inconclusive (not "fixed") when the target did not answer;
  - a **Nuclei finding** can be retested too (`api/app/scanning/nuclei_retest.py`):
    its one template is run again — from the library as it is now, through
    the same screen and the scope proxy, at the addresses the finding's scan
    gave Nuclei — and the request it made and what the target answered are
    kept on the finding, with credentials masked. It is inconclusive when the
    template has left the library or needs the destructive authorization
    (a retest never carries it), and when the target answered 429 or 5xx;
  - **Verify** (`POST /findings/{id}/verify`, the button on an open finding)
    is the same look before anyone has decided: it records whether the
    finding was seen again and what was answered, and leaves the finding
    open — confirming it, or marking it a false positive, stays a person's
    decision;
- **Rendering crawl** *(done)*: a crawl can open each page in Chromium too
  (`api/app/scanning/render.py`, `render_page.cjs`), so a single-page
  application's links and the calls its scripts make to its own API are found
  — with their parameter names, which the checks then probe. Chromium has no
  way out of its own: every request a page makes is intercepted, asked of the
  scan's client (same origin, GET/HEAD/OPTIONS, excluded paths, the rate, the
  request budget), and only then made through the scope proxy and logged. A
  redirect is asked about hop by hop. Scripts from other hosts are not
  fetched. On each page the browser opens up to eight things the page keeps
  folded shut (a menu, a tab, a section: what carries `aria-haspopup`,
  `aria-expanded="false"`, `role="tab"`, a `<summary>`, a toggle) for the
  links and forms inside — never a link, never anything in a form, never a
  button named for what pressing it does — and the views kept in the fragment
  (`#/search`), those the page links and those its scripts name. The
  target's scripts run in a browser inside the scanner — see
  `deploy/README.md`, "Rendering crawl", for its sandbox.
- **Reach** *(done; `docs/plan-2026-11-26-flexible-attacker.md`, Phase 1)*:
  - **One list of places** (`api/app/scanning/places.py`): every spot a value
    can be put in — a query parameter, a form field, a JSON field, a path
    segment, a request header, a cookie — is a `Place`, however it was found,
    and `Place.send` puts a value there through the scan's client. A run's
    list is stored by its shape, no values (`scans.places`,
    `GET /scans/{id}/places`).
  - **The read-only probes beyond the query** (`place_probes.py`): the
    reflection marker, the database-error reading, the template
    multiplication and the traversal paths also go to path segments that hold
    an id or a file name, to `Referer`, `X-Forwarded-For` and `User-Agent`,
    and to cookies that are not the session; GET only, 40 places a run. With
    both keys the SQL and command classes attack 16 of them, and the fields
    of a body a page's script was seen to send.
  - **Only reads**: a person can mark a function sent by POST as one that
    only reads (Function Catalog; `PATCH /functions/{id}` `reads_only`, a
    person and not a token, audited). The scan's client then admits a POST
    to that function's address, and to no other, without the destructive
    authorization, and the read-only probes ask about the text fields of its
    body.
  - **Discovery** (`script_routes.py`, `crawl.py`): a crawl reads its pages'
    script files for the addresses of the application's own API and the views
    of its router, and asks for each address once by GET; pages kept at one
    path are told apart by the parameter that routes them; crawled pages
    with parameters go to Nuclei; the GET calls the browser saw are asked
    about by the object-access check in the same run. An address that
    answers as an API is kept with those calls, and a list is followed to
    one of its objects (`/api/orders` to `/api/orders/17`); a path the
    script names that is one of its router's views is the browser's to open.
- **AI input testing** *(done)*: does the server keep the rules its pages
  state? Three steps, each a person's decision:
  1. **The input inventory.** A crawl records every control its pages ask a
     visitor to fill in (`api/app/scanning/inputs.py`): from each page's HTML
     and, on a crawl that renders, from what the browser shows once the
     page's scripts have run — type, label, placeholder, the rules the page
     states (`required`, `pattern`, `minlength`/`maxlength`, `min`/`max`,
     `step`, the options offered), where its form sends it, and whether a
     visitor sees it at all. No value is kept (a hidden field's token least
     of all), and nothing is typed in. It is stored on the scan by itself
     (`scans.inputs`, `GET /api/scans/{id}/inputs`) — the scan's coverage,
     which every list of scans carries, holds its counts — and listed under
     the scan's **Inputs** with the tests that apply to each. An input its
     page's script sends is marked *script* — tested where the project
     authorizes state-changing tests and the scanner has a browser (see
     *Input boxes II* below); one sent to another site, *other site*, is
     not the engine's to send.
  2. **The design.** **Propose input tests** asks the input-test designer
     (`api/app/ai/agents/input_tests.py`), a propose-only agent: for each
     input the engine can send it says what the field holds ("an amount of
     money", "a postal code"), how much a broken rule there would matter,
     and which tests of a fixed catalog to send — an empty required field,
     one character past `maxlength`/`minlength`, a value the pattern
     refuses, the wrong type, past `min`/`max`, a negative amount, a choice
     the page does not offer, quotes and angle brackets, an oversized value
     (`api/app/scanning/input_tests.py`, `TESTS`). The page's words reach the
     model only fenced as data, each input under a short id. What a model
     answers is read leniently and checked strictly: a test outside the
     catalog or that does not apply to the field is dropped. Three kinds of
     value may be the model's own, and no others — a valid sample for a
     field with a pattern, a value that breaks a pattern, a choice not
     offered — each at most 64 characters of letters, digits and plain
     separators (no quote, bracket or semicolon: nothing that is markup,
     script or a query), kept only when the engine's own check finds it
     keeps, or breaks, exactly that rule, and shown to whoever approves.
     Without a model the built-in proposer gives every input every test its
     rules call for, amounts and choices first; it reads field names in
     English and Indonesian.
  3. **The scan.** Approving the proposal plans a scan of input tests only,
     which waits for approval like any other; the scan's detail shows the
     approver the fields, the tests, the plan's own values and what the plan
     says of itself. The engine sends each form as a browser would — the
     page's cookies (beside the session's, on a scan that signs in),
     `Origin` and `Referer`, the page's encoding, the button it is sent
     with, the boxes the page ticks and the options it shows as chosen,
     nothing typed into a field the page keeps from its visitor — once with
     valid values (made from the page's rules, a pattern's included), then
     once per test with one field broken and every other as the page first
     had it, reading the form's page again where it carries a token, and
     following where a submission redirects on the target's own site. An
     answer is refused when it is a 4xx, leads
     somewhere else, shows the form again where the valid one moved on,
     marks a field invalid, says so in JSON, or has words of refusal the
     valid answer does not (English, Indonesian, and the commonest of four
     more languages); only when nothing sets it apart is it *accepted*. A
     form whose valid submission is itself refused (a CAPTCHA, a rule the
     engine could not meet) proves nothing: its tests are not sent. It files
     *Server accepts values the page refuses* (CWE-602; Medium for a business
     rule — an amount, a choice — Low for a format on a POST form, Info on a
     GET one; Medium confidence where the valid submission was seen to be
     processed), and — titled and rated as the reflection check files the
     same things, so that either way it is one finding — a database's syntax
     error (CWE-89), a stack trace (CWE-209), a server error (CWE-20) and a
     value written back where it would be read as markup or script (CWE-79),
     also on the page a submission leads to. Every test and its answer is
     listed under the scan's **Input tests**; one that breaks no rule of the
     page (quotes and brackets, an oversized value) and changed nothing reads
     *no effect*, not *accepted*. A GET form is read like any
     page with a query. A POST form is a state-changing request: it is
     planned only where the project authorizes destructive testing (both
     keys), and each submission does what the form does, once valid and once
     per test — the plan says so; without the authorization the form is kept
     with the plan, and tested once the plan is made again with it.
     **What a form keeps is left as it was.** A form whose page shows values
     of its own (a profile, settings, a record being edited) is sent back as
     its page shows it — what the page leaves empty stays empty — so that
     the valid submission changes nothing. When its tests are done its page
     is read again: if it shows something other than it first did, what it
     first had is sent once more and the page read again to see it there —
     also for a form that showed no values and turned out to keep what it
     was sent. The scan says which forms it put back (or, refused or
     stopped in between, what it could not). No password is sent with a
     form that shows what is kept, nor by a scan that signs in — nor a value
     in a field named for another secret (an API key, a token): it would
     replace one in use with one nobody knows. A scan that signs in does not
     test the field that holds the name it signs in with. A form that makes
     something new (a sign-up, a message) makes one each time it is sent,
     and that stays on the target. A form named for what it does (delete,
     cancel), a login, a file upload and a form of nothing but passwords are
     left alone — not proposed, and the inventory says why — as is a form
     whose page could not be read whole; a run sends at most 20 forms and
     160 tests, eight a field: up to eight requests a form, four a test.
  What the target's pages say is the target's text, and is read as such: a
  length or a bound is honoured only within fixed sizes, and a `pattern` is
  matched only once it is known to be quick to match
  (`api/app/scanning/pattern_safety.py`) — a page cannot stall a scan, or
  the request that stores a proposal, with an attribute. A finding counts as
  "no longer observed" only for a later run that judged the very tests it
  rests on. The AI never sends anything: a person approves the design and
  the scan, and the scope proxy, the rate, the request budget and the kill
  switch bind every request.
- **Input tests beyond the rules a page states** *(done)*: a person testing
  an input box does not stop at the rules its page writes down. Four things
  more, all through the same designer, plan and approval
  (`api/app/scanning/input_tests.py`); a form sent by GET in any scan, one
  sent by POST only with both keys of the destructive authorization.
  - **By what a field holds.** Where a page states no rule, the field's type
    and the words of its name and label (English and Indonesian) say what it
    holds — a quantity (an amount of money, a count, an age) or a date typed
    as text — and that says what a server ought to refuse: zero, twenty
    digits, more decimals than an amount has, an exponent, a day the calendar
    does not have. The classes are fixed and read by the engine
    (`input_tests.holds`); the words a model finds for a field decide
    nothing. A value that is taken is filed as *Field takes values outside
    what it holds* (CWE-1284, Low, low confidence): no rule of the page was
    broken, so it is a lead for a person, and says so. Free text is also
    sent Unicode, a NUL byte, the field twice and the field as a list
    (`name[]`): how an application reads what it is sent — only a failure or
    an echo counts.
  - **A field the page keeps from its visitor.** A hidden field, a
    read-only one, one the page disables: sent with another value of the
    kind the page wrote there (a number one lower, a yes for a no, a word
    with a suffix). The form's page is read once more: the changed value
    there means the application kept it — *Server takes a changed value for
    a field its page fixes* (CWE-472, Medium); taken and not seen again, a
    lead (Low). Left as they are: a token of the form's own (by its name, or
    by holding what a generator made), a field that says whose or which
    something is (a question for a second account), an empty one. The
    inventory records what *kind* of value such a field holds (`value_shape`:
    a number, a word, generated, empty) — never the value — so that a token
    is not proposed in the first place. What a test changed is held to the
    page's first value in every submission after it, and put back at the
    end, a disabled field included.
  - **A value a form keeps, found again.** The marked value of the *quotes
    and brackets* test is looked for where a kept value is shown: on the
    form's own page while it is there (a form that keeps one value has it
    only until the next test), and — once every form is done — on up to 30
    pages the crawl found, each read once. Written back with the characters
    that end its context, it is *Stored value is written back unescaped*
    (CWE-79). What is planted is a marker and four characters, never a
    script.
  - **A form sent as another site would send it.** In a scan that signs in
    with a cookie, a form sent by POST is sent up to three times more:
    without its anti-forgery token, with another site as `Origin` and
    `Referer`, and both — the request another site can really make. Only
    that one being taken is the weakness (*Form is taken when another site
    sends it*, CWE-352; Low where the session cookie is seen to be
    `SameSite=Lax` or `Strict`). A token is known by its name, by what it
    holds, or by holding something else when the page is read again. Filed
    where the page check files a form without a token, so the two are one
    finding — the one that was shown.

  Each of the four findings has fix advice in English and Bahasa Indonesia,
  and a place in the coverage matrix.
- **Reflected XSS, confirmed** *(done)*: where a scan renders pages, its
  browser is asked whether a script placed in a reflecting parameter runs
  (`api/app/scanning/xss_confirm.py`): a few values, each made for a context,
  and the first that sets its one variable turns "may be exploitable" into
  "confirmed in a browser". The script runs in the scanner's browser only; a
  reflection it could not run (a content security policy, a context that
  needs a click) stays as filed and says what was tried.
- **Injection probes** *(done)*: the parameters a page is *known* to take —
  its address's, its forms' and links', those a crawl saw requested — are each
  sent a multiplication in template syntax (server-side template injection), a
  line break (response header injection), and, where the parameter names a
  file, a climbing path to `/etc/passwd` and `win.ini` (path traversal). GET
  only; one line of the file is kept as evidence
  (`api/app/scanning/active_probes.py`). On a Focus scan the query parameters
  a specification gives an approved function are asked about at that
  function, by these probes and by the reflection and redirect checks.
- **Out-of-band check** *(done)*: parameters that name an address, and two
  request headers, are handed an address of RiftScope's **callback listener**
  (`api/app/oast`, `python -m app.oast`); a request arriving there shows
  server-side request forgery that the response itself never would. Planned
  only while `RS_OAST_PUBLIC_URL` is set and the listener is running. With
  a delegated zone (`RS_OAST_DNS_ZONE`) the listener answers DNS too, and a
  lookup of a probe's name is a callback — filed as a lead unless the request
  came as well; a callback that arrives after the scan is filed by the
  housekeeping pass (`deploy/README.md`, "Callback listener"). The input tests
  hand the same listener's address to a form field that asks for a web
  address (a picture's link, a webhook), in the form's valid submission.
- **GraphQL fields** *(done)*: where a GraphQL endpoint gives its schema, the
  fields of its query type that take a string are each asked once as intended
  and once with a quote in the value; a database's syntax error or a stack
  trace in the answer is reported (`api/app/scanning/graphql_check.py`).
  Queries only, never a mutation, and by GET; an endpoint that takes only POST
  is asked by POST — and about batching — when the scan carries the
  destructive authorization, and is otherwise reported as not looked at.
  (The check itself still sends no mutation. The mutations a pentest round's
  plan lists by name are sent by `graphql_mutations.py`: see *A GraphQL API
  in a pentest*, below.)
  An endpoint that keeps its schema (introspection off) is read from its
  validation errors instead: asked for a list of common field and argument
  names in queries that cannot run, it says which exist — and that it does is
  a finding of its own. (The wording of graphql-js and what follows it, in
  both its spellings; checked against graphql-core 3.3.)
- **Logins in steps** *(done)*: a login — an HTML form's or a JSON API's —
  may ask for the password in a second step and for a one-time code (TOTP)
  with the password or after it;
  the scanner is enrolled like an authenticator app and its shared secret is
  stored encrypted beside the password. The tokens an application reads from
  a header (`XSRF-TOKEN`, `csrftoken`, a `csrf-token` meta tag) are repeated
  on the login (`api/app/scanning/auth.py`, `totp.py`).
- **SARIF** *(done)*: `GET /api/scans/{id}/findings.sarif` and
  `GET /api/targets/{id}/findings.sarif` give findings as SARIF 2.1.0
  (`?min_severity=high`, `?unresolved=false`), without evidence and with a
  link to each finding. A CI job reads them with an API token:

  ```bash
  curl -fsS -H "Authorization: Bearer $RIFTSCOPE_TOKEN" \
    "$RIFTSCOPE_URL/api/targets/$TARGET_ID/findings.sarif?min_severity=high" -o riftscope.sarif
  test "$(jq '.runs[0].results | length' riftscope.sarif)" -eq 0
  ```

  A token reads results; it does not start a scan. Running a schedule, like
  approving a plan, is held to a person.
- **Authenticated scanning** *(done)*: a target's owner can give the scanner
  credentials so it reaches the target's authenticated surface, not just what a
  logged-out visitor sees. Four shapes (`api/app/scanning/auth.py`): a static
  request **header** (e.g. `Authorization: Bearer …`), a session **cookie**, an
  **API key** (header or query parameter), or a replayed **login** — an HTML
  form, or the JSON API a JavaScript sign-in page calls — that captures the
  session (a cookie, or a bearer token in the response) and re-logs-in if the
  session is dropped mid-scan. The session is applied to the built-in checks, to retests, and to
  the external engines (Nuclei `-H`, ZAP replacer rules in its plan). Credentials are
  supplied only after ownership is verified; the login request goes through the
  same scope/window/address egress checks as every probe; logout links are
  skipped so a scan can't log itself out. Secrets are encrypted at rest
  (`api/app/crypto.py`, under the data key `RS_DATA_KEY`), never returned by
  the API, and scrubbed from saved evidence and request logs. A **Test login**
  button on the target page tries the credentials through the gate before a
  scan — the values on screen, saved or not (an unsaved edit is tried without
  being stored). A form login posts where the login page's own form posts (its
  `action`, on the same host), so the login URL may be the page that shows the
  form; a login that cannot work is reported with the server's answer and a
  next step. **Extra form fields** (a tenant, a fixed hidden field) are posted
  with the login; they are plain configuration, not encrypted, so the panel
  refuses one that would replace the username or password. A sign-in page
  built with JavaScript has no form to replay: set **Credentials sent as** to
  JSON and give the URL the page itself calls (e.g. `/api/auth/login`); a
  token the API answers with (`access_token`, `token`, `jwt`…) is carried as
  `Authorization: Bearer`. A header that call needs (a CSRF header, say) goes
  under the target's extra request headers, which ride on the login too.
  Credential changes are recorded in the audit log (kind only, never the
  secret).
- **What a sign-in may carry** *(done)*: beside its method a login — the
  target's, and each further account's — may have a **client certificate**
  (mutual TLS; `api/app/scanning/client_cert.py`), presented on every
  connection to the target's own origin with the pin to the vetted address as
  it was; a **signing rule** (`signing.py`): an HMAC over parts of the request
  chosen from a fixed menu, added last to every request; and a **refresh
  address** that renews a token before a whole sign-in is tried. **HTTP
  Digest** (`digest.py`, standard library) and a certificate alone are methods
  of their own. A login whose code is sent by SMS or e-mail can say that **a
  person types it**: the scan waits at the sign-in, and someone who may run
  scans types the code on the scan's page (`code_wait.py`; never an API
  token; the code is not logged or kept). Nuclei and ZAP are not started
  against a target with a client certificate and run without a signature or
  a Digest answer; a plan and a result say so. NTLM, Kerberos, passkeys, a
  CAPTCHA and a proxy per target are not built. `docs/scan-flow.md`, section
  10.

- **Remediation guidance** *(done)*: every finding says how to fix it, in the app
  (`GET /findings/{id}/remediation`) and in reports, from one engine
  (`api/app/reporting/mitigation.py`). Advice is chosen by what the check found,
  not by CWE alone, since findings that share a CWE need different fixes (a
  missing CSP and clickjacking are both CWE-1021): a missing or ineffective
  header gets the exact value to send; a known-vulnerable version gets "upgrade"
  with its NVD entries; cookie flags, CORS, open redirects, reflected input,
  exposed files, directory listing, verbose errors, HTTP methods, cleartext
  transport and version banners each get a playbook that names the cookie,
  parameter or path involved. Anything else falls back to the **resolution
  library** (CWE × stack, which also covers the weaknesses testers record by
  hand: SQL injection, IDOR, CSRF, SSRF, …), then to the scan engine's own
  advice. Each result carries a code or configuration example for the target's
  technology stack (set it on the finding's remediation card; it is stored on
  the target) and the commands that **verify the fix**, with what to expect.
  Playbook text is in English and Bahasa Indonesia
  (`reporting/remediation_text.py`), like the reports.

- **Reports for chosen targets** *(done)*: **Generate report** covers every
  target registered in the project by default, or only the targets ticked in
  the dialog (`target_ids` on `POST /projects/{id}/reports`; omitted, empty or
  naming every target means the whole project). A narrowed report holds only
  those targets' findings, statistics and coverage, names them in its filename
  and in the Reports list, and records them in the audit log. A delta for
  chosen targets diffs against a prior report that covered all of them (the
  latest such report by default) and reads only their part of it, so the other
  targets' findings are not counted as gone.
- **Reports panel**: the project page lists the newest of each report (one
  kind, format, language and set of targets) as *Up to date* or *Outdated* —
  outdated once the findings a report of that scope would list now, or their
  status, severity or priority, differ from what it recorded
  (`up_to_date` on each report; `api/app/reporting/freshness.py`). An outdated
  one is **Regenerate**d with the same settings in one click. **Generate
  report** opens on the kind picked from its menu, and every file generated
  before is under **History**, five to a page.

- **Report design: "Signal"** *(done)*: the PDF, Word and Excel reports share
  one look, the product's own: near-black covers and bands, warm paper and the
  lime accent, with severity and status colours defined once in
  `api/app/reporting/theme.py`. The PDF (`reporting/html.py`, stylesheet in
  `reporting/html_css.py`) has a scope-motif cover with the risk rating, a dark
  headline band over dashboard cards, key findings as cards, each finding as a
  "ticket" with numbered evidence and code listings and a remediation panel,
  and a delta that opens on the change in open findings with a waterfall that
  adds up. Everything that repeats flows across pages. Geist and Geist Mono
  (SIL Open Font License, `reporting/fonts/`) are embedded in the document, so
  nothing is fetched at render time. The Word report uses the same colours with
  native tables and shading (no cover art; Office falls back to Calibri and
  Consolas), and the Excel tracker gets a styled Findings sheet plus a Summary
  sheet. PDF export relies on Chromium's `@page` margin boxes and
  `box-decoration-break: clone` for blocks (Chromium 131 or newer).

- **TLS certificate check** *(done)*: for an HTTPS target the engine reads the
  certificate and reports, each as its own finding: expired, not yet valid or
  expiring within 30 days; not issued for the host name; self-signed or not
  chaining to a trusted authority; signed with MD5 or SHA-1; and whether TLS 1.0
  or 1.1 is still accepted. Each handshake goes through the same egress policy,
  rate limit, kill switch, request budget and request log as a request, and
  connects only to the vetted address. Behind an outbound HTTP proxy a direct
  handshake is impossible, and the check is reported as not finished rather
  than clean.
- **Network scan** *(done)*: a scan can look at the network around an
  application, not only the application (`api/app/scanning/netscan.py`).
  - **Network services**: opt in when planning a scan (**Include network
    services**) and the target's host is asked on a list of TCP ports — the
    `common` preset, `extended` (1–1024 as well) or a list such as
    `22,80,8000-8100`, frozen in the plan a person approves. It reports the
    ports that accept a connection, the services that should not be reachable
    from where the scanner sits (Telnet, rsh and FTP; databases, caches and
    queues; remote desktop and management; container and cluster control
    ports), the services that ask for no login, a short list of UDP services
    that answer, and the known-vulnerable versions a service announces,
    through the same CVE feed as the web banner check.
  - **Network ranges and host discovery**: a target can be a range
    (`10.0.0.0/24`, IPv4, up to 1,024 addresses). Its scan finds the hosts in
    it, then lists the services of each. A range is verified by a signed
    authorization letter only, and nothing of a web scan (crawl, login,
    engines, Focus) applies to it.
  - **What it does to a port**: a TCP connection is opened and what the
    service says first is read. A service that speaks first (SSH, FTP, SMTP,
    MySQL, VNC, Telnet) is named by its own words. One that says nothing is
    sent a short greeting, at most three per port
    (`api/app/scanning/netprobe.py`: an HTTP request line, a Redis `PING`, a
    PostgreSQL TLS question and the like), and is named by its answer; one
    that answers none, or answers only in plain HTTP on a port that usually
    carries one service in particular, is named by the port it is on, and the
    finding says which. Nine UDP
    services (DNS, RPC portmapper, NTP, NetBIOS name service, SNMP, IPMI,
    SSDP, mDNS, memcached) are sent one query each. No greeting or query
    carries a credential or writes anything. A host is "there" if it accepts
    or refuses a connection on one of six ports, answers a query on UDP 53,
    123 or 161, or answers an ICMP echo; the echo is sent only where the
    scanner's host lets the process open an ICMP socket, and the run says so
    where it may not. ARP is not used.
  - **Default credentials at network services**: only in a scan that carries
    both keys of the destructive authorization as well (for a network range,
    asked through the API: the range's scan form does not offer it). A short
    fixed list (`api/app/scanning/netcreds.py`) is tried at FTP, Telnet,
    Redis, PostgreSQL and the SNMP community string: at most three sign-ins
    per service, and after one is accepted one more with a password made up on
    the spot (a service that takes any password is not reported as having a
    default one); at most two wrong passwords per account; it stops at the
    first one accepted and as soon as a service says it counts attempts. A
    finding names the account and masks the password. SSH, MySQL, SMB and
    remote desktop are not tried, passwords are not cracked offline, and a
    network service is not exploited beyond that one sign-in: the report says
    these are for a person to test.
  - **Authorization**: two keys, like destructive testing. The project must
    carry **Allow port scans** (its Rules of Engagement authorize scanning the
    hosts' ports), and the scan must ask. Internal addresses also need
    **Allow private and internal addresses**. Withdrawing either blocks plans
    waiting for approval and is asked again at every scheduled run.
  - **Scope**: every attempt passes the same egress policy as a request (the
    host or, for a range, an address inside it; the window; the address
    rules; the kill switch; the plan's rate) plus the plan's port list, and is
    written to the request log. Connection attempts have their own bound —
    hosts times ports, in the plan — and do not use the request budget.
  - **Not covered**: UDP, services behind a host that drops unsolicited TCP,
    authenticated checks of a service (whether Redis really has no password
    is said as something to verify, not tested), Active Directory, endpoints
    and cloud configuration.
- **Per-target scan settings** *(done)*: each target has its own settings on
  its page (`targets:manage`, audited): path prefixes the scanner never
  requests, a request-rate ceiling that caps any plan, non-secret extra headers
  sent on every request, and **Accept this target's certificate** for targets
  with a self-signed or internal-CA certificate (the TLS check still reports
  what is wrong with it). A scan, a retest and a test login honour them alike.
  A Nuclei template written to an excluded path is not run; one that builds
  its path only while it runs cannot be read beforehand, and a plan that
  includes Nuclei says so.
- **ZAP passive scan** *(done)*: a plan can include ZAP beside Nuclei
  (**Include ZAP passive scan** when planning a scan, and in the recipe of a
  preset or schedule). ZAP is started once for the scan, headless, runs a plan
  and exits (`api/app/scanning/zap.py`); nothing of it stays running. For a
  whole target its spider follows links and GET forms — POST forms are not
  submitted, logout links are left alone — and ZAP's passive scanner reads the
  responses; for a Focus scan it requests the approved function paths once
  each and the spider stays off. There is no active scan: ZAP sends no attack
  request. Every request goes through the scan's scope proxy, ZAP is started
  `-silent` (no check for updates, no telemetry), keeps to the plan's request
  rate (whole requests per second, never under one) and to the **ZAP time
  limit** of Scan configuration (15 minutes by default). It is told the
  target's excluded paths, extra headers and login session; the plan says
  that nothing below ZAP enforces the excluded paths. Each alert rule that
  fires is one finding, with the URLs it fired on as evidence. ZAP is
  installed in the api images at build time (best-effort, like Nuclei);
  without it the option is not offered.
- **More built-in checks** *(done)*: *security.txt & robots.txt*; *page
  content* (mixed content, cross-origin scripts and styles without Subresource
  Integrity, authenticated pages served without `Cache-Control: no-store`);
  *API exposure* (Swagger/OpenAPI documentation at an editable list of paths,
  and GraphQL introspection asked by GET). Each has remediation advice in
  English and Bahasa Indonesia.
- **Deeper built-in checks** *(done; `docs/REVIEW.md`, part 6)*: what the
  built-in web checks see was widened without sending anything destructive —
  every probe is still a GET with a benign value:
  - **Input reflection** reads *where* its marker came back (page text, a
    quoted attribute, a `<script>` string, a comment) and which of `' " < >`
    survived there, so a page that encodes `<` and still lets a quote out of
    an attribute or a script string is reported, and one that encodes
    correctly for its context is not (`scanning/reflection.py`). The same
    request also shows whether the quote reached a database: a *syntax*
    error from the database that the page does not show without the probe is
    reported as **possible SQL injection** (High). Every parameter is probed,
    not only up to the first hit, and a page's own query parameters are kept.
  - **Open redirect** also recognises a redirect the page performs itself
    (meta refresh, a script that sets the location), and asks a parameter
    that steers a same-site redirect again with `//host` and `/\host` — the
    forms a "must start with /" check lets through.
  - **CORS** asks, once per run, whether the allow-list can be talked round:
    the site's own name with something attached after it, its domain with
    something attached before it (a name anyone can register — never one
    under the site's own domain), and an HTTPS site's own origin over
    `http://`.
  - **JavaScript files** (`client_scripts`, Passive and up): the scripts a
    page loads. Libraries with known vulnerabilities by the version in the
    URL (a CDN's file is recognised by its address and never requested) or in
    the banner of a file the target serves — a short built-in list
    (`scanning/jslibs.py`: jQuery, jQuery UI, Bootstrap, AngularJS, Lodash,
    Moment, Handlebars, Underscore, Knockout) plus the imported CVE feed;
    credentials in the page source or the target's own scripts (the APK
    analysis's catalogue, masked); and source maps the target hands out. At
    most 12 script files (up to 4 MB each) and 3 source maps are fetched per
    run, whatever the number of pages.
  - **Web messaging and WebSockets** (read with the JavaScript files;
    `scanning/web_messaging.py`, `scanning/websockets.py`): the page's
    inline scripts and the target's own script files are read, never run,
    for a `postMessage` call whose target origin is `"*"` (CWE-201, a lead,
    rated higher where what it posts names a credential) and a `message`
    listener on the window that reads the message without checking where it
    came from, or checks a part of the origin's text (`indexOf`,
    `includes`, `startsWith`…; CWE-940); and for the socket addresses they
    name, where a `ws://` address in a page served over HTTPS is a lead
    (CWE-319). The API exposure check then sends up to three sockets on the
    host under test their opening handshake (one GET with
    `Upgrade: websocket`): as the site's own page, with the origin of a site
    that does not exist and, on a scan that signs in, without the session.
    Taken from another origin, the socket does not check where it is opened
    from (CWE-1385). No frame is sent or read: what goes on inside a socket,
    and a handler a reading of the text cannot follow, are a person's.
  - **Older versions of an API** (`api_exposure`; `scanning/api_versions.py`):
    up to four versioned addresses the run already knows (functions of the
    target's description, pages that answered in JSON) are asked one
    version down and at version 1, by GET, on the host under test — after a
    made-up version, so that a target that does not read the version in the
    path is left alone. An older version that answers a request with no
    session that the current version refuses is a finding (CWE-288; on an
    API, API9:2023); one that answers on the current one's terms is
    reported as a fact for the inventory. Only an answer in JSON with
    something in it counts. Other hosts of the API, a version chosen by a
    header, and whether an older version runs unpatched code are a
    person's.
  - **Forwarded host** (`host_header`, Active and up): one GET with
    `X-Forwarded-Host` and its relatives naming a host of ours, to an address
    of its own so a cache cannot serve the answer to a visitor; reported when
    that host comes back in the redirect or in the page's links (cache
    poisoning, password-reset poisoning).
  - **Page content** reports POST forms with no anti-CSRF token field (Low,
    for a person to confirm); **security headers** accept a policy given in
    `<meta http-equiv="Content-Security-Policy">` and judge its value;
    **cookie flags** report a `__Host-` cookie that breaks the prefix's rules.

  Each new finding has fix advice in English and Bahasa Indonesia and can be
  retested; the plan's request estimate still bounds what a run sends.
- **Large uploads** *(done)*: the web app sends an APK, a Nuclei templates
  archive and a content bundle **in pieces** of a few megabytes
  (`api/app/routers/uploads.py`: `POST /uploads` names the kind of file and
  its size, `PUT /uploads/{id}?offset=` adds a piece), then gives the endpoint
  that takes the file the upload's id in place of the file. No single request
  is big or slow, so a large file gets through a reverse proxy that limits how
  long a request body may take to arrive (Traefik's 60 s default) or how big
  it may be (a 100 MB cap) — and a bundle is no longer held to the 512 MB one
  request may carry. The screens show how much has been sent, a piece that
  fails is sent again, and an upload carries on from what the server holds.
  Who may send a kind of file and how big it may be is settled before the
  first piece (`api/app/uploads.py`); an upload belongs to the user who
  started it, never exceeds the size it declared, and is removed after an
  hour without a new piece (`api/app/staging.py`). Each of those endpoints
  still takes the file as one request.
- **Mobile app targets (APK analysis)** *(done)*: an Android app is a target
  of its project, like a web app or an API. (An iOS app is added the same
  way from its IPA: see **iOS apps** under Build phases.) In a project's **Add targets**,
  choose the type **Mobile app** and upload the APK (`targets:manage`): the
  app becomes a target named after its package and is analysed statically on
  the spot (`api/app/apk/`). Later builds are uploaded on the app's own page
  or again under Add targets (`scans:run`). There is no separate page for
  mobile apps: they are listed with the other targets. Nothing is installed,
  run or sent anywhere — the analysis reads the uploaded file — so a mobile app target
  has no ownership check, gate, scan, schedule or login: the gate
  (`api/app/gate.py`) never opens for one, and its backends are tested as the
  project's web and API targets. The file is not kept: only its SHA-256 and the
  result. Six checks, each reported with whether it could look at everything:
  - **Manifest** — `debuggable`, backup, `testOnly`; components exported to
    other apps with no permission, or one any app can hold (one finding per
    component, the first 25 of each kind; the launcher and components behind
    a signature or platform permission are left alone); old
    `targetSdkVersion` / `minSdkVersion`;
    sensitive permissions; custom URL schemes; `https://` links the app
    claims without `autoVerify`; a FileProvider whose paths file hands out a
    whole directory tree (`<root-path>`, or `path="."` under the private
    files directory); a shared user ID.
  - **Network** — cleartext traffic allowed (manifest, API-level default or
    the network security configuration, which is read and takes precedence);
    user-installed CAs trusted; a `<pin-set>` whose expiration has passed
    (the platform then stops enforcing the pins, silently); `http://` URLs in
    the app, rated higher when they are one of the project's own targets;
    Firebase Realtime Databases to check.
  - **Signing** — v1-only signatures (Janus, CVE-2017-13156), a debug
    certificate or the AOSP test key, a SHA-1/MD5-signed certificate, a short
    key, an unsigned file.
  - **Secrets** — private keys (PEM, encrypted PEM and PGP blocks), AWS,
    Google (API keys and OAuth client secrets), FCM, Slack (bot, user,
    rotating and app-level tokens, webhooks), Stripe, Braintree, Square,
    Shopify, GitHub, GitLab, npm, SendGrid, OpenAI, Anthropic, Telegram,
    Azure Storage, DigitalOcean, Mapbox secret tokens and Supabase
    service-role keys (told apart from the public `anon` key by the token's
    own claims), and credentials in URLs. Searched in the code, the resource
    strings, the manifest's own values (`<meta-data android:value>`), assets
    and native libraries, plus bundled keystore files. Evidence names the
    file and shows a masked value, never the secret. The patterns and their
    ratings are one catalogue (`api/app/secret_patterns.py`) shared with the
    web engine's JavaScript check.
  - **Code** — a trust manager whose `checkServerTrusted` is empty, a hostname
    verifier that always returns true (lambdas included, and both as the
    Kotlin compiler writes them: parameter null-checks and nothing else), a
    WebView that proceeds past TLS errors, JavaScript bridges, file-URL
    access, weak ciphers.

  An archive that lists `AndroidManifest.xml`, `resources.arsc` or a
  `classes*.dex` more than once — which copy a device loads is not which copy
  an analyser reads — leaves the checks that read it *incomplete*, with the
  reason.

  Findings are the app target's findings (`engine: apk`) with the check's own
  fix advice, and are triaged, reported and tracked like any other; in reports
  the app's builds stand where another target's scans do. Uploading the next
  build re-observes them: nothing is duplicated, a human-confirmed severity
  stands, and a finding closed as fixed that is back is reopened. What the new
  build no longer shows is listed and marked *earlier build* — closing it
  stays a person's decision — and reports follow the latest build of each app.
  The app's **Latest build** is what its newest build reported, as many
  findings as that build's count; one an earlier build reported that the
  newest did not look for (see *not checked* below) is under **All history**,
  marked *not re-checked*. The file is treated as hostile: reads are bounded
  per entry and in total (a ZIP bomb stops at the budget), parsers refuse
  rather than crash, and a part that could not be read makes its check
  *incomplete*, never clean. `RS_APK_MAX_MB` (200) and
  `RS_APK_ANALYSIS_SECONDS` (120) bound an upload; two analyses run at a time.
  The web app sends the APK in pieces (see **Large uploads** below); sending
  it as the `file` of one request still works, for scripts and API tokens.

  - **Components** — third-party libraries the app bundles that have a known
    CVE. The libraries and their versions are read from the markers builds
    leave (`META-INF/*.version`, Maven `pom.properties`, Play services and
    Firebase `.properties`, and version strings of OkHttp, OpenSSL, libcurl,
    zlib, libpng and Bouncy Castle in code and native libraries), listed with
    each analysis, and matched against the imported **CVE feed** — the same
    signed bundle the web banner check uses (`scanning/cve_feed.py`). A new
    CVE therefore arrives by importing a newer bundle under **Licensing &
    Offline**, not by changing code; analyse the app again to apply it. A feed
    entry names a library in `match_tokens` by its coordinate
    (`"com.squareup.okhttp3:okhttp"`) or a distinctive name (`"okhttp"`,
    `"openssl"`); a trailing version letter counts (OpenSSL `1.1.1k` is before
    `1.1.1l`). With no feed imported the check says *not checked* rather than
    clean, and nothing it reported before is taken as fixed. No CVE data
    ships built in. A build that strips its markers shows fewer libraries.

  **Deep analysis** (`api/app/apk/pipeline.py`): the built-in checks answer
  the upload in seconds; what takes minutes follows as a background job on
  the scan executor (the api, or `python -m app.worker`), and the analysis
  page follows each stage as it runs. Every stage is optional — one that is
  not set up is marked *not set up* with the reason and the others still run
  (**System → Scan configuration → APK rules** shows what is ready):

  - **MobSF** (`apk/mobsf.py`) — runs as its own container and is called over
    its REST API: the APK is uploaded, scanned, the JSON report read, and the
    scan deleted from MobSF again (`RS_MOBSF_KEEP_SCANS=true` keeps it). Its
    manifest, code, certificate, network, Firebase and binary findings are
    filed with the app's target, grouped (forty exported activities are one
    finding) and without what MobSF marks as secure; possible secrets are
    named and measured, never quoted. Set `RS_MOBSF_URL` and
    `RS_MOBSF_API_KEY`; the root `compose.yaml` runs MobSF as its `mobsf`
    service (the Coolify file under `deploy/` carries it as an optional block).
    MobSF is another program with its own behaviour: it is not behind the
    scope proxy and, left to itself, contacts hosts an app names (reputation
    and geolocation lookups, App Link `assetlinks.json` checks). The compose
    service puts it on an internal network with no way out; keep it there
    unless those requests are wanted.
  - **Decompile** (`apk/decompile.py`) — `jadx` and `apktool`, baked into the
    api image, run as subprocesses with a time and heap limit in a directory
    that is removed afterwards. From tens of thousands of decompiled files
    the app's own classes are ranked by how much security-relevant code they
    hold; the top ones (`RS_APK_REVIEW_MAX_FILES`, 40) are cut to the lines
    around that code, numbered, masked of secrets and kept with the analysis.
  - **AI code review** (`ai/agents/apk_review.py`) — those excerpts go to the
    AI layer, which **proposes** findings, each tied to a file and a line. A
    person approves the proposal in the AI Console, which lists each proposed
    finding with its lines, before anything is filed.
    A finding about a file the model was not shown is dropped, and the
    evidence stored is the line from our copy of the code, not the model's
    quotation. With the built-in proposer it is a set of pattern rules. The
    review runs by itself when the AI layer works offline; with a hosted
    model, decompiled code is only sent when `RS_APK_REVIEW_HOSTED=true` (it
    can always be requested by hand, on the stage of the build's analysis).

  The APK is kept under `RS_OFFLINE_DATA_DIR` from the upload until its job
  ends, then deleted whatever came of it; an external worker needs that
  volume. What a stage reported for an earlier build and does not report now
  is *no longer observed* only if the stage looked this time — a MobSF that
  was down, or a review (which only ever reads a choice of the code), leaves
  it *not checked*.

  **Endpoints** (`apk/endpoints.py`): every stage adds the URLs and API paths
  the app names — strings in the DEX and resources, MobSF's URL list, and the
  decompiled API client (Retrofit's `@GET("users/{id}")`) — and the analysis
  lists them by host, the project's own targets marked. A host is only ever
  *named*: nothing is scanned from this list. A tester sends a host's paths to
  the **Function Catalog** of one of the project's own targets (as an OpenAPI
  document, like any spec); approved there, they scope a **Focus scan** of
  that target, and the scan hands their addresses to the external engines as
  well as to the built-in checks (Nuclei gets them as its target list; ZAP
  requests each of them once). Requests only ever go to the target's own
  verified address.

  **Attacking the app's backend**: beside a host that is a target of the
  project stands **Attack scan**. It opens that target's scan dialog on a
  Focus scan of its approved functions with the destructive checks asked for,
  and from there it is a scan like any other: the gate of the *backend* target
  (ownership verified, RoE on file, inside the window), the project's **Allow
  destructive scans**, a plan that says what will be sent and what it does to
  the target, and a person's approval before the first request. The app's
  paths are then attacked as an API's functions — injection in the
  placeholders of a path, default passwords on its sign-in, who is answered
  without a session, for another account's objects and with a forged token
  (see **Destructive classes**, *On an API's functions*). Nothing is ever sent
  to a host the app merely names, and the app itself is still only read.

  **APK rules** (`api/app/apk/rules.py`): each finding comes from one rule,
  and a rule's CWE and OWASP Mobile category are data. On **System → Scan
  configuration → APK rules** an admin can change either, switch a rule off,
  or reset it; the change is audited, versioned with the configuration
  history and carried by export/import, and applies to the next APK analysed.
  Changing a rule's CWE keeps the same finding (and its triage history).

  What it is not: no decompilation or data-flow analysis (a code finding names
  a class to read, with a confidence, not a proven exploit), no dynamic
  analysis (the app is never installed or run: what is attacked is its
  backend), native code is searched for strings only, and an App Bundle
  (`.aab`) or split set must be turned into an APK first. iOS apps are not
  supported. The checks' advice is in English.
- **Crawl** *(done)*: a scan can opt in to a bounded, same-origin crawl — GET
  only, through the scan's client, following links, GET forms, robots.txt and
  sitemap.xml, never excluded paths or logout links, stopping at a page cap and
  depth cap set in Scan configuration (30 pages, 2 links deep by default). An
  address that turns out to be no page — an API's answer, a redirect elsewhere,
  an error — is counted beside the page cap, twice as many, and what looks
  like a page is asked first. The per-page checks run on every address that
  answered, and parameter names seen on a page join that page's reflection
  and redirect probes; an address that sent the visitor elsewhere is asked
  whether one of its own parameters decides where. Focus scans do not crawl.
- **Scope is host and port** *(done)*: the target's port plus 80 and 443. The
  egress policy, the built-in client and the forward proxy all refuse another
  port. Nuclei runs with `-pt http`, because its other protocol types open
  their own sockets and bypass the scope proxy, and it is given only the
  templates that speak HTTP alone (`scanning/nuclei_screen.py`): a template
  with an `http:` block and a `tcp:`, `javascript:` or other block counts as
  HTTP to Nuclei, which would run both. A scan says how many it held back.
  Templates tagged `dos` or `fuzz` run in no scan. Templates tagged
  `intrusive` (they write, create or execute on the target) run only in a
  scan that carries the two-key destructive authorization, like a template
  that sends POST, PUT, PATCH or DELETE; every other scan holds them back and
  says how many.
  For defence in depth, run the worker where only the scope proxy can reach
  the network (`deploy/README.md`). Addresses are judged in their
  IPv4 form when written as IPv4-mapped IPv6, and shared address space
  (100.64.0.0/10) is not treated as public.
- **Destructive classes** *(done)*: a scan that carries both keys — the
  project's **Allow destructive scans**, which needs a signed RoE, and the
  scan's own opt-in — runs four attack classes after the engines
  (`scanning/attacks.py`), on the base URL, each approved function and each
  crawled page:
  - *Active SQL injection*: a quote, an `AND` condition that is true and one
    that is false, and a short pause, in each parameter of the page's address,
    its forms and its links. Never an `OR` condition (true for every row, and
    so every row of an UPDATE or DELETE), and nothing is read from the database.
  - *Command injection*: a command that prints the product of two numbers,
    then one that sleeps. Only `echo`, `sleep` and their Windows counterparts.
  - *Brute force*: a dozen default credentials on a login form, as a visitor
    who is not signed in. It stops at the first pair accepted and when the
    login begins to refuse, and never guesses the account the scan signs in
    with.
  - *File-upload abuse*: a page of markup and small scripts (PHP, JSP,
    ASP.NET) holding a marker and one multiplication, sent to an upload form
    and asked for again. The files stay on the target; the stage names them.

  A form is sent as its page has it and as a browser sends it
  (`scanning/forms.py`, shared with the input tests): the boxes the page
  ticks and no others, the option a list shows as chosen, the text in a text
  area, the button it is sent with; the cookies its page set, the page it
  comes from (`Referer`) and the site (`Origin`), in the page's encoding.
  One field holds what the class writes; a text field the page leaves empty
  is filled with something of its kind, and a field no visitor sees is left
  as it is. An application that guards its forms against forged requests, or
  catches robots with a hidden field, would otherwise refuse the form before
  it read the value under test — and a form sent with every box ticked
  changes more than the field that is attacked.

  A form or link named for what sending it does (`/account/delete`,
  `/cart/add`) and a form with a password that is not a login are left alone,
  and the stage says so. The classes read and remove no data, but they are
  not without effect, and the plan tells its reviewer: a form that is attacked
  is sent dozens of times, and whatever sending it does (a comment posted, a
  message mailed) happens each time; a login is sent up to 14 wrong sign-ins,
  five of them for `admin`, which may lock an account; uploaded files stay. Each
  class is bounded for the whole run and the plan's estimate counts the bound.
  Every request passes the scope, the window, the request budget, the rate
  limit and the kill switch. Where a check confirms what a built-in check
  only suspected (a database error at the same parameter), the confirmed
  finding is the one kept. A deployment whose RoE covers less registers
  `destructive.not_implemented` for a class; one whose RoE covers more
  registers its own function (`scanning/destructive.py`).

  **On an API's functions** (`scanning/api_attacks.py`): a page shows forms
  and links, and an API shows neither — what a mobile app talks to is a list
  of functions, and a path with a placeholder (`/users/{id}/orders`) is not an
  address a page check can ask for. A Focus scan with both keys therefore
  attacks each approved function as what it is, the placeholders of its path
  filled in (a number for `{id}`, a UUID for `{uuid}`, a word for `{slug}`):
  - *Active SQL injection* and *command injection* in each placeholder and
    each query parameter of a function that is read (GET), with the same
    conditions, pauses and echoes as a form's field, out of the same
    allowance for the run. A JSON answer is compared member by member.
  - *Brute force* on a function that signs in (`POST /auth/login`, `/token`,
    `/session`…, not one that refreshes, registers or resets): the same dozen
    default credentials, as JSON (as a form where JSON is refused), sent by
    someone who is not signed in. A sign-in that answers every attempt alike
    with no word of a wrong password reads its credentials from names the
    scan does not know, and the stage says so rather than calling it sound.
  - *API access control*, a fifth class that is planned only for a scan that
    is scoped to functions. Each function that is read is asked for with the
    scan's session and without it: one that gives both the same answer, and
    that its specification guards or whose answer holds what belongs to
    someone (an e-mail address, a phone number, a balance), *answers without
    authentication*. One that needs the session is asked for the object
    numbers after the first: different objects handed to the scan's one
    account are *objects of other accounts served by number* — high
    confidence when the objects themselves name different owners, low and
    for a human to confirm when they do not. An object whose address says it
    takes PUT or PATCH (its answer to OPTIONS) is sent back as it was read by
    someone who is not signed in — up to four a run; where that is answered
    as done, a marker in one text shows the write was applied and is taken
    out again: *takes a write from someone who is not signed in*. No address
    is written to on a guess. And the first function that
    refuses a caller with no token is sent the scan's own token twice more,
    its signature replaced by random bytes and its header declared unsigned
    (`"alg": "none"`): accepted, either is a *forged session token*.

  A function that writes is sent only where its specification states the
  fields of its body and its path names no object (see *Reach* below); a
  DELETE is never sent. A function named for what asking for it does
  (`/orders/{id}/cancel`) is left alone. The stage says how many were left.
  An answer that held another account's object is compared and dropped: a
  finding names the fields that came back, never their values, and a forged
  token says only what the scan's own token says.
- **Scan queue and concurrency** *(done)*: an approved scan starts through a
  dispatcher (`scanning/dispatch.py`): at most *Max concurrent scans* (Scan
  configuration, default 2) run at once and never two on one target. The rest
  are `queued`, shown with their place in line, and start oldest first. The
  gate, the kill switch and the destructive grant are checked again when a
  queued scan starts. Engaging the kill switch also ends queued scans.
- **Separate scan worker (optional)**: by default the API process runs scans.
  With `RS_SCAN_WORKER=external` it only queues them, and `python -m
  app.worker` claims them from the database, runs them and fires schedules, so
  an API restart does not end a scan. See `deploy/README.md`.
- **A scan can be watched** *(done)*: every run records its stages (login,
  crawl, each check, each engine, storing) with their time, requests and
  outcome — live in the scan detail, stored afterwards. Executors report a
  heartbeat; a scan whose executor is gone is closed out instead of staying
  "running", and `GET /api/system/scan-monitor` says whether scanning is
  healthy (the Scans page shows it). The whole flow, drawn:
  [`docs/scan-flow.md`](docs/scan-flow.md).
- **Scheduled scans** *(done)*: a target can carry schedules — a
  non-destructive Quick or Full scan every N hours, daily, or weekly at a UTC
  time. A schedule runs only under a standing approval recorded on it by a
  signed-in person; changing what or when it runs clears that approval, and the
  second-approver policy applies. Each run is an ordinary scan sent through the
  queue and the gate; a skipped run records why. A schedule disables itself
  when the project window closes.
- **What changed, and comparing scans** *(done)*: every completed scan records
  what it changed against the target's previous completed scan — new findings,
  fixed findings seen again, and findings it looked for and no longer saw. On a
  target's scan list, tick two scans to compare them.
- **Scan presets** *(done)*: an admin can save named combinations of profile,
  intensity, checks, rate, Nuclei and crawl; anyone who runs scans can pick one
  in the Run-scan dialog. Presets travel with the configuration export/import.
- **Scan configuration history** *(done)*: every change to the engine settings,
  probe lists, header rules and presets leaves a version (who, when, what
  changed); the latest 200 are kept, and an Admin can revert to any of them.
- **Notifications** *(done)*: an Admin adds channels under **System →
  Notifications**: a webhook (JSON `POST`, signed with `X-RiftScope-Signature`
  when a secret is set) or an email list (SMTP from `RS_SMTP_*`). Events: a
  scan finished, a plan awaits approval, a fixed finding came back, a risk
  acceptance is about to expire or has expired. Messages carry ids, titles,
  counts and links, never evidence or credentials. Webhook URLs are guarded
  against SSRF (https only, public addresses only, pinned connection, no
  redirects; `RS_NOTIFY_ALLOW_HTTP` / `RS_NOTIFY_ALLOW_PRIVATE` relax this for
  a lab).
- **Risk-acceptance expiry** *(done)*: an accepted risk is valid through its
  date; an hourly sweep then returns the finding to `open`, with an audit
  entry, and gives a week's notice beforehand.
- **API tokens** *(done)*: any user can create personal tokens for CI from the
  user menu (expiry up to a year, optional read-only). `Authorization: Bearer
  rs_…` acts as the user with their current role. A token can plan scans and
  read results but never approves or grants: approving a plan, a schedule, a
  letter, a function catalog or an AI proposal, accepting risk, authorizing
  destructive testing, resuming after the kill switch, managing users and
  creating tokens all require a signed-in person.
- **False-positive memory** *(done)*: when rejecting a finding as a false
  positive, a triager can apply the decision to matching findings across the
  organization's targets, with a reason. New matches are created as false
  positive with an audit entry; a person reopening one overrules the rule.
- **Issue-tracker sync** *(done, untested against the real services)*: a
  project can be connected to Jira or GitHub Issues. A finding can be filed as
  an issue (evidence only on request); an issue closed in the tracker moves a
  finding in remediation to *fix claimed* — a retest is still what closes it.
- **AI settings** *(done)*: which model answers the agents is chosen on a
  screen (**Admin → AI settings**, `system:manage`; `api/app/ai/settings.py`,
  `GET`/`PUT /api/ai/settings`): the built-in proposer, hosted Claude with a
  model and an API key, a self-hosted model, or off. What is saved is used in
  place of the server's `RS_AI_MODE`, `RS_AI_MODEL` and `RS_AI_API_KEY` at
  the next proposal, in the API and in the worker, with no restart; *Use the
  server's settings* gives them back.
  - **The key is write-only**: encrypted at rest with the key that protects
    a target's credentials (`app/crypto.py`), never returned by the API —
    the page shows its last four characters — and never in the audit log,
    which records that the settings changed, by whom, and whether a key was
    set or removed. It is the hosted model's alone: a self-hosted endpoint
    is never sent it.
  - **A change that could not answer is refused whole**: the hosted model
    without a key, a self-hosted model without an address.
  - **What stays the server's**: `RS_AI_ENABLED=false` switches the layer
    off whatever is saved; `RS_AIR_GAPPED=true` refuses the hosted model;
    and the address of a self-hosted model is `RS_AI_BASE_URL` only — an
    address inside the network that the server will call is not taken from a
    web form (the reason a webhook's address is guarded).
  - **Test connection** (`POST /api/ai/settings/test`) looks the model up
    with the key (the provider's model list): it says whether the key is
    valid and the model is there, generates nothing, and sends nothing about
    a project or a target. The provider's own error text is not passed on.
- **AI level** *(done)*: how much of the agents' work a model does —
  **No AI, Less, Half or Full** (`api/app/ai/levels.py`; Admin → AI settings,
  *How much AI*; `PUT /api/ai/settings/level`; `RS_AI_LEVEL`). Which model
  answers is the mode; the level says which agents ask it. What an agent
  costs is how often it asks, so the agents fall into three roles:

  | Role | Agents | Asks |
  | --- | --- | --- |
  | Plans | round designer, scan planner, specification review, input-test designer | a few times a pentest |
  | Reads findings | triage, fix advice, compliance mapping | once for every finding, each |
  | Reads a whole thing | app review, report summary | once an upload or a report |

  | Level | A model answers for |
  | --- | --- |
  | No AI | nothing |
  | Less (the default) | the planning agents |
  | Half | and triage of findings rated High or Critical and of leads, fix advice for one finding when a person asks (not a batch), the app review, the report summary; the order of a scan's state-changing tests (the director, below) |
  | Full | every agent, for every finding; the order of all of a scan's tests |

  - Where the level leaves an agent out, its built-in form answers; the
    proposal stores the level in force and why (`level`, `note`), and the
    prompt preview says which of the two would answer before anyone asks.
  - **A project may choose less** (project → Settings → *How much AI*;
    `PUT /api/projects/{id}/ai-level`), never more: the installation's level
    is the ceiling, and a level saved above a lowered ceiling reads as the
    ceiling.
  - **A second model for the agents that read findings**
    (`RS_AI_BULK_MODEL`): they ask the most and need the least. With hosted
    Claude they are also asked at low effort.
  - **A month's cap** (`RS_AI_MONTHLY_TOKEN_CAP`, tokens in and out, UTC
    month): once reached the built-in forms answer until the month ends. The
    settings page shows the month's proposals and tokens, by role.
  - **A model for each kind of work** (`app/ai/routing.py`; Admin → AI
    settings → *A model for each kind of work*; `PUT /api/ai/settings/models`).
    Three seats: **planning** (`RS_AI_MODEL`: the round designer, the scan
    planner, the design brief — a few calls a pentest, asked to think),
    **run** (`RS_AI_RUN_MODEL`: the director, the requests a model writes, a
    report's summary, the triage of High, Critical and unconfirmed findings)
    and **reading** (`RS_AI_READING_MODEL`: design documents, a
    specification's functions, fix advice and compliance mapping). An empty
    seat is answered by the planning seat's model. Every role has a seat and
    an effort in one table; an administrator may move a role. A request a
    model declines is answered by the provider's own fallback where it has
    one, then asked of the next seat up once, and then the built-in form
    answers. The reading seat may have an address of its own
    (`RS_AI_READING_BASE_URL`): a model inside the network beside a hosted
    one.
  - **What it costs, in money** (`app/ai/pricing.py`). Each model has a
    price (list prices built in; an administrator's own on the same screen,
    or `RS_AI_PRICES`); the month is counted in dollars by role and by seat,
    and may be capped in dollars (`RS_AI_MONTHLY_COST_CAP`) beside the cap
    in tokens. A model with no price is named, never counted as free.
  - **Less for the same call.** A prompt's rules, task and answer shape
    come first and are the same in every call, with the one-time delimiter
    after them, so the hosted provider can cache them; the answer is held to
    a JSON schema by the provider where the role has one, and still parsed
    and checked by code.
- **Design documents** (`app/design/`, a target's *Design* tab,
  `/api/targets/{id}/design…`). A target takes the design document (FSD) of
  its application — PDF, Word, Markdown, text.
  - **Read into rules.** Code splits it into sections by its headings; a
    reader writes down what each section says as items of nine kinds (a
    function, a role, who may do what, whose an object is, what a field may
    hold, a flow, a limit, an integration, a technology), each with the
    sentence it came from. Code keeps an item only where its sentence stands
    in the section. The reading seat's model reads where one may; the
    built-in reader, which lists the sentences that hold a rule word, reads
    everywhere else.
  - **The customer's document.** It is untrusted data, fenced like a page
    of the target, and goes to a model outside the installation only where
    the project says so (*Design documents may go to a model*, off by
    default). A reading seat inside the network may read it either way.
  - **A person approves.** Items are pending until approved, edited or
    written by a person; a role is matched to an account of the target as a
    suggestion a person confirms, or is said to have none.
  - **What approved rules do.** A permission is asked as the account that
    may and as those it leaves out, an ownership reads an object of one
    account as another (`app/scanning/design_checks.py`, GET only): a rule
    that is not held is a finding that quotes the rule and its section. The
    Function Catalog is filled in — who a function is for, what its fields
    may hold, functions it lacks as pending ones — which is what the
    input-validation class then tests. A place a rule names is tried first.
    The **rule ledger** says of every rule: held, not held, tested in part,
    not tested and why, or left for a person; a report's method says the
    same in a sentence.
  - **The design brief** (`app/ai/agents/brief.py`), a planning role: from
    the approved rules, never the document, what to go after — a rule, a
    family, an oracle, an account, each from a list it is given. A person
    approves it; the round designer is shown it, and the case file of a
    model that writes requests holds what the design says of its places.
  - **One account an hour** (`RS_AI_PROPOSALS_PER_USER_PER_HOUR`, 120): the
    next model-backed proposal is refused with 429.
  - With the built-in proposer as the mode, every level is No AI.
- **Engagement and director** *(done; `docs/plan-2026-11-26-flexible-attacker.md`,
  Phases 4 and 5; `docs/scan-flow.md` section 7)*:
  - **An engagement** (`api/app/engagements.py`; the target's Pentest panel)
    is the limits of one pentest — rounds, requests, whether a round may
    change state, its last day — approved once by a Lead or an Admin, never
    by an API token. Inside them the next round is designed and started by
    the system, each still an ordinary scan through the gate, the license
    and the kill switch. Anything outside the limits pauses it with the
    reason. With no model the built-in round designer runs it.
  - **The director** (`api/app/ai/director.py`) decides the order of a run's
    allowed tests and nothing else. The engine's own order always; a model
    at Half and Full, shown the candidate moves by number and the run's
    facts — no value, no answer of the target — and answering with numbers.
    It cannot add a test, name an address, write a value or send anything.
    Every decision is kept (`ai_decisions`, `GET /api/ai/decisions?scan_id=`)
    and its tokens count toward the month's cap.
  - **Attack as** on New scan — Outsider, Signed-in user, Two users, API with
    its description — fills the form and says what the target still lacks.
  - **The technical report** lists attack paths (a finding a follow-up
    reached, with what led there), gives the steps to see a finding again
    as commands, and describes a lead rated High or Critical as
    *Unconfirmed* — counted in nothing.
- **AI Console** *(done)*: where the propose-only agents are asked, and where
  a person decides (`api/app/ai/service.py`, `web/src/features/ai/`). Beyond
  the review queue it holds:
  - **Impact** over the last 7, 30 or 90 days (`GET /ai/stats`): the share of
    proposals a person accepted, overall and per agent; the median time from
    proposal to decision; how many secrets, credentials and personal values
    were masked before any model; and how many proposals were answered on the
    installation rather than by a hosted model. These are counted from stored
    proposals. *Time saved* is an estimate and says so: accepted proposals
    times the minutes each agent's card shows. The defaults (triage, planner
    and compliance 10, remediation 20, spec 30, reporter and input tests 45,
    APK review 60)
    are a starting point; an installation sets what its own team measures with
    `RS_AI_MINUTES_SAVED='{"triage": 6, "reporter": 60}'`.
  - **A whole project at once** (`POST /ai/batch`): triage proposes for every
    open finding whose severity nobody has confirmed, remediation for every
    open finding that names a CWE and has no fix note, compliance for every
    open finding that has a classification and no mapping, most severe first, 25
    per request (50 over the API). A finding with a proposal waiting is not
    proposed for twice. Each proposal is stored, audited and decided on its
    own: nothing here approves anything. The request shares one time budget
    (`RS_AI_TOTAL_TIMEOUT_S`); what did not fit is reported and a second
    request picks up there, and a model that stops answering ends the batch.
  - **What the model receives** (`GET /ai/preview`): before asking, a person
    can read the exact prompt a proposal would send — evidence redacted,
    stored credentials masked, target content fenced as data — and where it
    would go (nowhere with the built-in proposer, the self-hosted model, or
    out to the hosted one). It runs the same code as a proposal up to the
    model call; it asks no model and stores nothing.
  - **A reason for rejecting**: optional, one click for the common ones, kept
    on the proposal.
  - **The oversight record** (`GET /ai/oversight`, a CSV in the console): one
    row per proposal — who asked, which model answered and whether the data
    left the installation, how much was masked, who decided what and when,
    and the reason given. For whoever reads the audit log (Admin, Lead); it
    is the evidence of human review that an AI-governance audit asks for.
- **Compliance mapping** *(done)*: a finding can carry the controls of the
  standards it bears on — PCI DSS v4.0.1, ISO/IEC 27001:2022 Annex A and OWASP
  ASVS 4.0.3, with OWASP MASVS 2.1 in ASVS's place for a mobile app. (Since
  28 November 2026 also OWASP ASVS 5.0.0, as a framework of its own that a
  new project starts with, and Peraturan BSSN 4/2021 for a government
  system; and a finding shows its OWASP Top 10 category of 2021 and of 2025
  — `api/app/top10.py`, with the lists as they were fetched in
  `api/app/standards/`.)
  - **The catalog** (`api/app/compliance.py`) holds the controls a finding can
    be mapped to and, per weakness class (its CWEs), the controls that class
    bears on; an unknown CWE falls back to the OWASP Top 10:2021 category, and
    a finding with a CVE also bears on patching. A CWE an app's analysis files
    something else under is read by the kind of target: CWE-693 is a missing
    browser header on the web, and in a mobile app a protection its binaries
    are built without (NX, PIE, stack canaries, full RELRO), which bears on
    secure coding. Titles are our own short
    descriptions, not the standards' text. The ASVS and MASVS entries were
    checked against OWASP's published files, the PCI DSS and ISO entries
    against published reproductions of the standards; have someone who holds
    the standards read the catalog before relying on it for an assessment.
  - **The Compliance agent** (`ai/agents/compliance.py`) proposes a mapping for
    one finding, or for every open, classified, unmapped finding of a project.
    It chooses from the catalog and nothing else: a model is shown the catalog
    and asked to pick, an identifier that is not in it is dropped before the
    proposal is stored, and the proposal says how many were. It is given the
    finding's classification and its redacted title and description, never its
    evidence. With the built-in proposer the mapping is the catalog lookup.
  - **Approving** writes the mapping to the finding (`findings.compliance`,
    references into the catalog) through an audited change
    (`finding.compliance_map`), replacing what was there. It takes
    `ai:approve` and `findings:triage`. Whether a requirement applies to a
    system is a matter of scope — is it in the cardholder data environment? —
    which is why this is a proposal for a person and not a rule.
  - **Where it shows**: on the finding (with *Propose a mapping*), on each
    finding in the technical report and the DOCX, in an appendix of the
    technical report that lists every mapped control with the findings behind
    it and the worst of them, as a column of the CSV and XLSX tracker, and in
    the JSON and SARIF exports. A control that is not listed is not thereby
    met: the appendix counts what was mapped.
- **Coverage matrix** *(done)*: a penetration test is judged by what was
  tested as much as by what was found, so each target carries the test cases
  of a method and where it stands on each (`api/app/methodology.py`,
  **Test coverage** on a target's page, `GET /api/targets/{id}/methodology`).
  - **The catalog** is the 97 test cases of the OWASP Web Security Testing
    Guide v4.2 and, for a target that is an API or has a function catalog, the
    OWASP API Security Top 10 2023. Each case names what tests it — built-in
    checks, destructive classes, input tests, the engines, the crawl — each
    in full or only partly, and what is left for a person. (Since the audit
    of 27 November 2026 a source can name the part of a class that asks the
    case's question, ZAP's attack is a source apart from ZAP reading, and
    requests a model wrote and a design's rules are sources of their own:
    the module's docstring says how each is read.) Identifiers are
    OWASP's; titles are our own words, in English and Bahasa Indonesia
    (`reporting/methodology_text.py`). A test fails when a check, a class or
    an input test is named by no case.
  - **Where a case stands is read, not stored**: *finding*, *tested, nothing
    found*, *tested by hand*, *partly tested*, *incomplete*, *not tested*
    (with what a scan would have to be), *needs a person*, *not applicable*.
    Each source is read from the newest scan that ran it to the end — a
    narrow later scan says nothing of the checks it left out. A check cut
    short, one that lost a session the case needs, and one whose findings a
    Quick scan dropped under its severity floor make a case *incomplete*,
    never *tested*. A finding stands whatever anyone recorded beside it.
  - **What a person records** is stored (`methodology_marks`): *tested by
    hand* or *not applicable*, with a note and the finding it led to. A mark
    is made by a signed-in person with `findings:write` (never a token), is
    audited, and stops with the project.
  - **In the report**: the technical report gains a **Test coverage**
    appendix, per target (PDF, Word, JSON; both languages). A case that is
    not listed as tested was not tested: silence there is not a pass.
  - **Two things this corrected.** A destructive class now leaves a coverage
    entry like a check's — that it ran to the end, what it sent, and the
    places it attacked — so a later destructive scan that attacks the same
    place and finds nothing can say its finding is *no longer observed*;
    before, every such finding stayed *not re-checked* for ever. And a report
    says "non-destructive testing" only when none of its scans carried the
    destructive authorization.

- **Pentest rounds** *(done)*: a person tests an application in passes — look
  at it, try what the look suggests, try again what the answers suggest. A
  **pentest** of a target is that, as a chain of scans (`api/app/pentests.py`,
  **Pentest** on a target's page). Each round is an ordinary scan: the gate,
  the plan, a person's approval, the queue and the kill switch are a scan's
  own, and nothing about a pentest starts one.
  - **Round 1 needs no design**: *Start pentest* plans a reconnaissance — a
    crawl (rendered in a browser where one is installed) and the Active
    checks. A crawl now keeps each page as it was asked for, query included
    (`scans.site_map`); until now only the path was kept, and a later scan
    could not go back to `/item?id=5`.
  - **Each later round is chosen from a fixed list** of families
    (`scanning/families.py`): reconnaissance, directories and sensitive
    files, network services, input tests, each destructive class, the
    engines. A family is made of what the engine already does; a name that is
    not on the list is not something a round can do, whoever wrote it. Each
    says what it does to the target, and what it needs — a family that
    cannot run (no destructive authorization, an engine that is not
    installed, no approved functions) is listed with the reason, not left
    out silently.
  - **The round designer** (`ai/agents/rounds.py`) proposes the next round
    from what the rounds found: the pages and their parameters, the forms,
    the approved functions, how each family ended, the findings, and the
    test cases still open — all of it fenced as data. It answers with
    families by key and pages and forms by the reference they were shown
    under; what names nothing is dropped and counted. It writes no address,
    parameter or value: those are the engine's, from its own crawl. It also
    says what it leaves for a person. Without a model, the built-in proposer
    gives every family that can run and has not been taken to its end — and
    stops when none is left, or one was cut short twice. A round can also be
    chosen by hand, from the same list (`POST /api/pentests/{id}/rounds`).
  - **Plans that combine and aim**: one plan can hold checks, input tests
    and classes together; `build_plan` takes the classes by name
    (`attack_only`) and the pages to go back to (`pages` — the target's own
    origin only, never in a plan that crawls). The classes are given those
    pages beside the base address, each asked for as the crawl asked for it.
    The two keys are where they were: without the project's destructive
    authorization a round holds nothing that changes state.
  - **One step, the same rules**: whoever holds both `ai:approve` and
    `scans:run` can read the exact plan a proposal makes
    (`GET /api/ai/proposals/{id}/plan` — it plans nothing and sends nothing)
    and then approve the proposal and that plan together
    (`POST …/approve-and-start`, a signed-in person only). The step carries
    the digest of the plan that was read: where the plan made at that moment
    is another, nothing is approved. Both decisions are audited as
    themselves. Where the approval policy asks for a second person, the
    proposal is approved and its plan waits for them, as any plan would.
    Approving a scan plan now goes through one function
    (`scanning/approval.py`) from both places.
  - **Coverage and the report**: the coverage matrix can be read for a
    pentest's rounds alone, which is what the designer is shown as still
    open. The technical report's method says the work ran in rounds, and its
    coverage appendix lists them: what each ran, when, and who approved it.
  - A pentest is closed by a person (`POST /api/pentests/{id}/close`), with
    a note of what was left; a target has one open at a time. What no round
    does — business logic, a flow of several steps, a role the scan does not
    have — stays on the coverage matrix as a person's.

- **Accounts and sessions** *(done)*: broken access control is what a manual
  test finds most, and a scan with one account cannot show it. A target can
  now have **further accounts** beside the one its scans run as
  (`api/app/target_identities.py`, **Login → Account** on a target's page):
  another role, or another user of the same role, each with a label and a
  **rank** (a higher number may do more).
  - **Kept as the target's own login is**: the same shapes (header, cookie,
    key, form or JSON login, two steps, a one-time code), the secret
    encrypted, never returned, never audited, masked before any model
    (`ai/redaction.py`) and in every log. Five at most. They need the edition
    that scans signed in. Nothing else uses them: the checks, the crawl, the
    input tests, the destructive classes and the engines run as the target's
    own account, as before.
  - **One client, another account**: `ScopedHttpClient.request(…, session=)`
    sends a request as one of them — the same scope, rate, budget, kill
    switch and log; its answer is never taken for the scan's session being
    lost. The log says who each request was sent as.
  - **Access matrix** (check `access_matrix`, Active and above, GET only;
    `scanning/access_matrix.py`): the site is crawled once as each account
    and once as nobody; then the pages one account was shown are asked for
    as the accounts below it, as accounts of the same rank, and with no
    session. A leak is filed when the answer holds what makes the page that
    page — what it has beyond the navigation, read twice to know what stays
    put — and a made-up address does not get the same: *page behind the
    login served without a session* (CWE-306), *page of a higher account
    served to a lower one* (CWE-862), *page of one account served to
    another* (CWE-639). Pages are told apart by path and query. Where
    neither the address nor the page says whose it is, the finding is a
    lead at low confidence for a person to confirm. With one account, its
    pages are still asked for as nobody.
  - **Session handling** (check `session_management`;
    `scanning/session_checks.py`): with a session of its own, signed in a
    second time so that the scan's is left alone — whether signing in issues
    a new session (CWE-384); whether the session is still accepted after the
    target's own logout link, or the logout address its settings name
    (CWE-613); for a login with a one-time code on a step of its own,
    whether the signed-in page answers before the code (CWE-304); whether
    the logged-in check of one account, asked with every credential of its
    session replaced by nothing, a made-up value and 8,192 characters, still
    serves the signed-in page where no session is refused — a server that
    fails open (CWE-636, OWASP Top 10:2025 A10;
    `scanning/session_malformed.py`). Tokens are
    read offline: no signature, a signing secret from a short public list,
    no expiry. What cannot be told — no logged-in check, a check a visitor
    without a session passes, no logout address — is said, not guessed.
  - **In a plan**: both checks are planned only for a target with a login.
    The plan names the accounts it will ask as and counts their crawls and
    logins; a plan is for the accounts it was made with — add or change one
    and it is planned again. Their findings are looked for again by a scan,
    not by Retest: one finding's retest has neither the accounts nor what
    each is shown. The coverage matrix names them under authentication,
    authorization and session management.
  - **Not built yet** of what was planned here: user-name enumeration at
    sign-in and the limit on repeated one-time codes (both would send wrong
    sign-ins, and need both keys).

- **Input boxes II** *(done)*: the input tests asked a server to keep the
  rules a page's *markup* states, and sent the forms a *browser* sends. A
  single-page application has neither: its rules are in its script, and its
  script sends its forms. Both are now tested, with the scan's browser as a
  witness that sends nothing.
  - **Rules only a page's script knows**
    (`api/app/scanning/input_tests.py`, tests `script_required`,
    `script_too_short`, `script_too_long`): where the markup states no rule,
    the page is asked. The scan's browser opens the form's page, fills it
    with the valid values, types one test value into its field and has the
    form submitted **with every way out closed** — each request the page
    then makes is stopped in the browser (a GET as well), and the browser's
    own sending of the form is cancelled (`render_page.cjs`, `probe`). A
    page that sends the form with the valid values and not with the test
    value refuses that value; what it shows beside the field is its reason.
    Only a value the page was seen to refuse is sent to the target — by the
    engine, like every other test. Taken by the server, it is the finding a
    stated rule gets (*server accepts values the page refuses*, CWE-602),
    with the page's own words in it; a value the page takes as well is
    listed as not sent. A finding that rests on what a page said is looked
    for again only by a run that asked the page again.
  - **A lead becomes a rule broken**: zero for an amount, twenty digits, an
    impossible date — values the markup has no rule against were filed as
    something for a person to look at (CWE-1284). Where the page's script
    refuses the value and the server takes it, that is now the same CWE-602
    finding: the application's own page says the value is not allowed.
  - **Forms a page's script sends** (`api/app/scanning/script_forms.py`;
    both keys, as for any form that is not sent by GET): the browser fills
    the form with the engine's values and submits it once; the request its
    script makes is handed back — method, address, headers, body — and
    **stopped there**: the browser sends nothing that is not a GET, and this
    is no exception (`render_page.cjs`, `capture`). The engine then sends
    that request itself, through the scan's one client: once as captured and
    once per test with one field changed. Where each field went is found by
    the value typed into it, whatever the script called it and however deep
    in a JSON body it put it; a number stays a number where the value is
    one. The header a script adds (a token it read from the page, the mark
    of a scripted request) is sent again; the cookie is the scan's own.
    Findings are filed at the address the request goes to. A script that
    sends nothing, sends to another site, or changes a value on the way is
    said so, and that form, or that field, is not tested.
  - **Which forms a script sends** is the browser's to say. A form that
    names no address looks, in its HTML, like one sent to its own page — and
    is exactly what a form handled by script looks like. A rendering crawl
    now notes what listens for a form being submitted (a script every page
    starts with, which changes nothing the page does), and a form that
    names no address and is listened to is its script's to send
    (`api/app/scanning/inputs.py`). Where that guess is wrong — submitted,
    the browser sets off for the form's own page by GET — the capture says
    so and the form is tested by GET, as any such form.
  - **A page that answers its own form with itself has accepted nothing.**
    Without a browser, such a form is still sent by GET to its own page;
    the server, which never reads it, answers a broken value as a valid
    one — with the page — and that was read as *accepted*. Where the answer
    to the valid submission is the form's page exactly as it stood, the
    tests of its rules are now inconclusive, and say why.
  - **In a plan**: both are named in the plan a person approves — how many
    tests ask a page, how many forms a script sends, how many pages the
    browser may load (each request of which is the scan's, counted in its
    estimate) — and neither is planned without a browser on the scanner.
    The tests of script rules are proposed for any form; a form its script
    sends waits for the project's destructive authorization like every POST
    form. A browser that does not start costs these tests, which say so, and
    nothing else.
  - **Found on the way**: Chromium was started with `--no-zygote` whether
    or not its sandbox was kept, and with the sandbox kept it refuses to
    start that way — so rendering only ever worked with
    `RS_RENDER_NO_SANDBOX=true`. The flag is now passed only without the
    sandbox.
  - **Not built** of what was planned here: sending back, changed, a
    property the server's answer shows and the form does not offer
    (CWE-915). On the scan's own account a hit there cannot be put back
    with any certainty, and the plan kept blind guesses (`role=admin`) out
    for the same reason.

- **Reach** *(done)*: a test is only as wide as what it is given to test.
  Three ways a target's functions now reach the Function Catalog, one more
  thing a scan does with them, and a login for the applications a request
  cannot sign in to.
  - **Request bodies** (`api/app/specs/parsers.py`): an OpenAPI
    `requestBody` (JSON or a form; Swagger 2's `body` and `formData`) and a
    Postman request's body are read for their fields — each with its type
    and the rules the specification states for it: required, a range, a
    length, the choices offered, a format. References are followed inside
    the document only, a few steps deep, never in a ring; a field named by a
    path (`ship.city`) is a property of an object in the body. A field
    named for a secret (a password, a token, a card number) is marked as
    one, and the example a document gives for it is not kept. A body whose
    fields are not stated — a file, free-form JSON — stays the one parameter
    called `body` it always was.
  - **A browser's recording** (HAR, `parse_har`): export the recording of a
    session on the target from a browser's developer tools and upload it
    under **Function Catalog → Upload file** (it is sent in pieces; 40 MB).
    It is read for the requests to the target's own host: one function for
    each method and path, a path segment that names an object (a number, a
    UUID, a long hexadecimal id) taken as a placeholder. Kept of a request:
    its method, its path, the names of its query parameters and of the
    fields of its body with their types, and whether it was sent signed in.
    **Not kept: any value** — of a parameter, a field, a header, a cookie —
    nothing of an answer, and not the file. Its functions wait for a
    person's approval like any other's.
  - **A specification the scan itself was served**: the API-exposure check
    that reports `/openapi.json` now keeps the document when it is the
    machine-readable description itself (`scans.found_spec`, the scan's own
    secrets masked). The scan's detail offers **Send to Function Catalog**
    (`POST /api/scans/{id}/found-spec/import`): it is read as an uploaded
    specification is, and nothing is asked of the target for it again.
  - **Functions that write** (`api/app/scanning/api_attacks.py`; both keys,
    a class of its own, *API input validation*, planned only for a scan
    scoped to functions): a function sent by POST, PUT or PATCH whose
    specification states its body is sent a body made to that
    specification, and then one body per stated rule with that rule broken
    — a required field left out, a number past its range, a text past its
    length, a choice not offered, a value of another type. Answered as the
    valid body was, the rule is not kept: *API function accepts values its
    specification forbids* (CWE-1284 for a quantity or a length, CWE-1287
    otherwise; Medium where the rule is one of the business). A database
    error or a 5xx is filed as what it is. The SQL-injection and
    command-injection classes write their values into up to two free-text
    fields of the same body.
    - **Each request does what the function does**, and the plan says so.
      Twelve functions a run, twelve rule tests a function. Where the same
      path can also be read (a `GET` among the approved functions), it is
      read first: the valid body is what it showed — so that it changes
      nothing — and the same body is sent once more when the tests are
      done. Where it cannot be read, the stage says that what was written
      stays.
    - **Never sent**: a DELETE; a function whose path names an object
      (`PUT /orders/{id}` — whose order?); a sign-in (brute force's); a
      function named for what it does; and, on a scan that signs in, one
      whose body takes a password or another secret — it would set the
      scan's own.
  - **A login the scan's browser signs in to** (login method *Sign in with
    a browser*, for the target's own account and every further one;
    `api/app/scanning/auth.py`, `render_page.cjs` `login`): for a login a
    request cannot replay — a page built by script, a token kept in the
    page instead of a cookie, single sign-on. The scan's Chromium opens the
    login page and types the user name, the password and, where a page
    asks, a one-time code (TOTP), each into the field made for it — on one
    page or a page each, up to five — and sends the form by its own button.
    The session it is given is what the scan then carries: the cookies the
    target set, and the `Authorization` header its pages send once signed
    in. The built-in checks, Nuclei and ZAP use it as they use any session;
    lost, it is signed in to again.
    - **Every request of the login is the scan's**, asked first, one at a
      time: scope, window, rate, budget and kill switch as for any other.
      It is the one thing the browser does for which a POST is sent —
      signing in is authorized, as for a form login — and a POST is sent
      for nothing else. Neither the password nor the session is in the
      request log, a finding, or anything a model is shown.
    - **Sign-in hosts** (single sign-on): the hosts beside the target's own
      that the browser may reach while it signs in are named in the login's
      settings — exactly, with a port where the sign-in is not on 443, five
      at most, no wildcard. They are reachable **by the login browser, for
      the login, and by nothing else**: the scan's own scope does not
      change. Every plan names them, setting them is audited by name, and
      what the scan writes down of a request there has no query — which at
      a sign-in host carries the codes of the exchange. A login that tried
      a host nobody named says which.
    - **A recorded login** (`api/app/scanning/login_steps.py`): for a login
      that cannot be found by looking at its pages, record signing in once
      (Chrome DevTools → Recorder → export as JSON) and choose the file.
      Only plain steps are taken — go to an address, click, type, a key,
      wait for an element; a step that runs script (`waitForExpression`,
      `customStep`) refuses the recording. **What was typed while recording
      is not kept**: a value typed into a field named for a password or a
      code, or equal to the login's password or user name, is stored as a
      placeholder and filled in from the login's own settings when the step
      is repeated.
    - **Test login** shows what the browser did, step by step — where it
      typed what kind of thing, never what — and the hosts it was refused.
    - **What a browser cannot answer by itself** is said, not worked
      around: a CAPTCHA, a code sent by SMS or e-mail, a push approval, a
      passkey, an identity provider that turns automated browsers away.
      Such a login is given no session, and the scan does not start signed
      out pretending otherwise.
    - A page of a rendering crawl that keeps its token in the page's own
      storage is still rendered without it: the scan adds the session to
      every request the page makes, but a script that looks in its storage
      first may show its sign-in page instead.

- **Full active scan** *(done)*: ZAP read what a site gives away; it can
  now attack it — with both keys, and held to what the plan hands it.
  - **Both keys, asked for by name**: **Have ZAP attack (active scan)**
    under ZAP in the scan dialog (`zap_active`), offered only with
    destructive testing switched on and the project's authorization for it;
    asked for without them, the request is refused, not turned into a
    passive scan. In a pentest it is a family of a round (*ZAP active
    scan*). It needs the editions that carry ZAP and destructive testing.
  - **ZAP attacks what the plan lists, not what it finds**
    (`api/app/scanning/zap.py`, `Active`): its spider does not run. The
    scan's own client reads the pages of the run — the base address, the
    pages a crawl or an earlier round found, the approved functions — and
    hands ZAP one request for each page and for each form and link a page
    offers, as a browser would send it (150 at most). ZAP's active scanner
    then writes its values into the parameters of exactly those requests:
    of the address and of the body — not of the path, a header or a cookie,
    where the session is. A login, a form that sends a file, a logout, an
    excluded path and anything named for what sending it does are not
    handed over: the rules the built-in attack classes keep
    (`attacks.points_of`), kept in one place.
  - **Only vetted rules run** (`api/app/scanning/zap_rules.py`): the policy
    handed to ZAP switches every rule off and then switches on a list of
    52, by id — injection into a parameter (SQL, NoSQL, commands, code,
    templates, XPath, XXE, LDAP, CRLF), path traversal and file inclusion,
    reflected cross-site scripting, redirects, a few known server flaws,
    and read-only requests for what a server gives away. A rule a newer ZAP
    adds does not run until it is on the list. **Never run**, whatever is
    switched on: rules that try to exhaust or crash the target, read memory
    out of it, send DELETE or PUT, upload files, or need a service outside
    the target — each listed with why. **Off unless an Admin switches it
    on** (Scan configuration → *Run ZAP's persistent cross-site-scripting
    rules*): persistent XSS, which leaves script text on the target. The
    switch and the list of ids are frozen into the plan, and the plan prints
    them. The ids and names are those of ZAP's published alert list, not
    written from memory.
  - **Findings** of an active rule are filed per address and parameter,
    under the parameter's own name, with what ZAP sent — so a weakness a
    built-in class also found at the same place is the same finding, not a
    second one. A passive rule stays one finding with the pages it fired on.
  - **What the plan says**, before anyone approves: that ZAP attacks, what
    it is handed and what is left out, that a form sent by POST is sent
    many times and what it creates stays, the rules by id, whether
    persistent XSS is among them, the rate and the time limit (*ZAP active
    time limit*, 30 minutes by default) — and that inside HTTPS the scope
    proxy sees which host ZAP talks to, not which path, so the excluded
    paths bind ZAP through its own configuration.
  - **Afterwards**: a scan that signs in asks its logged-in check once
    more. A session that did not survive the attack is said, and the run is
    not a whole one: what ZAP attacked after that, it attacked signed out.
  - **Proven in CI, not here**: the plan's schema and the rule ids come
    from ZAP's documentation, and the tests put a script in ZAP's place.
    The check that runs the image's own ZAP with an active plan against a
    small vulnerable server is `.github/smoke-zap`.
  - **Not built** of what was planned here: a count of ZAP's requests from
    its own statistics. (ZAP's fuller report, with the request and answer of
    each alert, is read since *Proof*, below.)
  - **What the real ZAP showed** (2.17.0, run outside CI): the plan and the
    vetted policy are accepted and behave as described here. It also prints
    each request it could not make twice — where it happened and in the
    summary that ends its plan — and both lines had been counted, so that one
    failed address read as two. They are counted once now.

- **Proof** *(done)*: a finding's evidence was a few lines its check wrote.
  A client's own tester needs what was sent and what came back — to see the
  finding, and to send it again. Each finding now keeps the request and the
  answer that showed it (`api/app/scanning/exchanges.py`,
  `finding_exchanges`).
  - **What is kept**: up to three exchanges a finding — the one that showed
    the weakness, and where a check compares, what it was compared with —
    each saying which account sent it. A check names its proof where the
    order of its requests would not (the access matrix: what the other
    account was answered, and the owner's own page). Where a check names
    none, the run attaches the last request that check made at the finding's
    address, or the page of the run's own cache it read, and says that this
    is what it is (*the check's last request here*), not proof by name.
  - **Masked before it is stored**, never after:
    - headers that carry a session (`Authorization`, `Cookie`, `Set-Cookie`,
      key headers) are masked whatever they hold — a cookie's name and a
      scheme stay, since a replay needs to know which;
    - everything else passes the two passes evidence passes: the client's
      mask and the shared redactor. The client's mask is every account's
      secrets — a scan's findings were masked with the scan's own session
      only until now, though a check may ask as another account — as they
      were when the request was sent *and* as they are at the end of the
      run: a session renewed since is no longer in the mask, and was in the
      answers of its time;
    - the mask now also holds the parts of a stated secret that are secrets
      by themselves (the token in `Bearer <token>`), as the mask for model
      input already did;
    - an address and a form body are masked a pair at a time, so that one
      `token=` does not cost every parameter after it.
    A test seeds each account's session into the address, a header, the body
    and the answer of a request sent as it, and fails if one is stored.
  - **Cut to size**: a request body to 8 KiB, an answer to 16 KiB (around
    what matched, where the check says what did), headers to 4 KiB, and
    24 MiB a scan. The newest scan's proof replaces an older one's; nothing
    accumulates.
  - **A retest keeps its own**, beside the scan's: what it asked at the
    finding's address and what it was answered, whichever way it came out. A
    finding closed as fixed has a before and an after.
  - **ZAP's findings** carry the request ZAP sent and the answer it got: its
    report is now the one that holds them (`traditional-json-plus`), tried
    against ZAP 2.17.0.
  - **Screenshots** (`finding_screenshots`; a project's *Keep screenshots*,
    **off unless switched on**): where the scan's browser witnessed a
    finding — a page refusing a value the server then took, a script seen to
    run — it hands back one JPEG of the page (300 KiB at most; nothing is
    asked of the target for it). Password fields, and any text equal to a
    secret of the run, are blanked in the page first. That is best effort: a
    picture cannot be masked the way text is, and a page may show a name or
    an address — which is why a manager has to ask for them, and the switch
    says so.
  - **Where it shows**: on the finding (**Proof**: request, answer, a `curl`
    line with the session left masked for whoever replays it, a HAR file,
    the screenshot; `GET /api/findings/{id}/proof`, `…/proof.har`,
    `…/screenshot`), and per finding in the technical report — PDF and Word
    print the request and the answer cut to what a page holds, JSON carries
    all that was kept. SARIF stays without evidence. No model is shown any
    of it.
  - **Not built** of what was planned here: the request and answer for a
    finding of Nuclei's at the scan that found it (Nuclei runs with its raw
    output off in a scan — an answer can be megabytes — so only its retest
    keeps both, as text, as before); and a screenshot of a form its script
    sent.

- **Objects of another account** *(done)*: the access matrix asks for
  pages. An API has objects under a function (`GET /orders/{id}`), and what
  goes wrong most in one is that the function checks who is asking and not
  whose object it is — the first entry of the OWASP API Top 10. The same
  question is now asked of a target's approved functions
  (`api/app/scanning/api_objects.py`).
  - **Reading** (GET only, no key needed; part of the `access_matrix` check
    when the scan has approved functions): for a function whose path names an
    object, an object of one account is found — in what the function's list
    shows that account, by the field that says whose each entry is, or by
    being in its list and in no other's; or, where the placeholder names the
    account itself (`/users/{username}`), by the account's own user name. It
    is read as its owner, twice, and then as the accounts of the same rank
    and below and as nobody. The same object served is the finding: *object
    of one account served to another* (CWE-639), *of a higher account to a
    lower one* (CWE-862), *without a session* (CWE-306). An object that is
    the asker's too (it is in their list, and nothing there says it is
    another's) is not asked for; one that is served to everyone and that
    nothing says is anyone's is not a finding.
  - **Writing** (both keys; part of the class *API access control*): for a
    function that writes to an object (PUT, PATCH), another account sends
    the owner's object **its own values** — what that other account's own
    object holds. The plan first had this as "the owner's own values, so
    that nothing changes"; that is not safe: a function that applies a write
    to *whoever is asking* would then write the owner's values into the
    asker's object. With the asker's own values, a function that checks
    refuses and nothing has changed; one that writes to the caller's own has
    written what was there; only one that writes to the object named in the
    address has written — and then the owner's object reads differently,
    which is the proof, and it is sent back what it held, as its owner.
    Where no approved function reads what the function writes, it is not
    sent: what cannot be read back can be neither shown nor put back.
  - **A function that sets a password** is sent, for one account, by another
    with the other's own password. If the first account then no longer signs
    in with its own, any account can take over any other (Critical); its
    password is set back and it is signed in again to see that it holds. If
    that fails, the run and the finding say in capitals that an account now
    has another's password. Only for accounts the scan signs in itself with
    a form or a JSON login, whose passwords differ.
  - **A DELETE** was never sent. It is now sent as another account — and
    only for an object this run made itself, as its owner, by an approved
    POST of the collection. Refused, the object is removed by the one who
    made it. Nothing that was there before is removed, and where no function
    makes such an object the DELETE is not sent and the class says so.
  - **Findings** name the function, the accounts by their labels and the
    fields of the object — no value of one. What is read, written and
    removed at one function are three findings (the method is in what each
    is filed under). Each keeps its proof: what the other account was
    answered, and the owner's own.
  - **In a plan**: the accounts are named, the functions that will be written
    to as another are listed, and the plan says in words what is sent, what
    is put back and what may be left wrong if putting back fails. A plan is
    for the accounts it was made with here too: add or change one and it is
    planned again. With one account the functions are still read as nobody,
    and the class says that nothing was written for want of a second.
  - **In a pentest**: a round is scoped to no function, so the account
    checks of its reconnaissance are handed the target's approved functions
    themselves — to read their objects as another account, and nothing else:
    no other check of the round is run on them and no class attacks them
    that the round did not choose.
  - **Bounds**: twelve functions read as another, six written to, three
    askers; the class's estimate allows for all of it.
  - **Not built**: an object named in a body rather than in the address; an
    object no approved function lists and that is not the account itself;
    and a write whose effect cannot be read back.

- **What a sign-in gives away, and a property nobody offered** *(done)*:
  four tests an earlier phase named and left unbuilt. Three are part of the
  class *brute force* and one of *API access control*; all need both keys.
  - **User names told apart** (CWE-204). The target's own sign-in — the form
    or JSON login the scan signs in with itself — is sent a wrong password
    for a user name that does not exist and for an account of the target,
    three times each, turn about. Answered alike within each and differently
    between them (status, where it leads, or its text with the name taken
    out), it tells an attacker which names exist. The account is the
    lowest-ranked further account, or the scan's own where there is none —
    the plan says which, in capitals when it is the scan's own. It is then
    signed in once, properly: a lock after three wrong passwords is found,
    and said in capitals. Time alone (three measurements) is filed as a Low
    lead for a person, never as the finding.
  - **One-time codes without a limit** (CWE-307), for a login whose code is
    a step of its own: a second session of that account signs in up to the
    code and sends ten codes that are not the right one — nor the one
    before or after it. All refused and the right one then still taken,
    nothing counts the attempts. A step that ends the login, answers 429 or
    stops taking the right code has a limit. A made-up code that is *taken*
    is its own, Critical, finding (CWE-304).
  - **A password reset that tells accounts apart** (CWE-204): one test, and
    off unless the target's scan settings name the reset form, the field
    the account goes in, and an account whose mailbox the tester owns. The
    form is sent twice — a name that does not exist, then that account — and
    the answers compared. **One reset mail is sent**, to that account; the
    plan says so and the scan reads no mail. Everything else about a reset
    (the token, the link, how long it lives) is in the mail, and a person's.
  - **A property the specification does not offer** (CWE-915), in two
    rounds so that the plan names every property that is sent. A scan that
    only reads (the access matrix check, on approved functions) reads one
    object under each function that writes to an object and keeps, with the
    scan, the properties it shows that the write's specification does not
    offer — names, no value — and which of them it would leave alone and
    why. A later plan with both keys lists up to three of them for up to
    six functions and sends only those: as the lowest-ranked further
    account, for an object of its own, one property at a time — a boolean
    that is off turned on, a number raised by one, a marker added to a text
    — reads the object, sends the property back what it held, and reads
    once more. A property that took the change and took it back is the
    caller's to set. For that moment the account holds what it was given;
    if it could not be taken back the run and the finding say so first.
  - **Never changed**: what says whose the object is (an id, an owner, a
    tenant), a secret, a time, a counter, a switch that could shut the
    account out (active, locked, verified), a boolean that is already on,
    and a text of one word — a role or a state, of which the test knows no
    other value. Those are named in the note for a person to try.
  - **Also fixed**: the default-password check kept only the scan's own user
    name out of what it guessed at; it now keeps every account's of the
    target out.
  - **Bounds**: 48 requests for the sign-in tests of one run, 90 for the
    properties; both are in the class's estimate.
  - **Not built**: enumeration through registration; a sign-in or reset form
    the target was not set up with (found on a page); the reset token and
    link; lock-out that begins after more than three wrong passwords or ten
    codes; a property sent to a function that *creates* (what it made could
    not be taken back); a property no object shows; the same for HTML forms,
    which show no object to compare.

- **A page built by script, opened signed in** *(done)*: a browser login
  took the target's cookies and the bearer token its pages sent, and the
  scan's own requests were signed in. The scan's browser was not: an
  application that keeps its token in the page's storage and looks there
  first showed the crawl its sign-in link and nothing behind it.
  - **The login browser hands over the page's storage** — `localStorage`
    and `sessionStorage` of the page the login ended on, only where that
    page's origin is the target's own (scheme, host and port): forty entries,
    16 KiB each, 128 KiB in all. What is over the limits is left and counted.
  - **The session keeps it** beside its cookies, in memory for the run, and
    counts it among its secrets: each value, and each text without a space
    inside a value that is a JSON document, is masked in the request log,
    in findings, in screenshots and before any model, as a cookie is. It is
    not written to the database.
  - **The scan's browser is given it**: a page of the target's origin is set
    each entry it does not hold, before its own scripts run. A page that
    renewed its token keeps the one it has. After the scan signs in again,
    the next page opened is given the new entries over the old.
  - The same browser reads script rules and script-sent forms for the input
    tests, so those see the signed-in page too.
  - **It sends nothing new**: the same GETs, now answered signed in.
  - **Where the login is tested**, the result says how many entries were
    kept, that a login ended on a page that is not the target's, and that
    the application has an IndexedDB database.
  - **Not built**: a session kept in IndexedDB (some identity libraries) —
    said where the login is tested; storage of a further account's login
    (the browser is the scan's own account's); cookies renewed in the
    browser's own jar after a new sign-in (its requests are made by the
    scan's client, which carries the new ones).

- **Flows** *(done)*: the business-logic part of a pentest was a person's
  in full — whether the last step of a purchase can be had without the one
  before it, whether a coupon is taken twice, whether the price the first
  step set is still the price at the last. No single request shows that. A
  recorded flow, run again with one thing wrong each time, does.
  - **Record.** A flow is recorded once in Chrome (DevTools → Recorder →
    export as JSON) and uploaded to a target (**Target → Flows**). It is read
    as a recorded login is: plain steps only, a step that runs script refuses
    the file, every address the target's own. What was typed is kept — it is
    the test's data, a test card included — but for a field named for a
    password, which is filled from the target's login.
  - **Learn** (both keys). A scan's browser, signed in, walks the flow once.
    Every request its pages make is asked of the scan's client first and
    sent for it, to the target's own origin only; one that changes something
    is sent, which is what walking means — **what the flow makes is made,
    once, and stays**, and the plan says so. What is kept is the *chain*:
    the requests that change something, and the reads a later one takes a
    value from. A value an earlier answer gave — a form's token, the number
    of the order — is kept as where it came from, not as what it was.
  - **Review.** A person reads the chain and marks what the tests may rest
    on: which request must not be left out, which may happen only once,
    which number an earlier step settled, and a few words the flow's end
    shows when it went through. Nothing is guessed where nothing is marked.
    Approving it is a signed-in person's, never a token's; learning it
    again or saying something else of it takes the approval back.
  - **Test** (both keys). The engine repeats the chain itself, with the
    values each run's own answers give it, and one thing wrong: a marked
    step **left out** (CWE-841), a once-only step **sent twice** (CWE-837),
    a settled number sent **lowered, as zero and negative** (CWE-472), and a
    once-only step sent **twice at the same instant** (CWE-362). First the
    flow is run unchanged; where that does not end in what the reviewer
    called success, the flow is one the engine cannot repeat, and it says
    so and tests nothing.
  - **What counts.** A step left out, or a value changed, is a finding when
    the flow still shows its success — and, for a value, when its end shows
    other figures than unchanged: a server that sets the value aside is not
    reported. A step sent twice is a finding when the page it leads to
    shows other figures after the second than after the first; sent at the
    same instant, when it shows other figures than after one alone — and
    not judged where the page did not start from what it started from when
    the flow ran clean.
  - **The plan lists every request of every test**, in order, and a run
    sends those and no others (beside the looks the scan's client takes in
    every scan at where a redirect leads). A flow reviewed again after its
    plan was made is not what the plan was for: that scan sends nothing.
  - **The pair** is the one place a scan sends faster than its rate: the two
    are vetted, counted and logged as two requests, and the scan waits two
    intervals before they leave together. Three pairs a scan.
  - **What cannot be put back.** A flow that places an order places one each
    time it runs: the plan says how often, in capitals, and nothing of it is
    taken back. A run that does not go through — a sound shop refusing the
    order that was not paid — is brought to its end as recorded, so that no
    basket or unpaid order is left half done; where that fails, the run says
    so in capitals and stops testing.
  - **Bounds**: eight requests that change something in a flow, one flow a
    scan, sixty such requests in a scan's tests; what does not fit is named
    in the plan as left out.
  - **Not built**: reordering steps; a flow whose requests carry something a
    page's script computes (a signature, a nonce) — the control run fails
    and says so; a body that is a file or another format; a value that is
    not a number; a limit of more than one use; flows across two accounts
    (an approver and a requester); flows in a pentest's rounds — a flow is a
    scan a person starts.

- **Indonesian regulators' rules** *(done)*: a finding could be mapped to
  PCI DSS, ISO 27001 and OWASP ASVS / MASVS. A bank's auditor asks about
  OJK's rules, a payment provider's about Bank Indonesia's, and both about
  the personal data protection law.
  - **Three frameworks join the catalog** (`api/app/compliance.py`): OJK's
    rules for commercial banks (POJK 11/POJK.03/2022, SEOJK 29/SEOJK.03/2022,
    POJK 21/2023), Bank Indonesia's for the payment system (PBI 2/2024, PADG
    24/2024, PBI 23/6 and 23/7/PBI/2021, and the national open payment API
    standard SNAP v1.0.2), and UU 27/2022. **Each control is cited by the
    article, section or annex it was read in** — in the regulator's own
    published text, on 21 November 2026 — and each framework says which
    instruments those are and where they are published. Titles are our own
    words, in English and in Bahasa Indonesia.
  - **By weakness class, coarsely — because the rules are coarse.** They say
    that code must be written securely, access managed, data protected and
    testing done; not what a test must find. A flaw in how an application
    was written bears on the duty to code securely, whatever the flaw. The
    data protection law is suggested only for a finding classed as exposing
    personal data. Five provisions are in the catalog and suggested for no
    class, because whether they apply depends on what the application is:
    two factors for a financial transaction, SNAP's three sections (a
    payment API), and unlawful processing.
  - **A project chooses its frameworks** (Project → Compliance): a bank is
    not a payment provider, and a mapping to rules that do not bind the
    client is noise. A project that chooses nothing is held to the four the
    catalog always carried, so nothing changes for it. The Compliance agent
    is shown the chosen frameworks' controls and no other's, and a control
    of another framework that a model names is dropped.
  - **Reports** list what was mapped among the chosen frameworks, titled in
    the report's language — the 82 controls that were there before now have
    Bahasa titles too. The technical report says under which provisions a
    periodic security test is due (for a bank, POJK 11/2022 Ps. 24 and
    SEOJK 29/2022 VII; for a payment provider, PADG 24/2024 Ps. 29 and the
    yearly test by a registered independent auditor of PBI 23/6 Ps. 71 and
    23/7 Ps. 88), with where the rules were read.
  - **For a bank, an annex in OJK's reporting format** (PADK OJK 1/2026,
    Format 3.2.14): scope, purpose and method; findings with their
    criticality and follow-up status; supporting information. A draft to
    lift into the yearly report: what only the bank knows — whether an asset
    is development or production, what a finding means for the continuity
    of its business — is marked for the bank to state.
  - **It sends nothing.**
  - **Not legal advice**, and the catalog says so: have someone who holds
    the regulations read it before an assessment relies on it. Which of the
    2021 payment regulations' provisions survive PBI 10/2025 (in force since
    31 March 2026) was not settled by reading them; they are cited as "in
    force as far as not in conflict".
  - **Not mapped**: PP 33/2026 implementing the data protection law (not in
    force until 16 January 2027), POJK 34/2025 for rural banks (from
    mid-December 2026), and the rules for non-bank institutions, lending
    platforms and digital-asset traders. The annex is in the HTML and PDF
    technical report, not in the DOCX.

- **Audit pack** *(done)*: an auditor asks five things of a security test —
  was it authorized, who decided each step and when, what was tested, what
  was found, and what became of it. Every answer was in the database, and
  nowhere a person could be handed.
  - **One zip per project** (`GET /api/projects/{id}/audit-pack.zip`, in
    English or Bahasa Indonesia; Project → Reports → Audit pack):
    `01-authorization` — the Rules of Engagement as uploaded, who signed and
    uploaded it, the window, each grant, every change to the project;
    `02-targets` — how ownership was verified, every attempt, the letter,
    and the login by kind and account labels; `03-scans` — each scan's plan
    as approved, who asked for it, who approved or rejected it and when,
    what ran and what it could not do, pentests, and AI proposals with who
    reviewed each; `04-coverage` — the coverage matrix and each mark a
    person made; `05-findings` — the tracker, and each finding with its
    history from the audit log and the request and answer kept as its
    proof; `06-reports` — the newest report of each kind, as generated;
    `07-audit-log` — the project's audit entries with their hashes.
  - **A manifest** lists every file with its SHA-256 and says whether the
    audit chain verified when the pack was made; `index.html` (and a PDF
    where the renderer is installed) says the same for a person.
  - **Making one is audited**, with the hash of its manifest: a pack shown
    later can be told from one that was changed.
  - **Built when asked for, not stored**: with documents and proof it can be
    large, and a stored copy would go stale.
  - **No stored secret is in it**: a target's login is its kind and its
    accounts' labels; evidence and proof are as stored, masked.
  - **Who may have it**: whoever may generate reports *and* read the audit
    log, under the reports key — it carries the project's audit entries.
  - **It sends nothing.**
  - **A limit, said in the pack too**: the audit chain is one chain for the
    installation. A project's entries are part of it and cannot be verified
    alone; the pack carries each entry's hashes and the result of verifying
    the whole chain at that moment.
  - **Not built**: a signature over the pack (the manifest's hash in the
    audit log is what vouches for it); request logs of scans (they are
    large, and kept with the scan).

- **iOS apps** *(done)*: a mobile app target was an Android app. A bank
  ships two apps, and the other one was not looked at.
  - **An IPA is analysed as an APK is** (`api/app/ipa/`): uploaded to the
    same place (Add targets → Mobile app, or the app's own page), read from
    its file within the same bounds, never installed or run, and it sends
    nothing. The app becomes a target addressed `ios://<bundle id>`: an
    Android app and an iOS app of one name are two targets, and a build of
    one is refused on the other. Its findings are stored, tracked build to
    build and reported like an APK's.
  - **What is read**: `Info.plist`; `embedded.mobileprovision`; the
    executable's Mach-O header, load commands and the entitlements in its
    signature (a fat file by its ARM slice); every other file of the bundle
    for credentials and addresses, with the scanners the APK analysis uses;
    the frameworks bundled, with their versions.
  - **Thirteen rules in six checks**, each with its CWE, its OWASP Mobile
    Top 10 (2024) category and its MASVS control: App Transport Security
    switched off, for web views, per domain, or with an old TLS version;
    a custom URL scheme; the Documents folder shared; an iOS version Apple
    no longer updates; a build that can be debugged (`get-task-allow`) or
    signed with a development profile; an executable that is not
    position-independent, has an executable stack or no stack canaries;
    credentials in the bundle. A domain that is one of the project's own
    targets is rated higher than a third party's.
  - **Advice in the report's language**: each rule has its first step, its
    fix and the command that checks the next build, in English and Bahasa
    Indonesia.
  - **MobSF** reads an IPA too. Its iOS report has another shape than its
    Android one — read from MobSF's source, not from memory — and is read
    as such: transport security grouped by kind of exception, what the
    executable's strings and entitlements say, the protections of the
    executable and of each bundled library. What a built-in rule said
    already is noted on that finding and not filed twice.
  - **The AI review** has no decompiled code to read for an iOS app. It
    reads what the analysis read: the property lists, the entitlements and
    the strings of the executable, grouped by subject, masked. The agent is
    told that a string is not a line of code, the built-in proposer never
    gives more than low confidence, and a finding approved from it says
    that nothing was decompiled. As before, it only proposes.
  - **What an encrypted executable means**: a build downloaded from the App
    Store has its code encrypted. Its strings, symbols and protections
    cannot be read; the checks that needed them are marked *incomplete* —
    not clean — and the analysis says to upload the build the team made.
  - **Not built**: nothing decompiles or disassembles an iOS app, so there
    is no review of its code as there is of an Android app's; the iOS rules
    cannot be switched off or reclassified under Scan configuration → APK
    rules; bundled frameworks are listed but not matched against the CVE
    feed; app extensions and watch apps inside the bundle are searched for
    credentials but their own `Info.plist` and executables are not judged;
    an `.xcarchive` or an App Store link is not taken — only an IPA. MobSF's
    iOS report was read from its source and tested against a report of that
    shape, not against a running MobSF.

- **Benchmark** *(done)*: nothing said how much of what an application has
  RiftScope finds. A number a buyer can check is worth more than a claim.
  - **One command** (`tools/benchmark/run.py`, with `stack.sh` for a
    RiftScope to run): it starts deliberately vulnerable applications in
    containers on loopback — VAmPI, DVWA and OWASP Juice Shop, each pinned
    by digest, VAmPI and DVWA also as a hardened twin — registers each as a
    customer would (Rules of Engagement, ownership verified by a second
    person, logins, both keys), runs a pentest of it in rounds, and holds
    the findings against a list of what the application is known to have
    (`tools/benchmark/truth/`). No gate is bypassed.
  - **The result is a document**: `docs/benchmark/scorecard.md`, written by
    the run and not edited by hand, with the run's findings kept under
    `tools/benchmark/history/`.
  - **A regression fails a check**: the run exits non-zero where it is
    worse than `tools/benchmark/baseline.json` — a weakness found before
    and missed now, more false reports, or a finding nobody has judged. The
    workflow `.github/workflows/benchmark.yml` runs it by hand and nightly.
  - **Every finding is judged**: one that matches no known weakness is true
    (found beside the list) or false only when a person said so, with what
    it was checked against (`tools/benchmark/adjudicated.yaml`).
  - **Three runs**, RiftScope's own checks and ZAP. Found, of the weaknesses
    in reach of a scan, and false reports:

    | Application | 21 Nov | 22 Nov, corrected | 22 Nov, with the three tests |
    |---|---|---|---|
    | VAmPI | 3 of 8 · 0 false | 5 of 8 · 0 | 7 of 8 · 0 |
    | VAmPI, hardened | 1 of 3 · 0 | 2 of 3 · 0 | 2 of 3 · 0 |
    | DVWA, low | 9 of 13 · 20 | 11 of 13 · 13 | 12 of 13 · 4 |
    | DVWA, hardened | 0 of 2 · 17 | 1 of 2 · 7 | 1 of 2 · 3 |
    | Juice Shop | 3 of 21 · 3 | 5 of 21 · 3 | 5 of 21 · 1 |

    61 more of Juice Shop's challenges are left to a person and are not
    counted. The scorecard is of the last run.
  - **What it still misses, plainly.** On Juice Shop, most of it: a
    single-page application over an API that publishes no description, so
    the checks that work from a function catalog have nothing to work from
    — another customer's basket, the administrator's functions, the role
    taken at registration, the negative quantity. Also there: markup its
    search route writes (a value in the fragment is not asked), the metrics
    and the logs, the unsigned token, the forged profile form, the fetched
    image, the old library. On DVWA: the brute-force exercise's own login
    form, which has no limit either — the limit is asked of the target's
    sign-in, not of a login form inside the application. On both VAmPIs:
    the token signed with a guessable word that is on no list of ours.
  - **One finding the last run lost, plainly.** Juice Shop's test password
    in its script counted as found in the first two runs — by a note of
    ZAP's about comments in that file, which named no password. ZAP's
    informational notes are no longer findings, and no check of RiftScope's
    own reads that password out of the script: it is missed, and was only
    ever found by where a note happened to sit.
  - **Its false reports, plainly.** What is left on DVWA is ZAP's: text of
    its README taken for an error page, twice, and a constant taken for a
    time. And one finding of RiftScope's own that is a question, not a
    claim — pages linked only after signing in and served without a session
    — to which the answer here is that they are public on purpose.
  - **The rule about tuning**: the engine is not changed to raise a number
    here without that being said. `tools/benchmark/tuning.yaml` lists each
    change the benchmark led to, and the scorecard prints it — the two
    entries below this one say what each was. The first two were
    corrections that apply to every target: the client that keeps
    connections open no longer keeps cookies, and a pentest's account
    checks are handed the approved functions. (VAmPI stood at 1 of 8 on the
    first run: the object checks built since found the other two, and a
    pentest reaches them because of the second change.) No check was
    fitted to these applications.
  - **What it cannot say**: these applications are built to be broken into.
    A rate here is not a rate to expect on a real application, and three
    applications are not a sample.
  - **A target that cannot be run** does not take the run with it: the
    others' results are stored, the run says which is missing and fails,
    and such a run cannot be made the baseline.
  - **Not built**: more targets (crAPI, WebGoat); Nuclei in the run (it
    was not installed where this ran, and the scorecard names the engines
    that were); a comparison with other scanners.

- **What the benchmark corrected** *(done)*: the first scored run showed
  where the engine was wrong and where it never looked. Each change below is
  general — none is fitted to the three applications — and each is in
  `tools/benchmark/tuning.yaml` with what showed it.
  - **A user name that is a word** no longer makes a page somebody's. The
    access matrix took a page for its account's own when the account's name
    occurred in it; an account called `admin` so owned every page that said
    "admin", each rated a serious leak. A name counts as a word of its own,
    and not at all when any page might hold it. Pages nothing says are
    somebody's, served without a session, are one finding to go through.
  - **A pentest of an API** can plan SQL injection, command injection and
    the default sign-ins: each had a function for an API's functions that
    only a Focus scan reached.
  - **An account given with a default password** is reported from the login
    the scan was given, without a request. The default sign-ins are never
    guessed at for the run's own accounts, so it went unsaid.
  - **Error pages of more stacks** are recognised (Node, SQLite, Go, Rails,
    Django, Laravel, PostgreSQL, SQL Server), and **a script policy** that
    lets in a host anyone can publish on — a paste site, a package mirror,
    every site of a hosting platform — is weak.
  - **The folders a `robots.txt` keeps robots out of** are asked for a
    listing: ten at most, GET only.
  - **Markup a page's own script writes** (DOM-based XSS) is looked for in
    the scan's browser: a page is loaded with a script in a parameter the
    crawl saw it take, encoded as a browser would send it, to see whether
    the page writes it into the document. GET only; twelve pages a run, two
    parameters a page. A script that ran is a finding; one that did not is
    no claim.
  - **False reports, gone through one kind at a time.** A form another
    site sends counts as taken only where what it sent is shown back, as the
    valid submission's was: a page that answers a forged post with itself
    and keeps nothing was taken for one that took it. What ZAP itself rates
    as information and no risk is listed with the scan and is no longer a
    finding. A pause ZAP reports is asked again by the scan's own client,
    twice with ZAP's value and twice without; one that is not there again
    was a slow answer, is not filed, and is named with the scan.
  - **Not built**: a value read from the fragment (the route of a
    single-page application) is not asked, so Juice Shop's search page stays
    missed; the list of well-known token secrets was not lengthened by the
    one word VAmPI signs with; functions are not proposed from what the
    scan's browser saw, which is why an application with no API description
    is mostly out of reach of the checks that work from a catalog.

- **Three tests that leave something behind** *(done)*: each sends something
  new under both keys, and each was agreed before it was built. The plan a
  person approves says what each sends and what it leaves, in capitals where
  it cannot be undone.
  - **Wrong passwords in a row** (class *brute force*, CWE-307): a further
    account of the target — never the scan's own, and only where there is
    one — is sent ten wrong passwords and then signed in properly. Each
    answered as the first and the right one still taken: nothing limits
    guessing at that account. A sign-in that begins to answer differently, or
    no longer takes the right password, has a limit and is no finding.
    *What it leaves*: where the limit is a lock, THE ACCOUNT IS LOCKED and
    the run cannot unlock it; it says which.
  - **SQL injection at the target's own sign-in** (class *SQL injection*,
    CWE-89): the sign-in is sent as a user that does not exist, with a quote,
    two quotes and a pause in each database's syntax written into the user
    name and then the password. An error that two quotes mend is a lead; a
    pause taken twice and not at zero is proof. *What it leaves*: failed
    sign-ins for no account. No condition is sent that could be true —
    nothing that could sign anyone in — and nothing is read out.
  - **A property a registration does not offer** (class *API access
    control*, CWE-915): where the scan is scoped to a function that
    registers, an account is registered as specified and up to two more with
    a property the registration does not state — what the first account
    shows of itself that says what it may do, failing that `admin` and
    `role`. An account that shows the property as it was sent was given it.
    Between the two, one registration is sent with a made-up password of
    seven characters, one of each kind (WSTG-ATHN-07, CWE-521): taken, and
    signed in with, it is a finding.
    *What it leaves*: UP TO FOUR ACCOUNTS STAY ON THE TARGET, one of them
    an administrator if the property is taken, and one with a password of
    seven characters if that is taken. The run names each, and the finding
    names the one to remove.
  - **Not built**: wrong passwords for more than one account, or more than
    ten; a limit counted per address rather than per account is not told
    apart from none; conditions at the sign-in, which is what would show a
    sign-in without a password — left to a person on purpose; registration
    functions that are not in the catalog (an application with no API
    description), and properties beyond the two tried. Of a password
    policy, only the shortest length is asked: a common or breached
    password, the account's own name, reuse and ageing are left to a person,
    since an account with a password anyone can guess would stay on the
    target.

- **Confidence before a release** *(done)*: what a customer is shown is what
  is established, the benchmark says how sure that is, and three things that
  were claimed and never run were run. Flow: `docs/scan-flow.md`, sections 9
  ("The calls a page's script makes") and 13.
  - **A lead is not a finding** (`api/app/triage.py`, `is_lead`). A finding
    is established when the engine was sure of it (high confidence), when a
    person wrote it down, or when a person took a decision on it. Everything
    else is a lead. A report's body, totals, risk rating, compliance tables,
    OJK annex and tracker carry what is established; the technical report
    lists the leads in a section of their own (`LEAD-001`…), the executive
    report and the closure letter say how many there are, the JSON export and
    the audit pack carry them under their own name, and SARIF — a report's
    and the CI endpoints' — gives each as a result of kind `review` with no
    level, so a build that fails on `error` does not fail on one. In the
    application a finding says whether it is a lead, and the queue shows the
    leads alone or what is in reports. Confirming a lead makes it a finding;
    marking it a false positive keeps the decision on record.
  - **Two kinds of ZAP alert are listed with the run, not filed**
    (`api/app/scanning/zap.py`, `_filed`): "Timestamp Disclosure", which
    fires on any run of digits that could be a date; and its two
    error-disclosure rules where the answer is a document the server hands
    out as text — a README that quotes an error is not an application that
    made one. An error page of the application is filed as before.
  - **The calls a page's script makes, kept for the catalog**
    (`api/app/scanning/seen_api.py`). An application drawn in the browser has
    no pages to read its functions from. A rendering crawl now keeps the
    shape of the calls it saw the pages' scripts make to the application's
    own API — method, path, the names of query parameters; no value, no
    body, nothing of an answer, and no guess at who a function is for — and
    of the writes a script
    tried, which the scan's browser never sends. `POST /scans/{id}/seen-api/
    import` (the scan's page has the button) sends the ones the Function
    Catalog does not hold yet to it, each *pending*: nothing is asked of the
    target, and nothing is tested until a person approves a function. No new
    license feature: it is part of Focus, as the import of a served
    specification is. Migration 0055.
  - **The benchmark measures what a report would carry**
    (`tools/benchmark/`). Two more applications: Gitea, which is not
    vulnerable on purpose — its answer key is empty and every finding of a
    run is judged — and DVGA, a GraphQL application. Every score now says,
    beside its totals, what a report would show with no person in between:
    the weaknesses an established finding showed, and the false reports
    among the established; more of the latter than the baseline fails a
    run. `--tag` stores a further run of the same engine and `--against`
    holds stored runs against each other: the scorecard lists what differs,
    and a score that differs from run to run fails.
  - **What a sound application corrected.** Gitea's first run reported two
    things a report would have carried with no person in between — both
    false, both fixed before this was released, both in
    `tools/benchmark/tuning.yaml`:
    - *A critical SQL injection.* The condition test read a page twice to
      learn what of it stays put; Gitea prints how long each page took to
      make, and a figure that read the same both times and differed for two
      false conditions in a row passed for a part of the page the database
      had removed. A condition a page seems to follow is now asked four more
      times — the page as it is, the condition true, the condition false —
      and must answer the same way every time
      (`api/app/scanning/attacks.py`, `CONFIRM_ROUNDS`).
    - *An API function "open to everyone".* The published description of
      Gitea's API, marked "for signed-in users" because the scan's browser
      was signed in when the page asked for it. A call the browser saw no
      longer says who a function is for.
    - And one lead less on applications built like it: a form with no token
      field is not reported where the page hands its script a token to send
      in a request header (`api/app/scanning/checks.py`).
    - DVGA corrected the GraphQL check: fields that run for a POST only
      answered every GET with an error, and the endpoint passed for clean.
      With both keys the fields are asked by POST; without, the run says
      they were not tested. And SQLite's syntax error is recognised where
      the text it stopped at holds a quote.
  - **What an application drawn in the browser corrected** (Juice Shop):
    - *Its views were never opened.* It keeps them in the fragment
      (`#/basket`) and names them by its router's attribute
      (`routerLink="/basket"`), which the crawl read as a path of the
      server. Where a page's anchors show its views are kept in the
      fragment, such a name is opened as the route it is; a page may open
      ten routes and make sixty requests (six and forty before).
    - *A finding a later round proved stayed "possible".* The
      reconnaissance suspected the search's SQL injection, the next round
      showed it, and the stored finding kept the first round's title and
      medium confidence — a lead, under the proof. A finding seen again by
      a check that is surer takes that check's title and confidence; seen
      again by one that is less sure, it keeps what it had
      (`api/app/scanning/runner.py`, `_refresh`).
    - *How it is signed in to matters.* A login replayed as a request signs
      the scan's client in, not its browser; the crawl's browser then opens
      every view as a visitor. The benchmark signs in to it by a recorded
      sign-in now, as a tester would set such an application up — which is
      configuration, not engine, and is said in `tuning.yaml` because it
      moves the numbers.
  - **The numbers, run three times** on the engine as it is now (RiftScope's
    own checks and ZAP; `docs/benchmark/scorecard.md` has every finding).
    *Found* is of the weaknesses in reach of a scan; *established* is what a
    report would carry with no person in between; the rest are leads.

    | Application | Found | of them established | False reports | of them established |
    |---|---|---|---|---|
    | VAmPI | 7 of 8 | 4 | 0 | 0 |
    | VAmPI, hardened | 2 of 3 | 0 | 0 | 0 |
    | DVWA, low | 12 of 13 | 9 | 4 (3 in one run) | 0 |
    | DVWA, hardened | 1 of 2 | 1 | 3 | 0 |
    | Juice Shop | 7 of 21 (5 before) | 5 (3 before) | 1 | 0 |
    | DVGA (GraphQL), new | 3 of 10 | 2 | 0 | 0 |
    | Gitea, the sound one, new | none to find | — | 2 | 0 |

    - *No false report is established*, on any of the seven, in any of the
      three runs. The ten that remain are leads: ZAP's reading of a page
      that quotes error messages and of forms whose token travels in a
      header, RiftScope's own question about pages served without a
      session, a translation file taken for a function.
    - *The three runs found the same weaknesses*, application by
      application, and the same findings were established each time. What
      differed: one false lead of ZAP's on DVWA came in two runs of three
      (its own condition test, on a page that prints how long a ping took —
      the mistake RiftScope's test made on Gitea and no longer makes), and
      ZAP files a header it finds missing at whichever page it happened to
      read first, so nineteen of its findings sit at another address from
      one run to the next. One of RiftScope's own — a search field that
      takes more than the page allows, on one of Gitea's pages, an
      informational lead — came in two runs of three. The scorecard lists
      each.
    - *What the new parts found that was on no list*: Juice Shop's
      `/rest/memories/`, called by its photo wall and linked nowhere, serves
      every author's e-mail address, password hash and two-factor secret to
      anyone.
    - *Still missed, plainly*: fourteen of Juice Shop's twenty-one in reach —
      among them what takes a write the catalog does not hold (registering
      as an administrator, changing a product, a negative quantity, an
      upload), what is behind a menu that is built when it is opened (the
      list of users), the cross-site scripting in its search route, its
      metrics and its access log, its open redirect and the library it
      ships; seven of DVGA's ten — its four mutations (a stored script, a
      fetch of any address, a command, a file written anywhere), which no
      check sends, its console at `/graphiql`, field names suggested by its
      errors (reported only where introspection is off) and stack traces;
      DVWA's brute-force exercise; the open redirect of DVWA's hardened
      twin; VAmPI's signing key.
  - **Run for real, which had only been claimed**:
    - *ZAP inside the worker image.* The image was built from
      `api/Dockerfile` and `.github/smoke-zap/check_zap.py` was run in it as
      its service user: ZAP 2.17.0 took the passive plan, the scoped plan and
      the active plan with the 52 vetted rules, reported the reflected
      parameter under its own name, and sent nothing around the scope proxy.
      The Nuclei and Chromium checks of the same image passed too. (The
      build here added the build host's proxy and its certificate in a first
      layer; nothing else differs from the committed file.)
    - *MobSF with an iOS app.* MobSF v4.6.6 — the release `compose.yaml`
      pins — analysed its own public sample IPA, and RiftScope read the
      report through its own client. It read it whole and said nothing of
      one of its findings: this release keeps the table of what it found in
      the executable under `findings`. Fixed; the report is a test fixture
      now (`api/tests/fixtures/`), so the reader is held to a real report
      and not to one written from the documentation.
    - *The Bank Indonesia references.* Read again in the regulator's texts:
      PBI 10/2025 keeps the two 2021 rules in force as far as they do not
      conflict with it (Ps. 184), so the articles cited stand; its
      implementing rule PADG 32/2025 states a payment service provider's
      duty anew (Ps. 169(1)), and that article is cited beside the 2021 one
      now. Whether the two conflict is a lawyer's question, and
      `api/app/compliance.py` says so.
  - **Not built, and not claimed**: (a pentest's rounds did not ask a GraphQL
    API by POST when this was written; they do now — the next entry.) A client viewer still sees leads in the
    application, marked as leads — they are set apart in every report, and
    hidden from nobody who may read findings; no check's confidence was
    changed, so what is a lead today is what each check always called less
    than sure; a call a script makes only after a click, a form being filled
    in or a route opened by hand is not seen, nor the fields of a body, nor
    the operations of a GraphQL API, which all go to one address; the MobSF
    run was of one small sample app, not of an app with App Transport
    Security exceptions or bundled frameworks, whose sections of the report
    are still read as documented; the image was built and checked on one
    machine, not by CI, which does not run on this repository at present;
    and nothing here replaces a pilot against a real application with a
    tester's own findings as the answer key.

- **A GraphQL API in a pentest** *(done; the file write through a mutation
  stays with a person)*: the reconnaissance finds a GraphQL endpoint and asks it by GET, and an endpoint
  whose fields run for a POST alone was then left untested. Flow:
  `docs/scan-flow.md`, section 7.
  - **A round that asks by POST** (`api/app/scanning/families.py`, *GraphQL
    fields, asked by POST*). Offered only where a round found an endpoint,
    both keys can be turned, and no round has asked it by POST yet. It sends
    what the GraphQL check sends — the schema, each field of the query type
    that takes text once as intended and once with a quote in the value, one
    request that holds two queries — as the application's own pages send it.
    Queries only: no field of the mutation type, no query field named for
    what it does. The plan a person approves says so. A reconnaissance that
    ran with both keys and asked by POST counts as the round, so it is not
    proposed twice. No new test class, no new request of any kind, and no
    new license feature: the check is the one there was, run in a round that
    may send a POST.
  - **A console left on** (`graphql_check.py`, `consoles`): where an endpoint
    is found, its address and six usual ones (`/graphiql`, `/playground`, …)
    are asked for once each as a browser asks for a page, without the scan's
    session. GraphiQL, GraphQL Playground, Apollo's sandbox, Altair or
    Voyager served there is a finding (CWE-489, low, high confidence: the
    page is the console). GET only: it is part of the reconnaissance.
  - **What it moved on the benchmark**: DVGA from 3 of 10 to 4 of 10, three
    of them established (the schema given away, two queries taken in one
    request, the console), the fourth a lead (the filter that breaks its SQL
    statement). No false report; the same in three runs. The other six
    applications were not run again — neither change sends anything where no
    GraphQL endpoint is found — and the scorecard says at which commit each
    was run. What is left on DVGA is its four mutations, field suggestions
    (next point) and stack traces, which this build of it did not show by
    hand either.
  - **Suggested field names where introspection answers: not a finding, on
    purpose.** The check reports them where an endpoint keeps its schema to
    itself — there they undo the hiding. Where introspection answers, the
    whole schema is handed over in one request and a suggestion adds nothing
    to it; a second finding would say the first one again. DVGA lists it as a
    scenario of its own, and the benchmark counts it as missed.
  - **Mutations: three tests, each mutation named in the plan**
    (`api/app/scanning/graphql_mutations.py`; family *GraphQL mutations*,
    both keys). Asked in two rounds. Wherever the GraphQL check reads a
    schema it notes, by name, the mutations each test would send — nothing is
    sent for that. A later round lists them in the plan a person approves —
    at most three mutations a test — and sends those and no other; a
    mutation that is gone from the schema by then, or that the rules no
    longer choose, is not sent whatever the plan says.
    - *Stored markup*: a mutation that makes something (create, add, post, …)
      is sent **once**, with a marked value in up to two text arguments — a
      marker, two quotes and an element named `x`; no script. The pages an
      earlier round was served (twelve at most) are read again, and four of
      them drawn in the scan's browser. Leaves: the one object, with the
      marker in it.
    - *Fetch of an address*: an address of the callback listener in an
      argument that names one, or in a host, port and path between them;
      once an argument, two arguments at most. A request arriving at the
      listener is the finding. Without a callback address these mutations
      are not listed, and the plan says so. Leaves: whatever the mutation
      keeps of what it fetched.
    - *Command in an argument*: an `echo` of the product of two numbers after
      an argument a tool is run with (`host`, `path`, `cmd`, …), in the eight
      ways the command-injection class writes one — nineteen sends a mutation
      at most, stopped at the first argument that shows it. No pause is asked
      for. Leaves: what the mutation makes, each time it is sent.
    - *Never sent, whoever lists it*: a mutation whose name does not begin
      with a word for making or asking for something (so none that updates
      or deletes); one named for a deletion, a payment, a message to a
      person, an account, a password, a sign-in or a file; one that takes the
      name of a file; one with a required argument that cannot be written.
    - *Nothing is put back*: the mutation that would take back what another
      made is one of those never sent. That is why each test is capped, why
      the plan says in capitals that what a mutation makes stays and how
      often each is sent, and why what is sent is a marker and an echo.
    - *One write of a page is now asked about*: while a page is drawn for a
      stored value — and at no other time — a POST its own script sends the
      GraphQL endpoint is admitted where it is a document of queries
      (`transport.py`, `admit_query`). Pages over a GraphQL API get what they
      show that way; DVGA's do. A mutation from a page is refused there, as
      every other write of a page still is.
    - *Afterwards*: a later run that sent no mutation does not read these
      findings as gone; a retest does not send a mutation, and says so.
    - No new test class and no new license feature: the tests are part of
      the GraphQL check, in a round that may send a POST.
  - **What the mutation tests moved on the benchmark**: DVGA from 4 of 10 to
    7 of 10, five of them established — beside the three that were, the
    value `createPaste` stores (its title and its content, each seen standing
    as markup in the page of pastes as the scan's browser drew it) and the
    command written after `importPaste`'s host. The fetch through
    `importPaste` is found as a lead: the callback comes from the
    container's own address, not the one the scan reached it at, so the
    engine cannot tell that it was the target, and says so. No false report;
    the same in three runs, but for ZAP's header findings, which it files at
    whichever page it read first. DVGA was run with a callback listener (the
    benchmark's stack starts one where `RS_BENCHMARK_CALLBACK` names its
    address); the other six applications were not run again, and the
    scorecard says at which commit each was. DVGA's answer key now names the
    mutation each of its two command injections is in: the finding about
    `importPaste` had also been counted for `systemDiagnostics`, which is
    left to a person and was not found. Still missed on DVGA: field
    suggestions (by decision, above), stack traces, and the file write.
  - **Not built — the file write through a mutation.** A file left on the
    server's disk outside the application's folder cannot be taken away by
    anything of the API: it stays with a person. A mutation that takes the
    name of a file is sent by none of the three tests either.
  - **Also not built, of mutations**: an endpoint that gives no schema (its
    mutations are not guessed at); an input object inside an input object;
    taking single mutations out of a round's list by hand (a round is
    approved or rejected whole); deleting what a mutation made through its
    counterpart; the fetch and the command through a *query* field.
  - **Also not built**: an endpoint at an address that is not one of the six
    usual ones is not found unless a page's script was seen calling it (the
    kept calls say so; the check does not read them yet); fields behind a
    session are asked as the scan's own account and as nobody else;
    subscriptions.

- **Hardening from the November 2026 review** (`docs/REVIEW.md`): client
  viewers are pinned to one organization and scoping fails closed; the
  `/.well-known` ownership check obeys the egress address policy; four-eyes
  letter approval covers the uploader; offline bundles are verified before
  they are unpacked and only signed files are installed; licence expiry
  survives a clock set back; uploaded specs are treated as hostile input; one
  redactor serves stored evidence and model input; AI proposals obey the
  finding lifecycle; tracker exports are safe to open in a spreadsheet.

- **Hardening from the second review of the core functions**
  (`docs/REVIEW.md`, part 5): the gate is asked again while a scan runs, so
  withdrawing an authorization (or its window running out) ends the scan; a
  request body is capped before it is read, and a request to a target has a
  wall-clock limit; credentials go to the target's own origin only; a check
  that could not see what it asked for is incomplete, never clean; versions
  are matched by range and catch-all pages are not exposed files; reports
  show real coverage and a closure letter that adds up; the PDF renderer runs
  no script and fetches nothing; the licence is asked wherever traffic would
  start; and the web server sends a Content-Security-Policy and revalidates
  the HTML shell.

- **A model that writes requests, inside the guard** *(done; not yet
  measured with a model)*: plan and progress in
  `docs/plan-2026-11-27-model-attacker.md`, flow in `docs/scan-flow.md`,
  section 7.
  - **Without a model, for every edition.** A coverage ledger: what became
    of every place a run knew, by family of tests — tested, or not and why
    (`api/app/scanning/ledger.py`, `scans.ledger`); the Pentest panel and
    the report's method say how many. The engine's own order of places by
    what a name and a value suggest, with those a marker changed nothing at
    last (`scanning/ranking.py`). A finding for a CVE the feed marks as
    known to be exploited says so and is proposed a band higher.
  - **The composer** (`api/app/ai/composer.py`), off by default. In a round
    that holds the family *Requests a model writes*, a model is shown one
    address at a time and writes a step: a place, a value, an oracle. The
    engine screens it before anything is sent (`scanning/composed.py`: both
    keys for any value or any method but GET, never DELETE, no host or
    e-mail address a third party owns, a value held to the attack values'
    lint or to its oracle's narrow rule), sends it through the scan's
    client, and an oracle — code — says what the answer showed
    (`scanning/oracles.py`). A model's word is never a finding. It needs the
    project's switch, the Full AI level, a licensed model, and a person who
    approves the round; an engagement runs it only where it names the
    family. Every step is kept (`ai_steps`).
  - **What is not shown.** That a model finds more this way than the engine
    does without it. The comparison is written (`tools/benchmark/compare.py`)
    and the benchmark has an application of its own no model has read about
    (`tools/benchmark/standin/`), but no run with a real model has been
    made: every test of the composer uses a stand-in that answers from a
    script.

- **A higher account's functions, sent as a lower account** *(done)*: a
  client's pentest found what RiftScope had not — an account with the
  ordinary role made a new account with the superadmin role, and removed
  other superadmins (CVSS 8.8). No test sent what the pentester sent: a
  request only a higher account should make, sent again with a lower
  account's session. The access matrix asks pages, the test of who a function
  answers skips writes, and the removal test never removes an account. Part
  of the class *API access control* (`api/app/scanning/function_writes.py`),
  both keys. Plan and progress in
  `docs/plan-2026-12-03-function-level-writes.md`, flow in
  `docs/scan-flow.md`, section 8a ("A higher account's functions, sent as a
  lower account").
  - **Where it runs.** A Focus scan of approved functions, of a target with
    two accounts of different rank. A collection is sent where it has a
    function that makes one (`POST /users`, or a word that names making:
    `/users/add`, `/user/tambah`), one that removes one by its identifier
    (`DELETE /users/{id}`, `/user/hapus/{id}`) and one that reads them back;
    and where it is a collection of accounts (its path names them, or the
    body takes a password) or the catalog marks its function that makes for
    an administrative role. One that cannot be removed or read back is not
    sent, and the run says why.
  - **What makes the top account higher** is read from the target's own
    data: the top's and the lower account's own entries in the list, and
    the fields that tell them apart and say what an account may do (`role`,
    `level_id`, `is_admin`, `hak_akses`) — failing that, the highest of the
    specification's choices. Never an id, an owner, a secret, a time or a
    name.
  - **The steps.** The top account makes one (the control). Each lower
    account, the lowest first and two at most, makes one asking for the
    top's values, read back as the top account; for a collection of
    accounts the lowest then removes the control, and after it a call with
    no session. A lower account given the top's role is the finding
    (CWE-269, 8.8); one that makes accounts at all, or takes a function
    marked for a higher role, is filed beside it (CWE-862); one that removes
    an account the top made, or a call with no session that does, too
    (CWE-862, CWE-306). Coverage counts it toward WSTG-IDNT-03, ATHZ-02,
    ATHZ-03 and API5:2023; a finding's retest is the collection's
    functions.
  - **What it leaves**: ACCOUNTS ARE MADE ON THE TARGET, one of them with the
    top account's role, and each is removed again by the top account and
    read again. ONE THAT COULD NOT BE REMOVED STAYS: the run and the
    finding name it in capitals. Each has a made-up name (`riftscope…`), an
    address at `example.invalid` and a random password that is masked in
    every proof and kept nowhere. Nothing that was there before is changed
    or removed.
  - **Also fixed**: a Focus scope kept one role a path, its first method's,
    so a `POST` the specification marks for `admin` beside a `GET` for every
    account read as for every account. Each method that differs now keeps
    its own (`scanning/focus.py`, `roles`).
  - **A role raised** *(4 December 2026)*. The same end by another door:
    where the catalog has a function that changes an account
    (`PUT /users/{id}/role`, `PATCH /users/{id}`, `/user/ubah/{id}`), the top
    account makes one more account with a low role, each lower account
    sends that function the top's role for it, and the top account reads it
    again. A `PATCH` is sent the role also where its specification offers
    none. An account that now shows the top's role is the finding (CWE-269,
    8.8). ONLY AN ACCOUNT THE RUN MADE IS CHANGED, and it is removed again.
  - **The design's rules** *(4 December 2026)*. A rule of the approved
    design that says who may call a function that makes ("only Superadmin
    may add users") used to read "not tested, its function writes". It is
    now asked: the account of the rule's role makes one, the accounts
    ranked below it are sent the function, and the rule ledger says
    *broken* or *held*. A finding quotes the rule.
  - **Run against a sound application** *(4 December 2026)*: Gitea's own
    functions that make, change and remove accounts, as its administrator
    and an ordinary user. Nothing filed, nothing left. The first run asked
    nothing — Gitea refused the body — and what that showed is fixed: a
    body refused for a field nobody has to send is sent without it; a yes
    or no named for the password is not sent one; `is_admin` shown and
    `admin` taken are one field; a `PATCH` is sent the fields it requires.
  - **Bounds**: four collections a run, 50 requests each; in the class's
    estimate.
  - **Not built**: a function that makes something other than an account
    and that neither the catalog nor a design rule marks (counted, not
    sent: nothing says it is not for everyone); a design rule on a function
    that only changes or removes; reading back from an HTML page; a
    collection under another object (`/orgs/{org}/users`); changing the
    role of an account that was there before the run, and a lower account
    raising its own.

- **Agent access** *(done; `docs/plan-2026-12-10-next-features.md`, Part A)*:
  RiftScope answers the Model Context Protocol at `/api/mcp`, so an
  assistant a tester or a developer already works with can read what its
  owner may read and prepare work (`api/app/agent_tools/`, the tools;
  `api/app/agent_mcp.py`, the protocol; **Admin → Agent access**, off until
  an administrator turns it on; Standard and above, `agent_access`).
  - **It signs in with a personal API token** and acts as that person, with
    their role and their organization; a read-only token gets the tools
    that read; a client viewer's token is refused.
  - **Fourteen tools read**: projects, targets, findings, scans and rounds,
    coverage, facts, approved functions, the comparison of two scans, the
    request log, waiting proposals. **Three prepare**: a scan plan that
    waits in Approvals, a proposal that waits under AI agents, and a draft
    of a finding that only its owner sees, on the Findings page, to confirm
    or discard. Until confirmed a draft is in no list, count or report.
  - **No tool approves**, verifies ownership, returns a stored credential,
    changes an authorization or sends anything to a target, and a test
    walks the tools and fails where one could reach a route held to a
    person.
  - **Text a target wrote is data**: masked, and handed over in fields
    marked untrusted and fenced. The tools that prepare take ids the
    reading tools returned, never an address.
  - **Every call is in the audit log and the oversight record.** What a
    tool returns goes to the model of whoever connects:
    `RS_MCP_ENABLED=false` holds agent access off whatever the page says,
    and an air-gapped installation holds it off unless that is `true`.
    `RS_MCP_CALLS_PER_MINUTE` (60) limits each token.
  - **Not done**: a run by hand from a real client (an automated test
    speaks to the running application with the protocol's own client
    library); signing in by the protocol's OAuth flow.
- **Requests across scans** *(done; the same plan, Part D)*: a target's
  **Requests** tab lists every request its scans sent and every request
  they held back, across all its scans or the rounds of one pentest
  (`api/app/request_log.py`; `GET /api/targets/{id}/requests`,
  `GET /api/pentests/{id}/requests`). Filtered by scan or round, check,
  method, status band, sent or held back, and the start of a path; the
  filters are in the address. A request that was held back says why as one
  of a fixed list of reasons, with a count of each. A request that is a
  finding's kept proof links to the finding, where exactly one row of the
  log matches it. The filtered list exports as CSV (`…/requests.csv`),
  oldest first, up to 50,000 rows, guarded against spreadsheet formulas;
  each export is in the audit log. **Addresses are masked when read**, as a
  finding's proof is: a key the target put in its own link is no longer
  shown in any request list (a token that is a plain path segment still
  is). Only the address, status and time of a request are kept; headers and
  bodies are kept for a finding's proof only.
- **Assets and the map** *(done; the same plan, Part B)*: two views of
  what the runs already kept (`api/app/assets/`); opening them sends
  nothing to a target.
  - **A project's Assets tab** (`GET /api/projects/{id}/assets`): one row
    for each thing its scans and build analyses found — the registered
    targets, the hosts and services around them, the API an application's
    pages call, the storage addresses its pages name — with technology,
    open findings, and when it was first and last seen. Each says whether
    it is a registered target, inside one, or *seen, not in scope*.
  - **A target's Map tab** (`GET /api/targets/{id}/map`): the target as a
    tree that opens level by level — origin, pages and API functions, the
    places a value can be put in, open findings — each place with how the
    newest pentest left it (tested, finding, cut short, not sent and why).
    The untested part can be shown alone; a finding a follow-up reached
    says what led to it.
  - **The technical report lists the places not tested**, by reason and
    then by place (the first 60), in both languages, HTML and Word.
  - **What the stored data does not give**: a state for hosts and
    services (listed, or with a finding), a verdict for scans from before
    the ledger existed, and when a port was first seen.
- **Watch** *(done; the same plan, Part E)*: keeping an eye on a target
  between engagements, made of what already exists. Nothing here approves
  a run or widens what a schedule may do.
  - **The Watch switch** (`api/app/scanning/watch.py`;
    `GET/POST/DELETE /api/targets/{id}/watch`): one switch on the target
    page makes ordinary schedules from a named recipe — a Full scan at
    Passive intensity every week and one at Active intensity every 30
    days; for a network range, its hosts and services every week — each
    marked with the recipe that made it (`scan_schedules.watch`).
    Switching it off removes those and leaves a person's own. The
    schedules wait for a person's standing approval like any other; each
    run is checked at the gate, the kill switch and the licence when it
    starts. Needs `scan.schedules`.
  - **A newer CVE feed is held against the versions on record**
    (`api/app/scanning/rematch.py`, a minute job of `sweeps.py`): the
    libraries of each Android app's newest build and the `Server` and
    `X-Powered-By` banners a web target's newest scan recorded are matched
    against a feed that has not been passed yet, with no request to any
    target. A new match is filed exactly as the live check would file it
    and marked `feed_matched_at` (shown as *Matched by the CVE feed*, not
    as observed, until a build, a scan or a retest sees it); a finding
    already on file is not touched. One notification a target
    (`cve_feed.matched`). Needs `content.updates`. Not matched, because
    what is stored does not say enough: an iOS build's frameworks, a
    product the catalogue recognised, a page's script libraries.
  - **Something new appeared** (`api/app/scanning/appeared.py`, a finish
    hook of `dispatch.py`): a completed scan is set against what the
    target's last ten completed scans saw together, retests left out — a
    host that answers now, a port that is open now, a call the pages make
    now — from what each run kept (`assets.assets_as_of_scan`). Kept as
    `summary.appeared`, shown in the run's *What changed* panel, and sent
    as the event `assets.appeared`: counts, and the hosts and ports by
    name; API functions are counted and not named outside the
    installation. A kind no earlier run looked for is not compared, and a
    target's first scan says nothing.
  - **Channel formats** (`api/app/notify_layout.py`): a webhook channel
    can be laid out for Slack or Microsoft Teams. Such a channel is not
    signed, and its messages carry states and counts, never the text a
    run recorded about itself. Neither body has been posted to the real
    service yet; the shapes are held to the published formats by tests.
- **Ask** *(built to step C.3; the same plan, Part C)*: a question about
  one project, in words, answered from its stored records
  (`api/app/ai/ask/`, `POST /api/ai/ask`; the Ask tab of a project and of
  a target, for whoever holds `ai:propose`).
  - **What answers.** The model the installation is configured with, in a
    bounded exchange (8 turns, 24 readings, 200,000 tokens, 120 seconds)
    over the read tools of the agent tool layer, called as the person who
    asked and with their role. The built-in proposer answers no question:
    where no model may answer, nothing does, and the tab says which
    setting would change it.
  - **One project, in code.** Every id a call names is looked up before
    the tool runs; a record of another project is refused whatever the
    model was told by a page it read (`ask/front.py`). No propose tool is
    offered, and `list_projects` is not.
  - **The citation check** (`ask/citations.py`). An answer names a record
    as a reference; a reference to a record no tool returned is removed
    with its claim, and the answer says one was left out. The check proves
    a named record was read. It cannot check what a sentence says about
    that record, so every reference is a link and the guide says to read
    the record before relying on it.
  - **The rules the other agents keep** (`ask/rules.py`): `ai.models` in
    the licence, the AI level Half or Full for the installation and the
    project (the new role *Answers*), the month's cap, and
    `RS_AIR_GAPPED=true` refusing a hosted model. A design document's text
    stays out of a model outside the installation unless the project's
    `allow_design_to_model` is set.
  - **An answer does nothing.** A suggestion is a button that asks for an
    ordinary proposal, which waits in Approvals.
  - **What is kept** (migration `0076c`: `ai_conversations`,
    `ai_messages`): the question as it was sent, masked; conversations
    belong to the person who asked and go with the project. Each question
    is an `ai.ask` line of the audit log and a row of the oversight
    record, with states and counts and without its words. `POST
    /api/ai/ask/preview` shows the exact first prompt and where it would
    go; it asks no model and stores nothing.
  - **Not done:** step C.4, the twenty fixed questions answered by a real
    model and judged by hand. No hosted model has been called: every model
    in the tests is a scripted stand-in or a mocked transport, so the
    hosted provider's tool exchange has not met the real service.

## Repository layout

```
api/            FastAPI backend
  app/          application code (config, models, rbac, routers, security)
  alembic/      database migrations
  tests/        pytest suite
web/            React frontend
  src/
    components/ ui/ (design system) and layout/
    features/   auth, users
    lib/        api client, theme, types
    pages/      routed pages (overview, gallery, …)
compose.yaml    web + api + db
```
