# RiftScope

A web platform for **authorized** penetration testing and security assessment.
RiftScope is *manual-first*: a human tester drives, while automated scanners and
optional AI only assist.

> **Authorized use only.** Nothing is scanned until target ownership is verified
> and a signed Rules of Engagement is on file. Unauthorized scanning is illegal.

## Non-negotiable invariants

These hold in every phase of the build:

1. **Authorized targets only** — ownership is verified and a signed RoE is on
   file before any target can be acted on.
2. **AI proposes, human approves, engine acts** — the AI never sends traffic to
   a target.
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
| Scan      | Baseline engine + Nuclei / ZAP adapters, egress proxy |
| Packaging | Docker Compose                                    |

## Quick start (Docker)

```bash
cp .env.example .env
# Set a strong RS_SECRET_KEY, e.g.  openssl rand -hex 32
docker compose up --build
```

- Web UI: http://localhost:8080
- API docs: http://localhost:8080/api/docs

On first boot an administrator is seeded from `RS_ADMIN_EMAIL`. If
`RS_ADMIN_PASSWORD` is blank, a random password is generated and printed **once**
in the `api` container logs (`docker compose logs api`).

## Local development

**Backend** (needs a running Postgres; `uv` installs dependencies):

```bash
cd api
uv sync
export RS_SECRET_KEY=dev RS_DATABASE_URL=postgresql+psycopg://riftscope:riftscope@localhost:5432/riftscope
uv run alembic upgrade head
uv run python -m app.seed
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

```bash
# API
cd api && uv run ruff check . && uv run mypy app && uv run pytest

# Web
cd web && pnpm lint && pnpm exec tsc -b && pnpm test && pnpm build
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
- **Keyboard-first**: `Ctrl/⌘ K` command menu, `g` + letter to jump between sections,
  `?` for the shortcut sheet, `/` to search tables.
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
- Sessions are signed, HTTP-only cookies with a per-user version so password
  changes, role changes, and deactivation revoke outstanding sessions. A custom
  header guards against CSRF.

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
  evidence), dedupe by fingerprint, and are rate-limited per target. Baseline
  checks: missing security headers, version/banner disclosure, verbose errors,
  directory listing, and an input-reflection probe that only flags for a human
  to confirm. The engine runs only on gate-cleared targets.
- **Scan configuration** *(done)*: a page (**System → Scan configuration**,
  `api/app/routers/system.py`) that controls what every scan does without a
  code change — anyone who runs scans can read it, only an Admin can change it,
  and every change is audited and applies to the next planned scan. It covers:
  - **Engine settings** (`scanning/settings.py`): requests per second for each
    intensity, the request timeout, a **request budget** (a hard cap on what the
    built-in checks send in one scan), the **User-Agent** (so a target's owner
    can recognise or allow-list assessment traffic), Nuclei's rate, built-in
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
    probes (directories, sensitive files, error page) run once per scan, not
    once per Focus endpoint — the plan's request estimate is an upper bound;
  - a run cut short by the **kill switch**, the request budget or a failing
    check **keeps what it found** and says why it is partial; each check's
    coverage records whether it ran to the end;
  - a re-scan never overwrites a **human-confirmed severity**, and a finding
    closed as fixed that shows up again is **reopened** (a regression);
  - a finding counts as "no longer observed" only when the latest scan could
    have seen it — a Quick, Passive, Focus or partial run does not make the
    findings it did not look for disappear from reports;
  - a **retest** uses the same probe lists and header rules as a scan, and is
    inconclusive (not "fixed") when the target did not answer;
  - scans left running by an API restart are marked failed at startup.
- **Authenticated scanning** *(done)*: a target's owner can give the scanner
  credentials so it reaches the target's authenticated surface, not just what a
  logged-out visitor sees. Four shapes (`api/app/scanning/auth.py`): a static
  request **header** (e.g. `Authorization: Bearer …`), a session **cookie**, an
  **API key** (header or query parameter), or a replayed **form login** that
  captures the session cookie and re-logs-in if the session is dropped
  mid-scan. The session is applied to the built-in checks, to retests, and to
  the external engines (Nuclei `-H`, ZAP replacer rules). Credentials are
  supplied only after ownership is verified; the login request goes through the
  same scope/window/address egress checks as every probe; logout links are
  skipped so a scan can't log itself out. Secrets are encrypted at rest
  (`api/app/crypto.py`, a key derived from `RS_SECRET_KEY`), never returned by
  the API, and scrubbed from saved evidence and request logs. A **Test login**
  button on the target page tries the credentials through the gate before a
  scan. Credential changes are recorded in the audit log (kind only, never the
  secret).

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
