# RiftScope Administrator Manual (RS-AM)

| Field | Value |
|---|---|
| Document ID | RS-AM |
| Title | RiftScope Administrator Manual |
| Product | RiftScope |
| Documented build | `AppTerrace/RiftScope` commit `8dd5ece` (2026-11-15) |
| Document version | 0.9 |
| Status | Draft for review: not yet approved |
| Date | 2026-11-15 |
| Classification | Restricted: customer administrators and vendor support |
| Owner | Product operations lead (to be confirmed) |
| Language | English (source). Indonesian translation: `ADMIN-MANUAL.id.md` |
| Review cycle | With every release that changes documented behaviour, and at least every six months |

## Revision history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.9 | 2026-11-15 | Drafted with AI assistance (Claude Code), pending human review | First complete draft, verified against commit `8dd5ece` |

## Approvals

| Role | Name | Signature | Date |
|---|---|---|---|
| Prepared by | | | |
| Technical review | | | |
| Security review | | | |
| Approved by | | | |

## Contents

1. Introduction
2. System overview for administrators
3. Planning
4. Installation
5. Configuration
6. Users, roles and access
7. Licensing
8. Definitions and content updates
9. Operations
10. Security hardening checklist
11. Troubleshooting

- Appendix A. Configuration coverage check
- Appendix B. Command reference
- Appendix C. Glossary
- Appendix D. Open items
- Appendix E. Verification record

## 1. Introduction

### 1.1 Purpose

This manual tells you how to install, configure, secure, operate, upgrade and recover RiftScope, the on-premises and air-gapped web platform for *authorized* penetration testing. Every procedure is written for the documented build (§1.4) and was checked against its source code.

**Sources:** `README.md`, `deploy/README.md`

### 1.2 Audience

- **Customer system administrators.** You run the host, Docker and the network, and you hold the RiftScope **Admin** role. You know Linux, Docker Compose v2, PostgreSQL basics, TLS reverse proxies and, if you use single sign-on, OpenID Connect.
- **Vendor support staff.** You help customers install, diagnose and recover RiftScope.

End users (leads, testers, developers, client viewers) use the User Manual instead (RS-UM).

**Sources:** `api/app/rbac.py`

### 1.3 Scope

In scope:

- the three deployment paths shipped with the product: the root Docker Compose file, Coolify, and the air-gapped image transfer;
- every configuration setting, user and role administration, licensing, definition updates;
- monitoring, logs, the audit log, backup, restore, upgrade, secret rotation and decommissioning;
- a hardening checklist and troubleshooting.

Out of scope:

- how to plan and run assessments (RS-UM);
- internal design, data model and security architecture (RS-TSD);
- the vendor's Update Server, license issuing and signing-key custody (US-AM, US-TSD);
- configuration of third-party systems (identity provider, SMTP relay, TLS proxy) beyond the values RiftScope needs.

**Sources:** `deploy/README.md`

### 1.4 Documented build

| Item | Value |
|---|---|
| Repository and commit | `AppTerrace/RiftScope`, commit `8dd5ece` (2026-11-15) |
| Version the installation reports (activation requests, Update Server calls) | `0.1.0` (`APP_VERSION`) |
| Database schema head | Alembic revision `0040` |
| API image, root `compose.yaml` | built from `api/Dockerfile`: `python:3.12-slim`, Node 22, Chromium (Debian), Playwright 1.49.1 |
| API image, Coolify and air-gapped | built from `deploy/Dockerfile.api`: `python:3.13-slim`, Node 22, Chromium, Playwright 1.49.1, PostgreSQL client |
| Tools baked into both API images (best effort at build time) | Nuclei 3.11.1, jadx 1.5.1, apktool 2.11.1 with a headless JRE, ZAP 2.17.0 |
| Web image | Node 22 build stage, served by `nginx:1.27-alpine` |
| Database image | `postgres:16-alpine` (root `compose.yaml`), `postgres:16` (Coolify, air-gapped) |
| MobSF image | `opensecurity/mobile-security-framework-mobsf:latest` (root `compose.yaml`; commented out in the Coolify file) |

**Sources:** `api/app/__init__.py`, `api/alembic/versions/0040_review_flow.py`, `api/Dockerfile`, `deploy/Dockerfile.api`, `web/Dockerfile`, `deploy/Dockerfile.web`, `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`

### 1.5 How to read procedures

- Each procedure has an ID `P-<AREA>-NN` and the parts **Who**, **When**, **Before you start**, **Steps**, **Verify**, **If it fails**, **Undo / rollback** and **Sources**. Areas: INS (installation), CFG (configuration), USR (users), LIC (licensing), DEF (definitions), KEY (secrets and keys), OPS (operations).
- A warning (`> **Warning:**`) stands before the step it applies to. Read it before you act.
- Run shell commands on the Docker host, from the root of the RiftScope checkout (the directory that holds `compose.yaml` and `deploy/`), unless the step says otherwise.
- `docker compose` means the Docker Compose v2 plugin. The root `compose.yaml` path uses plain `docker compose`. The air-gapped path always uses `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml` (see §4.3 for why `--env-file` is needed).
- Placeholders look like `<like-this>`. `<base-url>` is the value of `RS_PUBLIC_URL`, for example `https://riftscope.example.org`.
- UI labels are in **bold**, exactly as the web app shows them. Menus are written as **Group → Page**: the navigation groups are **Workspace**, **Assess**, **Govern** and **System**.
- Troubleshooting entries are `TS-NN` (§11), hardening items `HC-NN` (§10), open items `OI-NN` (Appendix D).

**Sources:** `web/src/lib/nav.ts`

### 1.6 Related documents

| ID | Title | Use it for | Location |
|---|---|---|---|
| RS-TSD | RiftScope Technical Specification Document | Architecture, data model, security design, enforcement of roles (§7.3), file formats RiftScope accepts (§6.3) | [RS-TSD](../tsd/TSD.en.md) |
| RS-UM | RiftScope User Manual | Tasks by role: projects, targets, scans, findings, reports, client viewers | [RS-UM](../user-manual/USER-MANUAL.en.md) |
| US-AM | Update Server Administrator Manual | Operating the vendor's Update Server | Repository `AppTerrace/UpdateServer`, `docs/admin-manual/ADMIN-MANUAL.en.md` |
| US-TSD | Update Server Technical Specification Document | Field-level formats of licenses, license keys, activation requests and keys, bundles and the `/v1` instance API (§6) | Repository `AppTerrace/UpdateServer`, `docs/tsd/TSD.en.md` |
| — | Deployment notes | Source material for §4 and §8 | `deploy/README.md` |
| — | Licensing model | Editions, features, limits, activation | `docs/licensing.md` |
| — | Load and stress test | Source of the sizing in §3.1 and §9.8 | `docs/load-test-2026-11-13.md` |
| — | Scan flow | Scan monitor fields and alerts | `docs/scan-flow.md` |

This manual is the single source of truth for the settings reference (§5.2) and the role and permission matrix (§6.1).

**Sources:** `deploy/README.md`, `docs/licensing.md`, `docs/load-test-2026-11-13.md`, `docs/scan-flow.md`

## 2. System overview for administrators

### 2.1 Components

RiftScope runs as a small set of containers. Which ones depends on the compose file you deploy with.

| Service | Built from | What it does | Root `compose.yaml` | Coolify | Air-gapped |
|---|---|---|---|---|---|
| `db` | PostgreSQL 16 image | Holds every record: users, projects, targets, scans, findings, the audit log, uploaded documents, generated reports, license records, settings and encrypted secrets | yes | yes | yes |
| `api` | `api/Dockerfile` (root) or `deploy/Dockerfile.api` | The FastAPI application under `/api`. At every start it applies database migrations (`alembic upgrade head`), seeds the first administrator if none exists (`python -m app.seed`), then serves on port 8000. It runs the notification sender and the periodic sweep. In `embedded` mode it also executes scans and APK deep analysis. In every layout it sends retests, **Test login** requests and ownership checks itself. | yes (scans run in `worker`) | yes (embedded) | yes (embedded) |
| `worker` | Same image as `api`, command `python -m app.worker` | Claims approved scans from the database and runs them, fires due schedules, runs the APK deep analysis (MobSF, jadx, apktool, AI review) and, if switched on, the automatic definition check | yes | no | no |
| `mobsf` | `opensecurity/mobile-security-framework-mobsf:latest` | Mobile Security Framework, used by the APK deep analysis over its REST API | yes, on the internal `mobsf` network | optional (commented out) | no |
| `web` | `web/Dockerfile` (root) or `deploy/Dockerfile.web` | nginx: serves the single-page web app and reverse-proxies `/api/` to `api:8000` | yes | yes | yes |

```mermaid
flowchart LR
    user["Browser"] --> tls["TLS reverse proxy (yours, or Coolify's)"]
    tls --> web["web: nginx, web app, /api proxy"]
    web --> api["api: FastAPI on port 8000"]
    api --> db["db: PostgreSQL 16"]
    worker["worker: python -m app.worker"] --> db
    api --> vol["content volume /data/offline"]
    worker --> vol
    worker --> mobsf["mobsf: MobSF on an internal network"]
    worker -->|"scan traffic through the scope proxy"| targets["Authorized targets"]
    api -->|"retests, Test login, ownership checks"| targets
    api -.->|"optional, HTTPS, when an administrator asks"| us["Vendor Update Server"]
```

The diagram shows the root `compose.yaml` layout: browsers reach `web` through your TLS proxy, `web` forwards API calls to `api`, `api` and `worker` share the database and the content volume, `worker` sends the scan traffic, and `api` itself sends retests, **Test login** requests and ownership checks (in the Coolify and air-gapped layouts there is no `worker`, and `api` does its work).

**Sources:** `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `api/Dockerfile`, `deploy/Dockerfile.api`, `deploy/nginx.conf`, `api/app/main.py`, `api/app/worker.py`, `api/app/scanning/retest.py`, `api/app/routers/targets.py`, `api/app/verification.py`

### 2.2 Data locations

| Data | Where it lives | Notes |
|---|---|---|
| All records, including uploaded Rules of Engagement and authorization letters, spec documents, generated reports, license records, the installation ID, the license clock high-water date, update settings and encrypted secrets | PostgreSQL, volume `db-data`, mounted at `/var/lib/postgresql/data` in `db` | Back up with `pg_dump` (§9.4). |
| Verified v1 bundle content | `<RS_OFFLINE_DATA_DIR>/<bundle_version>/` | `RS_OFFLINE_DATA_DIR` is `/data/offline` in every compose file. |
| Definition packages from v2 bundles or the Update Server | `<RS_OFFLINE_DATA_DIR>/packages/<package>/<sequence>/` | The newest four releases of each package are kept on disk. |
| Uploaded Nuclei templates | `<RS_OFFLINE_DATA_DIR>/nuclei-templates-uploaded` | |
| APKs waiting for deep analysis | `<RS_OFFLINE_DATA_DIR>/apk-jobs` | Deleted when the job finishes, fails or is given up. |
| Content volume | `content-data` (root `compose.yaml`), `offline-data` (Coolify, air-gapped), mounted at `/data/offline` | Shared by `api` and `worker`. Back up with `tar` (§9.4). |
| Uploads in progress (files sent in pieces) | `/tmp/riftscope-uploads` inside `api` | Not persistent. An upload idle for an hour is discarded. |
| Settings and secrets | `.env` (root), `deploy/offline.env` (air-gapped), Coolify's environment variables (Coolify) | Store separately and securely (§3.4, §9.4). |
| Vendor keys built into the image | `api/vendor-keys/*.pem`, copied to `/app/vendor-keys` in the image | Public keys only. |
| Logs | Container standard output and error, kept by the Docker logging driver | §9.2 |

The MobSF container has no volume: RiftScope deletes each scan from MobSF after reading the report (unless `RS_MOBSF_KEEP_SCANS=true`).

**Sources:** `api/app/models.py` (`Document`, `SpecDocument`, `Report`, `LicenseRecord`, `SystemState`), `api/app/offline/service.py`, `api/app/offline/packages.py` (`KEEP_RELEASES`, `root_dir`), `api/app/scanning/nuclei.py`, `api/app/apk/pipeline.py`, `api/app/staging.py`, `api/app/offline/trust.py`, `compose.yaml`

### 2.3 Network flows and ports

Inbound:

| Port | Service | Exposed by | Purpose |
|---|---|---|---|
| 80/tcp (container) | `web` | Root: host port 8080 on all interfaces, from `docker-compose.override.yml`. Air-gapped: host port `${RS_HTTP_PORT:-8080}`. Coolify: no host port; Coolify's proxy routes the domain to container port 80. | Web app and `/api` |
| 8000/tcp (container) | `api` | Not published | Reached only by `web` |
| 5432/tcp (container) | `db` | Root: `127.0.0.1:5432` on the host, from `docker-compose.override.yml`. Others: not published. Air-gapped: `db` is only on the `internal: true` network `data`. | Database |
| 8000/tcp (container) | `mobsf` | Not published; only on the `internal: true` network `mobsf` (root) | MobSF REST API for `api` and `worker` |

Outbound, at run time:

| From | To | When |
|---|---|---|
| `worker` (root) or `api` (Coolify, air-gapped) | Authorized targets, through RiftScope's per-scan scope proxy | Only for approved scans |
| `api` (every layout) | Targets: a finding's retest and **Test login**, under the same scope enforcement as a scan; for ownership verification, the DNS TXT record `_riftscope.<host>` and the file `/.well-known/riftscope-challenge.txt` on the target | When a user starts a retest, selects **Test login**, or checks DNS or well-known ownership (OI-27) |
| `api` | `RS_UPDATE_SERVER_URL` over HTTPS | **Activate online** and **Check for updates**, when an administrator presses them; never when `RS_AIR_GAPPED=true` |
| The scan executor (`worker` or embedded `api`) | `RS_UPDATE_SERVER_URL` over HTTPS | Automatic definition checks, only after an administrator switched them on |
| `api` | Your OIDC identity provider over HTTPS | Single sign-on (discovery, token exchange) |
| `api` | SMTP relay (`RS_SMTP_HOST:RS_SMTP_PORT`) | Email notifications |
| `api` | Webhook URLs, Jira or GitHub | Notifications and issue-tracker sync; https and public addresses only unless relaxed (§5.5) |
| `api`, and `worker` for the APK review | A self-hosted model (`RS_AI_BASE_URL`) or the hosted Anthropic API | Only when `RS_AI_MODE` is `self_hosted` or `anthropic` |
| `mobsf` | Nothing (internal network) | MobSF would otherwise look up domains an app names |

At build time the Dockerfiles download base images, Debian packages, Python packages (PyPI), npm packages, Node from `deb.nodesource.com`, Nuclei, jadx and ZAP from GitHub releases, and apktool from Bitbucket (§3.2).

**Sources:** `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `deploy/README.md` (*Network posture*), `api/app/offline/online.py`, `api/app/offline/agent.py`, `api/app/notify.py`, `api/app/outbound.py`, `api/app/routers/oidc.py`, `api/app/routers/findings.py` (`retest_finding_endpoint`), `api/app/scanning/retest.py` (`launch_retest`), `api/app/routers/targets.py` (`test_target_auth`), `api/app/verification.py`, `api/Dockerfile`, `deploy/Dockerfile.api`

### 2.4 Development and production modes

`RS_ENV` selects the mode. The values `development`, `dev`, `local`, `test`, `testing` and `ci` (any letter case) mean *development*. Every other value, including a typo such as `prod` or `staging`, means *production*.

| Check | Development | Production |
|---|---|---|
| `RS_SECRET_KEY` starting with `change-me` (the example-file placeholder) | Refused | Refused |
| `RS_SECRET_KEY` starting with `dev-`, or shorter than 32 characters | Accepted | Refused |
| `RS_TRUST_DEV_VENDOR_KEY=true`, or `RS_VENDOR_PUBLIC_KEY` set to the development key | The development key is trusted | Refused at start |
| `RS_UPDATE_SERVER_URL` with `http://` | Accepted | Refused at start |

Nothing else depends on the mode.

> **Warning:** The root `compose.yaml` passes `RS_ENV: ${RS_ENV:-development}` and `.env.example` sets `RS_ENV=development`, so a Compose installation runs in development mode unless you change it (OI-01). The Coolify and air-gapped files set `RS_ENV: production`, and `deploy/Dockerfile.api` defaults to `production`.

**Sources:** `api/app/config.py` (`_DEVELOPMENT_ENVS`, `Settings.secret_key_problem`), `api/app/offline/trust.py` (`problem`, `trusted`), `api/app/offline/online.py` (`problem`), `api/tests/test_startup_guards.py`, `compose.yaml`, `.env.example`, `deploy/Dockerfile.api`

## 3. Planning

### 3.1 System requirements

**Platform.** A Linux host with Docker Engine and the Docker Compose v2 plugin. The API Dockerfiles download the `linux_amd64` build of Nuclei, so plan an x86-64 host; no other architecture is described by the sources (OI-12).

**What the images contain.** Both API images carry Chromium, Node 22 and Playwright for PDF reports, the bundled web fonts, Nuclei, jadx, apktool with a headless JRE, and ZAP. The sources give no image sizes, except that ZAP adds about 250 MB (OI-12). The MobSF image is described as large and is pulled at first start.

**Measured capacity.** The only measurements are from the load test of 2026-11-12/13:

- It ran against commit `1dfa8b2`, an earlier build than the documented one, with the API, PostgreSQL 16, nginx and the load generator started natively (no Docker), each pinned to its own core of a 4-core, 16 GB machine (Intel Xeon 2.1 GHz cores). The data set held 201 users, 403 targets, 1,360 scans, 16,006 findings, 138 reports and 20,000 audit entries.
- After the admission limit and server-side paging were added, one API process served 200 concurrent users at p95 186 ms, 300 at p95 0.7 s and 400 at p95 1.8 s without errors; at 800, 47 % of requests were answered `503` and the health check still answered. API memory was 0.2–0.5 GB per process.
- One API process uses one CPU core, whatever the host size.

The report's server sizes were derived from the earlier build and, by its own account, now carry ten times the users or more:

| Service | Up to ~20 concurrent users (as measured before the fixes) | ~60 concurrent users (three API processes in the report) | Basis in the report |
|---|---|---|---|
| `api` | 2 vCPU, 4 GB RAM | 4 vCPU, 8 GB RAM | Second core for PDF rendering and sign-in hashing; about 1 GB extra per large report being rendered |
| `db` | 1 vCPU, 2 GB RAM, 20 GB SSD | 2 vCPU, 4 GB RAM, 50 GB SSD | 197 MB on disk for the test data; stored reports 0.5–1.8 MB each |
| `web` | 0.5 vCPU, 256 MB | 0.5 vCPU, 256 MB | 6 % of a core at 415 requests/s |
| `worker` | 2 vCPU, 4 GB RAM | 4 vCPU, 8 GB RAM, 10 GB scratch disk | Built-in checks measured; ZAP and jadx figures are estimates from defaults |
| `mobsf` | 2 vCPU, 4–8 GB RAM | same | Estimate from upstream guidance; not run in the test |
| All on one host | 4 vCPU, 8 GB without MobSF; 8 vCPU, 16 GB with MobSF, ZAP and APK decompiling | 8 vCPU, 16–24 GB | |

**Per-task memory and disk from the defaults.** Each running scan that includes ZAP adds a ZAP heap of `RS_ZAP_MEMORY_MB` (1024 MB). One APK deep analysis runs at a time per executor and may use `RS_APK_DECOMPILE_MEMORY_MB` (2048 MB) of heap per decompiler and `RS_APK_DECOMPILE_DISK_MB` (4096 MB) of disk per decompiler. A content bundle can be up to 2 GB; plan temporary space in the `api` container for the upload and for unpacking it.

**Not stated by the sources.** Disk for images, growth of the content volume, database growth per month of use, and MobSF's needs have no measured figure (OI-12). Measure them on your own system during acceptance (AC-AM-04).

**Sources:** `docs/load-test-2026-11-13.md` (§1, §2, §5, §8), `deploy/README.md` (*ZAP*, *APK deep analysis*), `api/Dockerfile`, `deploy/Dockerfile.api`, `api/app/config.py`, `api/app/uploads.py` (`MAX_BUNDLE_BYTES`), `api/app/apk/pipeline.py`

### 3.2 Network requirements

**Inbound.** Users need HTTPS to your TLS proxy, which forwards to the `web` service (§5.3). Nothing else needs to be reachable from outside the host.

**Build time (connected build host only).** Building the images downloads:

- base images: `python`, `node`, `nginx`, `postgres`, and `ghcr.io/astral-sh/uv:0.5.11`;
- Debian packages, the Node 22 setup script from `deb.nodesource.com`, Python packages from PyPI (`api/uv.lock`), and npm packages (Playwright, pnpm and the web app's dependencies);
- Nuclei, jadx and ZAP from GitHub releases, and apktool from Bitbucket.

If Nuclei, jadx, apktool or ZAP cannot be downloaded, the build prints a `WARNING:` line and continues without that tool (TS-36).

**Run time.** RiftScope needs no internet access for its own operation. Allow only what you use:

| Need | Allow from | To |
|---|---|---|
| Scanning (required for any scan) | Scans: `worker` (root) or `api` (Coolify, air-gapped). Retests and **Test login**: `api` | Only the authorized targets of your projects (HC-04) |
| Ownership verification by DNS or well-known file | `api` | DNS, and HTTP or HTTPS to the origin of each target being verified (OI-27) |
| Online activation and definition checks (optional) | `api`; plus the scan executor for automatic checks | The host in `RS_UPDATE_SERVER_URL`, port 443 |
| Single sign-on (optional) | `api` | Your identity provider |
| Email (optional) | `api` | Your SMTP relay |
| Webhooks and issue trackers (optional) | `api` | The webhook, Jira or GitHub hosts |
| Model-backed AI (optional) | `api`, and `worker` for the APK review | `RS_AI_BASE_URL`, or the hosted Anthropic API |

**Sources:** `api/Dockerfile`, `deploy/Dockerfile.api`, `web/Dockerfile`, `deploy/Dockerfile.web`, `api/uv.lock`, `deploy/README.md` (*Network posture*), `api/app/scanning/retest.py`, `api/app/routers/targets.py` (`test_target_auth`), `api/app/verification.py`

### 3.3 Choosing a deployment path

| | Root `compose.yaml` (§4.1) | Coolify (§4.2) | Air-gapped (§4.3) |
|---|---|---|---|
| Use when | A connected host you manage, with your own TLS proxy | You run Coolify; it builds, generates secrets and terminates TLS | The host has no internet access, or must not have it |
| Images | Built on the host from `api/Dockerfile` and `web/Dockerfile` | Built by Coolify from `deploy/Dockerfile.api` and `deploy/Dockerfile.web` | Built on a connected host from the `deploy/` Dockerfiles, saved, carried across, loaded |
| Services | `db`, `api`, `worker`, `mobsf`, `web` | `db`, `api`, `web` (MobSF optional, commented out) | `db`, `api`, `web` |
| Scans run in | `worker` (`RS_SCAN_WORKER=external`) | `api` (embedded) | `api` (embedded) |
| `RS_ENV` | From `.env`; defaults to `development` (set `production`) | `production` | `production` |
| `RS_AIR_GAPPED` | `false` (not set) | `true`, inherited from the image (OI-03) | `true` |
| Online activation and definition checks | Available when `RS_UPDATE_SERVER_URL` is set | Not available as shipped (OI-03) | Not available |
| Secrets come from | `.env` | Coolify (`SERVICE_*` variables) | `deploy/offline.env` |
| Settings you can change without editing a compose file | Only the variables `compose.yaml` names (§5.1) | Only the variables the Coolify file names (§5.1, OI-04) | Any `RS_` variable, in `deploy/offline.env` |
| Host port | 8080, from `docker-compose.override.yml` | None (Coolify's proxy) | `RS_HTTP_PORT` (8080) |
| Restart policy | `worker` and `mobsf` only (OI-07; fix with P-CFG-02) | None in the file; Coolify's own handling not verified (OI-29) | All services `unless-stopped` |

**Sources:** `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `deploy/Dockerfile.api`, `deploy/README.md`

### 3.4 Secrets to prepare

| Secret | Used by | How to create it | Where you set it | Notes |
|---|---|---|---|---|
| Session secret `RS_SECRET_KEY` | `api` and `worker` (same value) | `openssl rand -hex 32` | Root: `.env`. Air-gapped: `deploy/offline.env`. Coolify: generated as `SERVICE_PASSWORD_64_SECRETKEY`. | Signs sessions and derives the key that encrypts stored target credentials, webhook signing secrets, tracker tokens and the Update Server token. Losing it makes those undecryptable (§9.7). Keep a copy apart from database backups. |
| Database password | `db`, and inside `RS_DATABASE_URL` | `openssl rand -hex 24` | Root: `RS_DB_PASSWORD`. Air-gapped: `POSTGRES_PASSWORD`. Coolify: generated as `SERVICE_PASSWORD_POSTGRES`. | Applied by the PostgreSQL image only when the data volume is first initialised (P-KEY-02). Hex avoids characters that would need escaping in the database URL. |
| MobSF API key `RS_MOBSF_API_KEY` | `api`, `worker`, `mobsf` | `openssl rand -hex 32` | Root: `.env` (required: Compose refuses to start without it). Coolify: only if you enable MobSF. | |
| First administrator password `RS_ADMIN_PASSWORD` | Seeding, once | At least 12 characters, not starting with `change-me`; or leave blank | Root: `.env`. Air-gapped: `deploy/offline.env`. Coolify: generated as `SERVICE_PASSWORD_ADMIN`. | Blank or unusable: a password is generated and printed once in the `api` log (§4.4). |
| OIDC client secret, SMTP password, AI API key | `api` (and `worker` for the AI review) | From the provider | `RS_OIDC_CLIENT_SECRET`, `RS_SMTP_PASSWORD`, `RS_AI_API_KEY` | Optional. |
| Vendor public key | `api` (and `worker`) | From the vendor, over a channel you trust | Built into the image (`api/vendor-keys/`) or `RS_VENDOR_PUBLIC_KEY` | Not secret, but it decides which licenses and bundles are trusted. Compare its key ID with the one your vendor states (P-INS-06). |
| TLS certificate and key | Your reverse proxy | Your certificate authority | Outside RiftScope | Coolify obtains one automatically. |

Keep every env file readable only by its owner (`chmod 600`). Environment variables are visible to anyone who can run `docker inspect` on the host, so treat Docker access as administrative access (HC-17).

**Sources:** `.env.example`, `deploy/offline.env.example`, `deploy/docker-compose.coolify.yml`, `compose.yaml`, `api/app/config.py`, `api/app/crypto.py`, `api/app/seed.py`, `api/app/offline/online.py` (`_store_token`), `api/app/notify.py` (`channel_secret`), `api/app/trackers/service.py` (`client_for`)

## 4. Installation

### 4.1 Install with Docker Compose

#### P-INS-01 Install with Docker Compose

**Who:** host administrator with shell access, Docker and the RiftScope source.
**When:** first installation on a host that has internet access.
**Before you start:**
- A host as in §3.1 with Docker Engine and the Compose v2 plugin (`docker compose version` prints a version).
- The RiftScope source at the release commit (for this manual, `8dd5ece`), and outbound access for the build (§3.2).
- The secrets from §3.4, the vendor's public key as a PEM file (unless your vendor supplies it built in), and the DNS name users will open.

**Steps:**

1. Go to the root of the checkout: `cd <riftscope-checkout>`.

   > **Warning:** Copy only a public key. Any file under `api/vendor-keys/` is built into the image.

2. If you have the vendor's public key as a file, build it in (recommended: a built-in key cannot be replaced by configuration): `cp <vendor-public-key>.pem api/vendor-keys/vendor.pem`.
3. Create the settings file: `cp .env.example .env`, then `chmod 600 .env`.
4. Generate values: run `openssl rand -hex 32` twice and `openssl rand -hex 24` once.

   > **Warning:** `RS_DB_PASSWORD` is applied only when the database volume is created. Changing it later breaks the connection unless you also change it inside PostgreSQL (P-KEY-02).

5. Edit `.env` and set at least:

   ```text
   RS_SECRET_KEY=<first 64-character value>
   RS_MOBSF_API_KEY=<second 64-character value>
   RS_DB_PASSWORD=<48-character value>
   RS_ENV=production
   RS_PUBLIC_URL=https://<riftscope-host>
   RS_ADMIN_EMAIL=<admin-email>
   RS_ADMIN_PASSWORD=
   ```

   If you skipped step 2, set `RS_VENDOR_PUBLIC_KEY` to the vendor's full PEM, in double quotes, keeping its line breaks. `RS_UPDATE_SERVER_URL`, single sign-on and email can be set now or later (§5.4, §5.5).
6. For production, create `compose.site.yaml` and the `COMPOSE_FILE` line now (P-CFG-02). It adds the restart policies that `compose.yaml` lacks for `db`, `api` and `web`, and the host port binding you want.
7. Build and start: `docker compose up -d --build`. The first start pulls the MobSF image, which is large.
8. Wait until the API answers on the host port (8080 unless you changed it in step 6): `curl -fsS http://localhost:8080/api/health`. Repeat until it prints `{"status":"ok"}`.
9. If you left `RS_ADMIN_PASSWORD` blank, read the generated password: `docker compose logs api | grep "Seeded admin"`.
10. Put your TLS proxy in front of the host port (P-CFG-03), then continue with P-INS-05 and P-INS-06.

**Verify:**
- `docker compose ps` shows `db` as `healthy` and `api`, `worker`, `mobsf` and `web` running.
- `docker compose logs worker | grep "scan worker 'worker' started"` prints at least one line (one per start of the worker).
- Step 8 printed `{"status":"ok"}`.

**If it fails:** TS-01 if Compose refuses to start; TS-02 to TS-08 if `api` exits (`docker compose logs api`); TS-09 to TS-11 if `worker` keeps restarting (`docker compose logs worker`); TS-12 for database errors; TS-36 if a tool is missing.
**Undo / rollback:** `docker compose down` removes the containers and keeps the volumes.

> **Warning:** `docker compose down -v` also deletes the volumes `db-data` and `content-data`: every record and all imported content.

To start again from nothing, run `docker compose down -v`, correct `.env`, and repeat from step 7.
**Sources:** `README.md` (*Quick start*), `compose.yaml`, `docker-compose.override.yml`, `.env.example`, `api/Dockerfile`, `api/app/seed.py`, `api/app/offline/trust.py`, `.github/workflows/ci.yml` (compose smoke test)

### 4.2 Deploy on Coolify

#### P-INS-02 Deploy on Coolify

**Who:** Coolify administrator.
**When:** a connected, self-hosted installation managed by Coolify.
**Before you start:**
- A Coolify server that can build images (it needs the build-time access in §3.2) and can read the RiftScope repository at the release commit.
- The vendor's Ed25519 public key (full PEM), unless your build has it under `api/vendor-keys/`.
- Know the limits of the shipped file: the `api` image sets `RS_AIR_GAPPED=true` and the Coolify file does not override it, so **Activate online**, **Check for updates** and the hosted AI mode are not available (OI-03); and the file names no single sign-on or SMTP variables, so those settings do not reach the `api` container (whether Coolify passes variables the file does not name is not verified, OI-04).

**Steps:**

1. In Coolify, add a **Docker Compose** resource for the repository with **Base directory** `/` and **Compose file** `deploy/docker-compose.coolify.yml`. These three bold labels belong to Coolify's own interface, as `deploy/README.md` names them, not to RiftScope.
2. Before the first deploy, set the environment variable `RS_VENDOR_PUBLIC_KEY` to the vendor's public key (full PEM, several lines). Optionally set `RS_ADMIN_EMAIL` (default `admin@riftscope.local`), `RS_AI_MODE`, `RS_APK_MAX_MB` and `RS_APK_REVIEW_HOSTED`.
3. If you need a setting the file does not name (for example `RS_SMTP_HOST`, `RS_OIDC_ISSUER`, or `RS_AIR_GAPPED: "false"` to use the Update Server), add it to the `environment:` block of the `api` service in `deploy/docker-compose.coolify.yml`, in the branch Coolify deploys, in the same form as the existing entries, for example `RS_SMTP_HOST: "${RS_SMTP_HOST:-}"`. Then set its value in Coolify.
4. To use MobSF, follow the comment in the file: uncomment the `mobsf` service and the `mobsf` network at the end of the file, add `networks: [default, mobsf]` to the `api` service, and set `RS_MOBSF_URL=http://mobsf:8000` and `RS_MOBSF_API_KEY=<long random string>` in Coolify.
5. Deploy. Coolify builds both images, starts PostgreSQL, generates `SERVICE_PASSWORD_64_SECRETKEY` (the session secret), `SERVICE_USER_POSTGRES` and `SERVICE_PASSWORD_POSTGRES` (database credentials) and `SERVICE_PASSWORD_ADMIN` (first administrator), and gives `web` a domain with TLS.
6. Read `SERVICE_PASSWORD_ADMIN` in Coolify's environment variables and sign in (P-INS-05). If the `api` log contains `RS_ADMIN_PASSWORD is a placeholder or shorter than 12 characters`, the generated value was not used: use the password that the log line `Seeded admin … with generated password: …` shows (TS-13, OI-17).

**Verify:** Coolify reports `api` healthy (its health check runs `curl -fsS http://localhost:8000/api/health` in the container); `https://<domain>/api/health` returns `{"status":"ok"}`; the domain shows **Sign in to RiftScope**.
**If it fails:** TS-05 or TS-06 (vendor key), TS-12 (database), TS-26 (online functions missing).
**Undo / rollback:** stop or delete the resource in Coolify. Its volumes `db-data` and `offline-data` hold all data; delete them only when the data is no longer needed.
**Sources:** `deploy/README.md` (*Deploy on Coolify*), `deploy/docker-compose.coolify.yml`, `deploy/Dockerfile.api`, `api/app/seed.py`

### 4.3 Air-gapped installation

The air-gapped path builds the images on a connected host, carries them across the gap, and runs them on a host with no internet route. The running system contacts no vendor service: `deploy/docker-compose.offline.yml` sets `RS_AIR_GAPPED: "true"`, licenses are installed from files or keys, and definitions arrive as bundle files.

#### P-INS-03 Build and transfer the images

**Who:** administrator with a connected build host.
**When:** before an air-gapped installation, and for every upgrade.
**Before you start:**
- Docker Engine and Compose v2 on the build host, the RiftScope source at the release commit, and outbound access for the build (§3.2).
- The vendor's public key PEM (recommended: build it in), removable media, and the license and first bundle from your vendor.

**Steps:**

1. Go to the root of the checkout: `cd <riftscope-checkout>`.

   > **Warning:** Copy only a public key. Any file under `api/vendor-keys/` is built into the image.

2. Build the vendor key in: `cp <vendor-public-key>.pem api/vendor-keys/vendor.pem`.
3. Build: `docker compose -f deploy/docker-compose.offline.yml build`. This produces `riftscope/api:offline` and `riftscope/web:offline`. Read the output for `WARNING:` lines (TS-36).
4. Make sure the database image is present locally: `docker pull postgres:16`. The build does not pull it, and `docker save` fails without it (OI-18).
5. Save the three images:

   ```bash
   docker save riftscope/api:offline riftscope/web:offline postgres:16 \
     | gzip > riftscope-images.tar.gz
   sha256sum riftscope-images.tar.gz > riftscope-images.tar.gz.sha256
   ```

6. Copy to the media: `riftscope-images.tar.gz`, `riftscope-images.tar.gz.sha256`, the whole `deploy/` directory, the license file or key, and the first bundle.

**Verify:** `docker image ls riftscope/api:offline` and `docker image ls riftscope/web:offline` each list one image, and the media hold the files from step 6.
**If it fails:** if step 5 reports that an image does not exist, repeat step 3 or 4. If step 3 reports that the env file `deploy/offline.env` is not found, run `cp deploy/offline.env.example deploy/offline.env` and repeat step 3 (OI-28). For missing tools, see TS-36.
**Undo / rollback:** delete the archive and run `docker image rm riftscope/api:offline riftscope/web:offline`.
**Sources:** `deploy/README.md` (§1, §2, *Which key is trusted*), `deploy/docker-compose.offline.yml`, `deploy/Dockerfile.api`, `deploy/Dockerfile.web`, `api/vendor-keys/README.md`

#### P-INS-04 Install on the air-gapped host

**Who:** host administrator on the air-gapped host.
**When:** first installation without internet access.
**Before you start:**
- Docker Engine and Compose v2 installed on the host from your internal sources.
- The media from P-INS-03, the secrets from §3.4 (generate them with `openssl rand` on any trusted machine if the host lacks it), and the URL users will open.

**Steps:**

1. Copy the `deploy/` directory, `riftscope-images.tar.gz` and `riftscope-images.tar.gz.sha256` into one directory on the host, for example `<install-dir>` (so that `<install-dir>/deploy` exists), then `cd <install-dir>`.
2. Check the transfer: `sha256sum -c riftscope-images.tar.gz.sha256`.
3. Load the images: `docker load < riftscope-images.tar.gz`.
4. Create the settings file: `cp deploy/offline.env.example deploy/offline.env`, then `chmod 600 deploy/offline.env`.

   > **Warning:** Replace or delete the placeholder `RS_VENDOR_PUBLIC_KEY` block. A value that is not a valid PEM key stops the API from starting even when the key is built into the image (TS-05).

5. Edit `deploy/offline.env` and set `RS_SECRET_KEY` (64 hex characters), `RS_VENDOR_PUBLIC_KEY` (the full PEM in double quotes, or remove the entry if the key is built in), `POSTGRES_PASSWORD` (48 hex characters), `RS_ADMIN_EMAIL`, `RS_ADMIN_PASSWORD` (blank, or at least 12 characters; the example's placeholder is never used), `RS_PUBLIC_URL=https://<riftscope-host>`, `RS_COOKIE_SECURE=` (blank) and `RS_HTTP_PORT` (default `8080`). Any other `RS_` setting from §5.2 may be added to this file.

   > **Warning:** Always pass `--env-file deploy/offline.env`. Without it Compose takes `POSTGRES_PASSWORD`, `RS_PUBLIC_URL`, `RS_COOKIE_SECURE` and `RS_HTTP_PORT` from the shell or a `deploy/.env` file instead, because the compose file's `environment:` entries override its `env_file:`. The database would then be created with the password `riftscope` and the public URL would stay `http://localhost:8080` (OI-02).

6. Start, without `--build` (the host cannot build): `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml up -d`.
7. Wait until the API answers: `curl -fsS http://localhost:8080/api/health` prints `{"status":"ok"}`.
8. If you left `RS_ADMIN_PASSWORD` blank: `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml logs api | grep "Seeded admin"`.
9. Put your TLS proxy in front of the host port (P-CFG-03), then continue with P-INS-05, P-INS-06, P-LIC-01 and P-DEF-03.

**Verify:**
- `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml ps` shows `db` as `healthy` and `api` and `web` running.
- `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml exec api printenv RS_PUBLIC_URL` prints your URL, which shows that the env file was applied.

**If it fails:** TS-02 to TS-08 (`api` exits), TS-12 (database).
**Undo / rollback:** `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml down` keeps the volumes. Adding `-v` deletes `db-data` and `offline-data` with all data.
**Sources:** `deploy/README.md` (§2–§4), `deploy/docker-compose.offline.yml`, `deploy/offline.env.example`, `deploy/Dockerfile.api`, `api/app/offline/trust.py` (`problem`)

### 4.4 First sign-in

How the first administrator is created: every time the `api` container starts, it runs `python -m app.seed` after the migrations. If no user with the role **Admin** exists, the seed creates one with the email `RS_ADMIN_EMAIL` (lower-cased) and the name `RS_ADMIN_NAME`. It uses `RS_ADMIN_PASSWORD` only if that is at least 12 characters long and does not start with `change-me`. Otherwise it generates a 24-character password and writes it once to the `api` log as `Seeded admin <email> with generated password: <password>`. While any Admin exists, later starts log `Admin already present; nothing to seed`, and changing `RS_ADMIN_EMAIL` or `RS_ADMIN_PASSWORD` has no effect. The first administrator is created even when the license's seat limit is reached.

#### P-INS-05 Sign in for the first time

**Who:** the first administrator.
**When:** right after installation.
**Before you start:** the URL (`RS_PUBLIC_URL`), the value of `RS_ADMIN_EMAIL`, and the password: the one you set, the generated one from the `api` log (`docker compose logs api | grep "Seeded admin"`), or `SERVICE_PASSWORD_ADMIN` on Coolify.

**Steps:**

1. Open `<base-url>`. On **Sign in to RiftScope**, enter **Work email** and **Password**, then select **Sign in**.
2. Open **Account menu** (bottom of the navigation) and select **Change password**. Enter **Current password**, **New password** (at least 12 characters) and **New password again**, then select **Change password**.
3. Remove the initial password from configuration: set `RS_ADMIN_PASSWORD=` (blank) in `.env` or `deploy/offline.env` and apply it (P-CFG-01).
4. Add a second, named administrator (P-USR-01). There is no administrator password reset (OI-08), so a second Admin is your recovery path.

**Verify:** **Govern → Users** lists your account as **Admin**; **Govern → Audit log** shows `auth.login` and `user.password_change` for your email.
**If it fails:** TS-13 (no usable admin password), TS-14 (sign-in refused).
**Undo / rollback:** not applicable.
**Sources:** `api/app/seed.py`, `api/app/security.py` (`MIN_PASSWORD_LENGTH`), `api/Dockerfile`, `deploy/Dockerfile.api`, `web/src/features/auth/LoginPage.tsx`, `web/src/features/account/ChangePasswordDialog.tsx`, `web/src/components/layout/AppShell.tsx`

### 4.5 Post-installation checks

#### P-INS-06 Check a new installation

**Who:** host administrator and RiftScope Admin.
**When:** after P-INS-01, P-INS-02 or P-INS-04, and after every upgrade.
**Before you start:** you are signed in as an Admin. Commands below use the root `compose.yaml` form; on the air-gapped path add `--env-file deploy/offline.env -f deploy/docker-compose.offline.yml` after `docker compose`.

**Steps:**

| # | Check | How | Expected |
|---|---|---|---|
| 1 | Containers | `docker compose ps` | `db` healthy; `api`, `web` (and `worker`, `mobsf` on the root file) running |
| 2 | Health through TLS | `curl -fsS <base-url>/api/health` | `{"status":"ok"}` |
| 3 | Production mode | `docker compose exec api printenv RS_ENV` | `production` |
| 4 | Secure cookies | `docker compose exec api python -c "from app.config import get_settings; print(get_settings().secure_cookies)"` | `True` |
| 5 | Scan executor | **Assess → Scans**, status panel above the list; root file also `docker compose logs worker \| grep "scan worker 'worker' started"` | The executor is shown as **reporting** (embedded: **API (built in)**) |
| 6 | Vendor key | **System → Licensing & Offline**, panel **Vendor signing key** | A key ID with "Built into this build. Configuration cannot replace it." or "From RS_VENDOR_PUBLIC_KEY.", no warning about the **development** key, and the key ID your vendor stated |
| 7 | Installation ID | Same page, panel **This installation** | **Installation ID** `rsi_` followed by 32 hex digits. Record it: bound licenses name it. |
| 8 | APK deep analysis | **System → Scan configuration**, tab **APK rules**, panel **Deep analysis** | **MobSF** and **Decompile** show **ready** where configured (MobSF only on the root file unless you added it) |
| 9 | Audit log | **Govern → Audit log** | **Chain intact** |
| 10 | Edition | **System → Licensing & Offline** | **Unlicensed** (Community) until you install a license (P-LIC-01) |
| 11 | Baseline backup | P-OPS-03 | A database dump and a content archive |

**Verify:** every row shows the expected result.
**If it fails:** row 3: §2.4 and HC-01; row 4: §5.3; row 5: TS-33; row 6: TS-05, TS-06; row 8: TS-35, TS-36; row 9: TS-43.
**Undo / rollback:** not applicable.
**Sources:** `api/app/routers/health.py`, `api/app/config.py` (`secure_cookies`), `api/app/worker.py`, `web/src/features/scans/ScanMonitorPanel.tsx`, `web/src/features/system/OfflinePage.tsx`, `web/src/features/apk/ApkEnginesPanel.tsx`, `web/src/features/audit/AuditPage.tsx`

## 5. Configuration

### 5.1 How configuration works

RiftScope reads its settings once, when a process starts, from environment variables. Each setting is a field of the `Settings` class in `api/app/config.py`; its variable name is `RS_` followed by the field name in upper case (`secret_key` → `RS_SECRET_KEY`). There are 77 settings and no aliases.

- **Precedence:** process environment, then a `.env` file in the process's working directory (`/app/.env` in the containers; an image built from a clean checkout has none, HC-20), then the default in code.
- **Parsing:** names are not case-sensitive. Booleans accept `true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off`. Lists and maps are JSON: `RS_CORS_ORIGINS='["https://riftscope.example.org"]'`, `RS_AI_MINUTES_SAVED='{"triage": 6}'`. A blank `RS_COOKIE_SECURE` means "not set". A value outside the allowed range stops the process at start (TS-11).
- **Applying a change:** settings are read once per process, so a change takes effect only when the process starts again. A changed environment variable reaches a container only when Compose recreates it (`docker compose up -d`, P-CFG-01); `docker compose restart` keeps the old values.
- **Start-up guards:** the API refuses to start on unsafe combinations (TS-02 to TS-08, and TS-09 when it executes scans itself), and so does the worker (TS-02 to TS-04, TS-09, TS-10).

**What reaches the containers.** A compose file passes to a container only the variables it names. Values in the root `.env` that `compose.yaml` does not name have no effect (OI-06).

| Compose file and service | `RS_` variables it passes (every other setting keeps its default) |
|---|---|
| `compose.yaml`, `api` | `RS_ADMIN_EMAIL`, `RS_ADMIN_PASSWORD`, `RS_APK_DECOMPILE`, `RS_APK_MAX_MB`, `RS_APK_REVIEW_HOSTED`, `RS_COOKIE_SECURE`, `RS_CORS_ORIGINS`¹, `RS_DATABASE_URL`¹, `RS_ENV`, `RS_MOBSF_API_KEY`, `RS_MOBSF_TIMEOUT_SECONDS`, `RS_MOBSF_URL`, `RS_NOTIFY_ALLOW_HTTP`, `RS_NOTIFY_ALLOW_PRIVATE`, `RS_OFFLINE_DATA_DIR`², `RS_OIDC_AUTO_PROVISION`, `RS_OIDC_CLIENT_ID`, `RS_OIDC_CLIENT_SECRET`, `RS_OIDC_DEFAULT_ROLE`, `RS_OIDC_ISSUER`, `RS_OIDC_PROVIDER_NAME`, `RS_PASSWORD_LOGIN_ENABLED`, `RS_PUBLIC_URL`, `RS_SCAN_WORKER`², `RS_SECRET_KEY`, `RS_SMTP_FROM`, `RS_SMTP_HOST`, `RS_SMTP_PASSWORD`, `RS_SMTP_PORT`, `RS_SMTP_STARTTLS`, `RS_SMTP_USER`, `RS_TRUST_DEV_VENDOR_KEY`, `RS_UPDATE_SERVER_URL`, `RS_VENDOR_PUBLIC_KEY` |
| `compose.yaml`, `worker` | `RS_APK_DECOMPILE`, `RS_APK_REVIEW_HOSTED`, `RS_DATABASE_URL`¹, `RS_ENV`, `RS_MOBSF_API_KEY`, `RS_MOBSF_TIMEOUT_SECONDS`, `RS_MOBSF_URL`, `RS_OFFLINE_DATA_DIR`², `RS_PUBLIC_URL`, `RS_SCAN_WORKER`², `RS_SCAN_WORKER_ID`, `RS_SECRET_KEY`, `RS_TRUST_DEV_VENDOR_KEY`, `RS_UPDATE_SERVER_URL`, `RS_VENDOR_PUBLIC_KEY` |
| `deploy/docker-compose.coolify.yml`, `api` | `RS_ADMIN_EMAIL`, `RS_ADMIN_PASSWORD`¹, `RS_AI_ENABLED`², `RS_AI_MODE`, `RS_APK_MAX_MB`, `RS_APK_REVIEW_HOSTED`, `RS_COOKIE_SECURE`², `RS_CORS_ORIGINS`¹, `RS_DATABASE_URL`¹, `RS_ENV`², `RS_MOBSF_API_KEY`, `RS_MOBSF_URL`, `RS_OFFLINE_DATA_DIR`², `RS_PUBLIC_URL`¹, `RS_SECRET_KEY`¹, `RS_UPDATE_SERVER_URL`, `RS_VENDOR_PUBLIC_KEY` |
| `deploy/docker-compose.offline.yml`, `api` | Every variable in `deploy/offline.env` (`env_file`), except these, which the file sets itself: `RS_AIR_GAPPED`², `RS_COOKIE_SECURE`, `RS_CORS_ORIGINS`¹, `RS_DATABASE_URL`¹, `RS_ENV`², `RS_OFFLINE_DATA_DIR`², `RS_PUBLIC_URL` |

¹ Built by the compose file from other values (database password, public URL, or Coolify's generated values). ² Fixed by the compose file: `RS_SCAN_WORKER=external` (root), `RS_OFFLINE_DATA_DIR=/data/offline` (all), `RS_ENV=production` (Coolify, air-gapped), `RS_COOKIE_SECURE=true` and `RS_AI_ENABLED=true` (Coolify), `RS_AIR_GAPPED=true` (air-gapped).

To set any other variable on the root file, use P-CFG-02. On Coolify, add the variable to the compose file (P-INS-02, step 3).

#### P-CFG-01 Change a setting

**Who:** host administrator.
**When:** whenever you change a value in §5.2.
**Before you start:** check in the table above that the variable reaches the container that uses it. Back up the env file first.

**Steps:**

1. Edit the value: root file, in `.env` (or in `compose.site.yaml` for variables `compose.yaml` does not pass); air-gapped, in `deploy/offline.env`; Coolify, in the resource's environment variables.
2. Apply it. Root: `docker compose up -d`. Air-gapped: `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml up -d`. Coolify: redeploy the resource. Compose recreates only the containers whose configuration changed.

**Verify:** `docker compose exec api printenv <VARIABLE>` (or `worker`) prints the new value, and `docker compose ps` shows the container running.
**If it fails:** if the container exits, read `docker compose logs api` and see TS-02 to TS-12.
**Undo / rollback:** restore the previous value and apply it again.
**Sources:** `api/app/config.py` (`Settings`, `get_settings`), `compose.yaml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`

#### P-CFG-02 Add site settings to a Compose installation

**Who:** host administrator.
**When:** at installation (P-INS-01, step 6), or when you need a variable that `compose.yaml` does not pass.
**Before you start:** a working root `compose.yaml` installation or one being installed. Decide where your TLS proxy runs: on this host (bind `web` to `127.0.0.1`) or elsewhere (bind to all interfaces and restrict with the host firewall).

**Steps:**

1. Create `compose.site.yaml` next to `compose.yaml`, for example:

   ```yaml
   # Site settings for this installation. Keep this file with your .env backup.
   services:
     db:
       restart: unless-stopped
     api:
       restart: unless-stopped
       environment:
         RS_SESSION_TTL_MINUTES: "240"
     worker:
       environment:
         RS_SCAN_POLL_SECONDS: "2"
     web:
       restart: unless-stopped
       ports:
         - "127.0.0.1:8080:80"
   ```

   Quote every value. Add a variable to `worker` as well as `api` when both use it (for example the AI settings, which the worker uses for the APK review).
2. Add this line to `.env`, so that every `docker compose` command uses the two files (Docker Compose reads `COMPOSE_FILE` from the `.env` file in the working directory; OI-23): `COMPOSE_FILE=compose.yaml:compose.site.yaml`. This stops `docker-compose.override.yml` from loading; that file only published `web` on port 8080 of all interfaces and `db` on `127.0.0.1:5432`, so keep a `ports` entry for `web` in your file.
3. Check the result: `docker compose config --quiet` prints nothing when the files are valid.
4. Apply: `docker compose up -d`.

**Verify:** `docker compose ps` shows the port binding you chose for `web`; `docker compose exec api printenv RS_SESSION_TTL_MINUTES` prints `240`.
**If it fails:** `docker compose config` prints the error with the file and line.
**Undo / rollback:** delete the `COMPOSE_FILE` line (and the file), then `docker compose up -d`.
**Sources:** `compose.yaml`, `docker-compose.override.yml`, `.gitignore`

### 5.2 Configuration reference

Defaults are exactly as in `api/app/config.py`. Where a compose file or image sets a different value, the Default column says so. "Set by compose" means every shipped compose file provides the value. Ranges are enforced at start (TS-11).

#### 5.2.1 Core and database

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_ENV` | `development` (root `compose.yaml`: `${RS_ENV:-development}`; Coolify and air-gapped files, and the `deploy/Dockerfile.api` image: `production`) | String. `development`, `dev`, `local`, `test`, `testing`, `ci` (any case) select development mode; anything else selects production mode | Yes: a production value such as `production` | Selects the start-up guards (§2.4) | A typo gets the production guards, not none. Never run production in development mode (HC-01). |
| `RS_DATABASE_URL` | `postgresql+psycopg://riftscope:riftscope@localhost:5432/riftscope` (set by compose from the database password) | SQLAlchemy URL with the `postgresql+psycopg` driver | Set by compose | Database for migrations, the API and the worker | Contains the database password; use a hex password so it needs no URL escaping. |

#### 5.2.2 Sessions, cookies and public URL

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_SECRET_KEY` | `dev-insecure-change-me` | String. Never starting with `change-me`; in production at least 32 characters and not starting with `dev-` | Yes | Signs session tokens (HS256) and the OIDC state cookie; the key that encrypts stored secrets is derived from it (HKDF-SHA256, Fernet) | Whoever knows it can sign in as anyone. Generate with `openssl rand -hex 32`, store apart from backups; changing it ends sessions and makes stored secrets unreadable (P-KEY-01). |
| `RS_SESSION_COOKIE` | `rs_session` | String (cookie name) | No | Name of the session cookie | — |
| `RS_SESSION_TTL_MINUTES` | `480` (computed as `60 * 8`) | Integer | No | Session lifetime: cookie max-age and token expiry | Shorter limits the use of a stolen cookie. |
| `RS_COOKIE_SECURE` | Not set: computed after loading as `true` when `RS_PUBLIC_URL` starts with `https://`, else `false` | Boolean, or blank for "not set" | No: leave blank behind https | Marks the session and OIDC cookies `Secure` | Never set `false` behind https (HC-08). |
| `RS_PUBLIC_URL` | `http://localhost:5173` (root and air-gapped files: `http://localhost:8080` unless set; Coolify file: `SERVICE_URL_WEB`) | URL, without a trailing slash | Yes: the https URL users open | Base of the OIDC redirect URI, of links in notifications and issue trackers, and of the `Secure` cookie default; compose files also build `RS_CORS_ORIGINS` from it | Must be `https://` in production. |
| `RS_CORS_ORIGINS` | `["http://localhost:5173"]` (set by compose to `["<RS_PUBLIC_URL>"]`) | JSON list of origins | Set by compose | Origins allowed to call the API cross-origin with credentials. The bundled web server is same-origin, so it matters only for a UI hosted elsewhere | Credentials are allowed for listed origins: never add an origin you do not control. |

#### 5.2.3 First administrator

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_ADMIN_EMAIL` | `admin@riftscope.local` | Email address (lower-cased) | Recommended at first start | Email of the administrator seeded when no Admin exists | Use a named, monitored address. |
| `RS_ADMIN_PASSWORD` | Not set | String; used only if at least 12 characters and not starting with `change-me` | No | Initial password of the seeded administrator; blank or unusable: a generated password is printed once in the `api` log | Plain text in the env file: clear it after the first sign-in (P-INS-05). |
| `RS_ADMIN_NAME` | `Administrator` | String | No | Display name of the seeded administrator | — |

#### 5.2.4 Sign-in and lockout

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_PASSWORD_LOGIN_ENABLED` | `true` | Boolean | No | `false` refuses email and password sign-in (`Password login is disabled`); SSO and API tokens keep working | Turn off only after SSO works for at least two administrators (P-CFG-05). |
| `RS_MAX_FAILED_LOGINS` | `10` | Integer | No | Failed sign-ins, and wrong current passwords in **Change password**, that lock an account | Lower values slow guessing but make it easier to lock someone out. |
| `RS_LOCKOUT_MINUTES` | `15` | Integer | No | How long a lock lasts | There is no manual unlock (OI-08). |

#### 5.2.5 Single sign-on (OIDC)

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_OIDC_ISSUER` | Not set | Issuer URL | No | Discovery at `<issuer>/.well-known/openid-configuration`. SSO is on only when issuer, client ID and client secret are all set | Use an `https://` issuer. |
| `RS_OIDC_CLIENT_ID` | Not set | String | No | Client ID registered at the identity provider | — |
| `RS_OIDC_CLIENT_SECRET` | Not set | String | No | Client secret | Secret. Not passed by the Coolify file (OI-04). |
| `RS_OIDC_PROVIDER_NAME` | `SSO` | String | No | Text of the button **Continue with <name>** | — |
| `RS_OIDC_SCOPES` | `openid email profile` | Space-separated scopes | No | Scopes requested in the authorization-code flow with PKCE (`S256`) | The `email` claim is needed to link or provision accounts. |
| `RS_OIDC_AUTO_PROVISION` | `false` | Boolean | No | `true` creates an unknown SSO user at first sign-in; needs the Professional feature `sso.provisioning`, and a seat if the role takes one | Leave off unless every user of the identity provider may enter RiftScope. |
| `RS_OIDC_DEFAULT_ROLE` | `Developer` | `Admin`, `Lead`, `Tester`, `Developer`; `ClientViewer` makes provisioning refuse | No | Role given to auto-provisioned users. Not checked at start: an invalid value fails the first provisioning sign-in (TS-18, OI-20) | Never `Admin`. |

#### 5.2.6 Licensing, definitions and offline operation

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_VENDOR_PUBLIC_KEY` | Empty | One or more (up to 8) Ed25519 public-key PEM blocks, with their line breaks | Yes, unless the image has a key under `api/vendor-keys/` | The trusted vendor keys for licenses and bundles, used only when no key is built in. With none, nothing verifies and RiftScope runs as Community | A value without a valid PEM block stops the API (TS-05); the development key stops it in production (TS-06). Obtain the key over a trusted channel. |
| `RS_TRUST_DEV_VENDOR_KEY` | `false` | Boolean | Must stay `false` | Trusts the development key from `deploy/dev-keys`, only in development mode (any of the six development values of `RS_ENV`, OI-19) and never beside built-in keys | Its private half is in the repository: anyone can sign a license with it. Production refuses to start with it `true`. |
| `RS_UPDATE_SERVER_URL` | Not set | `https://` URL; `http://` accepted only in development | No | The vendor's Update Server, for **Activate online**, **Check for updates** and automatic updates. Ignored when `RS_AIR_GAPPED` is `true` | Another scheme stops the API (TS-07). Requests carry the license, the installation ID, the RiftScope version, the installed definition releases and update-check results; never targets, scans, findings or users. |
| `RS_OFFLINE_DATA_DIR` | `offline-data` (relative to the working directory `/app`; set by compose to `/data/offline`) | Path | Set by compose | Where verified bundle content, definition packages, uploaded Nuclei templates and pending APKs are written; `api` and `worker` must share it | Back it up (P-OPS-03). |
| `RS_AIR_GAPPED` | `false` (`deploy/Dockerfile.api` image: `true`, inherited by Coolify; air-gapped file: `true`) | Boolean | No | Shown in the UI; no call to the Update Server whatever `RS_UPDATE_SERVER_URL` says; update mode forced to **Off**; hosted AI refused | — |

#### 5.2.7 Scan engines

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_NUCLEI_TEMPLATES_DIR` | Empty | Path inside the container | No | A mounted Nuclei templates directory. It takes precedence over uploaded templates and over the vendor's `nuclei-templates` package. No compose file mounts one: you add the volume | Mount it read-only. |
| `RS_ZAP_PATH` | `zap.sh` | Command name on `PATH`, or full path | No | ZAP launcher, started once per scan that includes ZAP | — |
| `RS_ZAP_MEMORY_MB` | `1024` | Integer, 256–16384 | No | JVM heap for each running ZAP | Allow this much memory per concurrent ZAP scan. |

#### 5.2.8 Scan execution

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_SCAN_WORKER` | `embedded` (root `compose.yaml`: `external`) | `embedded` or `external` | No | `embedded`: the API process executes approved scans and APK deep analysis. `external`: the API only queues them and `python -m app.worker` processes execute them | With `external` and no worker running, scans stay queued (TS-33). |
| `RS_SCAN_WORKER_ID` | Empty: a worker then uses `worker`; the embedded API always uses `api` and ignores this setting (root `worker`: `${RS_SCAN_WORKER_ID:-worker}`) | String, at most 64 characters | No | Name a worker claims scans under; give each worker its own. `deploy/README.md` gives the default as `worker` (OI-11) | A second live worker with the same ID refuses to start (TS-10). |
| `RS_SCAN_POLL_SECONDS` | `2.0` | Number, 0.2–60 | No | How often the executor reads the queue, stop requests and the kill switch: the worst-case delay before **Stop** or the kill switch reaches a worker's scans | Keep it low. |
| `RS_SCHEDULE_TICK_SECONDS` | `30.0` | Number, 1–3600 | No | How often due scan schedules and a due automatic definition check are looked for | — |
| `RS_SCAN_SIGNAL_GRACE_SECONDS` | `60.0`. Effective value: the larger of this and 5 × `RS_SCAN_POLL_SECONDS`, unless it is `0` | Number, 0–3600; `0` switches it off | No | When the executor has not read the database for this long, it ends its own running scans and keeps what they found | Must stay below `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS`; `0` with `external` refuses start (TS-09). |
| `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS` | `180.0` | Number, 30–86400 | No | An executor silent this long is taken for lost; its scans are closed out as interrupted and their slots freed | — |
| `RS_SCAN_SHUTDOWN_GRACE_SECONDS` | `20.0` | Number, 0–600 | No | On stop, how long the executor waits for running scans to store their results | Give the container at least this long to stop (the root `worker` has `stop_grace_period: 30s`). |
| `RS_SCAN_APPROVAL_MAX_AGE_HOURS` | `24.0` | Number, 0–8760; `0` = no limit | No | An approved scan that waited longer for a slot is blocked as approved too long ago and must be planned and approved again | Keeps approvals current. |
| `RS_SCHEDULE_MISFIRE_GRACE_HOURS` | `6.0` | Number, 0–168; `0` = start however late | No | A scheduled run found overdue by more than this is recorded as missed; a schedule with a shorter interval uses its interval | — |

#### 5.2.9 APK static analysis

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_APK_MAX_MB` | `200` | Integer, 1–500 | No | Largest APK accepted. The bundled nginx limits a whole-file upload to 512 MB | — |
| `RS_APK_ANALYSIS_SECONDS` | `120.0` | Number, 5–280 | No | Time budget for the built-in checks during the upload request; checks that did not finish are reported incomplete. Not passed by `compose.yaml` (OI-06) | — |

#### 5.2.10 APK deep analysis

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_MOBSF_URL` | Empty: the MobSF stage is off (root `compose.yaml`: `http://mobsf:8000`) | `http://` or `https://` URL | No | MobSF REST API address | MobSF is not behind the scope proxy: keep it on an internal network (HC-05). |
| `RS_MOBSF_API_KEY` | Empty (root `compose.yaml` refuses to start without it) | String | Required by root `compose.yaml` | MobSF REST API key; the same value is given to the `mobsf` container as `MOBSF_API_KEY` | Secret. Generate with `openssl rand -hex 32`. |
| `RS_MOBSF_TIMEOUT_SECONDS` | `1800` | Integer, 60–14400 | No | One MobSF scan, from upload to report | — |
| `RS_MOBSF_KEEP_SCANS` | `false` | Boolean | No | `true` leaves each scan in MobSF instead of deleting it after the report is read | Keeps copies of uploaded apps in MobSF. |
| `RS_APK_DECOMPILE` | `true` | Boolean | No | Runs jadx and apktool when they are installed | — |
| `RS_JADX_PATH` | `jadx` | Command name or path | No | jadx command | — |
| `RS_APKTOOL_PATH` | `apktool` | Command name or path | No | apktool command | — |
| `RS_APK_DECOMPILE_SECONDS` | `900` | Integer, 30–7200 | No | Time for both decompilers together | — |
| `RS_APK_DECOMPILE_MEMORY_MB` | `2048` | Integer, 256–32768 | No | JVM heap for each decompiler | — |
| `RS_APK_DECOMPILE_DISK_MB` | `4096` | Integer, 64–1048576 | No | What one decompiler may write to its working directory. Not passed by `compose.yaml` (OI-06) | Limits damage from a crafted archive. |
| `RS_APK_REVIEW_MAX_FILES` | `40` | Integer, 1–400 | No | Decompiled files handed to the AI code review | — |
| `RS_APK_REVIEW_FILE_CHARS` | `6000` | Integer, 500–40000 | No | Characters kept of each file for the review | — |
| `RS_APK_REVIEW_HOSTED` | `false` | Boolean | No | With the hosted model (`RS_AI_MODE=anthropic`), `true` sends decompiled code of every upload to it; with the built-in or a self-hosted model the review runs regardless | Keep `false` unless decompiled code may leave the installation (HC-19). |

#### 5.2.11 AI assistance

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_AI_ENABLED` | `true` (Coolify file: `true`) | Boolean | No | `false` switches the AI layer off (mode `disabled`) | — |
| `RS_AI_MODE` | `heuristic` | `heuristic` (built-in deterministic proposer), `self_hosted` (OpenAI-compatible endpoint), `anthropic` (hosted Claude), `disabled` | No | Which backend makes proposals. Model modes need the Professional feature `ai.models`; without it the built-in proposer answers. An unknown value shows the AI as misconfigured (TS-40) | `anthropic` sends prompts outside the installation and is refused when `RS_AIR_GAPPED=true`. |
| `RS_AI_MODEL` | `claude-opus-5-5` | String | No | Hosted model ID, or the self-hosted served model name | — |
| `RS_AI_BASE_URL` | Not set | URL, for example `http://llm:8000/v1` | Needed for `self_hosted` | Self-hosted endpoint | — |
| `RS_AI_API_KEY` | Not set | String | Needed for `anthropic`; for `self_hosted` only if the endpoint requires one | API key for the model backend | Secret. |
| `RS_AI_TIMEOUT_S` | `60` | Integer (seconds) | No | One model call, its retries included | — |
| `RS_AI_TOTAL_TIMEOUT_S` | `240` | Integer (seconds) | No | One whole proposal; kept under the proxy's 300 s read timeout | — |
| `RS_AI_MAX_EVIDENCE_CHARS` | `6000` | Integer | No | Evidence is cut to this length before redaction | — |
| `RS_AI_REDACT_PII` | `true` | Boolean | No | Redacts email addresses and other personal data, in addition to secrets, before text reaches a model | Keep `true`. |
| `RS_AI_MINUTES_SAVED` | `{}` (each agent carries its own default) | JSON object of agent kind to minutes; kinds `spec`, `planner`, `triage`, `reporter`, `remediation`, `apk_review`, `compliance` | No | Minutes of work one accepted proposal stands for, used by the AI Console's time-saved estimate | — |

#### 5.2.12 Notifications and email

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_NOTIFY_ALLOW_HTTP` | `false` | Boolean | No | Allows `http://` webhook and Jira URLs | Keep `false` in production (HC-18). |
| `RS_NOTIFY_ALLOW_PRIVATE` | `false` | Boolean | No | Allows webhook and Jira destinations that resolve to private, loopback, link-local, reserved or metadata addresses | Weakens the SSRF guard; enable only for an internal chat or Jira server. |
| `RS_NOTIFY_TIMEOUT_SECONDS` | `10.0` | Number (seconds) | No | Timeout for webhook deliveries, SMTP and issue-tracker calls | — |
| `RS_SMTP_HOST` | Not set: email is off | Host name | No | SMTP relay for email channels | — |
| `RS_SMTP_PORT` | `587` | Integer | No | Relay port; `465` uses implicit TLS | — |
| `RS_SMTP_USER` | Not set | String | No | Login user; RiftScope logs in only when it is set | — |
| `RS_SMTP_PASSWORD` | Not set | String | No | Login password | Secret. |
| `RS_SMTP_FROM` | `RiftScope <riftscope@localhost>` | Address | No | `From` header of notification emails | — |
| `RS_SMTP_STARTTLS` | `true` | Boolean | No | Uses STARTTLS on ports other than 465; the relay's certificate is verified | Keep `true`. |

#### 5.2.13 Background jobs and capacity

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_BACKGROUND_JOBS` | `true` | Boolean | No | Starts the notification sender and the periodic sweep in this API process. Set `false` on every API process but one | — |
| `RS_DB_POOL_SIZE` | `10` | Integer, 1–500 | No | Database connections a process keeps open | — |
| `RS_DB_MAX_OVERFLOW` | `20` | Integer, 0–500 | No | Further connections a process may open under load | — |
| `RS_MAX_CONCURRENT_REQUESTS` | `16` | Integer, 1–32; must be smaller than `RS_DB_POOL_SIZE` + `RS_DB_MAX_OVERFLOW` | No | Requests one API process serves at once; the rest wait their turn | A wrong combination stops the API (TS-08). |
| `RS_REQUEST_QUEUE_SECONDS` | `10.0` | Number, 0.05–120 | No | How long a waiting request waits before it is answered `503` with `Retry-After` | — |

#### 5.2.14 Variables used only by compose files, images and entrypoints

These are not RiftScope settings: `api/app/config.py` does not read them. They are *compose-only* (read by Docker Compose or Coolify for interpolation, or by another container) or *image-only* (set in a Dockerfile).

| Variable | Kind | Used by | Default | Effect |
|---|---|---|---|---|
| `RS_DB_PASSWORD` | Compose-only | `compose.yaml` (`db` and the `RS_DATABASE_URL` of `api` and `worker`) | `riftscope` | PostgreSQL password, applied when the data volume is first initialised |
| `POSTGRES_PASSWORD` | Compose-only | `deploy/docker-compose.offline.yml` (`db` and `RS_DATABASE_URL`) | `riftscope` | Same role on the air-gapped path; read through `--env-file deploy/offline.env` |
| `RS_HTTP_PORT` | Compose-only | `deploy/docker-compose.offline.yml` (`web` ports) | `8080` | Host port of the web service |
| `POSTGRES_DB` | Compose-only | `deploy/docker-compose.coolify.yml` | `riftscope` | Database name on Coolify |
| `SERVICE_FQDN_WEB_80` | Compose-only (Coolify) | `web` service in `compose.yaml` and the Coolify file | `/` | Tells Coolify to expose container port 80 with a domain and TLS |
| `SERVICE_URL_WEB` | Compose-only (Coolify, generated) | `api` in the Coolify file; fallback for `RS_PUBLIC_URL` in `compose.yaml` | — | Public URL of `web`, used for `RS_PUBLIC_URL` and `RS_CORS_ORIGINS` |
| `SERVICE_PASSWORD_64_SECRETKEY` | Compose-only (Coolify, generated) | `api` in the Coolify file | — | Becomes `RS_SECRET_KEY` |
| `SERVICE_USER_POSTGRES`, `SERVICE_PASSWORD_POSTGRES` | Compose-only (Coolify, generated) | `db` and `api` in the Coolify file | — | Database user and password |
| `SERVICE_PASSWORD_ADMIN` | Compose-only (Coolify, generated) | `api` in the Coolify file | — | Becomes `RS_ADMIN_PASSWORD` |
| `MOBSF_API_KEY` | Compose-only | `mobsf` container in `compose.yaml` | From `RS_MOBSF_API_KEY` | MobSF's own REST API key |
| `MOBSF_DOMAIN_MALWARE_SCAN` | Compose-only | `mobsf` container in `compose.yaml` | `"0"` | Stops MobSF looking up the domains an app names |
| `COMPOSE_FILE` | Compose-only (your `.env`, P-CFG-02) | Docker Compose | Not set | Which compose files every command uses |
| `RS_CHROMIUM_PATH` | Image-only | Both API images; read by `app/reporting/html_to_pdf.cjs`, not by `Settings` | `/usr/bin/chromium` | Chromium used to render PDF reports |
| `RS_ENV`, `RS_AIR_GAPPED` | Image defaults | `deploy/Dockerfile.api` | `production`, `true` | Defaults for these two settings in that image (Coolify inherits `RS_AIR_GAPPED=true`) |
| `UV_OFFLINE`, `PYTHONUNBUFFERED`, `PYTHONDONTWRITEBYTECODE` | Image-only | `deploy/Dockerfile.api` (`UV_OFFLINE`, `PYTHONUNBUFFERED`); `api/Dockerfile` (`PYTHONUNBUFFERED`, `PYTHONDONTWRITEBYTECODE`) | `1` each | No package download when the container starts; unbuffered log output; no `.pyc` files written |
| `NUCLEI_VERSION`, `NUCLEI_SHA256`, `JADX_VERSION`, `APKTOOL_VERSION`, `ZAP_VERSION`, `ZAP_SHA256` | Build arguments | Both API Dockerfiles | `3.11.1`, the published checksum, `1.5.1`, `2.11.1`, `2.17.0`, the published checksum | Versions of the tools downloaded at build time |

`deploy/api-entrypoint.sh` reads no variables: it hands the content volume to the service user and drops root privileges.

**Sources:** `api/app/config.py` (`Settings`, `secret_key_problem`, `scan_signal_grace_effective`, `scan_executor_problem`, `capacity_problem`, `_secure_cookies_follow_the_url`), `api/app/offline/trust.py`, `api/app/offline/online.py`, `api/app/offline/updates.py` (`report`), `api/app/scanning/dispatch.py` (`owner_id`), `api/app/seed.py`, `api/app/routers/oidc.py`, `api/app/ai/providers/__init__.py` (`current_mode`), `api/app/ai/types.py` (`AgentKind`), `api/app/notify.py` (`send_email`), `api/app/outbound.py`, `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `api/Dockerfile`, `deploy/Dockerfile.api`, `deploy/api-entrypoint.sh`, `api/app/reporting/html_to_pdf.cjs`

### 5.3 Public URL, TLS and reverse proxy

The containers speak plain HTTP. TLS is terminated in front of `web`: by your reverse proxy on the root and air-gapped paths, by Coolify's proxy on Coolify.

What the bundled nginx (`web`) does, and what your outer proxy must therefore allow:

- **Request bodies:** 2 MB for ordinary API calls; 8 MB for one piece of a file sent in pieces (`/api/uploads/<id>`; the web app sends 4 MB pieces); 20 MB for documents (Rules of Engagement, authorization letters, specs) and bulk pastes; 512 MB for a whole file sent to the APK, Nuclei-template and bundle routes. If only the web app uploads, 20 MB is enough at the outer proxy; API clients that send whole files need up to 512 MB.
- **Timeout:** `proxy_read_timeout 300s`, for report generation and bundle imports. Give the outer proxy at least 300 seconds.
- **Headers:** `X-Content-Type-Options`, `X-Frame-Options DENY`, `Referrer-Policy same-origin`, a strict `Content-Security-Policy` on the web app, `server_tokens off`. No `Strict-Transport-Security`: set it at your TLS proxy (HC-23).
- **Client address:** nginx overwrites `X-Real-IP` with the address it received the connection from, and the API records that address in the audit log. Behind an outer proxy (including Coolify's), the audit log therefore shows the proxy's address, not the user's (OI-09).

The API does not read `X-Forwarded-Proto`: the OIDC redirect and the `Secure` cookie flag follow `RS_PUBLIC_URL`.

#### P-CFG-03 Put RiftScope behind TLS

**Who:** host administrator.
**When:** before users sign in, on the root or air-gapped path.
**Before you start:** a DNS name, a certificate for it, and a reverse proxy on this host or in front of it.

**Steps:**

1. Configure the proxy to forward `https://<riftscope-host>/` to the `web` host port (`http://127.0.0.1:8080/` by default), passing the original `Host` header, with a body limit of at least 20 MB (512 MB for whole-file API uploads) and a read timeout of at least 300 seconds.
2. Set `RS_PUBLIC_URL=https://<riftscope-host>` (no trailing slash) and leave `RS_COOKIE_SECURE` blank, then apply (P-CFG-01).
3. Allow only the proxy to reach the host port: bind `web` to `127.0.0.1` (P-CFG-02) or add a host firewall rule.

**Verify:** `curl -fsS https://<riftscope-host>/api/health` prints `{"status":"ok"}`; check 4 of P-INS-06 prints `True`; after signing in, the browser's developer tools show the cookie `rs_session` as `Secure` and `HttpOnly`.
**If it fails:** TS-19 (signed out right after sign-in), TS-42 (uploads refused with 413).
**Undo / rollback:** restore the previous `RS_PUBLIC_URL` and apply it.
**Sources:** `deploy/nginx.conf`, `web/nginx.conf`, `api/app/deps.py` (`client_ip`), `api/app/sessions.py`, `api/app/config.py`, `api/app/routers/oidc.py`, `api/app/staging.py`

### 5.4 Single sign-on (OIDC)

RiftScope supports OpenID Connect with the authorization-code flow and PKCE (`S256`). SSO is on when `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID` and `RS_OIDC_CLIENT_SECRET` are all set; the sign-in page then shows **Continue with <RS_OIDC_PROVIDER_NAME>**.

How an SSO identity becomes a RiftScope user:

1. An identity already linked (same issuer and subject) signs in as its account.
2. Otherwise, when the ID token carries an email, the identity provider must say it is verified (`email_verified` is `true`), or the sign-in is refused (`sso_email_unverified`), even with auto-provisioning. RiftScope then links the identity to the existing account with that email and records `user.sso_link` in the audit log. An account already linked to a different identity is refused (`sso_account_conflict`).
3. Otherwise (no account has that email, or the token carries no email) the user is refused (`sso_not_provisioned`), unless `RS_OIDC_AUTO_PROVISION=true` and the token carries an email: then a user is created with `RS_OIDC_DEFAULT_ROLE`, which needs the Professional feature `sso.provisioning` and, for Admin, Lead or Tester, a free tester seat (`sso_seat_limit`). A client viewer is never created this way: create the account with its organization first.
4. A disabled account is refused (`account_disabled`).

A password lockout does not block SSO sign-in. The flow's state is kept in a signed cookie `rs_oidc` for 10 minutes. The Coolify file does not pass the OIDC variables (OI-04).

#### P-CFG-04 Configure OIDC single sign-on

**Who:** host administrator together with the identity-provider administrator.
**When:** when users should sign in with your identity provider.
**Before you start:** `RS_PUBLIC_URL` is final and uses https; the `api` container can reach the identity provider over HTTPS.

**Steps:**

1. At the identity provider, register a confidential web client with the redirect URI `https://<riftscope-host>/api/auth/oidc/callback`, allow the scopes `openid email profile`, and make sure the ID token carries `email` and `email_verified` (the boolean `true`): RiftScope reads the claims of the ID token and does not call the user-info endpoint.
2. Set `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID` and `RS_OIDC_CLIENT_SECRET`; optionally `RS_OIDC_PROVIDER_NAME`, `RS_OIDC_AUTO_PROVISION` and `RS_OIDC_DEFAULT_ROLE`. `RS_OIDC_SCOPES` is not passed by `compose.yaml`; set it through P-CFG-02 if you need other scopes.
3. Apply (P-CFG-01).
4. Unless you use auto-provisioning, create each person's account first with the email the identity provider holds, and leave **Password** blank for an SSO-only account (P-USR-01).
5. Sign out, select **Continue with <name>** and sign in at the identity provider.

**Verify:** you return to RiftScope signed in; **Govern → Users** shows the badge `sso` on your account; the audit log shows `user.sso_link` (or `user.create` for an auto-provisioned user) and `auth.login` with `"method": "sso"`.
**If it fails:** TS-16, TS-17, TS-18.
**Undo / rollback:** blank the three variables and apply. Linked accounts keep their link; accounts without a password can then not sign in until SSO returns.
**Sources:** `api/app/routers/oidc.py` (`resolve_sso_user`, `oidc_login`, `oidc_callback`), `api/app/main.py` (`SessionMiddleware`), `api/app/config.py` (`oidc_enabled`), `web/src/features/auth/LoginPage.tsx`, `compose.yaml`

#### P-CFG-05 Make SSO the only way to sign in

**Who:** host administrator.
**When:** after SSO works, to make the identity provider the only way in.
**Before you start:** at least two administrators have signed in through SSO (badge `sso` on **Govern → Users**).

**Steps:**

> **Warning:** If SSO later fails while password sign-in is off, nobody can sign in through the web app until someone with host access sets `RS_PASSWORD_LOGIN_ENABLED=true` again and applies it.

1. Set `RS_PASSWORD_LOGIN_ENABLED=false` and apply (P-CFG-01).

**Verify:** the sign-in page shows only **Continue with <name>**; a password sign-in attempt answers `Password login is disabled`; API tokens still work.
**If it fails:** TS-15.
**Undo / rollback:** set `RS_PASSWORD_LOGIN_ENABLED=true` and apply.
**Sources:** `api/app/routers/auth.py` (`login`, `auth_config`), `api/app/api_tokens.py`, `web/src/features/auth/LoginPage.tsx`

### 5.5 Email and notifications

Administrators configure notification channels on **System → Notifications** (`system:manage`). Creating, changing and testing a channel needs a license with the feature `notifications` (Standard or above); existing channels keep working when a license lapses.

- **Events:** a scan finished; a scan plan waits for approval; a finding closed as fixed was observed again; a risk acceptance expires within 7 days; a risk acceptance expired.
- **Webhook channels:** a `POST` of a JSON document with the headers `X-RiftScope-Event` and `X-RiftScope-Delivery`, and `X-RiftScope-Signature: sha256=<hmac>` when the channel has a **Signing secret**. Redirects are not followed. The URL must be `https://` and resolve to a public address unless `RS_NOTIFY_ALLOW_HTTP` or `RS_NOTIFY_ALLOW_PRIVATE` relax that. The same guard applies to a Jira base URL.
- **Email channels:** plain text through the relay in `RS_SMTP_*`, up to 20 recipients per channel. Without `RS_SMTP_HOST`, the page says email is not configured and email deliveries fail.
- **Delivery:** up to 5 attempts, with pauses of 30 s, 2 min, 10 min and 30 min; errors that a retry cannot fix are not retried. Every attempt is listed under **Recent deliveries** with its status and last error.
- **Content:** IDs, titles, counts and links built from `RS_PUBLIC_URL`; never evidence, credentials or cookie values.
- The sender runs in API processes with `RS_BACKGROUND_JOBS=true`. Webhook signing secrets are stored encrypted with the key derived from `RS_SECRET_KEY`.

#### P-CFG-06 Configure email notifications

**Who:** host administrator, then a RiftScope Admin.
**When:** when people should receive email notifications.
**Before you start:** an SMTP relay the `api` container can reach; a license with `notifications`.

**Steps:**

1. Set `RS_SMTP_HOST`, `RS_SMTP_PORT` (`587` with STARTTLS, or `465` for implicit TLS), `RS_SMTP_USER` and `RS_SMTP_PASSWORD` if the relay requires a login, `RS_SMTP_FROM`, and keep `RS_SMTP_STARTTLS=true`. Apply (P-CFG-01).
2. Open **System → Notifications** and select **Add channel**.
3. Choose **Channel type** **Email**, enter **Name** and **Recipients** (one address per line), tick the **Events**, and select **Add channel**.
4. On the channel's row, select **Test**.

**Verify:** the notice "Test message sent to <name>" appears, the message arrives, and **Recent deliveries** lists it.
**If it fails:** TS-37 (email), TS-38 (webhook URL blocked).
**Undo / rollback:** delete the channel (its **Delete <name>** button, then **Delete channel**) and blank `RS_SMTP_HOST`.
**Sources:** `api/app/notify.py` (`EVENTS`, `MAX_ATTEMPTS`, `BACKOFF_SECONDS`, `send_email`, `_send_webhook`), `api/app/outbound.py`, `api/app/routers/notifications.py`, `web/src/features/system/NotificationsPage.tsx`, `api/app/entitlements.py`

### 5.6 AI assistance

The AI layer only proposes; a person approves, and the deterministic engine acts. It never sends traffic to a target.

| `RS_AI_MODE` | What answers | Network | License |
|---|---|---|---|
| `heuristic` (default) | The built-in deterministic proposer | None | Every edition |
| `self_hosted` | An OpenAI-compatible endpoint at `RS_AI_BASE_URL` | Your internal network | Professional or above (`ai.models`) |
| `anthropic` | Hosted Claude (`RS_AI_MODEL`, `RS_AI_API_KEY`) | Internet; refused when `RS_AIR_GAPPED=true` | Professional or above (`ai.models`) |
| `disabled`, or `RS_AI_ENABLED=false` | Nothing | None | — |

Without `ai.models`, a configured model is not used and the built-in proposer answers. Text is redacted before a model sees it: secrets always, email addresses and other personal data while `RS_AI_REDACT_PII=true`. Proposals requested in the web app run in the `api` process; the APK code review runs on the scan executor (the `worker` on the root file), so set AI variables on both services there.

#### P-CFG-07 Connect a self-hosted model

**Who:** host administrator.
**When:** to use an internal language model for proposals.
**Before you start:** a Professional or Enterprise license; an OpenAI-compatible endpoint that `api` (and `worker`, on the root file) can reach.

**Steps:**

1. Add to `compose.site.yaml`, under both `api` and `worker` (P-CFG-02), or to `deploy/offline.env` on the air-gapped path: `RS_AI_MODE: "self_hosted"`, `RS_AI_BASE_URL: "http://<llm-host>:<port>/v1"`, `RS_AI_MODEL: "<served-model-name>"`, and `RS_AI_API_KEY` if the endpoint needs a key.
2. Apply (P-CFG-01).
3. Open **System → AI Console**.

**Verify:** the AI Console shows the model as `<served-model-name> (self-hosted)` and no configuration error.
**If it fails:** TS-40.
**Undo / rollback:** remove the variables and apply; the mode returns to `heuristic`.
**Sources:** `api/app/config.py`, `api/app/ai/service.py` (`status`), `api/app/ai/providers/__init__.py` (`current_mode`), `api/app/ai/providers/base.py` (`AiMode`), `api/app/apk/pipeline.py`, `deploy/README.md` (*APK deep analysis*)

### 5.7 Scanning engines and APK analysis

| Engine or stage | What it needs | Where it runs | Without it |
|---|---|---|---|
| Built-in checks | Nothing | The scan executor | — |
| Nuclei | The binary in the image, plus templates: a mounted `RS_NUCLEI_TEMPLATES_DIR`, else an upload under **System → Scan configuration → Nuclei templates**, else the vendor's set: the `nuclei-templates` package or a v1 bundle's templates, whichever is dated later. License feature `scan.nuclei` | The scan executor | Reported unavailable; not offered in plans |
| ZAP passive scan | `zap.sh` in the image and a JRE; license feature `scan.zap`. Started for one scan and exits; every request goes through the scan's scope proxy | The scan executor | Not offered in plans |
| APK built-in checks | License feature `mobile` | In the upload request (`api`); two analyses at once per API process | — |
| MobSF stage | A MobSF container, `RS_MOBSF_URL`, `RS_MOBSF_API_KEY` | The scan executor | Marked **not set up** |
| Decompile stage | jadx, apktool and a JRE in the image; `RS_APK_DECOMPILE=true` | The scan executor; one deep analysis at a time per executor | Marked **not set up**; no code review |
| AI code review | The decompile stage and the AI layer | The scan executor | Marked **not set up** |

The scan executor is the `worker` on the root file and `api` on the Coolify and air-gapped files. With an external worker, both containers must mount the same content volume. MobSF is not behind the scope proxy; the root file keeps it on the internal `mobsf` network and sets `MOBSF_DOMAIN_MALWARE_SCAN=0` (HC-05). The air-gapped file has no MobSF service (OI-13).

#### P-CFG-08 Check which engines and APK stages can run

**Who:** RiftScope Admin (any user with `scans:run` can read the results).
**When:** after installation, after an upgrade, and when an engine is not offered.
**Before you start:** you are signed in.

**Steps:**

1. Open **System → Scan configuration**, tab **APK rules**, and read the panel **Deep analysis**: each stage shows **ready**, **on request**, **not set up** or, for MobSF, **not reachable** with the reason.
2. Open the tab **Nuclei templates** to see where the templates come from.
3. For a machine-readable answer, call `GET /api/system/scan-engines` and `GET /api/system/apk-engines` (see Appendix B for authentication).

**Verify:** `scan-engines` answers `"available": true` for ZAP and, for Nuclei, `binary`, `templates` and `available` all true where you expect them; `apk-engines` answers `"reachable": true` under `mobsf` and `true` for `jadx` and `apktool`.
**If it fails:** TS-35 (MobSF), TS-36 (a tool missing from the image).
**Undo / rollback:** not applicable.
**Sources:** `api/app/routers/system.py` (`get_scan_engines`), `api/app/scanning/nuclei.py` (`resolve_templates_dir`, `vendor_templates`, `availability`), `api/app/routers/apk.py` (`get_apk_engines`, `MAX_CONCURRENT`), `api/app/apk/pipeline.py` (`availability`), `web/src/features/apk/ApkEnginesPanel.tsx`, `web/src/features/system/ScanConfigurationPage.tsx`, `deploy/README.md`

### 5.8 Performance and capacity settings

One API process admits at most `RS_MAX_CONCURRENT_REQUESTS` requests at once (default 16). The rest wait for up to `RS_REQUEST_QUEUE_SECONDS` (10 s) and are then answered `503` with `Retry-After` and `The server is busy. Try again in a moment.`; `/api/health` never waits. The limit must be smaller than `RS_DB_POOL_SIZE` + `RS_DB_MAX_OVERFLOW` (10 + 20 by default), or the API does not start (TS-08).

Each process has its own pool, the worker included: with the defaults that is up to 30 connections per process, so PostgreSQL's default `max_connections` of 100 covers the worker and two API processes. Lower the pools or raise `max_connections` before you run more.

The number of scans that run at once is **Max concurrent scans** under **System → Scan configuration → Engine** (1–20, default 2), held to the license's `concurrent_scans` limit. One API process serves about one CPU core; for more capacity, run more API processes with `RS_BACKGROUND_JOBS=false` on all but one. The shipped compose files define one `api` service and contain no such layout (OI-14).

#### P-CFG-09 Tune request capacity

**Who:** host administrator.
**When:** users see `503` answers, or you add API processes.
**Before you start:** read §9.8. Note the current values.

**Steps:**

1. Choose new values that keep `RS_MAX_CONCURRENT_REQUESTS` (at most 32) smaller than `RS_DB_POOL_SIZE` + `RS_DB_MAX_OVERFLOW`, and keep the sum over all processes below PostgreSQL's `max_connections`.
2. Set them through P-CFG-02 (root file) or `deploy/offline.env`, and apply (P-CFG-01).

**Verify:** `api` starts (`docker compose ps`), and `docker compose logs api` shows no capacity error.
**If it fails:** TS-08, TS-41.
**Undo / rollback:** restore the previous values and apply.
**Sources:** `api/app/admission.py`, `api/app/config.py` (`capacity_problem`), `api/app/db.py`, `api/app/scanning/settings.py`, `api/app/entitlements.py` (`concurrency_cap`), `deploy/README.md` (*Capacity of the API process*), `web/src/features/system/ScanConfigurationPage.tsx`

## 6. Users, roles and access

### 6.1 Roles and permission matrix

RiftScope has five roles. Routes are protected by permissions, which the API enforces; a few rules also look at the role itself (client-viewer scoping, the last-administrator protection, tester seats). The web app only hides what a user cannot do. The table below is generated from `api/app/rbac.py` (`ROLE_PERMISSIONS`). Column headings are the role values the API uses; the web app shows `ClientViewer` as **Client viewer**.

| Permission | Admin | Lead | Tester | Developer | ClientViewer | Meaning |
|---|---|---|---|---|---|---|
| `users:read` | ✓ | ✓ | — | — | — | See **Govern → Users** and the role list. |
| `users:manage` | ✓ | — | — | — | — | Add users, change their role, organization or active state, and delete them (person only); list and revoke anyone's API tokens (an API token may do this). |
| `orgs:manage` | ✓ | — | — | — | — | See **Govern → Organizations** and add or rename client organizations. |
| `projects:read` | ✓ | ✓ | ✓ | ✓ | ✓ | See projects and their documents (a client viewer: only its own organization's). |
| `projects:manage` | ✓ | ✓ | — | — | — | Create, change, activate and close projects; upload the Rules of Engagement; grant (person only) and revoke destructive-testing authorization; connect a project's issue tracker. |
| `projects:delete` | ✓ | — | — | — | — | Delete a project and everything recorded under it. Person only. |
| `targets:read` | ✓ | ✓ | ✓ | ✓ | — | See targets, scans, scan state, schedules, specs and APK analyses. |
| `targets:manage` | ✓ | ✓ | — | — | — | Add, change and delete targets, set target credentials and per-target scan settings, mark targets ready. |
| `targets:verify` | ✓ | ✓ | — | — | — | Verify target ownership (DNS, well-known file, letter), approve letters (person only), revoke verification. |
| `scans:run` | ✓ | ✓ | ✓ | — | — | Plan, approve (person only) and stop scans; schedules and retests; Test login; APK uploads; engage the kill switch and resume (person only); read scan configuration and the scan monitor. Takes a tester seat. |
| `findings:read` | ✓ | ✓ | ✓ | ✓ | ✓ | See findings and APK findings. |
| `findings:write` | ✓ | ✓ | ✓ | — | — | Record findings manually; also what applying a remediation or APK-review AI proposal requires. |
| `findings:triage` | ✓ | ✓ | — | ✓ | — | Change finding status and severity, accept risk (person only), manage false-positive rules, create and sync tracker issues. |
| `reports:read` | ✓ | ✓ | ✓ | ✓ | ✓ | See and download reports. |
| `reports:generate` | ✓ | ✓ | ✓ | — | — | Generate reports (stored and audited). |
| `audit:read` | ✓ | ✓ | — | — | — | See **Govern → Audit log**, verify the chain, and see AI oversight. |
| `system:manage` | ✓ | — | — | — | — | **System → Licensing & Offline** (licenses, bundles, definition updates), **System → Notifications**, and changes under **System → Scan configuration** (engine settings, presets, Nuclei templates, header rules, probe lists, APK rules, import, revert). |
| `ai:propose` | ✓ | ✓ | ✓ | ✓ | — | Open **System → AI Console** and request AI proposals. |
| `ai:approve` | ✓ | ✓ | — | — | — | Approve or reject AI proposals; applying one also needs the permission its change requires (for example `findings:triage` for a triage proposal). Person only. |
| Permissions held | 19 | 15 | 8 | 6 | 3 | |

"Person only" means the route refuses a request made with an API token (§6.4). Some actions need two things: for example, applying an AI proposal needs `ai:approve` and the agent's own permission, and work that starts a scan is also checked against the license (§7.1).

What the web app says about each role when you pick it:

| Role | Hint shown in **Add user** | Takes a tester seat |
|---|---|---|
| Admin | Everything, including user management | Yes |
| Lead | Runs projects, verifies targets, triages | Yes |
| Tester | Runs approved scans and writes findings | Yes |
| Developer | Reads and triages findings for their systems | No |
| Client viewer | Read-only view of projects and reports | No |

A tester seat is taken by every active user whose role holds `scans:run` (Admin, Lead, Tester). The license sets how many seats exist (§7.1).

**Sources:** `api/app/rbac.py` (`Role`, `Permission`, `ROLE_PERMISSIONS`), `api/app/deps.py` (`require`, `require_human`), `api/app/routers/*.py` (permission dependencies), `api/app/routers/api_tokens.py` (`list_all_tokens`, `revoke_token`), `api/app/routers/ai.py` (`apply_permission` check), `api/app/entitlements.py` (`SEAT_ROLES`), `web/src/features/users/UsersPage.tsx` (`ROLES`)

### 6.2 Managing user accounts

Rules the API enforces:

- **Email** is unique and stored in lower case. **Password** is optional (at least 12 characters); an account without one signs in only through SSO and shows **Awaiting SSO** until it has.
- **Seats:** adding, re-enabling or promoting a user into Admin, Lead or Tester is refused when all tester seats are in use (TS-21). Developers and client viewers are free.
- **Sessions end on change:** a change of role or organization, disabling and re-enabling all end the user's sessions at once. Disabling also revokes each of the user's API tokens that still works; re-enabling does not bring them back (§6.4).
- **Last administrator:** the last active Admin cannot be demoted, disabled or deleted, and nobody can demote, disable or delete themselves.
- **Deletion only without history:** an account can be deleted only when no work record names it. Projects, targets, scans, findings, reports and settings record who created or approved them, and the database's foreign keys refuse the delete while any such row exists; RiftScope then answers that the account cannot be deleted and should be disabled instead. When the delete succeeds, the user's API tokens are deleted with it, findings assigned to it become unassigned, and the audit log keeps its entries (they name actors by email).
- **No password reset:** an administrator cannot set or reset another user's password, and there is no unlock command (OI-08). Keep at least two administrators (HC-11).
- **Audit:** `user.create`, `user.role_change`, `user.organization_change`, `user.activate`, `user.deactivate`, `user.delete`. Disabling or re-enabling also records one `api_token.revoke` for each token it revokes, with the Admin who made the change as actor and `name`, `prefix`, `owner`, `own: false` and `reason` (`"user deactivated"` or `"user re-enabled"`) in its details.

These procedures need `users:manage` (Admin) and a signed-in person: API tokens are refused.

#### P-USR-01 Add a user

**Who:** Admin.
**When:** a person needs access.
**Before you start:** for a client viewer, the organization exists (P-USR-05) and the license includes client viewer accounts (Professional or above).

**Steps:**

1. Open **Govern → Users** and select **Add user**.
2. Enter **Email** and, optionally, **Name**. Choose the **Role**; for **Client viewer**, also choose the **Organization**.
3. Enter a **Password** of at least 12 characters, or leave it blank for an SSO-only account.
4. Select **Add user**.

**Verify:** the notice "<email> added as <role>" appears and the user is listed as **Active**. If you set a password, give it to the person through a secure channel and ask them to change it (account menu → **Change password**).
**If it fails:** TS-21 (seat limit, client viewer not licensed, email exists).
**Undo / rollback:** delete the account (P-USR-04) while it has no history, or disable it (P-USR-03).
**Sources:** `api/app/routers/users.py` (`create_user`, `_organization_for`), `api/app/schemas.py` (`UserCreateIn`), `api/app/entitlements.py` (`assert_user_change`), `web/src/features/users/UsersPage.tsx`

#### P-USR-02 Change a user's role

**Who:** Admin.
**When:** a person's duties change.
**Before you start:** check that a seat is free if the new role is Admin, Lead or Tester.

**Steps:**

1. Open **Govern → Users**.
2. In the user's row, open the role menu (labelled **Role for <email>**) and choose the new role.
3. If the new role is **Client viewer**, the dialog **Make <email> a client viewer** opens: choose the **Organization** and select **Change role**.

**Verify:** the row shows the new role; the notice says their existing sessions were signed out; the audit log shows `user.role_change`.
**If it fails:** TS-21.
**Undo / rollback:** choose the previous role again.
**Sources:** `api/app/routers/users.py` (`update_user`), `web/src/features/users/UsersPage.tsx`

#### P-USR-03 Disable or re-enable an account

**Who:** Admin.
**When:** a person leaves, is suspended, or returns. Disabling is the normal way to remove access, because most accounts cannot be deleted.
**Before you start:** none.

**Steps:**

1. Open **Govern → Users** and open **Actions for <email>** in the user's row.

   > **Note:** Disabling an account also revokes each of its API tokens that still works; an expired token keeps the status **Expired**. Re-enabling the account does not bring the revoked tokens back: the user creates new ones (P-USR-07). A token of a disabled user that **Other users' tokens** still lists as **Active** was kept from an earlier build: it is refused while the account is disabled, and re-enabling the account revokes it, with `reason` `user re-enabled` in the audit entry.

2. Select **Disable account…**, read the dialog **Disable <email>?** and select **Disable account**. To give access back, select **Re-enable account** instead.

**Verify:** the row shows **Disabled** (or **Active**), and the notice says "All of their sessions ended and their API tokens were revoked." (or "They can sign in again. API tokens revoked when they were disabled stay revoked."). The audit log shows `user.deactivate` and one `api_token.revoke` per revoked token (or `user.activate`, plus one `api_token.revoke` with `reason` `user re-enabled` for each token kept from an earlier build). On **Other users' tokens**, the user's tokens show as **Revoked** (expired ones as **Expired**), also after the account is re-enabled.
**If it fails:** TS-21 (last active admin, or yourself).
**Undo / rollback:** re-enable or disable again; revoked API tokens stay revoked.
**Sources:** `api/app/routers/users.py` (`update_user`), `api/app/api_tokens.py` (`authenticate`, `revoke_all`), `web/src/features/users/UsersPage.tsx`, `web/src/features/account/ApiTokensPage.tsx`

#### P-USR-04 Delete an account

**Who:** Admin.
**When:** an account was created by mistake or never did more than sign in.
**Before you start:** accept that the delete will be refused if any project, target, scan, finding, report or setting names the account; disable it instead (P-USR-03).

**Steps:**

1. Open **Govern → Users**, open **Actions for <email>** and select **Delete user…**.
2. Read the dialog **Delete <email>?** and select **Delete user**.

**Verify:** the user is no longer listed; the audit log shows `user.delete`; the email can be used again.
**If it fails:** the notice "User not deleted" with `This account is recorded on work in RiftScope (projects, targets, scans, findings, reports or settings), so it cannot be deleted. Disable it instead.`; see TS-21.
**Undo / rollback:** none: add the user again (P-USR-01). Earlier audit entries still name the old account by email.
**Sources:** `api/app/routers/users.py` (`delete_user`, `_HAS_HISTORY`), `web/src/features/users/UsersPage.tsx`

### 6.3 Organizations and client viewers

An *organization* is a client you run projects for. Projects belong to an organization.

- *Staff roles* (Admin, Lead, Tester, Developer) see every organization and cannot be assigned to one: the API refuses with `Only a client viewer is assigned to an organization`.
- A *client viewer* belongs to exactly one organization and sees only that organization's projects, findings, reports and documents, with the organization's notes hidden. Scoping fails closed: a client viewer with no organization sees nothing, and **Govern → Users** marks it **No organization — sees nothing**.
- Creating a client viewer, or changing a user into one, needs the license feature `client_portal` (Professional or above). SSO auto-provisioning never creates a client viewer.
- Moving a client viewer to another organization ends its sessions.
- The number of organizations is limited by the license (`organizations`: 1 on Community and Standard). Names are unique. **Govern → Organizations** can add organizations only; renaming is possible through `PATCH /api/organizations/{org_id}`, and there is no delete (OI-22).

#### P-USR-05 Add an organization

**Who:** Admin (`orgs:manage`).
**When:** before opening projects for a new client, or before adding its client viewers.
**Before you start:** the license allows another organization.

**Steps:**

1. Open **Govern → Organizations** and select **Add organization**.
2. Enter **Name** and, optionally, **Notes** (never shown to client viewers).
3. Select **Add organization**.

**Verify:** the organization is listed; the audit log shows `organization.create`.
**If it fails:** `An organization with that name exists`, or a limit refusal naming `organizations` (TS-21).
**Undo / rollback:** there is no delete. Rename it through the API if it was misnamed.
**Sources:** `api/app/routers/organizations.py`, `api/app/scoping.py`, `web/src/features/organizations/OrganizationsPage.tsx`

#### P-USR-06 Move a client viewer to another organization

**Who:** Admin.
**When:** a client contact changes organization, or was assigned to the wrong one.
**Before you start:** the target organization exists.

**Steps:**

1. Open **Govern → Users**, open **Actions for <email>** and select **Change organization…**.
2. In **Organization for <email>**, choose the **Organization** and select **Save**.

**Verify:** the row shows the new organization; the audit log shows `user.organization_change`; the user must sign in again.
**If it fails:** TS-21.
**Undo / rollback:** repeat with the previous organization.
**Sources:** `api/app/routers/users.py` (`update_user`), `web/src/features/users/UsersPage.tsx` (`AssignOrganizationDialog`)

### 6.4 API tokens

A personal API token (`Authorization: Bearer rs_…`) lets a script or pipeline act as its owner.

What a token *can* do: everything its owner's role allows at the time of each request (a role change applies at once). A **Read-only** token can make only `GET`, `HEAD` and `OPTIONS` requests. A request that carries only a token, and no session cookie, needs no CSRF header.

What a token *cannot* do: the routes below need a signed-in person and answer `This action needs a signed-in person: API tokens cannot approve or grant`:

- approve or reject a scan; approve a schedule or run it now; approve a function catalog for a Focus scan;
- approve an ownership letter (for one target, or shared by a project);
- grant destructive-testing authorization; accept a risk on a finding;
- approve, reject or promote an AI proposal; resume scanning after the kill switch;
- create, change or delete users; create API tokens; change a password; delete a project.

Lifecycle:

- A token is `rs_` and 43 random characters, shown *once* when created. RiftScope stores only its SHA-256 hash and a display prefix (`rs_` and 8 characters).
- Expiry: 30 days, 90 days (default), 180 days or 1 year (the maximum); at most 25 active tokens per user.
- Creating a token needs the license feature `api_tokens` (Standard or above); tokens already created keep working if the license lapses.
- A token stops when it is revoked or when it expires, and is refused while its user is disabled. It keeps working after a password change, a lockout, or `RS_PASSWORD_LOGIN_ENABLED=false`. It does not depend on `RS_SECRET_KEY`.
- Disabling a user revokes each of their tokens that still works; an expired token keeps the status `expired`. Re-enabling the user does not bring the revoked tokens back, and revokes any token that an account disabled by an earlier build still holds: the user creates new ones (P-USR-07).
- Audit: `api_token.create` and `api_token.revoke` (name and prefix, never the token); every action made with a token carries `via_token` with the prefix in its audit details.

#### P-USR-07 Create an API token

**Who:** any signed-in user, for themselves.
**When:** a pipeline or monitoring check needs API access.
**Before you start:** a license with `api_tokens`. For monitoring the scan monitor, the owner needs `scans:run`; a dedicated account with that role takes a tester seat.

**Steps:**

1. Open **Account menu** → **API tokens** and select **Create token**.
2. Enter **Name** (where it will be used), choose **Expires after**, and tick **Read-only** unless the pipeline must change something.
3. Select **Create token**.
4. In **Copy your token now**, copy the token and store it in your secret store.

**Verify:** the token is listed under **Your tokens** as active; `curl -fsS -H "Authorization: Bearer <token>" <base-url>/api/auth/me` returns your account.
**If it fails:** `You already have 25 active tokens; revoke one first`, or a feature refusal (TS-21).
**Undo / rollback:** revoke it (P-USR-08).
**Sources:** `api/app/api_tokens.py`, `api/app/routers/api_tokens.py`, `api/app/deps.py` (`require_human`), `api/app/main.py` (`csrf_and_headers`), `web/src/features/account/ApiTokensPage.tsx`

#### P-USR-08 Review and revoke API tokens

**Who:** any user for their own tokens; Admin (`users:manage`) for everyone's.
**When:** monthly review, when a person leaves, or when a token may have leaked.
**Before you start:** none.

**Steps:**

1. Open **Account menu** → **API tokens**. Admins also see **Other users' tokens**, with owner, access, status, expiry and last use.
2. Select **Revoke** on the token, then **Revoke token** in the dialog.

**Verify:** the token shows as revoked; a request with it answers `401` with `Invalid, expired or revoked API token`; the audit log shows `api_token.revoke`.
**If it fails:** `API token not found` means it belongs to someone else and you are not an Admin.
**Undo / rollback:** none: a revoked token cannot be restored; create a new one.
**Sources:** `api/app/routers/api_tokens.py` (`list_all_tokens`, `revoke_token`), `api/app/api_tokens.py` (`authenticate`), `web/src/features/account/ApiTokensPage.tsx`

### 6.5 Sign-in security

- **Passwords:** hashed with Argon2; at least 12 characters.
- **Lockout:** after `RS_MAX_FAILED_LOGINS` (10) failed sign-ins the account is locked for `RS_LOCKOUT_MINUTES` (15). Failures are counted atomically, and wrong current passwords in **Change password** count too. A locked account answers exactly like a wrong password (`Invalid email or password`), and **Change password** answers `Too many wrong attempts. Try again later.` The lock ends only when the time has passed; there is no manual unlock (OI-08). SSO sign-in and API tokens are not affected by the lock.
- **Sessions:** a signed token (HS256, keyed with `RS_SECRET_KEY`) in the `HttpOnly`, `SameSite=Lax` cookie `rs_session`, valid for `RS_SESSION_TTL_MINUTES` and `Secure` behind https. Each user has a session version: signing out (which ends the user's sessions on every device), a password change (which ends every other session), a role or organization change, disabling and re-enabling all raise it, and every older session then answers `Session is no longer valid`. Rotating `RS_SECRET_KEY` ends every session of every user (§9.7).
- **CSRF:** every request other than `GET`, `HEAD` and `OPTIONS` must send the header `X-RiftScope-CSRF: 1`, sign-in included, unless it authenticates with an API token and carries no session cookie; otherwise it is answered `403` with `Missing CSRF header`. The web app sends the header.
- **Audit:** `auth.login` (with `method` `password` or `sso`), `auth.login_failed`, `auth.lockout`, `auth.logout`, `user.password_change`, `user.sso_link`. The recorded address comes from `X-Real-IP` (§5.3).

#### P-USR-09 End a user's sessions

**Who:** Admin.
**When:** a device is lost, a session may be stolen, or access must stop at once.
**Before you start:** if the person keeps access, note their active tokens on **Other users' tokens** (P-USR-08): they will need new ones.

**Steps:**

> **Warning:** Disabling the account also revokes each of its API tokens that still works, and re-enabling it does not bring them back. Pipelines that use those tokens are refused until the user creates new ones (P-USR-07).

1. Disable the account (P-USR-03, **Disable account…**). All of its sessions end and its API tokens are revoked.
2. If the person should keep access, select **Re-enable account**. They sign in again and create new API tokens if they need them.

**Verify:** the audit log shows `user.deactivate` and one `api_token.revoke` per revoked token (and `user.activate`); the user's next request in an old session answers `Session is no longer valid`.
**If it fails:** you cannot do this to yourself; sign out instead, which ends your sessions on every device.
**Undo / rollback:** none: ended sessions and revoked API tokens cannot be restored.
**Sources:** `api/app/security.py`, `api/app/sessions.py`, `api/app/deps.py` (`get_current_user`), `api/app/routers/auth.py` (`login`, `logout`, `change_password`, `_record_failed_login`), `api/app/routers/users.py` (`update_user`), `api/app/api_tokens.py` (`revoke_all`), `api/app/main.py` (`csrf_and_headers`)
## 7. Licensing

### 7.1 License concepts

RiftScope is licensed by edition, term and limits. A license is a vendor-signed document that RiftScope verifies offline; there is no license server. The full feature list is in `docs/licensing.md`; field-level formats are in US-TSD §6.

| | Community | Standard | Professional | Enterprise |
|---|---|---|---|---|
| License | none | signed | signed | signed |
| Tester seats (default) | 2 | 5 | 10 | unlimited |
| Active targets (default) | 5 | 50 | 250 | unlimited |
| Concurrent scans (default) | 1 | 2 | 4 | unlimited |
| Organizations (default) | 1 | 1 | unlimited | unlimited |
| Adds | scanning with the built-in checks, reports (watermarked) | unwatermarked reports, authenticated scanning, Nuclei, ZAP, destructive testing, schedules, API tokens, notifications, definition updates | Focus scans, issue-tracker sync, model-backed AI, SSO provisioning, client viewers | the Mobile module (an add-on for Standard and Professional) |

A license's own `limits` replace the defaults; `0` means unlimited. Terms are `subscription` (use and updates until the expiry date), `perpetual` (use never ends; updates until the date in the license), `trial` (reports watermarked whatever the edition) and `engagement` (a short license for one assessment).

| License state | Shown on **Licensing & Offline** | Edition in force |
|---|---|---|
| No license | **Unlicensed** | Community |
| Valid | **Licensed** | The license's |
| Grace: expired, within `grace_days` (14 unless the license says otherwise) | **Grace period** | The license's |
| Expired past grace | **Expired** | Community |
| Invalid: bad signature, malformed, or bound to another installation | **Invalid** | Community |
| Activation required and the 30 days are over | **Not activated** | Community |

Rules that always hold:

- The authorization gate, the kill switch, every other safety control, and signing in are never gated by the license.
- Limits stop additions only. Nothing that exists is removed or locked when a license lapses or a limit is lowered; data stays readable and exportable.
- The license is checked wherever work starts: planning, approving, a queued scan starting, a schedule firing, a retest. A refused action answers `403` with `code` `feature`, `limit` or `entitlement`.
- **Trust:** a license verifies only against a trusted vendor key: the keys built into the image (`api/vendor-keys/`); when there are none, the keys in `RS_VENDOR_PUBLIC_KEY`, plus the development key in development mode when `RS_TRUST_DEV_VENDOR_KEY` asks for it. With no trusted key, no license installs and RiftScope runs as Community.
- **Installation ID:** created once and kept in the database (`rsi_` and 32 hex digits), shown under **This installation**. A license with an `instance` works only on that installation. Restoring the database keeps the ID; a fresh database gets a new one, and a bound license then reads as invalid (§9.5).
- **Clock:** expiry is judged against the later of today's date and the latest date this installation has ever seen. Setting the clock back does not revive a license; setting it forward by mistake moves that date forward for good (HC-21).

**Sources:** `api/app/entitlements.py` (`EDITION_FEATURES`, `EDITION_LIMITS`, `current`, `assert_user_change`), `api/app/offline/license.py` (`verify`, `GRACE_DAYS`, `ACTIVATION_GRACE_DAYS`), `api/app/offline/service.py` (`observe_date`, `installation_id`, `verify_license`), `api/app/offline/trust.py`, `docs/licensing.md`, `web/src/features/system/OfflinePage.tsx` (`STATE`)

### 7.2 Installing a license

A license arrives as a `.riftlicense` file (at most 64 KB) or as a license key (`RSK1-…`), the same signed document as text. An activation key from the vendor is installed the same way. The install is refused when the document does not verify, is malformed, is bound to another installation, has already expired, or was issued before the license already installed (an older license cannot replace a newer one). There is no command to uninstall a license.

#### P-LIC-01 Install a license

**Who:** Admin (`system:manage`).
**When:** after installation, and whenever the vendor sends a new license.
**Before you start:** check 6 of P-INS-06 shows a trusted vendor key; if the license will be bound, the vendor has your **Installation ID**.

**Steps:**

1. Open **System → Licensing & Offline**.
2. In the panel **License**, select **Install license**.
3. Select **Upload file** and choose the `.riftlicense` file, or select **Paste a license key**, paste the key into **License key** and select **Install**.

**Verify:** the panel shows **Licensed** with the **Edition**, **Term**, **Organization**, **License ID**, **Issued**, **Expires** and **Updates until**; **Bound to** shows this installation for a bound license; the audit log shows `license.install`.
**If it fails:** the notice "Rejected" with the reason (for a pasted key, the reason appears under **License key**); see TS-22 (document refused) and TS-23 (key refused).
**Undo / rollback:** none; install a license issued on the same day or later to replace it.

To install through the API instead (for example during an automated installation), sign in with a cookie jar and send the file:

```bash
curl -fsS -c rs-cookies -H 'X-RiftScope-CSRF: 1' -H 'Content-Type: application/json' \
  -d '{"email":"<admin-email>","password":"<admin-password>"}' <base-url>/api/auth/login > /dev/null
curl -fsS -b rs-cookies -H 'X-RiftScope-CSRF: 1' -F "file=@<license>.riftlicense" <base-url>/api/system/license
rm rs-cookies
```

Send `-F "key=<RSK1-key>"` instead of the file for a license key. The cookie file holds a valid session until the session expires (`RS_SESSION_TTL_MINUTES`), so delete it as shown, and the password stays in your shell history unless you clear it. (`deploy/README.md` shows `curl -u` for this, which the API does not accept: OI-05.)

**Sources:** `api/app/routers/offline.py` (`install_license`), `api/app/offline/service.py` (`install_license`, `install_license_key`), `api/app/offline/license.py` (`MAX_LICENSE_BYTES`), `api/app/routers/auth.py` (`login`), `api/app/main.py` (`csrf_and_headers`), `web/src/features/licensing/InstallLicense.tsx`, `web/src/features/system/OfflinePage.tsx`

### 7.3 Activation

A license issued with activation required works fully for 30 days from the day it was first installed on this installation (counted against the clock high-water date). After that the installation runs as Community until the license is bound to it; nothing is lost meanwhile. A license that is already bound (issued for this installation ID) needs no activation. While activation is pending, **Licensing & Offline** shows the panel **Activate** with the days left.

#### P-LIC-02 Activate offline

**Who:** Admin (`system:manage`), with the vendor.
**When:** a license that requires activation is installed, and the installation cannot reach the Update Server.
**Before you start:** the license is installed (P-LIC-01).

**Steps:**

1. Open **System → Licensing & Offline**. In the panel **Activate**, step 1 shows the **Activation request** (`RSR1-…`). Copy it, or select **Download**.
2. Send the request to your vendor by any channel. It is not secret; it carries the license ID, the installation ID, the organization, the RiftScope version and the date.
3. When the vendor sends the activation key, paste it into **Activation key** (step 3 of the panel) and select **Install**.

**Verify:** the panel **Activate** disappears; the license shows **Licensed** and **Bound to** this installation; the audit log shows `license.install`.
**If it fails:** TS-22, TS-23. The request is also available as `GET /api/system/license/activation`.
**Undo / rollback:** not applicable.
**Sources:** `api/app/offline/service.py` (`activation`, `activation_request`), `api/app/routers/offline.py` (`license_activation`), `api/app/offline/licensekey.py`, `web/src/features/licensing/ActivationPanel.tsx`, `docs/licensing.md` (§8.2)

#### P-LIC-03 Activate online

**Who:** Admin (`system:manage`).
**When:** a license that requires activation is installed, and the installation may contact the vendor.
**Before you start:**
- `RS_UPDATE_SERVER_URL` is set to the vendor's `https://` address and `RS_AIR_GAPPED` is not `true` (not the case on the shipped Coolify and air-gapped files: TS-26).
- The `api` container can reach that address over HTTPS.
- The license is installed (P-LIC-01).

**Steps:**

1. Open **System → Licensing & Offline**. In the panel **Activate**, select **Activate online**. RiftScope registers this installation with the Update Server (this takes one of the license's installation seats) and installs the bound license the server returns, verified locally. It sends the license, the installation ID and the RiftScope version; nothing about targets, scans or findings.

**Verify:** the license shows **Licensed** and **Bound to** this installation; the audit log shows `license.activate_online`.
**If it fails:** the error appears under the button; see TS-24.
**Undo / rollback:** not applicable. To free the installation seat, ask the vendor to release the registration.
**Sources:** `api/app/offline/online.py` (`activate`, `register`, `_refusal`), `api/app/routers/offline.py` (`activate_license_online`), `web/src/features/licensing/ActivationPanel.tsx`

### 7.4 Renewal and expiry

What happens as a license runs out:

| When | What you see | What changes |
|---|---|---|
| Activation pending, 7 days or fewer left | Banner: "The <edition> license is not activated: <n> days left, then RiftScope runs as Community." | Nothing yet |
| After the expiry date, within grace | **Grace period**; banner "The <edition> license has expired: <n> days of grace left, then RiftScope runs as Community." | Nothing yet |
| After grace | **Expired**; banner "The license has expired: running as Community." | Community features and limits apply to new work. Existing users, targets, tokens, channels and data stay; additions beyond Community limits are refused. |
| After the update end date (`updates.until`, or the expiry date when the license has none) | **Updates until** in the past | Definitions freeze: newer releases are refused, installed ones stay in use (§8.1). |

#### P-LIC-04 Renew a license

**Who:** Admin (`system:manage`).
**When:** before the expiry date or the update end date.
**Before you start:** the vendor has issued the renewal.

**Steps:**

1. If the vendor sent a file or key, install it (P-LIC-01). For an installation activated offline, the vendor sends a fresh activation key, installed the same way.
2. If the installation uses the Update Server, you can select **Check for updates** (P-DEF-01) instead: the check asks for the license again and installs a renewed one. This works only while the current license is still valid or in grace; once RiftScope runs as Community, the check is refused (it needs `content.updates`) and the renewal must be installed as a file or key.

**Verify:** **Expires** and **Updates until** show the new dates and the state is **Licensed**. After a check, the panel says "The vendor's current license for this installation arrived with the check and was installed."
**If it fails:** TS-22 (an older license is refused), TS-31 (check failed).
**Undo / rollback:** not applicable.
**Sources:** `api/app/offline/service.py` (`install_license`), `api/app/offline/updates.py`, `api/app/entitlements.py` (`current`), `web/src/features/licensing/notice.ts` (`licenseNotice`), `web/src/features/system/OfflinePage.tsx`, `docs/licensing.md` (§5, §8.2)

## 8. Definitions and content updates

### 8.1 Concepts

Definitions are the vendor's detection content, delivered as signed definition packages. Each package has its own version, release sequence and signature, and installs or is refused on its own.

| Package | Title on **Licensing & Offline** | Becomes | Shown under |
|---|---|---|---|
| `cve-db` | CVE database | The CVE feed the banner check and the APK library analysis match against | **Licensing & Offline** |
| `nuclei-templates` | Nuclei templates | The Nuclei templates, unless a mounted directory or an upload is in place | **Scan configuration → Nuclei templates** |
| `web-rules` | Web rules | The base security-header rules | **Scan configuration → Header rules** |
| `probe-lists` | Probe lists | The base probe lists | **Scan configuration → Probe lists** |
| `apk-rules` | APK rules | The title, CWE and OWASP category of the APK rules it names | **Scan configuration → APK rules** |

The Update Server also publishes `remediation-kb` and `taxonomy`; this build does not read them and refuses them as `unsupported`. With no package installed, the rules built into the code apply. An operator's own change to a header rule stays on top of a vendor update; a field both changed is flagged **Vendor changed since your override**.

**Two delivery ways, one install path.** Definitions arrive as a bundle file you import (works air-gapped, §8.3) or online from the vendor's Update Server (§8.2). Both end in the same per-package checks.

**Two bundle formats.** A package bundle (v2) carries definition packages and the vendor's list of withdrawn releases; it is built for one license and installs only under it. A v1 bundle (`manifest.json`, `manifest.sig`, `content/`) carries the CVE feed and the Nuclei templates under one version and installs whole or not at all.

**Entitlement and the frozen state.** Importing or checking needs a license with `content.updates` (Standard or above). A bundle or package released after the license's update end date (`updates.until`, else its expiry date) is refused with the code `entitlement`. Both dates are vendor-signed, so no clock is involved. When the update subscription has ended, the definitions are frozen: everything installed stays in use and is never removed, and only releases from before the end date can still install. The web app has no "frozen" label (OI-15); you recognise the state by **Updates until** in the past, by refusals that name the end of the update subscription, and, after an online check, by the note "The update subscription ended on <date>: only releases from before then are offered. Renew it to receive newer definitions."

Update modes (online only; set under **Definition packages**):

| Mode | What RiftScope asks of the Update Server |
|---|---|
| **Off** | Nothing. Definitions arrive as bundle files; **Check for updates** is not offered. |
| **Manual** | A check when an administrator presses **Check for updates**. This is the default. |
| **Automatic** | That, and the same check every 6 hours by default (1 to 168 hours), with nobody asking. |

An installation that is air-gapped or has no `RS_UPDATE_SERVER_URL` is **Off** whatever was chosen, and **Automatic** cannot be switched on there. One check runs at a time per deployment, and package installs from v2 imports and checks run one at a time (a database lock).

**Sources:** `api/app/offline/packages.py` (`SUPPORTED`, `TITLES`, `_install_one`, `import_file`), `api/app/offline/service.py` (`assert_content_entitled`), `api/app/offline/agent.py` (`MODES`, `DEFAULT_INTERVAL_HOURS`, `forced_off`, `configure`), `web/src/features/system/OfflinePage.tsx`, `deploy/README.md` (§6)

### 8.2 Online updates

A check, manual or automatic: registers the installation if it holds no instance token yet (taking one of the license's installation seats); asks for the license again, so a renewal arrives without a file; fetches the signed catalog of what this license, channel and RiftScope version may have, including withdrawn releases; applies the withdrawals; downloads what is new, each file held to the catalog's size and hash; installs each package with every check of an import; and reports the installed versions and refusal codes. The catalog must verify against a trusted vendor key and name this license and installation. Requests carry the license (when registering), the installation ID and its token, the RiftScope version, installed package versions, refusal codes and whether the check was automatic; never targets, hosts, scans, findings or users. A failed or refused update changes nothing in use.

Automatic checks run in the process that executes scans (the `worker` on the root file, `api` otherwise), on the schedule tick (`RS_SCHEDULE_TICK_SECONDS`). The next check follows one interval after a success (plus or minus a tenth); after a failure, 5 minutes, then doubling up to a day (plus or minus a fifth), never sooner than the server's `Retry-After`. Automatic checks name no user in the audit log: their details say `trigger: automatic` and `enabled_by`, the administrator who last changed the update settings. If a due check has not been taken for 15 minutes, the page says it is overdue (TS-32).

#### P-DEF-01 Check for updates

**Who:** Admin (`system:manage`).
**When:** to fetch new definitions or a renewed license on demand.
**Before you start:** `RS_UPDATE_SERVER_URL` is set and `RS_AIR_GAPPED` is not `true` (TS-26); the update mode is **Manual** or **Automatic**; the license includes `content.updates`; `api` can reach the Update Server over HTTPS.

**Steps:**

1. Open **System → Licensing & Offline**.
2. In the panel **Definition packages**, select **Check for updates** and wait while it shows **Checking…**.

**Verify:** the panel lists each package with **installed**, **already installed**, **refused** and the reason, or **not read yet** (a package this build does not read), and "Last checked … by an administrator" with the outcome; the audit log shows `definitions.check` and `definitions.install` or `definitions.reject` per package.
**If it fails:** TS-31.
**Undo / rollback:** see §8.4; newer releases cannot be replaced by older ones.
**Sources:** `api/app/routers/offline.py` (`check_for_updates`), `api/app/offline/updates.py`, `api/app/offline/agent.py` (`check`, `audit_results`), `web/src/features/system/OfflinePage.tsx` (`CheckForUpdatesButton`, `LastCheck`)

#### P-DEF-02 Choose the update mode

**Who:** Admin (`system:manage`).
**When:** to stop asking the Update Server, or to let RiftScope check by itself.
**Before you start:** for **Automatic**: a license with `content.updates`, `RS_UPDATE_SERVER_URL` set, not air-gapped, and outbound HTTPS from the scan executor (on the root file, the `worker`).

**Steps:**

1. Open **System → Licensing & Offline**, panel **Definition packages**, control **How definitions are checked for**.
2. Select **Off**, **Manual** or **Automatic**. For **Automatic**, read the dialog **Switch on automatic updates?** and select **Switch on**.
3. For **Automatic**, choose the interval under **Hours between automatic checks** (1, 3, 6, 12 or 24 h; the API accepts 1 to 168).

**Verify:** the notice "Automatic updates are on" (or "Updates are checked for when you ask", or "Checking for updates is off"); for **Automatic**, "Next check …" appears and the first check starts within a minute; the audit log shows `updates.settings` with before and after.
**If it fails:** `Not changed` with the reason; see TS-26 (no Update Server, or air-gapped) and TS-28 (no definition updates in the license).
**Undo / rollback:** select the previous mode.
**Sources:** `api/app/routers/offline.py` (`set_update_settings`, `update_status`), `api/app/offline/agent.py` (`configure`, `SettingsRefused`), `web/src/features/system/OfflinePage.tsx` (`UpdateSettings`)

### 8.3 Offline bundles

A v1 bundle is checked for its signature against the trusted vendor keys (before anything is unpacked), a supported schema version, a version newer than the one installed (no downgrades), the size and hash of every file against the signed manifest, and the license entitlement. For a v2 bundle, the license must include definition updates, and the bundle's signed index must verify and name the license in force; then each package is checked on its own and refused, with the release in use kept, for `unsupported`, `signature`, `hash`, `revoked`, `engine`, `entitlement`, `downgrade`, `schema` or `validation`. The verified content is written to the content volume.

#### P-DEF-03 Import a bundle

**Who:** Admin (`system:manage`).
**When:** the vendor sends a bundle (`.riftbundle`), on air-gapped installations and whenever you do not use online updates.
**Before you start:** a license with `content.updates` (Standard or above); for a v2 bundle, the license it was built for is installed; enough free space in the `api` container's temporary directory and on the content volume (a bundle can be up to 2 GB).

**Steps:**

1. Open **System → Licensing & Offline**. In the panel **Bundles**, select **Import bundle**.
2. Choose the `.riftbundle` file. The button shows **Uploading <n> of <m> MB (<p>%)** while the file is sent in pieces, then **Verifying and importing…**.

**Verify:** for a v2 bundle, **Definition packages** shows "Last import · built for <license ID>" and each package as **installed**, **already installed**, **refused** with the reason, or **not read yet**; for a v1 bundle, **Bundles** lists the version as the active one. The audit log shows `definitions.install`, `definitions.reject` or `definitions.revoked` per package (v2), or `bundle.import` (v1).
**If it fails:** the notice "Rejected" with the reason; see TS-27 to TS-30.
**Undo / rollback:** see §8.4.

Through the API, a bundle of up to 512 MB can be sent whole (a larger one must be sent in pieces, as the web app does): `curl -fsS -b rs-cookies -H 'X-RiftScope-CSRF: 1' -F "file=@<bundle>.riftbundle" <base-url>/api/system/bundles`, after signing in as shown in P-LIC-01.

**Sources:** `api/app/routers/offline.py` (`import_bundle`, `_import_any`), `api/app/offline/bundle.py` (`verify`), `api/app/offline/packages.py`, `api/app/offline/service.py` (`import_bundle_file`), `api/app/uploads.py`, `deploy/nginx.conf`, `web/src/features/system/OfflinePage.tsx` (`ImportBundleButton`)

### 8.4 Revocations and rollback

The vendor can withdraw (revoke) a release. The list of withdrawn releases travels in v2 bundles (a bundle may carry the list and no package) and in the online catalog. When it arrives:

- a withdrawn release in use is replaced by the newest release of that package still kept (the last four are kept on disk), or by the built-in rules;
- withdrawn releases are remembered, including ones never installed here, so an older bundle cannot install them later;
- a withdrawn release does not count as "installed before", so when the vendor withdraws the newest release, the one before it installs;
- a v1 file whose release RiftScope has since learned was withdrawn stops being used.

There is no manual rollback. Imports and checks refuse anything older than what was installed (`downgrade`). To go back from a bad release, ask the vendor to withdraw it. Restoring a backup (§9.5) also returns the definitions, together with every other record, to the backup's state.

#### P-DEF-04 Apply a withdrawal from the vendor

**Who:** Admin (`system:manage`).
**When:** the vendor announces that a release is withdrawn.
**Before you start:** the vendor's new bundle (it may contain only the withdrawal list), or online updates set up.

**Steps:**

1. Import the vendor's bundle (P-DEF-03), or select **Check for updates** (P-DEF-01).

**Verify:** **Definition packages** shows the withdrawn release as **withdrawn** and the release now **in use** (or none, meaning built-in rules); the audit log shows `definitions.revoked` when the withdrawn release was in use; **Scan configuration** names the release each part comes from.
**If it fails:** TS-27, TS-30, TS-31.
**Undo / rollback:** not applicable: a withdrawn release never installs again.
**Sources:** `api/app/offline/packages.py` (`_withdraw`, `withdraw`, `apply`, `_standing`, `KEEP_RELEASES`), `api/app/offline/service.py`, `api/app/offline/agent.py`, `deploy/README.md` (§6)

## 9. Operations

### 9.1 Health and monitoring

| What | How | Healthy answer | Who may call it |
|---|---|---|---|
| API and database | `GET /api/health` | `200` with `{"status":"ok"}`. It runs `SELECT 1`, so it fails while the database is unreachable. It never waits in the request queue. | Anyone |
| Container health | `docker compose ps` | `db` healthy (`pg_isready`); on Coolify also `api` healthy (`curl` to `/api/health`) | Host administrator |
| Scanning | `GET /api/system/scan-monitor?strict=true` | `200`. With `strict=true` it answers `503` while a danger alert stands: no executor for waiting scans, or an executor lost with scans in hand. The same data is the status panel on **Assess → Scans**. | `scans:run`, with an API token |
| License | `GET /api/system/entitlements` | `state` is `valid`; watch `days_to_expiry`, `grace_days_left`, `updates_until` | Any staff user |
| Definition updates | `GET /api/system/definitions/updates` | `last_outcome` is `ok`; `overdue` is `false` | Admin |
| Audit chain | `GET /api/audit/verify` | `{"ok": true, …}`. It recomputes the whole chain: about 0.45 s of CPU per 20,000 entries in the load test. | `audit:read` |
| Notifications | **System → Notifications**, **Recent deliveries** | No failed deliveries | Admin |

#### P-OPS-01 Set up monitoring

**Who:** host administrator.
**When:** after installation.
**Before you start:** a monitoring system that can make HTTPS requests to `<base-url>`; a read-only API token (P-USR-07; API tokens need the Standard edition or above) of an account that holds the permissions the checks need (`scans:run` for the scan monitor; any role except client viewer for the license check).

**Steps:**

1. Add an unauthenticated check: `curl -fsS <base-url>/api/health`.
2. Add the scan check: `curl -fsS -H "Authorization: Bearer <token>" "<base-url>/api/system/scan-monitor?strict=true"`. Alert on any answer other than `200`.
3. Add a daily license check: `curl -fsS -H "Authorization: Bearer <token>" <base-url>/api/system/entitlements`. Alert when `state` is not `valid` or `days_to_expiry` falls below your renewal lead time.
4. Watch container restarts on the host, for example with `docker compose ps` in your host monitoring.

**Verify:** each check returns `200` and your monitoring system records it.
**If it fails:** `401` means the token is invalid, expired or revoked (P-USR-08); `403` means its owner lacks the permission.
**Undo / rollback:** remove the checks and revoke the token.
**Sources:** `api/app/routers/health.py`, `api/app/admission.py` (`EXEMPT_PATHS`), `api/app/routers/system.py` (`scan_monitor`), `api/app/scanning/monitor.py` (`snapshot`), `api/app/routers/offline.py` (`get_entitlements`, `update_status`), `api/app/routers/audit.py` (`verify_audit`), `compose.yaml`, `deploy/docker-compose.coolify.yml`, `docs/load-test-2026-11-13.md` (§3.3)

### 9.2 Logs

Every service writes to standard output and error. Read them with `docker compose logs <service>` (add `-f` to follow, `--since 1h` to limit). The `api` and `worker` write uvicorn and application lines (logger `riftscope` and its children, for example `riftscope.worker`, `riftscope.seed`, `riftscope.notify`, `riftscope.updates`, `riftscope.definitions`, `riftscope.sweep`); `web` writes nginx access and error lines.

| Log line | Service | Meaning |
|---|---|---|
| `Seeded admin <email> with generated password: <password>` | `api` | First start without a usable `RS_ADMIN_PASSWORD` (§4.4) |
| `RS_ADMIN_PASSWORD is a placeholder or shorter than 12 characters; it was not used and a password was generated instead` | `api` | TS-13 |
| `Admin already present; nothing to seed` | `api` | Every later start |
| `scan worker '<id>' started (poll <n>s, schedules every <n>s)` | `worker` | The worker is running |
| `marked <n> scan(s) interrupted by the last shutdown as failed` | `worker`, or `api` when embedded | Scans left running by the last stop were closed out |
| `signal <n>: stopping the scan worker` | `worker` | A stop (drain) began |
| `the scan worker's loop ended on an error; draining` | `worker` | The worker exits with status 1 and is restarted by its restart policy |
| `the scan executor loop of <owner> ended on an error; starting it again (restart <n>)` | `api` (embedded) | The embedded executor restarted itself |
| `executor <owner> is stopping with scans still running` | `worker` or `api` | A stop did not finish within `RS_SCAN_SHUTDOWN_GRACE_SECONDS` |
| `startup sync skipped: <error>` | `api` | The database was not ready during the start-up hook |

The compose files set no logging options, so Docker's daemon defaults apply: configure log rotation on the host (HC-22). The generated administrator password stays in the `api` container's log until that container is recreated; change the password at first sign-in. Audit details record that a password, secret or token was set or changed, never its value, and notifications drop every field whose name marks a password, token, cookie or credential.

**Sources:** `api/app/main.py` (`_startup_logging`, `_startup_sync`), `api/app/seed.py`, `api/app/worker.py`, `api/app/scanning/dispatch.py` (`_supervised`, `shutdown`), `api/app/notify.py` (`_scrub`), `api/app/routers/users.py`, `api/app/routers/targets.py`, `compose.yaml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`

### 9.3 Audit log

The audit log is append-only and hash-chained: each entry's hash covers its content and the previous entry's hash, and database triggers refuse `UPDATE`, `DELETE` and `TRUNCATE` on the table. **Govern → Audit log** (`audit:read`: Admin, Lead) shows **Chain intact** or **Broken at #<id>** with the number of entries, and **Re-verify** recomputes the chain. Entries name actors by email; actions without a person (automatic definition checks, start-up housekeeping) have an empty actor. The client address is stored with each entry but not returned by the audit API.

Administrator actions worth reviewing: `auth.lockout`, `auth.login_failed`, `user.create`, `user.role_change`, `user.organization_change`, `user.deactivate`, `user.delete`, `user.sso_link`, `api_token.create`, `api_token.revoke`, `license.install`, `license.activate_online`, `bundle.import`, `definitions.install`, `definitions.reject`, `definitions.revoked`, `updates.settings`, `killswitch.engage`, `killswitch.resume`, `scan_settings.update`, `scan_config.import`, `scan_config.revert`, `notification_channel.create`, `notification_channel.update`, `notification_channel.delete`, `project.delete`, `project.destructive_authorize`.

The triggers can be removed by anyone holding the database owner's credentials, which in every compose file are the PostgreSQL superuser's, and the chain uses no secret key (OI-16). Keep copies of the log outside the host.

#### P-OPS-02 Review and archive the audit log

**Who:** Admin or Lead (`audit:read`); a security officer.
**When:** weekly, and after any incident.
**Before you start:** for archiving, a read-only API token of an account with `audit:read`.

**Steps:**

1. Open **Govern → Audit log**. Check **Chain intact** and select **Re-verify**.
2. Use **Filter by action**, **Filter by actor** and **Filter by time** to review the actions listed above since the last review.
3. Archive a copy outside the host. Fetch the newest 500 entries, then page back with the smallest `id` of the previous page:

   ```bash
   curl -fsS -H "Authorization: Bearer <token>" "<base-url>/api/audit?limit=500" > audit-0001.json
   curl -fsS -H "Authorization: Bearer <token>" "<base-url>/api/audit?limit=500&before_id=<smallest-id-in-previous-page>" > audit-0002.json
   curl -fsS -H "Authorization: Bearer <token>" "<base-url>/api/audit/verify" > audit-verify.json
   ```

**Verify:** the chain is intact and the entry count has only grown since the last review.
**If it fails:** TS-43.
**Undo / rollback:** not applicable.
**Sources:** `api/app/audit.py` (`record`, `verify_chain`), `api/app/routers/audit.py`, `api/app/schemas.py` (`AuditLogOut`), `api/alembic/versions/0002_phase1_engagement_authorization_core.py` (triggers), `web/src/features/audit/AuditPage.tsx`, `docs/review-2026-11-12.md`

### 9.4 Backup

| Item | Why it matters | How it is saved |
|---|---|---|
| PostgreSQL database | Every record: users, projects, findings, the audit log, uploaded documents, generated reports, license records, the installation ID, the clock high-water date, and the encrypted secrets | `pg_dump` (step 3) |
| `RS_SECRET_KEY` | Stored target credentials, webhook signing secrets, tracker tokens and the Update Server token are encrypted with a key derived from it (HKDF-SHA256, then Fernet), and sessions are signed with it. Restored with a different key, those secrets cannot be decrypted and every session is invalid. | A copy of the env file, kept apart from the database backups (step 6) |
| Content volume (`content-data` on the root file, `offline-data` otherwise) | Imported definition packages and bundle content, uploaded Nuclei templates | `tar` (step 4) |
| `compose.site.yaml`, the vendor public key, license files and keys | Rebuild the same configuration | Copies (step 6) |

The compose files define no other volumes. MobSF has none: RiftScope deletes each scan from it once the report is read (unless `RS_MOBSF_KEEP_SCANS=true`), and what it holds is lost when its container is recreated.

#### P-OPS-03 Back up RiftScope

**Who:** host administrator.
**When:** daily or as your policy requires, before every upgrade, and before rotating `RS_SECRET_KEY`.
**Before you start:** free disk space for the dump and the archive; an encryption tool (for example `gpg`) and storage off the host.

**Steps (root `compose.yaml`):**

1. Note the number of entries shown next to **Chain intact** on **Govern → Audit log**.

   > **Warning:** Stopping `api` and `worker` ends the scans they are running (they are marked interrupted). Do it when no scan runs.

2. Stop the application, keeping the database running: `docker compose stop worker api web`.
3. Dump the database: `docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > riftscope-db-<date>.dump`.
4. Archive the content volume: `docker compose run --rm --no-deps -T api tar -C /data/offline -czf - . > riftscope-content-<date>.tgz`.
5. Start again: `docker compose up -d`.
6. Copy `.env` (and `compose.site.yaml`) into a secret store that is separate from the backup storage.
7. Check the files: `docker compose exec -T db pg_restore --list < riftscope-db-<date>.dump > /dev/null` must print no error, and `tar -tzf riftscope-content-<date>.tgz > /dev/null` likewise.
8. Encrypt and move off the host: `gpg --symmetric --cipher-algo AES256 riftscope-db-<date>.dump` and the same for the archive; move the `.gpg` files off the host and delete the unencrypted ones.

**Air-gapped path:** the same steps with `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml` in place of `docker compose`, step 2 as `… stop api web` (there is no worker), and `deploy/offline.env` in step 6.

**Coolify:** on the Coolify host, find the container names with `docker ps --format '{{.Names}}'`, then run `docker exec <db-container> sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > riftscope-db-<date>.dump` and `docker exec <api-container> tar -C /data/offline -czf - . > riftscope-content-<date>.tgz` while the application runs (avoid imports and uploads meanwhile), and record the `SERVICE_*` values from Coolify.

**Verify:** step 7 reports no error, and the encrypted files are stored off the host. Test the restore regularly on another host (P-OPS-04, AC-AM-06).
**If it fails:** if step 3 cannot connect, start the database with `docker compose up -d db`. If the application does not come back after step 5, see `docker compose logs api`.
**Undo / rollback:** not applicable: a backup changes nothing. Run `docker compose up -d` if the services stayed stopped.
**Sources:** `compose.yaml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `api/app/crypto.py`, `api/app/security.py`, `api/app/models.py`, `api/app/offline/packages.py`, `api/app/scanning/nuclei.py`

### 9.5 Restore

A restore puts back the database and the content volume on the same RiftScope release, with the same `RS_SECRET_KEY`. The installation ID is part of the database, so a license bound to the installation keeps working on a new host; do not run the old and the new installation at the same time.

#### P-OPS-04 Restore from backup

**Who:** host administrator.
**When:** after data loss, to move to a new host, or in a restore drill (AC-AM-06).
**Before you start:**
- The decrypted dump and archive from P-OPS-03, and the env file with the same `RS_SECRET_KEY` as when the backup was made (and `compose.site.yaml` if you use one).
- The same release as the backup, built (`docker compose build`) or loaded. Upgrade only after the restore (§9.6).

**Steps (root `compose.yaml`):**

1. Put back `.env` (and `compose.site.yaml`), then `chmod 600 .env`.

   > **Warning:** The next steps delete this installation's current database and content.

2. Stop the application if it runs: `docker compose stop worker api web`.
3. Start the database: `docker compose up -d db`.
4. Recreate an empty database: `docker compose exec -T db sh -c 'dropdb -U "$POSTGRES_USER" --if-exists "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'`.
5. Restore the dump: `docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --exit-on-error' < riftscope-db-<date>.dump`.
6. Restore the content: `docker compose run --rm --no-deps -T api sh -c 'find /data/offline -mindepth 1 -delete && tar -C /data/offline -xzf -' < riftscope-content-<date>.tgz`.
7. Start everything: `docker compose up -d`. The `api` applies migrations (none at the same release) and seeds nothing, because an Admin exists.
8. Check that the stored secrets decrypt with this key:

   ```bash
   docker compose exec -T api python - <<'EOF'
   from sqlalchemy import select

   from app import crypto
   from app.db import get_sessionmaker
   from app.models import NotificationChannel, SystemState, Target, TrackerConnection

   CHECKS = [
       ("target credentials", Target.base_url, Target.auth_secret_enc),
       ("notification signing secrets", NotificationChannel.name, NotificationChannel.secret_enc),
       ("issue-tracker tokens", TrackerConnection.project_id, TrackerConnection.secret_enc),
       ("Update Server instance token", SystemState.id, SystemState.update_token_enc),
   ]
   with get_sessionmaker()() as db:
       for label, name, column in CHECKS:
           ok, bad = 0, []
           for key, blob in db.execute(select(name, column).where(column.is_not(None))):
               try:
                   crypto.decrypt_bytes(bytes(blob))
                   ok += 1
               except crypto.SecretDecryptError:
                   bad.append(str(key))
           print(f"{label}: {ok} decrypt, {len(bad)} do not", *bad)
   EOF
   ```

   Every line must end in `0 do not`. The script only reads; it prints which targets, channels or projects hold a secret that does not decrypt, never the secrets.
9. Sign in with an existing account (not a newly seeded one).
10. Open **Govern → Audit log**: it shows **Chain intact** and at least the number of entries noted in P-OPS-03 step 1.
11. Open **System → Licensing & Offline**: the **Installation ID** is the one you recorded (P-INS-06), the license state is as before, and **Definition packages** lists the releases in use.

**Air-gapped path:** the same steps with `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml` in place of `docker compose`, `deploy/offline.env` in step 1, and step 2 as `… stop api web`.

**Verify:** steps 8 to 11 give the results described, and P-INS-06 passes.
**If it fails:** `pg_restore` errors usually mean the database was not empty (repeat step 4) or the dump is damaged (check it as in P-OPS-03 step 7); an `api` that exits on a migration error at step 7 means the backup comes from another release; lines with `do not` above zero mean a different `RS_SECRET_KEY` (TS-39); **Broken at #** means the database is not the one backed up (TS-43).
**Undo / rollback:** repeat from step 2 with another backup.
**Sources:** `api/app/crypto.py`, `api/app/models.py` (`Target`, `NotificationChannel`, `TrackerConnection`, `SystemState`), `api/app/db.py`, `api/app/offline/service.py` (`installation_id`), `api/app/seed.py`, `api/Dockerfile`, `deploy/Dockerfile.api`, `compose.yaml`, `deploy/docker-compose.offline.yml`

### 9.6 Upgrading

**How migrations run.** The `api` container's start command is `alembic upgrade head`, then `python -m app.seed`, then the server. Migrations therefore run automatically, at every start of `api`, before it serves anything; if a migration fails, `api` exits and serves nothing. On the air-gapped and Coolify images an entrypoint (`deploy/api-entrypoint.sh`) runs before that command: it gives the content volume to the service user `riftscope` (uid 10001), so a volume made by an earlier image that ran as root needs no manual step, and then drops root privileges for everything that follows. The worker never migrates: started before `api` has finished, it fails on the old schema and is started again by its restart policy. To see the schema revision, run `docker compose exec api alembic current`; at the documented build it ends in `0040 (head)`. Migrations are not reversed automatically. The supported rollback is to restore the backup taken before the upgrade, on the old release.

Running scans end when `api` and `worker` restart (they are marked interrupted), so upgrade when no scan runs.

#### P-OPS-05 Upgrade a Compose installation

**Who:** host administrator.
**When:** a new release is available.
**Before you start:** read the release notes; check on **Assess → Scans** that no scan runs; plan a maintenance window.

**Steps:**

1. Back up (P-OPS-03).
2. Fetch and check out the new release: `git fetch`, then `git checkout <new-release-commit>`. Your `.env` and `compose.site.yaml` are not tracked and stay as they are.
3. Review settings that changed: `git diff <old-commit> <new-release-commit> -- .env.example compose.yaml`, and update `.env` or `compose.site.yaml`.
4. Build: `docker compose build`.
5. Start: `docker compose up -d`. Compose recreates the changed containers; `api` migrates the database before it serves.
6. Wait until `curl -fsS http://localhost:8080/api/health` prints `{"status":"ok"}`, then run `docker compose exec api alembic current`.
7. Run the post-installation checks (P-INS-06).

**Verify:** `alembic current` ends in `(head)`; P-INS-06 passes.
**If it fails:** read `docker compose logs api`. A failing migration leaves `api` stopped; roll back.
**Undo / rollback:** `git checkout <old-commit>`, `docker compose build`, then restore the backup from step 1 (P-OPS-04).
**Sources:** `api/Dockerfile` (`CMD`), `deploy/api-entrypoint.sh`, `api/alembic/env.py`, `api/alembic.ini`, `api/alembic/versions/0040_review_flow.py`, `compose.yaml` (`worker` comments), `deploy/README.md` (*Running scans in a separate worker*)

#### P-OPS-06 Upgrade an air-gapped installation

**Who:** administrators of the build host and of the air-gapped host.
**When:** a new release is available.
**Before you start:** keep the previous release's image archive and `deploy/` directory until the upgrade is verified; check that no scan runs.

**Steps:**

1. On the connected build host, run P-INS-03 at the new release commit.
2. On the air-gapped host, back up (P-OPS-03, air-gapped path).
3. Replace the `deploy/` directory with the new one, keeping your `deploy/offline.env`. Compare `deploy/offline.env.example` with your file and add new settings.
4. Load the new images: `docker load < riftscope-images.tar.gz`. They replace the `riftscope/api:offline` and `riftscope/web:offline` tags.
5. Start: `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml up -d`.
6. Run `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml exec api alembic current`, then P-INS-06.

**Verify:** `alembic current` ends in `(head)`; P-INS-06 passes.
**If it fails:** read the `api` log; roll back.
**Undo / rollback:** load the previous release's archive, put back the previous `deploy/` directory, then restore the backup from step 2 (P-OPS-04).
**Sources:** `deploy/README.md` (§2, §4), `deploy/docker-compose.offline.yml`, `deploy/Dockerfile.api` (`ENTRYPOINT`, `CMD`), `deploy/api-entrypoint.sh`

#### P-OPS-07 Upgrade on Coolify

**Who:** Coolify administrator.
**When:** a new release is available.
**Before you start:** check that no scan runs.

**Steps:**

1. Back up (P-OPS-03, Coolify).
2. Point the resource at the new release commit (or update the branch it deploys) and redeploy. Re-apply any lines you added to `deploy/docker-compose.coolify.yml` (P-INS-02, steps 3 and 4).
3. Wait until Coolify reports `api` healthy, then run P-INS-06.

**Verify:** `api` is healthy and P-INS-06 passes.
**If it fails:** read the `api` log in Coolify; roll back.
**Undo / rollback:** redeploy the previous commit, then restore the backup from step 1.
**Sources:** `deploy/docker-compose.coolify.yml`, `deploy/Dockerfile.api`, `deploy/api-entrypoint.sh`

### 9.7 Rotating secrets and keys

| Secret | Consequences of changing it | How |
|---|---|---|
| `RS_SECRET_KEY` | Every session of every user ends, and SSO sign-ins in progress fail. Stored target credentials, webhook signing secrets and issue-tracker tokens can no longer be decrypted and must be entered again; there is no re-encryption tool (OI-10). The Update Server instance token is lost, so the next online call registers again and may be refused until the vendor releases the old registration. Backups made before the change need the old key. API tokens, passwords, the license and the audit chain are not affected. | P-KEY-01 |
| Database password | `api`, `worker` and PostgreSQL must agree; PostgreSQL keeps the old password until it is changed inside it | P-KEY-02 |
| `RS_MOBSF_API_KEY` | `api`, `worker` and `mobsf` take it from one variable; a deep analysis at its MobSF stage during the change fails | P-KEY-03 |
| Vendor public key | Licenses and bundles signed with a key that is not trusted are refused | P-KEY-04 |
| `RS_OIDC_CLIENT_SECRET` | SSO sign-ins fail until RiftScope and the identity provider agree; sessions are not affected | Change at the identity provider, then set and apply (P-CFG-01) |
| `RS_SMTP_PASSWORD`, `RS_AI_API_KEY` | Email deliveries or model calls fail until both sides agree | Set and apply (P-CFG-01) |
| Webhook signing secret | The receiver must accept the new signature | **System → Notifications**, edit the channel, **Signing secret** |
| Issue-tracker token | Sync fails until replaced | The project's tracker connection (RS-UM) |
| API tokens | — | Revoke and create (P-USR-08, P-USR-07) |
| User passwords | Other sessions of that user end | **Account menu** → **Change password** |
| TLS certificate | — | At your TLS proxy |

On Coolify, `SERVICE_PASSWORD_64_SECRETKEY` is `RS_SECRET_KEY` and `SERVICE_PASSWORD_POSTGRES` is the database password: changing them in Coolify has the consequences above.

#### P-KEY-01 Rotate RS_SECRET_KEY

**Who:** host administrator, with the owners of stored credentials.
**When:** the key may be exposed, or your policy requires rotation.
**Before you start:**
- Back up (P-OPS-03) and keep the old key for that backup, in your secret store and apart from the backup itself: it is the only key that can restore it.
- Collect the target credentials, webhook signing secrets and tracker tokens you will re-enter.
- If the installation uses the Update Server, ask the vendor to release this installation's registration.

**Steps:**

1. List what will need re-entering: run the check in P-OPS-04 step 8 and note the counts.
2. Generate a new key: `openssl rand -hex 32`.
3. Replace `RS_SECRET_KEY` in `.env` (on the air-gapped path, in `deploy/offline.env`; on Coolify, `SERVICE_PASSWORD_64_SECRETKEY`).
4. Apply: `docker compose up -d` (air-gapped: with the `--env-file` prefix; Coolify: redeploy). On the root file this recreates both `api` and `worker`, which share the variable.
5. Sign in again; every user has to.
6. Run the check again: it now names each target (by base URL), notification channel and project whose secret no longer decrypts. Re-enter those target credentials (RS-UM), webhook signing secrets (**System → Notifications**) and tracker tokens.
7. If you use the Update Server, select **Check for updates** (P-DEF-01). If it answers that the installation is already registered, ask the vendor to release it and try again (TS-24).

**Verify:** the check from step 1 prints `0 do not` on every line; P-INS-06 passes.
**If it fails:** TS-39.
**Undo / rollback:** put back the old key and apply. Secrets stored before the change decrypt again; anything entered under the new key must be entered again.
**Sources:** `api/app/crypto.py`, `api/app/security.py`, `api/app/main.py` (`SessionMiddleware`), `api/app/offline/online.py` (`_stored_token`, `_refusal`), `api/app/target_auth.py`, `api/app/notify.py` (`channel_secret`), `api/app/trackers/service.py` (`client_for`), `api/app/api_tokens.py`

#### P-KEY-02 Rotate the database password

**Who:** host administrator.
**When:** the password may be exposed, or your policy requires rotation.
**Before you start:** back up (P-OPS-03). Generate the new password with `openssl rand -hex 24`.

**Steps (root `compose.yaml`):**

1. Open a database shell: `docker compose exec db psql -U riftscope -d riftscope`.
2. At the `psql` prompt, run `\password riftscope`, enter the new password twice, then `\q`.
3. Set `RS_DB_PASSWORD` in `.env` to the new password.
4. Apply: `docker compose up -d`. Compose recreates `db`, `api` and `worker`; the data volume stays.

**Air-gapped path:** the same with the `--env-file` prefix and `POSTGRES_PASSWORD` in `deploy/offline.env`. **Coolify:** change the password inside PostgreSQL for the user named by `SERVICE_USER_POSTGRES` (`docker exec -it <db-container> psql -U <user> -d riftscope`, then `\password <user>`), then change `SERVICE_PASSWORD_POSTGRES` in Coolify and redeploy.

**Verify:** `curl -fsS http://localhost:8080/api/health` prints `{"status":"ok"}`, and `docker compose logs api` shows no authentication error.
**If it fails:** TS-12.
**Undo / rollback:** set the old password with `\password`, restore the old `.env` value, and apply.
**Sources:** `compose.yaml` (`db`, `RS_DATABASE_URL`), `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`

#### P-KEY-03 Rotate the MobSF API key

**Who:** host administrator.
**When:** the key may be exposed, or your policy requires rotation.
**Before you start:** preferably no APK deep analysis is running.

**Steps:**

1. Generate a new key: `openssl rand -hex 32`, and set it as `RS_MOBSF_API_KEY` in `.env`.
2. Apply: `docker compose up -d`. Compose recreates `api`, `worker` and `mobsf`.

**Verify:** **System → Scan configuration → APK rules**, panel **Deep analysis**, shows **MobSF** **ready**.
**If it fails:** TS-35.
**Undo / rollback:** restore the old value and apply.
**Sources:** `compose.yaml` (`mobsf`, `api`, `worker`), `api/app/apk/mobsf.py`

#### P-KEY-04 Trust a new vendor public key

**Who:** host administrator, on the vendor's instruction.
**When:** the vendor rotates its signing key, or adds a separate content-signing key.
**Before you start:** the new public key from the vendor over a trusted channel, and its key ID.

**Steps:**

1. If keys are built into your images: obtain or build a release with both the old and the new key under `api/vendor-keys/`, and install it (P-OPS-05 or P-OPS-06).
2. If you use `RS_VENDOR_PUBLIC_KEY`: set it to both PEM blocks, one after the other, and apply (P-CFG-01).
3. After every license and bundle you rely on is signed with the new key, remove the old key the same way.

**Verify:** **System → Licensing & Offline**, panel **Vendor signing key**, lists the key IDs you expect.
**If it fails:** TS-05 (malformed value), TS-22 and TS-27 (signature refused).
**Undo / rollback:** restore the previous key set.
**Sources:** `api/app/offline/trust.py` (`trusted`, `MAX_KEYS`), `api/vendor-keys/README.md`, `deploy/README.md` (§6, §8)

### 9.8 Capacity and tuning

| Symptom | Cause | What to do |
|---|---|---|
| Users get `503` with `The server is busy. Try again in a moment.` | More requests than `RS_MAX_CONCURRENT_REQUESTS` for longer than `RS_REQUEST_QUEUE_SECONDS` | Add API capacity (one process uses one core); tune with P-CFG-09 |
| Scan monitor: `The oldest approved scan has waited … for a free slot (… of … running)` | All scan slots are busy | Raise **Max concurrent scans** (Scan configuration → Engine) within the license's `concurrent_scans`, and add executor resources |
| APK upload answered `Other APKs are being analysed right now. Try again in a minute.` | Two analyses already run in this API process | Wait and retry |
| Slow reports and sign-ins | PDF rendering and Argon2 hashing are CPU- and memory-heavy | In the load test a technical report of 400 findings took 9 s (PDF) alone, and three at once used about 3 GB; a sign-in costs about 0.17 s of one core. Give `api` a second core (§3.1). |
| Slow **Audit log** page | The chain is re-verified on each visit | Expected; it grows with the log |

Every process keeps its own database pool; keep the total below PostgreSQL's `max_connections` (§5.8). After the fixes in the load test, one API process handled 300 concurrent users at p95 0.7 s on one core; beyond that, more API processes are needed (OI-14).

**Sources:** `api/app/admission.py`, `api/app/scanning/monitor.py`, `api/app/routers/apk.py`, `api/app/entitlements.py` (`concurrency_cap`), `docs/load-test-2026-11-13.md` (§3.3, §8)

### 9.9 Decommissioning

#### P-OPS-08 Decommission an installation

**Who:** host administrator and RiftScope Admin.
**When:** the installation is retired.
**Before you start:** agree the retention period for reports, findings and the audit log with the data owners.

**Steps:**

1. Download the reports you must keep, archive the audit log (P-OPS-02), and take a final backup (P-OPS-03). Keep the matching `RS_SECRET_KEY` for as long as you keep the backup.
2. If the installation was registered online, ask the vendor to release its registration, which frees one of the license's installation seats.
3. Disable the RiftScope client at your identity provider and revoke API tokens that pipelines still hold.

   > **Warning:** The next step deletes every record and all imported content of this installation.

4. Remove containers, volumes and built images: `docker compose down -v --rmi local` (air-gapped: `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml down -v --rmi all`).
5. Securely delete the env files, `compose.site.yaml` and local copies of license files. Destroy backups and their key at the end of the retention period.

**Verify:** `docker ps -a` and `docker volume ls` show no RiftScope containers or volumes.
**If it fails:** remove remaining volumes by name with `docker volume rm <volume>`.
**Undo / rollback:** before step 4, nothing is lost. After it, only the final backup (with its key) can bring the installation back (P-OPS-04).
**Sources:** `compose.yaml`, `deploy/docker-compose.offline.yml`, `api/app/offline/online.py`

## 10. Security hardening checklist

Work through this list after installation and after every upgrade. Commands use the root `compose.yaml` form; on the Coolify and air-gapped paths the scan executor is `api`, not `worker`.

| HC-NN | Item | Why | How to verify |
|---|---|---|---|
| HC-01 | Run in production mode (`RS_ENV=production`) | Development mode accepts weak session keys, the development vendor key and an `http://` Update Server | `docker compose exec api printenv RS_ENV` prints `production` |
| HC-02 | Use a generated `RS_SECRET_KEY`, unique to this installation, stored apart from backups | It signs every session and protects stored credentials | `grep -c '^RS_SECRET_KEY=change-me' .env` prints `0`; in production the API refuses keys under 32 characters; the key is in your vault, not beside the backups |
| HC-03 | Use a strong database password and keep PostgreSQL unreachable from outside | The database holds every record, and its user is a PostgreSQL superuser (OI-16) | `grep -c '^RS_DB_PASSWORD=riftscope$' .env` prints `0`; `docker compose ps db` shows no published port, or only `127.0.0.1:5432` |
| HC-04 | Pin scan egress with a host firewall | Nuclei and ZAP are third-party programs; the scope proxy is enforced inside RiftScope, and a host firewall does not depend on it. Allow the executor to reach only authorized targets (and the Update Server, if automatic updates are on) | `docker compose exec worker curl -sS -m 5 -o /dev/null https://<host-outside-every-scope>` fails, while an authorized target stays reachable |
| HC-05 | Keep MobSF on an isolated network | MobSF is not behind the scope proxy and contacts hosts an app names | `docker network inspect riftscope_mobsf --format '{{.Internal}}'` prints `true`; `docker compose exec mobsf printenv MOBSF_DOMAIN_MALWARE_SCAN` prints `0`; on platforms that attach their own networks (such as Coolify), `docker inspect` of the MobSF container shows only the internal network |
| HC-06 | Keep the air-gapped `data` network internal | PostgreSQL must have no route off the host | `docker network ls` lists the project's `data` network; `docker network inspect <project>_data --format '{{.Internal}}'` prints `true` |
| HC-07 | Use a generated MobSF API key | Anything that reaches MobSF with the key can use it, and the example file's placeholder is accepted (OI-26) | `grep -c '^RS_MOBSF_API_KEY=change-me' .env` prints `0` |
| HC-08 | Terminate TLS, with `RS_PUBLIC_URL` on `https://` and secure cookies | Session cookies and passwords cross the network | P-INS-06 rows 2 and 4 (`True`); the browser shows `rs_session` as `Secure`; `RS_COOKIE_SECURE` is blank or `true` |
| HC-09 | Trust only the production vendor public key, preferably built into the image | A configurable key would let an installation sign its own license; the development key's private half is public | **Vendor signing key** shows "Built into this build. Configuration cannot replace it." and no **development** key warning; `RS_TRUST_DEV_VENDOR_KEY` is `false` |
| HC-10 | Use single sign-on with multi-factor authentication at the identity provider, then turn off password sign-in | Central account lifecycle and stronger authentication | The sign-in page shows only **Continue with <name>** (P-CFG-05); `RS_OIDC_DEFAULT_ROLE` is not `Admin`; `RS_OIDC_AUTO_PROVISION` is `false` unless intended |
| HC-11 | Keep administrator accounts few, named and current | Admins can do everything, and no password can be reset (OI-08) | At least two named Admins and no shared account on **Govern → Users**; the seeded password was changed (`user.password_change`); `RS_ADMIN_PASSWORD` is blank in the env file; leavers are **Disabled** |
| HC-12 | Keep API tokens few, short-lived and read-only where possible | A token acts as its owner | **Account menu → API tokens → Other users' tokens**: each token has a known purpose, monitoring tokens are read-only, unused tokens are revoked |
| HC-13 | Encrypt backups, store them off the host, and keep `RS_SECRET_KEY` separately | A backup holds every finding and the encrypted secrets; with the key, everything is readable | Backup files are encrypted and off the host; the key is in a separate vault; a restore drill passed (AC-AM-06) |
| HC-14 | Review the audit log weekly and archive it off the host | Detects misuse; a database superuser could alter the table | P-OPS-02 records; **Chain intact**; archive files exist |
| HC-15 | Keep definitions current | An old CVE feed and old templates miss known issues | **Updates until** is in the future; the last check or import is recent; no overdue warning |
| HC-16 | Keep RiftScope on a current release | Fixes reach you only by upgrading | The release in use is the vendor's latest; `alembic current` ends in `(head)` |
| HC-17 | Protect env files and Docker access | Env files hold the secrets; anyone who can run Docker can read them and the database | `stat -c '%a' .env` prints `600`; only administrators can use Docker on the host |
| HC-18 | Keep the outbound guard for webhooks and Jira strict | Prevents requests to internal services (SSRF) | `docker compose exec api printenv RS_NOTIFY_ALLOW_HTTP RS_NOTIFY_ALLOW_PRIVATE` prints `false` twice |
| HC-19 | Keep code and data inside the installation unless intended | A hosted model receives the prompts | `RS_AI_MODE` is `heuristic`, `self_hosted` or `disabled`; `RS_APK_REVIEW_HOSTED` is `false`; `RS_AI_REDACT_PII` is `true` |
| HC-20 | Build images from a clean checkout, and pin third-party images | The `deploy/` build has no `.dockerignore`, so an `api/.env` would enter the image (OI-24); `mobsf:latest` changes without notice (OI-21) | `git status --short --ignored -- api` prints nothing before building; your `compose.site.yaml` names the MobSF image by digest |
| HC-21 | Keep the host clock correct | License expiry uses the latest date ever seen; a clock set forward cannot be undone | The host synchronises time; **Licensing & Offline** shows no clock note |
| HC-22 | Rotate and protect container logs | Logs grow without bound by default and hold the generated administrator password from the first start | The Docker daemon has log rotation configured; after the first sign-in, `docker compose up -d --force-recreate api` started a fresh log |
| HC-23 | Expose only `web`, through TLS, and add HSTS at the proxy | Smaller attack surface; the bundled nginx sends no HSTS header | `docker compose ps` shows a published port only for `web` (and none, or only `127.0.0.1:5432`, for `db`); `curl -sI <base-url>/ \| grep -i strict-transport-security` prints the header |

**Sources:** `api/app/config.py`, `api/app/offline/trust.py`, `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.offline.yml`, `deploy/nginx.conf`, `deploy/README.md` (*Network posture*), `deploy/Dockerfile.api`, `api/.dockerignore`, `api/app/seed.py`, `api/app/offline/service.py` (`observe_date`), `api/app/audit.py`, `docs/review-2026-11-12.md`

## 11. Troubleshooting

Read the logs first: `docker compose logs api`, `docker compose logs worker` (add the `--env-file … -f …` prefix on the air-gapped path). Messages below are quoted exactly as the code writes them; `<…>` marks a value filled in at run time.

### 11.1 Start-up and configuration

#### TS-01 Compose refuses to start: a required variable is missing

**Symptom:** `docker compose up` stops before creating containers with an interpolation error that ends in `set RS_SECRET_KEY in .env` or `set RS_MOBSF_API_KEY in .env (openssl rand -hex 32)`. On Coolify, once the `mobsf` service is uncommented (P-INS-02, step 4), a deployment without the key stops the same way with `set RS_MOBSF_API_KEY in Coolify`.
**Cause:** the root `compose.yaml` requires both variables; the Coolify file's optional `mobsf` service requires `RS_MOBSF_API_KEY`.
**Fix:** set both in `.env`, each from `openssl rand -hex 32`, and run the command again. On Coolify, set `RS_MOBSF_API_KEY` in the resource's environment variables and redeploy.
**Sources:** `compose.yaml`, `deploy/docker-compose.coolify.yml`

#### TS-02 api or worker stops: the secret key is the placeholder

**Symptom:** the log shows `RS_SECRET_KEY is still the placeholder from the example file. Generate one with: openssl rand -hex 32` and the container exits (a container with a restart policy, such as the worker, or `api` on the air-gapped file, restarts repeatedly).
**Cause:** the value starts with `change-me`, as in `.env.example` and `deploy/offline.env.example`. This is refused in every mode.
**Fix:** set a key from `openssl rand -hex 32` and apply (P-CFG-01).
**Sources:** `api/app/config.py` (`secret_key_problem`), `api/app/main.py` (`create_app`), `api/app/worker.py` (`main`)

#### TS-03 api or worker stops: the secret key must be set outside development

**Symptom:** `RS_SECRET_KEY must be set outside development. Generate one with: openssl rand -hex 32`.
**Cause:** production mode, and the key starts with `dev-`. This includes the code default `dev-insecure-change-me`, used when the variable is missing (for example, absent from `deploy/offline.env`).
**Fix:** set a generated key and apply.
**Sources:** `api/app/config.py` (`secret_key_problem`), `api/tests/test_startup_guards.py`

#### TS-04 api or worker stops: the secret key is too short

**Symptom:** `RS_SECRET_KEY must be at least 32 characters. Generate one with: openssl rand -hex 32`.
**Cause:** production mode and a key shorter than 32 characters, an empty value included.
**Fix:** set a key from `openssl rand -hex 32` (64 characters) and apply.
**Sources:** `api/app/config.py` (`MIN_SECRET_KEY_LENGTH`, `secret_key_problem`), `api/tests/test_startup_guards.py`

#### TS-05 api stops: the vendor key value holds no key

**Symptom:** `RS_VENDOR_PUBLIC_KEY holds no Ed25519 public key (a full PEM block is needed)`.
**Cause:** `RS_VENDOR_PUBLIC_KEY` is set but contains no valid Ed25519 PEM block: the placeholder from `deploy/offline.env.example`, a key cut short, or lost line breaks. This is checked in every mode, even when a key is built into the image.
**Fix:** paste the full PEM in double quotes with its line breaks, or remove the variable when the key is built in. Apply.
**Sources:** `api/app/offline/trust.py` (`problem`), `deploy/offline.env.example`

#### TS-06 api stops: the development vendor key in production

**Symptom:** `RS_TRUST_DEV_VENDOR_KEY is for development only; unset it`, or `RS_VENDOR_PUBLIC_KEY is the development key, whose private half is public; set it to the vendor's key, or leave it unset to run as Community`.
**Cause:** production mode with the development key requested or configured. Its private half is in the repository, so anyone could sign a license with it.
**Fix:** set `RS_TRUST_DEV_VENDOR_KEY=false` and replace `RS_VENDOR_PUBLIC_KEY` with your vendor's key (or leave it empty to run as Community). Apply.
**Sources:** `api/app/offline/trust.py` (`problem`), `api/tests/test_startup_guards.py`

#### TS-07 api stops: the Update Server address is not https

**Symptom:** `RS_UPDATE_SERVER_URL must be an https:// address`.
**Cause:** the value does not start with `https://` (`http://` is accepted only in development mode).
**Fix:** use the vendor's `https://` address, or leave the variable empty. Apply.
**Sources:** `api/app/offline/online.py` (`problem`), `api/app/main.py`

#### TS-08 api stops: the request limit does not fit the connection pool

**Symptom:** `RS_MAX_CONCURRENT_REQUESTS (<n>) must be smaller than RS_DB_POOL_SIZE + RS_DB_MAX_OVERFLOW (<m>)`.
**Cause:** the admission limit is not below the connections one process may open.
**Fix:** lower `RS_MAX_CONCURRENT_REQUESTS` or raise the pool settings (P-CFG-09).
**Sources:** `api/app/config.py` (`capacity_problem`), `api/app/main.py`

#### TS-09 The scan executor refuses to start: grace and timeout in the wrong order

**Symptom:** the worker exits, or (embedded mode) the API fails during start-up, with one of:
- `RS_SCAN_SIGNAL_GRACE_SECONDS is 0 with RS_SCAN_WORKER=external: a worker that loses the database would go on scanning with nobody able to stop it. Set a grace smaller than RS_SCAN_EXECUTOR_TIMEOUT_SECONDS (<t>)`
- `RS_SCAN_SIGNAL_GRACE_SECONDS (<g>) must be smaller than RS_SCAN_EXECUTOR_TIMEOUT_SECONDS (<t>): a scan has to end itself before its executor is taken for lost, not after`, or the same message beginning `5 polls of RS_SCAN_POLL_SECONDS (<p>), <s> seconds,` when five polls are longer than the grace.

**Cause:** with these values a scan could go on sending traffic after its row was closed.
**Fix:** keep `RS_SCAN_SIGNAL_GRACE_SECONDS` above 0 and below `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS`, and five times `RS_SCAN_POLL_SECONDS` below the timeout.
**Sources:** `api/app/config.py` (`scan_executor_problem`, `scan_signal_grace_effective`), `api/app/worker.py`, `api/app/scanning/dispatch.py` (`ExecutorLoop.start`)

#### TS-10 The worker refuses to start: another worker uses its ID

**Symptom:** `Another scan worker is running as '<id>' (host <host>, pid <pid>). Two workers under one id close out each other's scans: give each its own RS_SCAN_WORKER_ID`.
**Cause:** a second worker started with the same `RS_SCAN_WORKER_ID` while the first is reporting.
**Fix:** give each worker its own `RS_SCAN_WORKER_ID`, or stop the other one.
**Sources:** `api/app/worker.py` (`other_worker_problem`)

#### TS-11 api or worker stops with a settings validation error

**Symptom:** the process exits at start with a pydantic validation error for `Settings` that names a field (for example `zap_memory_mb` or `scan_worker`), or with an error parsing the value of a list or map setting (`cors_origins`, `ai_minutes_saved`).
**Cause:** a value outside the range in §5.2, a value that is not allowed, a malformed boolean, or invalid JSON.
**Fix:** correct the value named in the error and apply.
**Sources:** `api/app/config.py` (`Field` bounds, `Literal`, types)

#### TS-12 api exits before serving: database connection refused

**Symptom:** `docker compose logs api` shows a connection error raised by `alembic upgrade head`, such as PostgreSQL's `password authentication failed for user "riftscope"`; the container exits (root file) or restarts (air-gapped).
**Cause:** the database password in the env file no longer matches the one PostgreSQL holds. It changed after the volume was created; or the air-gapped stack was first started without `--env-file`, which created the database with `riftscope` (OI-02); or `db` is not healthy.
**Fix:** set the password inside PostgreSQL to the env file's value (P-KEY-02), or restore the previous value. Check `docker compose logs db` if the database is down.
**Sources:** `compose.yaml`, `deploy/docker-compose.offline.yml`, `api/Dockerfile` (`CMD`), `deploy/Dockerfile.api` (`CMD`)

#### TS-13 The first administrator's password is not the configured one

**Symptom:** the `api` log shows `RS_ADMIN_PASSWORD is a placeholder or shorter than 12 characters; it was not used and a password was generated instead`; or the configured password is refused; or the log shows `Admin already present; nothing to seed`.
**Cause:** an unusable value made the seed generate a password; or an Admin already existed, so changes to `RS_ADMIN_EMAIL` and `RS_ADMIN_PASSWORD` had no effect.
**Fix:** use the password from the log line `Seeded admin <email> with generated password: <password>`. If that log is gone and no administrator can sign in, the product offers no recovery (OI-08): contact vendor support.
**Sources:** `api/app/seed.py`

### 11.2 Sign-in and access

#### TS-14 Sign-in fails with "Invalid email or password"

**Symptom:** the sign-in page shows `Invalid email or password`.
**Cause:** a wrong email or password, a disabled account, a locked account (after `RS_MAX_FAILED_LOGINS` failures, for `RS_LOCKOUT_MINUTES`), or an SSO-only account without a password. All look the same on purpose.
**Fix:** on **Govern → Users**, check the account (**Disabled**: re-enable it; **Awaiting SSO** or badge `sso` only: use **Continue with <name>**). An `auth.lockout` entry in the audit log means the lock ends after `RS_LOCKOUT_MINUTES`. There is no password reset (OI-08).
**Sources:** `api/app/routers/auth.py` (`login`, `_record_failed_login`)

#### TS-15 Password sign-in is disabled, or no sign-in method is offered

**Symptom:** `Password login is disabled`, or the sign-in page says `No sign-in method is enabled. Contact an administrator.`
**Cause:** `RS_PASSWORD_LOGIN_ENABLED=false`, and in the second case SSO is not configured either.
**Fix:** set `RS_PASSWORD_LOGIN_ENABLED=true` and apply, or configure SSO (P-CFG-04).
**Sources:** `api/app/routers/auth.py`, `web/src/features/auth/LoginPage.tsx`

#### TS-16 The SSO button is missing, or "SSO is not configured"

**Symptom:** no **Continue with <name>** button; `/api/auth/oidc/login` answers `SSO is not configured`.
**Cause:** one of `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID`, `RS_OIDC_CLIENT_SECRET` is empty or does not reach `api` (the Coolify file passes none of them: OI-04).
**Fix:** set all three, confirm with `docker compose exec api printenv RS_OIDC_ISSUER`, and apply.
**Sources:** `api/app/config.py` (`oidc_enabled`), `api/app/routers/oidc.py`

#### TS-17 SSO returns to the sign-in page with an error

**Symptom:** the sign-in page shows one of the messages below; the address carries the code as `?error=<code>`.
**Cause:** the condition in the **Cause** column.
**Fix:** as in the **Fix** column.

| Code | Message | Cause | Fix |
|---|---|---|---|
| `sso_failed` | Single sign-on didn't complete. Try again. | The identity provider refused the sign-in or the token exchange: redirect URI not registered as `<RS_PUBLIC_URL>/api/auth/oidc/callback`, wrong client secret, or the 10-minute `rs_oidc` cookie lost (for example a `Secure` cookie over http). An identity provider that `api` cannot reach is not shown this way (OI-25) | Correct the client registration or `RS_OIDC_CLIENT_SECRET`, open RiftScope through `RS_PUBLIC_URL` |
| `sso_invalid_token` | Single sign-on returned an invalid token. | The identity provider sent no subject | Check the client configuration at the identity provider |
| `sso_email_unverified` | Your identity provider hasn't verified your email address. | `email_verified` is not true | Verify the address at the identity provider |
| `sso_account_conflict` | This email is already linked to another SSO identity. | The account is linked to a different identity | Use the linked identity, or correct the identity at the identity provider |
| `sso_not_provisioned` | Your SSO identity isn't provisioned in RiftScope. Ask an administrator to add you. | No account with that email, and auto-provisioning is off, not licensed or set to `ClientViewer`, or the token carries no email | Create the account (P-USR-01) |
| `sso_seat_limit` | Every tester seat of this RiftScope license is taken. Ask an administrator to free one or add seats. | Auto-provisioning into a seat role with no free seat | Free a seat or license more (TS-21) |
| `account_disabled` | This account has been disabled. | The account is disabled | Re-enable it (P-USR-03) |

**Sources:** `api/app/routers/oidc.py` (`resolve_sso_user`, `oidc_callback`), `web/src/features/auth/LoginPage.tsx`

#### TS-18 A new SSO user gets an Internal Server Error

**Symptom:** the first SSO sign-in of a user who has no account ends in an Internal Server Error from `/api/auth/oidc/callback`; existing users sign in normally.
**Cause:** auto-provisioning is on and `RS_OIDC_DEFAULT_ROLE` is not exactly one of `Admin`, `Lead`, `Tester`, `Developer`, `ClientViewer` (letter case matters). The value is not checked at start (OI-20).
**Fix:** correct `RS_OIDC_DEFAULT_ROLE` (normally `Developer`) and apply.
**Sources:** `api/app/routers/oidc.py` (`resolve_sso_user`), `api/app/rbac.py` (`Role`)

#### TS-19 Signed out right after signing in, or "Session is no longer valid"

**Symptom:** every request after sign-in answers `Not authenticated`; or a user sees `Session is no longer valid`; or everybody is signed out at once.
**Cause:** the cookie is `Secure` but the site is opened over http (`RS_PUBLIC_URL` is https, or `RS_COOKIE_SECURE=true`); or the user's sessions were ended (sign-out elsewhere, password change, role or organization change, disabled and re-enabled); or `RS_SECRET_KEY` changed; or the session reached `RS_SESSION_TTL_MINUTES`.
**Fix:** open RiftScope only through `RS_PUBLIC_URL` over https (§5.3); otherwise sign in again. After a key change this is expected (§9.7).
**Sources:** `api/app/deps.py` (`get_current_user`), `api/app/sessions.py`, `api/app/config.py`

#### TS-20 A script's API request is refused

**Symptom:** the request is answered with one of `Missing CSRF header` (403), `Not authenticated` (401), `Invalid, expired or revoked API token` (401), `This API token is read-only: it can only make GET requests` (403), `This action needs a signed-in person: API tokens cannot approve or grant` (403), or `Missing permission: <permission>` (403).
**Cause:** in the same order: a request with the session cookie but without the CSRF header; no valid session or token (for example HTTP Basic authentication with `curl -u`, which the API does not accept: OI-05); a revoked, expired or unknown token (disabling its owner revokes it, and re-enabling the owner does not bring it back); a read-only token on a request that changes something; an approval or grant, which needs a person (§6.4); an owner whose role lacks the permission (§6.1).
**Fix:** send `X-RiftScope-CSRF: 1` with cookie requests; sign in for a cookie or send `Authorization: Bearer <token>`; create a new token (P-USR-07), without **Read-only** if the script must change something; make approvals in the web app; use an account whose role has the permission.
**Sources:** `api/app/main.py` (`csrf_and_headers`), `api/app/api_tokens.py` (`authenticate`, `revoke_all`), `api/app/deps.py`

#### TS-21 A change to users or organizations is refused

**Symptom:** a change on **Govern → Users** or **Govern → Organizations** is refused with one of `Cannot remove the last active admin`; `You cannot demote or disable yourself`; `You cannot delete yourself`; `This account is recorded on work in RiftScope (projects, targets, scans, findings, reports or settings), so it cannot be deleted. Disable it instead.`; `A user with that email exists`; `An organization with that name exists`; `Choose the organization this client viewer belongs to`; `Only a client viewer is assigned to an organization`; `This install's <edition> edition allows <n> tester seats, and <m> are in use` (or `organizations`); `Client viewer accounts needs the Professional edition or above; this install runs <edition>`; `API tokens needs the Standard edition or above; this install runs <edition>`.
**Cause:** a rule of §6.2 or §6.3, a license limit, or a feature the edition does not include (§7.1).
**Fix:** ask another Admin, or add one first; disable the account instead of deleting it (P-USR-03); choose another email or name; give an organization to client viewers only, and always; free a seat (disable a seat user, or change a role to Developer) or license more seats or organizations; obtain the edition that includes the feature.
**Sources:** `api/app/routers/users.py`, `api/app/routers/organizations.py`, `api/app/entitlements.py` (`assert_limit`, `_feature_message`)

### 11.3 Licensing

#### TS-22 A license is refused at install

**Symptom:** **Install license** shows "Rejected" with one of the messages below.
**Cause:** the condition in the **Cause** column.
**Fix:** as in the **Fix** column.

| Message | Cause | Fix |
|---|---|---|
| `License signature does not verify against the trusted vendor key` | Signed with a key this installation does not trust (a wrong `RS_VENDOR_PUBLIC_KEY`, or a development license on a production installation) | Compare **Vendor signing key** with your vendor's key ID; trust the right key (P-KEY-04) |
| `This installation trusts no vendor key, so nothing can be verified: it runs as Community. A release build has the vendor's key built in; a build from source takes it from RS_VENDOR_PUBLIC_KEY` | No trusted key at all | Configure the key (§5.2.6) |
| `License file is malformed`, `License payload is invalid`, `License file is too large`, `License file exceeds 64 KB` | The file is damaged or not a license | Ask the vendor for the file again |
| `This license is bound to installation <rsi_…>; this installation is <rsi_…>` | Issued for another installation ID, for example before a fresh database | Send the vendor this installation's ID, or an activation request (P-LIC-02) |
| `This license expired on <date>; install a current license` | The license is past its expiry date | Ask the vendor for a current license |
| `This license was issued on <date>, before the installed one (<date>); an older license cannot replace a newer one` | An older document than the one installed | Install the newer license |
| `Send the license as a file or as a key` | Both or neither were sent | Send exactly one |

**Sources:** `api/app/offline/license.py` (`verify`), `api/app/offline/service.py` (`install_license`, `NO_TRUSTED_KEY`), `api/app/routers/offline.py` (`install_license`)

#### TS-23 A license key or activation key is refused

**Symptom:** one of `This is not a license key: it should start with RSK1-`, `This is not a license key: it is too short`, `The license key is incomplete or mistyped; paste the whole of it`, `‘<c>’ is not a character a key can contain`, `The key is damaged: its contents do not unpack`, `This RSK1 key is of a newer kind; upgrade RiftScope first`.
**Cause:** the key was cut off or mistyped (a checksum catches this before the signature is checked), or it comes from a newer format.
**Fix:** paste the whole key again; case, spaces, dashes and line breaks do not matter. For a newer format, upgrade RiftScope.
**Sources:** `api/app/offline/licensekey.py`

#### TS-24 Online activation fails

**Symptom:** an error appears under **Activate online**, as one of the messages below.
**Cause:** the condition in the **Cause** column.
**Fix:** as in the **Fix** column.

| Message | Cause | Fix |
|---|---|---|
| `Online activation is not set up on this install. Use the activation request and key.` | No `RS_UPDATE_SERVER_URL`, or `RS_AIR_GAPPED=true` | See TS-26, or activate offline (P-LIC-02) |
| `The vendor's server could not be reached (<error>). Check the address and the network, or work from files: the activation request and key, and bundles.` | Wrong address, or no HTTPS route from `api` to the Update Server | Correct `RS_UPDATE_SERVER_URL`; allow outbound HTTPS from `api` |
| `Every installation this license allows is in use. Ask your vendor to release one, or to raise the limit.` | The license's installation seats are taken | Ask the vendor |
| `This installation is already registered with the vendor, and its token is not held here any more. Ask your vendor to release it, then try again.` | The stored instance token was lost (for example after a change of `RS_SECRET_KEY`), or the installation was activated offline before | Ask the vendor to release the registration, then try again |
| `The vendor revoked this installation's registration.`, `The license is bound to another installation.`, `The vendor revoked this license.`, `The vendor's server did not issue this license.`, `The vendor's server does not accept this license.` | The vendor's records refuse this installation or license | Contact the vendor |
| `Install the license first, then activate it` | No license is installed | Install it (P-LIC-01) |

**Sources:** `api/app/offline/online.py` (`_refusal`, `unreachable`, `activate`), `api/app/routers/offline.py` (`activate_license_online`)

#### TS-25 The license is judged against a later date than today

**Symptom:** the license message ends with `(the system clock reads <date>, earlier than <date>, which this install has already seen; the later date is used)`, and the license may show **Grace period** or **Expired** early.
**Cause:** the host clock is behind, or was once set ahead; RiftScope keeps the latest date it has seen.
**Fix:** correct the host clock (HC-21). If a wrong future date was recorded, ask the vendor for a license that covers it; the recorded date does not move back.
**Sources:** `api/app/offline/service.py` (`observe_date`, `license_status`)

#### TS-26 Activate online and Check for updates are not offered

**Symptom:** the **Activate** panel shows only the offline steps, **Check for updates** is missing, automatic mode is refused with `This install is air-gapped (RS_AIR_GAPPED): it never contacts the vendor, so it cannot check for updates by itself. Definitions arrive as bundles.` or `No Update Server is configured (RS_UPDATE_SERVER_URL), so there is nothing to check. Definitions arrive as bundles.`, or a check answers `Online updates are not set up on this install. Import a bundle instead.`
**Cause:** `RS_UPDATE_SERVER_URL` is empty or does not reach the container, or `RS_AIR_GAPPED` is `true`: always on the air-gapped file, and inherited from the image on Coolify (OI-03). Or the update mode is **Off**.
**Fix:** set `RS_UPDATE_SERVER_URL`; on Coolify also add `RS_AIR_GAPPED: "false"` to the `api` environment in the compose file (P-INS-02, step 3) and redeploy; select **Manual**.
**Sources:** `api/app/offline/online.py` (`base_url`), `api/app/offline/agent.py` (`forced_off`, `configure`), `api/app/routers/offline.py`, `deploy/Dockerfile.api`, `deploy/docker-compose.coolify.yml`

### 11.4 Definitions

#### TS-27 A bundle is refused: signature or trust

**Symptom:** `Bundle signature does not verify against the trusted key`, `Package signature does not verify against the trusted key` (per package, code `signature`), or the "trusts no vendor key" message of TS-22.
**Cause:** the bundle was signed with a key this installation does not trust, for example the Update Server's separate content key.
**Fix:** trust the vendor's content key as well (P-KEY-04), then import again.
**Sources:** `api/app/offline/bundle.py` (`verify`), `api/app/offline/package.py`, `api/app/offline/service.py` (`_verify_bundle`), `api/vendor-keys/README.md`

#### TS-28 A bundle is refused: entitlement

**Symptom:** one of `Definition updates need a license (Standard edition or above); this install keeps using the definitions it has`, `Definition updates needs the Standard edition or above; this install runs Community` (the import button is also disabled), `This bundle was made on <date>, after the license's update subscription ended (<date>); renew it to install newer definitions`, or per package `Released on <date>, after the license's update subscription ended (<date>); renew it to install newer definitions` (code `entitlement`).
**Cause:** no license with `content.updates`, or the update subscription has ended: the definitions are frozen (§8.1).
**Fix:** install a license with definition updates, or renew (P-LIC-04). The installed definitions stay in use meanwhile.
**Sources:** `api/app/offline/service.py` (`assert_content_entitled`), `api/app/offline/packages.py` (`import_file`, `_install_one`), `api/app/entitlements.py`

#### TS-29 A bundle is refused: downgrade

**Symptom:** `Bundle <version> is not newer than the installed <version>; refusing to downgrade` (v1), or per package `Release #<n> is older than #<m>, which was installed before` (code `downgrade`). A package shown as **already installed** is not an error.
**Cause:** the bundle is not newer than what is installed. Downgrades are always refused.
**Fix:** none needed if you already have a newer release. To go back from a bad release, ask the vendor to withdraw it (§8.4).
**Sources:** `api/app/offline/bundle.py` (`DowngradeError`), `api/app/offline/packages.py` (`_standing`)

#### TS-30 A bundle or package is refused for another reason

**Symptom:** the import or check refuses the bundle, or a package, with one of `This bundle was built for license <id>; this install's license is <id>. A package bundle installs only under the license it was built for`; `This RiftScope does not read the <name> package yet; what it covers is built in` (code `unsupported`); `The vendor withdrew this release` (code `revoked`); `Needs RiftScope <version> or later; this is 0.1.0. Upgrade RiftScope to receive newer definitions` or `Made for RiftScope up to <version>; this is 0.1.0` (code `engine`); `Written for definitions schema <schema>; upgrade RiftScope first` (code `schema`); `Bundle schema <n> is newer than supported (<m>); upgrade RiftScope first`; `The package is not the release the bundle's index lists` (code `hash`); `Content hash mismatch for <file>`; `Content size mismatch for <file>`; `Not a readable bundle archive: <error>`.
**Cause:** a bundle built for another license; a package this build does not read (expected for `remediation-kb` and `taxonomy`); a release the vendor withdrew (expected, §8.4); definitions made for another RiftScope version; a damaged or altered file.
**Fix:** ask the vendor for a bundle built for your license; nothing to do for `unsupported` and `revoked`; for `engine` and `schema`, upgrade RiftScope (§9.6); transfer a damaged file again and compare its checksum with the vendor's.
**Sources:** `api/app/offline/packages.py`, `api/app/offline/bundle.py`, `api/app/offline/package.py`

#### TS-31 Check for updates fails

**Symptom:** **Check for updates** shows an error, such as `Checking for updates is switched off on this install. Switch it to manual or automatic under Definition packages, or import a bundle.`, `A check for updates is already running. Its result will be shown here when it ends.`, `The catalog's signature does not verify against a trusted vendor key; nothing was installed`, `The catalog expired on <date>; check this server's clock and try again`, `The catalog was made for another license or installation`, `The vendor's catalog is in a newer form than this RiftScope reads; upgrade RiftScope first`, `The vendor revoked this license: it receives no more definitions. What is installed stays in use.`, or one of the server messages in TS-24.
**Cause:** as each message says. Nothing in use changes when a check fails.
**Fix:** select **Manual**; wait for the running check; correct the clock (HC-21); trust the vendor's key (P-KEY-04); upgrade; or contact the vendor.
**Sources:** `api/app/routers/offline.py` (`check_for_updates`), `api/app/offline/updates.py`

#### TS-32 Automatic updates are overdue or failing

**Symptom:** **Definition packages** says `That check is overdue: no process has made it. The process that runs scans makes it (the worker, when there is one), so it must be running, with RS_UPDATE_SERVER_URL set and a way to the vendor’s server.`, or "Update failed: <error>" and "<n> automatic checks failed in a row, so the next one waits longer".
**Cause:** the scan executor (the `worker` on the root file) is not running, lacks `RS_UPDATE_SERVER_URL`, or a firewall blocks its way to the Update Server (HC-04); or the server refuses (TS-31).
**Fix:** start the executor; allow it HTTPS to the Update Server host, or switch to **Manual**. Failed checks back off from 5 minutes up to a day; **Check for updates** is not held back.
**Sources:** `api/app/offline/agent.py` (`overdue`, `OVERDUE_SECONDS`, back-off constants), `web/src/features/system/OfflinePage.tsx` (`LastCheck`), `api/app/worker.py`

### 11.5 Operations

#### TS-33 Approved scans stay queued: no worker is reporting

**Symptom:** scans stay **Queued**; the **Scans** panel shows `No scan worker has reported`, or the alert `No scan worker is reporting: <n> approved scan(s) are waiting and will not start until one is running`; the strict scan monitor answers `503`.
**Cause:** `RS_SCAN_WORKER=external` (root file) and the worker is stopped, keeps exiting (TS-02 to TS-04, TS-09, TS-10), or cannot reach the database.
**Fix:** `docker compose ps worker`, `docker compose logs worker`, then `docker compose up -d worker`. Queued scans start when a worker reports, unless they waited longer than `RS_SCAN_APPROVAL_MAX_AGE_HOURS` and are blocked (plan them again).
**Sources:** `api/app/scanning/monitor.py` (`snapshot`), `web/src/features/scans/ScanMonitorPanel.tsx`, `deploy/README.md` (*Running scans in a separate worker*)

#### TS-34 Scans end as interrupted, or an executor is late

**Symptom:** `Executor '<id>' stopped responding <time> ago; its <n> running scan(s) are being closed out as interrupted`, or `Executor '<id>' last reported <time> ago`; scans show as failed and interrupted.
**Cause:** the executor was killed, its host was lost, it restarted, or it lost the database and ended its scans after the signal grace.
**Fix:** restore the executor and the database connection; plan the interrupted scans again. Plan restarts when no scan runs.
**Sources:** `api/app/scanning/monitor.py`, `api/app/worker.py`, `api/app/config.py`

#### TS-35 MobSF is unavailable

**Symptom:** **Deep analysis** shows **MobSF** **not reachable** with `MobSF could not be reached (<error>)`, `MobSF refused the API key (RS_MOBSF_API_KEY)`, `MobSF did not answer <path> in <n> s` or `MobSF answered <status>`; or **not set up** (`MobSF is not configured (RS_MOBSF_URL)`); or `RS_MOBSF_URL must start with http:// or https://`; or a job fails with `MobSF had not finished the scan when its time limit was reached`.
**Cause:** the `mobsf` container is down or still starting (its first start is slow); the key differs between `api`, `worker` and `mobsf`; the executor is not on the `mobsf` network; the URL is wrong; a large app needs more time.
**Fix:** `docker compose ps mobsf` and `docker compose logs mobsf`; apply the same `RS_MOBSF_API_KEY` to all three with `docker compose up -d`; correct `RS_MOBSF_URL`; raise `RS_MOBSF_TIMEOUT_SECONDS`.
**Sources:** `api/app/apk/mobsf.py`, `api/app/apk/pipeline.py` (`availability`), `web/src/features/apk/ApkEnginesPanel.tsx`, `compose.yaml`

#### TS-36 Nuclei, ZAP, jadx or apktool is missing from the image

**Symptom:** the **Decompile** stage shows **not set up**, ZAP is not offered in plans, or Nuclei reports `"binary": false`; the image build printed `WARNING: Nuclei was not installed …`, `WARNING: jadx/apktool were not installed …` or `WARNING: ZAP was not installed …`.
**Cause:** the build host could not download the tool, or the download did not match its published checksum.
**Fix:** rebuild with the access listed in §3.2 and without the cached result: `docker compose build --no-cache api worker` (air-gapped path: `docker compose -f deploy/docker-compose.offline.yml build --no-cache api`, then repeat P-INS-03).
**Sources:** `api/Dockerfile`, `deploy/Dockerfile.api`

#### TS-37 Email notifications are not delivered

**Symptom:** the delivery log shows `SMTP is not configured (set RS_SMTP_HOST)`, `the channel has no recipients`, or an SMTP error as `<ErrorName>: <message>`; the channel shows **not configured**.
**Cause:** no relay configured; a wrong port, TLS mode, certificate or login; the relay unreachable from `api`.
**Fix:** check `RS_SMTP_*` (port `465` is implicit TLS; other ports use STARTTLS while `RS_SMTP_STARTTLS=true`, with the relay's certificate verified) and apply; use **Test** to retry. Each delivery is tried up to 5 times.
**Sources:** `api/app/notify.py` (`send_email`, `_send_email`), `web/src/features/system/NotificationsPage.tsx`

#### TS-38 A webhook delivery is blocked or rejected

**Symptom:** the delivery log shows `blocked: the URL must start with https://`, `blocked: plain http is not allowed (set RS_NOTIFY_ALLOW_HTTP=true to permit)`, `blocked: <host> resolves to a <category> address (<ip>), which is refused (set RS_NOTIFY_ALLOW_PRIVATE=true to permit internal destinations)`, `blocked: the URL must not contain a username or password`, `HTTP <status>: redirects are not followed`, or `the signing secret could not be decrypted`.
**Cause:** the outbound guard refused the URL, the receiver redirected, or the secret was stored under another `RS_SECRET_KEY`.
**Fix:** use a public `https://` URL without credentials; relax the guard only for an internal receiver (§5.5); for the secret, enter it again (TS-39).
**Sources:** `api/app/outbound.py` (`vet_url`), `api/app/notify.py` (`_send_webhook`, `channel_secret`)

#### TS-39 Stored secrets cannot be decrypted

**Symptom:** the check in P-OPS-04 step 8 prints `do not` counts above zero; webhook deliveries fail with `the signing secret could not be decrypted`; tracker sync fails with `the stored tracker token could not be decrypted; enter it again`; authenticated scans or **Test login** fail for want of a credential although the target shows one as set; online calls report the installation as already registered.
**Cause:** `RS_SECRET_KEY` differs from the key the secrets were stored with: it was rotated, the wrong env file was restored, or `api` and `worker` run with different keys.
**Fix:** if you have the original key, put it back on both services and apply. Otherwise enter the secrets again (P-KEY-01, steps 6 and 7).
**Sources:** `api/app/crypto.py`, `api/app/target_auth.py` (`_stored_secret`), `api/app/notify.py`, `api/app/trackers/service.py`, `api/app/offline/online.py` (`_stored_token`)

#### TS-40 The AI Console shows the AI as misconfigured

**Symptom:** the AI Console shows a configuration error: `the hosted (anthropic) model requires outbound internet and is not allowed on an air-gapped deployment — use a self-hosted model or the built-in proposer`, `self-hosted AI requires RS_AI_BASE_URL to be set`, or `unknown AI mode '<value>'`; or the model label ends in `a configured model needs the Professional edition`.
**Cause:** `RS_AI_MODE=anthropic` with `RS_AIR_GAPPED=true` (including Coolify as shipped, OI-03); `self_hosted` without a base URL; a misspelt mode; or a license without `ai.models`.
**Fix:** correct the AI settings on both `api` and `worker` (P-CFG-07), or use the built-in proposer.
**Sources:** `api/app/ai/providers/__init__.py` (`current_mode`, `_raw_mode`), `api/app/ai/service.py` (`status`)

#### TS-41 Requests are answered "The server is busy"

**Symptom:** `503` with `The server is busy. Try again in a moment.`
**Cause:** more requests than `RS_MAX_CONCURRENT_REQUESTS` waited longer than `RS_REQUEST_QUEUE_SECONDS`.
**Fix:** see §9.8 and P-CFG-09. The web app retries a failed read once by itself.
**Sources:** `api/app/admission.py` (`BUSY`)

#### TS-42 Uploads fail with 413 or time out

**Symptom:** an upload or import answers `413`, or stops after a few minutes.
**Cause:** a body or timeout limit smaller than RiftScope's at your outer proxy, or a file above the route's limit (§5.3), or an APK above `RS_APK_MAX_MB`.
**Fix:** give the outer proxy at least 20 MB (512 MB for whole-file API uploads) and 300 seconds; send large bundles through the web app, which sends pieces.
**Sources:** `deploy/nginx.conf`, `api/app/body_limit.py`, `api/app/staging.py`, `api/app/uploads.py`

#### TS-43 The audit chain is broken

**Symptom:** **Govern → Audit log** shows **Broken at #<id>**; `/api/audit/verify` answers `"ok": false` with `first_bad_id`.
**Cause:** an entry was changed or removed outside RiftScope (the database triggers were bypassed with superuser rights), or the database is not the one that was backed up.
**Fix:** treat it as a security incident. Do not change the database; take a backup of its current state (P-OPS-03) and keep the logs; compare with your archived copies (P-OPS-02); involve vendor support. RiftScope does not repair the chain.
**Sources:** `api/app/audit.py` (`verify_chain`), `api/alembic/versions/0002_phase1_engagement_authorization_core.py`, `web/src/features/audit/AuditPage.tsx`

## Appendix A. Configuration coverage check

### A.1 Method

The check proves that §5.2 documents every setting and nothing else. It parses `api/app/config.py` with Python's `ast` module (it does not import the application, so no dependencies are needed), takes every annotated field of the class `Settings` except `model_config`, and forms the variable name as `RS_` plus the field name in upper case. The `Settings` class sets `env_prefix="RS_"` and defines no aliases. It then reads every row of the tables in this manual whose header begins `| Variable | Default | Type / allowed values |` (§5.2.1 to §5.2.13) and compares the two sets. The compose-only table (§5.2.14) has a different header and is not counted.

### A.2 Script

Run it from the root of the RiftScope checkout:

```bash
python3 - <<'EOF'
import ast, re, sys

src = ast.parse(open("api/app/config.py").read())
cls = next(n for n in src.body if isinstance(n, ast.ClassDef) and n.name == "Settings")
code = {f"RS_{s.target.id.upper()}" for s in cls.body
        if isinstance(s, ast.AnnAssign) and s.target.id != "model_config"}

doc, rows, in_table = open("docs/admin-manual/ADMIN-MANUAL.en.md").read().splitlines(), [], False
for line in doc:
    if line.startswith("| Variable | Default | Type / allowed values |"):
        in_table = True
    elif in_table and line.startswith("| `RS_"):
        rows.append(re.match(r"\| `(RS_[A-Z0-9_]+)`", line).group(1))
    elif not line.startswith("|"):
        in_table = False

documented = set(rows)
print(f"settings in config.py: {len(code)}")
print(f"rows in the reference tables: {len(rows)} ({len(documented)} distinct)")
print("missing from the manual:", sorted(code - documented) or "none")
print("in the manual but not in config.py:", sorted(documented - code) or "none")
print("documented more than once:", sorted({r for r in rows if rows.count(r) > 1}) or "none")
sys.exit(0 if code == documented and len(rows) == len(documented) else 1)
EOF
```

### A.3 Result

Run on 2026-11-15 against commit `814d332` and this version of the manual; exit status `0`:

```text
settings in config.py: 77
rows in the reference tables: 77 (77 distinct)
missing from the manual: none
in the manual but not in config.py: none
documented more than once: none
```

Variables that are not settings (compose-only, image-only and build arguments) are listed separately in §5.2.14.

**Sources:** `api/app/config.py` (`Settings`, `model_config`)

## Appendix B. Command reference

Commands are for the root `compose.yaml`, run from the checkout root. On the air-gapped path, put `--env-file deploy/offline.env -f deploy/docker-compose.offline.yml` after `docker compose` (there is no `worker` or `mobsf` service).

| Purpose | Command | Notes |
|---|---|---|
| Validate the compose configuration | `docker compose config --quiet` | Prints nothing when valid |
| Build images | `docker compose build` | Air-gapped build host: `docker compose -f deploy/docker-compose.offline.yml build` |
| Rebuild without cache | `docker compose build --no-cache api worker` | Retries tool downloads (TS-36) |
| Start or apply changes | `docker compose up -d` | First installation: `docker compose up -d --build` |
| Start only the database | `docker compose up -d db` | Restore (P-OPS-04) |
| Stop services | `docker compose stop worker api web` | Running scans end as interrupted |
| Remove containers, keep data | `docker compose down` | |
| Remove containers and all data | `docker compose down -v` | Deletes every record and all content |
| Status | `docker compose ps` | |
| Logs | `docker compose logs -f --since 1h api` | Services: `api`, `worker`, `web`, `db`, `mobsf` |
| Show a setting in a container | `docker compose exec api printenv <VARIABLE>` | |
| Health | `curl -fsS <base-url>/api/health` | `{"status":"ok"}` |
| Schema revision | `docker compose exec api alembic current` | `0040 (head)` at the documented build |
| Apply migrations by hand | `docker compose exec api alembic upgrade head` | Normally automatic at every `api` start |
| Seed the first administrator | `docker compose exec api python -m app.seed` | Creates an Admin from `RS_ADMIN_*` only when none exists; otherwise logs `Admin already present; nothing to seed`. Normally automatic at every `api` start |
| Scan worker process | `python -m app.worker` | The `worker` service's command; run only as a service |
| API server process | `uvicorn app.main:app --host 0.0.0.0 --port 8000` | Part of the image's start command, after the migrations and the seed |
| Database shell | `docker compose exec db psql -U riftscope -d riftscope` | Root and air-gapped files; Coolify uses its generated user |
| Database dump | `docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > riftscope-db-<date>.dump` | P-OPS-03 |
| Database restore | `docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --exit-on-error' < riftscope-db-<date>.dump` | Into an empty database (P-OPS-04) |
| Content archive | `docker compose run --rm --no-deps -T api tar -C /data/offline -czf - . > riftscope-content-<date>.tgz` | P-OPS-03 |
| Save and load images | `docker save riftscope/api:offline riftscope/web:offline postgres:16 \| gzip > riftscope-images.tar.gz`; `docker load < riftscope-images.tar.gz` | Air-gapped transfer |
| Generate secrets | `openssl rand -hex 32` (keys); `openssl rand -hex 24` (database password) | |
| Sign in for API calls | `curl -fsS -c rs-cookies -H 'X-RiftScope-CSRF: 1' -H 'Content-Type: application/json' -d '{"email":"<admin-email>","password":"<admin-password>"}' <base-url>/api/auth/login` | Then `-b rs-cookies -H 'X-RiftScope-CSRF: 1'` on each call; delete `rs-cookies` afterwards |
| Call the API with a token | `curl -fsS -H "Authorization: Bearer <token>" <base-url>/api/auth/me` | No CSRF header needed |
| Verify a license file offline (vendor tool in the image) | `docker compose cp <license>.riftlicense api:/tmp/license.riftlicense`, `docker compose cp <vendor-public-key>.pem api:/tmp/vendor.pem`, then `docker compose exec --user root api python tools/riftlicense.py verify --pub /tmp/vendor.pem /tmp/license.riftlicense` | Optional pre-check. Prints `state=<state>` and the license message; it checks the signature and dates, not the binding to this installation. The other subcommands of `tools/riftlicense.py` (issue, convert to a key, bind) and `tools/riftbundle.py` (generate keys, pack and verify v1 bundles) are for vendor development only |

**Sources:** `compose.yaml`, `deploy/docker-compose.offline.yml`, `api/Dockerfile`, `deploy/Dockerfile.api`, `api/app/seed.py`, `api/app/worker.py`, `api/alembic.ini`, `api/tools/riftlicense.py`, `api/tools/riftbundle.py`, `deploy/README.md` (§7), `.github/workflows/ci.yml`

## Appendix C. Glossary

| Term | Meaning |
|---|---|
| Activation | Binding a license to one installation (`instance`), by an activation key (offline) or **Activate online** |
| Activation request | The `RSR1-…` text RiftScope shows for offline activation; not secret |
| Admission limit | How many requests one API process serves at once (`RS_MAX_CONCURRENT_REQUESTS`) |
| Air-gapped | An installation with `RS_AIR_GAPPED=true`; it never contacts the Update Server |
| API token | A personal `rs_…` bearer token that acts as its owner; never usable for approvals or grants |
| Audit chain | The hash chain over audit entries; **Chain intact** when every hash matches |
| Bundle | A signed archive of definitions: a package bundle (v2, built for one license) or a v1 bundle (one version) |
| Client viewer | The read-only role (`ClientViewer`) pinned to one organization |
| Community | The free edition in force whenever no valid license is |
| Content volume | The Docker volume at `/data/offline` (`RS_OFFLINE_DATA_DIR`) holding imported definitions, uploaded templates and pending APKs |
| Definition package | One vendor content set (`cve-db`, `nuclei-templates`, `web-rules`, `probe-lists`, `apk-rules`) with its own version and signature |
| Edition | Community, Standard, Professional or Enterprise; sets features and default limits |
| Embedded or external executor | Scans executed by the API process (`RS_SCAN_WORKER=embedded`) or by worker processes (`external`) |
| Entitlement | What the license in force allows; refusals carry the code `feature`, `limit` or `entitlement` |
| Frozen definitions | The state after the update subscription has ended: installed definitions stay in use, newer ones are refused |
| Grace period | Days after a license's expiry date (14 unless the license says otherwise) during which it still applies |
| Installation ID | `rsi_` and 32 hex digits, created once and kept in the database; a license can be bound to it |
| Kill switch | The control that halts all scanning at once; resuming needs a signed-in person |
| License key | The license as text (`RSK1-…`), the same signed document as the `.riftlicense` file |
| Person only | A route that refuses requests made with an API token |
| Rules of Engagement (RoE) | The signed document that authorizes testing of a project's targets |
| Scan executor | The process that runs approved scans: the `worker`, or `api` in embedded mode |
| Scope proxy | The per-scan egress proxy that lets scan traffic reach only the authorized target |
| Seat (tester seat) | Taken by each active Admin, Lead or Tester; the license limits how many exist |
| Session version | A per-user counter carried in each session token; raising it ends all older sessions |
| Update Server | The vendor's server that issues licenses and distributes definitions |
| Vendor public key | The Ed25519 key that licenses and bundles must verify against |
| Withdrawn release | A definition release the vendor revoked; it is replaced and never installs again |

## Appendix D. Open items

| ID | Type | Description | Sources | Suggested action |
|---|---|---|---|---|
| OI-01 | Discrepancy | `compose.yaml` passes `RS_ENV: ${RS_ENV:-development}` and `.env.example` sets `RS_ENV=development`, so an installation that follows the README's *Quick start* runs without the production guards (weak keys and the development vendor key are accepted). | `compose.yaml`, `.env.example`, `README.md`, `api/app/config.py` | Default to `production` in the compose file, or tell readers to set it |
| OI-02 | Discrepancy | `deploy/README.md` (§3, §4) says to fill in `deploy/offline.env` and run `docker compose -f deploy/docker-compose.offline.yml up -d`. `POSTGRES_PASSWORD`, `RS_PUBLIC_URL`, `RS_COOKIE_SECURE` and `RS_HTTP_PORT` are read by interpolation, and the file's `environment:` entries override its `env_file:`, so without `--env-file deploy/offline.env` the database gets the password `riftscope` and the public URL stays `http://localhost:8080`. This manual always passes `--env-file`; not yet verified on a live system. | `deploy/README.md`, `deploy/docker-compose.offline.yml`, `deploy/offline.env.example` | Confirm in AC-AM-05; add `--env-file` to the README, or read these values from `env_file` |
| OI-03 | Discrepancy | `deploy/Dockerfile.api` sets `RS_AIR_GAPPED=true` and `deploy/docker-compose.coolify.yml` does not override it. On Coolify, **Activate online**, **Check for updates**, automatic updates and `RS_AI_MODE=anthropic` are therefore unavailable, although the README's Coolify section and the compose comments offer them. | `deploy/Dockerfile.api`, `deploy/docker-compose.coolify.yml`, `deploy/README.md`, `api/app/offline/online.py`, `api/app/ai/providers/__init__.py` | Set `RS_AIR_GAPPED: "false"` in the Coolify file, or document the limit |
| OI-04 | Gap | The Coolify file passes 17 `RS_` variables: none for OIDC or SMTP, and not `RS_AI_BASE_URL`, `RS_AI_API_KEY`, `RS_AI_MODEL` or `RS_AI_MINUTES_SAVED`, which the README's Coolify section mentions. Unverified: whether Coolify injects other variables defined in its UI into the containers. | `deploy/docker-compose.coolify.yml`, `deploy/README.md` | Add the variables to the Coolify file; confirm Coolify's behaviour |
| OI-05 | Discrepancy | `deploy/README.md` (§5, §6) shows `curl -u "$ADMIN" …`. The API accepts no HTTP Basic authentication: only a session cookie (with the CSRF header) or a Bearer API token. | `deploy/README.md`, `api/app/deps.py`, `api/app/main.py` | Correct the README examples |
| OI-06 | Discrepancy | `.env.example` lists `RS_APK_ANALYSIS_SECONDS` and a commented `RS_APK_DECOMPILE_DISK_MB`, but `compose.yaml` passes neither to `api` or `worker`; setting them in `.env` has no effect. | `.env.example`, `compose.yaml` | Pass them in `compose.yaml`, or remove them from `.env.example` |
| OI-07 | Gap | In `compose.yaml`, `db`, `api` and `web` have no restart policy (only `worker` and `mobsf` do), so they do not come back after a Docker or host restart. | `compose.yaml` | Add `restart: unless-stopped`; meanwhile use P-CFG-02 |
| OI-08 | Gap | There is no administrator password reset and no manual unlock, in the UI, the API or a command. A user who forgets the password and has no SSO cannot be helped through the product; a lock ends only after `RS_LOCKOUT_MINUTES`; a lost first-admin password has no recovery path. | `api/app/routers/users.py`, `api/app/schemas.py` (`UserUpdateIn`), `api/app/routers/auth.py`, `api/app/seed.py` | Product owner decision; define a supported recovery procedure |
| OI-09 | Gap | The bundled nginx overwrites `X-Real-IP` with its peer's address. Behind an outer TLS proxy, including Coolify's, the audit log records the proxy's address instead of the user's. | `deploy/nginx.conf`, `web/nginx.conf`, `api/app/deps.py` (`client_ip`) | Support a trusted outer proxy (nginx `real_ip`) |
| OI-10 | Gap | Rotating `RS_SECRET_KEY` makes stored secrets unreadable: there is no re-encryption or dual-key support, and the Update Server instance token is lost. | `api/app/crypto.py`, `api/app/offline/online.py` | Add key rotation with re-encryption |
| OI-11 | Discrepancy | `deploy/README.md` gives the default of `RS_SCAN_WORKER_ID` as `worker`; the code default is empty (a worker then uses `worker`; the embedded API always uses `api` and ignores the setting). | `deploy/README.md`, `api/app/config.py`, `api/app/scanning/dispatch.py` (`owner_id`) | Correct the README table |
| OI-12 | Gap | Sizing rests on one load test of commit `1dfa8b2`, run natively without Docker. The sources give no figure for image sizes, disk for images, content-volume or database growth, or MobSF, and describe only `linux_amd64` tool downloads. | `docs/load-test-2026-11-13.md`, `api/Dockerfile`, `deploy/Dockerfile.api` | Measure on the documented build during AC-AM-04 |
| OI-13 | Gap | `deploy/docker-compose.offline.yml` has no MobSF service and no worker. `deploy/README.md` says to load the MobSF image for air-gapped use but gives no service definition. | `deploy/docker-compose.offline.yml`, `deploy/README.md`, `deploy/offline.env.example` | Ship an optional service block |
| OI-14 | Gap | The README recommends several API processes, all but one with `RS_BACKGROUND_JOBS=false`; the shipped compose files define one `api` service, and nginx proxies to `api:8000` only. | `deploy/README.md` (*Capacity of the API process*), `compose.yaml`, `deploy/nginx.conf` | Provide a tested multi-process layout |
| OI-15 | Gap | The web app shows no "frozen" state for definitions; administrators infer it from **Updates until** and from refusal messages. | `web/src/features/system/OfflinePage.tsx`, `api/app/offline/service.py` | Consider a visible state |
| OI-16 | Question | Every compose file connects the application as the PostgreSQL superuser (`POSTGRES_USER`), so anyone with those credentials can drop the audit-log triggers, and the hash chain has no secret key. The 2026-11-12 review lists this as open. | `docs/review-2026-11-12.md`, `api/app/audit.py`, `compose.yaml` | Use a non-superuser application role; consider a keyed chain |
| OI-17 | Unverified | Whether Coolify's generated `SERVICE_PASSWORD_ADMIN` has at least 12 characters. If not, the seed ignores it and prints a generated password instead. | `deploy/docker-compose.coolify.yml`, `api/app/seed.py` | Check on a Coolify deployment |
| OI-18 | Discrepancy | `deploy/README.md` §2 saves `postgres:16` without pulling it (the build does not), and the header of `deploy/docker-compose.offline.yml` suggests `up -d --build`, which cannot work on an air-gapped host. | `deploy/README.md`, `deploy/docker-compose.offline.yml` | Add `docker pull postgres:16`; remove `--build` from the header |
| OI-19 | Discrepancy | `.env.example` says `RS_TRUST_DEV_VENDOR_KEY` is refused outside `RS_ENV=development`; the code treats `development`, `dev`, `local`, `test`, `testing` and `ci` as development. | `.env.example`, `api/app/config.py` (`_DEVELOPMENT_ENVS`) | Align the comment |
| OI-20 | Gap | `RS_OIDC_DEFAULT_ROLE` is not validated at start; an invalid value makes the first auto-provisioned SSO sign-in fail with a server error. | `api/app/config.py`, `api/app/routers/oidc.py` | Validate the value in `Settings` |
| OI-21 | Question | `compose.yaml` uses the unpinned image `opensecurity/mobile-security-framework-mobsf:latest`, so installations differ by the day they pulled it. | `compose.yaml`, `deploy/docker-compose.coolify.yml` | Pin a version or digest |
| OI-22 | Gap | **Govern → Organizations** can only add organizations; renaming needs the API (`PATCH /api/organizations/{org_id}`), and organizations cannot be deleted. | `web/src/features/organizations/OrganizationsPage.tsx`, `api/app/routers/organizations.py` | Product owner decision |
| OI-23 | Unverified | The procedures rely on standard Docker Compose behaviour that this desk review could not exercise (Docker was not run): `COMPOSE_FILE` read from `.env` (P-CFG-02), interpolation from `--env-file` with `environment:` overriding `env_file:` (P-INS-04), `docker compose run --no-deps` for the content volume (P-OPS-03, P-OPS-04) and `down --rmi` (P-OPS-08). | `compose.yaml`, `deploy/docker-compose.offline.yml` | Confirm during AC-AM-04 to AC-AM-06 |
| OI-24 | Gap | `deploy/Dockerfile.api` is built from the repository root with `COPY api/ ./`, and no `.dockerignore` applies to that build: there is none at the root and no `deploy/Dockerfile.api.dockerignore`, and `api/.dockerignore` serves only the root `compose.yaml` build. An `api/.env`, `api/.venv` or `api/tests` in the build checkout is copied into the air-gapped and Coolify images, and `Settings` reads `/app/.env` (`env_file=".env"`), so a developer's `api/.env` would configure a production container wherever the environment does not set a value. | `deploy/Dockerfile.api`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `api/.dockerignore`, `api/app/config.py` (`model_config`) | Add `deploy/Dockerfile.api.dockerignore` or a root `.dockerignore` that excludes `.env`, `.venv` and `tests`; meanwhile HC-20 |
| OI-25 | Unverified | How an identity provider that `api` cannot reach shows up. `oidc_callback` turns only Authlib's `OAuthError` into `?error=sso_failed`; a network error while `/api/auth/oidc/login` or `/api/auth/oidc/callback` contacts the provider is not caught there and probably ends in an Internal Server Error. Not exercised: no identity provider was available to this review. | `api/app/routers/oidc.py` (`oidc_login`, `oidc_callback`) | Confirm with an unreachable issuer; add a TS entry, or map network errors to `sso_failed` |
| OI-26 | Gap | `.env.example` sets `RS_MOBSF_API_KEY` to the published placeholder `change-me-openssl-rand-hex-32`. `compose.yaml` only requires the variable to be non-empty (`:?`), and nothing refuses the published placeholder, unlike `RS_SECRET_KEY` (TS-02), so an installation that keeps it runs MobSF with a publicly known key. | `.env.example`, `compose.yaml`, `api/app/config.py` (`secret_key_problem`), `api/app/apk/mobsf.py` | Leave the example value blank so that Compose stops on it, or refuse `change-me` values at start; meanwhile HC-07 |
| OI-27 | Discrepancy | `deploy/README.md` (*Network posture*, *Running scans in a separate worker*) says the scan engine is the only outbound traffic RiftScope originates and that, with a worker, the egress rules apply to the worker's container. In code, the `api` process itself sends a finding's retest (run in a thread of `api`), **Test login**, and the DNS TXT lookup and `/.well-known/riftscope-challenge.txt` request of ownership verification, in every layout. HC-04 checks only the `worker`. | `deploy/README.md`, `api/app/routers/findings.py`, `api/app/scanning/retest.py`, `api/app/routers/targets.py`, `api/app/verification.py` | Correct the README; extend HC-04 to the `api` container (§2.3 and §3.2 now list these flows) |
| OI-28 | Unverified | P-INS-03 step 3, like `deploy/README.md` §2, builds with `-f deploy/docker-compose.offline.yml` before `deploy/offline.env` exists, but the file's `api` service names `env_file: offline.env`. Whether `docker compose build` refuses to run while that file is missing depends on how the Compose version resolves `env_file`; not exercised (Docker was not run). P-INS-03 says what to do if it does. | `deploy/docker-compose.offline.yml`, `deploy/README.md` | Confirm in AC-AM-05; mark the env file `required: false`, or create it before the build |
| OI-29 | Unverified | `deploy/docker-compose.coolify.yml` sets no `restart:` policy for any service, and the sources do not say how Coolify restarts services after a crash or a host restart. | `deploy/docker-compose.coolify.yml` | Check on a Coolify deployment; add `restart: unless-stopped` to the file |
| OI-30 | Discrepancy | P-CFG-02 creates `compose.site.yaml` in the root of the checkout, and `.gitignore` does not exclude it, so on a host configured as this manual says, the HC-20 check "`git status --short` is empty before building" lists that file. | `.gitignore`, `compose.yaml` | Reword HC-20 to allow `compose.site.yaml`, or add the file to `.gitignore` |

## Appendix E. Verification record

### E.1 Desk verification performed

| Date | Method | Scope | Result |
|---|---|---|---|
| 2026-11-15 | Desk check of every statement against source at commit `814d332` | Whole document | Done, exceptions listed in Appendix D |
| 2026-11-15 | Settings extracted from `api/app/config.py` with Python `ast`; coverage script (Appendix A) | §5.2 | 77 of 77; exit status 0 |
| 2026-11-15 | Permission matrix generated from `api/app/rbac.py` with Python `ast`, then compared by script (E.2) | §6.1 | Matches |
| 2026-11-15 | Search of `api/app` for `raise RuntimeError` and `raise SystemExit`, and of the compose files for required (`:?`) variables; each start-up refusal mapped to a TS entry | §11 | All mapped (AC-AM-03) |
| 2026-11-15 | UI labels copied from `web/src/features/` (`users`, `organizations`, `system`, `licensing`, `audit`, `account`, `auth`, `apk`, `scans`), `web/src/lib/nav.ts`, `web/src/lib/labels.ts` and `web/src/components/layout/AppShell.tsx` | Every bold label | Done |
| 2026-11-15 | The Python check embedded in P-OPS-04 compiled with `python3 -m py_compile`; model and column names checked in `api/app/models.py`; not executed (no running installation) | P-OPS-04 | Compiles |
| 2026-11-15 | Service, volume, network and file names in commands checked against `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.coolify.yml` and `deploy/docker-compose.offline.yml`; Docker was not run | All commands | Done; live confirmation pending (AC-AM-04 to AC-AM-07) |
| 2026-11-15 | Delta review for commits `4a246de` (disabling an account revokes its API tokens) and `8dd5ece` (enabling an account revokes any token it kept from before): `git diff 814d332 8dd5ece -- api web deploy` read (it changes `api/app/api_tokens.py`, `api/app/routers/users.py`, `api/tests/test_api_tokens.py` and `web/src/features/users/UsersPage.tsx`, and no other file under `api`, `web` or `deploy`); every passage on disabling, re-enabling and API tokens checked against `update_user`, `revoke_all`, `authenticate`, the disable dialog and its notices, and the tests `test_disabling_a_user_revokes_their_tokens_and_enabling_them_does_not_bring_them_back` and `test_enabling_an_account_disabled_before_tokens_were_revoked_revokes_them_then`; `python3 tools/docs/check_docs.py --doc AM` run | Front matter, §1.4, P-INS-01, §6.2, P-USR-03, §6.4, P-USR-09, TS-20 | Done; documented build moved to `8dd5ece`; every check passes, the only warnings being the three Coolify labels; no open item added |

### E.2 Acceptance criteria for this document

| ID | Criterion | Method | Status | Evidence |
|---|---|---|---|---|
| AC-AM-01 | All 77 settings are documented in §5.2 | Scripted (Appendix A) | Passed | 77 of 77; none missing, none extra, none duplicated (Appendix A.3). Re-run by the independent review on 2026-11-15 with the same result |
| AC-AM-02 | The permission matrix in §6.1 matches `api/app/rbac.py` exactly | Scripted (below) | Passed | 19 permissions × 5 roles; Admin 19, Lead 15, Tester 8, Developer 6, ClientViewer 3; every cell matches. Re-run by the independent review on 2026-11-15 with the same result |
| AC-AM-03 | Every start-up refusal in code has a TS entry | Desk check, then scripted in the independent review | Passed | `create_app`: TS-02 to TS-08. Worker `main`: TS-02 to TS-04, TS-09, TS-10. `ExecutorLoop.start` (embedded): TS-09. Settings validation: TS-11. Compose required variables: TS-01. Migrations at start: TS-12. Seed fallback (a warning, not a refusal): TS-13. Independent review: a script that parses these functions and the compose files with `ast` and `re` found every refusal message quoted in §11, after TS-01 gained the Coolify file's optional `mobsf` variable |
| AC-AM-04 | A clean-room connected installation by someone who did not write the manual | Live test on a fresh host, following P-INS-01, P-INS-05 and P-INS-06 word for word, and recording every deviation and the measured disk and memory use (OI-12) | Pending | — |
| AC-AM-05 | A clean-room air-gapped installation | Live test: P-INS-03 on a connected host, P-INS-04 on a host with no route out, then P-LIC-01 and P-DEF-03; confirm or close OI-02 | Pending | — |
| AC-AM-06 | A backup → wipe → restore drill in which credentials still decrypt | P-OPS-03, then `docker compose down -v`, then P-OPS-04: step 8 prints `0 do not` on every line, the audit log shows **Chain intact** with at least the recorded number of entries, an existing account signs in | Pending | — |
| AC-AM-07 | An upgrade from the previous release following §9.6 | P-OPS-05 from the previous release to the documented build: `alembic current` ends in `(head)` and P-INS-06 passes | Pending | — |
| AC-AM-08 | No secrets in the document | Scripted grep (below) | Passed | No key material, tokens, license keys, long hex strings or secret assignments. The only matches before the final filter are the hardening checks that search for the published placeholders `change-me…` and the published default `riftscope`. Re-run by the independent review on 2026-11-15 on the reassembled English text and on the Indonesian text of §7–§11 and Appendices A–E: no output |

Script for AC-AM-02, run from the checkout root (exit status `0` and `RESULT: matrix matches rbac.py` on 2026-11-15):

```bash
python3 - <<'EOF'
import ast, sys

tree = ast.parse(open("api/app/rbac.py").read())
enums = {n.name: {s.targets[0].id: s.value.value for s in n.body if isinstance(s, ast.Assign)}
         for n in tree.body if isinstance(n, ast.ClassDef)}
perms, roles = enums["Permission"], enums["Role"]
table = next(n for n in tree.body if isinstance(n, ast.AnnAssign) and n.target.id == "ROLE_PERMISSIONS")
code = {}
for k, v in zip(table.value.keys, table.value.values):
    held = set(perms) if isinstance(v, ast.Name) else {e.attr for e in v.args[0].elts}
    code[roles[k.attr]] = {perms[p] for p in held}

lines = open("docs/admin-manual/ADMIN-MANUAL.en.md").read().splitlines()
head = next(i for i, l in enumerate(lines) if l.startswith("| Permission | Admin |"))
cols = [c.strip() for c in lines[head].strip("|").split("|")][1:6]
doc = {r: set() for r in cols}
rows = 0
for line in lines[head + 2:]:
    if not line.startswith("| `"):
        break
    cells = [c.strip() for c in line.strip("|").split("|")]
    rows += 1
    for role, mark in zip(cols, cells[1:6]):
        if mark == "✓":
            doc[role].add(cells[0].strip("`"))
        elif mark != "—":
            sys.exit(f"unexpected mark {mark!r} in row {cells[0]}")
print(f"permissions in rbac.py: {len(perms)}; rows in the manual: {rows}; roles: {', '.join(cols)}")
ok = rows == len(perms) and set(cols) == set(code)
for role in cols:
    same = doc[role] == code[role]
    ok &= same
    print(f"{role}: {len(code[role])} in code, {len(doc[role])} in manual, {'match' if same else 'DIFFERENT'}")
print("RESULT:", "matrix matches rbac.py" if ok else "MISMATCH")
sys.exit(0 if ok else 1)
EOF
```

Command for AC-AM-08, run from the checkout root; it prints nothing (exit status `1`) on 2026-11-15:

```bash
grep -nE -e '-----BEGIN [A-Z ]*(PRIVATE KEY|PUBLIC KEY)-----' -e 'MCowBQYDK2VwAyE[A]' \
  -e 'rs_[A-Za-z0-9_-]{30,}' -e 'RSK1-[0-9A-Z]{5}-' -e 'RSR1-[0-9A-Z]{5}' -e '\b[0-9a-f]{40,}\b' \
  -e '(PASSWORD|SECRET|SECRET_KEY|API_KEY)=[^<"` ]+' docs/admin-manual/ADMIN-MANUAL.en.md \
  | grep -v -e "=change-me'" -e "=riftscope\$'"
```

### E.3 Independent review

| Date | Reviewer | Scope | Result |
|---|---|---|---|
| 2026-11-15 | Independent AI-assisted review (Claude Code) | Part A (front matter, §1–§6): about 680 claims, including 224 reference-table rows (all 77 settings and the 19 × 5 permission matrix), 90 procedure steps, 71 commands, 98 bold labels and about 200 narrative claims; all 229 cited paths resolved | 27 corrected; 4 open items added (OI-27 to OI-30) |
| 2026-11-15 | Independent AI-assisted review (Claude Code) | Part B only (§7–§11, Appendices A–E), against the code at commit `814d332`: 16 reference tables (158 rows), 92 bold UI labels, 148 quoted messages, 102 commands, 70 narrative claims and 16 of the 23 inherited open items; Appendix A, the AC-AM-02 and AC-AM-08 checks and a new start-up refusal check (AC-AM-03) run; 20 bold phrases that are not UI labels un-bolded | `586` claims checked, `31` corrected, `3` open items added |
