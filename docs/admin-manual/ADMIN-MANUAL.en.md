# RiftScope Administrator Manual (RS-AM)

| Field | Value |
|---|---|
| Document ID | RS-AM |
| Title | RiftScope Administrator Manual |
| Product | RiftScope |
| Documented build | `AppTerrace/RiftScope` commit `814d332` (2026-11-14) |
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
| 0.9 | 2026-11-15 | Drafted with AI assistance (Claude Code), pending human review | First complete draft, verified against commit `814d332` |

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

This manual tells you how to install, configure, secure, operate, upgrade and recover RiftScope, the on-premises and air-gapped web platform for **authorized** penetration testing. Every procedure is written for the documented build (§1.4) and was checked against its source code.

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
| Repository and commit | `AppTerrace/RiftScope`, commit `814d332` (2026-11-14) |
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
| `api` | `api/Dockerfile` (root) or `deploy/Dockerfile.api` | The FastAPI application under `/api`. At every start it applies database migrations (`alembic upgrade head`), seeds the first administrator if none exists (`python -m app.seed`), then serves on port 8000. It runs the notification sender and the periodic sweep. In **embedded** mode it also executes scans and APK deep analysis. | yes (scans run in `worker`) | yes (embedded) | yes (embedded) |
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
    api -.->|"optional, HTTPS, when an administrator asks"| us["Vendor Update Server"]
```

The diagram shows the root `compose.yaml` layout: browsers reach `web` through your TLS proxy, `web` forwards API calls to `api`, `api` and `worker` share the database and the content volume, and only `worker` sends scan traffic (in the Coolify and air-gapped layouts there is no `worker`, and `api` does its work).

**Sources:** `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `api/Dockerfile`, `deploy/Dockerfile.api`, `deploy/nginx.conf`, `api/app/main.py`, `api/app/worker.py`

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
| 8000/tcp (container) | `api` | Not published | Reached only by `web` (and by `worker` through the database, not directly) |
| 5432/tcp (container) | `db` | Root: `127.0.0.1:5432` on the host, from `docker-compose.override.yml`. Others: not published. Air-gapped: `db` is only on the `internal: true` network `data`. | Database |
| 8000/tcp (container) | `mobsf` | Not published; only on the `internal: true` network `mobsf` (root) | MobSF REST API for `api` and `worker` |

Outbound, at run time:

| From | To | When |
|---|---|---|
| `worker` (root) or `api` (Coolify, air-gapped) | Authorized targets, through RiftScope's per-scan scope proxy | Only for approved scans, retests and **Test login** |
| `api` | `RS_UPDATE_SERVER_URL` over HTTPS | **Activate online** and **Check for updates**, when an administrator presses them; never when `RS_AIR_GAPPED=true` |
| The scan executor (`worker` or embedded `api`) | `RS_UPDATE_SERVER_URL` over HTTPS | Automatic definition checks, only after an administrator switched them on |
| `api` | Your OIDC identity provider over HTTPS | Single sign-on (discovery, token exchange) |
| `api` | SMTP relay (`RS_SMTP_HOST:RS_SMTP_PORT`) | Email notifications |
| `api` | Webhook URLs, Jira or GitHub | Notifications and issue-tracker sync; https and public addresses only unless relaxed (§5.5) |
| `api`, and `worker` for the APK review | A self-hosted model (`RS_AI_BASE_URL`) or the hosted Anthropic API | Only when `RS_AI_MODE` is `self_hosted` or `anthropic` |
| `mobsf` | Nothing (internal network) | MobSF would otherwise look up domains an app names |

At build time the Dockerfiles download base images, Debian packages, Python packages (PyPI), npm packages, Node from `deb.nodesource.com`, Nuclei, jadx and ZAP from GitHub releases, and apktool from Bitbucket (§3.2).

**Sources:** `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `deploy/README.md` (*Network posture*), `api/app/offline/online.py`, `api/app/offline/agent.py`, `api/app/notify.py`, `api/app/outbound.py`, `api/app/routers/oidc.py`, `api/Dockerfile`, `deploy/Dockerfile.api`

### 2.4 Development and production modes

`RS_ENV` selects the mode. The values `development`, `dev`, `local`, `test`, `testing` and `ci` (any letter case) mean **development**. Every other value, including a typo such as `prod` or `staging`, means **production**.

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

| Service | Up to ~20 concurrent users (as measured before the fixes) | ~60 concurrent users | Basis in the report |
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
| Scanning (required for any scan) | `worker` (root) or `api` (Coolify, air-gapped) | Only the authorized targets of your projects (HC-05) |
| Online activation and definition checks (optional) | `api`; plus the scan executor for automatic checks | The host in `RS_UPDATE_SERVER_URL`, port 443 |
| Single sign-on (optional) | `api` | Your identity provider |
| Email (optional) | `api` | Your SMTP relay |
| Webhooks and issue trackers (optional) | `api` | The webhook, Jira or GitHub hosts |
| Model-backed AI (optional) | `api`, and `worker` for the APK review | `RS_AI_BASE_URL`, or the hosted Anthropic API |

**Sources:** `api/Dockerfile`, `deploy/Dockerfile.api`, `web/Dockerfile`, `deploy/Dockerfile.web`, `api/uv.lock`, `deploy/README.md` (*Network posture*)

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
| Restart policy | `worker` and `mobsf` only (OI-07; fix with P-CFG-02) | Managed by Coolify | All services `unless-stopped` |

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
- The RiftScope source at the release commit (for this manual, `814d332`), and outbound access for the build (§3.2).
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
- `docker compose logs worker | grep "scan worker 'worker' started"` prints one line.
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
- Know the limits of the shipped file: the `api` image sets `RS_AIR_GAPPED=true` and the Coolify file does not override it, so **Activate online**, **Check for updates** and the hosted AI mode are not available (OI-03); and only the variables named in the file reach the `api` container, so there are no single sign-on or SMTP settings (OI-04).

**Steps:**

1. In Coolify, add a **Docker Compose** resource for the repository with **Base directory** `/` and **Compose file** `deploy/docker-compose.coolify.yml`.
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

The air-gapped path builds the images on a connected host, carries them across the gap, and runs them on a host with no internet route. The running system contacts nobody: `deploy/docker-compose.offline.yml` sets `RS_AIR_GAPPED: "true"`, licenses are installed from files or keys, and definitions arrive as bundle files.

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
4. Make sure the database image is present locally: `docker pull postgres:16`.
5. Save the three images:

   ```bash
   docker save riftscope/api:offline riftscope/web:offline postgres:16 \
     | gzip > riftscope-images.tar.gz
   sha256sum riftscope-images.tar.gz > riftscope-images.tar.gz.sha256
   ```

6. Copy to the media: `riftscope-images.tar.gz`, `riftscope-images.tar.gz.sha256`, the whole `deploy/` directory, the license file or key, and the first bundle.

**Verify:** `docker image ls riftscope/api:offline` and `docker image ls riftscope/web:offline` each list one image, and the media hold the files from step 6.
**If it fails:** if step 5 reports that an image does not exist, repeat step 3 or 4. For missing tools, see TS-36.
**Undo / rollback:** delete the archive and run `docker image rm riftscope/api:offline riftscope/web:offline`.
**Sources:** `deploy/README.md` (§1, §2, *Which key is trusted*), `deploy/docker-compose.offline.yml`, `deploy/Dockerfile.api`, `deploy/Dockerfile.web`, `api/vendor-keys/README.md`

#### P-INS-04 Install on the air-gapped host

**Who:** host administrator on the air-gapped host.
**When:** first installation without internet access.
**Before you start:**
- Docker Engine and Compose v2 installed on the host from your internal sources.
- The media from P-INS-03, the secrets from §3.4 (generate them with `openssl rand` on any trusted machine if the host lacks it), and the URL users will open.

**Steps:**

1. Copy the `deploy/` directory to the host, for example to `<install-dir>/deploy`, then `cd <install-dir>`.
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

- **Precedence:** process environment, then a `.env` file in the process's working directory (`/app/.env` in the containers; the images do not ship one), then the default in code.
- **Parsing:** names are not case-sensitive. Booleans accept `true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off`. Lists and maps are JSON: `RS_CORS_ORIGINS='["https://riftscope.example.org"]'`, `RS_AI_MINUTES_SAVED='{"triage": 6}'`. A blank `RS_COOKIE_SECURE` means "not set". A value outside the allowed range stops the process at start (TS-11).
- **Applying a change:** settings are cached per process, so a change takes effect only when the container is recreated or restarted (P-CFG-01).
- **Start-up guards:** the API refuses to start on unsafe combinations (TS-02 to TS-08), and so does the worker (TS-02 to TS-04, TS-09, TS-10).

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
2. Add this line to `.env`, so that every `docker compose` command uses the two files: `COMPOSE_FILE=compose.yaml:compose.site.yaml`. This stops `docker-compose.override.yml` from loading; that file only published `web` on port 8080 of all interfaces and `db` on `127.0.0.1:5432`, so keep a `ports` entry for `web` in your file.
3. Check the result: `docker compose config --quiet` prints nothing when the files are valid.
4. Apply: `docker compose up -d`.

**Verify:** `docker compose ps` shows the port binding you chose for `web`; `docker compose exec api printenv RS_SESSION_TTL_MINUTES` prints `240`.
**If it fails:** `docker compose config` prints the error with the file and line.
**Undo / rollback:** delete the `COMPOSE_FILE` line (and the file), then `docker compose up -d`.
**Sources:** `compose.yaml`, `docker-compose.override.yml`, `.gitignore`

### 5.2 Configuration reference

Defaults are exactly as in `api/app/config.py`. Where a compose file or image sets a different value, the **Default** column says so. "Set by compose" means every shipped compose file provides the value. Ranges are enforced at start (TS-11).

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
| `RS_PUBLIC_URL` | `http://localhost:5173` (all compose files: `http://localhost:8080` unless set; Coolify: `SERVICE_URL_WEB`) | URL without trailing path | Yes: the https URL users open | Base of the OIDC redirect URI, of links in notifications and issue trackers, and of the `Secure` cookie default; compose files also build `RS_CORS_ORIGINS` from it | Must be `https://` in production. |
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
| `RS_OIDC_DEFAULT_ROLE` | `Developer` | `Admin`, `Lead`, `Tester`, `Developer`; `ClientViewer` makes provisioning refuse | No | Role given to auto-provisioned users. Not checked at start: an invalid value fails the first provisioning sign-in (TS-18) | Never `Admin`. |

#### 5.2.6 Licensing, definitions and offline operation

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_VENDOR_PUBLIC_KEY` | Empty | One or more (up to 8) Ed25519 public-key PEM blocks, with their line breaks | Yes, unless the image has a key under `api/vendor-keys/` | The trusted vendor keys for licenses and bundles, used only when no key is built in. With none, nothing verifies and RiftScope runs as Community | A value without a valid PEM block stops the API (TS-05); the development key stops it in production (TS-06). Obtain the key over a trusted channel. |
| `RS_TRUST_DEV_VENDOR_KEY` | `false` | Boolean | Must stay `false` | Trusts the development key from `deploy/dev-keys`, only in development mode and never beside built-in keys | Its private half is in the repository: anyone can sign a license with it. Production refuses to start with it `true`. |
| `RS_UPDATE_SERVER_URL` | Not set | `https://` URL; `http://` accepted only in development | No | The vendor's Update Server, for **Activate online**, **Check for updates** and automatic updates. Ignored when `RS_AIR_GAPPED` is `true` | Another scheme stops the API (TS-07). Requests carry license and installation data, never targets, scans, findings or users. |
| `RS_OFFLINE_DATA_DIR` | `offline-data` (relative to the working directory `/app`; set by compose to `/data/offline`) | Path | Set by compose | Where verified bundle content, definition packages, uploaded Nuclei templates and pending APKs are written; `api` and `worker` must share it | Back it up (P-OPS-03). |
| `RS_AIR_GAPPED` | `false` (`deploy/Dockerfile.api` image: `true`, inherited by Coolify; air-gapped file: `true`) | Boolean | No | Shown in the UI; no call to the Update Server whatever `RS_UPDATE_SERVER_URL` says; update mode forced to **Off**; hosted AI refused | — |

#### 5.2.7 Scan engines

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_NUCLEI_TEMPLATES_DIR` | Empty | Path inside the container | No | A mounted Nuclei templates directory, used instead of the vendor's `nuclei-templates` package. No compose file mounts one: you add the volume | Mount it read-only. |
| `RS_ZAP_PATH` | `zap.sh` | Command name on `PATH`, or full path | No | ZAP launcher, started once per scan that includes ZAP | — |
| `RS_ZAP_MEMORY_MB` | `1024` | Integer, 256–16384 | No | JVM heap for each running ZAP | Allow this much memory per concurrent ZAP scan. |

#### 5.2.8 Scan execution

| Variable | Default | Type / allowed values | Required in production | Effect | Security note |
|---|---|---|---|---|---|
| `RS_SCAN_WORKER` | `embedded` (root `compose.yaml`: `external`) | `embedded` or `external` | No | `embedded`: the API process executes approved scans and APK deep analysis. `external`: the API only queues them and `python -m app.worker` processes execute them | With `external` and no worker running, scans stay queued (TS-33). |
| `RS_SCAN_WORKER_ID` | Empty: a worker then uses `worker`; the embedded API always uses `api` and ignores this setting (root `worker`: `${RS_SCAN_WORKER_ID:-worker}`) | String, at most 64 characters | No | Name a worker claims scans under; give each worker its own | A second live worker with the same ID refuses to start (TS-10). |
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
| `RS_MOBSF_URL` | Empty: the MobSF stage is off (root `compose.yaml`: `http://mobsf:8000`) | `http://` or `https://` URL | No | MobSF REST API address | MobSF is not behind the scope proxy: keep it on an internal network (HC-06). |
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

These are not RiftScope settings: `api/app/config.py` does not read them. They are **compose-only** (read by Docker Compose or Coolify for interpolation, or by another container) or **image-only** (set in a Dockerfile).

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
| `UV_OFFLINE`, `PYTHONUNBUFFERED` | Image-only | `deploy/Dockerfile.api` | `1`, `1` | No package download when the container starts; unbuffered log output |
| `NUCLEI_VERSION`, `NUCLEI_SHA256`, `JADX_VERSION`, `APKTOOL_VERSION`, `ZAP_VERSION`, `ZAP_SHA256` | Build arguments | Both API Dockerfiles | `3.11.1`, the published checksum, `1.5.1`, `2.11.1`, `2.17.0`, the published checksum | Versions of the tools downloaded at build time |

`deploy/api-entrypoint.sh` reads no variables: it hands the content volume to the service user and drops root privileges.

**Sources:** `api/app/config.py` (`Settings`, `secret_key_problem`, `scan_signal_grace_effective`, `scan_executor_problem`, `capacity_problem`, `_secure_cookies_follow_the_url`), `api/app/offline/trust.py`, `api/app/offline/online.py`, `api/app/scanning/dispatch.py` (`owner_id`), `api/app/seed.py`, `api/app/routers/oidc.py`, `api/app/ai/providers/__init__.py` (`current_mode`), `api/app/ai/types.py` (`AgentKind`), `api/app/notify.py` (`send_email`), `api/app/outbound.py`, `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `api/Dockerfile`, `deploy/Dockerfile.api`, `deploy/api-entrypoint.sh`, `api/app/reporting/html_to_pdf.cjs`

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
2. Otherwise, if the identity provider says the email is verified (`email_verified` is true), RiftScope links the identity to the existing account with that email and records `user.sso_link` in the audit log. An account already linked to a different identity is refused (`sso_account_conflict`).
3. Otherwise the user is refused (`sso_not_provisioned`), unless `RS_OIDC_AUTO_PROVISION=true`: then a user is created with `RS_OIDC_DEFAULT_ROLE`, which needs the Professional feature `sso.provisioning` and, for Admin, Lead or Tester, a free tester seat (`sso_seat_limit`). A client viewer is never created this way: create the account with its organization first.
4. A disabled account is refused (`account_disabled`).

A password lockout does not block SSO sign-in. The flow's state is kept in a signed cookie `rs_oidc` for 10 minutes. The Coolify file does not pass the OIDC variables (OI-04).

#### P-CFG-04 Configure OIDC single sign-on

**Who:** host administrator together with the identity-provider administrator.
**When:** when users should sign in with your identity provider.
**Before you start:** `RS_PUBLIC_URL` is final and uses https; the `api` container can reach the identity provider over HTTPS.

**Steps:**

1. At the identity provider, register a confidential web client with the redirect URI `https://<riftscope-host>/api/auth/oidc/callback`, allow the scopes `openid email profile`, and make sure the ID token or user info carries `email` and `email_verified`.
2. Set `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID` and `RS_OIDC_CLIENT_SECRET`; optionally `RS_OIDC_PROVIDER_NAME`, `RS_OIDC_AUTO_PROVISION` and `RS_OIDC_DEFAULT_ROLE`. `RS_OIDC_SCOPES` is not passed by `compose.yaml`; set it through P-CFG-02 if you need other scopes.
3. Apply (P-CFG-01).
4. Unless you use auto-provisioning, create each person's account first with the email the identity provider holds, and leave **Password** blank for an SSO-only account (P-USR-01).
5. Sign out, select **Continue with <name>** and sign in at the identity provider.

**Verify:** you return to RiftScope signed in; **Govern → Users** shows the badge `sso` on your account; the audit log shows `user.sso_link` and `auth.login` with `"method": "sso"`.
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
**Undo / rollback:** delete the channel (its **Delete** button) and blank `RS_SMTP_HOST`.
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
| Nuclei | The binary in the image, plus templates: a mounted `RS_NUCLEI_TEMPLATES_DIR`, else an upload under **System → Scan configuration → Nuclei templates**, else the vendor's `nuclei-templates` package or v1 bundle (in that order). License feature `scan.nuclei` | The scan executor | Reported unavailable; not offered in plans |
| ZAP passive scan | `zap.sh` in the image and a JRE; license feature `scan.zap`. Started for one scan and exits; every request goes through the scan's scope proxy | The scan executor | Not offered in plans |
| APK built-in checks | License feature `mobile` | In the upload request (`api`); two analyses at once per API process | — |
| MobSF stage | A MobSF container, `RS_MOBSF_URL`, `RS_MOBSF_API_KEY` | The scan executor | Marked **not set up** |
| Decompile stage | jadx, apktool and a JRE in the image; `RS_APK_DECOMPILE=true` | The scan executor; one deep analysis at a time per executor | Marked **not set up**; no code review |
| AI code review | The decompile stage and the AI layer | The scan executor | Marked **not set up** |

The scan executor is the `worker` on the root file and `api` on the Coolify and air-gapped files. With an external worker, both containers must mount the same content volume. MobSF is not behind the scope proxy; the root file keeps it on the internal `mobsf` network and sets `MOBSF_DOMAIN_MALWARE_SCAN=0` (HC-06). The air-gapped file has no MobSF service (OI-13).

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
**Sources:** `api/app/routers/system.py` (`get_scan_engines`), `api/app/scanning/nuclei.py` (`resolve_templates_dir`, `availability`), `api/app/routers/apk.py` (`get_apk_engines`, `MAX_CONCURRENT`), `api/app/apk/pipeline.py` (`availability`), `web/src/features/apk/ApkEnginesPanel.tsx`, `web/src/features/system/ScanConfigurationPage.tsx`, `deploy/README.md`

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

RiftScope has five roles. Code checks permissions, never roles, and the API enforces them; the web app only hides what a user cannot do. The table below is generated from `api/app/rbac.py` (`ROLE_PERMISSIONS`). Column headings are the role values the API uses; the web app shows **ClientViewer** as **Client viewer**.

| Permission | Admin | Lead | Tester | Developer | ClientViewer | Meaning |
|---|---|---|---|---|---|---|
| `users:read` | ✓ | ✓ | — | — | — | See **Govern → Users** and the role list. |
| `users:manage` | ✓ | — | — | — | — | Add users, change their role, organization or active state, delete them; list and revoke anyone's API tokens. Never through an API token. |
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
| **Permissions held** | 19 | 15 | 8 | 6 | 3 | |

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

**Sources:** `api/app/rbac.py` (`Role`, `Permission`, `ROLE_PERMISSIONS`), `api/app/deps.py` (`require`, `require_human`), `api/app/routers/*.py` (permission dependencies), `api/app/routers/ai.py` (`apply_permission` check), `api/app/entitlements.py` (`SEAT_ROLES`), `web/src/features/users/UsersPage.tsx` (`ROLES`)

### 6.2 Managing user accounts

Rules the API enforces:

- **Email** is unique and stored in lower case. **Password** is optional (at least 12 characters); an account without one signs in only through SSO and shows **Awaiting SSO** until it has.
- **Seats:** adding, re-enabling or promoting a user into Admin, Lead or Tester is refused when all tester seats are in use (TS-21). Developers and client viewers are free.
- **Sessions end on change:** a change of role or organization, disabling and re-enabling all end the user's sessions at once.
- **Last administrator:** the last active Admin cannot be demoted, disabled or deleted, and nobody can demote, disable or delete themselves.
- **Deletion only without history:** an account can be deleted only when no work record names it. Projects, targets, scans, findings, reports and settings record who created or approved them, and the database's foreign keys refuse the delete while any such row exists; RiftScope then answers that the account cannot be deleted and should be disabled instead. When the delete succeeds, the user's API tokens are deleted with it, findings assigned to it become unassigned, and the audit log keeps its entries (they name actors by email).
- **No password reset:** an administrator cannot set or reset another user's password, and there is no unlock command (OI-08). Keep at least two administrators (HC-11).
- **Audit:** `user.create`, `user.role_change`, `user.organization_change`, `user.activate`, `user.deactivate`, `user.delete`.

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
2. Select **Disable account…**, read the dialog **Disable <email>?** and select **Disable account**. To give access back, select **Re-enable account** instead.

**Verify:** the row shows **Disabled** (or **Active**); the audit log shows `user.deactivate` (or `user.activate`). A disabled user's sessions and API tokens stop working at once.

> **Warning:** Re-enabling an account also turns its unrevoked, unexpired API tokens back on. Revoke them first if they may be compromised (P-USR-08).

**If it fails:** TS-21 (last active admin, or yourself).
**Undo / rollback:** re-enable or disable again.
**Sources:** `api/app/routers/users.py` (`update_user`), `api/app/api_tokens.py` (`authenticate`), `web/src/features/users/UsersPage.tsx`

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

An **organization** is a client you run projects for. Projects belong to an organization.

- **Staff roles** (Admin, Lead, Tester, Developer) see every organization and cannot be assigned to one: the API refuses with `Only a client viewer is assigned to an organization`.
- A **client viewer** belongs to exactly one organization and sees only that organization's projects, findings, reports and documents, with the organization's notes hidden. Scoping fails closed: a client viewer with no organization sees nothing, and **Govern → Users** marks it **No organization — sees nothing**.
- Creating a client viewer, or changing a user into one, needs the license feature `client_portal` (Professional or above). SSO auto-provisioning never creates a client viewer.
- Moving a client viewer to another organization ends its sessions.
- The number of organizations is limited by the license (`organizations`: 1 on Community and Standard). Names are unique. **Govern → Organizations** can add organizations only; renaming is possible through `PATCH /api/organizations/{org_id}`, and there is no delete.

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

What a token **can** do: everything its owner's role allows at the time of each request (a role change applies at once). A **Read-only** token can make only `GET`, `HEAD` and `OPTIONS` requests. A request that carries only a token, and no session cookie, needs no CSRF header.

What a token **cannot** do: the routes below need a signed-in person and answer `This action needs a signed-in person: API tokens cannot approve or grant`:

- approve or reject a scan; approve a schedule or run it now; approve a function catalog for a Focus scan;
- approve an ownership letter (for one target, or shared by a project);
- grant destructive-testing authorization; accept a risk on a finding;
- approve, reject or promote an AI proposal; resume scanning after the kill switch;
- create, change or delete users; create API tokens; change a password; delete a project.

Lifecycle:

- A token is `rs_` and 43 random characters, shown **once** when created. RiftScope stores only its SHA-256 hash and a display prefix (`rs_` and 8 characters).
- Expiry: 30 days, 90 days (default), 180 days or 1 year (the maximum); at most 25 active tokens per user.
- Creating a token needs the license feature `api_tokens` (Standard or above); tokens already created keep working if the license lapses.
- A token stops when it is revoked, when it expires, and while its user is disabled. It keeps working after a password change, a lockout, or `RS_PASSWORD_LOGIN_ENABLED=false`. It does not depend on `RS_SECRET_KEY`.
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

- **Passwords** are hashed with Argon2 and must have at least 12 characters.
- **Lockout:** after `RS_MAX_FAILED_LOGINS` (10) failed sign-ins the account is locked for `RS_LOCKOUT_MINUTES` (15). Failures are counted atomically, and wrong current passwords in **Change password** count too. A locked account answers exactly like a wrong password (`Invalid email or password`), and **Change password** answers `Too many wrong attempts. Try again later.` The lock ends only when the time has passed; there is no manual unlock (OI-08). SSO sign-in and API tokens are not affected by the lock.
- **Sessions:** a signed token (HS256, keyed with `RS_SECRET_KEY`) in the `HttpOnly`, `SameSite=Lax` cookie `rs_session`, valid for `RS_SESSION_TTL_MINUTES` and `Secure` behind https. Each user has a session version: signing out (which ends the user's sessions on every device), a password change (which ends every other session), a role or organization change, disabling and re-enabling all raise it, and every older session then answers `Session is no longer valid`. Rotating `RS_SECRET_KEY` ends every session of every user (§9.7).
- **CSRF:** every request that changes something and carries the session cookie must send the header `X-RiftScope-CSRF: 1`; the web app does this.
- **Audit:** `auth.login` (with `method` `password` or `sso`), `auth.login_failed`, `auth.lockout`, `auth.logout`, `user.password_change`, `user.sso_link`. The recorded address comes from `X-Real-IP` (§5.3).

#### P-USR-09 End a user's sessions

**Who:** Admin.
**When:** a device is lost, a session may be stolen, or access must stop at once.
**Before you start:** if the account itself is compromised, also plan to revoke its API tokens (P-USR-08), which sessions do not cover.

**Steps:**

1. Disable the account (P-USR-03, **Disable account…**). All of its sessions end.
2. If the person should keep access, select **Re-enable account**. They sign in again.

**Verify:** the audit log shows `user.deactivate` (and `user.activate`); the user's next request in an old session answers `Session is no longer valid`.
**If it fails:** you cannot do this to yourself; sign out instead, which ends your sessions on every device.
**Undo / rollback:** not applicable.
**Sources:** `api/app/security.py`, `api/app/sessions.py`, `api/app/deps.py` (`get_current_user`), `api/app/routers/auth.py` (`login`, `logout`, `change_password`, `_record_failed_login`), `api/app/routers/users.py` (`update_user`), `api/app/main.py` (`csrf_and_headers`)

## 7. Licensing

### 7.1 License concepts

RiftScope is licensed by **edition**, **term** and **limits**. A license is a vendor-signed document that RiftScope verifies offline; there is no license server. The full feature list is in `docs/licensing.md`; field-level formats are in US-TSD §6.

| | Community | Standard | Professional | Enterprise |
|---|---|---|---|---|
| License | none | signed | signed | signed |
| Tester seats (default) | 2 | 5 | 10 | unlimited |
| Active targets (default) | 5 | 50 | 250 | unlimited |
| Concurrent scans (default) | 1 | 2 | 4 | unlimited |
| Organizations (default) | 1 | 1 | unlimited | unlimited |
| Adds | scanning with the built-in checks, reports (watermarked) | unwatermarked reports, authenticated scanning, Nuclei, ZAP, destructive testing, schedules, API tokens, notifications, definition updates | Focus scans, issue-tracker sync, model-backed AI, SSO provisioning, client viewers | the Mobile module (an add-on for Standard and Professional) |

A license's own `limits` replace the defaults; `0` means unlimited. **Terms** are `subscription` (use and updates until the expiry date), `perpetual` (use never ends; updates until the date in the license), `trial` (reports watermarked whatever the edition) and `engagement` (a short license for one assessment).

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
- **Trust:** a license verifies only against a trusted vendor key: the keys built into the image (`api/vendor-keys/`), else `RS_VENDOR_PUBLIC_KEY`, else (development mode only) the development key. With no trusted key, no license installs and RiftScope runs as Community.
- **Installation ID:** created once and kept in the database (`rsi_` and 32 hex digits), shown under **This installation**. A license with an `instance` works only on that installation. Restoring the database keeps the ID; a fresh database gets a new one, and a bound license then reads as invalid (§9.5).
- **Clock:** expiry is judged against the later of today's date and the latest date this installation has ever seen. Setting the clock back does not revive a license; setting it forward by mistake moves that date forward for good (HC-21).

**Sources:** `api/app/entitlements.py` (`EDITION_FEATURES`, `EDITION_LIMITS`, `current`, `assert_user_change`), `api/app/offline/license.py` (`verify`, `GRACE_DAYS`, `ACTIVATION_GRACE_DAYS`), `api/app/offline/service.py` (`observe_date`, `installation_id`, `verify_license`), `api/app/offline/trust.py`, `docs/licensing.md`, `web/src/features/system/OfflinePage.tsx` (`STATE`)

### 7.2 Installing a license

A license arrives as a `.riftlicense` file (at most 64 KB) or as a **license key** (`RSK1-…`), the same signed document as text. An activation key from the vendor is installed the same way. The install is refused when the document does not verify, is malformed, is bound to another installation, has already expired, or was issued before the license already installed (an older license cannot replace a newer one). There is no command to uninstall a license.

#### P-LIC-01 Install a license

**Who:** Admin (`system:manage`).
**When:** after installation, and whenever the vendor sends a new license.
**Before you start:** check 6 of P-INS-06 shows a trusted vendor key; if the license will be bound, the vendor has your **Installation ID**.

**Steps:**

1. Open **System → Licensing & Offline**.
2. In the panel **License**, select **Install license**.
3. Select **Upload file** and choose the `.riftlicense` file, or select **Paste a license key**, paste the key into **License key** and select **Install**.

**Verify:** the panel shows **Licensed** (or **Grace period**) with the **Edition**, **Term**, **Organization**, **License ID**, **Issued**, **Expires** and **Updates until**; **Bound to** shows this installation for a bound license; the audit log shows `license.install`.
**If it fails:** the notice "Rejected" with the reason; see TS-22 (document refused) and TS-23 (key refused).
**Undo / rollback:** none; install a license issued on the same day or later to replace it.

To install through the API instead (for example during an automated installation), sign in with a cookie jar and send the file:

```bash
curl -fsS -c rs-cookies -H 'X-RiftScope-CSRF: 1' -H 'Content-Type: application/json' \
  -d '{"email":"<admin-email>","password":"<admin-password>"}' <base-url>/api/auth/login > /dev/null
curl -fsS -b rs-cookies -H 'X-RiftScope-CSRF: 1' -F "file=@<license>.riftlicense" <base-url>/api/system/license
rm rs-cookies
```

Send `-F "key=<RSK1-key>"` instead of the file for a license key. The cookie file holds a valid session until you delete it.

**Sources:** `api/app/routers/offline.py` (`install_license`), `api/app/offline/service.py` (`install_license`, `install_license_key`), `api/app/offline/license.py` (`MAX_LICENSE_BYTES`), `api/app/routers/auth.py` (`login`), `api/app/main.py` (`csrf_and_headers`), `web/src/features/licensing/InstallLicense.tsx`, `web/src/features/system/OfflinePage.tsx`

### 7.3 Activation

A license issued with activation required works fully for **30 days** from the day it was first installed on this installation (counted against the clock high-water date). After that the installation runs as Community until the license is bound to it; nothing is lost meanwhile. A license that is already bound (issued for this installation ID) needs no activation. While activation is pending, **Licensing & Offline** shows the panel **Activate** with the days left.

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
- The `api` container can reach that host on port 443.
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
2. If the installation uses the Update Server, select **Check for updates** (P-DEF-01) instead: the check asks for the license again and installs a renewed one.

**Verify:** **Expires** and **Updates until** show the new dates and the state is **Licensed**. After a check, the panel says "The vendor's current license for this installation arrived with the check and was installed."
**If it fails:** TS-22 (an older license is refused), TS-31 (check failed).
**Undo / rollback:** not applicable.
**Sources:** `api/app/offline/service.py` (`install_license`), `api/app/offline/updates.py`, `api/app/entitlements.py` (`current`), `web/src/features/licensing/notice.ts` (`licenseNotice`), `web/src/features/system/OfflinePage.tsx`, `docs/licensing.md` (§5, §8.2)

## 8. Definitions and content updates

### 8.1 Concepts

**Definitions** are the vendor's detection content, delivered as signed **definition packages**. Each package has its own version, release sequence and signature, and installs or is refused on its own.

| Package | Title on **Licensing & Offline** | Becomes | Shown under |
|---|---|---|---|
| `cve-db` | CVE database | The CVE feed the banner check and the APK library analysis match against | **Licensing & Offline** |
| `nuclei-templates` | Nuclei templates | The Nuclei templates, unless a mounted directory or an upload is in place | **Scan configuration → Nuclei templates** |
| `web-rules` | Web rules | The base security-header rules | **Scan configuration → Header rules** |
| `probe-lists` | Probe lists | The base probe lists | **Scan configuration → Probe lists** |
| `apk-rules` | APK rules | The title, CWE and OWASP category of the APK rules it names | **Scan configuration → APK rules** |

The Update Server also publishes `remediation-kb` and `taxonomy`; this build does not read them and refuses them as `unsupported`. With no package installed, the rules built into the code apply. An operator's own change to a header rule stays on top of a vendor update; a field both changed is flagged **Vendor changed since your override**.

**Two delivery ways, one install path.** Definitions arrive as a **bundle file** you import (works air-gapped, §8.3) or **online** from the vendor's Update Server (§8.2). Both end in the same per-package checks.

**Two bundle formats.** A **package bundle (v2)** carries definition packages and the vendor's list of withdrawn releases; it is built for one license and installs only under it. A **v1 bundle** (`manifest.json`, `manifest.sig`, `content/`) carries the CVE feed and the Nuclei templates under one version and installs whole or not at all.

**Entitlement and the frozen state.** Importing or checking needs a license with `content.updates` (Standard or above). A bundle or package released after the license's update end date (`updates.until`, else its expiry date) is refused with the code `entitlement`. Both dates are vendor-signed, so no clock is involved. When the update subscription has ended, the definitions are **frozen**: everything installed stays in use and is never removed, and only releases from before the end date can still install. The web app has no "frozen" label (OI-15); you recognise the state by **Updates until** in the past, by refusals that name the end of the update subscription, and, after an online check, by the note "The update subscription ended on <date>: only releases from before then are offered. Renew it to receive newer definitions."

**Update modes** (online only; set under **Definition packages**):

| Mode | What RiftScope asks of the Update Server |
|---|---|
| **Off** | Nothing. Definitions arrive as bundle files; **Check for updates** is not offered. |
| **Manual** | A check when an administrator presses **Check for updates**. This is the default. |
| **Automatic** | That, and the same check every 6 hours by default (1 to 168 hours), with nobody asking. |

An installation that is air-gapped or has no `RS_UPDATE_SERVER_URL` is **Off** whatever was chosen, and **Automatic** cannot be switched on there. One check runs at a time per deployment, and an import and a check never run together.

**Sources:** `api/app/offline/packages.py` (`SUPPORTED`, `TITLES`, `_install_one`, `import_file`), `api/app/offline/service.py` (`assert_content_entitled`), `api/app/offline/agent.py` (`MODES`, `DEFAULT_INTERVAL_HOURS`, `forced_off`, `configure`), `web/src/features/system/OfflinePage.tsx`, `deploy/README.md` (§6)

### 8.2 Online updates

A check, manual or automatic: registers the installation if it holds no instance token yet (taking one of the license's installation seats); asks for the license again, so a renewal arrives without a file; fetches the signed catalog of what this license, channel and RiftScope version may have, including withdrawn releases; downloads what is new, each file held to the catalog's size and hash; applies the withdrawals; installs each package with every check of an import; and reports the installed versions and refusal codes. The catalog must verify against a trusted vendor key and name this license and installation. Requests carry the license ID, the installation ID and its token, the RiftScope version, installed package versions, refusal codes and whether the check was automatic; never targets, hosts, scans, findings or users. A failed or refused update changes nothing in use.

Automatic checks run in the process that executes scans (the `worker` on the root file, `api` otherwise), on the schedule tick (`RS_SCHEDULE_TICK_SECONDS`). The next check follows one interval after a success (plus or minus a tenth); after a failure, 5 minutes, then doubling up to a day (plus or minus a fifth), never sooner than the server's `Retry-After`. Automatic checks name no user in the audit log: their details say `trigger: automatic` and `enabled_by`, the administrator who last changed the update settings. If a due check has not been taken for 15 minutes, the page says it is overdue (TS-32).

#### P-DEF-01 Check for updates

**Who:** Admin (`system:manage`).
**When:** to fetch new definitions or a renewed license on demand.
**Before you start:** `RS_UPDATE_SERVER_URL` is set and `RS_AIR_GAPPED` is not `true` (TS-26); the update mode is **Manual** or **Automatic**; the license includes `content.updates`; `api` can reach the Update Server over HTTPS.

**Steps:**

1. Open **System → Licensing & Offline**.
2. In the panel **Definition packages**, select **Check for updates** and wait while it shows **Checking…**.

**Verify:** the panel lists each package with **installed**, **already installed** or **refused** and the reason, and "Last checked … by an administrator" with the outcome; the audit log shows `definitions.check` and `definitions.install` or `definitions.reject` per package.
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
**If it fails:** `Not changed` with the reason; see TS-32.
**Undo / rollback:** select the previous mode.
**Sources:** `api/app/routers/offline.py` (`set_update_settings`, `update_status`), `api/app/offline/agent.py` (`configure`, `SettingsRefused`), `web/src/features/system/OfflinePage.tsx` (`UpdateSettings`)

### 8.3 Offline bundles

Import checks, in order: the signature against the trusted vendor keys (before anything is unpacked); the schema version; every file's size and hash against the signed manifest; that the version is newer than what is installed (no downgrades); and the license entitlement. A v2 bundle must also be built for the license in force; then each package is checked on its own and refused, with the release in use kept, for `unsupported`, `signature`, `hash`, `revoked`, `engine`, `entitlement`, `downgrade`, `schema` or `validation`. The verified content is written to the content volume.

#### P-DEF-03 Import a bundle

**Who:** Admin (`system:manage`).
**When:** the vendor sends a bundle (`.riftbundle`), on air-gapped installations and whenever you do not use online updates.
**Before you start:** a license with `content.updates` (Standard or above); for a v2 bundle, the license it was built for is installed; enough free space in the `api` container's temporary directory and on the content volume (a bundle can be up to 2 GB).

**Steps:**

1. Open **System → Licensing & Offline**. In the panel **Bundles**, select **Import bundle**.
2. Choose the `.riftbundle` file. The button shows **Uploading …** while the file is sent in pieces, then **Verifying and importing…**.

**Verify:** for a v2 bundle, **Definition packages** shows "Last import · built for <license ID>" and each package as **installed**, **already installed** or **refused** with its code; for a v1 bundle, **Bundles** lists the version as the active one. The audit log shows `definitions.install`, `definitions.reject` or `definitions.revoked` per package (v2), or `bundle.import` (v1).
**If it fails:** the notice "Rejected" with the reason; see TS-27 to TS-30.
**Undo / rollback:** see §8.4.

Through the API, a bundle of up to 512 MB can be sent whole (larger ones only through the web app, which sends pieces): `curl -fsS -b rs-cookies -H 'X-RiftScope-CSRF: 1' -F "file=@<bundle>.riftbundle" <base-url>/api/system/bundles`, after signing in as shown in P-LIC-01.

**Sources:** `api/app/routers/offline.py` (`import_bundle`, `_import_any`), `api/app/offline/bundle.py` (`verify`), `api/app/offline/packages.py`, `api/app/offline/service.py` (`import_bundle_file`), `api/app/uploads.py`, `deploy/nginx.conf`, `web/src/features/system/OfflinePage.tsx` (`ImportBundleButton`)

### 8.4 Revocations and rollback

The vendor can **withdraw** (revoke) a release. The list of withdrawn releases travels in v2 bundles (a bundle may carry the list and no package) and in the online catalog. When it arrives:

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

**Verify:** **Definition packages** shows the withdrawn release as no longer active and the release now in use (or none, meaning built-in rules); the audit log shows `definitions.revoked`; **Scan configuration** names the release each part comes from.
**If it fails:** TS-27, TS-30, TS-31.
**Undo / rollback:** not applicable: a withdrawn release never installs again.
**Sources:** `api/app/offline/packages.py` (`_withdraw`, `withdraw`, `apply`, `_standing`, `KEEP_RELEASES`), `api/app/offline/service.py`, `api/app/offline/agent.py`, `deploy/README.md` (§6)
