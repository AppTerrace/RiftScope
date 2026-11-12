# RiftScope — on-prem & air-gapped deployment

RiftScope runs fully disconnected. The application needs **no outbound internet
for its own operation**: vulnerability content (NVD CVE feeds, Nuclei templates,
CWE/OWASP mappings) arrives as **signed content bundles** you import by hand, and
entitlement is a **signed license file** — never a license server. The only
network traffic RiftScope originates is the scan engine reaching the
**authorized targets** of a project, and that is scope-enforced below the AI
at the egress proxy (and should be pinned by a host firewall — see
[Network posture](#network-posture)).

Everything here uses the same Ed25519 trust root: a **vendor private key** (in a
KMS/HSM) signs bundles and licenses; the running RiftScope holds only the
**vendor public key** and verifies. It never signs, and never phones home.

> **Just want it running on a server?** For a connected, self-hosted install,
> [deploy on Coolify](#deploy-on-coolify) — it builds the images, provisions the
> database, generates the secrets and handles TLS for you. The rest of this
> document covers the fully air-gapped path.

---

## Deploy on Coolify

[`docker-compose.coolify.yml`](docker-compose.coolify.yml) is a ready-made
[Coolify](https://coolify.io) deployment. Coolify builds both images from this
repo, provisions PostgreSQL, generates every secret, and fronts the `web` service
with its reverse proxy and automatic TLS. Only `web` gets a public domain — it
serves the SPA and reverse-proxies `/api` to the api container, so the api and
database stay internal.

1. In Coolify, add a **Docker Compose** resource pointing at this repo, with
   **Base directory** `/` and **Compose file** `deploy/docker-compose.coolify.yml`.
2. Set one environment variable before the first deploy: **`RS_VENDOR_PUBLIC_KEY`**
   — your vendor Ed25519 **public** key (full PEM). Production refuses to start on
   the bundled development key. Keep the private half in a KMS/HSM (see
   [§8](#8-keys-in-a-kmshsm)).
3. Deploy. Coolify generates the session secret, database credentials and the
   first admin password (`SERVICE_*` magic variables) and shows them in its UI.
   Sign in as `RS_ADMIN_EMAIL` with that generated password.

The AI layer defaults to the built-in offline proposer; set `RS_AI_MODE` to
`self_hosted` (with `RS_AI_BASE_URL`) or `anthropic` (with `RS_AI_API_KEY`) to use
a model. Install licenses and content bundles afterwards from **System →
Licensing & Offline**, exactly as in the air-gapped flow below.

---

## 1. What you build vs. what you run

| Stage | Where | Internet |
|-------|-------|----------|
| Build the images | a connected build host | yes (pulls base images + deps once) |
| Pack a content bundle | vendor / connected staging host | yes (fetches NVD, Nuclei, mappings) |
| Issue a license | vendor, with KMS/HSM | KMS only |
| **Run RiftScope** | **the air-gapped host** | **none** |

The images bake in every runtime dependency — including Node + Playwright +
Chromium for offline HTML→PDF report rendering, and the bundled web fonts — so
the runtime host pulls nothing.

---

## 2. Build and transfer the images

On a **connected build host**, from the repo root:

```bash
docker compose -f deploy/docker-compose.offline.yml build
```

This produces `riftscope/api:offline` and `riftscope/web:offline`. Save them to
a tarball for transfer to the air-gapped host:

```bash
docker save riftscope/api:offline riftscope/web:offline postgres:16 \
  | gzip > riftscope-images.tar.gz
```

Carry `riftscope-images.tar.gz`, the `deploy/` directory, and your first content
bundle + license across the gap on removable media. On the **air-gapped host**:

```bash
docker load < riftscope-images.tar.gz
```

---

## 3. Configure secrets

```bash
cp deploy/offline.env.example deploy/offline.env
# edit deploy/offline.env
```

You must set:

- **`RS_SECRET_KEY`** — session signing secret. `openssl rand -hex 32`. The
  API and the worker refuse to start on the placeholder from the example
  file, and outside development on anything shorter than 32 characters.
- **`RS_VENDOR_PUBLIC_KEY`** — the vendor Ed25519 **public** key (full PEM). The
  running system verifies every bundle and license against this. Production
  **refuses to start** on the bundled development key.
- **`POSTGRES_PASSWORD`**, **`RS_ADMIN_EMAIL`**, **`RS_ADMIN_PASSWORD`**.
- **`RS_PUBLIC_URL`** / **`RS_COOKIE_SECURE`** — session cookies are marked
  Secure when the public URL is https; set `RS_COOKIE_SECURE` to `true` or
  `false` only to overrule that. A placeholder or short `RS_ADMIN_PASSWORD` is
  not used: a password is generated and printed once instead.

`deploy/offline.env` holds secrets and is gitignored. Keep it `chmod 600`.

---

## 4. Start

```bash
docker compose -f deploy/docker-compose.offline.yml up -d
```

The api container applies migrations, seeds the first admin + the resolution
library, then serves. Reach the UI at `RS_PUBLIC_URL` (default
`http://localhost:8080`). Sign in as the seeded admin.

Topology:

```
            host:8080
               │
          ┌────▼────┐        ┌─────────┐        ┌──────────┐
          │   web   │──edge──│   api   │──data──│    db    │
          │ (nginx) │        │ FastAPI │ (int.) │ postgres │
          └─────────┘        └─────────┘        └──────────┘
```

`data` is an `internal: true` network: Postgres has no route off the host and is
unreachable from outside the compose project.

---

## 5. Install a license

A license is a signed JSON file carrying org, **target cap**, enabled
**modules**, and **expiry**, with a **14-day offline grace** window after
expiry. Install it in the UI under **System → Licensing & Offline**, or via API:

```bash
curl -u "$ADMIN" -X POST http://localhost:8080/api/system/license \
  -F "file=@acme.riftlicense"
```

Enforcement (all no-ops while unlicensed, so first boot is never bricked):

- **Expiry** — past expiry **and** past the grace window blocks all mutations
  (code `expired`). Within grace, mutations still work and the UI warns.
- **Target cap** — adding a target beyond the cap is refused (code `cap`).
- **Modules** — a feature whose module is not licensed is refused (code
  `module`). An empty module list means **all** modules.

Scans are held to the license wherever traffic would start, not only where a
plan is made: planning, approving, a queued scan starting, a schedule firing
and a retest all ask for an unexpired license that covers `scanning`. A
license issued without `scanning` in a non-empty module list therefore does
not scan — include it, as the example below does.

Module keys: `scanning`, `focus` (spec-driven function catalog), `reporting`.

---

## 6. Install / update content bundles

A bundle is a dated, versioned, Ed25519-signed `tar.gz` (`manifest.json` +
detached `manifest.sig` + `content/`). Import it under **System → Licensing &
Offline**, or:

```bash
curl -u "$ADMIN" -X POST http://localhost:8080/api/system/bundles \
  -F "file=@riftscope-2026.10.27.riftbundle"
```

Import **verifies the signature** against the vendor public key, checks the
schema version is supported, re-hashes every content file (tamper detection),
and **refuses downgrades** below the installed version. The verified content is
written to the `offline-data` volume and recorded as the active bundle.

---

## 7. Vendor side — packing bundles & issuing licenses

Two CLIs under `api/tools/` (run with `uv run`, from `api/`):

### Keys

```bash
# Development only — real keys are generated in / by the KMS/HSM (see §8).
uv run python tools/riftbundle.py keygen --out-dir ../deploy/keys
```

### Pack a content bundle

```bash
uv run python tools/riftbundle.py pack \
  --version 2026.10.27 --key /path/to/vendor-private.pem \
  --nvd nvd-cve-2026.10.27.json \
  --nuclei nuclei-templates-2026.10.27.tar.gz \
  --cwe cwe-owasp-mappings.json \
  -o riftscope-2026.10.27.riftbundle

# Verify before shipping:
uv run python tools/riftbundle.py verify --pub vendor-public.pem \
  riftscope-2026.10.27.riftbundle
```

The version is the ordering key for the downgrade check; use a dated, sortable
scheme like `YYYY.MM.DD`.

The `--nvd` feed also drives the **mobile app** analysis: the libraries an APK
bundles are matched against it. An entry reaches a library through
`match_tokens` (lower-case), by Maven coordinate or by a distinctive name
(the values below are placeholders, not a real advisory):

```json
{
  "match_tokens": ["com.squareup.okhttp3:okhttp", "okhttp"],
  "cve": "CVE-YYYY-NNNNN",
  "severity": "high",
  "cwe": "CWE-295",
  "summary": "What the flaw is, in a sentence.",
  "version_end_excluding": "4.9.2"
}
```

An ordinary artifact id on its own (`core`, `runtime`, `common`) is never
matched: give the full coordinate (`androidx.core:core`). After importing a
newer bundle, analyse an app again to check it against the new entries.

### Issue a license

```bash
uv run python tools/riftlicense.py issue \
  --key /path/to/vendor-private.pem \
  --org "Acme Corp" --cap 50 \
  --modules scanning,focus,reporting \
  --expires 2027-01-01 -o acme.riftlicense

uv run python tools/riftlicense.py verify --pub vendor-public.pem acme.riftlicense
```

---

## 8. Keys in a KMS/HSM

The vendor **private** key is the entire trust root — it must never touch disk
in production. RiftScope's signing layer (`app/offline/signing.py`) separates
the signing interface from key storage:

- **`LocalSigner`** — a PEM private key on disk. Development and small
  self-managed setups only.
- **`KmsSigner(sign_fn, public_key_pem)`** — delegates the raw Ed25519 signature
  to a callable you back with your KMS/HSM. RiftScope never sees private bytes.

The signing device must perform **raw Ed25519 (PureEdDSA over Ed25519)** — the
same primitive the verifier uses. Sketch of a KMS adapter:

```python
from app.offline import bundle
from app.offline.signing import KmsSigner

# `public_key_pem` is the SubjectPublicKeyInfo PEM exported from the KMS once.
def kms_sign(data: bytes) -> bytes:
    # Call your KMS/HSM to sign `data` with the Ed25519 key. Examples:
    #   • AWS KMS   : kms.sign(KeyId=..., MessageType="RAW",
    #                          SigningAlgorithm="EDDSA", Message=data)["Signature"]
    #   • PKCS#11   : session.sign(priv_key, data, Mechanism(CKM_EDDSA))
    #   • GCP KMS   : client.asymmetric_sign(name=..., data=data).signature
    return call_your_kms(data)

signer = KmsSigner(kms_sign, public_key_pem)
bundle.pack(inputs, "2026.10.27", signer, "out.riftbundle")
```

Wire the same `KmsSigner` into the two CLIs in place of `LocalSigner.from_pem(...)`
to pack bundles and issue licenses straight from the HSM. Export the matching
**public** key once and ship it as `RS_VENDOR_PUBLIC_KEY`; the verifier
(`signing.verify`) is pure-crypto and KMS-agnostic.

Operational notes:

- Rotation: issue the new public key as `RS_VENDOR_PUBLIC_KEY`, re-sign the
  current bundle + licenses with the new key, import/install them, then retire
  the old key. Each signed artifact records the signing `key_id` (SHA-256 of the
  public key) in its manifest for audit.
- Access to the signing function should itself be logged in your KMS/HSM audit
  trail, independent of RiftScope's hash-chained audit log.

---

## Running scans in a separate worker

Left to its defaults the **api** process runs scans itself, in background
threads (`RS_SCAN_WORKER=embedded`) — the offline and Coolify compose files in
this directory run it that way, and it needs nothing below. The repository's
root `compose.yaml` runs the worker described here, as its `worker` service.

The cost of the embedded mode: restarting the api ends the scans it was
running (they are marked *failed — interrupted* at the next start; scans still
waiting in the queue are kept and start afterwards).

To keep scans running across api restarts, run them in a second process:

1. Set **`RS_SCAN_WORKER=external`** on the api. It then only queues approved
   scans; it never executes one.
2. Start a worker from the same image with the same database settings:
   `python -m app.worker` (`uv run python -m app.worker` in the images here).
   The root `compose.yaml` has it as the `worker` service, to copy.
3. If you use Nuclei templates or content bundles, mount the **same content
   volume** (`RS_OFFLINE_DATA_DIR`) in both containers — the api stores what you
   upload, the worker reads it when it scans. The worker also needs the same
   `RS_SECRET_KEY` (it decrypts stored target credentials) and the same network
   reach to the authorized targets as the api had; the egress rules in
   [Network posture](#network-posture) now apply to the worker's container.

The two processes share only the database:

| What | How the worker sees it |
|------|------------------------|
| The queue | claims queued scans with `SELECT … FOR UPDATE SKIP LOCKED`, at most **Max concurrent scans** (Scan configuration) at once and one per target |
| **Stop** on one scan | the api sets `scans.stop_requested`; the worker reads it on its next poll and the scan ends at its next request |
| The **kill switch** | the api writes `system_state`; the worker reads it on its next poll, halts its running scans and ends the queued ones |
| Schedules | the worker fires due schedules (the api does not, in this mode) |

| Setting | Default | Meaning |
|---------|---------|---------|
| `RS_SCAN_WORKER` | `embedded` | `embedded`: the api runs scans. `external`: only a worker does. |
| `RS_SCAN_WORKER_ID` | `worker` | The name a worker claims scans under. Give each worker its own if you run more than one, so a restarting worker only closes out its own scans. |
| `RS_SCAN_POLL_SECONDS` | `2` | How often the executor looks for queued scans, stop requests and the kill switch. This is the worst-case delay before a Stop or the kill switch reaches a scan run by the worker. |
| `RS_SCHEDULE_TICK_SECONDS` | `30` | How often due schedules are checked. |
| `RS_SCAN_SIGNAL_GRACE_SECONDS` | `60` | When the executor has not managed to read the kill switch and stop requests for this long (the database is unreachable, its loop is stuck), it ends the scans it is running itself; what they found is kept. `0` switches this off. |
| `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS` | `180` | An executor that has not reported for this long is taken for lost: the scans it had claimed are closed out as *failed — interrupted* and their slots and targets are free again. |
| `RS_SCAN_SHUTDOWN_GRACE_SECONDS` | `20` | On `SIGTERM` the executor asks its running scans to end and waits this long for them to store what they found. Give the container at least this much to stop (`stop_grace_period`). |

Things to know:

- With `RS_SCAN_WORKER=external` and **no worker running**, approved scans stay
  *queued* and nothing runs. The Scans dashboard shows them with their place in
  line and says, above the list, that no scan worker is reporting; a queued
  scan can be stopped.
- The kill switch reaches a worker's scans within one poll interval (about two
  seconds by default) rather than at the very next request, because it travels
  through the database. Keep `RS_SCAN_POLL_SECONDS` low.
- Stopping the worker (`SIGTERM`) is a drain: it starts nothing more, its
  running scans end at their next request, store what they found and are
  marked *failed — interrupted* at once. The root `compose.yaml` gives the
  worker 30 seconds to stop for this.
- A worker that is killed outright, or whose host is lost, leaves its scans
  shown as running only until `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS` has passed:
  then another worker, or the api's housekeeping thread, closes them out as
  *failed — interrupted* (what they had found is lost; the request log and the
  stages up to the last report remain). Stop on such a scan closes it at once.
- If the worker loses the database it can no longer hear the kill switch.
  After `RS_SCAN_SIGNAL_GRACE_SECONDS` it stops its scans by itself.

### Watching it

Each executor reports itself to the database on every poll. The **Scans** page
shows, above the list, who executes scans and when each last reported, how many
run and wait, how the last day's runs ended, and anything that needs attention.
The same is served as JSON for a monitoring system:

```bash
curl -fsS -H "Authorization: Bearer $RS_TOKEN" \
  "https://riftscope.example/api/system/scan-monitor?strict=true"
```

With `?strict=true` the status is 503 while something needs attention now (no
executor to run what is waiting, or one that stopped responding with scans in
its hands), so a plain HTTP check can alert on it. The token belongs to a user
who may run scans. The fields, the alerts and the whole flow of a scan are in
[`docs/scan-flow.md`](../docs/scan-flow.md).
- Run the database migrations before starting a worker built from a newer
  image (the api container does this at start).

---

## ZAP

A scan plan can include ZAP's passive scan when `zap.sh` is on the executor's
`PATH` (the api, or the worker when `RS_SCAN_WORKER=external`). Both api
images install ZAP at build time, best-effort like Nuclei: the release is
downloaded from GitHub and checked against its published SHA-256, and when
that fails ZAP is left out and the option is simply not offered. It needs the
JRE the images already carry for jadx (Java 17 or later).

- **Nothing to run or configure.** There is no ZAP service: the executor
  starts ZAP for one scan and it exits with it. `RS_ZAP_PATH` names another
  launcher; `RS_ZAP_MEMORY_MB` (default 1024) caps its JVM heap. Allow for that
  much memory per running scan that includes ZAP, on top of the executor's own.
- **Air-gapped.** ZAP is started with `-silent`: no check for updates, no
  telemetry. Every request it sends goes to the scan's scope proxy, which
  opens connections to the target's verified address only.
- **The image grows** by about 250 MB.

---

## APK deep analysis: MobSF, jadx, apktool

Uploading an APK runs the built-in checks in the request. Three further stages
follow as a background job on the same executor that runs scans — the api, or
the worker when `RS_SCAN_WORKER=external`:

| Stage | Needs | Without it |
|-------|-------|------------|
| **MobSF** | A MobSF container the executor can reach, `RS_MOBSF_URL` and `RS_MOBSF_API_KEY` (the value of MobSF's own `MOBSF_API_KEY`) | Marked *not set up*; nothing is sent |
| **Decompile** | `jadx` and `apktool` on the executor's `PATH`, and a JRE. The api images install all three at build time (best-effort, like Nuclei) | Marked *not set up*; no code review, no API-client paths |
| **AI code review** | The decompile stage, and the AI layer enabled | Marked *not set up* |

**System → Scan configuration → APK rules** shows what is ready on a running
installation, including whether MobSF answers.

- **The APK is kept until its job ends.** It waits under
  `RS_OFFLINE_DATA_DIR/apk-jobs` and is deleted when the job finishes, fails or
  is given up. With an external worker, that directory must be on the volume
  the api and the worker share.
- **MobSF is a separate program.** RiftScope sends it the APK, reads the JSON
  report and deletes the scan from it again (`RS_MOBSF_KEEP_SCANS=true` leaves
  it there, to open in MobSF's own UI). MobSF is not behind the scope proxy:
  by default it looks up the domains an app names and fetches App Link
  `assetlinks.json` files. The `mobsf` service in the root `compose.yaml` (a
  commented block in the Coolify file here) sits on an internal network with
  no route out, and sets `MOBSF_DOMAIN_MALWARE_SCAN=0`. A platform that attaches
  its own network to every service gives MobSF a way out again.
  In an air-gapped install, load the MobSF image
  (`opensecurity/mobile-security-framework-mobsf`) the way you load
  RiftScope's.
- **Resources.** One deep analysis runs at a time per executor. Decompiling a
  large app takes a few minutes and up to `RS_APK_DECOMPILE_MEMORY_MB` (2048)
  of heap; a MobSF scan of a 190 MB app took about a minute and a half on four
  cores. `RS_MOBSF_TIMEOUT_SECONDS` (1800) and `RS_APK_DECOMPILE_SECONDS` (900)
  bound them.
- **The AI review and a hosted model.** With the built-in proposer or a
  self-hosted model, every upload is reviewed and the proposal waits in the AI
  Console. With a hosted model (`RS_AI_MODE=anthropic`) decompiled code would
  leave the installation, so it is not sent unless `RS_APK_REVIEW_HOSTED=true`;
  a person can still request a review of one build from the AI Console.
- **A restart.** A job that was running when its executor stopped is started
  once more if its APK is still there; a job that takes its executor down a
  second time is closed out as failed.

| Setting | Default | Meaning |
|---------|---------|---------|
| `RS_MOBSF_URL` | *(blank)* | MobSF's address, e.g. `http://mobsf:8000`. Blank: the stage is off. |
| `RS_MOBSF_API_KEY` | *(blank)* | MobSF's REST API key. |
| `RS_MOBSF_TIMEOUT_SECONDS` | `1800` | One MobSF scan, upload to report. |
| `RS_MOBSF_KEEP_SCANS` | `false` | Leave the scan in MobSF instead of deleting it after the report is read. |
| `RS_APK_DECOMPILE` | `true` | Run jadx/apktool when they are installed. |
| `RS_APK_DECOMPILE_SECONDS` | `900` | Time for both decompilers together. |
| `RS_APK_DECOMPILE_MEMORY_MB` | `2048` | JVM heap for each decompiler. |
| `RS_APK_REVIEW_MAX_FILES` / `RS_APK_REVIEW_FILE_CHARS` | `40` / `6000` | How much decompiled code is kept and reviewed. |
| `RS_APK_REVIEW_HOSTED` | `false` | Review every upload with a hosted model too. |
| `RS_JADX_PATH` / `RS_APKTOOL_PATH` | `jadx` / `apktool` | The commands, if they are not on `PATH` under those names. |

---

## Network posture

RiftScope originates exactly one kind of outbound traffic: the scan engine
reaching a project's **authorized** targets. It is enforced **below the AI**
at the egress proxy — the AI only ever proposes; the deterministic engine, gated
by scope, is what sends packets.

Defense in depth on the host:

- Give the Docker host **no default internet route**, or a firewall that
  **denies egress by default** and allows only the target hosts/IPs named in the
  active project's signed Rules of Engagement.
- The `data` network is already `internal: true`; keep it that way.
- Terminate TLS in front of `web` (reverse proxy or the host) and set
  `RS_COOKIE_SECURE=true`.
- Content and entitlement never require egress — if the host sees RiftScope
  attempting any connection other than to a declared target, treat it as a
  signal worth investigating.
```
