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

- **`RS_SECRET_KEY`** — session signing secret. `openssl rand -hex 32`.
- **`RS_VENDOR_PUBLIC_KEY`** — the vendor Ed25519 **public** key (full PEM). The
  running system verifies every bundle and license against this. Production
  **refuses to start** on the bundled development key.
- **`POSTGRES_PASSWORD`**, **`RS_ADMIN_EMAIL`**, **`RS_ADMIN_PASSWORD`**.
- **`RS_PUBLIC_URL`** / **`RS_COOKIE_SECURE`** — set `true` behind TLS.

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

## Reset working data

To start over (after a pilot, or to clear test data) without recreating users,
clear every project and what hangs off it: targets, verification history, RoE
and authorization letters, scans, findings, specs, reports and AI proposals.

**Kept:** users, the organizations a user is pinned to (a ClientViewer's
organization limits what they see; removing it would widen their access), the
resolution library, scan tuning, licenses, offline bundles, the kill switch and,
by default, the audit log. The reset is itself recorded in the audit log.

```bash
# Back up first: this cannot be undone.
docker compose exec db pg_dump -U riftscope riftscope > riftscope-$(date +%F).sql

deploy/reset-data.sh             # dry run: counts what would be deleted
deploy/reset-data.sh --execute   # asks you to type the database name, then deletes
```

Options (pass after `--execute`):

| Option | Effect |
|---|---|
| `--yes` | Skip the prompt (scripts). Without a terminal it is required. |
| `--actor EMAIL` | Attribute the reset to this user in the audit log. |
| `--include-organizations` | Also delete organizations no user is pinned to. |
| `--include-audit-log` | Also wipe the audit log and start a new hash chain. Needs the database owner (the compose default). |

Everything happens in one transaction: it either completes or changes nothing.
If the API is mid-request on those tables for more than 30 s the reset gives up
rather than hang; retry, or stop the `api` service first. Outside Docker, run
`uv run python tools/riftreset.py` from `api/` with `RS_DATABASE_URL` set.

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
