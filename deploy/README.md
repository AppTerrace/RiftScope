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
**vendor public key** and verifies. It never signs, and it contacts the vendor
only when an administrator asked for that: to activate a license online (§5), to
check for definitions, or by switching automatic updates on (§6). Air-gapped, or
with no Update Server configured, it contacts nobody.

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
   Sign in as `RS_ADMIN_EMAIL` with that generated password. You are asked
   for a password of your own before anything else.

The AI layer defaults to the built-in offline proposer; set `RS_AI_MODE` to
`self_hosted` (with `RS_AI_BASE_URL`) or `hosted` (with `RS_AI_API_KEY`) to use
a model. (`anthropic`, the hosted mode's older name, is still read and means
`hosted`.) Which provider the hosted mode asks, the model a fresh installation
starts on, the model names the settings screen suggests and their list prices
are data: `api/app/ai/catalog.yaml`, or a file of your own in the same form
named by `RS_AI_CATALOG_FILE` (read once at start; a file that cannot be
taken stops the start and says why). An administrator can also choose the mode, the model and the hosted
model's API key under **Admin → AI settings**; what is saved there is used in
place of these variables, with no restart (`RS_AI_ENABLED=false`,
`RS_AIR_GAPPED=true` and `RS_AI_BASE_URL` stay the server's). With a model set,
`RS_AI_LEVEL` (`none`, `less`, `half`, `full`; `less` unless changed) says how
much of the agents' work it does, and so what it costs: at `less` a model
plans and the built-in forms rate and map findings. `RS_AI_BULK_MODEL` names a
smaller model for the agents that read findings, and `RS_AI_MONTHLY_TOKEN_CAP`
the most tokens a month may spend. All three are also on **Admin → AI
settings**. `RS_AI_PROJECT_MONTHLY_TOKEN_CAP` and
`RS_AI_PROJECT_MONTHLY_COST_CAP` (US dollars) hold any one project to a figure
of its own within the month: a project that reaches it is answered by the
built-in forms until the month ends, and other projects go on. Each of the
three seats can be given a self-hosted address of its own
(`RS_AI_PLANNING_BASE_URL`, `RS_AI_RUN_BASE_URL`, `RS_AI_READING_BASE_URL`,
each with its `…_API_KEY`); a seat with an address of its own needs a model
of its own that the address serves. An air-gapped installation refuses a self-hosted address that is
outside its network. The AI Console's *time saved* figure multiplies accepted proposals by
minutes per agent; set your own with `RS_AI_MINUTES_SAVED` (JSON, by agent kind:
`{"triage": 6, "remediation": 15}`). Install licenses and content bundles afterwards from **System →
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

This produces `riftscope/api:offline` and `riftscope/web:offline`. Save them,
with the database image, into one directory for transfer to the air-gapped
host:

```bash
RS_RELEASE_SIGNING_KEY=/path/to/release-private.pem \
  deploy/save-images.sh --require-signature riftscope-images
```

The directory then holds `riftscope-images.tar.gz`, `IMAGES` (each image's
name and a fingerprint of its layers), `SHA256SUMS` and `SHA256SUMS.sig`, an Ed25519 signature of the
checksum file. The key is the vendor's and never belongs on the host that
runs RiftScope. Where it is kept away from the build host, save without it
(`deploy/save-images.sh riftscope-images`, which says the set is unsigned)
and sign where the key is: `deploy/save-images.sh --sign-only riftscope-images`.
A released version's set is an artifact of its release job, made the same way.

Carry that directory, the `deploy/` directory, and your first content bundle +
license across the gap on removable media. On the **air-gapped host**, check
the file before loading it:

```bash
deploy/verify-images.sh riftscope-images vendor-release-public.pem
docker load < riftscope-images/riftscope-images.tar.gz
deploy/verify-images.sh --loaded riftscope-images vendor-release-public.pem
```

The first command ends 0 and prints `Verified:` only when the signature is that
key's and both files match their checksums; anything else prints
`NOT VERIFIED` and the file is not to be loaded. The third compares the
layers of the images now on the host with the signed list, and prints
`NOT THE VERIFIED IMAGES` when another image stands under one of the names. **The public key
must reach you by another way than the media**: a key carried beside the file
proves nothing. The script prints the key's identifier; compare it with the
one the vendor publishes. It needs `sha256sum` and OpenSSL 3, and sends
nothing anywhere.

A released version also comes with a second, smaller directory: what the
release is made of. It holds `RELEASE` (the version, the commit, and each
image by the digest the registry holds it under), four CycloneDX 1.7 files
(the API's and the web app's packages, and what each image holds),
`SHA256SUMS` and `SHA256SUMS.sig`, signed with the same key. It is attached
to the version's tag on GitHub, and a release job keeps it beside the image
file. Check it the same way, on any machine:

```bash
deploy/verify-release.sh riftscope-1.2.3-release vendor-release-public.pem
```

It ends 0 and prints `Verified:` only when the signature is that key's and
every file in the directory is one the signed list names, unchanged. Then it
prints each image as `name@sha256:…`. On a host that pulls from the
registry, pull by that digest: the registry cannot answer a digest with
anything else, which a pull by version alone does not give you.

---

## 3. Configure secrets

```bash
cp deploy/offline.env.example deploy/offline.env
# edit deploy/offline.env
```

You must set:

- **`RS_SECRET_KEY`** — session signing secret. `openssl rand -hex 32`. The
  API refuses to start on the placeholder from the example file, and outside
  development on anything shorter than 32 characters.
- **`RS_DATA_KEY`** — the key the secrets kept in the database are encrypted
  under (targets' sign-ins, notification and tracker secrets, second-factor
  seeds). `openssl rand -hex 32`, a value of its own. Optional in this stack,
  where scans run inside the API process: unset, that key is derived from
  `RS_SECRET_KEY` as before, and the system check says that one secret does
  more than one job. Required where a separate worker runs
  ([Running scans in a separate worker](#running-scans-in-a-separate-worker));
  which process holds which key, and how a key is changed, is in
  `docs/guide/install.md`, *Keys*.
- **`RS_VENDOR_PUBLIC_KEY`** — the vendor Ed25519 **public** key (full PEM; two
  blocks while a key is rotated, and one more for a key of a second signature
  scheme). The running system verifies every bundle and license against it. It
  **refuses to start** on a placeholder or on the development key. See **Which
  key is trusted** below: an image built with the key inside ignores this
  variable.
- **`RS_SIGNATURE_SCHEMES`** — optional; the signature schemes everything the
  vendor signs must carry here. The default, `ed25519`, is what every release
  has asked for. See **Which signatures are required** below before changing
  it: a stricter value refuses what was signed before, the installed license
  included.
- **`POSTGRES_PASSWORD`** — the database's password, set when the database is
  first created (`openssl rand -hex 24`). Compose does not start without it;
  see **Database password** below for an install that already has a database.
- **`RS_ADMIN_EMAIL`**, **`RS_ADMIN_PASSWORD`**.
- **`RS_PUBLIC_URL`** / **`RS_COOKIE_SECURE`** — session cookies are marked
  Secure when the public URL is https; set `RS_COOKIE_SECURE` to `true` or
  `false` only to overrule that. Where they are Secure their names begin
  `__Host-` (`__Host-rs_session`): a browser keeps such a cookie only from
  an https page, for this host name alone, so another host of the same
  domain cannot plant one. On plain http the name stays `rs_session`, and
  nothing protects the cookie in transit. A placeholder or short `RS_ADMIN_PASSWORD` is
  not used, and no password is generated into the log: the api's log then
  says that there is no administrator yet, and §4 says how to create one.

`deploy/offline.env` holds secrets and is gitignored. Keep it `chmod 600`.

### Database password

Neither compose file has a database password of its own any more
(`RS_DB_PASSWORD` in the root `compose.yaml`, `POSTGRES_PASSWORD` here): the
one they used to fall back to, `riftscope`, is in the repository.

PostgreSQL sets the password once, when the data volume is first created;
changing the variable afterwards changes what RiftScope sends, not what the
database expects. So on an install that already has a database:

1. Put the password the database has now in the env file (`riftscope` if none
   was ever set) and start as before. The API and the worker log a warning at
   every start while it is the published one.
2. Change it in the database, then in the env file, then restart:

   ```bash
   docker compose exec db psql -U riftscope -d riftscope \
     -c "ALTER ROLE riftscope PASSWORD 'the-new-password'"
   # set RS_DB_PASSWORD (or POSTGRES_PASSWORD) to the-new-password in the env file
   docker compose up -d
   ```

The database is not published on the host by either compose file; the
password is what stands between it and anything else on the compose network.

---

## 4. Start

```bash
docker compose -f deploy/docker-compose.offline.yml up -d
```

The api container applies migrations, seeds the resolution library, then
serves. Reach the UI at `RS_PUBLIC_URL` (default `http://localhost:8080`).

The first administrator is created from `RS_ADMIN_PASSWORD` when it holds a
usable password (12 characters at least, not a placeholder or a common
password): remove the setting again afterwards. You are asked for a
password of your own at the first sign-in, which has to be within 72 hours
(`RS_TEMPORARY_PASSWORD_HOURS`; `docs/guide/install.md`, *Passwords*). Without
one, create the account by hand. The password is generated, shown once on
your terminal and written nowhere, the log included:

```bash
docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml \
  exec api python -m app.seed first-admin
```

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

A license is a signed JSON file carrying the organization, the **edition**
(Standard, Professional or Enterprise), the **term** (subscription, perpetual,
trial or engagement), the **limits** (tester seats, active targets, concurrent
scans, organizations), any **add-ons** (Mobile) and the **expiry**, with a
14-day offline grace window. Install it under **System → Licensing & Offline**,
or via the API:

```bash
curl -u "$ADMIN" -X POST http://localhost:8080/api/system/license \
  -F "file=@acme.riftlicense"
# or the same license as a key
curl -u "$ADMIN" -X POST http://localhost:8080/api/system/license \
  -F "key=RSK1-07RFY-M6TSW-…"
```

**Activation, online.** With `RS_UPDATE_SERVER_URL` set to the vendor's Update
Server (https) and `RS_AIR_GAPPED` not set, the same page has **Activate
online**: RiftScope registers this installation and installs the bound license
the server answers with, verified locally like any license. It happens only
when an administrator presses the button, and it sends the license, the
installation ID and the RiftScope version.

**Activation, offline.** A license issued with activation required works for 30
days on an installation before it must be bound to it. On **System → Licensing &
Offline → Activate**, copy or download the activation request (`RSR1-…`, also
`GET /api/system/license/activation`) and send it to the vendor by any channel. The
vendor activates it on the Update Server and sends back an activation key; paste
it as above. Past the 30 days, an unactivated install runs as Community until the
key is in; nothing is lost.

Without a license in force (none installed, expired past its grace, or one that
does not verify) RiftScope runs as the free **Community** edition: 2 tester
seats, 5 active targets, 1 concurrent scan, built-in checks and watermarked
reports, with no definition updates. Safety controls and signing in are never
gated, and nothing that exists is taken away when a license lapses: limits stop
additions only.

- A refused action answers `403` with `code` `feature` (it names the feature and
  the edition that has it), `limit` (with `used` and `max`) or `entitlement`
  (a content bundle the license does not cover).
- **Bind a license to this installation** for air-gapped sites: the
  installation ID (`rsi_…`) is on **System → Licensing & Offline**; the vendor
  issues the license for it, and it is refused anywhere else.
- `GET /api/system/entitlements` shows what is allowed and how much of each
  limit is used.

The license is checked wherever work starts, not only where a plan is made:
planning, approving, a queued scan starting, a schedule firing and a retest. The
full model, the feature matrix and the license format are in
[`docs/licensing.md`](../docs/licensing.md).

---

### Which key is trusted

`api/app/offline/trust.py` decides, in this order:

1. **Keys built into the build** — every `*.pem` under `api/vendor-keys/`. They
   travel with the code into the image, and when there is one they are the
   **only** trust roots: `RS_VENDOR_PUBLIC_KEY` cannot add to or replace them, in
   any environment. Build release images this way, so an installation cannot be
   pointed at a key of its own and sign itself a license:

   ```bash
   cp vendor-license-public.pem api/vendor-keys/vendor-2026.pem
   docker compose -f deploy/docker-compose.offline.yml build --build-arg RS_RELEASE=1
   ```

   `RS_RELEASE=1` makes the build stop unless the image carries a vendor
   public key, no private key, not the development key, and none of the
   signing tools (`python -m app.offline.trust release-check`, which also
   runs on a built image). The release job builds this way. The signing tools
   (`api/tools`) are kept out of every image built from the repository root
   by `.dockerignore`.

2. **`RS_VENDOR_PUBLIC_KEY`** — used only when nothing is built in (a build from
   source).
3. **The development key** (`deploy/dev-keys/`, private half in the repository) —
   only with `RS_TRUST_DEV_VENDOR_KEY=true`, only when `RS_ENV` is a development
   environment, never beside built-in keys.

With no key at all, nothing verifies: no license installs, no bundle imports, and
RiftScope runs as Community. **System → Licensing & Offline** shows the trusted
keys and where each comes from.

### Which signatures are required

A signature says which scheme it was made with, and `RS_SIGNATURE_SCHEMES`
says which schemes a file must be signed with to be taken: a content bundle,
a definition package, an update, the update catalog, a revocation list, a
license. RiftScope knows two schemes:

| Name | Algorithm | Provided by |
|---|---|---|
| `ed25519` | Ed25519 (RFC 8032) | the `cryptography` library the API is built with |
| `ml-dsa-65` | ML-DSA-65 (FIPS 204), a post-quantum scheme | the same library |

| `RS_SIGNATURE_SCHEMES` | What is taken |
|---|---|
| `ed25519` (the default) | What every release has taken. A file that also carries an ML-DSA-65 signature is taken too; that signature is checked when the installation trusts a key of that scheme, and never counts in place of the Ed25519 one |
| `ed25519,ml-dsa-65` | Only what carries a valid signature of **each** scheme, by two keys, over the same bytes. Both must hold |
| `ml-dsa-65` | Only what carries a valid ML-DSA-65 signature |

Before a stricter value is set:

1. The installation must trust a vendor key of each scheme named: a file in
   `api/vendor-keys/` for a release image, or one more PEM block in
   `RS_VENDOR_PUBLIC_KEY` for a build from source. `python -m
   app.offline.hierarchy status`, run in the API container, prints each
   trusted key with its scheme, the schemes required, and any required
   scheme no trusted key is of. `GET /api/system/offline` answers the same
   (`vendor_keys[].scheme`, `signature_schemes`,
   `signature_schemes_without_key`); the *Licensing & Offline* page does not
   show these yet.
2. The vendor must have issued the license, and must issue bundles and
   packages, signed with each scheme. What was signed with Ed25519 alone is
   refused from then on, and the message says that the setting is the only
   reason. The installed license is read again under the new setting: one
   with fewer signatures stops being valid, and the installation runs as the
   Community edition until a license with each signature is installed.
3. A license goes in as a **file**. The pasted license key (`RSK1-…`) has
   room for one Ed25519 signature and carries no other.
4. Give the same value to every service that has `RS_VENDOR_PUBLIC_KEY` (the
   API and, where one runs, the scan worker).

A name RiftScope does not know, or an empty value, stops the API from
starting, with the name in the message. A file signed with a scheme this
version does not know is refused whole: upgrade RiftScope before the vendor
starts signing with a newer scheme. A revocation list that was taken stays in
force when the setting is made stricter later.

Role keys follow their root: an ML-DSA-65 root endorses ML-DSA-65 role keys,
an Ed25519 root Ed25519 ones, never one the other
(`docs/adr/0030-crypto-agility.md`).

---

## 6. Install / update content bundles

Definitions arrive in one of two ways, and both end in the same per-package
install with the same checks:

- **By file**: a bundle from the vendor's Update Server, imported here. Works
  air-gapped. The rest of this section is about it.
- **Online**: from the vendor's Update Server, on an install that is not
  air-gapped and has `RS_UPDATE_SERVER_URL` set: when an administrator presses
  **Check for updates** under **System → Licensing & Offline**, or by itself
  once an administrator has switched **automatic** updates on (both below).

A bundle is a dated, Ed25519-signed `tar.gz` from the vendor's Update Server.
There are two formats, and the same import takes either:

- **A package bundle (v2)** carries *definition packages*, each with its own
  version and signature: `cve-db`, `nuclei-templates`, `web-rules`,
  `probe-lists` and `apk-rules`. It is built for one license and installs only
  under that license. Each package installs or is refused **on its own**, and
  the import says which and why (see below).
- **A v1 bundle** (`manifest.json` + detached `manifest.sig` + `content/`)
  carries the CVE feed and the Nuclei templates under one version, and installs
  whole or not at all.

Import it under **System → Licensing & Offline**, or:

```bash
curl -u "$ADMIN" -X POST http://localhost:8080/api/system/bundles \
  -F "file=@riftscope-2026.10.27.riftbundle"
```

Import **verifies the signature** against the vendor public key, checks the
schema version is supported, re-hashes every content file (tamper detection),
and **refuses downgrades** below the installed version. It also needs a license
that includes definition updates (Standard or above), and a bundle made after
the license's update end date (`updates.until`, else its expiry) is refused:
definitions freeze, they are not removed. The verified content is
written to the `offline-data` volume and recorded as the active bundle.

**Package bundles.** The same checks apply to the bundle's index and then to
every package in it. A package is refused, and the release in use stays in use,
when: this RiftScope does not read that package yet (`unsupported`:
`remediation-kb`, `taxonomy`); its signature or hash is wrong; the vendor
withdrew that release (`revoked`); it needs a newer RiftScope (`engine`,
`schema`); it was released after the license's update end (`entitlement`); a
newer release of it was installed before (`downgrade`); or its content cannot
be read (`validation`). The bundle also carries the vendor's list of withdrawn
releases: one that is in use is replaced by the newest release still kept
(the last four of each package are), or by what is built in.

Withdrawn releases are remembered, also those never installed here, so a
bundle made before a release was withdrawn does not install it afterwards. A
withdrawn release does not count as "installed before": when the vendor
withdraws the newest release, the one before it installs. A bundle may carry
the list of withdrawn releases and no package at all, when the vendor has
nothing to send in a withdrawn release's place. A v1 bundle carries no such
list; the Update Server names the release each of its files was made from, and
RiftScope stops using a file whose release it has since learned was withdrawn.

**Check for updates (online).** One press does what importing a package bundle
does, without the file (`api/app/offline/updates.py`):

1. registers this installation with the Update Server if it holds no instance
   token yet (the same registration **Activate online** makes; it takes one of
   the license's `max_instances` seats);
2. asks for the license again, so a renewal arrives without a file;
3. fetches the signed catalog: the newest release of each package this license,
   its channel and this RiftScope version may have, and the withdrawn releases;
4. downloads what is new, each file held to the size and hash the catalog
   lists. Where the catalog offers a **delta** from a release installed here
   (the vendor stores one next to each release, PKG-04), the delta is
   downloaded instead — for the daily CVE database that is megabytes, not
   hundreds — applied to the installed files, and verified exactly as the
   full package would be; if any of that fails, the full package is
   downloaded as before;
5. applies the withdrawals and installs each package as an import does, with
   every check above; and
6. reports the installed versions and any refusal codes.

The server is believed about nothing: the catalog must verify against a trusted
vendor key and name this license and installation, and every package carries
its own signature. A request carries the license ID, the installation ID and
its token, the RiftScope version, installed package versions, refusal codes
and whether the check was automatic. It never carries targets, hosts, scans,
findings or users.
An installation that was activated offline holds no token; the vendor releases
that activation before it can register online.

**Update modes.** How definitions are checked for is a setting on the same
page, under **Definition packages** (`GET`, `PUT /api/system/definitions/updates`;
`api/app/offline/agent.py`). Changing it needs `system:manage` and is audited
as `updates.settings`.

| Mode | What RiftScope asks of the Update Server for definitions |
|---|---|
| **Off** | Nothing. Definitions arrive as bundle files. **Check for updates** is not offered. |
| **Manual** | A check when an administrator presses **Check for updates**. What a new install does. |
| **Automatic** | That, and the same check every 6 hours (1 to 168, chosen with the mode) with nobody asking. |

An install that is air-gapped (`RS_AIR_GAPPED=true`) or has no
`RS_UPDATE_SERVER_URL` is **off** whatever was chosen: it makes no request, and
automatic cannot be switched on there. Automatic is never the default. An
administrator switches it on, after the page has said what will be sent and
when, and it needs a license that includes definition updates (Standard or
above). The page's opening text follows the mode: it says "only when an
administrator asks" only while that is true.

**Automatic updates.** With the mode on automatic, a release the vendor
promotes installs here within one interval, with every check a manual one
makes.

- **When.** The first check starts at the next tick after switching it on
  (`RS_SCHEDULE_TICK_SECONDS`, 30 seconds by default). After a
  check that worked, the next is one interval later, give or take a tenth, so
  installs do not all ask at the same minute. A check by hand counts: the
  interval starts again from it.
- **After a failure** (the server cannot be reached, it refuses, the catalog
  does not verify), the next automatic check is 5 minutes later, then 10, 20,
  40 and so on up to a day, give or take a fifth, and never sooner than the
  server's `Retry-After`. Nothing is retried in a loop. The first check that
  works ends the back-off. **Check for updates** is not held back by it.
- **Who.** Nobody: no user pressed anything. The releases and any renewed
  license an automatic check installs name no user, and its audit entries
  (`definitions.check`, `definitions.install`, `definitions.reject`,
  `definitions.revoked`, `license.install`) have no actor. Their details say
  `trigger: automatic` and `enabled_by`: the administrator who last changed the
  update settings. A check by hand is the administrator who pressed the button,
  as before.
- **Which process.** The one that executes scans, on the tick that fires scan
  schedules (`RS_SCHEDULE_TICK_SECONDS`): the **api** when
  `RS_SCAN_WORKER=embedded`, the **worker** when `external`. That process needs
  what the api needs for a check by hand: `RS_UPDATE_SERVER_URL` (and the same
  `RS_AIR_GAPPED`), the vendor key, the content volume, and a way out to the
  Update Server over HTTPS (see [Network posture](#network-posture)). The check
  runs in a thread of its own, so the kill switch and **Stop** reach running
  scans while it downloads.
- **One at a time.** However many api replicas and workers run, one check runs
  per deployment. The due check is claimed in the database (its row is locked
  and its next time moved on before the check starts, the way a scan schedule
  fires), and every check, manual or automatic, holds a PostgreSQL advisory
  lock from its first request to its report. A second **Check for updates**
  while one runs is answered `409`. Installing still takes the import lock, so
  a bundle import and a check do not race either.
- **What is kept.** The time, trigger, outcome and error of the last check,
  when a check last worked, and per package the last check, last success and
  last refusal. The page shows them under **Definition packages**: "Last
  checked … automatically · 1 package installed", or "Update failed: …" with
  the last successful check and when the next one is due. A check by hand is
  kept the same way. If the due check has not been taken for 15 minutes the
  page says it is overdue: the process that should make it is not running, or
  is not set up to reach the vendor.

A failed or refused update changes nothing in use: scans keep the definitions
they have.

What the packages change, and where it shows:

| Package | Becomes | Shown under |
|---|---|---|
| `cve-db` | the CVE feed the banner check and the APK analysis match against | Licensing & Offline |
| `nuclei-templates` | the Nuclei templates, unless an upload or `RS_NUCLEI_TEMPLATES_DIR` is in place: either is used instead, and the page says the vendor's set is hidden | Scan configuration → Nuclei templates |
| `web-rules` | the base security-header rules | Scan configuration → Header rules |
| `probe-lists` | the base probe lists, for each category it carries | Scan configuration → Probe lists |
| `apk-rules` | the title, CWE and OWASP category of the APK rules it names | Scan configuration → APK rules |

Scan configuration names the release each part comes from (`vendor ·
web-rules 2026.11.03.1`, or `built-in`). What an operator changed stays on
top: a header-rule field they changed is kept when the vendor updates the
rule, the other fields follow the update, and a field both changed is flagged
**Vendor changed since your override** with *Keep mine* / *Take vendor's*.
With no package installed, the rules built into the code apply, as before.

A package bundle is signed with the Update Server's **content** key. Where
that is not the license key, its public half must be in `api/vendor-keys/`
(or `RS_VENDOR_PUBLIC_KEY`) too, or the bundle is refused.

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

Production licenses come from the Update Server, which issues them from plans.
For development and tests, `tools/riftlicense.py` signs one directly:

```bash
uv run python tools/riftlicense.py issue \
  --key /path/to/vendor-private.pem \
  --org "Acme Corp" --edition professional --seats 10 --targets 250 \
  --add-ons mobile --expires 2027-01-01 -o acme.riftlicense

uv run python tools/riftlicense.py verify --pub vendor-public.pem acme.riftlicense
```

Without `--edition` it issues a license in the format that predates editions
(`--cap` and `--modules`).

`--activation-required` makes it one to activate. `riftlicense key FILE` prints a
license as a key, and `riftlicense activate --key … --license FILE --request
RSR1-… -o bound.riftlicense` binds it to an installation by hand.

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

The tools under `api/tools/` take the key either way (`--key`, or
`--sign-command` with `--public-key`), of either scheme, and take one key
per scheme to sign the same file twice:

```bash
python api/tools/riftbundle.py keygen --scheme ml-dsa-65 --out-dir keys
python api/tools/riftbundle.py pack --version 2026.12.12 \
    --key keys/vendor-private.pem --key keys/vendor-ml-dsa-65-private.pem \
    --nvd nvd-cve.json -o riftscope-2026.12.12.riftbundle
python api/tools/riftbundle.py verify --pub both-public-keys.pem \
    --schemes ed25519,ml-dsa-65 riftscope-2026.12.12.riftbundle
```

A KMS or HSM signs ML-DSA-65 the same way it signs Ed25519 here: the program
named by `--sign-command` answers with the signature (3,309 bytes, or their
base64), and the tool checks it against `--public-key` before using it.
Whether a given KMS or HSM offers ML-DSA-65 is that product's to say.

Operational notes:

- Rotation: trust the new key beside the old one (a second file in
  `api/vendor-keys/`, or a second PEM block in `RS_VENDOR_PUBLIC_KEY`), issue
  new bundles and licenses with the new key, and drop the old key once every
  install has them. Each signed artifact records the signing `key_id` (SHA-256 of the
  public key) in its manifest for audit.
- Access to the signing function should itself be logged in your KMS/HSM audit
  trail, independent of RiftScope's hash-chained audit log.

---

## Sign-in: single sign-on and a second factor

People sign in with a password, through OpenID Connect, or through SAML 2.0.
These are set in the environment; *Admin → Sign-in* shows them, and is where
an administrator gives roles by the provider's groups.

**A second factor.** Each person with a password can add a code from an
authenticator app from the account menu (*Second factor*); ten recovery
codes stand in for a lost phone, each used once. Wrong codes count towards
the same lock as wrong passwords (`RS_MAX_FAILED_LOGINS`,
`RS_LOCKOUT_MINUTES`). An account that has a factor is asked for its code
after single sign-on too.

**Limits on sign-in.** Failed attempts are counted twice, by account and by
client.

- **By account**: after `RS_MAX_FAILED_LOGINS` wrong passwords or codes
  (default `10`) the account is locked for `RS_LOCKOUT_MINUTES` (default
  `15`). It stops many guesses at one account.
- **By client**: after `RS_SIGN_IN_CLIENT_FAILURES` failed sign-ins from one
  address (default `30`) within `RS_SIGN_IN_CLIENT_WINDOW_MINUTES` (default
  `15`), that address is answered "Too many failed sign-ins from this
  network" until its oldest failure is older than the window. Every failure
  counts, whatever account it named and whether or not there is such an
  account, so one client that tries a common password against every account
  is stopped as well. An IPv6 client is counted by its /64. Sessions that
  are already open are not touched. An entry is written to the audit log
  each time a client is held. A wrong password or code at an account is in
  the audit log too; a failed sign-in at an address no account has, or at a
  locked or disabled account, goes to the API's own log (`docker compose
  logs api`) with the client's address, and is kept out of the audit log so
  that nobody can fill it from the sign-in page. What was typed is written
  nowhere.
- The count by client is kept in the API's memory: restarting the API
  forgets it. The address is the one the shipped web server saw: it writes
  it into `X-Real-IP` over whatever the client sent, and `X-Forwarded-For`,
  whose first entry the client writes, is not read. No shipped compose file
  publishes the API's own port. Keep it so: a client that reaches the API
  without passing the web server can name any address there and is not held
  by this limit (the lock by account still holds). Where another proxy
  stands in front and hands every request on from one address (some
  platforms do), everyone shares one count: set
  `RS_SIGN_IN_CLIENT_FAILURES=0` there, which switches this limit off, and
  limit by client at that proxy.
- **Someone locking a colleague out on purpose.** A person who knows an
  address can still lock that account by typing ten wrong passwords; the
  lock ends by itself after `RS_LOCKOUT_MINUTES`, and an open session keeps
  working through it. The limit by client holds one address to three such
  locks in a window with the defaults. Accounts that sign in through the
  identity provider only (`RS_PASSWORD_LOGIN_ENABLED=false`) cannot be
  locked this way.

**The ways in.** Every way a person or a program gets into RiftScope, and
what holds each:

| Way in | What it takes | What limits guessing |
|---|---|---|
| Password (`POST /api/auth/login`) | The address and the password; then the code where the account has a second factor | The lock by account and the limit by client, above |
| Second step (`POST /api/auth/login/second-factor`) | A six-digit code from the authenticator app, good once, or a recovery code, good once | The same two; the note between the two steps lasts five minutes |
| OpenID Connect, SAML | The identity provider's answer, checked by signature; then the account's code where it has a factor here | The provider's own limits |
| Personal API token (`Authorization: Bearer rs_…`) | A token of 256 random bits that a signed-in person made, shown once, kept as a hash, with an end date | Too long to guess; read-only unless made otherwise; refused on every route that needs a person |
| Agent endpoint (`/api/mcp`) | A personal API token, and the switch on *Admin → Agent access* | The same token; a limit of calls a minute for each token |
| Scan worker, callback listener | No sign-in to the API: each reaches the database with a role and password of its own | The database's own sign-in; not reachable from outside the stack |
| The server's shell (`docker compose exec api python -m app.seed first-admin`, `python -m app.seed temporary-password`, `python -m app.second_factor reset`) | A shell on the host | Whoever can run Docker on the host owns the installation; a new temporary password and a reset factor made this way are written to the audit log |

There is no self-service "forgot my password": an administrator sets a new
one (*Admin → Users*). It is temporary: the person must change it at the
first sign-in, and it is refused when it was not used within
`RS_TEMPORARY_PASSWORD_HOURS` (default `72`).

- **`RS_REQUIRE_SECOND_FACTOR=true`** — every account that has a password
  must set one up before it can do anything else. Accounts that sign in only
  through the identity provider are left to that provider's second factor.
  API tokens keep working; a new one is refused until the factor is set up.
- **`RS_SECOND_FACTOR_ROLES`** — the same, for the accounts of the roles it
  names only: a comma-separated list of `Admin`, `Lead`, `Tester`,
  `Developer`, `ClientViewer`. `.env.example` and
  `deploy/offline.env.example` name `Admin,Lead,Tester`, the accounts that
  run scans, approve them and manage the installation, so a new
  installation asks it of them from the first sign-in. The compose files
  pass the variable through and default it to empty: an installation from
  before this setting, and a Coolify deployment, require nothing until you
  set it. *Admin → System check → Second factor* says which of the three
  roles it is not required of and how many of their accounts have none. A
  name that is no role stops the API at start-up, so that a misspelt role
  is not an account left out silently.
- **`RS_STEP_UP_MINUTES`** (default `10`, from 1 to 1440) — deleting a
  project, granting the destructive-testing authorization and making an
  API token ask the person to confirm who they are when their sign-in is
  older than this: a code from the app or a recovery code; the password
  where the account has no factor; signing in again where the account has
  no password here. The confirmation gives that browser a new session and
  ends the one it had; the account's other sessions are untouched. It is a
  check that the person at the keyboard is the account's holder, and for an
  account without a factor it is the password again, not a second factor.
- **`RS_SESSION_TTL_MINUTES`** (default `480`) and
  **`RS_SESSION_IDLE_MINUTES`** (default `60`, from 1 to 10080) — a session
  ends eight hours after it began, and sooner when its holder has done
  nothing for an hour; a page that refreshes itself does not count as use.
  *Account menu → Sessions* lists a person's sessions and ends them; an
  administrator ends another account's under *Admin → Users* → *Sessions*
  (`docs/guide/install.md`, *Sessions*).
- **A lost phone and lost recovery codes**: *Admin → Users* → *Reset second
  factor*. A new password does not take the factor away. For the last
  administrator, whom nobody else can reset, from the server's shell:
  `docker compose exec api python -m app.second_factor reset <email>`
  (written to the audit log too).
- The factor's secret is encrypted with the data key (`RS_DATA_KEY`; where
  that is unset, a key derived from `RS_SECRET_KEY`). When the key is changed
  with the earlier one listed in `RS_DATA_KEY_PREVIOUS`, the factors keep
  working (`docs/guide/install.md`, *Keys*). Changed without that, recovery
  codes still work and every app's codes are refused until the factor is
  reset.

**OpenID Connect.** On when `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID` and
`RS_OIDC_CLIENT_SECRET` are set (authorization code flow with PKCE). The
provider's ID token is taken only when it comes from `RS_OIDC_ISSUER` and
is for `RS_OIDC_CLIENT_ID`; where it names several audiences, its
authorized party (`azp`) must be this client. Otherwise the sign-in page
says *Single sign-on returned an invalid token* and the API's log says
which of the two was wrong.

**SAML.** RiftScope is the service provider: it sends the browser to the
provider (HTTP-Redirect) and takes the provider's signed answer posted back
(HTTP-POST). It is on when the first three are set:

- **`RS_SAML_IDP_ENTITY_ID`** — the provider's entity id.
- **`RS_SAML_IDP_SSO_URL`** — its sign-in address for the HTTP-Redirect
  binding.
- **`RS_SAML_IDP_CERTIFICATE`** — its signing certificate, PEM, in double
  quotes in `.env`. Two PEM blocks while the provider changes certificates:
  an answer signed by either is taken. An expired certificate is refused.
- `RS_SAML_SP_ENTITY_ID` — RiftScope's entity id (default: the metadata
  address below); `RS_SAML_PROVIDER_NAME` — the button's label.
- `RS_SAML_EMAIL_ATTRIBUTES`, `RS_SAML_NAME_ATTRIBUTES` — the attributes read
  for the address and the name, comma-separated (default: the usual ones,
  `email`, `mail`, the `urn:oid` and Microsoft names); without one, a NameID
  that is an address.
- `RS_SAML_AUTO_PROVISION`, `RS_SAML_DEFAULT_ROLE` — as their OpenID Connect
  namesakes.

Give the provider `<RS_PUBLIC_URL>/api/auth/saml/metadata` (or its entity id
and the answer address, `<RS_PUBLIC_URL>/api/auth/saml/acs`, both shown on
*Admin → Sign-in*). The provider must sign the assertion or the whole
response with SHA-256 or newer, must not encrypt the assertion, and must
send a persistent NameID or the address (a transient one is refused). SAML
needs RiftScope on **https**: the answer is posted from the provider's site,
and browsers send RiftScope's request cookie with it only when it is marked
`SameSite=None`, which they accept only over https.

**Roles from groups** (*Admin → Sign-in*, for both providers): the claim or
attribute that lists a person's groups, and an ordered list of group → role
(and organization, for a client viewer or a pinned developer). At each
sign-in through the provider the first matching row decides; in none of the
groups, the person is refused. The last active administrator keeps the role.
The provider must put the groups in the ID token or the assertion: some send
the claim only for a scope of its own (`RS_OIDC_SCOPES="openid email profile
groups"`), and Entra ID only once its application is set to emit them.

## Backup, restore and upgrade

What an installation holds is in two places: the **database** (everything
RiftScope records) and the **content volume** (uploaded Nuclei templates,
content bundles, uploaded apps waiting for analysis). A third thing is not
data and matters as much: **the keys**. The data key (`RS_DATA_KEY`; where
that is unset, the key derived from `RS_SECRET_KEY`) encrypts the stored
credentials of targets, so a backup restored under another key has every
target's login unreadable, and every second factor's codes refused (recovery
codes still work). The key that signs the checkpoints of the audit log is
derived from `RS_SECRET_KEY`: under another key the earlier checkpoints are
reported as not signed here, until their key's fingerprint is listed in
`RS_AUDIT_CHECKPOINT_KEYS`. Retain the keys for as long as their backups
exist. Store them separately from the backups in a protected key store.

### Back up

From the directory the stack is started from:

```bash
deploy/backup.sh /srv/backups
```

It writes `/srv/backups/riftscope-<UTC time>/` with `database.dump.enc`
(`pg_dump`, custom format), `content.tar.gz.enc` and a `MANIFEST` (version,
database revision, the data key's identifier, checksums), and checks that
both can be read back. The two files are encrypted by the api container
under a key derived from the data key before they reach the backup
directory; the checksums are of the encrypted files. `--plain` after the
directory writes `database.dump` and `content.tar.gz` unencrypted, as
before, for a destination that encrypts by itself.
Scans may run meanwhile: the dump is one consistent moment, and a scan running
at that moment is restored as one that was interrupted. Run it on a schedule
(cron) and copy the directory off the host.

`RS_BACKUP_KEEP_DAYS=<days>` in the script's environment makes it remove,
after a good backup, the backups it made more than that many days ago from
the same directory (default 0: every backup is kept). Which ones is written
to the installation's audit log first; if that cannot be written, nothing is
removed and the script ends with status 4, the new backup made. Only
directories named `riftscope-<UTC time>` that hold a `MANIFEST` are touched.
A value that is not a number ends the script with status 2 before anything
is done. Copies kept off the host are yours to remove.

For the offline or the Coolify stack, say how the stack is addressed:

```bash
RS_COMPOSE="docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml" \
  deploy/backup.sh /srv/backups
```

### Restore

Into a running stack whose `RS_DATA_KEY` and `RS_SECRET_KEY` are the ones the
backup was taken under — the same installation, or a new one on another host:

```bash
deploy/restore.sh /srv/backups/riftscope-20261126T093516Z --yes
```

It **replaces** what is there: it checks the checksums and, for an encrypted
backup, that this installation holds its data key and that both files
decrypt from end to end; only then it stops the api (and the worker), empties
the database and loads the dump, replaces the content volume, and starts
them again. A backup from before backups were encrypted (`database.dump`,
`content.tar.gz`) restores as it always did. The api applies the migrations a newer version adds. A
backup from a *newer* version than the images that run is refused. Afterwards,
wait for [API readiness](#api-health-checks), sign in and open **Admin →
System check**. Retrieve a known report and check a known item on the
content volume against the copy you recorded before backup.

Rehearse a restore regularly on an isolated host with separate volumes and
no outbound access to production, including mail and webhooks. Restored jobs
can resume automatically. Before running the script, check the Docker context
and the project selected by `RS_COMPOSE`. Record the backup timestamp, time
to readiness and verification results. Dispose of the restored data and keys
securely when the rehearsal ends.

### Upgrade

1. Read `CHANGELOG.md` for the version you are going to: *Upgrading* names the
   migrations and any setting that changed.
2. `deploy/backup.sh` — and keep that backup until the new version has been
   used for a while.
3. Get the new version: released images (`ghcr.io/<owner>/riftscope-api:<version>`
   and `riftscope-web:<version>`), or the new source and `docker compose build`.
   Air-gapped: verify the new image file, then `docker load` it (§2).
4. `docker compose up -d`. The api applies the database migrations when it
   starts, then makes the scanner's and the callback listener's database
   accounts where their passwords are set; the worker starts beside it and,
   if it is first, is started again once the schema and its account are
   there. Scans that were running are marked *interrupted* and what they had
   found is kept; scans waiting in the queue start afterwards.
5. **Admin → System check**, and *About RiftScope* for the version and build.

To go back: start the previous version's images and `deploy/restore.sh` the
backup of step 2. A database a newer version has migrated is not opened by an
older one.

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
2. Start a worker from the same image: `python -m app.worker`. Give it the
   database account made for it and not the API's: set
   `RS_WORKER_DB_PASSWORD` for the api, which then makes the role
   `riftscope_worker` when it starts, and put that role and password in the
   worker's `RS_DATABASE_URL`. What the account cannot do is in
   `docs/guide/install.md`, *Database accounts for the scanner and the
   listener*. The root `compose.yaml` has it as the `worker` service, to copy.
3. If you use Nuclei templates or content bundles, mount the **same content
   volume** (`RS_OFFLINE_DATA_DIR`) in both containers — the api stores what you
   upload, the worker reads it when it scans. The worker also needs the same
   **`RS_DATA_KEY`** as the api (it decrypts stored target credentials), and
   `RS_OAST_KEY` where the callback listener is used. Do not give it
   `RS_SECRET_KEY`: it works without, and code that ran in it could then not
   sign anyone in; a worker that holds it says so in its log and in the
   system check. Where the stack ran before with one secret, set
   `RS_DATA_KEY` and run `python -m app.keys rotate` in the api's container
   before the first scan (`docs/guide/install.md`, *Keys*). It needs the same
   network reach to the authorized targets as the api had; the egress rules
   in [Network posture](#network-posture) now apply to the worker's
   container.
4. If you switch **automatic updates** on (§6), the worker is the process that
   makes the scheduled check: give it the api's `RS_UPDATE_SERVER_URL` and
   `RS_AIR_GAPPED`, and a way out to the Update Server. With several workers,
   one of them makes each check.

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
| `RS_SCAN_FULL_CRAWLS` | `true` | Whether a Full scan crawls (and renders, where a browser is installed) when whoever plans it says neither yes nor no. `false` keeps such a scan to the base address, as before. A Quick scan and a Focus scan never crawl unless asked to. |
| `RS_SCAN_REQUEST_LOG_DAYS` | `180` | How long the request log of a finished scan is kept. Every request a scan sends is a row; the hourly housekeeping removes the rows of scans that ended longer ago than this. `0` keeps them for good. A finding's kept request and answer are not part of the log and stay. |
| `RS_AUDIT_FORWARD_URL` | *(empty)* | A collector's HTTP input (a SIEM) to which the audit log is pushed once a minute, as lines of JSON with their hashes, oldest first; an entry is sent again until the collector answers 2xx. Empty: nothing is pushed. `docs/guide/install.md`, *Send the audit log to a SIEM*. |
| `RS_AUDIT_FORWARD_AUTHORIZATION` | *(empty)* | The value of the header that carries the collector's key (`Bearer …`, `Splunk …`). Kept out of every log, answer and record. |
| `RS_AUDIT_FORWARD_HEADER` | `Authorization` | The header that value goes in. |
| `RS_AUDIT_CHECKPOINT_KEYS` | *(empty)* | Fingerprints (SHA-256, hex, comma-separated) of earlier keys whose signed checkpoints of the audit log are accepted. Needed only after `RS_SECRET_KEY` was changed: the key that signs checkpoints is derived from it. `docs/guide/install.md`, *Signed checkpoints of the audit log*. |
| `RS_MIGRATION_DATABASE_URL` | *(empty)* | The owner's connection for the database migrations, where the application connects as a role of its own that cannot rewrite the audit log. Give it only to the step that runs the migrations. Empty: migrations use `RS_DATABASE_URL`. `docs/guide/install.md`, *A database role for the application*. |
| `RS_AUDIT_FORWARD_BATCH` | `500` | Entries a request carries. One run of the minute's housekeeping sends at most twenty requests. |
| `RS_AUDIT_FORWARD_ALLOW_HTTP` | `false` | Allow a collector over plain HTTP (one inside the network). |
| `RS_AUDIT_FORWARD_CA_FILE` | *(empty)* | A CA bundle for a collector whose certificate a private CA signed. |
| `RS_AUDIT_FORWARD_START` | `beginning` | Where a collector named for the first time (or a changed address) starts: `beginning`, the whole log, or `now`. |
| `RS_SCAN_DENIED_NETWORKS` | `auto` | Networks no scan of this installation may reach, whatever a project's Rules of Engagement switches say. `auto`: the installation itself, that is the loopback addresses of the process that scans and, in a container, the networks it sits on (where the database and the other services are); outside a container, the machine's own addresses. A list: CIDR blocks separated by commas, e.g. `auto, 10.0.0.0/8, fd00::/8`; a list without `auto` is that list alone. `none` (or empty) denies nothing: only for a lab whose targets run on the installation's own machine or Docker network. The ownership check obeys it too. A list that cannot be read refuses every address. The sample project's practice target is exempt from what `auto` adds. Admin → System check shows what is in force. |
| `RS_ENGINE_HOLD` | `auto` | Whether Nuclei and ZAP are held to the scope proxy by the kernel, not only told to use it. `auto`: each is started in a network namespace of its own that holds a loopback interface and nothing else, where the only way out is the scope proxy; a connection the engine opens by itself (IPv4 or IPv6) reaches nothing. This needs a host that lets an ordinary user make user namespaces, the same condition as the browser's sandbox (`RS_SECCOMP_PROFILE=./deploy/seccomp-chromium.json`); where the host refuses, the engines run as before and Admin → System check and the log say so. `required`: never outside one; where the host refuses, Nuclei and ZAP do not run and the scan says why. `off`: told only. Set on the processes that scan (the worker, and the API for retests). |
| `RS_SCAN_ALLOW_ENV_PROXY` | `false` | Whether a scan may go through an outbound proxy named in the environment of the process that scans (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`). Through one, a scan cannot hold its connection to the address it vetted — the proxy looks the name up again — so by default such a request is refused and the scan says so. Prefer `NO_PROXY` for the targets. |
| `RS_SCAN_POLL_SECONDS` | `2` | How often the executor looks for queued scans, stop requests and the kill switch. This is the worst-case delay before a Stop or the kill switch reaches a scan run by the worker. |
| `RS_SCAN_SSH_IDENTIFICATION` | `false` | A port scan sends nothing: it opens a connection, listens and closes. For the report's cryptographic inventory an SSH service is given one more connection, and the algorithm lists it sends unasked are read. A server that lists them only after the client's identification line (OpenSSH does) is listed as not read. `true` sends that one line (`SSH-2.0-RiftScope…`) to a service that announced itself as SSH and did not list them unasked; nothing follows it, no key exchange is begun and no login is tried. With it on, a plan with a port scan says so where it says what the connections send. |
| `RS_SCHEDULE_TICK_SECONDS` | `30` | How often due schedules are checked. |
| `RS_SCAN_SIGNAL_GRACE_SECONDS` | `60` | When the executor has not managed to read the kill switch and stop requests for this long (the database is unreachable, its loop is stuck), it ends the scans it is running itself; what they found is kept. `0` switches this off. |
| `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS` | `90` | An executor that has not reported for this long is taken for lost: the scans it had claimed are closed out as *failed — interrupted*, with what their finished stages had found, and their slots and targets are free again. Must stay above `RS_SCAN_SIGNAL_GRACE_SECONDS`. |
| `RS_SCAN_SHUTDOWN_GRACE_SECONDS` | `20` | On `SIGTERM` the executor asks its running scans to end and waits this long for them to store what they found. Give the container at least this much to stop (`stop_grace_period`). |
| `RS_SIGN_IN_CODE_WAIT_SECONDS` | `600` | How long a scan waits each time its sign-in asks for a code a person types on the scan's page (a code sent by SMS or e-mail). With no code by then the sign-in fails, and the scan with it. Between 30 and 3600. The scan's own time limit and a Stop end the wait sooner. |
| `RS_SCAN_APPROVAL_MAX_AGE_HOURS` | `24` | An approved scan that has waited in the queue longer than this is not started: it is *blocked* as approved too long ago, and is planned again. `0` switches this off. |
| `RS_SCHEDULE_MISFIRE_GRACE_HOURS` | `6` | A scheduled run found later than this (the executor was down) is recorded as missed and not started; the schedule moves to its next time. A schedule with a shorter interval uses its interval. `0` switches this off. |

Things to know:

- The executor refuses to start with settings under which a scan could
  outlive its row: `RS_SCAN_SIGNAL_GRACE_SECONDS=0` with an external worker, or
  a grace (or five polls) that is not shorter than
  `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS`. A worker also refuses to start while
  another live worker reports under its `RS_SCAN_WORKER_ID`.
- A worker whose loop breaks drains its scans and exits with status 1: give it
  a restart policy (the compose file does).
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

## API health checks

| Public GET | Use | Success |
|---|---|---|
| `/api/live` | Process liveness and restart decisions | The API event loop answers HTTP without needing a database connection. |
| `/api/ready` | Start serving traffic | The API obtains a pooled connection, sees a writable PostgreSQL session and can read the users table. |
| `/api/health` | Existing monitors and UI | Same check as `/api/ready`, preserving the original `{"status":"ok"}` response. |

All three bypass the request queue. Compose waits for readiness before starting
the web service. To monitor a running installation, use a separate readiness
probe at the load balancer. Allow at least three seconds per probe.

If readiness returns 503 while liveness returns 200, take the instance out of
rotation. Check database connectivity, pool pressure, migration locks and
whether the instance is connected to a read-only replica. The API waits up to
two seconds per database check. Concurrent probes share the check, and if a
connection stalls further probes return 503 until it finishes. Restore traffic
after readiness recovers. Check executor availability separately with the
[scan monitor](#watching-it).

## Capacity of the API process

One API process serves a limited number of requests at a time, and the rest
wait their turn. A request that has waited `RS_REQUEST_QUEUE_SECONDS` is
answered `503` with `Retry-After`, so a server that is asked for more than it
can do says so at once, keeps answering `/api/live`, and is back to normal
the moment the load is. (Before this limit an overloaded API stopped answering
altogether: see [the load test](../docs/load-test-2026-11-13.md).)

| Setting | Default | Meaning |
|---------|---------|---------|
| `RS_MAX_CONCURRENT_REQUESTS` | `16` | Requests one API process serves at once (1–32). The API does not start if this is not smaller than the two pool settings added together. |
| `RS_REQUEST_QUEUE_SECONDS` | `10` | How long a request waits for its turn before it is answered `503`. |
| `RS_DB_POOL_SIZE` | `10` | Database connections a process keeps open. |
| `RS_DB_MAX_OVERFLOW` | `20` | Further connections it may open under load, and closes again. |

Things to know:

- Every process has a pool of its own: each API process, and the scan worker.
  With the defaults that is up to 30 connections each, so PostgreSQL's
  `max_connections` (100 unless you changed it) covers the worker and two API
  processes. Lower the pool settings, or raise `max_connections`, before you
  run more.
- One process uses one CPU core. To serve more people, run more API containers
  behind the web container, with `RS_BACKGROUND_JOBS=false` on all but one of
  them, so the notification sender and the hourly sweep run once.
- A `503` from this limit is a sign to add capacity, not an error in the
  request: the web app tries a failed read once more by itself.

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

## Rendering crawl

A crawl can open each page in Chromium as well (`Render pages in a browser` in
the Run scan dialog), so that a JavaScript application's links and the calls
its scripts make are found. Both api images already carry Node, Playwright and
Chromium for PDF reports; nothing is installed for this.

- **What is sent.** Chromium is given no way out: its only proxy accepts a
  connection and closes it. Every request a page makes is intercepted, asked of
  the scan (same origin, GET/HEAD/OPTIONS only, excluded paths, rate, request
  budget), and — when allowed — made through the scan's scope proxy and logged
  in the scan's request log. Scripts a page loads from another host are not
  fetched, so a page that depends on a CDN may not come up; the crawl says how
  many were held back.
- **The sandbox.** The pages are the target's and their scripts run in a
  browser inside the executor's container. Chromium walls those pages off
  with its own sandbox, which needs user namespaces — and Docker's default
  seccomp profile refuses them.
  [`seccomp-chromium.json`](seccomp-chromium.json) is Docker's default profile
  (moby v28.0.0) with those two calls, `clone` and `unshare`, allowed; nothing
  else in it is changed. The api and the worker are given it:
  - the root `compose.yaml` reads `RS_SECCOMP_PROFILE`, which `.env.example`
    sets to `./deploy/seccomp-chromium.json`;
  - `docker-compose.offline.yml` uses the copy beside it in `deploy/`;
  - `docker-compose.coolify.yml` leaves it to you, because Coolify starts the
    stack without the repository beside it: switch on *Preserve Repository
    During Deployment* and set `RS_SECCOMP_PROFILE=./deploy/seccomp-chromium.json`.

  A path that does not exist where the stack is started stops the deploy
  ("opening seccomp profile failed"); `RS_SECCOMP_PROFILE=builtin` is Docker's
  own profile. Allowing user namespaces to a container is what the default
  profile withholds on purpose: they have been a way into kernel bugs. The
  trade is that against a browser with no sandbox at all.

  What happens where the host still refuses the sandbox (no profile, or a host
  that forbids unprivileged user namespaces altogether) is `RS_RENDER_SANDBOX`:

  | Value | The scan's browser |
  |---|---|
  | `auto` (default) | starts with its sandbox; where the host refuses, without it. It asks once per process. |
  | `required` | never runs without it: it does not start, and the crawl, the input tests and a browser sign-in say so. |
  | `off` | never tries the sandbox. `RS_RENDER_NO_SANDBOX=true`, the older switch, means the same. |

  Without the sandbox, a flaw in the browser is a flaw in that container —
  which, where scans run inside the API process, holds the database's owner
  account and every key. Prefer the separate worker
  (`RS_SCAN_WORKER=external`) for it, with `deploy/worker-egress.sh` in
  place: it holds the data key and a narrower database account, and not the
  key that signs sessions. **Admin → System check** says, for each process that starts a
  browser, whether it starts and whether with its sandbox; so does
  `GET /api/system/checks`.
- **Signing in.** A target whose login method is *Sign in with a browser*
  is signed in to by this browser too — for a scan, and for **Test login**
  on the API host. It is the one thing for which the browser sends a POST,
  and the only time it may reach a host other than the target's: the
  sign-in hosts its login names, for the login alone. Without a browser on
  the host that runs the scan, such a scan fails at its login and says so.
  The browser finds the user name and password fields by looking. Where a
  login page offers more than one way in and shows its password form only
  once that way is chosen (a *Credentials* or *Email* tab beside single
  sign-on), it clicks that choice first, once. It never clicks a choice that
  names single sign-on, a provider, signing up or a forgotten password. A
  login it still cannot find can be recorded (*Recorded login*).
- **Typing and submitting.** The same browser is used by the input tests:
  to ask a page what its script says of a value, and to see the request a
  script-sent form makes. For both it fills a form and submits it — and
  nothing it submits is sent: while a page is being asked, every request it
  makes is stopped in the browser; a captured request is stopped like every
  request that is not a GET, and the scan's own client sends it, under the
  scan's own rules, where the plan and the authorization allow.
- **Cost.** A rendered page may make up to 40 requests of its own; the plan's
  estimate allows for all of them and they count against the request budget.
  Allow about 400 MB of memory for the browser while a crawl renders.

## The sample project (a practice target)

A new install shows nothing until a project has a signed Rules of Engagement
and a target whose ownership is proved. The sample project is a way to see a
scan and its findings before that: one project, made by RiftScope, around a
**practice target** that runs inside the install. The practice target is a
small application that is vulnerable on purpose (`tools/benchmark/standin`),
the `practice` service of `compose.yaml`. It is off unless asked for:

```bash
docker compose --profile practice up -d
```

with `RS_PRACTICE_TARGET_URL=http://practice:8000` in `.env`. A Lead or an
Admin then finds *Create the sample project* on Home while there is no
project yet, and *Remove the sample* on Home and on the project once it
exists.

| Variable | Default | What it does |
|---|---|---|
| `RS_PRACTICE_TARGET_URL` | *(empty)* | The practice target's address as the api and the worker reach it. Empty: no sample project is offered. It must be inside the install: a service name without a dot, or a loopback or private address. Anything else is not taken, and an Admin is told so on Home. |

What the sample project is, and is not:

- It has **no Rules of Engagement and no ownership proof**. In their place
  the gate asks that its target be the practice target at the address
  configured now. Clear or change the setting and nothing of the sample
  runs. A target verified this way is refused in every other project.
- It holds **one target**. No target can be added to it, it cannot be
  edited, it takes no RoE, and so it can never be granted destructive
  testing. Its window is 30 days from the moment it is made; remove it and
  make it again for another.
- It is **no client's**: marked *Sample*, left out of the license's counts of
  targets and organizations, and no report is generated from it. Its
  findings do appear in the Findings list and in Home's counts while it
  exists.
- Making and removing it are written to the audit log
  (`sample.create`, `sample.delete`), by a signed-in person, not an API
  token.

How the practice target is kept inside the install: no port is published;
its network (`practice`) is internal, with no route out, and holds only it,
the api and the worker; it is started with `STANDIN_NO_FETCH=1`, so the one
weakness that would make it fetch an address is off; its file system is
read-only, it runs as its own user with no capabilities, and it keeps its
data in memory. **Do not publish a port for it or attach it to another
network.** It answers anyone who can reach it with real weaknesses (a file
read, an injection into its own in-memory database). Stop it when it has
served: `docker compose --profile practice stop practice`.

## Callback listener (out-of-band checks)

The out-of-band check hands the target an address and listens for a request
to it: that is how a server that fetches what it is handed (server-side
request forgery) is found when its answer gives nothing away. The address is
the callback listener's — `python -m app.oast`, the `callback` service of
`compose.yaml`:

```bash
docker compose --profile callback up -d
```

| Variable | Default | What it does |
|---|---|---|
| `RS_OAST_PUBLIC_URL` | *(unset)* | The listener's address **as the targets reach it**, e.g. `http://10.20.0.5:8787`. Set it for the api, the worker and the listener. Unset, no out-of-band check is planned. |
| `RS_OAST_PORT` | `8787` | The port the listener is published on. |
| `RS_OAST_BIND_HOST` | `0.0.0.0` | Where the listener binds, when it is run outside compose. |
| `RS_OAST_GRACE_SECONDS` | `6` | How long a scan waits after its last probe for a callback. |
| `RS_OAST_DNS_ZONE` | *(unset)* | A zone delegated to the listener, e.g. `oast.example.com`. Set it (with the answer below) for the api, the worker and the listener: the listener then answers DNS for the zone, and a probe hands the target a name under it. Unset, callbacks are HTTP only. |
| `RS_OAST_DNS_ANSWER` | *(unset)* | The IPv4 address every name under the zone resolves to: the listener's, as the targets reach it. |
| `RS_OAST_DNS_PORT` | `53` | The port the DNS responder listens on (UDP and TCP). In compose it listens on 5353 inside the container, published as `RS_OAST_DNS_PUBLISH` (8053 unless set; 53 for a delegation). |
| `RS_OAST_DNS_BIND_HOST` | `0.0.0.0` | Where the DNS responder binds. |

- **It must be reachable from the targets**, not from the testers: put it on
  the network the targets are on, and open that one port to them. It needs
  the database and **`RS_OAST_KEY`** (its tokens are signed with it; the api
  and the scanner hold the same value), and no route to the targets itself.
  Give it nothing else: outside development it does not start if it finds
  `RS_SECRET_KEY` or `RS_DATA_KEY` in its environment. Its database account
  is `riftscope_callback`, which the api makes when
  `RS_CALLBACK_DB_PASSWORD` is set and which reaches the three callback
  tables only. Where `RS_OAST_KEY` is unset in the api and the scanner, the
  tokens are signed with a key derived from `RS_SECRET_KEY` as before, which
  a listener that must not hold that key cannot check: set `RS_OAST_KEY`.
- **What it does.** Every request is answered with the same two bytes. A
  request whose path carries a token this installation made is written down
  (time, source address, method, path, User-Agent); anything else is answered
  and forgotten. It reads no body and serves no file. A token keeps five hits,
  hits are kept a week, and at most 600 are written a minute.
- **Callbacks by DNS.** A server that resolves the name it was handed but is
  kept from connecting out is heard only by DNS. Delegate a zone to the
  listener — at the parent zone, an `NS` record for `oast.example.com`
  pointing at a name whose `A` record is the listener's address — set
  `RS_OAST_DNS_ZONE` and `RS_OAST_DNS_ANSWER`, and publish port 53 (UDP and
  TCP) of the `callback` service (`RS_OAST_DNS_PUBLISH=53` in compose, where
  it is otherwise published on 8053). A probe then carries
  `http://<token>.oast.example.com:8787/c/<token>`: whoever fetches it looks
  the name up first, and the lookup is written down as a callback of its
  own. Where `RS_OAST_PUBLIC_URL` is an `https` address, the certificate in
  front of the listener has to cover the names under the zone
  (`*.oast.example.com`), or only the lookup will be heard.
- **What the DNS responder does.** It answers for its zone and nothing else:
  every name under the zone resolves to `RS_OAST_DNS_ANSWER`, a question for
  any other name is refused, and it never asks anybody else (no recursion).
  A question over 512 bytes, or anything that is not one well-formed
  question, is dropped; no answer is more than about a hundred bytes larger
  than its question. One source address is answered twenty times a second.
  Only a name that carries a token this installation made is written down.
- **What a lookup is worth.** It shows that the value reached something that
  resolves names: the application's server as a rule, sometimes a mail
  filter or a log pipeline that reads what the application was sent, and the
  lookup comes from a resolver, not from the target. So a probe that was only
  looked up is filed as a **lead** (low confidence) for a person to confirm;
  one that was also fetched is the finding it always was.
- **Late callbacks.** What each address was for (the scan, the target, the
  place it was handed over at — no value, and masked as the request log is)
  is kept as long as the hits are. A callback that arrives after its scan
  has ended is filed by the API's housekeeping within a minute: a new
  finding at that place, or the lead already there raised, with evidence
  that says it came after the run, when, and from what address. A callback
  for a token nobody has a record of is counted and files nothing.
- A scan plants an address only while the listener has reported in the last
  75 seconds; otherwise the check says it did not run, and why. A name under
  the zone is handed over only while the listener reports that it answers
  DNS; otherwise the listener's own address is, as before.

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
  RiftScope's. `compose.yaml` names a release of it (`v4.6.6`), not `latest`:
  an image that analyses what is uploaded should change when you decide it
  does. `RS_MOBSF_IMAGE` names another.
- **Resources.** One deep analysis runs at a time per executor. Decompiling a
  large app takes a few minutes and up to `RS_APK_DECOMPILE_MEMORY_MB` (2048)
  of heap; a MobSF scan of a 190 MB app took about a minute and a half on four
  cores. `RS_MOBSF_TIMEOUT_SECONDS` (1800) and `RS_APK_DECOMPILE_SECONDS` (900)
  bound them.
- **The AI review and a hosted model.** With the built-in proposer or a
  self-hosted model, every upload is reviewed and the proposal waits in the AI
  Console. With a hosted model (`RS_AI_MODE=hosted`) decompiled code would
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
- **The engines are held to the scope proxy where the host allows it.** With
  `RS_ENGINE_HOLD=auto` (the default) Nuclei and ZAP are each started in a
  network namespace of their own: a loopback interface, no route, and one
  port on which the scope proxy answers. What an engine sends past its proxy
  setting then goes nowhere, over IPv4 and IPv6 alike, without a firewall
  rule and without knowing the target's addresses. It needs what the
  browser's sandbox needs (user namespaces: `RS_SECCOMP_PROFILE`, see "The
  sandbox"). Admin → System check has a row, *Engines held to the scope
  proxy*, that says whether it is in force on each process that scans, and a
  scan's details say of each engine run that it was started that way. Set
  `RS_ENGINE_HOLD=required` where an engine must never run without it. It
  holds the engines' processes only: the built-in checks and the scan's
  browser send through RiftScope's own client, which is the scope check. The
  firewall below holds the whole container, and is still worth having.
- **Hold the external engines to the scope proxy at the network layer.** Nuclei
  and ZAP are other people's programs. RiftScope hands Nuclei only templates
  that speak HTTP alone (a template with an `http:` and a `tcp:` block would
  otherwise send the second straight out, past the proxy), but a firewall does
  not depend on knowing every such behaviour. Where the engines run (the
  `worker`, or the `api` without one), allow outbound connections only to the
  authorized targets. `deploy/worker-egress.sh` does that for the worker's
  container with Docker's own `DOCKER-USER` chain:

  ```bash
  sudo deploy/worker-egress.sh allow 203.0.113.10 198.51.100.0/24   # the targets' addresses
  sudo deploy/worker-egress.sh show    # exit 1 when the worker is not held
  sudo deploy/worker-egress.sh off
  ```

  The container keeps its own Docker networks (the database, the api, MobSF)
  and loses everything else that is not named. This matters for one thing
  seen with Nuclei 3.11.1: a template that asks for pipelined requests is
  sent on connections Nuclei opens itself, not through the proxy. RiftScope
  does not hand such a template over; the firewall does not need to know.
  For a target that is a network range, name the range (`allow 10.0.0.0/24`).
  The rules are for the address the container has now: run `allow` again
  after anything that recreates it (the script's header says more), and name
  the Update Server's address too if this worker checks for updates by itself.
- Terminate TLS in front of `web` (reverse proxy or the host) and set
  `RS_COOKIE_SECURE=true`; `web` then sends `Strict-Transport-Security`
  whenever the proxy says the request came over https. Or let the stack end
  TLS itself: `deploy/docker-compose.tls.yml`, an overlay for the root
  `compose.yaml`, makes `web` listen with TLS 1.2 and 1.3 only and holds the
  database to TLS connections whose certificate the api, the scanner and the
  listener check (`docs/guide/install.md`, *TLS inside the stack*). The api
  and the scanner still reach MobSF over plain HTTP, on a network that holds
  only those services.
- Content and entitlement never require egress, with these exceptions, all to
  `RS_UPDATE_SERVER_URL` over HTTPS when it is set and the install is not
  air-gapped: **Activate online** and **Check for updates**, which an
  administrator starts by hand and the **api** makes; and, only once an
  administrator has switched **automatic updates** on (§6), the same check on
  a schedule, made by the process that executes scans (the `worker`, or the
  `api` without one). If you hold the worker to its targets with a firewall
  and want automatic updates, allow it that one host as well, or leave the mode
  on manual. Otherwise, if the host sees RiftScope attempting any connection
  other than to a declared target, treat it as a signal worth investigating.
```
