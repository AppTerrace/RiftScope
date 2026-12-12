# Licensing

RiftScope is licensed by **edition**, **term** and a small set of **limits**. A license is a
vendor-signed file that is verified offline. The Update Server (AppTerrace/UpdateServer)
issues licenses; RiftScope enforces them. This document is the contract between the two.

## 1. Model

| | Community | Standard | Professional | Enterprise |
|---|---|---|---|---|
| License | none | signed | signed | signed |
| For | evaluation, a single tester | one in-house team testing its own apps | consultancies, security teams serving several clients or units | regulated, large, multi-site or air-gapped organizations |
| Price unit | free | tester seat per year | tester seat per year | tester seat per year or site; perpetual available |
| Tester seats (default) | 2 | 5 | 10 | unlimited |
| Active targets (default) | 5 | 50 (10 per seat) | 250 (25 per seat) | unlimited |
| Concurrent scans (default) | 1 | 2 | 4 | unlimited |
| Organizations (default) | 1 | 1 | unlimited | unlimited |

**Terms** say how long the right to use lasts:

| Term | Meaning |
|---|---|
| `subscription` | Use and updates until `expires_at` (14 days of grace). The default. |
| `perpetual` | Use never ends. Updates run until `updates.until` (maintenance). `expires_at` is `2999-12-31`. |
| `trial` | A short evaluation, normally 30 days, of any edition. Reports are watermarked. |
| `engagement` | A short paid license, normally 30 or 90 days, for one assessment. Replaces per-scan pricing. |

**Add-ons** extend an edition. The only one today is `mobile` (APK analysis), sold with
Standard and Professional and included in Enterprise.

### Principles

1. **Safety is never gated.** The authorization gate, ownership verification, rules of
   engagement, scope enforcement, the kill switch, Stop, revoking verification and the audit
   log work the same in every edition and every license state.
2. **Signing in is never gated.** Password and SSO login work in every edition.
3. **Nothing that exists is taken away.** Gates apply to starting new work and adding
   capacity. Data stays readable and exportable whatever the license says, and existing
   users, targets, tokens and channels keep working.
4. **Detection content is not tiered.** Every edition that receives updates receives every
   package of its modules, urgent releases included.
5. **The license decides, configuration does not.** No environment variable turns
   enforcement off.

## 2. Features

Each gated capability has a stable key. RiftScope's matrix is `api/app/entitlements.py`.

| Feature | Gates | Community | Standard | Professional | Enterprise |
|---|---|---|---|---|---|
| `scan` | Planning and running scans, retests | ✓ | ✓ | ✓ | ✓ |
| `reports` | Generating reports | ✓ | ✓ | ✓ | ✓ |
| `reports.unwatermarked` | Reports without the edition watermark | | ✓ | ✓ | ✓ |
| `scan.authenticated` | Target credentials, Test login, authenticated scans | | ✓ | ✓ | ✓ |
| `scan.nuclei` | The Nuclei engine and template uploads | | ✓ | ✓ | ✓ |
| `scan.zap` | ZAP passive scans | | ✓ | ✓ | ✓ |
| `scan.destructive` | Destructive-testing authorization and destructive scans | | ✓ | ✓ | ✓ |
| `scan.schedules` | Scheduled scans | | ✓ | ✓ | ✓ |
| `api_tokens` | Creating API tokens | | ✓ | ✓ | ✓ |
| `agent_access` | Agent access: turning it on, and every request to its endpoint (`/api/mcp`) | | ✓ | ✓ | ✓ |
| `notifications` | Creating and changing notification channels | | ✓ | ✓ | ✓ |
| `content.updates` | Importing definition bundles | | ✓ | ✓ | ✓ |
| `focus` | Spec documents, function catalogs, Focus scans | | | ✓ | ✓ |
| `trackers` | Jira and GitHub issue sync | | | ✓ | ✓ |
| `ai.models` | Model-backed AI proposals (the built-in proposer is always available), and Ask: a question about a project answered by a model | | | ✓ | ✓ |
| `sso.provisioning` | Creating users on their first SSO login | | | ✓ | ✓ |
| `client_portal` | Client viewer accounts | | | ✓ | ✓ |
| `mobile` | Mobile app targets: APK uploads and analysis | | add-on | add-on | ✓ |

A `trial` term removes `reports.unwatermarked` whatever the edition.

**Modules** are the coarse grouping that older RiftScope builds and the Update Server's
catalog understand. The issuer derives them from the features:

| Module | Present when the license has |
|---|---|
| `scanning` | `scan` (every edition) |
| `reporting` | `reports` (every edition) |
| `focus` | `focus` |
| `mobile` | `mobile` |

## 3. Limits

| Limit | Counts | Checked when |
|---|---|---|
| `seats` | Active users whose role can run scans: Admin, Lead, Tester. Developers and client viewers are free. | A user is created, activated or given a seat role. The first administrator is always created. |
| `active_targets` | Targets, mobile apps included, in projects that are not closed. A closed project can never be reopened, so closing one frees its targets. | Targets are added, one at a time or in bulk, and when an app is uploaded. |
| `concurrent_scans` | Scans running at once. | The dispatcher starts at most `min(Scan configuration, license)`. |
| `organizations` | Organizations. | An organization is created. |

`0` means unlimited. A limit only stops additions: an install that is over a limit (after a
downgrade, say) keeps everything it has.

## 4. License file

The file keeps the v1 wrapper: `{"payload": "<canonical JSON>", "signature": "<base64
Ed25519>", "key_id": "<key id>"}`. The payload is canonical JSON (sorted keys, no spaces,
UTF-8). Unknown payload fields are ignored by every reader, so new fields never break older
builds.

A license signed with a second scheme, or with two, has one more field beside these:
`"riftsig": {"format": "riftsig/2", "signatures": [{"alg": "ed25519", "signature": "…"},
{"alg": "ml-dsa-65", "signature": "…"}]}`, each signature over the same payload and each
with the certificate of its role key where it has one. `signature` stays the Ed25519 one,
so a build from before this reads the license as it always did. Which signatures an
installation requires is its setting `RS_SIGNATURE_SCHEMES` (`deploy/README.md`, *Which
signatures are required*; `docs/adr/0030-crypto-agility.md`).

```json
{
  "format": "riftlicense/2",
  "license_id": "RS-3F2A9C1B7D4E",
  "org": "Acme Corp",
  "edition": "professional",
  "term": "subscription",
  "limits": {"seats": 10, "active_targets": 250, "concurrent_scans": 4, "organizations": 0},
  "add_ons": ["mobile"],
  "instance": "rsi_4b1f0c9e2d8a47e6b3c5a1f9e0d7c2b8",
  "target_cap": 250,
  "modules": ["focus", "mobile", "reporting", "scanning"],
  "issued_at": "2026-11-12",
  "expires_at": "2027-11-12",
  "grace_days": 14,
  "updates": {
    "until": "2027-11-12",
    "tier": "professional",
    "packages": ["apk-rules", "cve-db", "nuclei-templates", "probe-lists",
                 "remediation-kb", "taxonomy", "web-rules"],
    "channels": ["stable"],
    "max_instances": 2
  }
}
```

| Field | Type | Rule |
|---|---|---|
| `license_id`, `org`, `issued_at`, `expires_at`, `grace_days` | as v1 | Unchanged. |
| `edition` | string | `standard`, `professional` or `enterprise`. Absent: a v1 license (§6). |
| `term` | string | `subscription` (default), `perpetual`, `trial` or `engagement`. |
| `limits` | object | Keys `seats`, `active_targets`, `concurrent_scans`, `organizations`; integers `0`–`2000000000`. A missing key takes the edition default. |
| `add_ons` | list of strings | At most 20 feature keys, each matching `^[a-z][a-z0-9_.-]{0,63}$`. |
| `instance` | string | Optional. `rsi_` and 32 lowercase hex digits. The license then works only on that installation. |
| `activation` | string | Optional. `required`: the license works fully only once bound to an installation (§8). |
| `target_cap` | integer | Written as `limits.active_targets`, for builds that predate editions. |
| `modules` | list | Derived from the features (§2), for those builds and for the catalog. |
| `updates` | object | As in the update-service requirements (LIC-01). `tier` repeats the edition. |

Readers accept unknown `limits` keys, `add_ons` and `term` values and ignore them. An unknown
`edition` is read as a v1 license. The issuer refuses all of these.

A perpetual license carries `expires_at: "2999-12-31"`. Both readers clamp the end of grace
to the largest date they can represent, so any date is safe.

## 5. What RiftScope does with it

| License state | Edition in force | Shown |
|---|---|---|
| No license | Community | "Community edition" |
| `valid` | The license's | Edition, term, limits and usage |
| `grace` (up to `grace_days` after `expires_at`) | The license's | A warning with the days left |
| `expired` (past grace) | Community | "Expired: running as Community" |
| `invalid` (bad signature, malformed, or bound to another installation) | Community | The reason |

Falling back to Community, not to read-only, means an expired license is never worse than
none. Nothing has to be deleted to keep working.

- **Content.** A definition bundle is imported only with `content.updates`, and only when
  its signed creation date is on or before the license's update end date: `updates.until`,
  or `expires_at` for a license without an `updates` block. The bundles already installed
  stay in use: definitions freeze, they are never removed.
- **Installation id.** Each installation has an id, `rsi_` and 32 hex digits, created once
  and kept in the database. It is shown on **Admin › Licensing & offline**. To bind an
  offline license, send it to the vendor. A license bound to another installation is
  refused at install and reads as `invalid`.
- **Where it is checked.** Each route declares the feature it needs, and a test fails when
  a route that changes state declares neither a feature nor that it is always allowed. Work
  that starts later is checked again when it starts: an approved scan when the dispatcher
  takes it, a schedule each time it fires.
- **Refusals** are HTTP 403 with a machine-readable code:
  - `{"code": "feature", "feature": "focus", "edition": "professional", "message": "…"}`
  - `{"code": "limit", "limit": "active_targets", "max": 5, "used": 5, "message": "…"}`
  - `{"code": "entitlement", "message": "…"}` for content.
- **Status.** `GET /api/system/entitlements` returns the edition, term, state, features,
  limits with their usage, the watermark and the dates. Any staff user can read it; the web
  app uses it to label what each edition adds.

## 6. Licenses issued before editions

A license without `edition` keeps the meaning it always had:

- its `modules` decide the features:
  - an empty list means every feature;
  - `scanning` brings everything scan-related, including `mobile`;
  - `focus` brings `focus`;
  - `reporting` brings `reports` and `reports.unwatermarked`;
- `target_cap` is the `active_targets` limit;
- no other limit applies.

Older RiftScope builds read a license with an edition through its `modules` and `target_cap`.
They do not enforce seats, organizations or concurrency.

## 7. Issuing (Update Server)

Each edition is a **plan**. A plan holds:

- the default limits and channels;
- the per-seat target allowance (Standard 10, Professional 25);
- the default `max_instances`;
- the add-ons it may carry.

Issuing from a plan:

- `active_targets` defaults to seats × allowance + target packs;
- `modules`, `target_cap` and `updates.tier` are derived as above;
- a perpetual term sets `expires_at` to `2999-12-31` and needs `updates.until`;
- a trial is at most 30 days and an engagement at most 90.

Every value can be overridden when issuing, and the override is audited.
## 8. License keys and offline activation

Licenses are issued by hand on the Update Server, and checked fully offline by RiftScope,
as license keys and activations work in other products.

### 8.1 License keys

Every license the Update Server issues is also a **license key**: the same signed
document, written as one string of about 300–400 characters.

```
RSK1-07RFY-M6TSW-89VTP-3NY13-AYM0P-F96ND-JYBPZ-W242Q-SRFGA-MV89G-T1M94-…
```

- **Nothing new is signed.** The key carries the document's Ed25519 signature over its
  canonical payload. RiftScope rebuilds the document from the key and verifies it exactly
  as it verifies a `.riftlicense` file: against the trusted vendor key, with no network.
- **One Ed25519 signature, and no other.** A key has room for that one signature of 64
  bytes. A license that carries a second signature loses it as a key, so an installation
  that requires a second scheme (`RS_SIGNATURE_SCHEMES`) takes its license as a file and
  refuses the key with that reason.
- **Typos are caught first.** A checksum (CRC-32) catches a mistyped or cut-off key before
  the signature is checked, and says so.
- **Read the way people paste.** Case does not matter. Spaces, dashes and line breaks are
  ignored. O reads as 0, and I or L as 1 (Crockford base32).
- **Where it goes.** RiftScope takes a key wherever it takes a license file: **Admin ›
  Licensing & offline → Install license**, or `POST /api/system/license` with the form
  field `key` instead of `file`.

**Format, version 1** (`riftdefs/licensekey.py` and RiftScope's
`app/offline/licensekey.py` are the same code):

| Part | Bytes |
|---|---|
| version | 1 byte, `1` |
| key id | 8 bytes (the 16 hex digits of `key_id`) |
| signature | 64 bytes |
| payload | the canonical payload, deflated raw (wbits −15) with the fixed dictionary `ZDICT` |
| checksum | CRC-32 of everything before it, 4 bytes, big-endian |

The bytes are written in Crockford base32, in groups of five joined by `-`, after the
prefix `RSK1-`. The dictionary is part of version 1: changing it means a new prefix.

### 8.2 Activation

A license can say `"activation": "required"`: it works fully only on an installation it is
bound to (`instance`). The Update Server issues licenses with activation required unless
the license admin turns it off for that license.

- **Before activation.** Installed and not yet bound, such a license works for **30 days**
  from the day it was first installed on that installation, counted against the clock
  high-water date. After that the install runs as Community until it is activated.
  RiftScope shows the days left, and nothing is lost meanwhile.
- **A license that is already bound** (issued for one installation) needs no activation.
- **A license without the field** behaves as before.

**Offline activation** (no network on either side of the gap):

1. **RiftScope makes an activation request.** **Admin › Licensing & offline → Activate**
   shows an `RSR1-…` request carrying the license id, the installation id, the
   organization, the RiftScope version and the date. Copy it or download it as a text
   file, and send it to the vendor by any channel. It is not secret and not signed; its
   checksum catches typos.
2. **The vendor activates it.** The vendor pastes the request into the Update Server
   console (**Licenses → Activate offline**). The server checks that:
   - the license is active and not revoked;
   - the installation is not revoked;
   - the license's `max_instances` has a free seat. An offline activation takes a seat
     like an online registration, and activating the same installation again reuses its
     seat.

   It records the activation and answers with an **activation key**: the license
   re-signed with `instance` set to that installation (same edition, limits and dates),
   as an `RSK1-…` key and as a `.riftlicense` file.
3. **The customer installs it.** Paste the activation key into RiftScope. It installs like
   any license: bound to this installation, refused on any other.

After a renewal, the vendor downloads a fresh activation key for each activated
installation from the license's page; the server makes it from the current document.

**Online activation** does the same exchange in one click, for an installation that can
reach the Update Server. It is off unless `RS_UPDATE_SERVER_URL` is set and the install is
not air-gapped, and it happens only when an administrator presses **Activate online**:

1. RiftScope registers: `POST /v1/registrations` with the installed license, the
   installation id and the RiftScope version. The server takes a seat against
   `max_instances` and answers with an instance token, which RiftScope keeps encrypted.
2. RiftScope asks for its license: `GET /v1/license`. For a license that requires
   activation, the server answers with the document bound to this installation.
3. RiftScope installs what came back as it installs any license: verified against the
   trusted vendor key, locally. The server is believed about nothing.

Nothing about targets, scans, findings or users is sent. The same button fetches a renewed
license later; the stored token proves it is the same installation. So does **Check for
updates** on the same page (`deploy/README.md` §6): it uses the same registration and
token, asks for the license again before it asks for definitions, and installs a newer
document the same way.

**Automatic updates.** Until an administrator chooses otherwise, RiftScope asks the Update
Server for definitions only when one presses **Check for updates** (mode `manual`). The
mode is a setting on the same page: `off` (bundle files only), `manual`, or `automatic`,
which makes the same check every 6 hours by default with nobody asking. Automatic is never
the default, switching it on needs `system:manage` and `content.updates` and is audited
(`updates.settings`), and an install that is air-gapped or has no `RS_UPDATE_SERVER_URL`
is `off` whatever was chosen. A renewed license arrives with an automatic check as it does
with a manual one; installed that way it names no user, and its audit entry says
`trigger: automatic` and who switched the mode on. The schedule, the back-off after a
failure, which process makes the check and what is kept of it are in `deploy/README.md` §6.

What a check sends, in any mode: the license (when registering), the installation ID and
its token, the RiftScope version, the installed package versions, refusal codes, and
whether the check was manual or automatic. Never targets, hosts, scans, findings or users.

### 8.3 Which key a license is checked against

A license or bundle verifies against a **trusted vendor key**
(`api/app/offline/trust.py`):

1. Keys built into the build, `api/vendor-keys/*.pem`. When there is one, these are the
   only trust roots: no configuration adds to or replaces them. Release images are built
   this way.
2. Otherwise the keys in `RS_VENDOR_PUBLIC_KEY`: one PEM block, or two while a key is
   rotated.
3. The development key, whose private half is in the repository, only with
   `RS_TRUST_DEV_VENDOR_KEY=true` in a development environment.

With no trusted key nothing verifies, and the install runs as Community. A license is
tried against each trusted key, the one its `key_id` names first.

A trusted vendor key is a **root**. Its own signature is accepted on anything, as it
always was. Since `docs/adr/0024-update-and-license-trust.md` a root can also hand
part of its work to other keys, and take things back
(`api/app/offline/hierarchy.py`):

- **Role keys.** A root signs a certificate for a key: `{"certificate": "<canonical
  JSON>", "signature": "<base64>", "key_id": "<the root's>"}`, where the JSON holds
  `format` (`riftcert/1`), `key_id`, `public_key` (PEM), `roles` (from `license`,
  `bundle`, `package`, `catalog`, `release`), `issued_at` and optionally `not_after`.
  The root signs the bytes `riftscope:riftcert/1\n` followed by that JSON. A license
  or catalog signed by a role key carries the certificate as `certificate` in its
  wrapper. An archive signed by one holds, as its `.sig` file, `{"format": "riftsig/1",
  "signature": "<base64>", "certificate": {…}}` in place of the bare signature. A role
  key is accepted for the roles its certificate names and for nothing else.
- **Revocation.** A root signs a list: `{"list": "<canonical JSON>", "signature":
  "<base64>", "key_id": "<the root's>"}`, where the JSON holds `format`
  (`riftrevocations/1`), `sequence`, `issued_at`, `keys` (`key_id`, `reason`) and
  `licenses` (`license_id`, `reason`), and the signed bytes start with
  `riftscope:riftrevocations/1\n`. A bundle carries the current list as
  `trust_revocations` in its v1 manifest or v2 index. The installation keeps every
  list it has seen under `<offline data>/trust/`. A revoked key signs nothing that is
  accepted, a license in use included. A withdrawn license runs as Community, like an
  expired one. `python -m app.offline.hierarchy status` prints what an installation
  trusts and has revoked; `… take <file>` takes a list sent as a file of its own.
- **Bundle expiry.** A v1 manifest or v2 index may carry `not_after` (ISO date). An
  installation refuses the bundle after that day, judged against the latest day it
  has seen.

Builds from before that record read past `not_after` and `trust_revocations` and
refuse anything a role key signed. `api/tools/rifttrust.py` issues certificates and
lists; `api/tools/signers.py` says how a tool is pointed at a key in a file or behind
a KMS.

### 8.4 API

**RiftScope**

| Method and path | Who | What |
|---|---|---|
| `POST /api/system/license` | Admin | Install a license: `file` (multipart) or `key` (form field), exactly one. |
| `POST /api/system/license/activate-online` | Admin | Register with the Update Server and install the bound license. `409` when online activation is off, `502` with the reason when the server refuses or cannot be reached. |
| `GET /api/system/license/activation` | Admin | `{status, days_left, request, installation_id, license_id, online}`; `online` says whether **Activate online** is available. `status` is `none` (no license), `not_required`, `pending`, `overdue` or `activated`. `request` is the `RSR1-…` text when the license needs activating here. |
| `POST /api/system/definitions/check` | Admin, `content.updates` | Check the Update Server for definitions now. `409` when online updates are not set up, the mode is `off`, or a check is already running; `502` with the reason when the check could not be made. |
| `GET /api/system/definitions/updates` | Admin | The update mode in force (`off`, `manual`, `automatic`), the configured one and why they differ (`forced_off`: `air_gapped` or `no_server`), the interval, when the next automatic check is due, and the last check: time, trigger, outcome (`ok`, `partial`, `failed`), error, last success, and the same per package. |
| `PUT /api/system/definitions/updates` | Admin | `{mode, interval_hours}` (1 to 168). `automatic` needs `content.updates` (`403`) and an install that can reach the Update Server (`409`). Audited as `updates.settings`. |

`LicenseStatusOut` gains `activation` and `activation_days_left`. When activation is
overdue, the entitlements' `state` is `unactivated` and the edition is Community.

**Update Server** (license admin)

| Method and path | What |
|---|---|
| `GET /api/licenses/{id}` | Gains `license_key`, the document as an `RSK1-…` key, and `activation_required`. |
| `POST /api/activations/preview` `{request}` | What activating would do, changing nothing: the request's fields, the license, seats used and the maximum, the installation's existing registration if any, and a `problem` that would refuse it. |
| `POST /api/activations` `{request}` | Activate: `{registration, license_key, file, filename}`. Refusals: `404 license_unknown`, `409 revoked` (the license), `403 instance_revoked`, `403 instance_mismatch` (the license is bound to another installation), `409 registration_limit`. Audited as `license.activate_offline`. |
| `GET /api/instances/{id}/activation` | For an offline activation: a fresh activation key from the license's current document. |
