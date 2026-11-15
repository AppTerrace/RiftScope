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
**Cause:** in the same order: a request with the session cookie but without the CSRF header; no valid session or token (for example HTTP Basic authentication with `curl -u`, which the API does not accept: OI-05); a revoked, expired or unknown token; a read-only token on a request that changes something; an approval or grant, which needs a person (§6.4); an owner whose role lacks the permission (§6.1).
**Fix:** send `X-RiftScope-CSRF: 1` with cookie requests; sign in for a cookie or send `Authorization: Bearer <token>`; create a new token (P-USR-07), without **Read-only** if the script must change something; make approvals in the web app; use an account whose role has the permission.
**Sources:** `api/app/main.py` (`csrf_and_headers`), `api/app/api_tokens.py` (`authenticate`), `api/app/deps.py`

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
| AC-AM-08 | No secrets in the document | Scripted grep (below) | Passed | No key material, tokens, license keys, long hex strings or secret assignments. The only matches before the final filter are the hardening checks that search for the published placeholders `change-me…` and the published default `riftscope`. Re-run by the independent review on 2026-11-15 on the reassembled English text and on the Indonesian translation of part B: no output |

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
| 2026-11-15 | Independent AI-assisted review (Claude Code) | Part B only (§7–§11, Appendices A–E), against the code at commit `814d332`: 16 reference tables (158 rows), 92 bold UI labels, 148 quoted messages, 102 commands, 70 narrative claims and 16 of the 23 inherited open items; Appendix A, the AC-AM-02 and AC-AM-08 checks and a new start-up refusal check (AC-AM-03) run; 20 bold phrases that are not UI labels un-bolded | `586` claims checked, `31` corrected, `3` open items added |
