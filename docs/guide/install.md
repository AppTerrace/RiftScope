# Install and run RiftScope

For the person who runs the server. It covers a first installation with Docker
Compose and what to do afterwards; `deploy/README.md` is the reference for
every setting, the air-gapped installation and Coolify.

## One installation, one testing firm

An installation is for the people of one firm that tests. Its Admins, Leads
and Testers see every client organization in it, and its settings — the scan
configuration, the kill switch, the queue, the audit log, the notification
channels — are the installation's, not a client's. A client's own people are
given the *Client viewer* or *Developer* role, each pinned to their
organization, and see nothing else.

Do not share one installation between two firms that test, or hand a client's
staff a tester's role in an installation that holds other clients: for that,
run an installation each. No scan is sent to the installation itself: by
default `RS_SCAN_DENIED_NETWORKS` is `auto`, which denies the addresses of
the process that scans and the networks its container sits on, so that no
project's switch for private addresses can turn a scan inward. Add your own
internal networks to it (`auto, 10.0.0.0/8`) where the installation tests
other people's systems; set it to `none` only for a lab whose targets run on
the installation's own machine (`deploy/README.md`).

## What you need

- A Linux host with Docker and the Compose plugin. Plan for 4 CPU cores, 8 GB
  of memory and 40 GB of disk: the scanner image is about 3 GB (it carries
  Chromium, Nuclei, ZAP, jadx and apktool) and MobSF is larger.
- A way from that host to the systems you are authorized to test, and no more
  than that (`deploy/README.md`, *Network posture*).
- An address people will use, with TLS in front of it (a reverse proxy).

## Install

1. Copy the settings and fill in the three secrets, each a long random value
   (`openssl rand -hex 32`):

   ```bash
   cp .env.example .env
   ```

   Set `RS_SECRET_KEY`, `RS_DB_PASSWORD` and `RS_MOBSF_API_KEY`, and
   `RS_PUBLIC_URL` to the address people will use. **Keep `RS_SECRET_KEY`
   safe and backed up**: it encrypts the stored logins of targets.

2. Start it:

   ```bash
   docker compose up -d --build
   ```

   Five things start: the database, the API, the scanner (`worker`), MobSF and
   the web application. The first start downloads and builds for a while.

3. Sign in at your address as `admin@riftscope.local` (or `RS_ADMIN_EMAIL`).
   If you set no `RS_ADMIN_PASSWORD`, the password was generated and printed
   once:

   ```bash
   docker compose logs api | grep -i password
   ```

## Check the installation

Open **Admin → System check**. It looks at the database, the process that runs
scans, the scan's browser, the engines in the image, mail, updates, the
address and the disk, and says for each how it stands and what to do where it
does not stand well.

| It says | Meaning |
|---|---|
| OK | It works. |
| Warning | It works, and something about it should be known — for example, the scan's browser runs without its sandbox. |
| Problem | Something that was set up does not work. Fix this before scanning. |
| Not set up | An optional part nobody configured (mail, the callback listener, updates). |

The same is served for a monitoring system at `/api/system/checks?strict=true`,
which answers 503 while a problem stands; `/api/system/scan-monitor?strict=true`
does the same for the scan queue.

### The scan's browser and its sandbox

Scans open pages of the target in Chromium. `.env.example` gives the scanner a
Docker profile (`RS_SECCOMP_PROFILE=./deploy/seccomp-chromium.json`) that lets
Chromium keep its sandbox. Where a host still refuses it, the browser runs
without the sandbox and the system check says so. `RS_RENDER_SANDBOX=required`
forbids that; scans then say that their browser did not start.

### Nuclei and ZAP are held to the scope proxy

Nuclei and ZAP are told to send everything through RiftScope's scope proxy,
which refuses what is out of scope. With the same Docker profile they are
also started in a network of their own, whose only way out is that proxy, so
a request an engine sends by itself reaches nothing. The system check row
*Engines held to the scope proxy* says whether this is in force. Where a host
refuses it, the engines run as before and the row is a warning;
`RS_ENGINE_HOLD=required` forbids that, and scans then say that the engine
did not run.

## Then

- **License.** Without one RiftScope runs as Community (2 tester seats, 5
  active targets, 1 scan at a time, watermarked reports). Install a license
  file or paste a license key under **Admin → Licensing & offline**.
- **Content.** Nuclei needs templates and the CVE checks need their database:
  install a content bundle on the same page, or let it check the vendor's
  Update Server (`RS_UPDATE_SERVER_URL`).
- **People.** Add users under **Admin → Users**, or connect single sign-on:
  OpenID Connect (`RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID`,
  `RS_OIDC_CLIENT_SECRET`) or SAML (`RS_SAML_IDP_ENTITY_ID`,
  `RS_SAML_IDP_SSO_URL`, `RS_SAML_IDP_CERTIFICATE`; https only).
  **Admin → Sign-in** gives roles by the provider's groups.
  `RS_REQUIRE_SECOND_FACTOR=true` asks every account that has a password to
  set up a code from an authenticator app before anything else
  (`deploy/README.md`, *Sign-in*).
- **Mail.** `RS_SMTP_HOST` and its companions, then a channel under
  **Admin → Notifications**.

## Keep it running

- **Back up** on a schedule and copy the result off the host:

  ```bash
  deploy/backup.sh /srv/backups
  ```

  A backup is the database and the content volume. `RS_SECRET_KEY` is not in
  it and is needed to use it.

- **Restore** into a running stack with the same `RS_SECRET_KEY`:

  ```bash
  deploy/restore.sh /srv/backups/riftscope-<time> --yes
  ```

- **Upgrade**: read `CHANGELOG.md`, back up, get the new version,
  `docker compose up -d`, and open the system check. The API applies the
  database changes when it starts. To go back, start the previous version and
  restore the backup.

Each of these is described in full in `deploy/README.md`, *Backup, restore and
upgrade*.

## Send the audit log to a SIEM

The audit log records every plan, approval, start, stop and decision, and who
opened which finding, read its proof or an attached file, exported findings or
downloaded a report (once an hour per person and thing read; every download
of a report). To keep a copy where RiftScope cannot change it, name your
collector's HTTP input:

```bash
RS_AUDIT_FORWARD_URL=https://siem.example.com:8088/services/collector/raw
RS_AUDIT_FORWARD_AUTHORIZATION="Splunk <token>"
```

Once a minute the new entries are POSTed there as lines of JSON
(`application/x-ndjson`), oldest first, the same lines
`GET /api/audit/export` hands over. An entry is sent again until the
collector answers 2xx, so none is lost and none arrives out of order; a
collector that fails is asked again after a wait that doubles, up to an hour.
The system check says how it stands. A redirect is not followed. A key that
goes in another header: `RS_AUDIT_FORWARD_HEADER=X-Api-Key`. A collector inside
the network over plain HTTP: `RS_AUDIT_FORWARD_ALLOW_HTTP=true`. A private CA:
`RS_AUDIT_FORWARD_CA_FILE`. A collector named for the first time gets the
whole log; `RS_AUDIT_FORWARD_START=now` starts it at the newest entry.

The collector can check that nothing was changed or left out. Each line holds
`prev_hash` and `hash`; the first entry's `prev_hash` is `genesis`:

```python
import hashlib, json

def check(lines):  # the lines, oldest first, as parsed JSON
    previous = "genesis"
    for line in lines:
        fields = {k: line[k] for k in ("actor_id", "actor_email", "action",
                  "entity_type", "entity_id", "target_id", "ip", "details")}
        fields["created_at"], fields["engagement_id"] = line["at"], line["project_id"]
        body = json.dumps(fields, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(f"{previous}\n{body}".encode()).hexdigest()
        assert line["prev_hash"] == previous and line["hash"] == digest, line["id"]
        previous = line["hash"]
```

## Signed checkpoints of the audit log

A hash chain shows a changed entry as long as the later hashes are left
alone. Someone who can write to the table can recompute them. So once an
hour, when the log has grown (and at least once a day), RiftScope verifies
the chain and signs where it stands: the id and hash of the newest entry and
how many entries there were. A chain recomputed after a change no longer has
that hash at that entry, and **Admin → Audit** then says *Does not match a
signed checkpoint* and which one. The system check has a row for the newest
checkpoint.

The signing key is derived from `RS_SECRET_KEY` and is not in the database.
Its fingerprint is under the ⓘ beside the chain's status on **Admin →
Audit**, in the system check, and at `GET /api/audit/checkpoints/key`.
**Write the fingerprint down somewhere else.** It is what tells this
installation's checkpoints from any that someone else signed.

If `RS_SECRET_KEY` is changed, the key changes with it, and the checkpoints
signed before are reported as signed with a key this installation does not
hold. List the earlier fingerprint to accept them:

```bash
RS_AUDIT_CHECKPOINT_KEYS=<fingerprint>[,<fingerprint>...]
```

What a checkpoint cannot show: a change to entries newer than the newest
checkpoint; anything done by someone who holds both `RS_SECRET_KEY` and the
database; and the removal of the newest checkpoints themselves, which leaves
only a stretch of time without any (reported on the same page). Each
checkpoint is also an entry of the log, with its signature, so the collector
of the section above holds a copy that RiftScope cannot change.

A checkpoint can be checked without RiftScope. `GET /api/audit/checkpoints`
gives each one's `statement` and `signature`:

```python
import base64, json
from cryptography.hazmat.primitives import serialization

def check(checkpoint, public_key_pem, lines):  # lines: the exported log, parsed
    key = serialization.load_pem_public_key(public_key_pem.encode())
    key.verify(base64.b64decode(checkpoint["signature"]),
               checkpoint["statement"].encode())  # raises if it does not hold
    said = json.loads(checkpoint["statement"])
    entry = next(line for line in lines if line["id"] == said["through_id"])
    assert entry["hash"] == said["through_hash"]
    assert sum(1 for line in lines if line["id"] <= said["through_id"]) == said["entries"]
```

## A database role for the application

Optional hardening. As installed, the application connects to PostgreSQL as
the role that owns its tables. That role can switch off the triggers that
keep the audit log, its checkpoints and the authorization records
append-only. The system check says so (*Database role*). With a second role
the application can read and append to those three tables and nothing else
there, and cannot change the schema.

This was checked against PostgreSQL 16 directly, not with the shipped
compose files, and the application as a whole has not been run this way:
try it on a copy first, and keep the previous settings to go back to.

1. Create the role, as the database's owner:

   ```bash
   docker compose exec db psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
     -c "CREATE ROLE riftscope_app LOGIN PASSWORD '<a new password>'"
   ```

2. Give it the application's rights (run where `RS_DATABASE_URL` is still
   the owner's):

   ```bash
   docker compose exec api python -m app.dbroles grant riftscope_app
   ```

3. Point the API (and the worker, where the stack has one) at the new role,
   in an override file beside the compose file, and restart:

   ```yaml
   services:
     api:
       environment:
         RS_DATABASE_URL: postgresql+psycopg://riftscope_app:<password>@db:5432/riftscope
   ```

4. Open the system check: *Database role* now says the application cannot
   change or remove rows of the three tables.

**Upgrades change with this.** The API can no longer apply database changes
when it starts; it stops with a permission error until they are applied.
Before starting a new version, run the migrations and the grant as the
owner, in a one-off container that alone gets the owner's connection:

```bash
docker compose run --rm \
  -e RS_MIGRATION_DATABASE_URL=postgresql+psycopg://<owner>:<password>@db:5432/riftscope \
  api sh -c "alembic upgrade head && python -m app.dbroles grant riftscope_app"
```

To go back: remove the override, so that the application connects as the
owner again.

## If something is wrong

| What you see | Where to look |
|---|---|
| A scan's checks end *Incomplete* or *Not available* | **Admin → System check**; then the ⓘ beside the check on the scan's page (administrators only), which shows what the run recorded. |
| Approved scans stay *Queued* | The scanner is not running: `docker compose ps worker`, `docker compose logs worker`. |
| Nobody can sign in after a restart | `docker compose logs api`: the API refuses to start on a placeholder `RS_SECRET_KEY`. |
| Someone lost the phone with their codes | They sign in with a recovery code; without one, **Admin → Users** → *Reset second factor*. The last administrator: `docker compose exec api python -m app.second_factor reset <email>`. |
| Every authenticator app's codes are refused | `RS_SECRET_KEY` changed since the factors were set up: recovery codes still work; reset the factors. |
| SAML sign-in ends at "Single sign-on didn't complete" | `docker compose logs api` names what the answer lacked (*SAML answer refused: …*). RiftScope must be on https. |
| A deploy stops with "opening seccomp profile failed" | `RS_SECCOMP_PROFILE` names a file that is not there. Point it at `deploy/seccomp-chromium.json`, or set it to `builtin`. |

When asking for help, quote the version and build from the account menu →
**About RiftScope**.
