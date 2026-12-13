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
run an installation each, with a database and a secret key of its own. This
is a rule you keep, not one the product enforces: nothing in it keeps two
firms apart. **Admin → System check → One firm per installation** says which
firm the installation names (from its license and **Admin → Report
identity**) and warns, as the API's log does at start-up, where it names
none. It cannot tell whose people were given accounts.

Within the firm, a project can be closed to all but the people named for it
(**Project → Settings → Who can open it**); *Restricted projects*, below.

No scan is sent to the installation itself: by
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
- An address people will use, with TLS: a reverse proxy in front of the
  stack, or the stack's own TLS listener (*TLS inside the stack*, below).

## Install

1. Copy the settings and fill in the five secrets, each a long random value
   of its own (`openssl rand -hex 32`):

   ```bash
   cp .env.example .env
   ```

   Set `RS_SECRET_KEY`, `RS_DATA_KEY`, `RS_DB_PASSWORD`,
   `RS_WORKER_DB_PASSWORD` and `RS_MOBSF_API_KEY`, and `RS_PUBLIC_URL` to the
   address people will use. **Keep `RS_DATA_KEY` and `RS_SECRET_KEY` safe and
   backed up**: the first encrypts the stored logins of targets, the second
   is what the installation's signing key is made from. *Keys*, below, says
   which process holds which.

2. Start it:

   ```bash
   docker compose up -d --build
   ```

   Five things start: the database, the API, the scanner (`worker`), MobSF and
   the web application. The first start downloads and builds for a while.

3. Create the first administrator. The password is generated, shown once on
   your terminal and written nowhere, the log included:

   ```bash
   docker compose exec api python -m app.seed first-admin
   ```

   Sign in at your address with it as `admin@riftscope.local` (or
   `RS_ADMIN_EMAIL`). You are first asked to set up a second factor: have
   an authenticator app on a phone ready, and keep the ten recovery codes
   it ends with. That is `RS_SECOND_FACTOR_ROLES=Admin,Lead,Tester` in the
   `.env` you copied, and it is asked of each Admin, Lead and Tester you
   add. Then you are asked for a password of your own before anything
   else. (If you set `RS_ADMIN_PASSWORD` instead, the account was
   created with that password when the stack started: remove the setting
   from `.env` again. That password, too, is changed at the first sign-in.)
   The same holds for every account an administrator gives a password to,
   and after **Reset password**: the person chooses their own first. Such
   a password is temporary: sign in within 72 hours
   (`RS_TEMPORARY_PASSWORD_HOURS`), or it is refused and a new one has to
   be made ([Passwords](#passwords)).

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
  `RS_SECOND_FACTOR_ROLES` names the roles whose accounts set up a code from
  an authenticator app before anything else (a new `.env` names Admin, Lead
  and Tester); `RS_REQUIRE_SECOND_FACTOR=true` asks it of every account that
  has a password (`deploy/README.md`, *Sign-in*). What a password may be,
  and the lists it is checked against, are under [Passwords](#passwords).
- **Restricted projects.** A project is open to all Admins, Leads and
  Testers, and to the client's own people, until someone who manages
  projects restricts it under **Project → Settings → Who can open it** and
  names its members. After that only they and Admins can open it: to anyone
  else the project and everything in it answers as though it did not exist,
  and its entries are left out of the audit log they see. An audit export
  taken by someone outside keeps such an entry's place with its id and
  hashes only, so the chain still checks, and says how many it withheld; an
  Admin's export holds everything. Notifications about a restricted project
  still go to the installation's channels. Naming a client's person does
  not show them another client's project.
- **A confirmation before three actions.** Deleting a project, granting the
  destructive-testing authorization and making an API token ask for a code
  (the password, where the account has no second factor) when the sign-in
  is more than ten minutes old (`RS_STEP_UP_MINUTES`).
- **Mail.** `RS_SMTP_HOST` and its companions, then a channel under
  **Admin → Notifications**.

## Keep it running

- **Back up** on a schedule and copy the result off the host:

  ```bash
  deploy/backup.sh /srv/backups
  ```

  A backup is the database and the content volume, both encrypted under the
  data key before they are written (`database.dump.enc`,
  `content.tar.gz.enc`). The keys (`RS_DATA_KEY`, `RS_SECRET_KEY`) are not in
  it, and without `RS_DATA_KEY` it cannot be opened: keep them with the
  backups, and not in the same place.

- **Restore** into a running stack with the same `RS_DATA_KEY` and
  `RS_SECRET_KEY`:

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
of a report). It also records a refused permission (`access.refused`): an
account that asked for something its role does not allow, or an API token
that asked for what only a signed-in person may do, with the route and the
permission it needs, once an hour for the same account at the same route.
The process log has a line for every such refusal. A record outside the
asker's projects is answered "not found" and is not written as a refusal,
and neither are the refusals a page decides by its own rules (a read-only
token that tries to write, for one). To keep a copy where RiftScope cannot
change it, name your collector's HTTP input:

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

For a finite archive, request `GET /api/audit/export` and keep the first
response's `X-Audit-Through` value. While `X-Audit-More` is true, pass that
same value as `through` and the most recent `X-Audit-Last-Id` as `after`.
For example, the next page might be `/api/audit/export?after=50&through=120&limit=50`.
Start the next archive with only `after` set to the last ID you saved.
This picks up events written during the export, including the export requests
themselves. Leaving out `through` on every page follows the live log and may
never catch up at a page size of one.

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
        if "actor_pseudonym" in line:  # entries since migration 0088
            fields["actor_pseudonym"] = line["actor_pseudonym"]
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

3. Point the API at the new role, in an override file beside the compose
   file, and restart (the scanner keeps the account made for it: next
   section):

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

The scanner's and the callback listener's accounts (next section) are made
by the same step where it may create roles: add `&& python -m app.dbroles
ensure` to the command above, with `RS_WORKER_DB_PASSWORD` (and
`RS_CALLBACK_DB_PASSWORD`) in that container's environment. Where it may
not, create the two roles as a database administrator and give them their
rights with `python -m app.dbroles grant-scanner <role>` and
`grant-listener <role>`.

## Database accounts for the scanner and the listener

Three processes connect to the database, and they are not trusted alike.
The scanner (`worker`) runs a browser on pages a target wrote. The callback
listener is reached by the targets themselves. Neither is given the API's
account:

| Process | Account | What it can do |
|---|---|---|
| API | `riftscope` (or the role of the section above) | Everything the application does. |
| Scanner | `riftscope_worker` | The same, except: it cannot change a user account, read or write an API token or a recovery code, change how people sign in, change the license, write an authorization record or sign a checkpoint of the audit log. |
| Callback listener | `riftscope_callback` | Read, add and remove rows of the three callback tables. Nothing else. |

The API makes both accounts when it starts, after the database changes
(`python -m app.dbroles ensure`), with the passwords you set:
`RS_WORKER_DB_PASSWORD`, and `RS_CALLBACK_DB_PASSWORD` where the callback
listener is used. Only a hash of each password is sent to the database.
Changing a password in `.env` and restarting the stack changes it there.

The system check says, for each scanner, whether its account could change
accounts (*Scanner's database account*). The listener says so in its own
log when its account reaches more than the callback tables.

What this does not do: the scanner can still read the accounts table (it
needs who requested a scan), which holds the password hashes (Argon2) and
the encrypted second-factor seeds, and it holds the data key those seeds are
encrypted under.

## Passwords

A password is at least 12 characters and at most 1024. Any character may be
in it, spaces and other scripts too, and nothing asks for a digit, a capital
or a sign. Nobody is made to change a password because time has passed.

**A password someone else made is temporary.** The first administrator's,
one an administrator typed for a new account, and one from **Reset
password** are known to two people, or stand in a file or on a screen. The
account's owner is asked for a password of their own at the first sign-in,
and can do nothing else until then. If they do not sign in within
**`RS_TEMPORARY_PASSWORD_HOURS`** (default `72`, from 1 to 2160), the
password is refused with "That password was a temporary one and has
expired", and an administrator makes a new one under **Admin → Users** →
*Reset password*. A password its owner chose is never refused for its age.
For an account nobody can reset in the application (the only administrator
let the first password expire, or forgot theirs), from the server's shell:

```bash
docker compose exec api python -m app.seed temporary-password <email>
```

It prints a new temporary password once, ends that account's sessions and
is written to the audit log.

When a password is chosen (someone changes their own, an administrator types
one for a new account, `RS_ADMIN_PASSWORD` at the first start) it is refused
if it is long enough and still one an attacker tries early:

- **A common password.** RiftScope ships a short list
  (`api/app/common_passwords.txt`, about 200 entries). It was written for
  RiftScope by its authors, not copied from a published list or from a
  breach. A password built from nothing but that list's words, digits and
  punctuation is refused too (`Password2026!!`, `p4ssw0rd!!!!!`,
  `Welcome-Welcome-1`).
- **A pattern.** One character or a short block repeated, or a run along
  the alphabet, the digits or the keyboard (`qwertyuiopasdfghjkl`,
  `1qaz2wsx3edc`).
- **Words that are easy to guess here.** The list is: `riftscope`,
  `appterrace`, the parts of the host name in `RS_PUBLIC_URL`, the
  account's own address and name, and the words you add in
  **`RS_PASSWORD_CONTEXT_WORDS`** (comma-separated: the firm's name, its
  city, a team's name). A password that is built from these, or that has
  fewer than six letters beside one of them, is refused.
- **A password on a list you installed.** The shipped list is short and is
  not a list of breached passwords. Put fuller lists in the directory
  **`RS_PASSWORD_LIST_DIR`** names (the compose files set
  `/data/offline/password-lists`, on the volume the API already has); every
  file in it is used, from the next password that is chosen, without a
  restart. A file is one of two kinds:
  - text, one password a line, UTF-8 (a list of the most common
    passwords); it is looked up without regard to case;
  - SHA-1 hashes in order, one a line, 40 hexadecimal digits and optionally
    `:count` after them (the form collections of breached passwords are
    published in, "ordered by hash"). Such a file can be tens of gigabytes;
    it is searched where it lies and never loaded.

  ```bash
  docker compose exec api mkdir -p /data/offline/password-lists
  docker compose cp top-passwords.txt api:/data/offline/password-lists/
  ```

  RiftScope fetches no list and asks no service about a password: an
  installation with no network checks the same as any other. Which list to
  install, and under what terms its publisher lets you use it, is yours to
  decide. A file in that directory that cannot be read stops the API at its
  next start and says which, so that a list is not left out silently.
  **Admin → System check → Password lists** says what is installed, and
  warns while nothing is.

Passwords that are already set are not looked at again: the check is made
when a password is next chosen. Signing in compares a password exactly as it
was typed, capitals and spaces included.

## Sessions

Signing in begins a session: a cookie in that browser, and a record on the
server that the cookie names. The cookie alone is worth nothing; the session
lasts while its record does.

- **It ends eight hours after it began**, used or not
  (**`RS_SESSION_TTL_MINUTES`**, default `480`). Nothing renews it: the
  person signs in again.
- **It ends when it has not been used for an hour**
  (**`RS_SESSION_IDLE_MINUTES`**, default `60`, from 1 to 10080). Use is a
  request the person caused. A page left open keeps refreshing its lists;
  the web application marks those requests (it sends
  `X-RiftScope-Background: 1` when nobody has clicked, typed or scrolled for
  a minute, or the tab is not the one in view) and they do not count. A
  script that holds a session cookie and does not send the header is using
  the session with every request; give a script an API token instead, which
  has its own expiry and is not a session.
- **It ends when the person signs out**, in that browser only.
- **A new one begins, and the earlier one ends,** whenever the person proves
  again who they are in that browser: a sign-in, a confirmation before an
  action that asks for one, a change of their password or second factor.
- **All of an account's sessions end** when its password is changed or
  reset, its second factor is set up or reset, its role or organization
  changes, or it is turned off. When the person turns their second factor
  off or makes new recovery codes, every session but the one they did it
  from ends.

A person may be signed in from several browsers at once; there is no limit
on the number. **Account menu → Sessions** lists them (browser, address,
when it began, when it was last used, when it ends), ends one, or ends all
but the one in use. Ending asks for a recent sign-in, like the other
actions that do (`RS_STEP_UP_MINUTES`).

An administrator sees and ends the sessions of an account under **Admin →
Users** → **Sessions**, and ends everyone's but their own from **Account
menu → Sessions** → **End everyone's sessions**: for when a session may be
in the wrong hands and there is no time to find out whose. Each is written
to the audit log (`auth.sessions_end`, `user.sessions_end`,
`user.sessions_end_all`). API tokens are not sessions and are not ended by
any of this; they are revoked under **API tokens**.

**Single sign-on.** A session begun through an identity provider (OpenID
Connect or SAML) is a session of RiftScope's and follows the rules above.
It does not follow the provider's: signing out at the provider, or the
provider's session ending, does not end it, and signing out here does not
sign anyone out at the provider (there is no single logout). Disabling a
person at the provider stops their next sign-in; to end what they have open
now, end their sessions here or turn the account off.

Records of sessions are kept for 30 days after the session ended, then
removed at the account's next sign-in or by the hourly background job,
which removes up to 5,000 records per pass across all accounts. They are part of what **What is
held about me** shows, and go when an account's personal data is erased.

## Keys

One key per purpose, each a long random value of its own:

| Setting | What it does | Which process is given it |
|---|---|---|
| `RS_SECRET_KEY` | Signs sessions and the short-lived cookies of a sign-in. The key that signs the audit log's checkpoints and a released report's manifest is derived from it. | The API only. |
| `RS_DATA_KEY` | Encrypts the secrets kept in the database: targets' sign-ins, notification and tracker secrets, the model's API key, second-factor seeds, the update token. | The API and the scanner. |
| `RS_OAST_KEY` | Signs the tokens of the out-of-band check. Needed only with `RS_OAST_PUBLIC_URL`. | The API, the scanner and the callback listener. |

The scanner is not given `RS_SECRET_KEY`: code that ran in it could not
sign anyone in. The callback listener is given `RS_OAST_KEY` and nothing
else, and outside development it does not start if it finds `RS_SECRET_KEY`
or `RS_DATA_KEY` in its environment. The API does not start while a key is
a placeholder, is shorter than 32 characters, or equals another of the
three.

Every key has an identifier: twelve characters made from the key, which do
not help anyone to find it. A session names the key that signed it, and a
stored secret names the key it is encrypted under. **Admin → System check →
Keys** shows the identifiers in use and says when something is still stored
under an earlier key, or cannot be read. So does:

```bash
docker compose exec api python -m app.keys status
```

**Changing the data key.** Put the new value in `RS_DATA_KEY` and the value
it had in `RS_DATA_KEY_PREVIOUS`, restart, then write the stored secrets
again under the new key:

```bash
docker compose exec api python -m app.keys rotate
```

It can be run again and interrupted; it leaves what it cannot read, and
says how many. When `status` shows nothing under an earlier key, empty
`RS_DATA_KEY_PREVIOUS`. The change is written to the audit log
(`keys.rotate`, with the counts and the new key's identifier).

**Changing the session key.** Put the new value in `RS_SECRET_KEY` and the
value it had in `RS_SECRET_KEY_PREVIOUS`, and restart. People stay signed
in; their sessions end as they would have (*Sessions*, above: eight hours
at most, unless `RS_SESSION_TTL_MINUTES` says otherwise), after which
`RS_SECRET_KEY_PREVIOUS` can be emptied. Leaving it empty from the start
signs everyone out at once, which is what you want if the key may be known
to someone else. The installation's signing key changes with
`RS_SECRET_KEY`: list the earlier key's fingerprint in
`RS_AUDIT_CHECKPOINT_KEYS` (*Signed checkpoints of the audit log*, above).

**An installation from before the keys were separate** had one secret,
`RS_SECRET_KEY`, doing all three jobs. When upgrading: set `RS_DATA_KEY`
(and `RS_OAST_KEY` if you use callbacks) to new values, start the stack,
and run `python -m app.keys rotate` as above. Until then the stored
secrets are still under the key derived from `RS_SECRET_KEY`, which the API
can read and the scanner, no longer given that key, cannot: scans that sign
in to a target fail until the command has run. The offline and Coolify
stacks run scans inside the API process and work without `RS_DATA_KEY`;
the system check then says that one secret does more than one job.

## TLS inside the stack

As shipped, the web server listens on plain HTTP and a proxy in front of it
ends TLS (Coolify, a load balancer). Where there is no such proxy, or the
traffic between the proxy and the stack must be encrypted too, an overlay
turns TLS on inside the stack:

```bash
deploy/make-certs.sh internal          # the database's certificate
# your certificate: deploy/tls/fullchain.pem and deploy/tls/privkey.pem
docker compose -f compose.yaml -f deploy/docker-compose.tls.yml up -d
```

- **The web server** then listens on 443 with TLS 1.2 and 1.3 only, port 80
  answers every request with a redirect to it, and every answer carries
  `Strict-Transport-Security` for a year, subdomains included. It does not
  start without the certificate. Use one your organization issues; for a
  lab, `deploy/make-certs.sh web <hostname>` makes one that browsers trust
  only where `deploy/tls/internal/ca.crt` is installed as trusted.
- **The database** takes TLS connections only (`deploy/pg_hba.tls.conf`), and
  the API, the scanner and the callback listener check its certificate
  against the authority `make-certs.sh` made (`sslmode=verify-full`).
- Set `RS_PUBLIC_URL` to the `https://` address: session cookies are then
  marked Secure and named with the `__Host-` prefix (`__Host-rs_session`),
  which a browser keeps only from an https page and for this host name
  alone. A cookie under the bare name (`rs_session`) is not read as a
  session there, and is removed at the next sign-in or sign-out.
- Certificates from `make-certs.sh` last 397 days. Run it again to renew
  (the authority is kept, for ten years) and restart `db` and `web`.

Behind a proxy that ends TLS, without the overlay, the web server sends
`Strict-Transport-Security` whenever the proxy says the request came over
https (`X-Forwarded-Proto`).

Not covered: the API and the scanner reach MobSF over plain HTTP, on a
network that holds only those three services and has no route out. MobSF's
image serves no TLS.

`python3 tools/tls-smoke.py` starts the database and the web server as the
overlay starts them, on the machine it is run on, and checks each of the
statements above.

## Encryption at rest

**What the application encrypts.** Evidence, before it is stored: the
requests and answers that prove a finding (headers and bodies), screenshots,
files attached to a finding, the rules of engagement and authorization
letters, stored reports and their drafts, and uploaded specification and
design documents. Each value is encrypted with AES-256-GCM under a key
derived from `RS_DATA_KEY` and names that key by its identifier. A dump of
the database, or a copy of its volume, does not show any of it. The backup
files are encrypted the same way.

**What it does not, and what you must do about it.** Finding text (titles,
descriptions, the endpoint and the short evidence line), the address, method
and status of a proof record, the request log, the audit log, what a model
was asked and answered, what was read out of a specification or design
document, and the files of the content volume (uploaded apps, templates,
bundles) are stored as they are, so that they can be searched and filtered.
They rely on the disk:

1. Put Docker's volumes (the database's and the content volume) on encrypted
   storage: LUKS on the host, or the disk encryption of the platform the host
   runs on.
2. Say that you did: `RS_STORAGE_ENCRYPTED=true` in `.env`.

RiftScope cannot check this from inside a container. **Admin → System check
→ Encryption at rest** shows what you stated, as stated, and warns until you
have. An encrypted disk protects what is on it while the machine is off or
the disk is somewhere else; whoever can read the running host's `.env` has
the keys.

**An installation that has evidence from before this.** What is stored from
now on is encrypted. What was stored before is read as it is, and the system
check says how many values wait. To encrypt them:

```bash
deploy/backup.sh /srv/backups
docker compose exec api python -m app.keys rotate
```

It goes through a few rows at a time and says how far it is. It can be
stopped and run again, and it runs while the installation is in use: a value
is either as it was or encrypted, and both are read. `python -m app.keys
status` counts what is left. The same command writes evidence again under a
new data key after `RS_DATA_KEY` was changed (*Keys*, above); evidence under
a key that is no longer held or listed cannot be read, and the system check
says so.

**Going back to a version from before this.** That version does not know the
encrypted form. Before starting it, write the evidence plain again, with
nothing else running:

```bash
docker compose stop api worker
docker compose run --rm api python -m app.keys decrypt-evidence --yes
```

Then start the earlier version. A backup made by this version's
`deploy/backup.sh` is restored with this version's `deploy/restore.sh`.

**Backups.** `deploy/backup.sh` pipes the dump and the content archive
through the API container, which encrypts them; nothing readable is written
to the backup directory. `MANIFEST` names the data key by its identifier and
holds checksums of the encrypted files, so a copy can be verified without the
key. `deploy/restore.sh` checks the checksums and decrypts both files once
from end to end before it replaces anything: a backup under another key, cut
short or changed is refused while the stack still holds what it held. Where
the destination encrypts by itself, `deploy/backup.sh <directory> --plain`
writes the files as before.

## A released version, and how to check it

What this guide installs is built from the source on your machine. A
**released version** is two images the vendor built (`riftscope-api` and
`riftscope-web`, named by the version), and for an installation without a
network, one image file. They differ from your own build in two ways.

- **The key is inside.** A released API image carries the vendor's public
  key, and that key is the only one it trusts: `RS_VENDOR_PUBLIC_KEY` cannot
  add another, and the tools that sign licenses are not in the image.
  **System → Licensing & Offline** says of the trusted key *Built into this
  build*. Your
  own build has no key inside and trusts the one `RS_VENDOR_PUBLIC_KEY`
  names. To ask an image what it is:

  ```bash
  docker compose exec api python -m app.offline.trust release-check
  ```

  It answers `release check: this build trusts <identifier>` for a released
  image, and says why not for any other.

- **The image file is signed.** It comes as a directory: the file, a list of
  the images in it, a checksum file and a signature. Before `docker load`,
  check it with the vendor's public key, which must have reached you by
  another way than the file did:

  ```bash
  deploy/verify-images.sh riftscope-images vendor-release-public.pem
  ```

  Load the file only when this prints `Verified:`. `deploy/README.md`, §2,
  has the whole sequence, with the check after loading.

## Scanning uploaded files

RiftScope ships no scanner for malware and contacts none. Files people
upload (attachments to a finding, signed documents, specifications and
design documents, a report logo, imported findings, apps, template
archives, bundles) are checked for size and kind, stored in the database
or in a private directory, and never run. They are handed back to whoever
may read the finding or the project, so a file that carries malware for
its reader's machine is stored and served like any other unless you
configure a scanner.

To have every upload checked first, put a scanner in the `api` container
(an image built on the released one, or a mounted directory) and name its
command:

```bash
RS_UPLOAD_SCAN_COMMAND=clamdscan --no-summary --fdpass {file}
RS_UPLOAD_SCAN_TIMEOUT_SECONDS=60
```

- The command is written as you would type it and is run **without a
  shell**: it is split into arguments once, so `|`, `;`, `$VAR` and
  backticks mean nothing. `{file}` is replaced by the path of a temporary
  file that holds the upload; without `{file}` the path is added at the
  end. The name the sender gave the file is not passed.
- The scanner answers with its exit status, as `clamscan` and `clamdscan`
  do: **0** nothing found, the upload goes on; **1** something found, the
  upload is refused; **anything else** the scanner failed.
- **A scanner that fails refuses the upload.** That includes one that
  cannot be started, one that runs longer than
  `RS_UPLOAD_SCAN_TIMEOUT_SECONDS` (it is killed) and a command that
  cannot be read. With a scanner configured, no file is taken that it did
  not pass: a scanner that is down stops uploads until it is back or the
  setting is emptied.
- The scanner is started with `PATH`, a language and a temporary directory
  and nothing else: it does not see the installation's keys. It runs as
  the API's user and reads a file only that user can read; a scanner
  daemon under another user needs the file handed over (`--fdpass` or
  `--stream` for clamd).
- A file the scanner reported is written to the audit log
  (`upload.scan_refused`: who, what kind of upload, its size and SHA-256,
  and what the scanner printed). A scanner that failed is written once an
  hour for the same person (`upload.scan_failed`) and to the API's log
  every time.

**Admin → System check → Upload scanning** says whether a scanner is
configured and whether its program can be found. It does not test what the
scanner detects: upload the test file your scanner's vendor provides and
see it refused. Signature updates are the scanner's and yours; RiftScope
fetches nothing for it. A large app or archive can take a scanner longer
than a minute: raise the time limit rather than leave such uploads refused.

## Personal data

What the product does with data about people, and what it leaves to you.
The decisions and the clauses of Law 27 of 2022 (UU PDP) they start from are
in `docs/adr/0019-privacy-controls.md`; three documents for you to fill in
or follow (a record of processing, a breach runbook, a statement of where
data is) are in `docs/privacy/`. None of it is legal advice, and the law's
implementing regulation (PP 33/2026) was not read when it was written.

**How long data is kept.** `Admin → Data retention` holds a number of days
for four classes. Every installation starts with four zeros, and 0 keeps a
class for good: nothing is removed until an administrator sets a period.

| Class | What is removed | Counted from |
|---|---|---|
| Proof | Stored requests and answers, screenshots, attached files | The day the project was closed |
| Reports | Stored reports, every version and format | The day the project was closed |
| Findings | Findings and what hangs from them | The day the project was closed |
| AI logs | The AI layer's decisions and steps, and people's conversations with it | The day each entry was written |

An open project loses nothing, however old it is. A period that was set or
changed is acted on a day later, so that a mistyped number can be put right;
the page shows what each period would remove before you save it. The sweep
runs every hour and writes what it removed to the audit log
(`retention.sweep`), one entry per project and class, with counts. Never
removed: the project, its targets and scans, its authorization record with
the documents recorded with it, and the audit log. `Admin → System check →
Data retention` warns while no period is set.

Two more classes are set in the environment, and the page shows them beside
the four:

- `RS_SCAN_REQUEST_LOG_DAYS` (default 180): the log of every request a scan
  sent.
- `RS_BACKUP_KEEP_DAYS` (default 0, for good), read by `deploy/backup.sh`:
  after a good backup the script removes the backups it made more than that
  many days ago from the directory it writes to, and writes which to the
  audit log first. If that cannot be written, nothing is removed and the
  script ends with status 4. Copies kept elsewhere are yours to remove.

Removed rows are gone from the database; backups taken earlier hold them
until they too are removed.

**What is held about a person.** Anyone signed in downloads their own file
from the account menu, *What is held about me* (`GET
/api/auth/personal-data`): one JSON document with their account, sign-in
record, tokens by name, memberships, their conversations with the AI
assistant, the audit entries by them or about them, and a count of the
records that refer to them. An administrator downloads the file of another
account from `Admin → Users` (`GET /api/users/{id}/personal-data`); that
file gives the number of the person's AI conversations and not their text,
which no route shows to anybody else. Each download is written to the
audit log.

**Erasing an account.** `Admin → Users`, the account's menu, *Erase
personal data…*, after typing the account's address and signing in again
if the last sign-in is not recent (`POST /api/users/{id}/erase`). It:

- removes the account's API tokens, recovery codes, AI conversations,
  unconfirmed finding drafts, and its places on projects;
- replaces the address and the name with a placeholder that says nothing,
  clears the password, the second factor and the identity provider's
  subject, and deactivates the account. The row stays, so that findings,
  approvals and reports it is named on still point at something;
- rewrites the places that held the name or address as text outside the
  audit log;
- searches every text column of the database for the address afterwards and
  shows where it is still found.

It does not rewrite the audit log, stored reports, or authorization records.
Entries the audit log writes from this version on name a person by account
id and by a pseudonym (an HMAC of the address under a key derived from
`RS_DATA_KEY`, with that key's identifier in front), and not by address; entries written before it keep the
address, because an entry cannot be changed without breaking the chain that
proves the rest. Whether those may stay after a person asks for erasure is
a question for your counsel. To find one person's entries later:

```bash
docker compose exec api python -m app.privacy pseudonym person@example.test
```

The pseudonym can be worked out by whoever holds the key, so it is still
personal data while the key exists. After the data key is rotated
(*Keys*), new entries carry a pseudonym under the new key, and the command
prints one for every data key the installation still holds.

The last active administrator cannot be erased, nor your own account. The
law asks you to tell the person that their data was erased (Pasal 45); the
product does not send that notice.

**Going back below this version.** `alembic downgrade 0087` drops the
retention periods, the mark on erased accounts and the pseudonym column.
Audit entries written under this version then no longer verify, because
their hash covers a pseudonym the table no longer holds: take the audit
export (`GET /api/audit/export`) first, and keep it. An erased account
stays erased.

**Deleting a client organization.** `Admin → Organizations`, open the
organization, *Delete organization…*, after typing its name (`POST
/api/organizations/{id}/delete`; needs the permissions to delete projects
and to manage organizations, a person and not a token, and a recent
sign-in). It is refused while a scan or an app analysis of one of its
projects is under way. Its projects go with their
targets, scans, findings, proof and reports. Kept: the authorization
records and their documents (docs/adr/0005) and the audit log. It is refused
while an account that was not erased belongs to the organization: those are
people, and each is erased, or moved to another organization, first.

**Masking a file at upload.** Attaching a `.txt`, `.log`, `.md` or `.har`
file to a finding offers *Mask secrets and addresses*. The file is then
stored with what the redaction rules recognize replaced (secrets, e-mail
addresses, 16-digit card numbers; in a HAR, cookie and
credential values),
and the audit entry counts what was masked. Pictures, PDFs and
base64-encoded bodies inside a HAR are not read; mask those before you
attach them.

## If something is wrong

| What you see | Where to look |
|---|---|
| A scan's checks end *Incomplete* or *Not available* | **Admin → System check**; then the ⓘ beside the check on the scan's page (administrators only), which shows what the run recorded. |
| Approved scans stay *Queued* | The scanner is not running: `docker compose ps worker`, `docker compose logs worker`. |
| Nobody can sign in after a restart | `docker compose logs api`: the API refuses to start on a placeholder `RS_SECRET_KEY`. |
| The only administrator cannot sign in: the password is forgotten, or the first one expired | `docker compose exec api python -m app.seed temporary-password <email>` prints a new temporary password once ([Passwords](#passwords)). |
| Someone lost the phone with their codes | They sign in with a recovery code; without one, **Admin → Users** → *Reset second factor*. The last administrator: `docker compose exec api python -m app.second_factor reset <email>`. |
| Every authenticator app's codes are refused | The data key changed since the factors were set up, and the earlier one is not listed (`RS_DATA_KEY_PREVIOUS`; *Keys*). The system check's *Keys* line says how many stored secrets cannot be read. Recovery codes still work; list the earlier key, or reset the factors. |
| The scanner does not start after an upgrade | `docker compose logs worker`: it names the setting it lacks (`RS_DATA_KEY`, or `RS_OAST_KEY` where callbacks are on). If it cannot sign in to the database, the API has not made its account yet: `docker compose logs api`, the lines after the migrations. |
| Proof, a screenshot or a report reads as changed, or as unreadable characters, after the data key was changed | It is encrypted under the earlier key, which is neither `RS_DATA_KEY` nor listed in `RS_DATA_KEY_PREVIOUS`. The system check's *Encryption at rest* line counts such values. List the earlier key and run `python -m app.keys rotate`. |
| `deploy/restore.sh` says the installation does not hold the data key | The backup was taken under another `RS_DATA_KEY`; `MANIFEST` names it (`data_key=`), and `python -m app.keys status` names the ones this stack holds. Set that key, or list it in `RS_DATA_KEY_PREVIOUS`. Nothing was replaced. |
| A scan's sign-in fails after `RS_DATA_KEY` was set for the first time | The stored secrets are still under the earlier key, which the scanner no longer holds: `docker compose exec api python -m app.keys rotate`. |
| SAML sign-in ends at "Single sign-on didn't complete" | `docker compose logs api` names what the answer lacked (*SAML answer refused: …*). RiftScope must be on https. |
| A deploy stops with "opening seccomp profile failed" | `RS_SECCOMP_PROFILE` names a file that is not there. Point it at `deploy/seccomp-chromium.json`, or set it to `builtin`. |

When asking for help, quote the version and build from the account menu →
**About RiftScope**.
