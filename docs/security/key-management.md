# Key management

Every key and secret RiftScope uses: what it is for, who makes it, where it lives, which process is given it, how it is replaced and what protects it. Written from the code on 12 December 2026 (roadmap package P1-10) against OWASP ASVS 5.0.0 V11.1.1; the algorithms are in `crypto-inventory.md` beside this file.

- A reference such as `api/app/keys.py:105` is a file of this repository and a line in it, as they were when this was written. `api/tests/test_security_documents.py` fails when a file named here is gone, when a line named here is past the end of its file, and when a setting that holds a key or a secret is added to `api/app/config.py` without being entered in section 2.
- Two parties hold keys. **The vendor** (AppTerrace) holds the keys that sign releases, licenses and content. **The operator** (the firm that runs an installation) holds the keys of that installation. This document states what the product does with each. Where it needs a decision only the vendor can make, the field is marked **[OWNER TO FILL]** and listed in section 7. Nothing in those fields was guessed.
- What an operator does step by step is in the admin guide (`docs/guide/install.md`, *Keys*, *TLS inside the stack*, *Encryption at rest*). The decisions behind the design are `docs/adr/0016-keys-roles-transport.md`, `docs/adr/0017-encryption-at-rest.md` and `docs/adr/0024-update-and-license-trust.md`.

## 1. The rules the code holds

| Rule | Held by |
|---|---|
| One key for each purpose: signing sessions, encrypting stored secrets, signing callback tokens | `api/app/keys.py:50`; outside development the API does not start while two of the three are equal (`api/app/keys.py:284`, `api/app/main.py:90`) |
| A process is given only the keys its work needs | The scanner is started without the session key (`compose.yaml:237`) and the system check reports one that holds it (`api/app/keys.py:316`); the callback listener does not start if it finds the session key or the data key in its environment (`api/app/keys.py:323`, `api/app/oast/listener.py:246`) |
| No key is a placeholder or short | A value that begins `change-me`, a value that begins `dev-` outside development, and a value of fewer than 32 characters are refused at start (`api/app/config.py:23`, `api/app/config.py:647`, `api/app/keys.py:256`, `api/app/main.py:88`) |
| No key or secret is in the repository or in an image | `tools/secret_scan.py`, `api/tests/test_secret_scan.py`; `.env` and `deploy/tls/` are not tracked and not copied into an image (`.gitignore:1`, `.gitignore:27`, `.dockerignore:14`, `.dockerignore:19`). The one tracked private key is the development vendor key, which a released build refuses (section 4) |
| Whatever is signed or encrypted names its key | Twelve characters made from the key by HMAC-SHA-256, which do not help to find it (`api/app/keys.py:79`); a session carries it as `kid`, a stored secret and a stored piece of evidence as a prefix (`api/app/crypto.py:75`, `api/app/atrest.py:125`) |
| A key can be replaced without losing what is under it | Earlier keys are listed and still read; one command writes everything again under the current key and records that it did (`api/app/key_rotation.py:106`, `api/app/key_rotation.py:137`, `api/app/key_rotation.py:211`) |
| An administrator can see which keys are in use | **Admin → System check → Keys** (`api/app/system_check.py:668`) and `python -m app.keys status` (`api/app/keys.py:361`), by identifier, never by value |

## 2. The keys and secrets of an installation

Made by the operator unless the row says otherwise. All of them reach a process through its environment (`.env` beside `compose.yaml`, or the platform's secret store); none is written to the database or to a log by the application. "Setting" is the name in `api/app/config.py`; the environment variable is the same name in capitals after `RS_`.

### 2.1 Keys

| Key | Setting | What it does | Made how | Given to | Replaced how | What protects it |
|---|---|---|---|---|---|---|
| Session key | `secret_key` (`api/app/config.py:56`), earlier values in `secret_key_previous` (`api/app/config.py:59`) | Signs sessions and the two short-lived notes of a sign-in (`api/app/keys.py:193`). The installation's signing key is derived from it (next row) | `openssl rand -hex 32` (`.env.example:5`); the Coolify stack takes a 64-character value the platform generates (`deploy/docker-compose.coolify.yml:56`) | The API only (`compose.yaml:37`) | New value in `RS_SECRET_KEY`, the old one in `RS_SECRET_KEY_PREVIOUS`, restart: sessions signed with the old key are read until they end (`api/app/keys.py:89`, `api/app/keys.py:213`). With `RS_SECRET_KEY_PREVIOUS` empty everyone is signed out at once | The host's access control over `.env` and over the container's environment. Not encrypted by the product |
| Installation signing key | none: derived from the session key with HKDF-SHA-256 under a fixed label (`api/app/installation_key.py:47`) | Ed25519. Signs the audit log's checkpoints and a released report's manifest (`api/app/audit_checkpoints.py:76`) | Derived each time it is used; never stored | The API only | Changes when the session key changes. Checkpoints signed by an earlier key are accepted when its fingerprint is listed in `audit_checkpoint_keys` (`api/app/config.py:565`, `api/app/audit_checkpoints.py:80`) | As the session key. Whoever holds the session key holds this key |
| Data key | `data_key` (`api/app/config.py:63`), earlier values in `data_key_previous` (`api/app/config.py:66`) | Root of every encryption at rest: stored secrets (Fernet), evidence and backups (AES-256-GCM), each under a key derived from it for that use (`api/app/keys.py:98`, `api/app/atrest.py:113`). Also keys the pseudonym an erased account leaves in the audit log (`api/app/audit.py:61`) | `openssl rand -hex 32` (`.env.example:14`) | The API and the scanner (`compose.yaml:42`, `compose.yaml:238`) | New value in `RS_DATA_KEY`, the old one in `RS_DATA_KEY_PREVIOUS`, restart, then `python -m app.keys rotate` (`api/app/key_rotation.py:263`); `status` says when nothing is left under the earlier key | The host's access control over `.env`. **A backup does not contain it** and cannot be read without it (`deploy/backup.sh:22`): it has to be kept somewhere else than the backups |
| Callback key | `oast_key` (`api/app/config.py:69`) | Signs the tokens of the out-of-band check (`api/app/oast/tokens.py:42`). Needed only with `RS_OAST_PUBLIC_URL` | `openssl rand -hex 32` | The API, the scanner and the callback listener; the listener holds no other key (`compose.yaml:46`, `compose.yaml:240`, `compose.yaml:374`) | New value, restart the three. Tokens already handed to a target are then no longer recognised: there is no earlier-key list for this key (`api/app/keys.py:148`) | The host's access control over `.env` |
| Web server's TLS key | none: a file, `deploy/tls/privkey.pem` | The private key of the certificate the web server presents when the TLS overlay is used | The operator's certificate authority, or `deploy/make-certs.sh web <hostname>` for a lab: ECDSA P-256 (`deploy/make-certs.sh:69`) | The web server | A certificate from `make-certs.sh` lasts 397 days; run it again and restart (`docs/guide/install.md`, *TLS inside the stack*) | File mode 0600 (`deploy/make-certs.sh:79`); the directory is not tracked and not copied into an image |
| Internal authority's key | none: a file, `deploy/tls/internal/ca.key` | Signs the database's certificate, which the API, the scanner and the listener check (`deploy/docker-compose.tls.yml:62`) | `deploy/make-certs.sh internal`: ECDSA P-256, kept for ten years (`deploy/make-certs.sh:46`) | Nobody at run time: it is used only when a certificate is made | Remove the directory and make everything again; every service is restarted with the new authority | Created under `umask 077` (`deploy/make-certs.sh:41`). It stays on the host that ran the script: move it off that host if the host is not trusted to issue certificates |

Where `RS_DATA_KEY` or `RS_OAST_KEY` is not set (the offline and Coolify stacks, which run scans inside the API process), the data key and the callback key are derived from the session key (`api/app/keys.py:121`, `api/app/keys.py:148`), and the system check says that one secret does more than one job.

### 2.2 Passwords and secrets of other systems

| Secret | Setting | What it is for | Given to | Replaced how | What protects it |
|---|---|---|---|---|---|
| Database owner's password | in `database_url` (`api/app/config.py:34`), from `RS_DB_PASSWORD` (`compose.yaml:10`, `compose.yaml:34`); `migration_database_url` (`api/app/config.py:39`) where migrations run as another role | The API's connection, and the migrations' | The API and the database | Change it in the database and in `.env`, restart | `.env`. The database stores a SCRAM-SHA-256 verifier, not the password |
| Scanner's and listener's database passwords | `worker_db_password` (`api/app/config.py:50`), `callback_db_password` (`api/app/config.py:52`) | Two database roles that can do less than the owner (`docs/guide/install.md`, *Database accounts for the scanner and the listener*) | The API, which creates the roles at start, and the service that signs in with each (`compose.yaml:50`, `compose.yaml:236`, `compose.yaml:373`) | Change the value in `.env` and restart: the role's password is set again at start | The password is hashed on this side of the connection and only the verifier is sent (`api/app/dbroles.py:190`) |
| First administrator's password | `admin_password` (`api/app/config.py:84`) | Makes the first account at the first start. A temporary password: it is replaced at the first sign-in and expires (`docs/guide/install.md`, *Passwords*) | The API | Not used again once the account exists; remove it from `.env` | Stored only as an Argon2id hash |
| OpenID Connect client secret | `oidc_client_secret` (`api/app/config.py:139`) | Proves this installation to the identity provider (`api/app/routers/oidc.py:35`) | The API | At the provider, then in `.env`, restart | `.env` |
| SAML provider's certificate | `saml_idp_certificate` (`api/app/config.py:155`) | Public. The certificate a SAML answer's signature is checked against; one the message brings is never used (`api/app/saml.py:327`) | The API | Several can be listed while the provider changes its key | Not a secret; whoever can change it decides who can sign in |
| Vendor's public key | `vendor_public_key` (`api/app/config.py:179`) | Public. Trusted to sign licenses and bundles in a build that carries no key of its own (section 4) | The API and the scanner | By the vendor, with a new build or a new value | Not a secret; a build that carries keys ignores this setting (`api/vendor-keys/README.md`) |
| MobSF key | `mobsf_api_key` (`api/app/config.py:380`) | The API and the scanner sign in to the MobSF service of the same stack with it (`compose.yaml:143`, `compose.yaml:414`) | The API, the scanner, MobSF | Change it in `.env`, restart the three | `.env`; MobSF is on a network with no route out |
| Model provider's keys | `ai_api_key` (`api/app/config.py:436`), `ai_reading_api_key` (`api/app/config.py:475`), `ai_run_api_key` (`api/app/config.py:481`), `ai_planning_api_key` (`api/app/config.py:483`); or entered in the application's AI settings and stored encrypted (`ai_settings.api_key_enc`) | Calls to the configured model; the last three, calls to a seat's own self-hosted address | The API and the scanner (`compose.yaml` hands on the first two only, `deploy/docker-compose.coolify.yml` all four) | At the provider, then in `.env` or in the page | `.env`, or the data key when entered in the page |
| Mail server's password | `smtp_password` (`api/app/config.py:532`) | Sending notifications by e-mail (`api/app/notify.py:542`) | The API | At the mail server, then in `.env` | `.env` |
| Audit collector's credential | `audit_forward_authorization` (`api/app/config.py:548`); the collector's address `audit_forward_url` (`api/app/config.py:544`) may carry one too | The header value sent with each batch of audit entries | The API | At the collector, then in `.env` | `.env`. The system check shows the address without its credentials |
| Earlier signing keys' fingerprints | `audit_checkpoint_keys` (`api/app/config.py:565`) | Public. Which earlier installation signing keys' checkpoints are still accepted | The API | Add a fingerprint when the session key changes | Not a secret |

### 2.3 Secrets the application stores

Entered through the application and kept in the database, each encrypted under the data key and named in `api/app/key_rotation.py:38`, which is the list the rotation command walks:

| What | Column | Entered by |
|---|---|---|
| Second-factor seed, and the one being set up | `users.totp_secret_enc`, `users.totp_pending_enc` | The account's owner |
| A target's sign-in (password, token, cookie, recorded steps) | `targets.auth_secret_enc`, `target_identities.auth_secret_enc` | Whoever manages the target |
| A sign-in code a person hands to a running scan | `scan_code_offers.code_enc` | A person, once |
| The model provider's key | `ai_settings.api_key_enc` | An administrator |
| The update server's token | `system_state.update_token_enc` | An administrator |
| A notification channel's secret (webhook signing secret or address) | `notification_channels.secret_enc` | An administrator |
| An issue tracker's token | `tracker_connections.secret_enc` | Whoever connects the tracker |

Not encrypted, because only a digest is kept and the value cannot be shown again: passwords (Argon2id), API tokens (SHA-256 of a 256-bit random value, `api/app/api_tokens.py:48`), recovery codes (SHA-256, `api/app/second_factor.py:150`).

## 3. The life of an installation's key

| Stage | What the product does | What is left to the operator |
|---|---|---|
| Making | Does not make the three keys: the example file and the start-up messages say how (`.env.example:5`). Refuses placeholders and short values (section 1) | Use a random generator. The length check counts characters, not randomness: 32 characters typed by a person pass it |
| Handing out | Compose gives each service the keys named for it and no other (`compose.yaml:37`, `compose.yaml:238`, `compose.yaml:374`) | Who may read `.env` and the container environment on the host |
| Keeping | Reads keys from the environment only. No vault, no hardware module and no key file is supported | Where `.env` is kept, and a copy of the data key away from the backups |
| Using | One purpose per key, derived keys per use, identifiers on everything written (section 1) | Nothing |
| Replacing | Earlier-key lists for the session key and the data key; one command to write stored data again; an audit entry `keys.rotate` with counts and the new identifier (`api/app/key_rotation.py:137`) | **When.** Nothing in the product asks for a key to be replaced after a time, and a key has no end date |
| A key that may be known to someone else | Session key: replace it and leave `RS_SECRET_KEY_PREVIOUS` empty, which ends every session at once; an administrator's **Sessions → End everyone's sessions** ends them without a restart. Data key: replace it and run the rotation; the earlier key must stay listed until `status` shows nothing under it. Callback key: replace it | Everything the data key protected was readable to whoever had the key and a copy of the database: the stored secrets of section 2.3 (target sign-ins, tokens of other systems) should be changed at their source as well. The product does not do or prompt this |
| Losing the data key | Stored secrets and evidence under it cannot be read, by anyone; the system check says how many (`api/app/system_check.py:668`) | Enter the stored secrets again. Evidence under a lost key is lost |
| Ending | A key that is removed from the environment is no longer used after the restart. Nothing is erased from the host by the product | Removing old values from `.env`, from backups of `.env` and from the platform's secret store |

## 4. The vendor's keys

| Key | What it does | Where its public half is | Where its private half is |
|---|---|---|---|
| Root and role keys for licenses, bundles, packages, catalogs and releases | Ed25519. A build trusts the public keys under `api/vendor-keys/` and nothing else when there is one (`api/app/offline/trust.py:83`, `api/vendor-keys/README.md`). A root can endorse role keys and revoke keys and licenses (`docs/adr/0024-update-and-license-trust.md`) | In the released image | Not in this repository. **[OWNER TO FILL: where each private key is kept, who can use it, and what is done when one is lost or known to someone else]** |
| Release signing key | Ed25519. Signs `SHA256SUMS` of a release's files (`deploy/sign-release.sh:66`); `deploy/verify-release.sh` checks it | Published with the release. **[OWNER TO FILL: where the public key and its identifier are published]** | A file the release job is given by name (`RS_RELEASE_SIGNING_KEY`, `deploy/sign-release.sh:54`). **[OWNER TO FILL: where it is kept and who can run the signing step]** |
| Development vendor key | Lets a development installation accept bundles made on a developer's machine | `api/app/config.py:12` | Tracked on purpose: `deploy/dev-keys/vendor-dev-private.pem`. It is trusted only when `RS_ENV=development` and the installation asks for it (`api/app/offline/trust.py:107`); a release build fails if it carries it (`api/vendor-keys/README.md`) |

## 5. What is not there

Stated so that nobody reads more into this document than the code holds.

- **No secrets manager.** Keys are environment variables. ASVS 5.0.0 V13.3.1 asks for a vault; matrix row V13 carries that gap.
- **No rotation on a schedule and no end date on a key.** The product makes replacing a key safe; it does not ask for it.
- **The scanner holds the data key**, and with it could read second-factor seeds, which it never needs (matrix row V13).
- **The installation signing key cannot be replaced by itself**: it follows the session key.
- **The callback key has no earlier-key list.**
- **The callback key is held by three services** (the API, the scanner and the listener), and the data key by two. ASVS V11.1.1 gives two holders as its example of the most a shared secret should have.
- **This document is not laid out along a key-management standard.** V11.1.1 names NIST SP 800-57 as an example of one; section 3 follows the stages of a key's life, and no mapping to that standard's sections was made.
- **Stacks that set only `RS_SECRET_KEY`** (offline, Coolify) run all three purposes from one secret. The system check warns; nothing refuses.
- **The size and kind of a SAML provider's signing key are not checked by our code**, beyond refusing SHA-1 (`crypto-inventory.md`, section 4).
- **A copy of `.env` is a copy of every key.** An encrypted disk does not help against someone who can read the running host.

## 6. Keeping this current

Changed by a pull request, like code. A change that adds a key, a secret setting or an encrypted column changes this file in the same pull request; the test named at the top fails otherwise for settings and for the columns of `api/app/key_rotation.py:38`. **[OWNER TO FILL: who reads this document again, and how often]**

## 7. For the owner to decide

Nothing below is implemented or assumed anywhere in the product.

1. **[OWNER TO FILL]** Custody of the vendor's root, role and release keys: where each is kept (hardware token, offline machine, a service), who can use it, whether two people are needed.
2. **[OWNER TO FILL]** What is done when a vendor key is lost or may be known to someone else: who decides, how fast a revocation list is published, how customers are told.
3. **[OWNER TO FILL]** Whether the vendor's keys are replaced after a set time, and after how long.
4. **[OWNER TO FILL]** What the vendor recommends to operators for replacing the session key and the data key (a period, or only after an event), so that the admin guide can say it. Today the guide says how, not when.
5. **[OWNER TO FILL]** Whether a secrets manager is to be supported (reading keys from files or from a vault instead of the environment), and which. This would be a code change (matrix row V13).
6. **[OWNER TO FILL]** Whether the scanner should stop holding the key that second-factor seeds are under, which needs a second data key or moving the seeds (matrix row V13).
7. **[OWNER TO FILL]** Who reads this document and the inventory again, and how often (section 6).
