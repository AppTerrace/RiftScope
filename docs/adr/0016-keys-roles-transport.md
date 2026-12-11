# 0016. One key per purpose, a database account per process, and TLS the stack can end itself

- Status: accepted (roadmap package P0-10)
- Date: 2026-12-11
- Matrix rows: E2, V12, V13, E6

## Context

Four rows of the gap matrix describe one weakness seen from four sides:

1. **V13.** One secret, `RS_SECRET_KEY`, signed sessions, encrypted every secret kept in the database (through a derived key) and signed the callback tokens. It was given to three processes that are not trusted alike: the API, the scanner (which runs a browser on pages a target wrote) and the callback listener (which targets reach by design). All three connected to the database with the same account. Code that ran in the scanner or the listener could have signed a session for any user and read every stored credential. The API description (`/api/docs`, `/api/openapi.json`) was served to anyone.
2. **E2, V12.** The web server listened on plain HTTP and left TLS to a proxy in front. No `Strict-Transport-Security` was sent. The API, the scanner and the listener spoke to the database without TLS.
3. **E6.** Where no `RS_ADMIN_PASSWORD` was set, the first administrator's password was generated and written to the log. Nothing scanned the repository for a secret committed by mistake.

The standard the rows are held against is OWASP ASVS 5.0.0: V12.2.1 and V12.3.1 (secure communication), V13.2.2, V13.3.2 and V13.4.5 (configuration), as the matrix and the roadmap cite them. The requirements are named here, not quoted: this decision maps the product's controls to them and does not restate their text.

## Decision

### Keys (`app/keys.py`)

1. Three keys, one per purpose. `RS_SECRET_KEY` signs sessions and the short-lived notes of a sign-in (the SAML request, the pending second factor). `RS_DATA_KEY` encrypts what is kept in the database. `RS_OAST_KEY` signs callback tokens.
2. Where `RS_DATA_KEY` or `RS_OAST_KEY` is unset, the key is derived from `RS_SECRET_KEY` exactly as before, so an installation that sets nothing new reads everything it stored. The system check then says that one secret does more than one job.
3. Each key has an identifier: the first twelve hexadecimal characters of an HMAC-SHA-256 of a fixed label and the purpose under the key. It is shown in the system check and the audit log, and does not help to find the key.
4. A session token carries the identifier of the key that signed it (`kid`) and is checked against that key only. A token without one (issued before this) is tried against each key held.
5. A stored secret is written as `rsk1.<key identifier>.<token>`. A value without that prefix (stored before this) is tried against each key held. The cipher is unchanged: Fernet (AES-128-CBC with HMAC-SHA-256).
6. Earlier keys are listed in `RS_SECRET_KEY_PREVIOUS` and `RS_DATA_KEY_PREVIOUS`. They are read with, never written with.
7. Outside development the API does not start while a key is a placeholder, is shorter than 32 characters, or equals another purpose's key.

### Rotation (`python -m app.keys status|rotate`, `app/key_rotation.py`)

8. A registry names the nine columns that hold an encrypted value. `status` counts, for each, what is under the current key, under an earlier one, and unreadable. `rotate` writes what is under an earlier key again under the current one, row by row, each as a compare-and-swap, so it can be interrupted and run again and never overwrites a value changed meanwhile.
9. A rotation is an audit entry (`keys.rotate`: the counts and the new key's identifier). The command exits 1 while something stays unreadable.
10. A test reads the models and fails when a column named like an encrypted one is missing from the registry.

### Which process holds what

11. The scanner needs the data key (it signs in to targets) and, where callbacks are on, the callback key. It does not need the session key: the shipped `worker` service is not given it. A scanner that holds it all the same runs, writes a warning to its log and reports the fact; the system check shows it for each scanner.
12. The callback listener needs the callback key only. Outside development it does not start if `RS_SECRET_KEY`, `RS_DATA_KEY` or one of their `_PREVIOUS` settings is in its environment, or without `RS_OAST_KEY`.
13. A process without `RS_SECRET_KEY` holds no session key at all: there is no fallback to a built-in value outside development.

### Database accounts (`app/dbroles.py`)

14. `python -m app.dbroles ensure`, run by the API's start command after the migrations, creates or updates two roles where their passwords are set (`RS_WORKER_DB_PASSWORD`, `RS_CALLBACK_DB_PASSWORD`). The password is sent as a SCRAM-SHA-256 verifier computed on the client, so the statement, and any log of it, holds no password.
15. **The scanner's role** has the application's rights with these taken away: nothing on recovery codes, API tokens and the SAML replay table; read only on users, sign-in settings, agent access settings, license records, authorizations and audit checkpoints.
16. **The listener's role** reaches the three callback tables and nothing else.
17. The system check reports, for each scanner, whether its account could change a user account. The listener writes a warning when its account reads more than its tables.
18. No schema migration: the roles are grants.

### Transport

19. The web image writes its listener when it starts (`web-listen.sh`). With a certificate at `/etc/riftscope/tls/` it listens on 443 with TLS 1.2 and 1.3 and ECDHE AEAD suites, and port 80 answers 308 to the same address over https. Without one it listens on plain HTTP as before. `RS_TLS=required` makes a missing certificate an error.
20. `Strict-Transport-Security: max-age=31536000; includeSubDomains` is sent on every answer that went out over TLS: by the web server where it ends TLS or the proxy in front says it did (`X-Forwarded-Proto`), and by the API where the public address is https. The web server drops the API's copy so that a browser sees one.
21. `deploy/docker-compose.tls.yml` is an overlay for `compose.yaml`: the web listener above, a database that accepts TLS connections only (TLS 1.2 at least, `deploy/pg_hba.tls.conf`), and `sslmode=verify-full` with the installation's own authority for the API, the scanner and the listener. `deploy/make-certs.sh` makes that authority and the database's certificate.
22. TLS stays optional in the shipped stack: an installation behind a proxy that ends TLS (Coolify) needs no certificate inside.

### The rest

23. The API description is served to a signed-in user only.
24. The first administrator: at start-up only from a usable `RS_ADMIN_PASSWORD`; otherwise by `python -m app.seed first-admin`, which prints a generated password once to the terminal of whoever ran it. No password is passed to the log.
25. `tools/secret_scan.py` runs the product's own secret rules over every tracked file, in the gate and in CI. What is expected (test fixtures, the tracked development key) is in an allow-list by file, kind and exact count, so one more is a failure. It prints where, never the value.

## Consequences

- **An upgrade needs two new values in `.env`**: `RS_DATA_KEY` and `RS_WORKER_DB_PASSWORD` (with the callback profile also `RS_OAST_KEY` and `RS_CALLBACK_DB_PASSWORD`). `docker compose` does not start without the first two.
- **After the first start with `RS_DATA_KEY`, run `python -m app.keys rotate`.** Until then the stored secrets are under the key derived from `RS_SECRET_KEY`, which the scanner no longer holds: a scan that signs in to a target fails in between.
- The offline and Coolify stacks, where scans run inside the API process, start as before with nothing new set.
- An installation without `RS_ADMIN_PASSWORD` no longer finds a password in its log. It runs one command.
- `/api/docs` and `/api/openapi.json` need a sign-in. A client generator that fetched the description without one sends a token.
- A callback listener started with the API's whole environment no longer starts.

## What this does not do

- ~~The password is not changed at first sign-in.~~ **Closed afterwards** (migration 0086, approved by the owner on 11 December 2026): `users.must_change_password` is set for the first administrator however the password was given, for an account an administrator types a password for, and by *Reset password*. While it is set, a session can change the password and nothing else, and the new password must be another one. Accounts that existed keep working as they are. What it still does not do: an initial password that is never used does not expire by time.
- The scanner's role can still read the users table (it needs who requested a scan), which holds the Argon2 password hashes and the encrypted second-factor seeds, and the scanner holds the data key those seeds are under. Closing that needs a key the scanner is not given, or those columns moved out of its reach.
- The scanner's role is the application's rights minus a list. A table added later is writable by it until the list names it. It was verified with one real scan run as that role, not with every kind of work the scanner does (APK analysis, design reading, schedules).
- The listener's role can remove callback rows (it prunes old hits), so code that ran in it could hide a callback.
- The key that signs audit checkpoints and report manifests is still derived from `RS_SECRET_KEY`: changing the session key changes it, and the earlier fingerprint goes into `RS_AUDIT_CHECKPOINT_KEYS`.
- The API and the scanner reach MobSF over plain HTTP, on a network that holds only those services. MobSF's image serves no TLS.
- The single sign-on cookie that lives for the ten minutes of a sign-in is not covered by `RS_SECRET_KEY_PREVIOUS`: a sign-in in flight while the key is changed is started again.
- The interactive page at `/api/docs` loads its script from a public CDN, as FastAPI's does. An air-gapped installation gets the description (`/api/openapi.json`) and no page.
- Keys still come from the environment. Nothing here puts them in a KMS or an HSM.
- The secret scan reads the tracked files. The history was scanned once, by hand, in a shallow copy of the repository, not from the first commit.
- The TLS overlay was verified piece by piece (the database and the web server started from the stock images with the overlay's settings, on one machine). The whole stack was not started with it.
