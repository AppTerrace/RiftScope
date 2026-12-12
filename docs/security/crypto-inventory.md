# Cryptographic inventory

Every place RiftScope encrypts, signs, hashes or draws a random value: the algorithm and its parameters, the key, the library that does the arithmetic, where it is in the code and what it protects. Written from the code on 12 December 2026 (roadmap package P1-10) against OWASP ASVS 5.0.0 V11.1.2. The keys themselves, and how each is made, kept and replaced, are in `key-management.md` beside this file.

- A reference such as `api/app/atrest.py:113` is a file of this repository and a line in it, as they were when this was written. `api/tests/test_security_documents.py` fails when a file named here is gone, when a line named here is past the end of its file, and when a constant this inventory states (the token algorithm, the one-time code's digits, period and window, the nonce and key-identifier lengths, the derivation labels, the password hash's parameters) no longer has the value written here.
- The column **Appendix C** is how OWASP ASVS 5.0.0 Appendix C (*Cryptography Standards*) lists the algorithm: **A** approved, **L** legacy, **D** disallowed, as read from the appendix at tag `v5.0.0` (`docs/standards-gap-matrix-asvs.md` names the file and its checksum). "not listed" means the appendix has no entry that names it. This is a reading of a list, not a judgement of the product.
- Not in this inventory: what the scan engine does towards a target (`api/app/scanning/`). It connects to systems under test with whatever those systems offer, on purpose, and protects nothing of RiftScope's with it.
- Fields that need the vendor's decision are marked **[OWNER TO FILL]** and listed in section 8.

## 1. Libraries

No cryptographic primitive is written in this repository. One piece of arithmetic over a library primitive is ours: the one-time code (section 3).

| Library | Declared in | Used for |
|---|---|---|
| `cryptography` | `api/pyproject.toml:26` | Fernet, AES-GCM, HKDF, Ed25519, reading certificates |
| `argon2-cffi` | `api/pyproject.toml:14` | Password hashes |
| `pyjwt` | `api/pyproject.toml:15` | Signing and reading the session and the two notes of a sign-in |
| `authlib` | `api/pyproject.toml:16` | OpenID Connect: the code flow, PKCE, reading the ID token |
| `signxml`, `lxml` | `api/pyproject.toml:30`, `api/pyproject.toml:29` | Verifying the signature of a SAML answer |
| Python's `hashlib`, `hmac`, `secrets`, `os.urandom`, `ssl` | the standard library | Digests, HMAC, random values, TLS as a client |
| OpenSSL, as the web server, the database and the deploy scripts use it | the images | TLS as a server, release signatures, certificates |

Versions are fixed by hash in `api/uv.lock`. None of these is asked for in a formally validated build (FIPS 140); ASVS V11.2.1 leaves unclear whether that is what it means (annex row V11.2.1).

## 2. Encryption

| Use | Algorithm and parameters | Key | Where | Protects | Appendix C |
|---|---|---|---|---|---|
| Secrets stored in the database (the columns of `api/app/key_rotation.py:38`) | Fernet: AES-128 in CBC mode with PKCS7 padding, then HMAC-SHA-256 over the whole token, checked before anything is decrypted. Stored as `rsk1.<key identifier>.<token>` | 32 bytes derived from the data key: HKDF-SHA-256, no salt, label `riftscope.target-auth.v1` (`api/app/keys.py:98`). Fernet uses half to sign and half to encrypt | `api/app/crypto.py:75`, `api/app/crypto.py:81`; `api/tests/test_keys.py` | Second-factor seeds, targets' sign-ins, tokens and secrets of other systems | CBC: **L**. HMAC-SHA-256: **A** |
| Evidence stored in the database (columns of type `EncryptedBytes`, `EncryptedText`, `EncryptedJSON` in `api/app/models.py`) | AES-256-GCM, 12-byte nonce from `os.urandom` for each value, 16-byte tag; the header (`RSE1` or `rse1.` and the key identifier) is authenticated with the value | 32 bytes derived from the data key's material: HKDF-SHA-256, no salt, label `riftscope.evidence.v1` (`api/app/atrest.py:113`) | `api/app/atrest.py:125`, `api/app/atrest.py:157`, `api/app/atrest.py:193`; `api/tests/test_atrest.py:85` | Requests and answers that prove a finding, screenshots, attachments, authorization documents, reports and their drafts, specification and design documents | **A** |
| Backups | AES-256-GCM over pieces of 1 MiB. A 7-byte random prefix for the stream, then a 4-byte piece number and one byte that marks the last piece, make each nonce: a piece cannot be moved, dropped or the stream cut short unnoticed. Header `RSB1` and the key identifier | 32 bytes derived from the data key's material: HKDF-SHA-256, no salt, label `riftscope.backup.v1` (`api/app/atrest.py:92`) | `api/app/atrest.py:240`, `api/app/atrest.py:258`, `api/app/atrest.py:285`; `deploy/backup.sh:84`; `api/tests/test_atrest.py:123` | The database dump and the content archive | **A** |

What is not encrypted by the application, and relies on the disk: finding text, the request log, the audit log and the files of the content volume (`docs/guide/install.md`, *Encryption at rest*).

A random 96-bit nonce under one key is safe for a number of values far above what an installation stores, but not without limit; the usual bound is 2^32 values under one key. Nothing counts them. Replacing the data key starts the count again.

## 3. Signatures and message authentication

| Use | Algorithm and parameters | Key | Where | Appendix C |
|---|---|---|---|---|
| Sessions, the note between the two steps of a sign-in, the note that ties a SAML request to a browser | JWT signed with HMAC-SHA-256 (`HS256`) and read with that algorithm alone; each kind names itself in `typ` and `aud` and must carry `iat` and `exp` | The session key, as given | `api/app/keys.py:173`, `api/app/keys.py:193`, `api/app/keys.py:213`; `api/tests/test_token_kinds.py` | **A** |
| Audit checkpoints, a released report's manifest | Ed25519 | The installation signing key: HKDF-SHA-256 of the session key, label `riftscope.installation-signing.v1`, used as the 32-byte seed (`api/app/installation_key.py:47`) | `api/app/installation_key.py:65`, `api/app/installation_key.py:126`, `api/app/audit_checkpoints.py:144` | **A** |
| Licenses, content bundles, packages, catalogs, revocation lists, role-key endorsements | Ed25519 | The vendor's keys (`key-management.md`, section 4) | `api/app/offline/signing.py`, `api/app/offline/trust.py:61`, `api/app/offline/hierarchy.py` | **A** |
| A release's files | Ed25519 over `SHA256SUMS`, which holds the SHA-256 of every file | The vendor's release signing key | `deploy/sign-release.sh:66`, `deploy/verify-release.sh` | **A** |
| Callback tokens of the out-of-band check | 20 random hexadecimal characters and the first 12 hexadecimal characters (48 bits) of their HMAC-SHA-256; compared in constant time | The callback key after one HMAC-SHA-256 under the label `riftscope-oast-v1` (`api/app/keys.py:148`) | `api/app/oast/tokens.py:26`, `api/app/oast/tokens.py:42`, `api/app/oast/tokens.py:53` | HMAC-SHA-256: **A**. The tag is cut to 48 bits so that the token fits a DNS label: it tells this installation's tokens from noise and is not what proves a finding |
| One-time codes (second factor) | TOTP, RFC 6238: HMAC-SHA-1, 6 digits, a step of 30 seconds, the step before and after taken too, a step never taken twice; compared in constant time. The truncation is our code over the library's HMAC | A 20-byte random seed for each account (`api/app/totp.py:33`), stored encrypted (section 2) | `api/app/totp.py:26`, `api/app/totp.py:50`, `api/app/totp.py:68`; `api/tests/test_totp.py:22` | HMAC-SHA-1: **L**. It is what authenticator applications implement |
| Outgoing webhooks | `X-RiftScope-Signature: sha256=` and the HMAC-SHA-256 of the body, where the channel has a secret | The channel's secret, stored encrypted | `api/app/notify.py:416`, `api/app/notify.py:457` | **A** |
| A SAML answer, verified | XML signature over the response or the assertion, verified by `signxml` against the provider's configured certificate only; a signature or a digest made with SHA-1 is refused (`api/tests/test_saml.py:246`). The algorithm is the provider's choice: in practice RSA with SHA-256 (`rsa-sha256`), which is RSA PKCS#1 v1.5 | The identity provider's key; its public half is `RS_SAML_IDP_CERTIFICATE` | `api/app/saml.py:327`, `api/app/saml.py:339` | RSA PKCS#1 v1.5 signatures: **D** (annex row V11.6.1). The key's size and kind are not checked by our code |
| An OpenID Connect ID token, verified | The provider's choice among what its metadata offers; verified by `authlib` against the provider's published keys | The identity provider's keys | `api/app/routers/oidc.py:32` | Depends on the provider. **Not determined here**: which algorithms the library takes was not read from its source |

This installation does not sign SAML requests (`api/app/saml.py:548`) and takes no encrypted assertion.

## 4. Hashes and key derivation

| Use | Algorithm and parameters | Where | Appendix C |
|---|---|---|---|
| Passwords | Argon2id with the library's defaults: with the locked version, 3 passes, 64 MiB, 4 lanes, a 16-byte salt and a 32-byte hash. The parameters are not written in our code; the test named above fails when the library's defaults stop being these. A hash made with older parameters is not made again at sign-in (annex row V11.4.2) | `api/app/security.py:12`, `api/app/security.py:19`, `api/app/security.py:23` | **A** |
| Database roles' passwords | SCRAM-SHA-256 verifier, made on the client's side of the connection | `api/app/dbroles.py:190` | not listed |
| API tokens | SHA-256 of the token, which is 32 random bytes; only the digest is stored | `api/app/api_tokens.py:48`, `api/app/api_tokens.py:54` | **A** |
| Recovery codes | SHA-256 of the account's id and the code. A code is 16 characters of a 31-character alphabet (about 79 bits): a fast hash over a value that is not long enough to make guessing from a stolen database hopeless by itself (annex rows V6.5.2, V11.5.1) | `api/app/second_factor.py:58`, `api/app/second_factor.py:150` | SHA-256: **A**; the use is the gap |
| Keys for each use from the data key and the session key | HKDF-SHA-256, no salt, a fixed label for each use | `api/app/keys.py:98`, `api/app/atrest.py:113`, `api/app/installation_key.py:47` | **A** |
| Key identifiers | The first 12 hexadecimal characters (48 bits) of HMAC-SHA-256 of a label and the purpose, under the key. A label to find the right key with, not an integrity check | `api/app/keys.py:79` | **A** |
| The audit log's chain | SHA-256 of the previous entry's hash and the entry's content in a canonical form | `api/app/audit.py:98`; `api/tests/test_audit.py` | **A** |
| The pseudonym an erased account leaves in the audit log | HMAC-SHA-256 of the address under a key made from the data key | `api/app/audit.py:61` | **A** |
| Digests of stored files, of a release's files, of a backup's files and of an upload the operator's scanner refused | SHA-256 | `api/app/attachments.py:108`, `api/app/documents.py:55`, `deploy/sign-release.sh:117`, `deploy/backup.sh:19`, `api/app/upload_scan.py:214` | **A** |
| Fingerprints of public keys and certificates | SHA-256 | `api/app/installation_key.py:53`, `api/app/offline/signing.py:50`, `api/app/saml.py:572` | **A** |
| Looking a password up in an imported list of breached passwords | SHA-1, because that is the form such lists are published in. A lookup key, declared as not for security to the library | `api/app/password_policy.py:220` | SHA-1: **L**; nothing is protected by it here |

No MD5 anywhere under `api/app`; the lint rule S324 fails on MD5 and SHA-1 used as a hash (`api/pyproject.toml:58`).

## 5. Random values

All from the operating system's generator, through `secrets`, `os.urandom` or `uuid.uuid4`.

| Value | Size | Where |
|---|---|---|
| API token | 256 bits | `api/app/api_tokens.py:54` |
| Session id | 122 bits (a version 4 UUID); it is carried inside the signed session and never accepted by itself | `api/app/sessions.py:254` |
| Second-factor seed | 160 bits | `api/app/totp.py:36` |
| Verification token for a target | 192 bits | `api/app/verification.py:35` |
| Upload id | 192 bits | `api/app/staging.py:167` |
| SAML request id | 160 bits | `api/app/saml.py:187` |
| Nonces of stored evidence and backups | 96 bits and 56 bits of prefix (section 2) | `api/app/atrest.py:125`, `api/app/atrest.py:258` |
| A generated temporary password | 20 characters of a 31-character alphabet, about 99 bits; it expires and must be replaced at first use | `api/app/routers/users.py:240` |
| The first administrator's password, when none is given | 18 random bytes, 144 bits | `api/app/seed.py:117` |
| Recovery code | about 79 bits (section 4) | `api/app/second_factor.py:139` |
| Callback token | 80 bits and a 48-bit tag (section 3) | `api/app/oast/tokens.py:48` |

ASVS V11.5.1 asks for 128 bits at least. The temporary password, the recovery code and the callback token are below it; the first two are guarded by the lock on wrong attempts (annex row V11.5.1).

## 6. Transport

| Connection | What the product sets | Where | Appendix C |
|---|---|---|---|
| Browser to the web server, with the TLS overlay | TLS 1.2 and 1.3 only. For TLS 1.2 six suites, all ECDHE with AES-GCM or ChaCha20-Poly1305. HSTS for a year | `deploy/web-listen.sh:32`, `deploy/web-listen.sh:33`, `deploy/nginx.conf:31`; `tools/tls-smoke.py` | AES-GCM, ChaCha20-Poly1305: **A** |
| Browser to a proxy in front of the stack (the default) | Nothing: the proxy ends TLS and its settings are the operator's | `docs/guide/install.md`, *TLS inside the stack* | the operator's |
| The API, the scanner and the listener to the database, with the TLS overlay | TLS 1.2 at least; the client checks the certificate and the name (`sslmode=verify-full`) against the internal authority | `deploy/docker-compose.tls.yml:52`, `deploy/docker-compose.tls.yml:62`, `deploy/pg_hba.tls.conf` | |
| The same without the overlay | Not encrypted, on the stack's own network | `compose.yaml` | |
| Certificates from `deploy/make-certs.sh` | ECDSA P-256 keys, SHA-256 signatures; the authority for ten years, a certificate for 397 days | `deploy/make-certs.sh:46`, `deploy/make-certs.sh:69`, `deploy/make-certs.sh:76` | **A** |
| The API to the mail server | TLS with the system's trusted authorities, from the start or by STARTTLS (on unless turned off) | `api/app/notify.py:542`, `api/app/notify.py:551`, `api/app/notify.py:558` | the library's defaults |
| The API to the audit collector | TLS with the system's authorities, or with the authority file the operator names | `api/app/audit_forward.py:210` | the library's defaults |
| The API to the identity provider, the update server, a model provider, an issue tracker, a webhook | TLS as the HTTP library and the system's authorities give it. No call under `api/app` outside the scan engine turns certificate checking off (searched for `verify=False`, `CERT_NONE` and `check_hostname = False` on the day this was written) | the callers under `api/app` | the library's defaults |
| The API and the scanner to MobSF | Not encrypted, on a network that holds only those three services | `docs/guide/install.md`, *TLS inside the stack* | |

Which protocol versions and suites the Python clients offer is the interpreter's and OpenSSL's default in the image; it is not set or tested by our code.

## 7. Against Appendix C, in one place

- **Disallowed in the appendix and accepted here:** RSA PKCS#1 v1.5 signatures on a SAML answer, because identity providers send them (section 3). SAML is off unless configured.
- **Legacy in the appendix and used here:** CBC inside Fernet for stored secrets (section 2); HMAC-SHA-1 for one-time codes (section 3); SHA-1 as a lookup key for imported password lists (section 4).
- **Below what V11.5.1 asks:** three random values (section 5).
- **Fixed in code:** the algorithms cannot be changed by a setting, and the signed formats of licenses and bundles carry no algorithm identifier (matrix row F2, annex row V11.2.2). A move to another algorithm, a post-quantum one included, is a release.

## 8. For the owner to decide

Nothing below is implemented or assumed anywhere in the product.

1. **[OWNER TO FILL]** Which list of approved algorithms the vendor holds itself to (ASVS Appendix C as read here, a national list, a customer's), and who signs off an exception such as the three in section 7.
2. **[OWNER TO FILL]** Whether stored secrets move from Fernet to AES-256-GCM, as evidence already is. It needs every stored secret written again, which the rotation command can do; annex row V11.3.2 puts it in roadmap package P2-1.
3. **[OWNER TO FILL]** Whether a SAML answer signed with RSA PKCS#1 v1.5 stays accepted, and whether a smallest key size is to be asked for.
4. **[OWNER TO FILL]** Whether a formally validated cryptographic module is a requirement for any customer (ASVS V11.2.1).
5. **[OWNER TO FILL]** The plan for algorithms that hold against a quantum computer: none is used today, and the signed formats would need an algorithm identifier first (matrix row F2).
6. **[OWNER TO FILL]** Who reads this inventory again, and how often (`key-management.md`, section 6).
