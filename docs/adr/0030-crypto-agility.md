# 0030. A signature names its scheme and which schemes are required is a setting; ML-DSA-65 beside Ed25519 as two signatures; role keys and revocation per scheme; every encrypted or hashed format is read by the identifier it carries

- Status: accepted (roadmap package P2-1)
- Date: 2026-12-12
- Matrix rows: F2

## Context

Row F2 of the gap matrix: the algorithms were fixed in code. Every vendor signature was Ed25519 because the reader said so. A signed file carried a format version (`riftsig/1`, `riftcert/1`) and no name for the algorithm, so a second scheme could not be added beside the first: nothing in the data could tell one from the other, and nothing in the configuration could say which one an installation asks for.

The texts this is held against, each read at its publisher on 2026-12-12.

- OWASP ASVS 5.0.0, V11.2.2 (Level 2), from `5.0/en/0x20-V11-Cryptography.md` at tag `v5.0.0` of github.com/OWASP/ASVS: "Verify that the application is designed with crypto agility such that random number, authenticated encryption, MAC, or hashing algorithms, key lengths, rounds, ciphers and modes can be reconfigured, upgraded, or swapped at any time, to protect against cryptographic breaks. Similarly, it must also be possible to replace keys and passwords and re-encrypt data. This will allow for seamless upgrades to post-quantum cryptography (PQC), once high-assurance implementations of approved PQC schemes or standards are widely available."
- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*, the final publication of October 2026 (nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf). The initial public draft of 12 November 2024 carries a notice that it was withdrawn on 27 October 2026 and is followed by this one; the draft is not what is quoted.
  - Section 1: "Ultimately, ensuring this smooth transition requires building long-term cryptographic agility into organizational infrastructure to allow for seamless updates as post-quantum standards evolve."
  - Section 4.1.1: "NIST will instead deprecate all quantum-vulnerable digital signature algorithms after 2030 and disallow their use under NIST standards and guidelines after 2035." Table 2 lists EdDSA [FIPS186] at "≥ 128 bits of classical security strength" as "Deprecated after 2030" and "Disallowed after 2035". Table 3 lists ML-DSA-65 [FIPS204] in security category 3.
  - Section 3.2.2: "Common techniques for hybrid digital signatures involve the use of dual signatures, which consist of two or more signatures on a common message. It may also be known as a hybrid signature or composite signature. The verification of the dual signature requires all of the component signatures to be successfully verified, such as by creating a single logical composite signature from two or more component signature algorithms. As in the case of hybrid key-establishment, the security properties of hybrid signatures are complex and need to be carefully analyzed." And: "Dual signatures could be used to sign user data (e.g., a document, e-mail) or digital certificates that contain references to user key pairs within a PKI. Existing NIST standards and guidelines accommodate their use provided that at least one component digital signature algorithm is NIST-approved."
  - Section 3.2 leaves the choice open: "NIST leaves the decision to each specific application as to whether it can afford the implementation cost, performance reduction, and engineering complexity (including proper and independent security reviews) of a hybrid mode for key establishment or the use of dual signatures."
- FIPS 204, *Module-Lattice-Based Digital Signature Standard*, published 13 August 2024 (nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf), "Table 2. Sizes (in bytes) of keys and signatures of ML-DSA": for ML-DSA-65 a private key of 4032, a public key of 1952 and a signature of 3309.

What these dates mean for an installation is for its owner and its auditors to say. This record says which algorithm is used where and which library provides it. It does not say that the library's implementation, or the build of it in a released image, has passed any validation programme.

Two hard requirements from the owner: everything signed so far keeps verifying under the default configuration, and no new dependency.

## Decision

### 1. A registry of signature schemes (`api/app/offline/schemes.py`)

1. A scheme is an identifier, the type of its public key, the length of its signature and a function that checks one. The module imports nothing of the product.
2. Two are built in. `ed25519` is Ed25519 (RFC 8032). `ml-dsa-65` is ML-DSA-65 (FIPS 204), as the `cryptography` library provides it (`hazmat.primitives.asymmetric.mldsa`; version 50.0.2 in `api/uv.lock`, over the OpenSSL that library is built with). The module adds no arithmetic of its own. ML-DSA signatures are made and checked with the empty context string, the library's default.
3. Which scheme a key is of is read from the key. A signature is checked only under a key of the scheme it says it is of: a name that does not match the key verifies nothing.
4. A third scheme is one more entry. A test adds one to the registry (Ed448, for the test only) and signs, endorses and verifies with it through the unchanged readers.

### 2. The identifier travels with the signature: `riftsig/2` (`api/app/offline/signing.py`)

1. `{"format":"riftsig/2","signatures":[{"alg":"<scheme>","signature":"<base64>","certificate":<as before, or absent>}, …]}`. Each signature is over the same bytes. One signature per scheme; at most four.
2. A bare 64-byte signature and a `riftsig/1` envelope are read exactly as before and mean `ed25519`.
3. One Ed25519 signature is still **written** in the older forms (bare, or `riftsig/1` with a certificate). `riftsig/2` is written only for a signature of another scheme, or for more than one. So nothing changes for an installation of an earlier version until the vendor signs with a second scheme, and such an installation then answers that the file is in a newer form and to upgrade first.
4. A JSON document that carries its signature beside its payload (a license, the update catalog, a revocation list) keeps `signature` (and `certificate`) as the Ed25519 one, and gains a field `riftsig` holding the envelope when there is more. An earlier version reads `signature` and ignores the field it does not know: a dual-signed license still installs there.
5. The cap on a `.sig` file goes from 4,096 to 14,336 bytes (`bundle.MAX_SIGNATURE_BYTES`). The sum is beside the constant: an ML-DSA-65 signature in base64 (4,412) with its role key's certificate at that certificate's own cap (8,192; 7,513 as measured), an Ed25519 signature (88) with its certificate (1,024 allowed; 476 as measured), and 200 for names and punctuation: 13,916. The largest envelope the tests build is 12,624 bytes. The cap on a certificate's signed text (4,096) and on a stored certificate (8,192) did not need to move; the arithmetic for an ML-DSA-65 key is beside them in `hierarchy.py`.

### 3. Which schemes are required is configuration (`RS_SIGNATURE_SCHEMES`)

1. The setting is a comma-separated list of scheme names. The default is `ed25519`. `ed25519,ml-dsa-65` is the dual signature of IR 8547 section 3.2.2: two signatures, by two keys, over the same bytes, and both must hold. There is no composite format and no combined key.
2. The rule (`hierarchy.verify_all`):
   - every scheme the setting lists must have a signature that verifies under a key of that scheme which is trusted for the role and not revoked;
   - a signature of a scheme this build does not know refuses the file, wherever in the envelope it stands, with the reason and "Upgrade RiftScope first". The vendor therefore starts signing with a new scheme only once installations know it;
   - a signature of a scheme that is known and not required is verified when the installation trusts a key of that scheme, and then has to hold. Without such a key it is passed over. It never counts in place of a required one.
3. A refusal for this reason has a code of its own (`scheme`) and says what to do. A file with a valid Ed25519 signature and no ML-DSA-65 one, under a setting that asks for both, is told: it "is refused only because this installation's configuration now requires more than it was signed with", with the setting's value, and that the vendor must sign with each scheme or the setting be changed. Where the installation trusts no key of a required scheme, the message says that too.
4. A setting that cannot be read (an unknown name, an empty list) stops the API from starting, as a missing vendor key does. A required scheme with no trusted key does not stop the start; it is reported (`GET /api/system/offline`, `python -m app.offline.hierarchy status`) and nothing verifies until a key is there.
5. The installed license is read again under the setting each time it is read. Tightening the setting therefore makes a license with fewer signatures invalid, and the installation runs as the Community edition until one with each signature is installed. It is refused for the reason any older file is, and the message says that the setting is the only reason: the license is the one signed thing an installation keeps reading.
6. Where one key id is recorded for a file (a license record, an imported bundle) it is the signer of the first scheme the setting lists.

### 4. Keys, role certificates and revocation per scheme (`trust.py`, `hierarchy.py`)

1. `trust.py` reads the public keys of every registered scheme from `api/vendor-keys/` and `RS_VENDOR_PUBLIC_KEY`; each trusted key carries its scheme.
2. **A root endorses role keys of its own scheme only.** An ML-DSA-65 root signs the certificate of an ML-DSA-65 role key; an Ed25519 root of an Ed25519 one. There is no cross-scheme endorsement: a certificate in which a key of one scheme endorses a key of another is refused by the reader and not written by the issuer. The reason: if an Ed25519 root could endorse an ML-DSA-65 role key, the ML-DSA-65 signature of a dual-signed file would rest on Ed25519 after all, and the second signature would add nothing against the break it is there for.
3. A certificate's wrapper names the scheme of the root's signature in `alg`. Absent means `ed25519`, so every certificate issued so far reads as it did, and an Ed25519 certificate is still written without the field.
4. A revocation list is a root's to sign and carries no certificate. It is signed like any other document: `signature` for one Ed25519 root, `riftsig` for a root of another scheme or one of each.
   - **Taking** a list asks for a root signature of every scheme the setting requires.
   - A list **already kept** is read again with one valid root signature of any known scheme. So making the setting stricter never gives back what a list took away.
   - A list is passed over only when every root that signed it was revoked by an earlier list.
5. A revoked key of either scheme refuses what it signed. A revoked root of either scheme takes the role keys it endorsed with it.

### 5. Where this applies

Content bundles (both forms), definition packages, deltas (which carry the target's `manifest.sig` byte for byte), the update catalog, revocation lists and licenses in their file form all go through the one rule of part 3.

**Open point: the pasted license key.** `RSK1-…` holds a key id (8 bytes), one signature of exactly 64 bytes and the compressed payload. It is Ed25519 only, and says so when it is asked to carry a license that has no Ed25519 signature. An installation that requires a second scheme refuses a pasted key with the reason of part 3 and takes its license as a file. A second form of the key would need: a new prefix (`RSK2`; this version already answers "a newer kind" to one); a scheme name and a length for each signature; room for the signature, which for ML-DSA-65 alone is 3,309 bytes, 5,295 characters in the key's alphabet, where a whole key is 300 to 400 characters today; a higher cap on the pasted text (8,192 characters now); and a decision about certificates, which do not fit (an ML-DSA-65 certificate is about 7,500 bytes) and which a key already travels without. Whether a text of some six thousand characters is still something a person pastes is the owner's call; none was built.

### 6. What the installation's own key signs (`api/app/installation_key.py`)

1. An audit checkpoint, a released report's manifest and the record of a risk acceptance each carry `"alg": "ed25519/v1"` inside the signed text. Verification used to check an Ed25519 signature whatever the statement said.
2. It now reads the name from the statement and looks the scheme up in the registry (`<scheme>/v1`). A statement that names no algorithm, or one this build does not know, is refused with that reason; a statement is never checked under a key of another scheme than the one it names. The checkpoint check and the system check report the reason.
3. The installation still signs with Ed25519 only. A second installation key was not asked for and was not built: what is here is the reader's side of a later change.

### 7. Encrypted and hashed formats: the reader goes by the identifier (`api/app/crypto_formats.py`)

Each of these already named its form in the data. Not every reader went by the name. The table is printed from the code (`python -m app.crypto_formats`), and a test holds this record to it. The paths in it are under `api/`.

| Format | Identifier in the data | Algorithms | Where the reader goes by it | An identifier it does not know |
|---|---|---|---|---|
| Stored secret (a sign-in, a token, a second factor's seed) | `rsk1`: the start of the value: `rsk1.<key identifier>.` | Fernet: AES-128-CBC with HMAC-SHA-256 | `app/crypto.py`, `decrypt_bytes` | refused: written by a later version |
| Evidence value, bytes | `RSE1`: the first four bytes; the key identifier follows | HKDF (SHA-256) from the data key, then AES-256-GCM | `app/atrest.py`, `state_of_bytes` | counted as unreadable and left as it is |
| Evidence value, text | `rse1`: the start of the value: `rse1.<key identifier>.` | HKDF (SHA-256) from the data key, then AES-256-GCM | `app/atrest.py`, `state_of_text` | counted as unreadable and left as it is |
| Backup file | `RSB1`: the first four bytes; the key identifier follows | HKDF (SHA-256) from the data key, then AES-256-GCM, in pieces | `app/atrest.py`, `decrypt_stream` | refused: written by a later version |
| Digest of stored evidence | `sha-256/v1`: the column `digest_alg` beside the digest | SHA-256 | `app/evidence_integrity.py`, `standing` | said to be of an unknown algorithm; not checked |
| Vendor signature (bundle, definition package, delta, catalog, license file) | `riftsig/2`: `format`, and `alg` on each signature: `ed25519`, `ml-dsa-65` (`riftsig/1` and a bare signature mean `ed25519`) | Ed25519 (RFC 8032); ML-DSA-65 (FIPS 204) | `app/offline/hierarchy.py`, `verify_all` | refused: upgrade RiftScope first |
| Role certificate | `riftcert/1`: `format`, and `alg` for the vendor key's signature (absent means `ed25519`) | Ed25519 (RFC 8032); ML-DSA-65 (FIPS 204) | `app/offline/hierarchy.py`, `read_certificate` | refused: upgrade RiftScope first |
| Revocation list | `riftrevocations/1`: `format`; signed as a vendor signature (`riftsig`) | Ed25519 (RFC 8032); ML-DSA-65 (FIPS 204) | `app/offline/hierarchy.py`, `read_revocations` | refused: upgrade RiftScope first |
| License key (the pasted form of a license) | `RSK1`: the first four characters, and a version byte inside | Ed25519 (RFC 8032) only: the form has room for one signature of 64 bytes | `app/offline/licensekey.py`, `decode_license` | refused: a newer kind of key |
| Statement signed by the installation (audit checkpoint, report manifest, risk acceptance) | `ed25519/v1`: `alg` inside the signed text | Ed25519 (RFC 8032); the reader also checks ml-dsa-65/v1 | `app/installation_key.py`, `problem` | refused: upgrade RiftScope first |

What changed in the readers:

- A stored secret under another number (`rsk2.`) is refused as written by a later version. Before, it was tried as a Fernet token and reported as damaged.
- A backup that begins `RSB2` is refused by name. Before, it was "not an encrypted RiftScope backup file".
- A stored evidence value headed `RSE2` or `rse2.`, with a key identifier where an encrypted value has one, is counted as unreadable and left as it is. Before, it was counted as plain, and `python -m app.keys rotate` would have encrypted it a second time. A value in these columns cannot be refused outright: values stored before encryption have no header at all and must keep reading (record 0017).
- A digest of stored evidence is taken again by the algorithm its row names, through a table with one entry. A row whose digest names another algorithm is not checked as SHA-256; the screenshot route says `unknown-algorithm`, where it used to say `no-digest`.
- A pasted license key that begins `RSK2-` is called a newer kind of key.

No second cipher and no second hash were added, and nothing stored was written again. Each of these formats still has exactly one form.

### 8. The vendor's tools (`api/tools/`)

1. `--key` may be given once per scheme, and `--sign-command` with `--public-key` in pairs; the scheme is read from each key. Two keys sign the same file twice and write `riftsig/2`. `--certificate` may be repeated and goes to the key it names.
2. A signing program (a KMS or an HSM behind `--sign-command`) answers with the signature of its key's scheme: 64 bytes, or 3,309 for ML-DSA-65, or their base64. Every answer is checked against the public key before it is used, as before.
3. `riftbundle keygen --scheme ml-dsa-65` makes a key of that scheme. `rifttrust certify` given a root of each scheme signs with the one of the role key's scheme; `rifttrust revoke` given both signs the list with both.
4. Each `verify` and `rifttrust show` takes `--schemes`, to hold a file to what an installation with that setting would ask, and prints which key made each signature. A tool's verify holds **every** signature in a file against the keys it was given, and refuses one it has no key for: it is the vendor reading its own work.

### 9. The Update Server's copy

The Update Server signs with its own copy of this code (`libs/riftdefs/src/riftdefs/` in its repository). It was not changed with this record. Until it is, it signs as it does today, which every installation at the default setting accepts; an installation set to require `ml-dsa-65` can be served only by the tools of part 8. What has to be mirrored there:

| File (Update Server) | What |
|---|---|
| `libs/riftdefs/src/riftdefs/schemes.py` (new) | A copy of `api/app/offline/schemes.py`, which imports nothing of RiftScope |
| `…/riftdefs/signing.py` | `SIGNATURE_FORMAT_V2`, `Part`, `envelope`, `seal`, `wrapper_fields`, `open_signature`, `sealed_in`, `verify_sealed`; `Signer.scheme`, `signs_with`, `for_scheme`, `signatures`, and `seal` through them; `LocalSigner` for any registered scheme; `MultiSigner`; `command_signer` taking the answer's length from the key's scheme (it expects 64 bytes today); the `scheme` code of `SignatureRefused` |
| `…/riftdefs/hierarchy.py` | `Root` and `RoleKey` with a scheme; `normal_pem` and `roots` reading every registered scheme; `issue_certificate` signing with the root of the role key's scheme and writing `alg`; `read_certificate` reading `alg` and refusing an unknown or a crossed one; `issue_revocations` through `wrapper_fields`, `read_revocations` reading `riftsig` with a list of required schemes; `open_signature`, `check_against` and `signed_by` reading every part of an envelope |
| `…/riftdefs/bundle.py`, `package.py` | `MAX_SIGNATURE_BYTES` 4,096 → 14,336 (both files have the constant; `delta.py` reads `package.py`'s); the check of a bundled list's shape accepts `riftsig` where it asks for `signature` |
| `…/riftdefs/license.py` | `wrap` and `issue` writing `wrapper_fields(signer.signatures(payload))`; `_unwrap` and `verify` reading `sealed_in` |
| `…/riftdefs/licensekey.py` | The refusal to encode a license with no Ed25519 signature, and the "newer kind" answer to `RSK2-` |
| `server/app/config.py`, `server/app/keys.py` | A second key per role (file, or signing program with its public key) and its certificate; root public keys of both schemes in `US_ROOT_PUBLIC_KEY_FILE`; `Keyring.signer` answering a `MultiSigner` when two are set; `Keyring.check` reading every part; the message that says the root file "holds no Ed25519 public key" |
| `server/app/cli.py` | Its key generation, for a key of the second scheme |
| `server/app/services/licenses.py`, `activations.py`, `instances.py`, `bundles.py` | No change of their own if `wrap`, `issue`, `verify` and `Keyring` are changed as above: they sign and check through them. `instances.py` signs the catalog through `wrap` |
| `server/tests/riftscope_reader.py` and the tests that use it | A reading by RiftScope's own code of what the server signs with two keys, under `RS_SIGNATURE_SCHEMES=ed25519,ml-dsa-65`. The functions it calls in RiftScope kept their signatures |

Its `cryptography` is at the same version in both of its lock files (50.0.2); no dependency changes there either.

## What this does not do

- **Sessions.** The session token is HS256, fixed in `api/app/security.py`. That file belongs to another package of work and was not touched.
- **No second cipher, hash or key derivation.** Stored secrets are Fernet, evidence and backups HKDF-SHA-256 with AES-256-GCM, digests SHA-256. The readers now go by the identifier; a second form of any of them, and writing stored data again under it (ASVS V11.2.2: "re-encrypt data"), is not built. Writing again under a new *key* exists (records 0016, 0017).
- **Digests without an identifier.** These are SHA-256 with nothing in the data that says so: the columns named `sha256` in `api/app/models.py` (stored reports and their drafts, documents, attachments and others), the hash chain of the audit log, the file hashes in a bundle's and a package's manifest (the field is named `sha256`), a key id (the first 16 hexadecimal characters of the SHA-256 of the public key), and the digest a revocation list is known by. Giving the stored ones an identifier is a column each: a schema migration, which was not asked for.
- **Password hashing** is another module's (`api/app/security.py`) and was not looked at here.
- **One key id per record.** A license record and an imported bundle keep the id of one signing key. With two signatures the second key's id is verified and not stored. A later revocation of the second key is therefore seen wherever the signature is read again (the installed license, every time) and not for a bundle whose content was already installed. Keeping every signer is a column on those records: a migration.
- **The installation's key** is Ed25519. Part 6 is the reader only.
- **The license key** is Ed25519 only (part 5).
- **The Licensing & Offline page** does not show a key's scheme or the required schemes yet; the API route and the status command do.
- **The floor of the library in `api/pyproject.toml`** is still `cryptography>=42`, a version from before the library had ML-DSA. Images are built from the lock file, which pins 50.0.2. Raising the floor is a dependency change for the owner to approve.
- **No statement about the strength of the dual signature beyond its parts.** IR 8547 section 3.2.2: "the security properties of hybrid signatures are complex and need to be carefully analyzed." Here the two signatures are independent, over the same bytes, and both are required; an attacker who can strip one gets a file that is refused. No analysis beyond that was made, and no independent review.

## What was run, and where

On the development machine, against a local PostgreSQL, with the locked `cryptography` 50.0.2 (OpenSSL 4.0.3 as that wheel reports it). ML-DSA-65 keys were generated, and signatures made and checked, by the test suite in that environment. Nothing was run inside a built image, on another architecture, or against a KMS or an HSM: the signing program in the tests is a script that holds a key file.

## Checks

`api/tests/test_signature_schemes.py`, `api/tests/test_crypto_agility.py`, `api/tests/test_installation_alg.py`, `api/tests/test_crypto_formats.py`, `api/tests/test_vendor_tools_schemes.py`; additions to `test_trust.py`, `test_atrest_columns.py`, `test_evidence_integrity.py` and `test_deprecations.py`. The cases the roadmap names are in `test_crypto_agility.py` under (a) to (e): the default configuration reads everything signed so far; with `ml-dsa-65` added, a dual-signed file verifies, a file with one of the two is refused with the reason, and older data is refused only because the setting asks for more; an unknown scheme name is refused; a changed ML-DSA-65 signature is refused; a role certificate and a revocation work for an ML-DSA-65 key.
