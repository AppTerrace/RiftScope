# 0024. A vendor key endorses role keys; a root-signed list revokes keys and withdraws licenses and travels in bundles; a bundle has a last day of import; the vendor's tools sign through a program that holds the key

- Status: accepted (roadmap package P1-12)
- Date: 2026-12-12
- Matrix rows: E11, E12

## Context

Two rows of the gap matrix were open on what an installation believes of a file it is handed.

- **E11.** One key signed everything: licenses, bundles, packages, the catalog. A key that signs definitions on a server every day was therefore also a key that could issue a license. If it was lost, the only remedy was a new build with another key in it. And a bundle had no end: a bundle made before a release was withdrawn could be handed to an installation a year later and would install.
- **E12.** A license verified without a network, and nothing could take it back: a license issued by mistake, refunded, or issued by someone who stole the key stayed valid until its own expiry.

The signing interface (`app/offline/signing.py`) had a `KmsSigner` since the first release, and nothing used it: both vendor tools read a private key from a file.

The text this is held against, from NIST SP 800-218, *Secure Software Development Framework (SSDF) Version 1.1*, Table 1, as quoted in record 0020:

- PS.2: "Provide a Mechanism for Verifying Software Release Integrity (PS.2): Help software acquirers ensure that the software they acquire is legitimate and has not been tampered with." PS.2.1: "Make software integrity verification information available to software acquirers."

The matrix also names the EU Cyber Resilience Act, Annex I, Part II(7), for row E11. Its wording was not read again for this record and nothing below rests on it; the owner has said the product is not sold on the EU market. Offline revocation of a license is the owner's requirement (workstream E), not a clause of a standard.

A hard requirement from the owner: everything signed the old way, by the vendor key itself, keeps verifying.

## Decision

### 1. Roots and role keys (`app/offline/hierarchy.py`)

1. A **root** is a key the installation already trusts as it is (`app/offline/trust.py`, record 0020): built into a release, or named in `RS_VENDOR_PUBLIC_KEY` by whoever built from source. Nothing about which keys are roots changes. The development key is a root only where it was one before.
2. A root's own signature is accepted for every role, as a bare 64-byte Ed25519 signature. That is the old way, unchanged.
3. A **role key** is a key for which a root has signed a **certificate**: the key, its id, the roles it may sign for, the day it was issued and, if the vendor wants one, a last day. The roles are `license`, `bundle`, `package`, `catalog` and `release`. A key may hold several.
4. The certificate travels with what the role key signs. In an archive, the `.sig` file holds an envelope (`riftsig/1`) with the signature and the certificate in place of the bare signature. In a license file and in the catalog, the certificate is a field of the wrapper beside `signature`. An installation therefore needs no new build to meet a new role key.
5. A role key is accepted for its roles only. A key endorsed for bundles and packages does not sign a license; the refusal says which roles the key has.
6. Only a root signs a certificate. A certificate signed by a role key, by a key nobody trusts, or changed after it was signed, is refused.
7. A certificate's last day is held against the day a document is **taken**: a license installed, a bundle or package imported. A license already installed is not undone when the certificate of the key that issued it ends; revocation is the way to undo it.
8. What a root signs for a certificate or a list begins with a line that names the kind (`riftscope:riftcert/1`, `riftscope:riftrevocations/1`). The same key signs licenses and manifests, and a signature made for one kind of document must never be one for another.
9. A certificate seen with a valid signature is kept in the offline data directory (`trust/certificates/`). A signature that travels without one, which is the case for a license pasted as a key (`RSK1-…` has room for a key id and a signature only), is then held against the role keys already seen. (A delta carries its target's `manifest.sig` byte for byte, so the envelope and its certificate travel with it.) Stored certificates are verified again each time they are read.

### 2. Revocation (`app/offline/hierarchy.py`, `app/offline/service.py`)

1. A **revocation list** (`riftrevocations/1`) is a document a root signs: a number, a date, the ids of revoked keys and the ids of withdrawn licenses, each with a reason. A list names everything revoked so far.
2. Only a root signs a list. A role key cannot revoke anything.
3. A list arrives **inside a bundle**: the field `trust_revocations` of a v1 manifest or a v2 index. It is not a new archive member, because builds from before this record refuse an archive with a file its manifest does not list, while they read past a manifest field they do not know. A v2 bundle may carry a list and nothing else. A list can also be taken from a file of its own: `python -m app.offline.hierarchy take <file>`.
4. The installation keeps each list as it was signed, in the offline data directory (`trust/revocations/`). No table was added. Every stored list is verified against the roots again when it is read, so a file written there by hand changes nothing.
5. Lists only add. What one list revokes stays revoked on that installation whatever a later list says. To give back a license withdrawn by mistake, the vendor issues it again under a new id.
6. A revoked key signs nothing that is accepted: no bundle, package, license, catalog. That includes the license **in use**: an installed license whose signing key is revoked is not valid from then on. The content of a v1 bundle whose signing key is revoked stops being used by scans.
7. A root can be revoked, by a list another root signs or by one it signs itself. Every certificate it issued falls with it.
8. A list is applied unless a list with a lower number had already revoked the key that signed it. So a root that was revoked cannot revoke afterwards, and a list it signed before still counts.
9. A withdrawn license is treated as a license that does not verify: the installation runs as Community, and what it holds stays readable. This is the path an expired license already takes (`app/entitlements.py`), with the vendor's reason shown.
10. The list a bundle carries is taken **before** the license is asked whether it allows the import, because the list may withdraw that license. It is taken once the bundle's own signature has verified. If the list is not one a root signed, the bundle is refused whole.
11. A list that newly revokes something is written to the audit log (`trust.revocations`: its number, who signed it, what it revoked) and committed there even when the bundle that carried it is then refused.
12. **System → Licensing & Offline** (`GET /api/system/offline`) says which trusted keys are revoked, which role keys have been seen, the number of the newest list, and what the lists revoke.

### 3. A bundle has a last day of import (`app/offline/bundle.py`, `app/offline/package.py`)

1. A v1 manifest and a v2 index may carry `not_after`, an ISO date inside what is signed. Past that day the bundle is refused, before anything is extracted.
2. The day is judged against the later of the clock and the latest day the installation has ever seen (`service.observe_date`), as a license's expiry is. Setting the clock back does not revive a bundle.
3. Expiry is about **import**. Definitions already installed stay in use, as before.
4. A bundle without `not_after` imports as it always did. A `not_after` that is not a date, or lies before the day the bundle was made, is refused and not read as "no expiry".

### 4. The vendor's tools sign through the signer interface (`api/tools/signers.py`)

1. `riftbundle`, `riftlicense` and the new `rifttrust` take their key one of two ways: `--key file.pem`, or `--sign-command '<program>' --public-key pub.pem`. In the second, the private key stays in a KMS or an HSM: the program is run without a shell, gets the bytes to sign on standard input and answers with the signature. This is the `KmsSigner` that existed, now with something behind it.
2. Every answer of the program is verified against the public key before it is used. A program bound to another key signs nothing, and the tool says so.
3. `--certificate` names the role key's certificate; what the tool signs then carries it.
4. `rifttrust certify` issues a certificate, `rifttrust revoke` signs a list (starting from the last one, with a higher number), `rifttrust show` verifies either against the root's public key.
5. No KMS product is named or bundled. Which one holds the keys, and the program that reaches it, are the owner's.

### 5. What stays as it was

- Licenses, bundles, packages and catalogs signed by a vendor key itself verify exactly as before. `bundle.verify`, `package.verify_*` and `license.verify` still take one public key, for the tools and for anything that called them that way.
- A build from before this record reads a bundle that carries `not_after` or a list, when a vendor key signed it: both are fields it reads past. It does not hold the bundle to either.
- A build from before this record refuses anything a **role key** signed, as it refuses any key it does not know. The vendor signs with role keys once the installations it serves run a build that has this record.

## What was run, and where

On the build machine of this work, against a local PostgreSQL, with keys made when each test runs:

- `api/tests/test_key_hierarchy.py`: the hierarchy (roles, forged and altered certificates, a certificate's end, the separation of what a root signs), revocation (a revoked role key, a revoked root, a list from a role key, a forged file in the data directory, lists that only add, a restart), bundles (a v1 and a v2 bundle built the old way import; an expired v1 and v2 bundle is refused, also with the clock set back; a bundle signed by a revoked key is refused; content from a key revoked later stops being used), licenses (one built the old way installs; a withdrawn one falls back to Community with data readable and does not install again; one from a revoked key stops being valid), the catalog's role, and the three tools signing through a program that holds the key.
- The existing suites for offline import, trust, definitions, online updates, activation, deltas, release integrity and entitlements pass unchanged; they sign the old way with the development key.

## What this does not do

- **The Update Server uses it only when it is configured to** (Update Server commits `8d4aeb4` to `c74fd61`, 12 December 2026; its guide is `docs/signing-keys.md` there). With a certificate file set for a key it signs with that role key and sends the certificate along; with `US_BUNDLE_VALID_DAYS` a bundle gets its last day; with `US_REVOCATIONS_FILE` a bundle carries the list. All of these are unset by default, so what customers receive is as before this record until the owner sets them. Its tests run this repository's reader on what the server builds (`server/tests/test_riftscope_reads.py` there); no container and no real signing service was part of that.
- **The first license from a role key has to arrive as a file.** A pasted key (`RSK1-…`) carries no certificate, so an installation that has not yet seen the role key's certificate cannot verify it (decision 1.9).
- **The catalog is not held to a certificate's end**, only to the key's role and to revocation (`app/offline/updates.py`); decision 1.7 names licenses, bundles and packages. The Update Server is stricter here: it signs nothing with a key whose certificate has ended.
- **The online catalog carries no list.** An installation that only updates online learns of a revocation when it imports a bundle or is given the list as a file.
- **No role key, root key or list exists.** They are the owner's to make. Nothing here generates a key that stands for the vendor's outside tests.
- **The lists are in the installation's own data directory.** Whoever can delete files there can make it forget them until the next bundle brings the current list. An installation that never imports a bundle never learns of a revocation. No table was added for this; a copy in the database would survive the loss of the directory and would need a migration.
- **An installed license is not re-checked against a certificate's end**, only against revocation (decision 1.7).
- **Installed definition packages from a key revoked later stay in use.** Only the v1 bundle's content is dropped (decision 2.6). A release the vendor names is withdrawn by the release revocation that already existed; packages a thief made under their own numbers are not reached by it.
- **Nobody is told when the newest list is old.** The status page shows its number; nothing warns that no bundle has arrived for a long time.
- **The image file for installations without a network is still checked against a key given out of band** (`deploy/verify-images.sh`, record 0020). The `release` role exists, and `python -m app.offline.hierarchy key <id>` on a running installation says whether a list revoked that key; the script itself does not read certificates or lists.
- **Two roots that revoke each other** leave the list with the lower number standing. With every root revoked nothing verifies, and the installation runs as Community until it is rebuilt with a new key.
- **A threshold of several roots** (more than one signature needed for a certificate or a list) is not built.

## Consequences

- An installation does nothing on upgrade. Its license and its installed bundle verify as before.
- The vendor can keep the root off the machines that sign every day: endorse a key for bundles and packages and one for licenses, and use the root only to endorse and to revoke.
- Before revoking a key that issued licenses in use, the vendor has to issue those licenses again under another key, or the installations fall back to Community when the list arrives.
- A bundle with a short life has to be made again for a customer who imports late. How many days a bundle lives is the vendor's choice per bundle.
- Considered and not chosen: a new archive member for the list (older builds refuse the whole bundle); a table for revocations (a schema migration, which this package was to do without); roots that cannot be revoked (the one key in use today is a root, and its loss was the case the row named).
