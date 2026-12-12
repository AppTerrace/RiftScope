# 0023. A release says what it is made of in CycloneDX 1.7, names its images by digest in one signed set, and is archived with its tag; the workflows are held to four rules by a check in the gate

- Status: accepted (roadmap package P1-11)
- Date: 2026-12-12
- Matrix rows: E8, E10, PS.2, PS.3, PO.5, PW.7, RV.1

## Context

After P0-14 (`0020-release-integrity.md`) a release was built closed, scanned, and its image file for installations without a network was signed. Four things were still open on the rows above.

- **E8.** The only bill of materials was BuildKit's attestation in the registry, which is SPDX. Nothing in CycloneDX, and nothing that travels with a file.
- **E10.** An image pulled from the registry had no signature a customer could check. The workflows named their actions by tag.
- **PS.3.** No release had an archive: the files of a run are deleted after its retention time.
- **PO.5, PW.7.** `ci.yml` declared no permissions for its token, and nothing analysed the workflows or held anyone to a reason when a linter rule was switched off.

The texts these are held against, from NIST SP 800-218, *Secure Software Development Framework (SSDF) Version 1.1*, Table 1:

- PS.2.1: "Make software integrity verification information available to software acquirers."
- PS.3.1: "Securely archive the necessary files and supporting data (e.g., integrity verification information, provenance data) to be retained for each software release." Its second example: "Store and protect release integrity verification information and provenance data, such as by keeping it in a separate location from the release files or by signing the data."
- PS.3.2: "Collect, safeguard, maintain, and share provenance data for all components of each software release (e.g., in a software bill of materials [SBOM])." Its first and third examples: "Make the provenance data available to software acquirers in accordance with the organization's policies, preferably using standards-based formats." and "Protect the integrity of provenance data, and provide a way for recipients to verify provenance data integrity."
- PO.5.1: "Separate and protect each environment involved in software development."
- PW.7.1: "Determine whether code review (a person looks directly at the code to find issues) and/or code analysis (tools are used to find issues in code, either in a fully automated way or in conjunction with a person) should be used, as defined by the organization."
- RV.1.1: "Gather information from software acquirers, users, and public sources on potential vulnerabilities in the software and third-party components that the software uses, and investigate all credible reports."

The format is CycloneDX 1.7 (ECMA-424, second edition). Its JSON schema, `bom-1.7.schema.json`, requires of a document `bomFormat`, `specVersion` and `version`; everything else it holds is optional and typed.

## Decision

### 1. Four CycloneDX 1.7 files per release (`tools/sbom.py`, `deploy/image-scan.sh --sbom`)

| File | Made from | Holds |
|---|---|---|
| `riftscope-api.cdx.json` | `api/uv.lock` | Every package the API image is installed from: what the project depends on outside its development group, and what those depend on, with the SHA-256 of each source archive and what depends on what |
| `riftscope-web.cdx.json` | `web/pnpm-lock.yaml` | The packages under the web app's `dependencies` and what they depend on, with the SHA-512 the lock file holds for each |
| `image-riftscope-api.cdx.json`, `image-riftscope-web.cdx.json` | The built images, read by the scanner that scans them (Trivy, named by digest) | The operating system's packages and the programs inside: Chromium, the JRE, Node, the engines |

1. The two lists from lock files are written by this repository's own tool, because the lock file is the statement of what is installed, and a tool of ours can be held to the list the audit reads: a test compares the API list with `uv export --no-dev`, package by package and version by version. It follows the lock file and not the machine it runs on: a package locked for another platform is listed with the condition it is installed under.
2. The serial number is derived from the lock file's digest and the timestamp is `SOURCE_DATE_EPOCH` when set, so the same lock file and version give the same bytes.
3. Every file is held to the standard's own schema before anything is pushed (`tools/sbom.py check --schema`). The four schema files are kept as CycloneDX publishes them, beside the tests, each held to its digest.
4. A scanner may still write an earlier 1.x version. `check --restamp` gives such a file the version 1.7 and then holds it to the 1.7 schema; a file that fails is refused and left as it was. CycloneDX adds to its earlier versions; whether that held for a given file is decided by the schema and not assumed.
5. The lists name no supplier and no license. The licenses are in `THIRD-PARTY-NOTICES.md`.

### 2. One signed set per release (`deploy/sign-release.sh`, `deploy/verify-release.sh`)

1. The release job writes a `RELEASE` file: the version, the commit, and each image as `image <name>:<version> sha256:<digest>`, where the digest is the one the registry took the image under (`docker buildx build --metadata-file`).
2. `sign-release.sh` writes `SHA256SUMS` over `RELEASE` and the four lists and signs it with the vendor's Ed25519 key, the key and the method of the image file (`0020`, part 2): `RS_RELEASE_SIGNING_KEY`, `--require-signature`, `--sign-only`. It refuses a `RELEASE` file with a line it does not know, a set without a list, and anything in the directory that is not a plain file.
3. `verify-release.sh <directory> <vendor-public-key.pem>` ends 0 only when the signature is that key's, the checksum file names every file in the directory and nothing that is not there, and every file matches. Then it prints each image as `name@sha256:digest`.
4. **This is the signature on a pulled image.** A registry cannot answer a pull by digest with other content, so an image pulled by a digest from a verified `RELEASE` file is the released one. The digest is that of the image index, which holds the image together with BuildKit's provenance and SBOM attestations: the signature covers the image with its build record attached.
5. The set travels two ways: attached to the tag (part 3), and as an artifact of the run beside the image file, to be carried with it to an installation without a network.

Considered and not chosen: **keyless signing with Sigstore (cosign)**. It needs no key of the owner's, and it is what most registries' tooling expects. It also writes the repository's name and the workflow's path into a public log at every release, and a verifier needs the network. Whether this repository's name may stand in a public log is the owner's to decide. It can be added beside the signed set without changing it (`id-token: write` is not among the writes `tools/static_checks.py` allows the release workflow, so adding it is a visible change).

### 3. The archive is the GitHub release of the tag (`.github/workflows/release.yml`)

1. The last step of the release job creates a GitHub release for the tag and attaches the signed set. A release's files stay for as long as the repository keeps the release; a run's artifacts are deleted after their retention time.
2. Without the signing key the release is created as a draft and the artifact's name ends in `-UNSIGNED`. It is published by hand after the set is signed where the key is kept.
3. The images themselves are archived by the registry under their version and digest. The image file for installations without a network is an artifact of the run, not attached: it is larger than a gigabyte, and where a copy of what was handed to a customer is kept is the owner's to say.

### 4. The workflows are code, and a check reads them (`tools/static_checks.py`)

1. Every workflow declares `permissions: contents: read`. The release workflow's publishing job is given `packages: write` and `contents: write` for itself; a write the check's list does not name fails the gate.
2. No workflow starts on `pull_request_target` or `workflow_run`.
3. Every action is named by a commit, with the version in a comment. The commits are the ones the tags pointed at on 12 December 2026, read with `git ls-remote`. Dependabot proposes the next.
4. No value an outsider writes (a pull request's title, a branch name) is put into a command line by the workflow.
5. In the application, a suppression of one of eleven linter rules where being wrong means injection or code execution is listed with its reason in `tools/static-suppressions.txt`. One that is not listed fails the gate.
6. The check is a step of CI's API job and of `tools/gate.sh`, after the secret scan.

### 5. The audit also runs on a schedule (`.github/workflows/audit.yml`)

The dependency audit and the image scan of CI, daily, whether or not anything was pushed. A test holds its commands to those of the CI jobs of the same names.

## What was run, and where

GitHub starts no job for this organisation at present (matrix row CI-0): **no workflow change here has run**, and no release has been made. There was no Docker on the machine of this work, so no image was built, scanned or listed. What was run there, on 12 December 2026:

- `tools/sbom.py api` and `web` on the repository's lock files: 66 and 69 components, both passing the CycloneDX 1.7 schema. The API list equals `uv export --no-dev` (66 packages, same versions).
- A dry run of the set with keys made for it: the two lists and a `RELEASE` file with made-up digests, signed with `--require-signature`, verified. Under another key, with one byte added to a list, and with a file added to the directory: `NOT VERIFIED` each time.
- The tests of `api/tests/test_release_files.py` and `api/tests/test_static_checks.py`, where a stand-in plays the scanner.

## What this does not do

- **The image lists have not been produced.** Which CycloneDX version the scanner at its pinned version writes was not observed; the release job restamps an earlier one only if it passes the 1.7 schema, and stops otherwise.
- **The release on a test tag has not been made.** The roadmap's proof ("a release dry run on a test tag whose signature and SBOM verify") needs GitHub to run the job and the owner's key and variable; the dry run above is the part that needs neither.
- **Tags are not signed, and nothing checks that they are.** That needs a key of the person who tags.
- **A pull by version is not checked by anything.** `docker pull …:1.2.3` takes what the registry holds under that name; the check is the pull by digest.
- **The lists from lock files name packages, not files in the image.** A package locked and not installed on the image's platform is listed with its condition; the image lists say what is there.
- **The Update Server has none of this.** Its lint lacks the security rules, and it has no release workflow, static check, CycloneDX list or signed set.
- **Nobody is told when the daily audit fails**, beyond GitHub's own notice to whoever changed the schedule last.
- **The public key reaches a customer by a way this repository does not define**, as in `0020`.
