# 0020. A release carries its trust anchor and no signing tools; the image file for installations without a network is signed; what the images are built from is named exactly and scanned

- Status: accepted (roadmap package P0-14)
- Date: 2026-12-11
- Matrix rows: E11b, E10b, E9

## Context

Three rows of the gap matrix were open on what a customer receives.

- **E11b.** A key built into the image wins over configuration (`app/offline/trust.py`), but no build put one there. The key an installation trusted was whatever `RS_VENDOR_PUBLIC_KEY` its operator set, and the tools that sign licenses and bundles (`api/tools`) were copied into the image. An operator could sign their own license.
- **E10b.** The image file carried to an installation without a network had no checksum and no signature. The attestations the registry holds do not travel with a file.
- **E9.** Lock files and the downloaded engines were held to hashes and the dependency audit was in CI. Base images were named by tag, Chromium came from the Debian archive of the day, no image was scanned, and the Update Server had neither an audit nor Dependabot.

The texts these are held against, from NIST SP 800-218, *Secure Software Development Framework (SSDF) Version 1.1*, Table 1:

- PS.2: "Provide a Mechanism for Verifying Software Release Integrity (PS.2): Help software acquirers ensure that the software they acquire is legitimate and has not been tampered with." PS.2.1: "Make software integrity verification information available to software acquirers." Its first example: "Post cryptographic hashes for release files on a well-secured website."
- PW.4.1: "Acquire and maintain well-secured software components (e.g., software libraries, modules, middleware, frameworks) from commercial, open-source, and other third-party developers for use by the organization's software."
- PW.4.4: "Verify that acquired commercial, open-source, and all other third-party software components comply with the requirements, as defined by the organization, throughout their life cycles." Its first two examples: "Regularly check whether there are publicly known vulnerabilities in the software modules and services that vendors have not yet fixed." and "Build into the toolchain automatic detection of known vulnerabilities in software components."
- RV.1.1: "Gather information from software acquirers, users, and public sources on potential vulnerabilities in the software and third-party components that the software uses, and investigate all credible reports."

The trust anchor is the owner's requirement (workstream E), not a clause of a standard.

## Decision

### A released image is closed (`app/offline/trust.py`, `deploy/Dockerfile.api`, `.github/workflows/release.yml`)

1. The release job writes the repository variable `RS_VENDOR_PUBLIC_KEYS` (public keys, PEM, no secret) to `api/vendor-keys/vendor.pem` and builds the API image with `RS_RELEASE=1`. With the variable empty the job stops before it builds.
2. With `RS_RELEASE=1` the build runs `python -m app.offline.trust release-check` after the code is copied in, and the job runs it again on the image as built. It ends 0 only when all of these hold, and otherwise says which does not:
   - `vendor-keys` holds at least one `.pem` file, and no more than the rotation allows;
   - every one of them is an Ed25519 public key, and none holds a private key;
   - none is the development key, whose private half is in the repository;
   - the signing tools (`api/tools`) are not in the image.
3. Built-in keys are the only trust roots when there is one (this was already so): no environment variable adds to or replaces them. A released image therefore refuses a license or a bundle signed with any other key, whatever its operator configures.
4. The signing tools and the development key are kept out of every image built from the repository root by `.dockerignore`: the released images, and the images `docker-compose.offline.yml` and `docker-compose.coolify.yml` build. With them stay out the tests, local environments, `.env` files and anything an installation generated. `api/.dockerignore` keeps the tools out of the image the root `compose.yaml` builds. The tools are run from a checkout.
5. A build from source (`RS_RELEASE` left at 0) is not closed. It has no built-in key unless its builder put one in, and it trusts `RS_VENDOR_PUBLIC_KEY`. Whoever builds from source can change the code, so no check in the code would bind them.

### The image file is signed, and checked before it is loaded (`deploy/save-images.sh`, `deploy/verify-images.sh`)

1. `save-images.sh <directory>` writes `riftscope-images.tar.gz` (the API, web and database images), `IMAGES` (each image's name and the SHA-256 of the list of its layers), `SHA256SUMS` (the SHA-256 of those two files) and `SHA256SUMS.sig`, an Ed25519 signature of `SHA256SUMS` made with OpenSSL.
2. The private key is named by `RS_RELEASE_SIGNING_KEY` (a file). `--require-signature` makes its absence an error and leaves no checksum file behind. `--sign-only` signs a set saved elsewhere, for a key that is kept off the machine that builds; it refuses a set whose files no longer match their checksums.
3. `verify-images.sh <directory> <vendor-public-key.pem>` ends 0 only when the signature is that key's, `SHA256SUMS` names exactly the two files, and both match. Anything else prints "NOT VERIFIED" and says not to load the file. With `--loaded`, after `docker load`, it also compares the layers of the images now on the host under those names with the signed list. Layers, not ids: Docker's two image stores give one image two different ids (the containerd store names it by its manifest, the older store by its configuration), while the digest of each layer's content is the same in both. An image's settings (entrypoint, environment) are therefore not compared; they came from the file that was verified.
4. The public key reaches the installation by another way than the file. A key carried beside the file proves nothing, because whoever changed one could have changed both. The script prints the key's identifier, the same sixteen characters **System → Licensing & Offline** shows for a trusted key, to be compared with what the vendor publishes.
5. The release job saves the set as an artifact of the run. It signs it there if the secret `RS_RELEASE_SIGNING_KEY` is set; otherwise the artifact's name ends in `-UNSIGNED` and the set is signed where the key is kept before anyone is handed it.
6. Which key signs the image file is the owner's to say. The scripts take any Ed25519 key. A key of its own for releases, apart from the one that signs licenses, is what P1-12's key hierarchy will make of it.

### What the images are built from is named exactly

1. Every image a Dockerfile starts from or copies from, and every image a compose file runs, is named by tag and by digest: the two Dockerfiles under `deploy/`, and the two the root `compose.yaml` builds (`api/Dockerfile`, `web/Dockerfile`). One stated exception: `docker-compose.offline.yml` names `postgres:16` by tag, because an image loaded from a file has no registry digest to be asked for. `save-images.sh` pulls that image by digest and saves it under the tag.
2. Debian packages in both API images come from one dated snapshot of the archive (`DEBIAN_SNAPSHOT`), and Chromium is installed at one named version (`CHROMIUM_VERSION`). The build stops if the base image's package sources are not the ones the snapshot replaces, or if the snapshot does not hold that Chromium.
3. The packages the base image came with are upgraded to the snapshot's level, because Debian publishes a security fix sooner than the base image is rebuilt with it.
4. What is not used when the image runs is not in it. pip is removed (uv installs the environment). npm works in a build stage of its own, and only Playwright's driver is copied from there; the image has `node` and no npm.
5. The web image is built on nginx's stable line (1.30) and applies Alpine's package fixes at build (`apk upgrade`). **This is the one place where the packages are those of the day of the build**: Alpine keeps no dated snapshot of its archive.
6. Dependabot proposes the next digest for Dockerfiles and compose files, weekly. Nothing proposes the next snapshot: a person moves the two values together when the image scan says a fix is waiting.

### Images are scanned (`deploy/image-scan.sh`, `deploy/image-scan-exceptions.yaml`)

1. Trivy, run from its own image named by tag and digest, reads the two built images from the local Docker daemon: the operating system's packages and the libraries of the programs inside (the Python environment, Node, the JRE, the engines' jars).
2. The scan fails on a vulnerability rated HIGH or CRITICAL for which a fixed version exists. One without a fix is listed by `--all` and does not fail, because nothing in this repository could be changed to remove it.
3. An exception is an entry in `image-scan-exceptions.yaml` with the file it is excused in, a statement someone else can check and a day it ends, no more than 90 days ahead. Past that day the scan fails again. A test holds every entry to that form.
4. It runs in three places: the `images` job of `ci.yml`, the release job before either image is pushed, and `tools/gate.sh … --images` on any machine with Docker.

### What the first scan found, and what was done (11 December 2026)

The two images as they stood, with base images named by digest and nothing else changed, held 186 findings rated HIGH or CRITICAL with a fix: 106 in the API image and 80 in the web image.

| Where | Findings | What was done |
|---|---|---|
| Web image: Alpine 3.21 packages under `nginx:1.27-alpine`, an image last rebuilt in April 2025 | 80 (3 critical) | The base is now `nginx:1.30-alpine`, nginx's stable line, with Alpine's fixes applied at build. The same nginx configuration passes `nginx -t` and serves the application with its headers |
| API image: Chromium, one Debian security update behind | 38 | The snapshot moved to 11 December 2026 12:00 UTC, which holds Chromium 156.0.8078.149 |
| API image: the base image's own packages (glibc, OpenSSL, zstd) | in the base image's scan | Upgraded to the snapshot's level in the build |
| API image: the modules npm carries inside itself | 35 (1 critical) | npm is no longer in the image |
| API image: Playwright's driver 1.49.1 (CVE-2025-59288, in its browser download, which this image never runs) | 1 | The driver is 1.63.0, the version every test run of this programme used on this machine. The renderer, framing, browser sign-in and PDF tests pass inside the built image (45 passed) |
| API image: plexus-utils inside jadx 1.5.1 (CVE-2025-67030, a path traversal when an archive is extracted) | 1 | jadx is 1.5.7, its newest release, which also carries jadx's own fixes for hostile archives. A real, open-source APK decompiles through `app/apk/decompile.py` with the same classes of its own package as under 1.5.1 |
| API image: guava inside jadx and apktool (CVE-2026-102554) | 2 | No release of either tool carries the fixed guava. Excepted until 31 January 2027, with the reason |
| API image: Go modules compiled into the Nuclei 3.11.1 binary | 29 (27 distinct) | 3.11.1 is Nuclei's newest release. Excepted until 31 January 2027, each by its identifier and only in that file |

After these changes the scan of both images ends 0 with 28 entries in the exceptions file, and ends 1 again when one entry's day is set in the past.

### The Update Server

Its CI gains the same dependency audit (`pip-audit` on the packages the server image installs, `pnpm audit --prod` on the console), it gains `.github/dependabot.yml` (uv, npm, docker, docker-compose, github-actions), and its Dockerfiles and compose files name their images by tag and digest. A test in its suite holds all three (`UpdateServer:server/tests/test_supply_chain.py`). The audit's first run found two high advisories in the console's react-router 7.18.4, which is now 7.18.7. Its console moves to nginx 1.30 as RiftScope's web image does.

## What was run, and where

GitHub starts no job for this organisation at present (matrix row CI-0), so none of the workflow changes has run there. On the build machine of this work, in a Docker daemon of its own, with lab keys generated for the purpose:

- Both images were built from the Dockerfiles as committed, except for a few lines after each `FROM` that let the build reach the network through this machine's proxy, and with the base images pulled by their digests through a registry mirror (`mirror.gcr.io`), because Docker Hub refused this machine's pulls. The digests were read from Docker Hub's catalogue.
- A build with `RS_RELEASE=1` and no key stopped at the release check. With a lab key it passed, and the image answered `release check: this build trusts <identifier>`.
- In that image, with `RS_VENDOR_PUBLIC_KEY` set to another key, in production and in development with `RS_TRUST_DEV_VENDOR_KEY=true`: a license signed with the built-in key verified, and one signed with the other key was refused. In the image built without a key, the same configuration trusted the other key: that is a build from source.
- The closed image started against a new local database, migrated it to head, answered `/api/health`, and ran as the unprivileged account.
- The image set was saved (1.1 GB), signed, and verified; signed in a second step with `--sign-only`; refused under another key; refused with one byte added to the file. The three images were removed, loaded from the file, and matched the signed list; another image under one of the names did not.

## What this does not do

- **The production key is not in the repository.** `RS_VENDOR_PUBLIC_KEYS` is the owner's to set, as is where the private half of the release key lives. Until the variable is set, the release job stops at its first step. No release has been made.
- **Images in the registry are not signed.** They carry BuildKit's SBOM and provenance attestations, as before. A signature a customer can verify on a pulled image, and a CycloneDX SBOM that travels with the image file, are P1-11 (rows E10 and E8).
- **A key for the image file is not revoked by anything in the product.** An installation's administrator checks the file with a key they were given; if that key is lost, they have to be told. Revocation delivered in a bundle is P1-12.
- **A vulnerability without a fix does not fail the scan**, and neither does one rated below HIGH. `--all` lists them.
- **Twenty-eight known findings ship, excepted.** They are in other projects' programs (Nuclei, jadx, apktool) whose newest releases do not carry the fix. The exceptions end on 31 January 2027; nothing in them says a finding cannot be reached.
- **The web image's Alpine packages are not held to a date**, as said above, and the `# syntax=` line of the two development Dockerfiles names BuildKit's frontend by tag.
- **The Update Server's images are named by digest and not scanned.** Bringing it to the same release steps is P1-11.
- **The database image and the optional MobSF image are named by digest and not scanned here.** They are other projects' images, taken as published.
- **The snapshot grows old.** Between the day a Debian fix is published and the day someone moves the snapshot, the image is built with the older package. The scan is what says so.
- **The gate on a machine without Docker does not build or scan images.** `tools/gate.sh` runs those steps only when asked (`--images`).
- **A build from source is outside all of this**, as said above.
