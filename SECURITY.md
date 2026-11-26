# Security

RiftScope stores credentials of the systems it tests and sends traffic to
them. A weakness in it is taken seriously.

## Reporting a vulnerability

Write to **[security contact — to be set by AppTerrace before this is
published]**. Please do not open a public issue for it.

Say what you found, on which version and build (the account menu → *About
RiftScope* shows both), and how to see it. You will be told that the report
arrived within **[N]** working days, and what became of it.

## What is supported

Fixes are made on the latest released version. A fix for a vulnerability is
released as a new version; `CHANGELOG.md` names it under *Security*.

## What an installation can check for itself

- **Admin → System check** says whether the scan's browser runs with its
  sandbox, whether the address is served over TLS, and whether every part that
  was set up works.
- Released images carry a software bill of materials and a provenance
  attestation: `docker buildx imagetools inspect ghcr.io/<owner>/riftscope-api:<version>`.
- `deploy/README.md`, *Network posture*, describes what each container may
  reach, and `deploy/worker-egress.sh` holds the scanner to it.
