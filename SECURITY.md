# Security

RiftScope stores credentials of the systems it tests and sends traffic to
them. A weakness in it is taken seriously.

Fields marked **[OWNER TO FILL]** wait for a fact only AppTerrace has. This
file is not ready to be published while one of the first three stands.

## Reporting a vulnerability

Write to **[OWNER TO FILL: the security contact's address — to be set by
AppTerrace before this is published]**. Please do not open a public issue for
it.

Say what you found, on which version and build (the account menu → *About
RiftScope* shows both), and how to see it. A report is most useful with:

- what an attacker can do, from where, and signed in as what;
- the steps, or a request and its answer, that show it;
- whether it needs a setting that is not the default;
- whether you have told anyone else, and when you plan to.

Test only on an installation of your own. Do not use a weakness to read,
change or delete data that is not yours, and do not test a RiftScope that
belongs to someone else without their written permission.

## What happens to a report

| Step | Within | Who |
|---|---|---|
| You are told that the report arrived | **[OWNER TO FILL: N]** working days | Security contact |
| It is reproduced or refuted, and you are told which; if confirmed, it is rated with CVSS 4.0 as it applies to RiftScope | 5 working days of arriving *(working rule)* | Security contact |
| A fix is on `main`, with a root-cause note (`docs/security/root-cause-note.md`) | Critical: 7 days. High: 30 days. Medium and low: 90 days, counted from the day it was confirmed *(working rule)* | Maintainers |
| A version with the fix is released and an advisory says so | With the next release, and for critical and high without waiting for one *(working rule)* | Release manager |
| You are named in the advisory, if you want to be | With the advisory | Security contact |

The times marked *working rule* were set with this file on 12 December 2026
as what development holds itself to. **[OWNER TO FILL: confirm or change the
working-rule times here and under "Vulnerable components"; they are not a
promise to customers until confirmed]**

If a report shows that a customer's data was reached, the breach runbook
applies as well (`docs/privacy/breach-runbook.md`).

## Vulnerable components

RiftScope is built from other people's software: Python and JavaScript
packages, base images, and the engines it runs (Nuclei, ZAP, jadx, Apktool,
Chromium). Each is asked of the vulnerability databases on every change and
once a day (`.github/workflows/audit.yml`), and a release lists them
(`deploy/README.md`, the release's CycloneDX files).

| What the audit or the scan reports | What is done, and by when |
|---|---|
| A known vulnerability in a locked Python or JavaScript package (any rating) | The check fails from that day: no release is made until the package is raised or the finding is shown not to apply. Raised on `main` within 7 days if rated critical or high, 30 days otherwise *(working rule)* |
| A vulnerability rated high or critical in an image, with a fixed version | The scan fails from that day: no release until the image is rebuilt with the fix. Fixed on `main` within 7 days (critical) or 30 days (high) *(working rule)* |
| The same, where the newest release of the other project still carries it | An exception with a reason someone else can check and an end date at most 90 days ahead (`deploy/image-scan-exceptions.yaml`). On that day the scan fails again |
| A vulnerability with no fixed version, or rated below high, in an image | Listed (`deploy/image-scan.sh --all`), read at each release, not a reason to hold one |
| Any of the above that an attacker can reach in RiftScope as shipped | Handled as a vulnerability of RiftScope: the table above, with an advisory |

The first three rows are enforced by the checks themselves; a test holds
every exception to its form and its 90 days. The times to fix on `main` are
kept by people.

## What is supported

Fixes are made on the latest released version. A fix for a vulnerability is
released as a new version; `CHANGELOG.md` names it under *Security*.

**[OWNER TO FILL: the support period — for how long after its release a
version receives security fixes, and whether any earlier version does]**

## Advisories

A fixed vulnerability is announced with: the versions affected and the
version that fixes it, its CVSS 4.0 vector as it applies to RiftScope, what
an installation should do, and whether it is known to have been used. It is
named in `CHANGELOG.md` under *Security* of the fixing version.
**[OWNER TO FILL: where advisories are published and how customers are told
(GitHub Security Advisories, a mailing list, the Update Server's notices),
and whether a CVE identifier is requested]** No advisory has been issued so
far.

## What an installation can check for itself

- **Admin → System check** says whether the scan's browser runs with its
  sandbox, whether the address is served over TLS, and whether every part that
  was set up works.
- **That a release is the vendor's.** A release's files (which images it is,
  by digest, and what they are made of) and the image file for installations
  without a network are each signed with the vendor's key:
  `deploy/verify-release.sh` and `deploy/verify-images.sh` check them with
  the vendor's public key and print its identifier (`deploy/README.md`).
  **[OWNER TO FILL: where the vendor's public key and its identifier are
  published]**
- Released images carry a software bill of materials and a provenance
  attestation in the registry:
  `docker buildx imagetools inspect ghcr.io/<owner>/riftscope-api:<version>`.
  The release's own files list the same in CycloneDX 1.7.
- `deploy/README.md`, *Network posture*, describes what each container may
  reach, and `deploy/worker-egress.sh` holds the scanner to it.

## How RiftScope is developed

`docs/security/secure-development.md` holds the requirements for how it is
built, changed and released and what checks each; `docs/security/threat-model.md`
what it is protected against and what is still open. `docs/security/key-management.md`
lists every key and secret, where it lives and how it is replaced, and
`docs/security/crypto-inventory.md` every algorithm and what it protects.
