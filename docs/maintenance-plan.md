# Maintaining RiftScope through 13 December 2029

This plan starts on 13 December 2026. Dates for work are proposed engineering
targets. The [deprecation policy](deprecation-policy.md) and any longer
customer commitments govern what can be retired. The owner must approve the
support window, service levels and budget before promising them to customers.

## First month

1. **Restore independent release checks.** Resolve the GitHub Actions billing
   lock and confirm that a new run actually executes. Inspect branch rules
   and verify that a failing check prevents merging. Until then, record the
   revision, commands, test counts and results from an isolated local runner
   with each change. A missing check has no passing result.
2. **Name accountable people.** Fill the contact and advisory details in
   [SECURITY.md](../SECURITY.md) and the review teams in
   [CODEOWNERS](../.github/CODEOWNERS). Each area needs a primary and backup.
   Ask both to demonstrate access to the release and incident procedures.
3. **Reconcile security findings.** Check the repository's outstanding
   dependency alerts against the exact lockfiles and delivered image digests.
   Review all image exceptions by 15 January 2027, ahead of the 31 January
   expiration. Record the package version, evidence, owner and resolution.
   Never extend the whole list to get a passing build.
4. **Baseline the installation.** Inventory application revisions, image
   digests, database versions, update channels, authentication providers and
   backup recovery points. Record weekly database and object growth, time to
   restore and the age of the newest verified backup. Keep secrets out of
   these records.

## Upgrade sequence

| Target | Work | Evidence to retain |
|---|---|---|
| February 2027 | Qualify Node.js 26 for the web build, CI and PDF rendering. Keep the browser tooling and fonts matched. | Frozen install, type checks, tests, both image builds and representative English and Indonesian report renders. |
| March 2027 | Move off Node.js 22 before 30 April. | Canary build on the intended platform and successful rollback to the previous image. |
| December 2027 | Trial Python 3.14 or newer and PostgreSQL 18 or newer in separate rehearsals. Notify customers early about support changes. | Validated dependency wheels, a restored copy, migration logs, data checks and measured downtime. Avoid changing two runtimes in the same rollout. |
| June 2028 | Move off Python 3.12 before October. Verify both the API and offline build paths. | Both products pass their release checks with the deployed interpreter. Retain support evidence for offline customers. |
| August 2028 | Complete the PostgreSQL 16 transition before 9 November. | Verified backup, tested major upgrade or dump and restore, original volume kept intact, role and grant checks, release file digests and audit chain verification. |
| January 2029 | Select the next Node.js LTS supported beyond the planning window. Recheck the actual published dates. | Compatibility workflow updated, previous build reproducible, transition before Node.js 26 ends on 30 April. |
| June 2029 | Confirm all production builds have moved off Python 3.13 before October. | Rebuilt artifacts, verified report downloads, reader and producer tests and restored data. |
| December 2029 | Reassess support dates and evidence for the next three years. | Funded owners, upgrade calendar and incident exercise. |

A PostgreSQL major version needs an explicit data migration. Pointing a
new image at an old data directory is unsafe. Preserve the old database
until validation and reconciliation are complete. A rollback after accepting
new writes needs a plan to preserve those writes.

## Operating checks

| Frequency | Owner | Check and response |
|---|---|---|
| Daily | Operations | Monitor liveness separately from readiness, 503 rate, database pool waits, queue age, storage and backup age. Investigate a growing backlog even when the API responds. |
| Weekly | Release engineer | Check the last successful calendar, dependency and compatibility runs. Review alerts, exceptions and pending updates. Keep the last known good signed package and its matching reader revision. |
| Monthly | Service owner | Review capacity and retention, stale access, permission changes, failed exports and key or certificate expiry. Assign a date and owner to every exception. |
| Quarterly | Operations and key custodian | Restore a matched backup into isolation with independent key custody. Measure time until signed-in use, data age and download integrity. Run a tabletop exercise using the [breach runbook](privacy/breach-runbook.md). |
| Every release | Engineering and QA | Rehearse on a copy, compare both application versions, retain old released reports, test account boundaries and record the rollback decision. Track schema changes in the release notes. |

For capacity planning, collect at least four weekly observations and a
representative peak month. Forecast current bytes plus monthly growth
times the months remaining. Add retained backups, temporary work, logs,
WAL and space for a restore separately. Use the [November load report](load-test-2026-11-13.md)
as a historical reference only. Repeat representative read, write, export
and report-generation workloads at the expected client concurrency before
committing to a capacity target.

## Evidence quality

- Record scope, authorization, reviewer, time, outcome, evidence reference
  and any limitation in the engagement record. Treat imported or automated
  results as observations until a reviewer has examined them.
- Use **Test coverage → Review notes** to identify documentation issues.
  Review any open explanations and contradictions before issuing a report.
  The check considers recorded marks only. It does not establish coverage
  of unrecorded work.
- Require a human decision for each finding and release. Where independent
  approval is required, enable the separate releaser setting. Record why an
  exception was accepted and when it expires.
- On upgrade, regenerate unreleased drafts lacking a saved wording check.
  Keep released files by digest. Retain copies of the standards cited by
  existing reports and the exact reader used to verify them.

See [support calendar](support-calendar.md), [using reports](guide/using.md)
and [deployment and recovery](../deploy/README.md).
