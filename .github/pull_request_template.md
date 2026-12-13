## Change and reason

Describe the user-visible behavior, affected customers and any upgrade steps.

## Verification

Record the tested revision, environment and links to passing checks. If hosted
checks were unavailable, include local results and list what remains unverified.
Omit customer data, raw evidence, secrets and production identifiers.

- [ ] The checks cover the changed behavior and include a failure case.
- [ ] A reviewer confirmed permission boundaries, redaction and audit behavior for any affected data.
- [ ] Existing reports remain readable. Any draft, schema or configuration change has upgrade and recovery instructions.
- [ ] For a producer or reader change, the paired checks ran without skips and both revisions are recorded.

Mark unrelated checks as inapplicable with a short explanation.

## Rollout and recovery

State the expected health signals, when to stop the rollout and how to recover.
