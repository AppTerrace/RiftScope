# 0003. A gate that can be run outside the CI service

- Status: accepted
- Date: 2026-12-11
- Matrix rows: CI-0, PS.1, B5c

## Context

Every check of this repository is defined as a GitHub Actions workflow. On 10 December 2026 no job of any workflow had started: each ended within two seconds with the annotation "The job was not started because your account is locked due to a billing issue". `main` had no branch protection. A check that exists only as a workflow therefore protected nothing, and would again whenever the service is unavailable.

NIST SSDF (SP 800-218 v1.1) PO.4 asks an organization to "define and use criteria for software security checks".

## Decision

1. `tools/gate.sh` runs the same steps as `.github/workflows/ci.yml` on any machine with PostgreSQL, uv, Node and pnpm: lint, formatting, types, the migration round trip, the test suite (in shards, each on its own database), and the web app's lint, types, tests and build. With `--audit` it also asks the advisory databases about the locked dependencies.
2. A test (`api/tests/test_gate_script.py`) fails when a command of the workflow's API or web job is missing from the gate, so the two cannot drift apart.
3. A commit made while the service is locked says in its message which gate steps were run and how they ended.
4. The benchmark runs a short job on every pull request (the stand-in target and its hardened twin) and the whole set nightly. A release runs the CI workflow and the short benchmark first, and publishes nothing if either fails.

## Consequences

- The gate is only as good as the person or session that runs it: a commit pushed without it is unchecked until the service runs again. Branch protection with required checks, once the account is unlocked, is what closes that; it is a repository setting the owner switches on.
- The whole test suite takes about half an hour in four shards, so a commit is checked with the quick gate and the tests of what it touches, and the full gate is run at the end of each work package.
- The workflow changes of point 4 could not be exercised while the account is locked; they are checked for form by the test of point 2 only.
