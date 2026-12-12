# 0057. A mobile app is analysed from its file and never run; as a target it is not an address, and the gate never opens for it

- Status: accepted; written up on 12 December 2026 from `api/app/gate.py`, `api/app/apk/`, `api/app/ipa/`, `compose.yaml` and `docs/plan-2026-11-21.md` (item 9); the decision itself was taken before 21 November 2026 for Android and kept for iOS in the plan of 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

RiftScope takes an Android package or an iOS archive as a target beside web applications and APIs. Everything else it does to a target goes through the gate and the scan's client (records 0032 and 0034). A file is not an address.

For Android no document gives a reason for analysing the file only. The reason is not on record. For iOS the plan of 21 November 2026 states the same rule and what was left out: "The gate is not involved: an app is analysed from its file, as an APK is" and "Not proposed: decompiling Swift or Objective-C, anything that runs the app, and App Store binaries that are still encrypted" (`docs/plan-2026-11-21.md`, item 9).

## Decision

1. An uploaded app is read from its file, within fixed bounds, "without running anything" (`api/app/ipa/__init__.py:1`). There is no emulator, no device and no instrumented run.
2. A mobile app target is "a file that was analysed, not an address. Nothing that sends traffic may act on it, whatever state it is in, so the gate never opens" (`api/app/gate.py:43`, `api/app/gate.py:149`).
3. The built-in checks run at upload and take seconds. The stages that take minutes are a job for the executor that also runs scans (`api/app/apk/pipeline.py:1`; record 0037): MobSF's static analysis, decompiling, and a review by the AI layer that proposes findings for a person to approve (record 0049).
4. Each of those stages is optional. One that is not configured is left out, and the analysis says so.
5. MobSF is another program and is not behind the scope proxy. It sits on a network of its own with no route out, and its lookups of the hosts an app names are switched off (`compose.yaml:378`, `compose.yaml:420`).
6. The addresses an app names are not tested because the app names them. A person may import them into the Function Catalog of one of the project's own web or API targets, and they are tested there, through that target's gate (`api/app/apk/endpoints.py:12`).
7. An app's findings pass the same normalizing step and are stored, tracked and reported as every other finding is (record 0041).
8. Mobile analysis is a licensed feature (`api/app/entitlements.py:77`).

## Consequences

- Analysing an app sends nothing to anyone's servers, so it needs no ownership proof and no rules of engagement.
- What only shows when an app runs is not found: what it sends, what it stores at run time, how it behaves when tampered with. A report can only claim static analysis.
- An app's backend is tested only as a target of its own, with its own proof of ownership.
- The isolation of MobSF is the compose file's. The file says so itself: a platform that attaches a network of its own to every service "gives it a way out again".
- An encrypted App Store binary is reported as unreadable and not analysed.
