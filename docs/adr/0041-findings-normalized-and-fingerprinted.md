# 0041. Every finding passes one normalizing step before it is stored, and a target holds one row per fingerprint

- Status: accepted; written up on 12 December 2026 from `api/app/scanning/normalize.py`, `api/app/scanning/runner.py` and `api/app/models.py`; the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

Findings come from the built-in checks, from Nuclei, from ZAP and from the analysis of a mobile app. The same weakness is reported again by every later scan, and often by two engines in one scan. The opening comment of the normalizing module gives the purpose of the fingerprint: "so the same issue dedupes across scans and engines" (`api/app/scanning/normalize.py:1`). No plan document says more.

## Decision

1. A check, an engine or the analysis of an app hands over a `RawFinding`. One function, `normalize`, turns it into the stored shape (`api/app/scanning/normalize.py:223`). The scan's run and the app analysis both call it before they store (`api/app/apk/service.py:155`).
2. The fingerprint is the SHA-256 of the target's id, the endpoint, the parameter and the CWE (`api/app/scanning/normalize.py:98`).
3. In the same step: the score is computed from the CVSS vector by the version the vector states; secrets and personal data are masked in the evidence by the rules the AI layer also uses, and the evidence is cut to size (`api/app/scanning/normalize.py:127`); what the database cannot hold is taken out of every text.
4. A target has one row for each fingerprint, and the database enforces it (`api/app/models.py:1062`).
5. Within one run, two results with the same fingerprint are one finding. The one with the higher severity is kept, then the higher confidence (`api/app/scanning/runner.py:602`).
6. A later scan that reports a fingerprint on file updates that row. A severity a person confirmed stands (`api/app/scanning/runner.py:4515`). A finding closed as fixed that is seen again is reopened (`api/app/scanning/runner.py:4592`).
7. The fingerprint is a key, not the identity of a finding. Where a rule's CWE was edited or an address gained a slash, the stored finding of the same check, rule and place is found and given the new fingerprint, so that its triage, its risk acceptance and its false-positive mark are not left behind (`api/app/scanning/runner.py:4314`). With more than one candidate the result is filed as new.

## Consequences

- A finding has one history across scans: first seen, last seen, who triaged it, when it was fixed and when it came back.
- The key holds a CWE and an address as written, so a change to either can split or join findings. Point 7 covers the cases known so far; it is code that has to be kept right.
- Two different weaknesses with the same CWE in the same parameter of the same address are one row.
- Masking happens before storage, so what was masked cannot be recovered from the finding.
- The later records attach to this row: the proof kept for a finding (records 0011 and 0042), the evidence gate (record 0013) and the links to requirements and tests (record 0014).
