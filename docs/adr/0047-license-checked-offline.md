# 0047. A license is a signed file checked without a network; without a valid one the installation runs as Community, and safety and signing in are never gated

- Status: accepted; written up on 12 December 2026 from `docs/licensing.md` (sections 1, 4 and 5), `api/app/entitlements.py` and `api/app/offline/license.py`; the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

RiftScope is sold in editions and is also run where there is no network at all. `docs/licensing.md` is the contract between the product and the server that issues licenses. It carries no date. Its section 1 lists five principles, which are the decision.

## Decision

1. A license is a small signed file: the organization, the edition, the limits and the dates. It is verified against the vendor's public key with no network (`api/app/offline/license.py:1`). "Entitlement is a signed license file — never a license server" (`deploy/README.md:6`).
2. "Safety is never gated. The authorization gate, ownership verification, rules of engagement, scope enforcement, the kill switch, Stop, revoking verification and the audit log work the same in every edition and every license state" (`docs/licensing.md`, section 1, principle 1).
3. "Signing in is never gated" (principle 2).
4. "Nothing that exists is taken away. Gates apply to starting new work and adding capacity" (principle 3). A limit is checked where something is added, never against what is there (`api/app/entitlements.py:458`).
5. "Detection content is not tiered" (principle 4).
6. "The license decides, configuration does not. No environment variable turns enforcement off" (principle 5).
7. With no license, an expired one or one that does not verify, the installation runs as the Community edition (`api/app/entitlements.py:273`). The document gives the reason: "Falling back to Community, not to read-only, means an expired license is never worse than none. Nothing has to be deleted to keep working" (`docs/licensing.md`, section 5).
8. An expired license works for 14 more days, "so a key rotation or a clock skew does not halt an air-gapped assessment" (`api/app/offline/license.py:1`, `api/app/offline/license.py:26`).
9. Expiry is judged against the latest date the installation has ever seen, so that turning the clock back does not help (`api/app/models.py:2731`).
10. What each edition holds is one table in code (`api/app/entitlements.py:57`). A route that starts gated work declares the feature it needs (`api/app/entitlements.py:553`), and work that starts later is checked again when it starts (`api/app/entitlements.py:545`).

## Consequences

- An installation needs no connection to the vendor to start, to run or to stay licensed.
- An installed license ends on its date. Record 0024 later added a signed list, carried in bundles, that can withdraw one before that.
- Nobody is locked out of their data by a license: reading and exporting are not gated, and the kill switch and *Stop* always work.
- The check is in the application, which the customer runs. The signature stops a forged license; it does not stop someone who changes the code. The document does not claim otherwise.
- Which key a license is checked against was a setting until record 0020 built the vendor's keys into the released image.
