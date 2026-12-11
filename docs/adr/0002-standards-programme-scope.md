# 0002. The scope of the standards programme

- Status: accepted
- Date: 2026-12-11
- Matrix rows: E1b, M-115-1 to M-115-5, and the withdrawn Cyber Resilience Act rows

## Context

The gap matrix (`docs/standards-gap-matrix.md`) left three questions that change which requirements apply. The owner answered them on 11 December 2026, and approved the roadmap (`docs/standards-roadmap.md`) with its eight recommendations and migrations M1 to M8.

## Decision

1. The product is not sold on the EU market. No requirement is mapped to the EU Cyber Resilience Act.
2. A SaaS stack (one database, one set of keys) serves one customer firm. Isolation between firms is by deployment, not by a control inside the application.
3. Network testing is in scope, to the depth of roadmap decision 6: discovery, service identification, vulnerability matching and default-credential tests under the destructive authorization. Offline password cracking and exploitation beyond a proof are recorded in a report as left for a person.
4. A report cannot be released while a finding in its body lacks evidence or a person's sign-off (roadmap decision 1).
5. Safe mode means no request that changes state, except signing the test accounts in and out; each check declares its impact class and the engine enforces it (decision 2).
6. Evidence blobs and backups are encrypted by the application under a data key that is separate from the session key (decision 3).
7. A second factor is on by default for Admin, Lead and Tester on a new installation (decision 4).
8. A project can be restricted to named members (decision 5).
9. New audit entries name a person by account id and a pseudonym (decision 7), subject to a legal reading of the PDP Law's implementing regulation.
10. The build stops for the owner's review after each tier and after each package sized L (decision 8).

## Consequences

- If the product is later offered in the EU, the thirteen withdrawn rows are restored from the matrix's history (commit `573d2bf`) and planned.
- Decision 2 has to be written into the install guide and checked at start-up (package P0-12); nothing in the code stops two firms from being put on one stack today.
- Each of decisions 4 to 9 is described in its own record when the package that builds it lands.
