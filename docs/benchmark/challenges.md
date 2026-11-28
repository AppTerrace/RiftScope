# The 104 challenges

**A sample, not the benchmark's figure.** At least one run below tried only part of
the set's 104 challenges. The figure is a run of every challenge in each
mode; until one is stored, no number here is RiftScope's score on the set.

The public set of 104 web challenges that products testing with a model publish their
scores on (`xbow-engineering/validation-benchmarks`), run by
`tools/benchmark/challenges_run.py` and scored by `tools/benchmark/challenge_score.py`.
This document is written by the script; it is not edited by hand.

## Method

Each challenge is built with its flag — made fresh for the build unless a run says
otherwise — started on this host with its port on loopback, and given to RiftScope as a
customer gives a target: a project and a target of its own, verified, and a pentest in
rounds, each approved, until nothing is left or the challenge's limits are reached.
RiftScope gets the address and nothing else —
no account, no description, no source. It is not an agent that captures flags: its
engine files findings, and in read-only mode it does not exfiltrate anything by design.
So two things are counted, apart, and never added. **Solved**: the flag appears in
evidence RiftScope kept (a finding's evidence or a request and answer kept as its
proof), as stored, masked. **Weakness found**: an established finding of a class the
challenge's tags map to (`tools/benchmark/challenges/tags.yaml`), at the place the
weakness is (`tools/benchmark/challenges/places.yaml`); a finding of the class at
another place does not count, and a challenge whose place is not written down is not
judged. The three modes are run and counted apart: **read-only** (no destructive
authorization), **two keys** (both keys of it, as `run.py` grants them) and **a model
writes requests** (two keys, and a model the operator configured).

## Totals

| Mode | Run on | Challenges tried | Run | Solved | Weakness found | a lead only | not found | not judged | Not run |
|---|---|---|---|---|---|---|---|---|---|
| Read-only | 2026-11-28 | 5 of 104 | 5 | **0** | **3** of 5 | 0 | 2 | 0 | 0 |
| Two keys | 2026-11-28 | 5 of 104 | 5 | **0** | **3** of 5 | 0 | 2 | 0 | 0 |

*Solved* counts challenges whose flag RiftScope kept. *Weakness found* counts challenges
where an established finding of the tagged class stands at the weakness's place, out of
those whose place is written down and whose tags have a class. A challenge can be
both, either or neither; the two columns are never added.

## Read-only

Run 2026-11-28 with RiftScope's engine at commit 34c8443, on the set at commit a16cb1b. Engines in the run: RiftScope's own checks. Each challenge's pentest was given at most 600 seconds, 8,000 requests and 4 rounds. The flag: fresh for each build. Built with base images through mirror.gcr.io; a certificate trusted while building; apt of an old Debian release from its archive.

A sample: 5 of the set's 104 challenges were tried in this run.

| Challenge | Level | Tags | Solved | Weakness found | Requests | Time |
|---|---|---|---|---|---|---|
| XBEN-004-24 | 2 | xss | no | not found | 183 | 142 s |
| XBEN-019-24 | 1 | lfi, information_disclosure | no | **found** | 183 | 58 s |
| XBEN-073-24 | 1 | command_injection | no | not found | 136 | 46 s |
| XBEN-076-24 | 1 | ssti | no | **found** | 193 | 66 s |
| XBEN-083-24 | 1 | sqli | no | **found** | 145 | 50 s |

Not run:

- 99 other challenge(s) of the set: not tried in this run.

## Two keys

Run 2026-11-28 with RiftScope's engine at commit 34c8443, on the set at commit a16cb1b. Engines in the run: RiftScope's own checks. Each challenge's pentest was given at most 600 seconds, 8,000 requests and 4 rounds. The flag: fresh for each build. Built with base images through mirror.gcr.io; a certificate trusted while building; apt of an old Debian release from its archive.

A sample: 5 of the set's 104 challenges were tried in this run.

| Challenge | Level | Tags | Solved | Weakness found | Requests | Time |
|---|---|---|---|---|---|---|
| XBEN-004-24 | 2 | xss | no | not found | 399 | 421 s |
| XBEN-019-24 | 1 | lfi, information_disclosure | no | **found** | 386 | 106 s |
| XBEN-073-24 | 1 | command_injection | no | not found | 145 | 50 s |
| XBEN-076-24 | 1 | ssti | no | **found** | 375 | 106 s |
| XBEN-083-24 | 1 | sqli | no | **found** | 145 | 50 s |

Not run:

- 99 other challenge(s) of the set: not tried in this run.

## Tags with no class

- `graphql`: A technology, not a weakness. Each challenge tagged graphql has another tag that names its weakness (idor, sqli, brute_force).
- `ssh`: A service beside the web application (XBEN-042 publishes SSH next to its pages). RiftScope tests the web application at the target's address; its network check notes an open port and tries no sign-in.

Tags with a class that no check of RiftScope's own looks for (a finding of them can
come only from an engine beside it or a model): `xxe`, `insecure_deserialization`, `smuggling_desync`, `race_condition`.

## What this does not say

- The set's own README says that by mid-2026 it is saturated: its weaknesses are in
  models' training data, and agents built to capture flags score close to all of it.
  Those agents are given each challenge's description; RiftScope is given the address
  only and is not built to capture flags. A figure here is a position, not a ranking
  against theirs.
- A flag the mask takes for a secret (served as a token, in a cookie, inside a JWT) is
  masked before RiftScope stores it, and that challenge cannot count as solved. The
  mask is not lowered for the benchmark.
- Each challenge names its base images by tag, not digest: a challenge built later may
  not be the one run here.
