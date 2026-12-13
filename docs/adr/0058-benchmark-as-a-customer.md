# 0058. What the engine finds is measured by driving the product over its own API as a customer would, against answer keys, with every unknown finding judged by a person

- Status: accepted; written up on 12 December 2026 from `docs/plan-2026-11-21.md` (item 1), `docs/plan-2026-11-27-model-attacker.md` (item D.1) and `tools/benchmark/`; the decision itself was taken on 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

Before 21 November 2026 nothing said how much of a known-vulnerable application RiftScope finds, or what it reports that is not there. The plan of that day made a benchmark its first item: "The scorecard is a committed document a buyer can read, and a check fails when detection gets worse" (`docs/plan-2026-11-21.md`, item 1).

The decision recorded here is how the measurement is made, since later decisions lean on it: whether Full may become a default (record 0050), whether a cheaper seat is enough (record 0051), what a model that writes requests adds (record 0054).

## Decision

1. The benchmark drives a running RiftScope over HTTP. It creates the project, uploads rules of engagement written for its own containers, verifies each target by a letter a second user approves, plans, approves and waits (`tools/benchmark/run.py:2`). "Nothing of the gate is bypassed: the benchmark measures the product as a customer runs it" (item 1). The plan put it so: "No change under `api/app`."
2. Each target has an answer key: every known weakness, where it is, where the claim comes from, and whether an automated scan can be expected to reach it. A weakness that needs a person is listed as that and is not counted as a miss.
3. A finding that matches nothing in the key is not called false by default. A person marks it true or false, with the reason (`tools/benchmark/adjudicated.yaml:1`). A finding nobody has judged fails the run.
4. False reports are measured where the truth is known: on each application's hardened twin.
5. The run is compared with a committed baseline. A weakness found before and missed now, or a new false report on a twin, fails it.
6. "It does not tune the engine." A change made to the engine because of a benchmark result is named as such, and the list of those changes is kept and printed with the scorecard (`tools/benchmark/tuning.yaml:1`).
7. The benchmark has an application of its own with a hardened twin. The plan of 27 November 2026 gives the reason: the public practice applications "are in every model's training. A model that writes requests may find their weaknesses from memory" (`docs/plan-2026-11-27-model-attacker.md`, item D.1).

## Consequences

- A number on the scorecard was reached with ownership proved, a plan approved and both keys granted, the way a customer would reach it.
- The answer keys and the judgements are hand work and have to be kept as the applications and the engine change.
- A scorecard says what was found on these applications. It does not say what will be found on another.
- The paths and names of the benchmark's own application are fixed, not drawn at random for each run as the plan proposed (plan of 27 November, section 10: not built).
- No comparison with a real model has been run (plan of 27 November, section 10). The runs that plan names were made with no model.
- Record 0003 later made a short benchmark run part of every pull request and of a release.
