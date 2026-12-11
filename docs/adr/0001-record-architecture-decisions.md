# 0001. Record architecture decisions

- Status: accepted
- Date: 2026-12-11
- Matrix rows: F7

## Context

Decisions about RiftScope's design have been written as prose inside plan documents (`docs/plan-*.md`). A reader who wants to know why the engine works as it does has to read each plan in full, and a plan does not say which of its decisions still stand. The owner asked for a record of every architectural decision, so that an assessor can see what was decided and on what ground.

## Decision

Each architectural decision gets a numbered record in `docs/adr/`, in the form of `0000-template.md`, written in the commit that first acts on it. Records are kept short and are not rewritten: a changed decision is a new record that supersedes the old one.

## Consequences

- A decision can be cited by number from code, tests, the gap matrix and a report's methodology statement.
- Decisions taken before 11 December 2026 stay in the plan documents until the code they describe is next changed; they are then written up as records. Until that is done the index is incomplete, and it says so.
