# Reviewing assessment quality

Use **Runs → Pentest → Round reviews** on an existing target. The
[reviewer guide](guide/using.md#reviewing-pentest-rounds) covers the controls.
Everything on this page describes stored records.

## Reading the summary

| Evidence | Interpretation | Limitation |
|---|---|---|
| Rounds | Each terminal record contributes once. A completed round counts as partial when it has a limitation, no check records, or any check without an explicit successful completion. | The original status is preserved. A failed round can still contain completed checks. |
| Checks | Names from the saved plan, earlier class lists and result keys count once per round. Separately flagged checks count even when their results are missing. | A count describes the plan and saved records. It cannot establish how much of a system was tested. |
| Duration | The median and longest elapsed time use valid start and finish times, including zero. Missing and invalid timestamps are counted separately. | Open rounds and unstarted blocked or rejected rounds have no timing sample. These statistics cannot explain a failure or measure resource use. |
| Human decisions | A reviewer records an outcome. A different authorized person can check the current outcome once. | Agreement can include a decision that evidence is inconclusive. A return keeps the original outcome and adds the round to **Needs review**. Filters can overlap. |

**Done** requires explicit availability and completion. A missing planned
entry or an explicit record that a check did not start is **Not run**.
An absent entry cannot prove what happened outside the saved record.
Malformed flags and older records without enough evidence are **Unknown**.
An explicit failure, partial result, stop or unavailable check remains
visible even on older records. A check may have finished and still leave
questions outside the plan.

The saved scan views use the same completion rule. A finish before the start
has no usable duration. Equal timestamps display as **0 s**. A positive
interval under one second displays as **<1 s**.

## Human review and privacy

Use a reference to retained evidence and explain the conclusion. Include a
limitation, owner and due date for any unresolved work. These are free text
and require human judgment. Notes are visible to people with access to the
target. Masking can miss sensitive data, so keep raw evidence and credentials
out of the notes.

Scan details, lists, comparisons and schedules reserve diagnostic text for
users with `system:manage`. The server applies the installation's masking
rules even for these readers. Other readers see counts and status labels such
as **Incomplete results**, **Stopped** or **Not run**. Integrations should
use completion flags and counts instead of parsing diagnostic text.

The server checks permission, project visibility, review and result versions,
and the identity of the reviewer. A new assessment replaces the current text
and clears the independent check. The audit event keeps the decision and
versions without copying notes. It cannot reconstruct older wording. A
correction to a saved result leaves the prior decision visible as historical.
Individual findings have a separate lifecycle.

The browser sends the displayed review revision when closing. Older clients
may omit it and lose the stale-closure check. The server coordinates closure
with changes to project access and saved results, then rechecks permission
and the supplied revision. A conflict requires a fresh comparison. Closure
makes reviews read-only. Its audit entry preserves the summary at that time
even if a later correction changes the current view. Transfer unresolved
work first.

## Calculating decision accuracy offline

Define a binary question in advance. Keep an independent reference set and a
separate file of decisions made without seeing the labels. Use random case
identifiers and omit customer data. A reviewer agreeing with an author does
not establish ground truth.

From the repository root, run `python tools/review_accuracy.py expected.json observed.json`.
Both files are nonempty UTF-8 JSON arrays. Each ID must occur once in each file.
Only the order may differ. These examples illustrate the format.

**expected.json**

```json
[{"case_id":"A","expected":"yes"},{"case_id":"B","expected":"no"}]
```

**observed.json**

```json
[{"case_id":"B","observed":"inconclusive"},{"case_id":"A","observed":"yes"}]
```

The output contains aggregate counts and each rate's numerator, denominator
and value. Coverage here means the fraction with a conclusive decision.
Report it alongside accuracy, precision, recall and false positive and false
negative rates, which use conclusive cases. Undefined rates are null.
The tool rejects mismatched IDs. It cannot verify the independence or
representativeness of the reference set.

## AI answers

Ask checks record IDs and types against the available records. It repeats
the check on saved answers when displaying them. A malformed or unread
reference can remove its sentence. Stored text stays intact. An advisory
flags common English counts because links can show only a subset of the
source data. Check totals, severity, status and conclusions against the
source. Passing the identifier check cannot validate these claims.

New answers keep all distinct cited records in order of first mention. Only
uncited extras are limited to the space left under 60 records. For an older
answer with a shortened record list, Ask can retain verified links from a
list but cannot recover missing references or validate the omitted claim.

## Maintaining the checks

Run these commands from `api/` with the locked environment.

```sh
uv run --frozen python ../tools/review_accuracy.py --self-check
uv run --frozen python ../tools/standards_watch.py --alignment
uv run --frozen python ../tools/standards_watch.py
```

The first command checks the arithmetic on 13 synthetic labels. Precision
is 3/5 and recall is 3/4 so a swapped denominator fails the check. The second
compares six shipped OWASP catalogue headers with the watchlist. Both run
in CI and the local gate. The weekly maintenance job also runs the third
command to flag overdue reviews across the full watchlist, even when an
earlier independent check fails. Both watchlist modes reject future review
dates. Review the
[publisher sources](standards-watch.md) before updating any review date.
A matching version string cannot certify coverage or compliance.

For upgrades, back up the database, apply migrations through `0097` and
reapply service role grants before deploying the matching API and web client.
No historical second decisions are inferred. Earlier development reviews
may be marked changed because the fingerprint now includes saved evidence.
Downgrading to `0096` discards the independent checks. Downgrading to `0095`
also discards the original reviews.
