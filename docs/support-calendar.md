# Runtime support calendar

From `api/`, run the following after a runtime change and at least monthly.
The first command uses today's UTC date. The second rehearses a future date.

```sh
uv run --frozen python ../tools/support_calendar.py
uv run --frozen python ../tools/support_calendar.py --as-of 2027-01-31
```

The check reads Node.js and Python tags from the API and web Dockerfiles
in both the repository and `deploy/`. It reads the PostgreSQL image in
the main, Coolify and offline Compose stacks. It also groups exceptions
in `deploy/image-scan-exceptions.yaml` by expiry date.

- **REVIEW** means at most 90 days remain. Schedule and test the migration.
  Review each exception on its own merits and remove resolved exceptions.
- **OVERDUE** starts on the deadline in UTC. The check fails on that date.
- **UNKNOWN** or **ERROR** fails the check. Verify the release line and
  calendar, restore missing dates or correct the deployment configuration.

The script reads local files only. It cannot tell which image an installation
actually runs or whether a supported line has the latest patch. Verify both
during each release review. For a PostgreSQL major upgrade, rehearse a
backup, migration and restore on a copy before changing production.

## Automated checks

The local gate and CI run the calendar. The weekly **Runtime maintenance**
workflow also checks deadlines and runs the web build and tests on Node.js
26 independently of the current production build. Run it manually after a
runtime change. Check its last successful date each week. When hosted
checks cannot run, use the commands above and run the web checks locally.

## Maintaining the calendar

Review the [deadline table](../tools/support_calendar.py) quarterly and
when adding a runtime line or deployment stack. Compare it with the
[Node.js release schedule](https://github.com/nodejs/Release/blob/main/schedule.json),
[PostgreSQL support calendar](https://www.postgresql.org/support/versioning/)
and [Python release schedules](https://devguide.python.org/versions/).
Python gives the end month in PEPs
[693](https://peps.python.org/pep-0693/), [719](https://peps.python.org/pep-0719/),
[745](https://peps.python.org/pep-0745/) and [790](https://peps.python.org/pep-0790/).
The local check uses the first day of that month as a conservative deadline.
Allow for the [deprecation notice period](deprecation-policy.md) before
dropping a supported platform. The notice can be longer than the warning period.

Plan for more than one Node.js upgrade by December 2029. Even Node.js 26
reaches its scheduled end in April 2029. Rehearse PostgreSQL 18 or a newer
supported release before PostgreSQL 16 expires in November 2028. PostgreSQL 17
alone reaches its end in November 2029. Test Python 3.14 or newer on both
API image paths before Python 3.12 reaches its final support month.
