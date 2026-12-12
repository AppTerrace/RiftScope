# 0037. Approved scans wait in a queue kept in the database; whichever process executes them shares nothing with the API but the database

- Status: accepted; written up on 12 December 2026 from `api/app/scanning/dispatch.py`, `api/app/worker.py`, `docs/scan-flow.md` sections 4 and 5 and `deploy/README.md` (*Running scans in a separate worker*); the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

A scan runs for minutes or hours; the API answers requests. The deployment guide names what running both in one process costs: "restarting the api ends the scans it was running" (`deploy/README.md:835`). That is the reason on record for a second process. No document says why its queue is rows of the one database and not a broker. That reason is not on record.

## Decision

1. An approved scan does not start by itself. A dispatcher starts it when fewer scans run than the configured limit, no other scan runs on the same target, the kill switch is not engaged, and the target still passes the gate at that moment (`api/app/scanning/dispatch.py:3`). Until then it is `queued`, oldest approval first.
2. The same code runs in one of two places, chosen by `RS_SCAN_WORKER` (`api/app/config.py:233`). `embedded`: the API dispatches and runs scans in its own threads. `external`: the API only marks scans queued, and `python -m app.worker` claims and runs them (`api/app/worker.py:1`). The repository's `compose.yaml` runs the worker (`compose.yaml:195`).
3. The two processes share no memory. The queue is claimed with `SELECT … FOR UPDATE SKIP LOCKED` under one advisory lock, so two executors cannot both take the last slot (`api/app/scanning/dispatch.py:248`). A stop of one scan is a column the API sets and the executor reads at its next poll; the kill switch is a row (record 0038).
4. An executor reports itself on every poll (`scan_executors`, `api/app/models.py:846`). One that has been silent for 90 seconds (the default) is taken for lost; its scans are closed as interrupted, by any other executor or by the API.
5. Each stage of a run writes down what it found when it ends (`scan_checkpoints`, `api/app/models.py:917`), so whoever closes out a scan whose executor died stores what was found up to the last finished stage.
6. Stopping a worker is a drain: it starts nothing more, asks its scans to end at their next request, and waits for each to store what it found.
7. The worker also does the other long work: schedules that fall due, the deep analysis of uploaded apps, the reading of design documents, and the scheduled check for definitions where an administrator switched that on.

## Consequences

- With a worker, restarting the API ends no scan. Without one, the installation is simpler and a restart marks running scans as interrupted.
- There is no broker to install or to lose messages. A queued scan is a row, and it is in the backup.
- Everything reaches a worker at the pace of its poll, a few seconds. A worker that cannot read the database for 60 seconds ends its own scans, because nobody could stop them (`docs/scan-flow.md`, section 5).
- Several workers can run. Each needs an id of its own: two workers under one id close out each other's scans (`api/app/worker.py:30`).
- Record 0016 gave the worker a database account that cannot change user accounts, and keeps the session key away from it. Record 0007 put the rate ceiling's clock in the database for the same reason the queue is there: the processes share nothing else.
