# 0031. What RiftScope records is in one PostgreSQL database, the files it is handed included; definitions and uploads in waiting are on one volume

- Status: accepted; written up on 12 December 2026 from `api/app/db.py`, `api/app/models.py`, `compose.yaml` and `deploy/README.md`; the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

The stack has named PostgreSQL since the first phase of the build (`README.md:47`). No plan document says why one database was chosen over a database beside a file store, a cache or a message broker. The reason is not on record. What follows describes what the code does.

## Decision

1. There is one database. Every process reads its address from one setting and opens it through one engine (`api/app/db.py:28`). The API's dependencies name SQLAlchemy, psycopg and Alembic (`api/pyproject.toml:9`) and no client of any other store.
2. A file a person hands over, or one the product makes, is a row with its bytes in a column: the Rules of Engagement and authorization letters (`api/app/models.py:208`), a finding's attachments (`api/app/models.py:1379`) and screenshots (`api/app/models.py:1607`), uploaded API descriptions (`api/app/models.py:1666`) and design documents (`api/app/models.py:1704`), and generated reports with their drafts (`api/app/models.py:2066`, `api/app/models.py:2098`).
3. Three things are on disk and not in the database:
   - the content volume: uploaded Nuclei templates, imported definition bundles, and uploaded apps that wait for their analysis. The API writes it and the scanner reads it (`compose.yaml:414`; the directory is `RS_OFFLINE_DATA_DIR`, `api/app/config.py:159`);
   - an upload that is still arriving in pieces, held in a private directory until the request that uses it (`api/app/staging.py:1`);
   - the working directory of a program a scan starts, removed when the run ends (`api/app/workdirs.py:1`).
4. What processes tell each other also goes through the database: the scan queue, the stop request for one scan and the kill switch (record 0037, record 0038), and since record 0007 the turn a sender takes under a rate ceiling.

## Consequences

- An installation's data is in two places, and its backup is two files: a dump of the database and an archive of the content volume (`deploy/README.md:735`). The keys are the third thing to keep, since record 0017.
- A dump is one consistent moment of everything recorded, evidence and reports included. The database grows with the evidence and the reports that are kept.
- The API and the scanner can be two processes, or two containers, that share no memory and no file but the content volume.
- Record 0016 gave each process a database account of its own, and record 0017 encrypts the columns of point 2 before they are stored. Both build on this record and do not change it.
- Nothing in the product needs a second service to be installed, watched or backed up for storage. A deployment that wanted evidence outside the database would be a new decision and a new record.
