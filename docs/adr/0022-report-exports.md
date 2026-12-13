# 0022. What a report carries for a reader outside the product: standards as SARIF taxonomies, the retest record, and a signed statement of a risk acceptance

- Status: accepted (roadmap package P1-4, parts 1 to 3)
- Date: 2026-12-12
- Matrix rows: D6a, D4g, D9

Part 1 is the SARIF files. Parts 2 and 3 follow it below.

## Context

Two files are written as SARIF 2.1.0: a target's or a scan's findings (`api/app/sarif.py`) and a report's (`api/app/reporting/machine.py`). Row D6a of the gap matrix said of them: a weakness appears only as a tag, there is no `taxonomies` and no `taxa`, and the tests assert the version string and nothing else.

A tag is a string. A reader cannot tell from `CWE-89` which version of the list it was read against, and a Top 10 category was not in the file at all outside our own property bag.

The texts this is held against, from *Static Analysis Results Interchange Format (SARIF) Version 2.1.0 Plus Errata 01*, OASIS Standard, 28 August 2023 (https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html):

- 3.14.8, `run.taxonomies`: "A run object MAY contain a property named taxonomies whose value is an array of zero or more unique toolComponent objects each of which represents a standard taxonomy".
- 3.19.3, on a tool component that is a standard taxonomy: it "SHALL contain a taxa property" and "SHALL NOT contain a rules property".
- 3.27.8, `result.taxa`: "thisObject.taxa does not need to contain elements which correspond to superset or equals relationships; rather, the result SHALL implicitly be taken to fall into all the taxa described by those relationships".
- 3.53.3, the kinds of a relationship, among them `superset` ("the target is a superset of theSource") and `relevant` ("the target is related to theSource in an unspecified way").

## Decision

1. **Every list a result is filed under is a taxonomy of the run.** The CWE list, each edition of an OWASP list, ATT&CK and a framework whose control a person approved are each one entry of `run.taxonomies`, with the version the mapping was issued under. Where this release carries the standard as a file, the entry names the file, its digest and the day it was fetched. Only the taxa the run uses are listed, and `isComprehensive` says so.
2. **A rule's weakness is a `superset` relationship.** A rule is a weakness and a title, so every result of a rule has the rule's weakness. It is stated on the rule and, as 3.27.8 allows, not repeated on each result. A CWE number the installed list does not hold is not a taxon: the file does not claim a list contains what it does not.
3. **Every other mapping is `relevant` on the rule and named in the result's `taxa`.** Two findings of one rule can be filed differently (one has an approved control, the other not), so the result says which apply to it.
4. **A taxonomy's GUID is made from the standard and its version** (UUID version 5 of `urn:standard:<id>:<version>`). The two files name one list the same way, and another version of a list is another taxonomy.
5. **The mappings in each result's property bag stay.** They carry what a taxon cannot: where a mapping came from and when it was issued (ADR 0014).
6. **Both files are validated in tests against OASIS's schema**, kept beside the tests with its digest (`api/tests/fixtures/sarif-schema-2.1.0.json`). The schema cannot say that a reference resolves, so the tests also check by hand what the clauses above ask: every reference names its taxonomy by index, name and GUID and its taxon by index and identifier; `supportedTaxonomies` is `run.taxonomies`; a taxonomy has taxa and no rules; a result's taxa are among its rule's relationships; no taxon is listed that nothing points at. A test tampers with a file four ways and expects each to be refused.

## What this does not do

- The driver is named after the product in both files. A report that is delivered under a firm's own name still carries that name in its SARIF file.
- A taxon of a control framework carries the control's identifier and no description.
- The files are held to the JSON schema and to the checks above. No other validator (for example the SARIF SDK's) was run on them.
- `jsonschema` is a dependency of the tests only. It is not installed in a released image.

## Part 2. The retest record is printed with the finding (D4g)

A finding's retests were on record (`finding_retests`: how, who, when, in which round, the outcome, the status before and after) and a report's JSON export carried a project's rounds. The PDF and the Word report showed a status tag and lines of the timeline. A reader of the printed report could not tell who retested a finding, when, or with what result.

1. `build_dataset` gives every finding of a report its retests on record, oldest first (`retests`), whether or not they were part of a round.
2. The technical report prints them under the finding as a table: when, how, by whom, in which round, and the outcome with the status change it made. The PDF and the Word report print the same rows from one function (`i18n.retest_rows`).
3. What a person wrote of a retest by hand is printed under its row. It is text a person wrote for a report, so the check before a release reads it for the two claim words (`reporting/wording.py`). The engine's own reasons are the product's text and are under the repository's test.
4. People are named as the retest pages name them: for the team. A report a client viewer generates does not say who.

The matrix cites PCI DSS v4.0.1 requirement 11.4.4 for this row. Its text was not read from the publisher (it is behind a licence the owner accepts, not this work), so nothing here quotes it; the row is held to the owner's requirement D, "the retest record (who, when, round, outcome) printed".

## Part 3. An acceptance has a signed statement, and a report says when it was made (D9)

An acceptance was a status with an end date, the accepting account and a free-text "on behalf of". The roadmap asks for "a client's risk acceptance as a signed artefact".

1. `GET /api/findings/{id}/risk-acceptance/record` gives this installation's signed statement of the acceptance that stands (`riftscope.risk-acceptance/v1`): the finding, who accepted and in what role, on whose behalf as stated, until when, why, when, and the audit entry that recorded it with its hash. It is signed with the installation key and checked as a report's manifest is (ADR 0012).
2. Before it is signed the finding's row is held against that audit entry. A row whose end date or named person differs from the entry gets no statement, and the refusal is logged. Making a statement is logged with the statement's digest.
3. The report's table of accepted risks gains the day each was accepted, read from the same audit entry (`acceptances[].accepted_at`).

### What part 3 does not do

- **It is not the client's signature, and the client's document is not verified.** The statement says what an account of the installation recorded. Since migration 0093 a client's own signed acceptance can be put on file with the finding (an attachment of kind `acceptance`, a PDF or a picture): it does not count as evidence of the finding (`signoff.STATE_SQL`), is not printed among the finding's evidence, and is named with the acceptance in the reports and in the signed statement by its SHA-256 (`acceptances[].documents`, `documents` in the statement). Whose signature the document carries is not checked by the product: a person reads it.
- An acceptance made before acceptances were logged has a statement without an audit entry (`audit.accepted` is null), and nothing to be held against.

## Part 4. The Word report has what the PDF has, and both give the CVSS 3 rating with its vector (D5a, D4b)

The Word report was written after the PDF and had fallen behind it. A reader who asked for Word got no table of controls, no definitions of the ratings and no CVSS 3 rating.

1. **The technical Word report gains the sections the PDF already had**, in the PDF's order and from the same data and the same strings: the findings not observed again, the definitions of severity, priority and status, the table of controls for each framework the project reports against with the provisions on the engagement after it, the duties to test, the annex a bank's supervisor asks for (where the project has one), and the CVSS 3 rating in each finding's facts. Nothing is computed twice: both documents read `build_dataset`.
2. **Both documents print the CVSS 3 vector beside the score.** A rating a person gave is labelled 3.1, because that is the version the product asks a person to rate in. An engine's rating is labelled 3.x and its vector says which version it is: two of the scanner sources still give 3.0 (`app/scanning/normalize.py`), and the product does not restate one as the other.
3. **Both SARIF files carry both ratings** in each result's property bag (`cvss4Score`, `cvss4Vector`, `cvss3Score`, `cvss3Vector` in the findings' file; the same in snake case in the report's file).

### What part 4 does not do

- **HTML was not a format a person could export when this part was written.** It is now: see part 7.
- A finding that has no 3.x rating gets none: a 4.0 vector cannot be turned into a 3.1 one. Whether a rating is 3.0 or 3.1 is read from its vector, not stored; that field comes with the scoring work (roadmap P1-3, also a migration). Row D4b stays partial for this.
- The tracker export (CSV, XLSX) carries the CVSS 4.0 score and no vector.
- The Word report was checked by its text in tests. Nobody looked at it in Word.

## Part 5. The JSON export follows a published, versioned schema (D6b)

A program that read a report's JSON export had nothing to go by but a docstring, and `meta.version` was a fixed "0.1" that said nothing about the document's shape.

1. **An export names its schema.** `meta.schema` is `report-export` (the report) or `report-delta-export` (the comparison a delta report writes), and `meta.schema_version` is the version it follows, as MAJOR.MINOR. `meta.version` is now the product's version.
2. **The schemas are files of the release** (`api/app/reporting/schemas/<name>-<version>.schema.json`, JSON Schema draft 2020-12), served to whoever may read reports: `GET /api/report-schemas` lists them and says which an export is written in now, `GET /api/report-schemas/{name}/{version}` returns one. A name and version are looked up in the list of files, never joined into a path.
3. **Some objects are closed, the rest are open.** The document, `meta`, `meta.replaces`, `project`, `scope`, a target, a finding, a retest and an entry of `standards` have a closed set of keys, each described. Every other object says what it held when the version was written and may gain keys within a version. Closing everything would have made a new version of every new count in `stats`; closing nothing would have promised a reader nothing.
4. **The rule a version follows.** A key added to a closed object is a new minor version. A key removed, renamed or changed in type or meaning is a new major version. A schema file that exists is not edited: a new version is a new file beside it, and a test holds each file to its digest.
5. **The suite keeps the promise.** The tests' `conftest` holds every JSON export any test writes to the schema it names (`api/tests/export_check.py`), so a new key in a finding fails the test that produced it until the schema has a new version. A test tampers with a real export a dozen ways and expects each to be refused.
6. **The document that describes the export is written from the schema** (`docs/report-export.md`; `python -m app.reporting.export_schema <name> <version>` prints its tables), and a test holds the two together.

### What part 5 does not do

- The types inside the open objects were read from the exports the test suite writes and from the code. Nothing proves that no real export has a value of another type there. A refused export is a defect to report.
- The product does not validate an export when it writes one: `jsonschema` is a dependency of the tests only.
- `meta.tool` names the product, also in a report delivered under a firm's own name (as the SARIF driver does, part 1).
- The tracker's CSV and XLSX, and the issue-tracker exports, have no schema.
- The schema's `$id` is its file name, not an address on the internet: there is no public place it is published at.

## Part 6. A rating is named by the version stored with its vector, and the exports say what a finding keeps of exploitation (D4a, D4b, SC2 to SC4)

Part 4 labelled an engine's rating "3.x" and read 3.0 or 3.1 from the vector each time. Since migration 0090 the version is stored beside the vector (`app/cvss_version.py`), and a finding keeps its EPSS score and its entry of CISA's catalogue as they stood when it was last stored (`app/exploitation.py`).

1. **The reports name the rating by its version.** "CVSS 3.0" or "CVSS 3.1", never "3.x". A vector of another version that a source gave (2.0 from an old advisory, 4.0 from a newer one) is named by that version and marked as the source's, so it is read neither as a 3.x rating nor as the product's own 4.0 rating. The vector stands wherever the score does: the CVSS v2 guide, section 1.3, says "the vector should always be displayed with the vulnerability score", and the later specifications' vector strings carry their version for the same reason. This replaces point 2 of part 4.
2. **Both SARIF files say the version and the kept exploitation data** in each result's property bag: `cvss3Version`, `knownExploited`, `knownExploitedAddedOn`, `knownExploitedCatalogVersion`, `knownExploitedCatalogDate` and `epss` (`score`, `percentile`, `scoredOn`, `modelVersion`; null where the finding keeps no score) in the findings' file, the same in snake case in the report's file. What the feed in use says on the day of the export is not a property of the finding and is left out of SARIF; the JSON export gives it as `epss.now`.
3. **The JSON export says the same in schema version 1.2** (part 5's rule: new keys on a finding are a new minor version, in new files).
4. **The tracker export (CSV, XLSX) gains four columns, after the ones it had:** the CVSS 4.0 vector, and the other rating's version, score and vector. They are added at the end because a spreadsheet import may take columns by position.

### What part 6 does not do

- The tracker's columns for the other rating are headed "Other CVSS", not "CVSS 3.1": one column holds ratings of several versions, and the version is in the cell beside it.
- A finding that names several CVEs keeps the highest EPSS score and not which CVE it is of. The reports and exports name the CVE only while the feed in use still gives it that score.
- The Jira file, the SysReptor file and what is sent to an issue tracker are unchanged. SysReptor is still handed the other rating's vector where it starts with `CVSS:`, whatever 3.x version that is.
- Nobody looked at the PDF, the Word report or the workbook by eye for this part; they were checked by their text and cells in tests.

## Part 7. The HTML report is an export of its own (D5a)

Owner requirement D asks for PDF and HTML for people. The HTML existed only as the step before the PDF. The owner approved the migration on 12 December 2026.

- **One more value, nothing else stored differently.** Migration 0094 adds `html` to the database's list of report formats. An executive, technical, delta or closure report (every kind that comes as a PDF) can be generated as HTML. It is stored, versioned, released and downloaded as the other formats are, with a SHA-256 of the file and of its draft.
- **It is the document the PDF is printed from.** One renderer makes both (`api/app/reporting/html.py`). The export differs from what the PDF's browser is handed by one style block that applies on screens only: the document is shown as a column the width of an A4 page. Printed from a browser, the pages are the PDF's.
- **One file, and it runs nothing.** Fonts, the logo and evidence pictures are inside the file. It holds no script and no link, and carries in its head the same content policy the PDF renderer relies on (`DOCUMENT_CSP`: nothing is loaded but styles, fonts and pictures that are in the file). The download is sent as an attachment with `X-Content-Type-Options: nosniff`, and with that policy again as a header together with `sandbox`, so a browser that showed the file from the application's address instead of saving it would give it no script and none of the application's origin.
- **Draft and license marks as on the PDF.** Until the report is released, the download is the rendition with "Draft" across it. A Community or trial license's mark is on both renditions.

### What part 7 does not do

- **No page breaks on a screen.** A browser shows the document as one long column; where the PDF starts a new page the HTML simply continues. Page numbers and the running footer exist only when it is printed.
- **The draft mark and a license's mark are part of the file's markup.** Somebody who edits the file can take them out, as they could from a Word report. What was handed out is known by its SHA-256, which the download's audit entry records.
- **The downgrade of migration 0094 deletes nothing.** PostgreSQL cannot drop a value from an enum, and the version before this one cannot read a report stored as HTML, so the downgrade stops while such a report exists. That refusal was read, not run against a stored report.
- **Viewed once, by us.** A technical draft and an executive report made from test data were opened in Chromium on this machine with the network off: no error, no request. Other browsers, a phone-width screen and a screen reader were not tried.
