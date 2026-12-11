# 0014. A finding keeps the mappings it was issued under, and a stored report says which standards and versions it used

- Status: accepted (roadmap package P0-8)
- Date: 2026-12-11
- Matrix rows: TR1, F1c (and a note on C3)

## Context

The owner's first goal is that an independent assessor can trace every finding and report back to a published standard; the second, that a changed standard is a change of data and not of the engine. Rows TR1 and F1c of the gap matrix say what stood in the way:

1. A finding stored its CWE and one category of the OWASP Top 10 of 2021. Its category of the 2025 list, of the API Security Top 10 of 2023, and the version of each framework its controls belong to were worked out every time it was shown, from the tables of the release that showed it.
2. So a release with a changed mapping table refiled every old finding, in the application and in every report generated after it, and nothing recorded that it had.
3. A stored report did not say which version of a standard it was issued under. It kept its version only because its stored bytes do not change.
4. The SARIF exports carried the 2021 code only.

## Decision

### What is recorded

1. A table, `finding_mappings` (migration 0085, the approved M5): one row for each mapping a finding was issued under. A row holds the standard (`owasp_top10`, `owasp_api_top10`, or the key of a compliance framework), the standard's version, the item (a category or a control), and where the mapping came from.
2. Where it came from is two columns. `origin` says how it was arrived at:

   | origin | meaning |
   |---|---|
   | `filed` | the category the check or the importing tool filed the finding under |
   | `cwe` | the list's own table of weaknesses puts the finding's CWE there; `basis` names the CWE |
   | `continued` | carried on from the finding's 2021 category by the table that maps 2021 to 2025; `basis` names the 2021 category |
   | `ours` | this product's reading of the API list for a weakness the list does not name; `basis` names the CWE |
   | `person` | a person wrote the category, or approved the control |
   | `ai_approved` | a model proposed the control and a person approved it; `basis` names the proposal |
   | `migration` | worked out when the table was introduced, from the tables of the release that ran the migration |

   `basis` and `issued_at` (when the row was written) go beyond the literal column list of M5 ("standard, version, item, where it came from"): they are the "where it came from" in a form a query can use.
3. A column, `reports.standards`: the manifest of every standard and version a stored report used. It is null on a report generated before this; what such a report was issued under was not recorded and is not made up afterwards.

### When a mapping is written, and what moves it

4. A finding is filed under the lists when it is stored: by a scan, by an import, by a person who types it in. It is filed by the tables of that day (`app/mappings.py`, `issue`).
5. It is filed again when the finding itself changes: a person edits its weakness or its category, or a scan stores it with another. The audit log gets an entry, `finding.mappings`, with what it was filed under, what it is filed under now, and why (`edit` or `scan`).
6. A change to a mapping table moves nothing. A finding is shown, exported and reported with the mappings on record.
7. A person who wants a project's findings read under the tables of the release in use asks for it: `GET /api/projects/{id}/mappings/drift` shows what would move and changes nothing; `POST /api/projects/{id}/mappings/reissue` files the findings again. It takes the permission to release reports and a signed-in person (an API token gets 403). Each finding that moves gets its own `finding.mappings` entry (why: `tables`), and the request one `project.mappings_reissue` entry with the counts. Stored reports are not touched; a report generated afterwards is issued under the new mappings.
8. A control keeps the framework version it was approved under for as long as it stays approved. A control approved later gets the version of that day.

### A finding that was never filed

9. A finding with no Top 10 row on record (it was stored by something that does not go through `issue`) is shown with what today's tables make of it, and every place that exports it marks those mappings `computed`, with no date. A report's manifest counts them apart from the ones on record. The re-issue route files such findings; since nothing they were filed under is lost, they get no entry of their own, and the request's entry counts them.

### What a report says

10. Every report's data carries, for each finding, `mappings` (standard, version, item, origin, basis, when issued), and for the report, `standards`: one entry for each standard and version used, with
    - for a list this product ships (the two Top 10 editions, the API list): its title, where it was read and when, the path of the shipped file and the file's SHA-256;
    - for a framework: its title and the citation the catalogue carries; whether the project is held to it;
    - how many of the report's findings are mapped to it on record, and how many were worked out when the report was generated;
    - which list the report's Top 10 table counts by;
    - the versions of CVSS its findings carry (read from each vector's own prefix), CWE, EPSS, and the testing guide its coverage section follows.
11. What is not versioned here is said in the manifest and not guessed: no version of the CWE list is shipped, and the vulnerability feed does not say which EPSS model scored a CVE (the manifest gives the date of the newest score instead).
12. The manifest is stored on the report row when the report is generated, returned by the API (`standards`), written into the JSON export, into the SARIF report (the run's `properties.standards`; each result's `properties.mappings`), and into the findings' own SARIF export (each result's `properties.mappings`).
13. The technical report prints it as a section, "Standards and versions", in the PDF and Word forms, in English and Bahasa Indonesia. The section's text says what a mapping is: which item of a standard a finding bears on. It makes no statement that the system meets a standard.
14. The audit pack carries each finding's mappings in its file, the list of standards and versions in `05-findings/standards.json`, and each listed report's stored manifest in `06-reports/reports.json`.

### The findings that were there before

15. Migration 0085 files every existing finding under the tables of the release that runs it, with the origin `migration`, and stores the controls a person had approved with the version each framework has in that release. This is the one migration that reads the application's tables while it runs: they are data of the release, and a copy frozen in the migration would file old findings under tables no release ships. The earlier mapping of such a finding cannot be recovered, since it was never stored; `migration` says so.

## What this does not do

- Which case of the testing guide a finding belongs to is still worked out when a report is generated (matrix row TR2, tier P1). The manifest names the guide and its version, and says this.
- A finding on a target that later becomes an API, or a list edition added by a later release, gets no row for that list until a person asks for a re-issue. Nothing is filed behind a person's back.
- Kinds of report other than the technical one do not print the section. Their stored record carries the manifest.
- The manifest names what the report used. It does not judge whether a version is the current one; that is the staleness check of tier P2.

## What changes for the people who use it

- A finding's categories no longer follow an upgrade by themselves. After an upgrade that changes a table, the Reports panel of a project says how many findings the new tables would file otherwise and offers to review and file them again.
- A control a model proposed and a person approved is marked `ai_approved` wherever mappings are exported (a note on row C3: the approval is a person's, and the record keeps where the proposal came from).
- Reports generated before this have no manifest (`standards` is null).

## Evidence

- `api/tests/test_mappings.py`: a finding is filed when a person types it, when it is imported and when a scan stores it; a scan files again only what it changed; a changed table moves no finding, no list row and no regenerated report until a person asks, and the audit log then holds what moved; who may ask; a person's edit of the weakness; a never-filed finding is marked `computed` and counted apart; a control keeps the version it was approved under; a stored report carries the manifest in the API, the JSON export and both SARIF exports; the printed section in both languages; the migration's fill-in.
- `api/tests/test_audit_pack.py`: the pack's mappings, its standards list and the listed report's manifest.
- `web/src/features/findings/FiledUnder.test.tsx`, `web/src/features/reports/ReportsPanel.test.tsx`, `web/src/features/audit/describe.test.ts`: what a person is shown.
