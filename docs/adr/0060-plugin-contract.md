# 0060. A check can arrive as data in a signed package and an engine adapter is code that ships with the build; both are held to one written, versioned contract

- Status: accepted (roadmap package P2-3, the parts that need no schema migration)
- Date: 2026-12-12
- Matrix rows: PL2, PL3, PL4; PL1 is not closed by this record

## Context

The owner's requirement F of the standards programme: a target type, an engine and a check should each be something that can be added without changing the engine's core, behind a contract that is written down and has a version. The gap matrix found four rows open (`docs/standards-gap-matrix.md`, PL1 to PL4):

- PL1: a target's type is a closed enum, in the code and in the database.
- PL2: Nuclei and ZAP had a base class and a dictionary (record 0040), with no statement of what an adapter may not do and no way to add one but to edit the dictionary.
- PL3: delivered data chose among things the engine already did. A delivered Nuclei template was the one way a new check arrived as data, and every result of every such template was filed under one shipped check, `nuclei.template`, whose entry says only that the weakness and the vector are the template's.
- PL4: the data formats had versions; nothing described a plugin.

No published standard has a clause that says how a scanner's plugins are to be built, and none is quoted here for that. What the programme's own goals ask is the measure: an assessor can trace a finding to a published standard through the check that filed it (record 0021, part 11; record 0014), and a change in a standard is a change of data.

The roadmap's package P2-3 names migration M13 for PL1 (the target type from a database enum to a text column). M13 is not approved. This record covers what can be done without it, and without any other change to the database.

## Decision

### 1. Two kinds of extension, and only one of them is data

A check entry is data and arrives in a signed package. An engine adapter is code and ships with the build. Nothing a package holds is imported, evaluated or started by either mechanism, and a test reads the modules and fails if one gains a way to load code. Data can be held to a schema before it is used; code cannot, and an adapter runs in the process that holds the scan's session and the database address.

### 2. A check entry travels in the package whose data it describes

`checks.yaml` in the `nuclei-templates` package, format `riftscope-checks/1`: `spec.checks` in the form of the shipped registry, read by the shipped registry's reader, and `spec.templates`, which ties a template of the same package to an entry (`docs/plugin-contract.md`, part 1; `api/app/offline/checks_package.py`).

The kind is `CheckRegistry`, the shipped file's own, and not the reserved `CheckCatalog`. The Update Server's `CheckCatalog` is the display text of the built-in checks by test class (a title, a description, references, translations) in the `web-rules` package; it carries no CWE, vector, test case or version, and what it describes is code here. Using it would have given one name to two different things.

### 3. What an entry may describe

Only what the engine runs from data: today a Nuclei HTTP template of the same package (`delivered_checks.RUN_FROM_DATA`). The entry's `test_class` is `nuclei`. A tied template must be in the archive once and be one the template screen lets run in some scan. A tie adds no template to a run and exempts none from the screen.

### 4. A shipped check cannot be replaced

An entry with the id of a shipped check refuses the package, with that reason. Beyond that, a delivered id is in a namespace of its own, `<stage>.pkg.<what>`, which the shipped registry does not use and a test keeps it out of. So a delivered entry cannot take the id of a check a later release ships either. The shipped registry's functions and `docs/checks.md` go on describing the shipped checks only.

### 5. Validated at import, with the shipped registry's rules and the standards installed

Seven steps (`docs/plugin-contract.md`, 1.4). The entry is held to what the tests hold a shipped entry to: its weaknesses are in the installed CWE list, its vectors are ones their CVSS version accepts, its test cases are cases of the installed testing guide that the table of test sources gives the Nuclei engine. A check claims no test case by itself (record 0021, part 11), delivered or not. Limits: 512 KB, 500 entries, 5000 ties. A file that fails refuses the whole package, as every other content error does.

### 6. In use only with its release

The entries in use are those of the release of the package in use, and they describe the templates of that release's own directory. A newer release is the whole set, and a withdrawn one takes its entries with it (the pattern of record 0021, part 13). A scan on an operator's templates is described by none. The process that imports is in step at once; a process that runs scans is in step when a scan resolves its templates, which is the moment it fixes what it runs. At that moment the entries are also held again to the standards the process reads, so a newer table of test sources that no longer gives the Nuclei engine a case an entry names takes that release's entries out of use, as a restart would.

This is not built on a 30-second poll as the standards are, because the entries matter at one point only, and a scan asks the database for its templates at that point already.

### 7. What a finding stores, and how it reads later

A finding of a delivered check stores the check's id, its version, and `nuclei-templates@<release>` as its definitions version, in the three columns migration 0089 made. No column was added. The stamp is carried on the result from the engine loop to the normalizing step, not looked up there by id: two scans in one process may run on two releases.

Where an entry fixes a weakness or a vector, the finding's is the entry's. A template that names another refuses the package, so the entry and the data beside it cannot drift (the rule the tests hold the shipped registry and the code to).

When the release is withdrawn or replaced, the finding keeps its three values. `checks_package.describe` reads the entry they name from the release in use, or from a copy of `checks.yaml` kept under the offline data directory for every release that was in use on the installation, and says that the check is no longer in use. The copy was chosen over a database table (a migration) and over reading the old release's own directory (releases are pruned to four).

### 8. The adapter contract is written, has a version, and is checked

`api/app/scanning/engine_contract.py`: what `run` is given and nothing else, what it hands back, and a registration point. `register` refuses an adapter that does not keep the contract, a name that is taken, and a stored name that is not the adapter's own. Nuclei and ZAP are entered through it and say which version they are written to. The table is the one `engines.ENGINES` always was.

### 9. Core holds what an adapter hands back

Before any of a result is used: it is an `EngineResult` of `RawFinding`; a finding names no check or a shipped check of the adapter's own stage; core writes the engine's name and the stage on each finding and decides which delivered check it is filed under. A result that breaks this fails that engine and files nothing of it; the rest of the scan goes on (record 0040, point 6, extended).

The authorization gate, scope, the safe-method rule, rate, budget, the kill switch and the time limit were already core's (records 0032, 0034, 0035, 0007, 0038). The contract states them and a test shows each against a sample adapter.

### 10. Registration is an explicit call in the build

No entry point of an installed package, no setting, no file, no package. Entry points were considered and not used: an entry point is reachable by anything that can install a Python distribution into the image, and showing that no delivered data can do that is a claim about the whole image, not about this code. An explicit call is a claim about one line, which a test checks.

### 11. A name the database cannot store is in-memory only

`findings.engine` is the PostgreSQL enum `scan_engine`. An adapter registered under another name runs behind the same proxy and limits; its findings are handed back and never stored, and a plan cannot name it. The sample adapter of the tests is in that state.

## Consequences

- The vendor can publish, for each template of a release, a check with a version, its test case, weakness, vector and references, and an installation without a network receives it in a bundle. An assessor reads a finding's check from the finding's three values.
- A release of the templates with a bad `checks.yaml` is refused whole. The vendor's build has to lint the file before signing; the Update Server does not build or lint one yet.
- The WSTG cases a delivered check can name are the three the table of test sources gives the Nuclei engine today. A wider claim needs a newer table, which is a standards file and can be delivered in the `taxonomy` package. It has to be in use before the release that relies on it is imported: the standards a bundle carries are put in use only once every package of the bundle has been checked, so a table in the same bundle does not count.
- An entry that fixes a weakness for a template that named none changes that finding's fingerprint. The next scan finds the finding by its template and its place and moves it, so it keeps its triage and is not filed again (`docs/plugin-contract.md`, 1.6).
- A fake engine in a test now has its result held to the contract too.
- Adding an engine is still a change to the code: section 2.5 of the contract lists what it takes.

## What this does not do

- **PL1, target types.** Nothing was built. A target's type is `app.enums.TargetType`, stored as the PostgreSQL enum `target_type`; 29 files of `api/app` name one of its values (12 December 2026). A registry needs migration M13 (the column to text, values copied, checked against the registry) and the branches moved behind it; neither is done.
- **A new stored engine name.** It needs a value added to the PostgreSQL enum `scan_engine`, as migration 0027 added `apk` (or that column made text, as M13 would do for target types), a `TestClass` value, an impact declaration, a license feature and a shipped registry entry. The roadmap's proof for P2-3, "a sample target type and engine added in a test with no edit to core files", is met for the engine only in memory and for the target type not at all.
- **Check entries for other stages.** Header rules, probe lists, attack values, APK rule classification and the product catalogue arrive as data and are filed under shipped checks.
- **The Update Server.** No change was made there. Its library knows no `CheckRegistry` kind for a package, so no real release with entries exists; the tests build packages with the helpers of this repository and the development key.
- **The real Nuclei binary.** Not run. A program in its place printed results in the shape Nuclei 3 writes them (`api/tests/test_review_engines.py`). That a real run's `template-id` is the id the tie names rests on that shape.
- **No page in the web application** shows a delivered check or the entry a finding names. The API and the exports show the three values as they show a shipped check's; `describe` is a function with no route.
- **The kept copy** of a release's `checks.yaml` is a file under the offline data directory. It is as protected as the installed releases and no more: it carries no digest of its own. It is not in the database, so a backup of the database alone does not carry it, and it is never pruned (one file of at most 512 KB for each release that was in use).
- **The export's wording.** The JSON export's schema (version 1.2) describes `definitions_version` as the version of the check registry. For a delivered check it holds `nuclei-templates@<release>`, which the schema's type allows; the description changes only with a new schema version (`docs/deprecation-policy.md`, section 3).
- **A finding's WSTG case is not a stored mapping row.** As for shipped checks, it is read through the check.
- **Isolation of an adapter's own code.** An adapter that opens its own socket is not stopped by this contract; only a program it starts is, through the engine hold. That is the reason for point 10, and it is held by review.
- **No independent review** of the contract or of the import path was made.

## What was run, and where

On the development machine, against a local PostgreSQL. Packages were signed with the development vendor key. The "engine" was a stand-in program for Nuclei and, for the adapter contract, a sample adapter sending to servers on the loopback interface. No request left the machine.

## Checks

`api/tests/test_checks_package.py`, `api/tests/test_engine_contract.py`; the sample package under `api/tests/fixtures/check_package/` and the sample adapter `api/tests/sample_adapter.py`. The table in `docs/plugin-contract.md`, section 4, names the test for each rule.
