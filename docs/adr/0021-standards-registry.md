# 0021. Standards are versioned data files found by a loader; what is ours is a file of its own

- Status: accepted (roadmap package P1-2); written as the package is built, one part per commit
- Date: 2026-12-11
- Matrix rows: F1a, F1b (TR3, TR4, TR5, CWE-1, ATK-1, D7a, D7b, D7c, D4d and M-PTES as their parts land)

## Context

The owner's second goal is that when a standard changes, data and configuration are updated and not the engine. Row F1a of the gap matrix said how far that was from true:

- Three lists (the OWASP Top 10 of 2021 and 2025, the API Security Top 10 of 2023) were JSON files, read through a map of three file names written in `app/top10.py`. A fourth list would have been a change to that module, to `app/mappings.py`, and to the schema that names the editions a project can count by.
- What turns a list into an answer was Python: which of two categories a weakness is read as, how the 2021 list is carried on in 2025, the API list where its pages leave it open, the names in Bahasa Indonesia.
- A file said where and when it was read, and not which standard or version it was. The file's name said that.
- The controls of every framework, and the weakness classes that lead to them, were literals in `app/compliance.py`.

No clause of a standard decides this design. It is the owner's requirement (workstream F).

## Decision

### Part 1: the loader and the Top 10 lists

1. **A standard is a JSON file under `app/standards`, and it says of itself what it is**: `id` (the same for every version of one standard), `version` (as its publisher writes it), `kind` (how it is read), `standard` (its title), `source` and `retrieved`. `app/standards_registry.py` reads the directory. No file name is written in code.
2. **A file that does not say these things stops the loader**, and so does a second file of one id and version. The application does not start on a table it could only half read: that would file findings wrongly without a word.
3. **What reads a kind asks for every version there is.** `top10.editions()` is every installed version of `owasp_top10`, oldest first. A finding is filed under each: by its weakness where the list names it, otherwise by what the category of the edition before continues as. A project can count by any installed edition (`ProjectUpdateIn.owasp_top10` is checked against the registry, no longer against two written values). A mapping row, a report's table and its manifest follow, because all three already carried the standard and version as data (decision record 0014).
4. **What is ours is one more file, with a version of its own**: `riftscope_top10_choices.json`, kind `crosswalk`. It holds, each with its reason: which edition a finding stores (2021); which a new project counts by (2025); the one weakness two categories of 2021 name; how 2021 is carried on in 2025; the eleven weaknesses of the API list whose entry is our choice, and the two left out; the category names in Bahasa Indonesia, with which are OWASP's translation and which are ours. A change to a choice is a change of that file and its version, and a report's manifest can name it.
5. **A list that says itself what it continues is taken at its word.** A list file may carry `continues` (the edition it follows, and each of that edition's categories as one of its own). Ours is read only where the list has none. OWASP's files for 2021 and 2025 have none, so the table for 2025 stays in our file, marked as our reading of OWASP's introduction.
6. **The vendored lists are unchanged apart from the three lines that name them.** Their digests change with those lines, and a report generated from now on carries the new digest. Reports already stored keep the digest of the file they were generated from.
7. **A directory can be added to the ones read** (`standards_registry.also_read`). The tests use it; standards delivered as signed packages (roadmap P2-4) will.

### What the tables answered before, they answer now

`tests/fixtures/standards_snapshot.json` was written from the Python literals before any was moved: for every weakness any list or class names (310 of them) and every category a finding may store, the categories it is shown with and how each was arrived at; every category's name and label in both languages; the controls proposed per weakness, per framework; the catalogue a model is given. `tests/test_standards_registry.py` builds the same document from the data files and compares.

## What this does not do (so far)

- **The controls catalogue is still Python.** `app/compliance.py` holds the frameworks, their controls and the weakness classes as literals. Moving them is the next part, held to the same snapshot.
- **The web application still offers two editions by name.** The project settings page lists 2021 and 2025; an edition that was added can be set through the API and is shown on findings and reports, and is not yet offered in that menu.
- **A finding still stores one category, that of 2021.** A later edition is worked out from the weakness and stored as a mapping row. Which edition is stored is now a line of data, and changing it would also need the stored values rewritten, which is a migration nobody has asked for.
- **Nothing delivers a standards file to an installation yet** other than a new release. P2-4.
- **A crosswalk is not checked by anyone outside.** The choices file says what each choice rests on; it is still our reading.

## Evidence

- `api/app/standards_registry.py`, `api/app/top10.py`, `api/app/mappings.py`, `api/app/standards/riftscope_top10_choices.json`.
- `api/tests/test_standards_registry.py`: the snapshot; every file of the directory is read and says what it is; nine kinds of bad file each stop the loader and leave nothing behind; a made-up Top 10 of 2029, added as a file in a temporary directory, files a finding by weakness and by what it continues, is stored as a mapping row, shown, counted by in a report's table and named in the manifest with its file and digest; with the directory taken away the row stays on record and the installed lists are shown.
