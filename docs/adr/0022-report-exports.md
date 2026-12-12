# 0022. A SARIF file names the standards its results are filed under as taxonomies, and both SARIF files are held to the standard's own schema

- Status: accepted (roadmap package P1-4, part 1)
- Date: 2026-12-12
- Matrix rows: D6a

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
