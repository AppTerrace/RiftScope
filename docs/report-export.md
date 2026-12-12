# The JSON export of a report

A report can be generated as one JSON document, for a program that reads it: a dashboard, a ticketing integration, an auditor's own tooling. This page says what the document carries, how its shape is versioned and how to check a document against its schema.

The document is made from the same data as the PDF and the Word report generated at the same moment, so it describes the same findings in the same order. Pictures are left out: a screenshot, an attached picture and the firm's logo are said to exist, with their type, size and digest, and are in the PDF and Word reports.

## Two documents, two schemas

| Document | Schema name | Written when |
|---|---|---|
| The report | `report-export` | A technical, executive or tracker report is generated in the JSON format |
| The comparison | `report-delta-export` | A delta report is generated in the JSON format: what changed since an earlier report |

Each document names its schema and the version it follows:

```json
"meta": { "schema": "report-export", "schema_version": "1.2", "…": "…" }
```

The schemas are JSON Schema documents (draft 2020-12) and are part of the release, in `api/app/reporting/schemas/`. An installation serves the ones it carries to anyone who may read reports:

- `GET /api/report-schemas` lists every schema and version, and says which version an export is written in now.
- `GET /api/report-schemas/{name}/{version}` returns one schema.

A finding in the comparison is described by the report's own schema, which the comparison's schema refers to by file name.

## How a version changes

The key sets of some objects are **closed**: the document itself, `meta`, `meta.replaces`, `project`, `scope`, a target, a finding, a retest and an entry of `standards`. A reader can rely on every key the tables below give for them, and on finding no other.

- A key **added** to a closed object is a new **minor** version (1.0 to 1.1). A reader written for 1.0 finds everything it knew, where it was.
- A key **removed, renamed or changed** in type or meaning is a new **major** version (1.x to 2.0).
- Every other object is **open**: it may gain keys within a version. The schema says what those objects held when the version was written, and does not forbid more.
- A schema file that a release has carried is not edited. A new version is a new file beside the old one, and the tests hold each file to its digest.

A reader should check `meta.schema` and the major part of `meta.schema_version` before it reads anything else, and refuse a major version it does not know.

## The versions so far

The tables at the end of this page describe the version an export is written in now. Every earlier version's schema file still ships and is still served, unchanged.

| Schema | Version | What changed |
|---|---|---|
| `report-export` | 1.0 | The first version. |
| `report-delta-export` | 1.0 | The first version. |
| `report-export` | 1.1 | A finding gained three keys: `check_id` (the registered check that filed it, see `docs/checks.md`), `check_version` (that check's version when it filed it) and `definitions_version` (the version of the check registry it was filed under). |
| `report-delta-export` | 1.1 | Its findings follow `report-export` 1.1. Nothing else changed. |
| `report-export` | 1.2 | A finding gained four keys: `cvss3_version` (the CVSS version `cvss3_score` and `cvss3_vector` are in, as the vector declares it) and `known_exploited_added_on`, `known_exploited_catalog_version`, `known_exploited_catalog_date` (when CISA added its CVE to the catalogue, and which catalogue was read). Its `epss`, an open object, is now the score the finding keeps, as of the day in `scored_on`, and gained `model_version` and `now` (what the feed in use said when the report was made, where that differs). An entry of `standards` gained `as_of`: the EPSS entry carried it in earlier versions too, where no schema listed it, so an export of 1.0 or 1.1 with a scored finding did not pass its own schema. |
| `report-delta-export` | 1.2 | Its findings follow `report-export` 1.2. Nothing else changed. |

## Checking a document

Any JSON Schema validator that knows draft 2020-12 will do. With Python's `jsonschema`:

```python
import json
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

files = ["report-export-1.2.schema.json", "report-delta-export-1.2.schema.json"]
schemas = {name: json.load(open(name)) for name in files}
registry = Registry().with_resources((n, Resource.from_contents(s)) for n, s in schemas.items())

document = json.load(open("report.json"))
name = f"{document['meta']['schema']}-{document['meta']['schema_version']}.schema.json"
for error in Draft202012Validator(schemas[name], registry=registry).iter_errors(document):
    print("/".join(map(str, error.absolute_path)), error.message)
```

The product's own tests do this to every JSON export they write (`api/tests/export_check.py`).

## What the schema does not promise

- The types inside the open objects were read from the exports of the test suite and from the code that writes them. An export that a schema refuses is a defect in the schema or in the export: please report it.
- `meta.tool` names the product, also in a report that is delivered under a firm's own name.
- A schema describes shape, not truth. That a report is the one that was released is shown by its signed manifest (`docs/guide/using.md`, *The manifest of a released report*).

## The report: `report-export` 1.2

<!-- report-export 1.2: written by `python -m app.reporting.export_schema report-export 1.2`; a test holds it to the schema -->
#### Keys of the document

| Key | Holds | Meaning |
|---|---|---|
| `acceptances` | array of object | Per finding whose risk is accepted: who accepted it and in what capacity, on whose behalf where that was recorded, when, and until when. |
| `attack_paths` | array of object | Findings a follow-up reached, each with what led to it. |
| `categories` | array of object | The weaknesses with the most findings. |
| `compliance_frameworks` | array of string | The frameworks the project's findings are mapped to. |
| `compliance_summary` | array of object | Per control a person approved a mapping to: the findings mapped to it and the worst of them. |
| `coverage` | object | What was tested: scans, engines, requests, the places known and tested, the model's part, and per target the latest scan. |
| `engagement_provisions` | array of object | The provisions about the test itself, of the frameworks the project chose, with what the records show of each. |
| `findings` | array of finding | The report's body, in its order: findings observed in the latest scan of their target, and those decided (fixed, accepted, false positive). |
| `identity` | object | The testing firm: its name, contact line, cover text, confidentiality line, signatories, and whether there is a logo. |
| `leads` | array of finding | Reported by an engine that was not sure, or written by a person with nothing behind it, and not yet looked at by a person. Counted in none of the figures. |
| `matrix` | object | The open findings by severity and confidence. |
| `meta` | object | What this document is: the schema it follows, the tool, the language, when and by whom it was generated, which version of its deliverable it is and which it replaces. |
| `methodology` | array of object | Per target, the test cases of the method (OWASP WSTG and the API Security Top 10): which were run, which found something, and which are left for a person. |
| `methods` | array of object | The methods the report names (PTES, NIST SP 800-115), each with its version and, per phase, what the engagement has on record. |
| `not_observed` | array of finding | Findings still open by status that the latest scan of their target did not report again. |
| `ojk_annex` | any | For a bank under OJK: the test's result in the shape the regulator's format asks for. Null otherwise. |
| `owasp_top10` | object | The findings by category of the OWASP Top 10, in the edition the project counts by, with how far each category was tested. |
| `project` | object | The project the report is of: its name, the client organization, the testing window and who signed the rules of engagement. |
| `regulations` | array of any | Where the frameworks cited were read: the instrument, its number and its source. |
| `retest_rounds` | array of any | The project's retest rounds, newest first, each as its page gives it: who started it and when, and per finding where its retest stands. |
| `scope` | object | Which of the project's targets this report covers. |
| `standards` | array of object | Every standard and version the report used: the lists findings are mapped to, the methods, and the tables that are the product's own. |
| `stats` | object | Counts over the findings of the report's body: by severity, status and priority, the highest open severity, how many are held back for sign-off or for evidence, and how many leads there are. |
| `targets` | array of object | The targets the report covers. |
| `testers` | array of object | Who tested, as the project lists them. |
| `testing_duties` | array of any | For each framework the project is held to: under which provision a periodic test is due. |
| `timeline` | object | What happened when: authorization, scans, retests. The newest entries where there are too many, with how many were left out. |
| `totality` | array of object | Per target, whether its tests ran to the end. |
| `writing` | object | What a person wrote for the project's reports (executive summary, conclusion, limitations), each with who and when. Null where nobody wrote. |

#### Keys of `meta`

| Key | Holds | Meaning |
|---|---|---|
| `generated_at` | string | When the report was generated (ISO 8601, UTC). |
| `generated_by` | string | The name of the account that generated it. |
| `lang` | one of "en", "id" | The language of the report's text: en or id. |
| `replaces` | object or null | The version before this one: its number, when it was generated, whether it was released, and the SHA-256 of the file its reader was handed. Null for a first version. |
| `report_version` | integer | Which issue of its deliverable this report is, from 1. |
| `schema` | "report-export" | The name of this schema. |
| `schema_version` | string | The version of this schema the document follows, as MAJOR.MINOR. |
| `tool` | string | The product that wrote the document. |
| `version` | string | The product's version. |

#### Keys of `meta.replaces`

| Key | Holds | Meaning |
|---|---|---|
| `generated_at` | string | When it was generated (ISO 8601, UTC). |
| `released` | boolean | Whether it was released to its reader. |
| `sha256` | string | The SHA-256 of the file its reader was handed. |
| `version` | integer | Its number. |

#### Keys of `project`

| Key | Holds | Meaning |
|---|---|---|
| `criticality` | string | How critical the project's owner rated what is tested. |
| `description` | string | What the project is, in its owner's words. |
| `id` | string | The project's identifier in the installation. |
| `name` | string | Its name. |
| `organization` | string | The client organization. |
| `roe_signed_by` | string | Who signed the rules of engagement, as recorded. Empty where nobody did. |
| `roe_signed_on` | string or null | The day they were signed. Null where they were not. |
| `status` | string | Where the project stands (for example active, closed). |
| `window_end` | string | The last moment testing is allowed (ISO 8601). |
| `window_start` | string | The first moment testing is allowed (ISO 8601). |

#### Keys of `scope`

| Key | Holds | Meaning |
|---|---|---|
| `all_targets` | boolean | True where the report covers every target of the project. |
| `targets_in_project` | integer | How many targets the project has. |
| `targets_in_report` | integer | How many targets the report covers. |

#### Keys of `standards[]`

| Key | Holds | Meaning |
|---|---|---|
| `as_of` | string | On the EPSS entry: the latest day among the scores the findings keep. May be absent. |
| `computed` | integer | How many of those mappings were worked out now and are not on record. May be absent. |
| `counted_by` | boolean | True on the edition of the Top 10 the report's table counts by. May be absent. |
| `file` | string | The file of this release that carries it. May be absent. |
| `findings` | integer | How many of the report's findings are mapped to it. May be absent. |
| `held_to` | boolean | True on a framework the project is held to. May be absent. |
| `not_for_classifying` | integer | How many findings name a weakness the list says not to file a finding under. May be absent. |
| `not_in_list` | integer | How many findings name a weakness the installed list does not hold. May be absent. |
| `note` | string | What a reader should know of it. May be absent. |
| `retrieved` | string | The day it was fetched from its publisher. May be absent. |
| `sha256` | string | The SHA-256 of that file. May be absent. |
| `source` | string | Where it was read. |
| `standard` | string | The standard's identifier in the installation's registry. |
| `title` | string | Its title. |
| `version` | string | The version used. |

#### Keys of `targets[]`

| Key | Holds | Meaning |
|---|---|---|
| `base_url` | string | The address testing starts from. |
| `hostname` | string | Its host name, or the name it was given. |
| `id` | string | The target's identifier in the installation. |
| `status` | string | Where the target stands (for example verified). |
| `tech_stack` | string | The technology it was said to be built on. |
| `type` | string | What kind of target it is (for example web_app, api). |

#### Keys of a finding

| Key | Holds | Meaning |
|---|---|---|
| `affected` | array of any | The other addresses this finding stands for. |
| `also_reported_by` | array of any | The other tools that reported it too. |
| `assignee` | null | The name of whoever it is assigned to. Null where nobody. |
| `attachments` | array of object | The files a person attached: name, type, size, SHA-256 and caption. Their content is not in this document. |
| `attack` | array of object | The MITRE ATT&CK techniques it is mapped to, with their tactics. |
| `awaiting` | one of "", "sign_off", "evidence" | Why it holds the report back from release: sign_off, evidence, or empty. |
| `base_url` | string | The target's address. |
| `check_id` | string | The registered check that filed it (docs/checks.md); for a finding from before the registry, the check named in test_class; empty for one a person wrote. |
| `check_version` | string | That check's version when it filed it; "before registry" for a finding older than the registry. |
| `compliance` | array of object | The controls a person approved a mapping to, each with its framework and that framework's version. |
| `compliance_text` | string | The same on one line. |
| `confidence` | string | How sure the engine was. |
| `created_at` | string or null | When it was first filed. |
| `cve` | string | The CVE identifiers it names, separated by a comma and a space. Empty where none. |
| `cvss3_by_person` | boolean | Whether that rating is a person's (always CVSS v3.1). |
| `cvss3_score` | number or null | The score of the rating it carries beside the CVSS v4.0 one: a person's CVSS v3.1 rating where they gave one, else the rating its source gave, in the version cvss3_version says. |
| `cvss3_vector` | string | That rating's vector. Empty where there is none. |
| `cvss3_version` | string | The CVSS version cvss3_score and cvss3_vector are in, as the vector declares it: 3.1 for a person's rating; 3.1 or 3.0 from an engine; 2.0 or 4.0 where an imported file or an old advisory gave that. Empty where there is no vector. |
| `cvss4_score` | number or null | The CVSS v4.0 base score. |
| `cvss4_vector` | string | The CVSS v4.0 vector. |
| `cwe` | string | The weakness, as CWE-<number>. Empty where none is named. |
| `cwe_name` | string | The weakness's name. |
| `cwe_state` | string | What the installed CWE list says of using this identifier for a finding. |
| `definitions_version` | string | The version of the check registry it was filed under; empty where there was none. |
| `description` | string | What was found. |
| `endpoint` | string | Where it is: a path, an address or a place inside an application. |
| `engine` | string | The engine that reported it. |
| `engine_title` | string | The engine's own title, where a person gave the finding another. Empty otherwise. |
| `epss` | object or null | EPSS as the finding keeps it, from when it was last stored: the score, the percentile, the day of the scores it came from (scored_on), the version of the model that made it (model_version) and whether that day is long ago (stale). cve is the CVE scored; empty where the finding names several and which one scored highest is not on record. now is what the feed in use said when the report was made, where that is something else, and null otherwise. known is false where the finding keeps no score. Null where it names no CVE. |
| `evidence` | string | What the check saw, with secrets and personal data masked. |
| `evidence_state` | one of "recorded", "described", "none" | What stands behind it: recorded (a kept request, a screenshot or an attached file), described (words only) or none. |
| `feed_matched_at` | null | Set where it was filed from a newer CVE feed held against a version on record, and not observed by a scan since. |
| `fingerprint` | string | What makes it the same finding from scan to scan: the same in every export. |
| `fix_note` | string | What the person who fixed it noted. |
| `id` | string | The finding's identifier in the installation (UUID). |
| `impact` | string | A person's account of its impact. |
| `is_manual` | boolean | Whether a person wrote it. |
| `known_exploited` | boolean | Whether one of its CVEs is in CISA's Known Exploited Vulnerabilities catalogue, as the feed in use said when the finding was last stored. |
| `known_exploited_added_on` | string or null | The day CISA added its CVE to the catalogue (the earliest, of several), as the feed in use said when the finding was last stored. Null where it is not on the catalogue or the feed gave no day. |
| `known_exploited_catalog_date` | string or null | The day the catalogue that was read was released. Null where not known. |
| `known_exploited_catalog_version` | string | The version of the catalogue that was read. Empty where not known. |
| `last_seen_at` | string or null | When it was last reported. |
| `led_by` | string | What led a follow-up to it. Empty where nothing did. |
| `mappings` | array of object | Every mapping it was issued under: the standard, its version, the item, where the mapping came from (origin, basis) and when it was issued. An empty issued_at marks one worked out now and not on record. |
| `mitigation` | object | The fix guidance the report prints: where it came from, a short-term step, the permanent fix, a code example and how to verify. |
| `owasp` | object | Its category in each edition of the OWASP Top 10 it is filed under, by edition. |
| `owasp_category` | string | The OWASP Top 10 category the engine or a person gave it. |
| `owasp_label` | string | The same, as a report prints it. |
| `owasp_note` | string | Where the editions of the Top 10 do not say the same of it, why. |
| `param` | string | The parameter, header or field it is in. Empty where it is in none. |
| `priority` | string or null | The order to fix it in, p1 to p4. Null where none is set. |
| `proof` | array of object | The requests and answers kept as its proof, masked, each with its digest and whether the stored copy still matches it. Only in a technical report. |
| `ref` | string | The finding's reference in this report. |
| `references` | array of any | The engine's own references. |
| `remediation` | string | The engine's own advice. |
| `resolution` | object | The same guidance under its earlier name. Kept for readers written against it. |
| `retests` | array of object | Its retests on record, oldest first. |
| `risk_accepted_until` | string or null | The last day an acceptance of its risk is valid. Null where its risk is not accepted. |
| `screenshot` | object or null | That the scan's browser took a picture: its type, size and digest. The picture is not in this document. Null where there is none. |
| `severity` | one of "critical", "high", "medium", "low", "info" | The rating: critical, high, medium, low or info. |
| `severity_confirmed` | boolean | Whether a person confirmed the rating. |
| `signed_off_at` | string or null | When a person signed it off. Null where nobody has. |
| `signed_off_by` | string | The name of who signed it off. |
| `signed_off_origin` | string | Where the sign-off came from: person, or migration for one read from the audit log at an upgrade. |
| `source_tool` | string | The tool an imported finding came from. |
| `stack` | string | The stack its code examples are written for. |
| `status` | string | Where it stands in its life cycle. |
| `steps` | array of object | Steps to see it again, each a sentence and a command, made from the kept requests. |
| `steps_to_reproduce` | string | A person's steps to reproduce it. |
| `target_hostname` | string | That target's host name. |
| `target_id` | string | The target it is on (UUID). |
| `test_case_id` | string | The test case a person filed it under. |
| `test_case_titles` | object | That case's title, by language. |
| `test_class` | string | The check that found it. |
| `tester_references` | array of any | References a person added. |
| `tester_remediation` | string | A person's remediation advice. |
| `times_seen` | integer | How many times it was reported. |
| `title` | string | The title a reader is shown: a person's, where they gave an engine's finding one. |
| `trace` | object or null | The function of the target's description (an API specification) the finding belongs to. Null where it is tied to none. |
| `triage_note` | string | What the person who triaged it noted; for an accepted risk, why it was accepted. |
| `unconfirmed` | true | Present and true on a lead rated high or critical, which is described in the report's body marked as unconfirmed. May be absent. |

#### Keys of a finding's `retests[]`

| Key | Holds | Meaning |
|---|---|---|
| `kind` | one of "engine", "plan", "person" | How: engine (its check run again), plan (a scan aimed at it) or person (by hand). |
| `outcome` | one of "", "fixed", "still_there", "inconclusive" | fixed (not seen again), still_there, inconclusive, or empty while not known. |
| `by` | string | The name of who started it or, by hand, who retested. Empty in a report a client viewer generated. |
| `started_at` | string or null | When it was started. |
| `finished_at` | string or null | When it ended. Null while it has not. |
| `round_id` | string or null | The retest round it was part of (UUID). Null where none. |
| `round` | string | That round's name. |
| `status_before` | string | The finding's status before the retest. |
| `status_after` | string | The finding's status after it. Empty while not known. |
| `note` | string | By hand: what was done, in the retester's words. Otherwise why there was no verdict, where there was none. |
<!-- end report-export 1.2 -->

## The comparison: `report-delta-export` 1.2

<!-- report-delta-export 1.2: written by `python -m app.reporting.export_schema report-delta-export 1.2`; a test holds it to the schema -->
#### Keys of the document

| Key | Holds | Meaning |
|---|---|---|
| `meta` | object | What this document is: the schema it follows, the tool, the language, when and by whom it was generated, which version of its deliverable it is and which it replaces. |
| `project` | project | The project the report is of, as the report's own export describes it. |
| `base` | object or null | The earlier report: when it was generated. Null where there is none. |
| `delta` | object or null | What changed since the earlier report. Each group is a list of findings as the report's own export describes them. Null where the report was generated with no earlier report to compare with. |

#### Keys of `meta`

| Key | Holds | Meaning |
|---|---|---|
| `generated_at` | string | When the report was generated (ISO 8601, UTC). |
| `generated_by` | string | The name of the account that generated it. |
| `lang` | one of "en", "id" | The language of the report's text: en or id. |
| `replaces` | object or null | The version before this one: its number, when it was generated, whether it was released, and the SHA-256 of the file its reader was handed. Null for a first version. |
| `report_version` | integer | Which issue of its deliverable this report is, from 1. |
| `schema` | "report-delta-export" | The name of this schema. |
| `schema_version` | string | The version of this schema the document follows, as MAJOR.MINOR. |
| `tool` | string | The product that wrote the document. |
| `version` | string | The product's version. |

#### Keys of `meta.replaces`

| Key | Holds | Meaning |
|---|---|---|
| `generated_at` | string | When it was generated (ISO 8601, UTC). |
| `released` | boolean | Whether it was released to its reader. |
| `sha256` | string | The SHA-256 of the file its reader was handed. |
| `version` | integer | Its number. |

#### Keys of `base`

| Key | Holds | Meaning |
|---|---|---|
| `generated_at` | string | When the earlier report was generated (ISO 8601, UTC). |

#### Keys of `delta`

| Key | Holds | Meaning |
|---|---|---|
| `new` | array of finding | First reported since the earlier report, and open. |
| `reopened` | array of finding | Closed in the earlier report, open again. |
| `newly_resolved` | array of finding | Open in the earlier report, fixed now. |
| `newly_accepted` | array of finding | Open in the earlier report, its risk accepted now. |
| `closed_other` | array of finding | Open in the earlier report, closed another way now (a false positive, for one). |
| `no_longer_observed` | array of finding | Open in the earlier report and still open by status, but the latest scan did not report it again. |
| `other_changes` | array of finding | Never counted as open on either side, and its status differs. |
| `still_open` | array of finding | Open in both. |
| `removed` | array of object | Open in the earlier report and no longer on record at all, each as that report's snapshot kept it. |
| `now_leads` | array of finding | Open in the earlier report and listed as a lead now. |
| `counts` | object | How many findings each group holds, by group name, with removed and now_leads. |
| `open_base` | integer | How many findings were open in the earlier report. |
| `open_now` | integer | How many are open now. |
| `net_change` | integer | open_now less open_base. |

#### Keys of `delta.removed[]`

| Key | Holds | Meaning |
|---|---|---|
| `id` | string | The finding's identifier in the installation. |
| `title` | string or null | Its title then. |
| `severity` | string or null | Its severity then. |
| `priority` | string or null | Its priority then. |
| `status` | string or null | Its status then. |
<!-- end report-delta-export 1.2 -->
