# 0046. Every report, in every format and both languages, is rendered from one dataset built from the stored findings

- Status: accepted; written up on 12 December 2026 from `api/app/reporting/dataset.py`, `api/app/reporting/generate.py` and `api/app/models.py`; the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

A project's findings go out in several forms: a summary for management, a technical report, an export for an issue tracker, a file for a code-scanning tool, a closure letter. They are read by different people about the same test.

The opening comment of the dataset module gives the reason for one source: "so an executive summary, a technical report, a tracker export and a SARIF file all describe exactly the same findings" (`api/app/reporting/dataset.py:1`). No plan document says more.

## Decision

1. One function, `build_dataset`, reads the stored findings of a project and returns a plain structure that can be written as JSON (`api/app/reporting/dataset.py:1176`).
2. Every kind of report and every format is rendered from that structure (`api/app/reporting/generate.py:1`, `api/app/reporting/generate.py:181`): PDF, Word, SARIF, JSON, CSV, a spreadsheet, and the exports for issue trackers. A renderer reads no finding from the database by itself.
3. The dataset holds no formatting and no translated text. A renderer takes its words from one string table for English and Bahasa Indonesia (`api/app/reporting/i18n.py:1`).
4. Text is cleaned once, where the dataset is built, of characters a format cannot hold, "so no renderer meets a character it cannot write and every format still describes exactly the same findings" (`api/app/reporting/generate.py:177`).
5. A generated report is stored as its rendered bytes with a snapshot of the state of each finding, and is not changed afterwards (`api/app/models.py:2044`). A report of what changed compares against that snapshot.
6. The audit pack is built from the same dataset (`api/app/reporting/audit_pack.py:506`). It is built on request and not stored; the plan of 21 November 2026 gives the reason: "with the documents and proof it can be large, and a stored copy would go stale" (`docs/plan-2026-11-21.md`, item 8).

## Consequences

- Two reports of the same project made at the same moment cannot disagree about a finding, its severity or its state.
- A new format is a new renderer. A new fact in a report is added to the dataset once and is then there for every renderer.
- A stored report is a record of what was said on its day. Findings that change later do not change it; a new version is generated.
- The dataset is the place where rules about what may go into a report are applied. The later records do so: the evidence gate (record 0013), the links to requirements (record 0014), and the published schemas of the exports (record 0022).
