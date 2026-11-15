# Documentation standard for the controlled document set

This standard governs the controlled documentation of **RiftScope** and the **RiftScope Update Server**. It defines how the documents are structured, how their claims are evidenced, and how they are kept in step with the code. The same file is kept in both repositories.

## 1. The document set

| ID | Document | Repository and path (English source) | Readers | Classification |
|---|---|---|---|---|
| RS-TSD | RiftScope Technical Specification Document | RiftScope `docs/tsd/TSD.en.md` | Engineers, architects, security reviewers, auditors | Confidential |
| RS-AM | RiftScope Administrator Manual | RiftScope `docs/admin-manual/ADMIN-MANUAL.en.md` | Customer administrators, vendor support | Restricted |
| RS-UM | RiftScope User Manual | RiftScope `docs/user-manual/USER-MANUAL.en.md` | Lead, Tester, Developer, Client viewer | Customer |
| US-TSD | Update Server Technical Specification Document | UpdateServer `docs/tsd/TSD.en.md` | Engineers, security reviewers, auditors | Confidential |
| US-AM | Update Server Administrator Manual | UpdateServer `docs/admin-manual/ADMIN-MANUAL.en.md` | Vendor operations | Confidential |
| US-UM | Update Server User Manual | UpdateServer `docs/user-manual/USER-MANUAL.en.md` | Vendor staff using the console | Internal |

Each document has an Indonesian translation next to it (`*.id.md`) with identical structure and identifiers. English is the source. If the two versions differ, the English version prevails until the translation is corrected.

Each document answers one question for one kind of reader:

- **TSD**: how the system is built, and why.
- **Administrator Manual**: how to install, configure, secure, operate and recover it.
- **User Manual**: how to get a task done.

**Single source of truth.** Each fact lives in one document, and the others refer to it:

- The full settings reference is in the Administrator Manual §5.2.
- The full role/permission matrix is in the Administrator Manual §6.1.
- The wire formats shared by both products (license, license key, activation request and key, package manifest, catalog, bundles, `/v1` instance API) are specified in US-TSD §6. RS-TSD §6.3 describes what RiftScope accepts, verifies and refuses.

## 2. Accuracy and evidence

1. **The code at the documented commit is the source of truth.** Where a README, plan or requirement document disagrees with the code, the document describes the code and records the disagreement as an Open item.
2. **Nothing is invented.** UI labels, routes, permissions, settings, defaults, paths, commands and messages are copied from source.
3. **Built and planned are kept apart.** Features that are planned but not built appear only in TSD §10 (Known limitations and planned work). They never appear in procedures.
4. **Evidence.** Every second-level section, procedure, task and troubleshooting entry ends with a **Sources** line naming the repository files (and functions or classes) it was verified against. Line numbers are not cited, because they drift.
5. **No secrets.** Examples use placeholders such as `<your-secret-key>`. Development keys are never reproduced.

## 3. Document control

Every document starts with a document-control table, a revision history and an approvals table.

- The document-control table records: ID, title, product, documented build (repository and commit), document version, status, date, classification, owner, language and review cycle.
- **Versions.** 0.x is a draft. 1.0 is the first approved issue. Corrections raise the minor number. A re-approved issue after material change raises the major number.
- **Status values.** *Draft for review*, *Approved*, *Superseded*.
- **Approvals.**
  - TSD and Administrator Manual: Prepared by, Technical review, Security review, Approved by.
  - User Manual: Prepared by, Technical review, Usability review, Approved by.
- **Review cycle.** With every release that changes documented behaviour, and at least every six months.

## 4. Identifiers

| Prefix | Document | Meaning |
|---|---|---|
| `C-NN` | TSD | Container or major component |
| `IF-NN` | TSD | Interface (API group, external system, file format) |
| `SEC-NN` | TSD | Security control (register in §7.8) |
| `DEC-NN` | TSD | Design decision (§9) |
| `LIM-NN` | TSD | Known limitation or planned item (§10) |
| `P-<AREA>-NN` | Administrator Manual | Procedure (AREA: INS, CFG, USR, LIC, DEF, KEY, OPS) |
| `HC-NN` | Administrator Manual | Hardening checklist item |
| `T-<AREA>-NN` | User Manual | Task |
| `TS-NN` | Manuals | Troubleshooting entry |
| `OI-NN` | All | Open item: discrepancy, unverified point, gap or question |
| `AC-<DOC>-NN` | All | Acceptance criterion for the document itself (Verification record) |

- Requirement IDs (`DEF-01`, `SRV-12`, `NFR-03`, `AC-01` …) come from `UpdateServer/docs/requirements/scan-definitions-and-updates.md`.
- Identifiers are numbered sequentially within a document and are never reused.
- Cross-references use the document ID, section number and identifier, for example "RS-AM §9, P-OPS-03".

## 5. Structure and style

- Headings are numbered (`## 5.`, `### 5.2`). Appendices are lettered (`## Appendix A.`, `### A.1`).
- The top two heading levels follow the skeleton of each document type. Their numbering is stable, so other documents can cite them.
- Use plain English, active voice, present tense, short sentences. Manuals address the reader as "you".
- UI labels are in **bold**, exactly as on screen. Code, settings, routes, permissions and commands are in backticks.
- Diagrams use Mermaid and are followed by a sentence that describes them in text.
- Warnings appear *before* the step they apply to.

Procedure template (Administrator Manual):

```markdown
#### P-OPS-03 Restore from backup
**Who:** ...  **When:** ...
**Before you start:** ...
**Steps:** 1. ... 2. ...
**Verify:** ...
**If it fails:** see TS-NN.
**Undo / rollback:** ...
**Sources:** `path/to/file.py`
```

Task template (User Manual): **Who can do this** (roles and permission), **Before you start**, numbered steps, **Result**, **If something goes wrong**, **Sources**.

Troubleshooting template: **Symptom**, **Cause**, **Fix**, **Sources**.

## 6. Verification record

Every document ends with:

1. **Open items.** Each has an ID, a type (Discrepancy, Unverified, Gap, Question), a description, sources and a suggested action.
2. **Verification record**, in three parts:
   - the desk verification performed;
   - the acceptance criteria for the document, with status Passed / Pending / Failed and the evidence;
   - independent reviews.

Criteria that need a live environment or real users are marked **Pending** until someone runs them. Examples: a clean-room installation, a backup → wipe → restore drill, an upgrade, a usability test, a walkthrough of the TSD by a new engineer.

## 7. Changing a document

1. Change the document in the same pull request as the behaviour it describes.
2. Update the English source first, then the Indonesian translation (see [TRANSLATION-GUIDE.md](TRANSLATION-GUIDE.md)). Keep headings, identifiers, tables and code blocks in step.
3. Raise the document version, add a revision-history row, and update the documented commit.
4. Run the audit check from the repository root and resolve every failure:

   ```bash
   python3 tools/docs/check_docs.py
   ```

5. Obtain the approvals that the change requires. A material change needs re-approval.

## 8. Automated audit check

`tools/docs/check_docs.py` (standard library only, Python 3.11+) verifies:

| Check | Verifies |
|---|---|
| front-matter | Document-control fields are present; EN and ID name the same documented commit |
| settings | Every field of the `Settings` class in the config module appears in the Administrator Manual |
| rbac-matrix | The role × permission matrix in the Administrator Manual equals `rbac.py` |
| requirements | Every requirement ID is traced in Appendix A of the TSD |
| parity | EN and ID have the same headings, identifiers, table rows, code blocks and diagrams |
| ids | Heading-defined identifiers are unique; no merge leftovers remain |
| sources | Every file cited on a Sources line exists |
| links | Every relative Markdown link resolves |
| ui-labels | Bold labels in the English manuals exist in the web source (warning only) |
| secrets | No private keys or credential-like strings |

The script exits with status 1 when any check fails.
