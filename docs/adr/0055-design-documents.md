# 0055. A design document is untrusted data: it is read into items that must quote the document, a person approves them, and only approved rules reach a scan

- Status: accepted; written up on 12 December 2026 from `docs/plan-2026-11-27-model-roles-and-design-reading.md` (section 3; section 4, decisions 4 and 5; Part C) and `api/app/design/reader.py`, `api/app/design/items.py` and `api/app/design/rules.py`; the decision itself was taken on 27 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

A customer's design document says what the application is meant to do: who may open what, whose an object is, what a field may hold. A scan that knows this can ask exactly, where otherwise it guesses (`api/app/scanning/design_checks.py:1`).

The document is the customer's and is written by people RiftScope does not know. The plan of 27 November 2026 says how it is to be treated: "A design document is **untrusted data**, like a page of the target. [...] It is fenced in every prompt, and nothing a document says can widen a scope, add a host, or turn a switch" (section 3). The owner decided the two questions that follow from it on the same day (section 4, decisions 4 and 5).

## Decision

1. A document is uploaded on a target and split into sections by code (`api/app/models.py:1681`).
2. A reader turns each section into items of nine kinds: a function, a role, a permission, an ownership, an input rule, a flow, a limit, an integration, a technology (`api/app/models.py:1765`). There is one call for a section and nothing is kept between calls (`api/app/design/reader.py:1`).
3. Every item carries the sentence it came from, word for word. Code looks the sentence up in the section. An item whose sentence is not there is dropped and counted (`api/app/design/items.py:165`). The plan gives the reason: "This check is why a cheap model is enough here: it cannot make a rule up without code seeing it" (item C.2).
4. With no model, a built-in reader lists the sentences that hold a rule word, for a person to turn into items. "It is coarse on purpose: a sentence it lists is a sentence of the document, and nothing else" (`api/app/design/reader.py:1`).
5. An item becomes a rule only when a person approved it (`api/app/design/rules.py:1`). Only approved rules reach a scan (section 4, decision 5). A rule a person typed counts the same as one a model read.
6. A document goes to a model outside the installation only where the project says so. The switch is off by default (`api/app/models.py:408`). A model inside the network may read it either way (section 4, decision 4).
7. A rule's path came from a document, so it is "a path under the target and nothing else, and every request for it goes through the scan's own client like any other" (`api/app/design/rules.py:1`). A rule names no host.
8. What a scan asks because of a rule is read-only: GET (`api/app/scanning/design_checks.py:1`). For every rule a ledger says how it stands: broken, held, tested in part, not tested and why, or one for a person to judge.

## Consequences

- A model that reads a document cannot add a rule the document does not state, and a document cannot aim a scan anywhere but at its own target.
- Nothing a document says is acted on until a person has read it. That is one review screen of work for every document.
- A rule that needs a write to test is listed as not tested. The plan's own run with no model found that of fourteen rules one was tested, and says so (section 11).
- Scanned pages and diagrams are not read (item C.6, not built).
- Reading with a real model has not been measured. The plan's progress table says: "Nothing here shows that a cheaper model reads a document well enough" (section 11).
- Record 0015 later put every call to a model behind one boundary and decided that a document a model inside the installation declined stays inside unless the project's switch is on.
