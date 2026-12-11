# 0004. Two claim words are written nowhere, and a report with one is not released

- Status: accepted
- Date: 2026-12-11
- Matrix rows: D8

## Context

The owner's first rule for the standards programme forbids two adjectives anywhere in the product: the one that says a system meets a standard, and the one that says somebody attested to it. The reason is in the rule itself: "Show the mapping and the evidence; certification belongs to auditors." A report that maps a weakness to PCI DSS 8.3.6 states a fact a reader can check. A report that says a system does or does not meet PCI DSS states a conclusion that only an assessor appointed for it may draw.

The audit found neither word in the product's text (matrix row D8) and nothing that kept it so. It also found that text typed by a person, or accepted by a person from a model, reaches a report unread.

## Decision

1. `api/app/claims.py` is the one place that knows the words, in English and in Bahasa Indonesia. It spells them in two halves, so that a search of the repository finds no product text and the module needs no exception for itself.
2. Adjectives only. "Compliance mapping", "kepatuhan", "certificate" and "certification" are nouns that claim nothing, and stay. A negation before the adjective ("non-…", "un…") counts: "not PCI DSS …" is the same judgement.
3. `api/tests/test_claim_words.py` searches every text file of the repository, every string a report can print in both languages, and every control title of the compliance catalog. It fails on a hit.
4. A sentence of another party that must be reproduced word for word is listed in `claims.QUOTED` with whose it is. Today that is one: the notice NVD's terms of use ask for. A standard's control title that contains a word would be added the same way, by a person, with its source.
5. A report is not released while text written for it has one of the words (`api/app/reporting/wording.py`). The refusal names the word and the place; the person rewords the text, generates the report again, and releases that version. Read at release: the prose fields of the report's findings that a person can change, the executive summary, conclusion and limitations in the report's language, and the cover text.
6. Not read at release, each for a reason:
   - Evidence, proof and attachments. They are quoted from the target, and a target's own words claim nothing for the report.
   - An engine's own title and description of its finding. The built-in checks' text is under point 3. A third-party engine's text is that engine's, and a person cannot change it; a person's title can replace the title.
   - Names of people, organizations and targets, a tester's qualifications and a signatory's title. The word there is part of the name of a credential a person holds.

## Consequences

- A tester who writes that a system "is not PCI DSS …" is stopped at release and asked to say what was found instead ("falls short of what 8.3.6 asks").
- The check at release reads the text as it stands at that moment, and a stored report is not changed by a later edit. A draft generated before the text was reworded still carries the old sentence and is not caught if it is released after the edit. Closing that needs the result of the check stored with the report when it is generated; it is planned with the report manifest (roadmap P0-8, migration M5). Until then row D8 stays partial.
- A third-party engine's description that contains a word is printed. The matrix says so under D8.
- The Update Server repository is searched by the same rule when its first change of this programme is made.
