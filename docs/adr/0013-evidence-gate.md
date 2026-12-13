# 0013. A finding records what stands behind it and who signed it off, and a report is not released without both

- Status: accepted (roadmap package P0-7)
- Date: 2026-12-11
- Matrix rows: B2, C3

## Context

The gap matrix reads row B2 ("No finding without reproducible evidence") against the PTES reporting section and NIST SP 800-115 §8.2, and row C3 ("An AI claim is not a finding until evidence verifies it and a tester signs off") against OWASP LLM Top 10 2026 LLM07 Misinformation and the agentic list's ASI09. This record does not restate those texts; the rows name them.

What the product did:

1. A finding was *established* (in a report's body, its numbers and its risk rating) when the engine was sure of it, when a person had typed it in, or when a person had taken a decision on it. Nothing recorded that a person had looked at it. An open finding the engine was sure of went into a released report with nobody having vouched for it.
2. An imported finding counted as a person's own entry: established the moment the file was read, whatever the other tool's confidence.
3. Nothing recorded whether anything stood behind a finding. Proof was attached where there was room for it; a finding typed in needed none.
4. Confirming a finding could be done with an API token.
5. One approval of an APK code review filed up to 60 findings at the confidence the model gave itself. A model that said "high" made established findings.
6. A fix note written by a model was labelled as such only when it was added under a note a person had already written.

The owner's decision (roadmap decision 1): "A report cannot be released while a finding in its body lacks evidence or a person's sign-off. Drafts show such findings, marked. Imported findings enter as leads until a person reviews them."

## Decision

### What is recorded

1. Four columns on a finding (migration 0084, the approved M4): `evidence_state`, `signed_off_by`, `signed_off_at`, `signed_off_origin`.
2. `evidence_state` is `recorded` where a request and its answer, a screenshot or a file a person attached is stored for the finding; `described` where there is only text (the engine's note, or the steps a person wrote); `none`. What a retest kept, and a file attached to a retest, is evidence of the retest and does not count: a retest may show that the finding was not seen again. The state is written where proof is written or removed (a scan's store, an import, an attachment, an edit of the text) and read again from what is stored before every sign-off. A report does not go by the column: it reads the state of each finding from what is stored when it is generated, and writes nothing, so building a report's data changes no finding and waits for no lock on one (`app/signoff.py`).
3. A sign-off is a person, signed in, vouching for the finding with what stands behind it. It is its own record and not a status. It is given when a person confirms a finding, when a person writes one by hand with evidence, and by `POST /api/findings/{id}/sign-off` for a finding that is past open and that nobody vouched for (its risk was accepted, or a scan closed it, first). It stays while the finding is assigned, fixed, retested, closed and reopened. It is withdrawn when a person takes the confirmation back, and when the finding is marked false positive by a person or by a rule.
4. An API token cannot give one: confirming, and the sign-off route, answer 403 to a token. A token may still write a finding; it is then a lead. A model cannot give one either: no agent's apply path signs.
5. A finding with nothing behind it (`none`) is not signed off: the answer is 409 and says to attach a file or write the steps to reproduce.
6. Each sign-off and each withdrawal is in the audit log: `sign_off` and `evidence_state` on the `finding.update` entry of a confirmation, `signed_off` on `finding.manual_create`, and an entry of its own, `finding.sign_off`, for the route.

### What a lead is now

7. A lead is an open finding that nobody signed off and that no engine of this product was sure of. That is what it was, plus: a finding that did not come from an engine and has no sign-off. So an imported finding is a lead until a person signs it off, and so is a finding typed in with nothing behind it or written through an API token.
8. A finding from a model's code review is filed at the model's confidence and never at "high": approving a review approves filing what it says, not each finding. Every one is a lead, for a person to sign off or dismiss one by one.
9. A match of a version against a list of CVEs is filed below "high" wherever it is made. One place filed it at "high" (a JavaScript library whose version was read from the file's banner); it now files it at "medium".

### What a report does

10. Every finding in a report's data carries its evidence state, who signed it off and when, and `awaiting`: `evidence`, `sign_off` or nothing. A finding marked false positive is listed as that and awaits nothing.
11. A finding of the body that awaits something is marked where its status stands ("Not signed off", "No evidence on record"), in the PDF and the Word document; the summary says how many there are. Each finding prints its evidence state and its sign-off. The JSON and SARIF exports carry the same.
12. When a report is generated, its stored snapshot records how many findings of its body awaited a sign-off or evidence, and which (by the references the document gives them). Release reads that record and refuses while either count is above zero. What decides is the report as it was generated: it does not change at release, so findings signed off afterwards call for the next version. A report generated before this record existed is refused with the same advice.
13. Leads do not hold a report back. They are listed in their own section, which says that they are not findings of the report; those rated High or Critical are described there, each marked unconfirmed, as before.
14. A stored report is out of date once a finding in it is signed off, or loses what stood behind it.
14a. A finding a person wrote can now be a lead, and a lead's words are printed. The record of item 12 therefore also lists the findings a report prints outside its body (its leads, and those not observed again), and the wording check before a release (ADR 0004) reads the text a person wrote on each of them as it reads a body finding's. Before this, that check read the findings of the body only.

### AI-written text

15. A fix note a model wrote is labelled in the note itself, always: "[AI-proposed remediation, approved by … on …]". The label is part of the text, so it is there wherever the note is shown, exported or printed.
16. Guidance promoted from a model's proposal to the shared resolution library says so at the head of its summary: "[AI-proposed guidance, promoted by … on …]".

### The findings that were there before

17. Migration 0084 fills in the evidence state from what is stored. It reads a sign-off from the audit log for a finding that stands confirmed or was taken further: the newest entry that moved it to "confirmed" names who and when. An open finding a person typed in (not an imported one) that has evidence is read as signed off by whoever created it.
18. Until this version the audit log did not say whether an entry was made with an API token. A sign-off read by the migration therefore says `migration`, and reports print that it was read from the audit log.

## Consequences

- Release refuses a report that has an open finding the engine was sure of and nobody confirmed. This is the behaviour the roadmap announced. A tester confirms or dismisses each, generates the report again and releases that version.
- After the upgrade: imported findings that are still open become leads and leave report bodies until signed off. A finding that is risk accepted, closed or in another state past open with no "confirmed" entry in the audit log has no sign-off and holds a report back until a person gives one (*More → Sign off*). Drafts generated before the upgrade must be generated again before release.
- Confirming with an API token stops working (403).
- Hand-written findings with no evidence text, steps or file are leads until they have one.

## Not done, and why

- **Evidence is not judged.** `described` means that there is text, not that the text reproduces the finding. Whether it does is what the person signing off answers for. The report prints the state so that a reader sees which findings rest on stored proof and which on a description.
- **The record of what held a report back lives in the report's snapshot** (a reserved key, `_gate`, beside the findings' states), because the approved migration covers findings, not reports. A column of its own would be cleaner and is a schema change to ask about.
- **Promoted library guidance is labelled in its summary only.** Its other fields (short-term fix, permanent fix, code example) can be shown without the summary, for example in a SARIF rule's help text. Marking the entry itself needs a column on the resolution library, which is a schema change to ask about.
- **An AI-proposed compliance mapping is not marked on the finding.** The audit log records it (`finding.compliance_map` with the proposal's id). Where a mapping came from is part of roadmap package P0-8.
- **Risk acceptance does not sign off.** Whoever accepts a risk decides to live with it; that is not a tester vouching for the evidence, and the two rights are separate.
- **A token can still dismiss a finding as false positive.** The roadmap makes confirming human-only, not dismissing.
