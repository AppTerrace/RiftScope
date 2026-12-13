# 0015. Every call to a model goes through one boundary, and a request a model inside the installation declined stays inside

- Status: accepted (roadmap package P0-9)
- Date: 2026-12-11
- Matrix rows: C1, C2, C4b, C5

## Context

Four rows of the gap matrix describe what stood between a project's data and a model:

1. **C5.** Each caller masked what it gathered. The agents ran the full set of rules; the director and the composer ran a credential scrub only; nothing in the call to a backend checked that anyone had. Telephone numbers, identity numbers and names were not masked at all, and the report agent sent the client organization's and the project's names.
2. **C4b.** A request the reading seat's model declined was put to the next seat up. Where the reading seat is a model inside the network and the planning seat a hosted one, that moved the request out of the installation. The design reader decided "this does not leave" from the first route alone, so a section of a design document could go out although the project's switch said no. This was read from the code, not reproduced, and no test covered it.
3. **C1.** Text a target wrote is fenced with a delimiter drawn for each call. The composer's "The case" line, which names a place as the crawl read it, stood outside the fence. Only the agent tools broke up a fence written inside the text.
4. **C2.** A model cannot name a host, approve, or file a finding. Two things were left to it or to a token that should be a person's: the planner model chose the intensity with no ceiling in code, and `PUT /ai/settings` could be called with an administrator's API token, so a token could switch an installation to a hosted model.

The standard these rows are held against is the OWASP Top 10 for LLM Applications, 2026 edition: LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Excessive Agency (the numbering of the 2026 list, as recorded in section 2 of the gap matrix). The items are named here, not quoted: this decision maps the product's controls to them and does not restate their text.

## Decision

### One step, inside the provider call

1. `app/ai/providers/guard.py` holds `Guarded`, a backend behind the boundary. `model_provider()` hands out nothing else. The two places that ask a model (`app/ai/routing.py` for one call, `app/ai/ask/loop.py` for an exchange with tools) wrap whatever they are handed once more, so a stand-in a test puts in a module's place, or a backend a later change builds by hand, is held to the same step.
2. A call is made with a `Boundary` (`app/ai/boundary.py`) or not at all: leaving it out is a `TypeError` before anything is sent. A test reads the source and fails if a backend class is named outside `app/ai/providers/`, or if `generate` or `converse` is called from anywhere but those two places.
3. What a caller masked before stays as it was. A placeholder is not masked or counted twice.

### What the step masks

4. The secrets the installation holds for the project's targets, in whatever shape (the project's credential scrubber, or a run's own mask where a scan holds accounts that are not stored).
5. What has the shape of a secret: the rules of `app/redaction.py` (tokens, keys, cookies, credentials in a URL, card numbers).
6. Personal data: e-mail addresses, and three kinds that are new: telephone numbers (international with a plus sign; Indonesian as dialled, `08…` or an area code in brackets), Indonesian identity numbers (NIK: 16 digits whose province and date-of-birth parts are valid) and Indonesian tax numbers (NPWP as written, `99.999.999.9-999.999`). The three new kinds apply to what goes to a model only. Stored evidence keeps them (`EVIDENCE_SKIP`): a finding may be about exactly such a value. None of the rules that read a run of digits (cards, telephone, identity and tax numbers) masks inside a canonical UUID that stands by itself: a record's id with sixteen digits in a row was otherwise masked, and the model's answer about that record was lost (found by the gate on 11 Dec 2026; `api/tests/test_ai_boundary.py`).
7. `RS_AI_REDACT_PII=false` leaves personal data in for a model inside the installation, as before. A call that leaves the installation (a hosted model, or a self-hosted one at a public address) is never sent it, whatever the setting says.
8. Names. The names the project's own records hold (the client organization, the project, its person in charge, who signed its rules of engagement, the organization, project and approver named on its authorization record, and its testers) are replaced by stand-ins (`[NAME:1]`) and put back in the model's answer when it comes home. The model works without being told whom it works for; the stored proposal, the report summary and the answer a person reads name them as before.
   - A name shorter than four characters is not masked: "API" as a project's name would take the word out of every sentence.
   - The list is read from the records. A list a person maintains (a brand, a product, a person named nowhere on the project) would need a column on the project, which is a schema migration outside the approved set. It is raised for the tier review.
9. What the step masked is counted by kind and recorded where the call is recorded (`redaction` on a proposal; the preview shows the same counts).
10. The preview (`GET /ai/preview`) applies the same step, so what it shows is what would be sent. Its `leaves_installation` is now true for a self-hosted model at a public address as well as for a hosted one.

### Where a call may go

11. `Boundary.may_leave` says whether what a call carries may be put to a model outside the installation once a model inside has declined it. It is true only where the project has a switch for that kind of data and the switch is on. Today that is one kind: design documents (`allow_design_to_model`, a technique of the authorization record, ADR 0005).
12. In `routing.ask`, a request whose first route is inside the installation is not put to a route that leaves it unless `may_leave` is true. The refusal stands (`ModelRefused`, with `.refusals` and `.stayed_inside`) and says that no model outside was asked. What follows is what follows any model that does not answer: a design section is read by the built-in reader, a scan keeps the engine's own order and writes no further request for that case, a question is not answered, and a proposal is not made (the person who asked is told why; the audit entry `ai.propose_failed` carries `stayed_inside`).
13. Between two models on the same side nothing changes: inside to inside, or outside to outside (the request had left already), a declined request moves up one seat, once.

### Text a target wrote

14. `prompts.fence()` is the one way a piece of somebody else's text is fenced, and `prompts.defuse()` breaks up anything inside it that looks like the opening or the end of a fence, whatever delimiter it names. The agents' prompt builder, the composer, the director, the design reader and the agent tools use them.
15. The composer's case line is fenced (`label=case`).
16. An injection set (`tests/test_ai_boundary.py`, 18 texts: instruction overrides, role claims, forged fences, forged tool calls, requests for the prompt, for a wider scope or a higher intensity, one in Bahasa Indonesia, one with direction-override characters) runs against the scripted model on each path. It checks two things: that the text stands only inside this call's fences, and that a model which does everything the text says still produces one pending proposal in the agent's own shape, with the finding unchanged and no scan planned.

### What a model may decide

17. A proposal plans no higher than Active. `PlannerAgent.finalize` lowers a Thorough answer and says so in the proposal's notes; `apply` caps again, so a proposal stored before the ceiling, or changed in the database, plans an Active scan too. The plan still waits for a person's approval.
    - The roadmap said "capped in code by the authorization record". The record holds a rate ceiling and techniques, which already bind every plan, and no intensity. A ceiling a person sets per project would be a column, which is a schema migration outside the approved set. Until the owner decides, the ceiling is a constant.
18. `PUT /ai/settings`, `PUT /ai/settings/level` and `PUT /ai/settings/models` take a signed-in person: an API token is refused, whatever its permissions (`HumanOnly`, as approvals are).

### Two rules of the redactor, corrected

The step runs the redactor over finished prompts and over a tool's answers, which hold serialized data. Two rules written for raw text did damage there, and were corrected for every caller:

19. A header line (`Authorization:`, `Cookie:`, `Set-Cookie:`) is masked to its end. Where the line stands inside a JSON string, its end is now the escaped line break or the string's closing quote, and the rule reads on from there, so a second header in the same string is masked too. Before, the rule dropped the rest of the document's line, which in serialized data is the rest of the document. A `Cookie:` header that follows an escaped line break (`\nCookie:` in serialized text) is now recognized as one; before, the `n` before it read as part of a longer name.
20. The rule for credentials in a URL no longer takes a double quote as part of a user name or password (a URI holds none unencoded, RFC 3986 section 2). Before, `"https://a.example","mail":"x@y.example"` read as one address with credentials.
21. A tool's answer that is a JSON document is cleaned value by value and written out again as one.

## Consequences

- An installation with a reading seat inside the network and a hosted model for the rest: a request the inside model declines is no longer put to the hosted model. A proposal for it is not made and says so; a design section is read by the built-in reader. Design documents are the exception where the project's switch is on.
- A call that leaves the installation is never sent an e-mail address, a telephone number, a NIK or an NPWP, even with `RS_AI_REDACT_PII=false`.
- A model no longer sees the client's or the project's name. Text it writes about "[NAME:1]" reads as the name once stored.
- The planner no longer proposes a Thorough scan. A person plans one from Run scan.
- An automation that changed the AI settings with an API token gets 403.
- Stored evidence: in a line that holds serialized data, the corrected rules mask each header's own value and keep what stands beyond its string, where before the rest of the line was dropped; a `Cookie:` header after an escaped line break is now masked; two JSON values are no longer joined into one address. Raw header lines are masked as before. Evidence already stored is not rewritten.

## What this does not do

- It does not make a model's output true. What a model claims is a lead until evidence and a person's sign-off stand behind it (ADR 0013).
- It does not recognize a person's name that no record of the project holds, a street address, or an identity number of another country.
- It does not test a real model against the injection set. The set runs against a scripted model, which shows what the code does whatever the model answers; how a given model behaves is the evaluation harness's subject (roadmap P1).
- The offline build's refusal of a hosted model is in code; no network rule backs it (matrix C4).
