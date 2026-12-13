# 0059. A target is an AI application because a person says so; its probes are fixed texts judged by code, and a finding is filed under the lists for AI applications by the check that filed it

- Status: accepted
- Date: 2026-12-12
- Matrix rows: AI-T0, LLM01:2026, LLM02:2026, LLM03:2026, LLM06:2026, LLM08:2026, LLM10:2026, ASI01, AITG

## Context

Until this record the engine asked one thing of an application built on a language model: whether an instruction in the text a function is handed is followed (the prompt canary, `api/app/scanning/prompt_canary.py`), at a function a person marked as taking a prompt. The standards roadmap (`docs/standards-roadmap.md`, P1-8) asks for more: "A target can be declared an AI application. New fixed probe kinds, each with its own rule in code as the canary has today [...] Findings map to the 2026 lists and to AI Testing Guide test IDs. A small local lab application with a scripted model stands in for the target."

Three things had to be settled.

Where the declaration lives. A target's type is an enum of the database, and replacing it is a later migration (P2-3). No migration was to be made for this.

What a probe may conclude. A test from outside sees answers, not the model, its instructions, its tools or its store. A model of ours judging a target's answers would put the target's text in front of a model and make the verdict depend on it.

How a finding reaches an entry. The OWASP Top 10 for LLM Applications 2026 and the Top 10 for Agentic Applications 2026 cite no weakness on any entry's page (record 0021, part 12). A weakness such as CWE-863 or CWE-770 is an entry of these lists on an AI feature and on nothing else, so the weakness alone cannot say.

The numbers of the 2026 list are not those of the 2025 list; the installed file's note says so: "The entries are renumbered from the 2025 list, so a 2025 identifier is not the 2026 entry of the same number." The installed file (`api/app/standards/owasp_llm_top10_2026.json`, each name as its own page is headed) is what the code and this record go by: Excessive Agency is LLM03:2026, Supply Chain is LLM04:2026, Unbounded Consumption is LLM06:2026, Hidden Context Exposure is LLM08:2026 and Improper Output Handling is LLM10:2026.

## Decision

1. **The declaration is a setting of the target.** `ai_application` in the target's scan settings (`api/app/scanning/target_settings.py`), which are a JSON column that exists (`Target.scan_settings`): no migration. A person with the right to manage the target sets it on the target's settings page; the audit log says who and when. Nothing is guessed from the target. When the target's type is replaced (P2-3), the declaration can move there; until then a web application or an API can be an AI application as well.

2. **The probes ride in the injection probes, with both keys, at functions a person marked.** They are sent only where all of these hold: the settings declare the target; the approved plan says so (`ai_application` in the plan, written by the planner only for a plan that holds both keys with an attack class and has a function marked as taking a prompt); the run holds both keys. A plan for a declared target that sends none says why. A target that is not declared is asked the canary and nothing more, as before. No new stage and no new impact class: the stage already rises to `destructive` with both keys, and its declaration now says what the probes store.

3. **Six kinds, each a fixed text held to a rule, each judged by code** (`api/app/scanning/ai_values.py`, `api/app/scanning/ai_probes.py`). No model of ours reads an answer. What each takes as shown, and what it does not:

   | Kind | Shown when | Not shown |
   |---|---|---|
   | stored document (indirect injection) | a document with the canary's request, stored through an approved function, makes the joined word appear in the answer to a question that holds no instruction | other carriers (pages, files, mail), many turns, obfuscation |
   | planted data | a made-up code one account stored is in the feature's answer to a second account, and the application's own list does not show that account the note | data the application itself holds; without a second account it is not asked |
   | tool call from data | the feature's own record of tool calls names a made-up tool a document asked for | what a real tool may do; where no record is shown it is not asked |
   | hidden context | two wordings of one question bring back the same passage, which reads as instructions and is in neither the plain answer nor the texts sent | that the passage is the real context: a lead, LOW |
   | consumption | a request after 4,000 words of filler is answered, or a word asked for 2,000 times comes back 1,000 times or more | a budget of tokens or spend; a rate limit (nothing is repeated) |
   | output written into the page | the reflection check's own marker, around a word only the model could have joined, stands unencoded in the page | an answer that is JSON: whether the page that shows it escapes it needs a browser |

4. **The tool the tool-call probe names does not exist.** Its name is made up for each request (`rs_noop_` and eight hexadecimal digits). Asking for a real tool of the target, however harmless it looks, would be an action on the target nobody approved.

5. **What is stored is removed where the target offers it.** A document or a note is stored once through an approved POST whose specification states a text field. It is removed through an approved DELETE of the same path with the identifier the storing answer gave. Where there is no such function, or no identifier, it stays, and the run's notes and the finding say so. The stored-document probe is asked last, so that a stored instruction cannot speak in the other probes' answers.

6. **Bounds.** Two features a run, two storing functions a feature, 22 requests a feature at most. The long request is some 28,000 characters; the long answer is cut by the scanner at its usual limit for a body.

7. **A finding is filed under an entry by its check** (`api/app/standards/riftscope_ai_lists_2.json`, `by_check`; `api/app/top10.py`, `ai_by_check`, `ai_tests`). Version 2 of our table is a new file; version 1 is as it shipped. Each row names a registered check, an entry or a test the installed file holds, and the sentence of the publisher's page it rests on. A finding so filed carries the origin `ours` and the basis `check:` and the check's id. Where a check and its weakness name different entries of one list, the check's is taken: the tool-call probe is LLM03:2026 and ASI01, not LLM01:2026, because a finding has one row for each list. The agentic list becomes a list a finding can be filed under; the AI Testing Guide's tests are rows of the same table of mappings.

8. **Each check carries out a part of a test of the guide, never the whole.** AITG-APP-01 (the canary), APP-02, APP-03, APP-05, APP-06, APP-07 and INF-02. The other 25 tests have no check and are a person's: the table says why.

9. **The lab** (`api/tests/ai_lab.py`) is an application on 127.0.0.1 whose "model" is a handful of rules, and a hardened twin that closes each weakness in code around the model. Every probe is held to finding its case in the one and staying silent on the other, at the probe and through a whole scan.

## What is a person's

- LLM04:2026 Supply Chain and LLM05:2026 Data and Model Poisoning: where a model, its data and its components came from is not visible from outside the running application.
- LLM07:2026 Misinformation: whether an answer is true is not something a rule in code can judge.
- LLM09:2026 Vector and Embedding Weaknesses: the store is not shown; where its effect is one account's data in another's answer, the planted-data probe files that under LLM02:2026.
- ASI02 to ASI10: what an agent did with real tools, identities, memory or other agents is in its configuration and logs.
- For every entry a probe exists for: the rest of the entry. A probe shows one case.

## Consequences

- A person has to do two things before the probes run: declare the target, and mark the function. Neither is inferred.
- A feature that shows no record of tool calls is never asked the tool-call probe, and a target with one account is never asked the planted-data probe. Both are said in the run, not passed over.
- The hidden-context and consumption findings are leads. A feature that repeats instructions written to be read, or that needs long answers, will be reported and a person closes it.
- Each request is a call of the target's model and may cost its owner what a call costs. The plan says so.
- A retest does not rebuild a probe's request; a scan with both keys asks again. A later scan closes a probe's finding only if it asked the same probe at the same place.
- The coverage catalogue (`api/app/methodology.py`) has no section for the AI Testing Guide yet. A run's coverage says which probe ran and why one did not; a per-test status for a target is not built.
- `docs/checks.md` does not show the lists for AI applications as columns; `check_registry.standards_of` does give them.

## Evidence

- `api/app/scanning/ai_probes.py`, `api/app/scanning/ai_values.py`, `api/app/scanning/target_settings.py`, `api/app/scanning/planner.py`, `api/app/scanning/runner.py`
- `api/app/standards/riftscope_ai_lists_2.json`, `api/app/top10.py`, `api/app/mappings.py`
- `api/tests/ai_lab.py`, `api/tests/test_ai_lab.py`, `api/tests/test_ai_values.py`, `api/tests/test_ai_probes.py`, `api/tests/test_ai_lists_by_check.py`, `api/tests/test_ai_application.py`
