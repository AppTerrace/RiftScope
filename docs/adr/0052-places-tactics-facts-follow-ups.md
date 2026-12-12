# 0052. The engine is built in layers that need no model: places, tactics, facts and follow-up rules, with attack values as data held to a lint

- Status: accepted; written up on 12 December 2026 from `docs/plan-2026-11-26-flexible-attacker.md` (sections 1, 5 and 9) and `api/app/scanning/places.py`, `tactics.py`, `facts.py`, `followups.py` and `attack_values.py`; the decision itself was taken on 26 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

The plan of 26 November 2026 set out what a person who tests does (reaches, adapts, chains, proves, chooses) and found that RiftScope did each only in part: values went into query parameters only, every attack value was a constant in code, and one check knew nothing of what another had seen (section 1).

It proposed four engine layers and the AI on top, and gave the reason for the order: "a model that chooses among fixed lists cannot be more flexible than the lists." And: "Phases 1 to 3 need no model and serve every edition." The owner approved the whole plan on 26 November 2026 (section 4).

## Decision

1. **Places.** Every spot of a target a value can be put in is one kind of thing, however it was found: a query parameter, a form field, a JSON field, a path segment, a request header, a cookie, a multipart field (`api/app/scanning/places.py:149`). A place has one way to send (`api/app/scanning/places.py:274`), through the scan's client (record 0034).
2. **Tactics.** A family of tests is a list of declared steps. Each step says the weakness it shows, the kinds of place it fits, its request bound, and its tier: read-only, state-changing (both keys) or proof (both keys and the project's switch) (`api/app/scanning/tactics.py:121`; record 0035).
3. **Facts.** What a run learns about the target is written down when it is seen and kept with the target from scan to scan: a technology, a database, a filter, where a value is reflected (`api/app/scanning/facts.py:70`, `api/app/models.py:3065`). A credential is kept as its kind and place, never its value.
4. **Follow-ups.** A table of rules turns a fact into the next test (`api/app/scanning/followups.py:59`). "A rule is code, in this file — not something a target's content, a definition package or a model can add" (`api/app/scanning/followups.py:1`). A follow-up runs in the same run only where the run holds the keys and the plan was approved with that family. Otherwise it is listed as a next step. "A follow-up never widens a plan."
5. **Attack values are data, and the promise is code.** The strings the SQL and command classes send are values that can come from this code, a signed definition package, an administrator or a model. Each passes one lint for its tactic before it is used, "whoever wrote it" (`api/app/scanning/attack_values.py:1`, `api/app/scanning/attack_values.py:153`). The lint is a whitelist: a value must hold exactly one known core and nothing else that does anything.
6. **Filters.** Trying other spellings of a value that a filter refused is off unless the project's rules of engagement put filters in scope (`api/app/models.py:391`). The plan's reason: "A firewall or CDN in front of a customer's application is often a third party's" (section 4).

## Consequences

- A test written once reaches every kind of place. A new kind of place is added in one module.
- The layers work with no model, so every edition and every air-gapped installation has them. A model, where there is one, chooses among what they offer (records 0049 and 0054).
- What a destructive class may send is checked by code and no longer only described in a comment. A value from outside cannot widen it.
- A run can say what became of every place it knew: asked to the end, cut short, or never reached and why (`api/app/scanning/ledger.py:1`).
- The plan is not built in full, and its own progress table says where (section 9): the older request builders were not rewritten onto the place's one way of sending; the classes of the older attack modules are not all declared as tactics; several follow-ups are listed and not taken in the run.
- Two "not built" lines of that table are out of date at HEAD: a retest of what a two-key class found now exists as a plan a person approves (`api/app/scanning/retest_plans.py:1`), and a DNS callback listener exists (`api/app/oast/dns.py:1`).
