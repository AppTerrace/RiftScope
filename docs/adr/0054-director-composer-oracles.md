# 0054. Inside a run a model may put the allowed moves in an order, and, where a project and a person allow it, write a request; the engine sends it and code decides what the answer showed

- Status: accepted; written up on 12 December 2026 from `docs/plan-2026-11-26-flexible-attacker.md` (item 4.3), `docs/plan-2026-11-27-model-attacker.md` (sections 3, 4 and 10; Part C) and `api/app/ai/director.py`, `api/app/ai/composer.py`, `api/app/scanning/composed.py` and `api/app/scanning/oracles.py`; the director was decided on 26 November 2026, a request a model writes on 27 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

Until 26 November 2026 no model had any part in a run. The plan of that day added a director that chooses during a run (item 4.3). The plan of 27 November 2026 asked whether a model may write requests at all: "Never, as today; or where an engagement opts in" (section 4, decision 1). The owner decided: opt-in, off by default, approved by a person.

That changed the README's second invariant, and the plan said so (section 3). It now reads: "the AI never sends traffic itself. [...] a model may *write* a request; the engine decides whether it is sent, sends it, and decides what the answer showed. A model never names a host, never approves, and nothing it says is a finding" (`README.md:30`).

## Decision

### The director

1. Where a run has more places than a class is sent to, it asks for an order. The engine's own order is what every run has. A model is asked only at the Half and Full levels (`api/app/ai/director.py:156`; record 0050).
2. The model is shown the candidate moves by number, the run's facts and what is left of the budget. It is shown no value, no body, no header and no answer of the target. It answers with numbers and one line of why. Anything else in the answer is dropped. The moves it did not name follow in the engine's order, so a model "can put a move first and cannot take one away, add one, or change what a move sends" (`api/app/ai/director.py:1`).
3. "One call a decision, and no conversation kept" (`api/app/ai/director.py:34`). The plan gives the reasons: each decision can be stored and played again, a model that only writes JSON can take part, "and text written by the target cannot pile up over turns" (`docs/plan-2026-11-26-flexible-attacker.md`, item 4.3). Every decision is stored (`api/app/models.py:1897`).

### A request a model writes

4. It needs the project's switch, which is off by default (`api/app/models.py:400`), the Full level, and a round that asks for it, approved by a person (`api/app/ai/composer.py:488`).
5. The model writes text: a place from the list by number, or a method, a path, a kind and a name; a value; and one oracle. The engine reads it, screens it and sends it through the scan's client (`api/app/scanning/composed.py:1`; record 0034). The model has no other door.
6. What is refused before sending, with the reason kept: any host a model named; DELETE, always (`api/app/scanning/composed.py:18`); a header outside a short list; the same request more than three times. A value of the model's, or any method but GET, needs both keys (record 0035).
7. A model never sees a password, a token or a cookie. It names an account by number and the engine attaches the session.
8. The model is shown masked excerpts of the answers to its own requests, 4 kB at most (section 4, decision 4: "Without them it cannot adapt"). That is target content at the model's provider, which is why the project's switch exists.
9. An **oracle** is a fact about an answer that code decides (`api/app/scanning/oracles.py:188`). The model names one with each request. Where it holds, the oracle's code builds the finding. Where it does not, nothing is filed. "A status code alone is no oracle" (`api/app/scanning/oracles.py:1`). Every token an oracle looks for is the engine's own, "so text of the target cannot stage a proof".
10. What a model suspects and no oracle can show is listed as a note for a person and counted in nothing (section 4, decision 5).
11. A run's model-written requests, addresses and tokens are bounded in the plan a person approves (`api/app/ai/composer.py:70`). Every step is stored (`api/app/models.py:1943`).

## Consequences

- A model can change where a run looks first and, where allowed, what it tries. It cannot change where requests may go, cannot approve, and cannot make a finding by saying so.
- With no model, or one that does not answer, a run is the engine's own (record 0049).
- The code differs from the plans in three ways. The first two are stated in the plans' progress tables:
  - The director is narrower: it orders places inside a class and does not choose the tactic or a spelling (plan of 26 November, section 9).
  - The guards are stronger for SQL and command pauses: those values are held to the attack values' own lint (record 0052), "so those values are a whitelist after all" (plan of 27 November, section 10).
  - The plan of 27 November said `differs_from_control` holds "six times over"; the module says three (`api/app/scanning/oracles.py:1`).
- No run with a real model has been made. The plan's progress table says: "Until `compare.py` has been run with one, the composer is an untested claim about what a model adds, and a tested mechanism for holding one" (section 10).
- What may be sent to a model, and what stays inside the installation, was decided later in record 0015.
