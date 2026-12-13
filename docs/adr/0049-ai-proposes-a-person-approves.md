# 0049. The AI layer proposes and a person approves; a model sends nothing, and every agent has a built-in form that calls no model

- Status: accepted; written up on 12 December 2026 from `api/app/ai/__init__.py`, `api/app/ai/service.py`, `api/app/ai/prompts.py`, `README.md` (invariant 2) and `docs/plan-2026-11-26-flexible-attacker.md` (section 3); the decision itself was taken before 21 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

RiftScope acts on systems that belong to other people. A language model can be wrong, can be talked into things by text a target wrote, and may not be there at all: an air-gapped installation, an edition without models, a provider that does not answer.

The rule is the second of the README's four invariants: "AI proposes, human approves, engine acts" (`README.md:30`). It came with the AI layer. The plan of 26 November 2026 lists it under what does not change and adds the second half: "Everything works with no model. Each new ability is engine code first; a model only chooses among the engine's moves" (`docs/plan-2026-11-26-flexible-attacker.md`, section 3). No document gives a reason beyond the rule itself.

## Decision

1. An agent gathers its input, asks a model or its own built-in form for a structured suggestion, and stores it as a proposal waiting for a person (`api/app/ai/service.py:541`, `api/app/models.py:2430`). "No agent acts on its own and none sends scan traffic" (`api/app/ai/__init__.py:1`).
2. Approving is a signed-in person's act, never an API token's (`api/app/routers/ai.py:437`; record 0036). An approved proposal is applied by the agent's own code through the same checked changes a person's click would make (`api/app/ai/service.py:1166`).
3. Every agent has a form that calls no model (`api/app/ai/agents/base.py:81`). It answers where no model is set, where the license does not include models (`api/app/ai/service.py:575`), where the AI level leaves the role out (record 0050), and where the month's cap is spent. The proposal says which answered.
4. Inside a run nothing waits on a model. Where the model that orders a run's moves does not answer, the engine's own order stands (`api/app/ai/director.py:303`). Where the model that reads a design document does not answer, the built-in reader reads it (`api/app/design/reader.py:399`).
5. Text that came from a target is data, never instruction. It is masked before any model sees it (`api/app/ai/redaction.py:1`) and placed inside fences marked with a delimiter made for that one call (`api/app/ai/prompts.py:1`).
6. A finding is built by engine code from an answer the engine received. A model does not write one (`docs/plan-2026-11-26-flexible-attacker.md`, section 3).

## Consequences

- Every edition and every air-gapped installation has the whole workflow. A model changes how good a suggestion is, not whether there is one.
- A person is in every loop the AI layer is in, which costs that person's time. Record 0053 later changed the unit a person approves from a round to an engagement, and kept the person.
- A failed call to a model is handled in two ways. In a run the built-in form takes over. When a person asks for one proposal and the model fails, the failure is written to the audit log and raised, and no proposal is made (`api/app/ai/service.py:617`).
- One feature has no built-in form: a question asked in words. Where no model answers it, nothing does (`api/app/ai/levels.py:189`).
- One sentence of the plan of 26 November 2026 no longer holds as written: "A model never writes a finding, an address or a request". Since 27 November 2026 a model may write a request under the conditions of record 0054. It still sends nothing and still writes no finding and no host.
- The later records build on this: what may be sent to a model (record 0015), what must stand behind a finding before a report is released (record 0013), and the interface to models (record 0025).
