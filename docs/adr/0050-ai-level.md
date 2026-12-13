# 0050. How much of the AI layer's work a model does is one setting with four levels: No AI, Less, Half, Full

- Status: accepted; written up on 12 December 2026 from `docs/plan-2026-11-26-flexible-attacker.md` (section 4, decision 2, and item 4.6) and `api/app/ai/levels.py`; the decision itself was taken on 26 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

Before this decision there was one switch: the built-in forms for every agent, or a model for every agent (`docs/plan-2026-11-26-flexible-attacker.md`, item 4.6, *Today*). The plan gives the reason for changing it: the agents do not cost the same. "The cost of a role is its calls times the size of each." A role that plans asks a few times a pentest. A role that reads findings asks once for each finding, for each of three agents.

The owner decided on 26 November 2026 to build all four levels, with Less as the default once a model is set (section 4, decision 2).

## Decision

1. The level is one of four values (`api/app/ai/levels.py:59`):
   - **No AI**: no agent asks a model.
   - **Less**: the planning roles do.
   - **Half**: also triage for findings rated High or Critical and for leads, fix advice when a person asks for it, the review of an uploaded app and a report's summary.
   - **Full**: every agent, for every finding.
2. An installation with a model set runs at Less until somebody chooses (`api/app/ai/levels.py:69`). With no model set, every level is No AI.
3. The installation's level is the most any project may use. A project may choose a lower one, never a higher (`api/app/models.py:415`). An engagement states its own (`api/app/models.py:2030`).
4. One function answers one question, "does a model answer this one?", and says why not (`api/app/ai/levels.py:147`). Nothing else in the layer decides it. Where the answer is no, the agent's built-in form answers and the proposal says so (record 0049).
5. Inside a run, a model is asked to order the moves only at Half and Full, and for a fixed number of decisions: 4 a run at Half, 12 at Full (`api/app/ai/director.py:71`).
6. A question asked in words is answered at Half and Full only (`api/app/ai/levels.py:189`).
7. Full is a default nowhere. The plan ties that to measurement: "Full becomes a default nowhere unless the benchmark shows what it buys" (section 4, decision 2).

## Consequences

- An administrator sets what the AI layer may cost with one choice, and a project can spend less than the installation allows.
- What a level includes is code. Moving a role from one level to another is a change to one module and a release.
- The level says whether a model answers a role. Which model answers is another table (record 0051), and how much may be spent in a month is a cap beside it (records 0051 and 0025).
- The plan's figures for what each level costs were estimates from list prices, and the plan says so: "They are not measured." They are left out of this record.
- The plan's table gave the director 20 decisions at Half and every decision at Full. The code gives 4 and 12. The plan's own progress table calls the director "built, narrower than planned" (section 9).
