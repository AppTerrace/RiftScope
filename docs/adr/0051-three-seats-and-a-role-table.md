# 0051. Which model answers a role is said by a table: three seats (planning, run, reading), each role with a default seat, and spending counted in money

- Status: accepted; written up on 12 December 2026 from `docs/plan-2026-11-27-model-roles-and-design-reading.md` (section 4, decisions 1 and 6; Part A) and `api/app/ai/routing.py`; the decision itself was taken on 27 November 2026
- Date: 2026-12-12
- Matrix rows: F7

## Context

One model answered every role, with a second for the three agents that read findings (`api/app/ai/routing.py:1`). The roles are not one kind of work: a few calls that each steer a whole round, many small calls inside a scan, and bulk reading whose answers can be checked against the text.

The owner decided on 27 November 2026 between one model, a free choice for every role, and three seats with a role table. The plan gives the reason for the third: "Twelve separate model fields would be a screen nobody keeps right" (section 4, decision 1).

## Decision

1. There are three seats: planning, run and reading (`api/app/ai/routing.py:51`). An administrator puts a model in each. An empty seat is answered by the planning seat's model, so an installation with one model works as before.
2. Every role has a default seat and a default effort, in one table in code (`api/app/ai/routing.py:96`). An administrator may move a role to another seat; the move is stored and audited. "The table is data a person can read: no model picks a model" (`api/app/ai/routing.py:25`).
3. Every caller that asks a model asks through one function, which finds the role's seat (`api/app/ai/routing.py:357`). Each stored answer names its model and its seat.
4. Where a model declines a request, the next seat up is asked once, where it holds another model. After that the caller's built-in form answers. "A run never waits on a model" (`api/app/ai/routing.py:28`).
5. What the layer spent is counted in money, from a price for each model that an administrator can change (`api/app/ai/pricing.py:1`), and the month's cap is in money (`api/app/config.py:445`). The plan gives the reason: "Without this a cap means nothing once models differ in price by forty times" (section 4, decision 6). The cap in tokens stays beside it (`api/app/config.py:455`).
6. The seats say which model answers. Whether a model answers at all is the level's to say (record 0050).

## Consequences

- An installation can put a strong model where few calls steer much, and a cheap one where there are many calls, without a setting for each agent.
- A new role needs a row in the table.
- A model with no price costs nothing in the count until somebody gives it one; the screen says "no price" so that a zero is not read as free (`api/app/ai/pricing.py:1`).
- Parts of the plan are no longer followed as written, each replaced by a later record:
  - The plan named particular hosted models as the default for each seat and as presets (decisions 2 and 3). Record 0025 decided that the hosted mode names no provider and that models, presets and prices are a data file.
  - The plan gave only the reading seat an address of its own (item A.1). Record 0025 gave each seat one.
  - Point 4 has a limit the plan did not have. Record 0015 decided that a request a model inside the installation declined is not put to a model outside it, unless the project has allowed that kind of data to leave.
  - The month's cap was the installation's alone. Record 0025 added a cap for one project.
- The plan's Part E, measuring whether a cheaper seat finds as much, has not been run with a real model. The plan's progress table says no hosted model was called by anything built under it (section 11).
