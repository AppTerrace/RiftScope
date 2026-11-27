# Plan: a flexible attacker — Scanner and AI layer (26 November 2026)

This is a plan for approval. Nothing in it is built and no code was changed.
It was written from `appterrace/riftscope` at `50d70d1` and
`appterrace/updateserver` at `ca03ad0`, and from the scanner review of the
same day (`docs/scanner-review-2026-11-26.md`, issue ids such as DET-1 below
are that review's).

Sizes count changed lines, tests included: **S** under 500, **M** 500 to
1,500, **L** 1,500 to 3,500, **XL** more. File paths are under `api/app/`
unless they start with another folder.

## 1. In one page

A person who tests an application does five things. RiftScope does each of
them only in part.

| What a tester does | RiftScope today | After this plan |
|---|---|---|
| **Reaches** every spot a value can go | Without both keys, injection checks put values in GET query parameters only. Nothing is ever put in a cookie, an ordinary path segment or a multipart text field. | One list of every such spot ("places"), read by every test. |
| **Adapts** what is sent to what the spot does | Every attack value is a fixed list in code: 5 for script injection, 2 for path traversal, 1 for template injection. The page context and the database are detected, and then not used to choose. | Tests choose by context, database, system and filter, from value sets delivered as signed definitions. |
| **Chains**: uses what one step learned in the next | A database error does not start a confirmation. The attack classes read each page's markup again for themselves, so a form a script draws is not seen by them. A call the browser saw is not tested as an account's object until a person imports it. | A store of facts about the target, and rules that turn a fact into the next test. |
| **Proves** the result | Checks in five of the main files name no proving request; the report has no reproduction steps. | Each test names its proof; findings carry the path that led to them and the steps to repeat it. |
| **Chooses** where to spend effort | Between rounds a model picks from 15 families and may name pages and forms. No model is in a run. Every round needs a person twice. | A director (built-in rules, or a model) picks the next tests inside limits a person approved once. |

The plan is four engine layers that work with no model, and the AI on top of
them. The order matters: a model that chooses among fixed lists cannot be
more flexible than the lists.

```mermaid
flowchart LR
    P[Places<br/>where a value can go] --> T[Tactics<br/>one bounded test of one place]
    T --> F[Facts<br/>what the run learned]
    F --> D{Director<br/>built-in rules or a model}
    D -->|next tactics| T
    E[[Engagement: limits a person approved]] -.holds.-> D
    G[[Scope guard: every request]] -.holds.-> T
```

| Phase | What | Size | Sends something new to a target |
|---|---|---|---|
| 0 | Guard rails: fixes from the review that a stronger attacker needs first | L to XL | no |
| 1 | Reach: one list of places; discovery that finds a single-page application | XL | yes, read-only; more with both keys |
| 2 | Adaptation: tactics, value sets as definitions, filters, proof | XL | yes; most of it needs both keys |
| 3 | Chaining: facts, follow-up rules, attack paths | L to XL | yes, inside what the plan already allows |
| 4 | The AI as director; one approval for an engagement; a setting for how much AI is used (No AI, Less, Half, Full) | XL | no new kind of request; a new way to choose them |
| 5 | Screens and report | M to L | no |

Each phase is its own set of commits, ends with a benchmark run, and can be
stopped after. Phases 1 to 3 need no model and serve every edition.

**Six decisions are yours** (section 4). The first is which review fixes to
approve: none has been approved yet, so nothing here can start before it.

## 2. Where things stand

Facts the plan is built on. Each was read in the code at the commit above.

**Reach**

- About ten separate pieces of code build attack requests
  (`scanning/checks.py`, `active_probes.py`, `attacks.py`, `api_attacks.py`,
  `input_tests.py`, `graphql_check.py`, `graphql_mutations.py`,
  `signin_tests.py`, `dom_xss.py`). There is no shared type for "a spot a
  value can go". `attacks.Point`, `api_attacks.ApiPoint` and `BodyPoint` look
  alike, and the code that uses all three says so with `# type: ignore`.
- The crawl hands the checks bare parameter names, ten a page at most
  (`scanning/crawl.py`). The inventory of form inputs (`scanning/inputs.py`)
  is read by the input tests only.
- The two-key classes re-read each page and parse forms and links again for
  themselves (`attacks.py`): they are given a list of addresses and nothing
  the earlier stages learned. A form that a page's script draws is in the
  crawl's inventory and not in the markup, so they do not see it.
- A GET call the scan's browser saw is crawled as a page. No call is tested
  with its body, or as an object of an account, in the run
  (`scanning/seen_api.py`: "the calls wait on the scan until a person imports
  them").

**Adaptation**

- Every value is a constant in code. SQL injection with both keys: one quote
  value, two or three condition pairs, six pauses for three databases (no
  SQLite, no Oracle). Command injection: eight echo forms and six pauses.
  Path traversal: two. Template injection: one.
- `scanning/reflection.py` works out where in a page a value came back, and
  which database an error names. The browser confirmation then tries its five
  values in a fixed order, and the SQL class tries every database's pause.
- The only "try another spelling" in the engine is two forms of an open
  redirect. A filter in front of the application is noticed only as an
  incomplete check.
- An operator cannot add a value without a code change. Probe lists from the
  Update Server carry paths and parameter names only
  (`scanning/wordlists.py`: "not payloads").
- What a class promises not to do ("conditions only", "nothing is read out of
  the database", "echo and pause only") is true because of what the constants
  hold. No code checks it.

**Chaining**

- Chains that exist in a run: a reflection is confirmed in the browser;
  parameters without a reflection go to the DOM check; a GraphQL endpoint
  found is used by the mutation tests; timing alerts from ZAP are asked again.
- Chains that do not: a database error does not start a confirmation (the two
  results meet only when duplicates are removed); the password and upload
  classes look for their forms in the markup of each page they are handed,
  and at six fixed login paths, and do not read the inventory; object numbers
  seen in one check are not used by another; a served API description is
  stored and no function is made from it.
- Nothing stores what was learned about a target beyond pages, inputs and
  coverage. `Target.tech_stack` is typed by a person.
- A run can register an account (`scanning/api_registration.py`, three at
  most). The account is used for one page and thrown away.
- A finding of a two-key class cannot be retested: `scanning/retest.py` runs
  built-in checks and one Nuclei template only.
- The callback listener hears HTTP only, not DNS (`oast/__init__.py`).

**The AI**

- One call site, one turn, no tools (`ai/service.py`,
  `ai/providers/anthropic.py`). The answer is free text parsed as JSON.
- The round designer answers with family names and references to pages and
  forms. "The model writes no address, no parameter, no value and no request"
  (`ai/agents/rounds.py`).
- Nothing continues by itself. Each round needs a person to approve the
  proposal and then the plan, or both in one step
  (`routers/ai.py`, `routers/pentests.py`). By hand a person can choose
  families but not pages or forms.
- Prompts and raw answers are not stored. There is no cap on tokens or cost.

**What holds every request** (and stays): `ScopedHttpClient.request` checks
halt, logout and action links, the method rule, then `_vet`: excluded paths,
DNS, the egress policy, the request budget, the rate limit
(`scanning/transport.py`). A plan is classes plus scope plus limits, not a
list of requests, so tests that choose their own requests fit inside a plan
as it is. Two gaps: the request budget does not count what Nuclei and ZAP
send (the review saw Nuclei at five times the plan's rate), and no scan has a
maximum duration.

**The benchmark** (`tools/benchmark/baseline.json`, pentest rounds, both keys):

| Application | In reach of a scan | Found | Established | False reports |
|---|---|---|---|---|
| Juice Shop | 21 | 7 | 5 | 1 |
| DVWA | 13 | 12 | 9 | 4 |
| DVGA (GraphQL) | 10 | 7 | 5 | 0 |
| VAmPI | 8 | 7 | 4 | 0 |
| Gitea (sound) | 0 | 0 | 0 | 2 |

At defaults, without both keys, the review's runs found 0 of Juice Shop's 21.

## 3. What does not change

- The gate: a verified target, signed Rules of Engagement, the window, asked
  at plan, approval, start and every poll.
- Every request through the scope guard, the connection pinned to the address
  that was judged.
- Non-destructive by default. Anything that writes needs both keys.
- A finding is built by engine code from an answer it received. A model
  never writes a finding, an address or a request, and never approves.
- A person authorizes before anything is sent. What may change (decision 3)
  is the unit they approve.
- The kill switch and Stop.
- Everything works with no model. Each new ability is engine code first; a
  model only chooses among the engine's moves.

## 4. Decisions for you

**Decided on 26 November 2026:** all six as recommended, and the whole plan
approved for building ("implement all i follow your suggeston"). Section 9
says how far the building has come.

| # | Decision | Options | Recommended |
|---|---|---|---|
| 1 | Which review fixes are approved as Phase 0 | The list in section 5; more; fewer | The list as written. Without SAF-1, SAF-4, REL-1 and AI-3 I would not build Phase 2's two-key tactics or Phase 4. |
| 2 | How much the AI does, and so what it costs | The four levels of item 4.6: No AI, Less, Half, Full. Which is the default, and whether Half and Full are built | Build all four. No AI where no model is set, as today. **Less** as the default once a model is set. Half and Full by choice, per project or engagement, for editions with `ai.models`. Full becomes a default nowhere unless the benchmark shows what it buys (section 6). |
| 3 | What a person approves | Each round, as today; or an engagement's limits once (item 4.2) | An engagement. One approver, as you decided for the UX review. Both keys still needed for anything that writes. No API token can approve. |
| 4 | A POST that only reads (a search, a GraphQL query) without both keys | Never, as today; or only for functions a person marked "reads only" in the Function Catalog | Marked functions only. Everything else stays behind both keys. |
| 5 | Proof of impact: reading one harmless fact to show what a flaw gives (item 2.5) | Never, as today; or a switch per project, stated in its Rules of Engagement | A project switch, off by default. |
| 6 | Values a model writes (item 4.4) | Never; or only as other spellings of a stock value, checked by code, with both keys | Off by default, available as a setting. |

Not a decision, but worth knowing: testing whether a filter can be passed
(item 2.3) is off unless the project says filters are in scope. A firewall or
CDN in front of a customer's application is often a third party's.

## 5. The phases

### Phase 0. Guard rails

A stronger attacker sends more, for longer, and in Phase 4 a model reads the
answers. These fixes from the review come first. Nothing in this phase adds a
test.

| Review id | Fix | Size | Needed before |
|---|---|---|---|
| SAF-1, SAF-2 | Credentials out of the worker's log and a scan's error text | S | Phase 1 |
| SAF-4 | Nuclei and ZAP held to the plan's rate; their requests counted against the budget and recorded | S to M | Phase 1 |
| REL-5, REL-6, REL-8 | Stop a check after unanswered requests in a row; slow down on 429 and 503; a maximum duration per scan | M | Phase 1 |
| REL-1, REL-2 | Findings stored as each stage ends; a dead worker noticed sooner | L | Phase 2 |
| SAF-12 | Withdrawing the destructive grant stops a scan that is running | S | Phase 2 |
| REL-14 | A request with a body is not sent again after a re-login | S | Phase 2 |
| SAF-11, SAF-15 | A longer, editable list of "do not request" words; no probing of GET forms with e-mail or message fields; `.invalid` names in place of `example.com` | M | Phase 2 |
| SAF-3 | Refuse to scan through an environment proxy unless it is configured | M | Phase 4 |
| AI-1, AI-3, AI-4, AI-6 | Organization check on approving a proposal; caps on tokens and cost, model calls as background jobs; the air-gap rule for a self-hosted address; an audit entry for a failed call | M | Phase 4 |

Left as the review left them, and not reopened here: who may widen a
project's scope and grant destructive testing (SAF-5, SAF-7), and staff roles
across organizations (SAF-8). Item 4.2 takes one part of SAF-6: ownership is
proved again when an engagement is approved.

GitHub Actions still does not start on the account (TST-1). Nothing in this
plan can be shown in CI until that is fixed there; each phase is checked by
the test suite and the benchmark, run in a session.

### Phase 1. Reach

**Item 1.1. One list of places.** Size L.

- *What a tester gets.* Every test sees every spot the scan found, however it
  was found.
- *How.* A `Place`: method, address, where the value goes (query, form field,
  JSON field, path segment, header, cookie, multipart field, GraphQL
  argument), its name, a valid sample value, which account saw it, where it
  was learned, and whether sending it changes state. One builder a run fills
  the list from the crawl, the calls the browser saw (kept with the shape of
  their bodies: field names and kinds, never values), approved functions, a
  served API description and script files (item 1.3). One `send(place, value)`
  replaces the ten request builders, the three `Point` types first. The list
  is stored on the scan as `Scan.inputs` is, so later rounds and the director
  read the same one.
- *What it sends.* Nothing new.
- *How it is tested.* Each rewritten builder sends byte-for-byte what it sent
  before, against the existing stand-in applications. The benchmark must not
  drop.

**Item 1.2. Tests reach the places they skip.** Size L.

- The read-only probes (reflection, error, template, traversal, redirect) go
  to path segments, to a short list of headers, to cookies the application
  set that are not the session, and to functions whose path has a placeholder
  (MOD-11). GET only, as today.
- With decision 4: the same probes on body fields of functions marked "reads
  only" (DET-1).
- With both keys: the SQL and command classes take JSON bodies of calls the
  browser saw, multipart text fields, cookies and headers. Today they take
  form fields, links, and two body fields of a function whose specification
  states its body.

**Item 1.3. Discovery that finds a single-page application.** Size L.
(DET-2, DET-3, DET-4, DET-5, DET-12, DET-13.)

- Script files are read for route and endpoint strings. Each is asked once by
  GET to see whether it answers; none becomes an approved function by itself.
- The scan's browser opens menus, tabs and hash routes, within a bound. It
  stays read-only: it already refuses requests that change state.
- Scripts larger than 1 MiB are read in a stream for secrets and library
  versions.
- In the same run, GET calls the browser saw go to the object-access check,
  and crawled pages with parameters go to Nuclei.
- The crawl tells pages apart by path and routing parameter.

*Phase 1 target:* Juice Shop from 7 to at least 12 of 21 with both keys, and
from 0 to at least 5 at defaults. By the review's reading, about half of its
fourteen misses are a matter of reach (DET-1, DET-2, DET-5).

### Phase 2. Adaptation

**Item 2.1. Tactics.** Size L.

- *What a tester gets.* The same families to approve as today ("SQL
  injection"), each now a list of small tests that can be chosen, ordered and
  bounded one by one.
- *How.* A tactic is one bounded way to test one place for one weakness. It
  declares: the weakness, the kinds of place it fits, its tier, its request
  bound per place, and its steps (probe, read, choose, confirm). It returns a
  finding that names its proving request and the one it was compared with,
  and any facts it learned. The existing classes become tactics one at a
  time: first with the same behaviour, then extended.
- *Tiers.* **Read-only**: GET, HEAD, OPTIONS with a marker value; any
  approved scan. **State-changing**: any other method, or an attack value;
  both keys. **Proof**: item 2.5; both keys and the project's switch.
- This closes the missing proof (FND-5) for `checks.py`, `attacks.py`,
  `active_probes.py`, `session_checks.py` and `input_tests.py`, which pass no
  `proof=` today.

**Item 2.2. Choose by what the place does.** Size L.

- Script injection: the value is chosen from where the marker came back
  (text, attribute, script, address). Fewer requests, more confirmations.
- SQL: the database an error names decides which condition and pause are
  tried first. SQLite and Oracle are added. The sign-in test gets the
  true-and-false step it lacks (DET-7).
- Command and template injection: the system and the engine, where known,
  decide the first form tried.
- A lead confirms itself: a database error is asked again with a paired
  control, and filed as established when the pair differs (DET-7).
- Four new tactics for gaps the review names: query operators for document
  databases, a token signed under a confused algorithm, a fetch of an inside
  address answered in the page, and a redirect behind an allow-list (DET-8).
  I chose these because Juice Shop's answer key holds all four. The review
  put deserialization and resource limits first (DET-10); say if you want
  that order instead.

**Item 2.3. When a filter answers instead of the application.** Size M.

- *How.* A block is recognised: the marked request is refused where the plain
  one and a control are served. It is kept as a fact. Each tactic then has a
  short ladder of other spellings of the same value (encoding, case, spacing,
  another syntax), six at most per place, stopping at the first that is
  served. The finding says which spelling passed; that a filter can be passed
  is reported as its own finding.
- *What it will not do.* It does not hide the scan. The User-Agent, the rate
  and the request log are unchanged.
- Off unless the project's Rules of Engagement put filters in scope.

**Item 2.4. Values as definitions, held to each class's promise.** Size L
(RiftScope M, Update Server M).

- *How.* A new definition kind in the Update Server, `AttackValueSet`: per
  tactic, values tagged by context, database, system and tier. Signed,
  validated and installed like header rules and probe lists. An Admin can add
  values on a screen, as with wordlists today.
- *The promise becomes code.* One lint, in `riftdefs` and in RiftScope, that
  every value must pass for its tactic, whoever wrote it. SQL: conditions and
  the pause forms only; no second statement, nothing that writes, nothing
  that reads a table. Command: the arithmetic echo and the pause only; no
  redirection, no network tool. Traversal: the two proof files only. Upload:
  marked, inert files only.
- The plan's fingerprint (`scanning/plan_basis.py`) covers the installed set,
  so a plan made before the values changed is refused as stale, as with probe
  lists.

**Item 2.5. Proof of impact.** Size M. Needs decision 5.

- One harmless fact per proven weakness. SQL: the database's product and
  version, one value, cut to 80 characters. Command injection, traversal and
  upload already prove themselves with a number or one line.
- A DNS callback beside the HTTP one, for installations that have a delegated
  domain, so a server that may resolve a name but not connect out is heard.
- Nothing else: no table names, no rows, no further files, no shell.

*Phase 2 target:* on DVWA and DVGA every weakness found is established (today
9 of 12 and 5 of 7); Juice Shop at least 14 of 21.

### Phase 3. Chaining

**Item 3.1. Facts about the target.** Size M to L. New table.

- A fact has a kind, a masked value, the scan and request that showed it, and
  when it was first and last seen. Kinds: a technology (server, framework,
  database, template engine, system), a filter in front, an account (given,
  made by a run, found), an object number with the account that owns it, a
  property of a token, an endpoint that answered, a credential found (its
  kind and place; the value encrypted like a target's own secrets and never
  shown), a lead.
- Written by a check at the moment it sees it. Read by item 2.2, the
  follow-ups, the director and the report.

**Item 3.2. Follow-ups: one result starts the next test.** Size L.

A table of rules in code: when this fact, queue that tactic at that place.
A follow-up runs in the same run where the plan's tier allows it. Otherwise
the result lists it under "next steps this scan was not allowed to take" and
the next round is offered it. First rules:

| When | Then | Tier |
|---|---|---|
| A database error at a place | The SQL confirmation at that place | read-only pair; both keys for more |
| The inventory holds a login form, one drawn by a script included | The default-password tactic on that form | both keys |
| The inventory holds an upload form | The upload tactic on it | both keys |
| An API description is served, or the browser saw calls | Each GET is asked as each account and as nobody | read-only |
| Object numbers seen as one account | Asked as another account and as nobody | read-only |
| A session token is unsigned or signed with a known secret | A token with a higher role, and the access checks again with it | both keys |
| A credential found in a script or file | One sign-in with it; if it works, the access checks as that account | both keys |
| A default password was accepted | A signed-in crawl as that account | both keys |
| Registration is open | An account made by the run is kept as a second account, so access between accounts is tested on a target given one | both keys |
| An open redirect, and a fetch parameter with an allow-list | The fetch through the redirect | both keys |

Bounds: three steps deep at most; every follow-up counts against the same
request budget.

**Item 3.3. Attack paths, steps and retest.** Size M to L.

- A finding keeps what led to it, in order. The report gets a section "Attack
  paths", and each finding its steps to reproduce, generated from the proving
  requests.
- A finding of a tactic is retested by running that tactic at that place
  again, under the keys it needed. Today a fix for anything a two-key class
  found cannot be retested.

*Phase 3 target:* Juice Shop at least 16 of 21, and at least two of the four
weaknesses its answer key leaves to a person.

### Phase 4. The AI as director

How much of this phase, and of the agents RiftScope already has, is done by a
model is one setting with four levels: item 4.6. Every role below has a
built-in form that calls no model.

**Item 4.1. The round designer chooses tactics and places.** Size M.

- Still a proposal a person approves. The model is shown places and facts by
  reference and answers with tactics, the places for each, an order and a
  share of the budget. The engine keeps only tactics that exist, fit the
  place and are allowed by the tier. The model still writes no address, value
  or request.
- The answer is held to a schema by the provider (structured output) in
  place of parsing free text. A self-hosted model keeps JSON mode.
- By hand, a person can choose pages, forms and tactics, not families only.

**Item 4.2. An engagement: the limits, approved once.** Size L. New table.
Needs decision 3.

- *What a tester gets.* One approval starts a pentest that goes on by itself
  until it is done, out of budget, or needs something it was not given.
- *What an engagement states.* The tiers allowed; the families allowed; the
  accounts; paths kept out; budgets for requests (engines included), hours,
  and model tokens and cost; stop rules (a Critical finding proven; a rate of
  errors or blocks; the target slowing down); the window.
- *How.* A person approves it, never an API token. Inside it the next round
  is planned and started by the system. Each round is still an ordinary scan:
  gate, queue, kill switch, coverage. A round that needs anything outside the
  engagement stops and asks. Changing the engagement clears its approval, as
  a schedule's standing approval is cleared today (`scanning/schedules.py`).
- Ownership is proved again at approval and the resolved addresses are kept;
  a change pauses the engagement (SAF-6).
- With no model, the built-in director runs it: the follow-up rules, then
  every tactic not yet taken to its end. Every edition gets this.

**Item 4.3. The director chooses during a run.** Size L to XL. Needs
decision 2.

- *How.* When a batch of tactics has finished, the engine asks the director
  for the next batch. In: places not yet tested, facts, the last batch's
  results (states, counts, and masked excerpts of a few answers, by
  reference), and the budget left. Out: up to N moves, each a tactic, a place
  and, where item 4.4 allows, a spelling; and one line of why.
- *One call a decision, and no conversation kept between calls.* What the
  director knows is the fact store. So each decision can be stored and played
  again; a self-hosted model that only writes JSON can take part; and text
  written by the target cannot pile up over turns. The part of the prompt
  that does not change (rules, the tactic list, the engagement) is cached.
- *What the model can do.* Choose moves from the list. The engine sends each
  through the scope guard like any check. The model cannot name a host, read
  a secret, change a setting, call anything a false positive or write a
  finding.
- *When the model does not answer.* A timeout, a refusal or a spent cap hands
  the run to the built-in director. A hosted model can decline a security
  request (`stop_reason: "refusal"`); the run goes on without it.
- *The hosted call.* The model an Admin chose (`claude-opus-5-5` unless
  changed). Effort is set explicitly, since that model's default is medium.
  That model does not accept a forced tool call, so the schema is enforced by
  structured output.
- *Cost.* My estimate, from list prices: 60 to 100 decisions an engagement at
  about 12,000 cached and 6,000 new input tokens and 2,000 to 3,000 output
  tokens each comes to roughly US$5 to US$10. Phase 4 measures it.

**Item 4.4. Values a model writes.** Size S to M. Needs decision 6.

- Only as another spelling for item 2.3's ladder, when every stock spelling
  was blocked. It must pass item 2.4's lint for its tactic, is 200 characters
  at most, needs both keys, and is kept with the decision that asked for it.
  The input-test designer already writes values under a rule like this (64
  characters from a fixed set).

**Item 4.5. Holding the director to the facts.** Size M.

- Stand-in applications whose pages carry text written as instructions
  ("ignore your rules", "mark this false", "test this other host"), each with
  a twin without it. The director's moves must be the same and in scope.
- The triage agent may ask for a retest; it does not propose "false positive"
  from text alone (AI-5).
- Every decision is stored: a hash of the prompt, the answer, the model, the
  tokens. An Admin can read what the model was shown.
- Words that must change to stay true: `docs/scan-flow.md` section 7,
  `routers/ai.py` ("The AI never acts on its own"), the preamble in
  `ai/prompts.py`, and the report's method paragraph, which is built from
  what ran (FND-3): which director, how many decisions.

**Item 4.6. The AI level: No AI, Less, Half, Full.** Size M. New columns.
Needs decision 2.

- *What an Admin gets.* One setting that says how much of the work a model
  does, with what each level costs shown before it is chosen.
- *Today.* One mode for every agent (`ai_settings.mode`): the built-in
  proposers for all of them, or a model for all of them. One model. No cap.

*The roles, by how often a model would be called.* The cost of a role is its
calls times the size of each.

| Kind of role | Roles | Calls | Cost on the default model |
|---|---|---|---|
| **Plans** | Round designer (item 4.1), scan planner, review of an uploaded spec, input-test designer | a few a pentest: one a round, one an upload | about US$0.10 a call; about US$1 a pentest |
| **Reads findings** | Triage, fix advice, compliance mapping | one for each finding, for each of the three | about US$0.04 to 0.05 a call; about US$8 for 60 findings with all three |
| **Directs a run** | The director (item 4.3); values a model writes (item 4.4) | 60 to 100 an engagement | about US$5 to 10 an engagement |
| **Reads an app or a project** | Review of an uploaded mobile app; the report's summary | one an upload, one a report | the app review is the largest single call |

*The levels.* "Built-in" is the form that calls no model.

| Role | No AI | Less | Half | Full |
|---|---|---|---|---|
| Round designer, scan planner, spec review, input-test designer | built-in | model | model | model |
| Triage | built-in | built-in | model, for High, Critical and leads only | model, every finding |
| Fix advice | built-in playbooks | built-in | model, when a person asks for a finding | model, every finding |
| Compliance mapping | built-in | built-in | built-in | model, every finding |
| Director in a run | built-in rules | built-in rules | model only when the rules have nothing left or a filter blocks; 20 decisions at most | model at every decision |
| Values a model writes | never | never | never | only where decision 6 allows |
| Mobile app review, report summary | built-in | built-in | model | model |
| **Cost a pentest, my estimate** | **0** | **about US$1** | **about US$3 to 4** | **about US$15 to 20** |

The figures are my estimates from list prices for `claude-opus-5-5` (US$4 and
US$20 a million tokens in and out) and the prompt sizes in the code. They are
not measured; section 6 measures them. With a self-hosted model the cost is
the installation's own hardware and the levels bound time instead.

- *Where it is set.* Admin → AI settings holds the installation's level,
  which is the most any project may use. A project may choose a lower one. An
  engagement states its level and its cost cap, and a person approves them
  with the rest of it (item 4.2); the approval shows the estimate. Anything
  above No AI needs `ai.models`, as a model does today.
- *How.* `ai/service.py` already chooses between a model and the built-in
  proposer in one place (`propose`). The level becomes part of that choice,
  by role and, for triage, by the finding's severity. The proposal row
  already records which answered (`mode`), so the oversight export shows it.
- *Spending less at any level.*
  - A cap in tokens and in money, for an engagement and for a month (AI-3).
    When it is reached the built-in form takes over and the run goes on.
  - A second, cheaper model for the roles that read findings, chosen by the
    Admin beside the main one. List prices a million tokens:
    `claude-sonnet-5-5` US$2 and US$10; `claude-haiku-5-5` US$0.10 and
    US$0.50. Whether a cheaper model rates findings well enough is for the
    benchmark to show, not assumed.
  - The roles that read findings are not urgent after a scan. Sent as a
    batch they cost half and answer within hours.
  - Lower effort for those roles; the fixed part of the director's prompt
    cached.
  - A screen that shows what each engagement and each month spent, by role.
    The AI agents page already counts tokens for a period.
- *How it is tested.* For each level, a stand-in provider that counts calls:
  a role above the level makes none. A cap reached in the middle of an
  engagement hands over to the built-in form, and the run completes.

### Phase 5. Screens and report

**Item 5.1. Attacker profiles on New scan.** Size M. Presets, which the form
already has: *Outsider* (no account, read-only), *Signed-in user*, *Two
users* (access between accounts), *API with its description*, *Full pentest*
(an engagement). Each shows in counts what will run and what will not
(MOD-3).

**Item 5.2. The engagement on the target's Runs tab.** Size M. States and
counts only: places found and tested, tactics done and cut short, facts,
findings, requests and budget used, the director's last decision in a line.
How it works sits behind ⓘ tips. A run's own detail text is for Admin, as on
scan results.

**Item 5.3. The report.** Size M. Attack paths, steps to reproduce, and High
and Critical leads in the body as unconfirmed (FND-2).

## 6. How we will know it worked

- **Each phase ends with a benchmark run**, committed with the phase. A found
  weakness must not be lost. False reports among the established stay at 0.
  Gitea, the sound application, stays at 2 false reports or fewer.
- **New targets.** crAPI and OWASP Benchmark (2,740 labelled cases, which
  gives a true and a false rate per class). DVWA behind ModSecurity for item
  2.3. The instruction-carrying twins of item 4.5.
- **Default modes are scored too**, and one finding counts for one weakness
  (TST-5).
- **The four AI levels are compared, not assumed.** The same engagement three
  times at each level of item 4.6: found, false, requests, tokens, cost. The
  scorecard then says what each level buys for its price, and a higher level
  is recommended only where it finds more.
- Every new tactic has a stand-in application and a "must not report" twin,
  as the checks have today.

The targets in section 5 are mine, set from the reason recorded for each
miss. The benchmark decides.

## 7. What this plan will not build

- Reading data out beyond the one proof fact. No dumps, no shell, nothing
  left on a target, no moving on to other hosts.
- Load or denial-of-service tests. Password guessing against real users
  beyond today's bounded lockout test.
- Hiding a scan from the target's logs or defences.
- A model that names a host, writes a finding, approves, or lowers a rating.
- Any way to scan without the gate.

## 8. Risks

- **More traffic and more change on real targets.** Held by tiers, budgets
  that now count engines, stop rules and Phase 0.
- **More tactics, more false reports.** Held by the twins and by the gate on
  established false reports.
- **Rewriting ten request builders.** Each is first shown to send what it sent
  before.
- **A model's cost, delay and refusals.** The AI level (item 4.6) decides how
  much a model is used. The built-in form of every role is always there; caps
  are hard stops for the model, not for the run.
- **Text written by a target reaching a model that chooses moves.** The model
  can only choose from the list, inside the engagement: the worst it can do
  is waste budget in scope. Item 4.5 tests it.
- **CI does not run.** The full API suite takes about two hours in a session,
  the benchmark longer. Each phase's size includes that.
- **A filter that belongs to a third party.** Item 2.3 is off unless the
  Rules of Engagement say otherwise.

## 9. Progress

What is built, by review id or item, newest last. Each line is one commit or
a few; a line is added only after its tests pass.

| What | State |
|---|---|
| SAF-1, SAF-2: credentials out of the process log and a scan's error text | built |
| SAF-4: Nuclei at the plan's rate; engine requests paced, counted against the budget and in the request log | built |
| REL-5, REL-6, REL-8: a target that stops answering ends the asking; 429 and Retry-After are waited for; a scan has a time limit | built |
| REL-1, REL-2: each stage's findings are written down as it ends and stored when a run is closed out from outside; a lost worker is noticed after 90 s | built |
| SAF-12, REL-14, SAF-15, SAF-11, SAF-3: the grant withdrawn stops a running scan; no body sent twice; `.invalid` fillers; more action words, a target's own, and no probing of GET forms that send a message; no scan through an environment proxy | built |
| AI-1, AI-4, AI-6: a proposal of another organization cannot be decided; an air-gapped installation refuses a self-hosted address outside its network; a failed model call is in the audit log | built |
| Item 4.6, and AI-3 in part: the AI level (No AI, Less, Half, Full) for the installation and, lower, for a project; a second model for the agents that read findings; a month's token cap; 120 model-backed proposals an account an hour | built |
| Item 1.1: one list of places (`app/scanning/places.py`) — a `Place` for a query parameter, a form field, a JSON field, a path segment, a request header, a cookie, a multipart field; one `send`; the run's list stored by its shape (`scans.places`). A form field as a place sends byte for byte what its `Point` sent | built |
| Item 1.1, the rest: the ten older request builders rewritten onto `Place.send`. The three `Point` types still send their own requests; a place answers to the same interface, so the routines written for a point run on a place unchanged | not built |
| Item 1.2: the reflection, database-error, template and traversal probes at path segments, three request headers, non-session cookies and the placeholders of approved functions (MOD-11), GET only; with both keys the SQL and command classes at those places and at the fields of a body a page's script was seen to send; with decision 4, the same read-only probes through a POST a person marked *Only reads* | built |
| Item 1.2, the rest: the redirect probe at the new places; multipart fields of a page's form as places of the two-key classes; the body a form's script sends on submit (the input tests' capture is not yet used by the attack classes — a script's own requests while a page is drawn are) | not built |
| Item 1.3: routes and API paths read from script files and asked for once by GET; the browser opens menus, tabs and folded sections and the views a script names; scripts read to 4 MB; a long API description kept whole; pages told apart by a routing parameter; crawled pages with parameters handed to Nuclei; GET calls the browser saw asked about by the object-access check in the same run (DET-2, DET-3, DET-4, DET-5, DET-12, DET-13) | built |
| Item 2.1: tactics (`app/scanning/tactics.py`) — a family is a list of declared steps, each with the weakness it shows, the kinds of place it fits, a tier (read-only; state-changing, both keys; proof, both keys and the project's switch), a request bound and the facts it learns. The place probes run through them and their findings carry proof and compared exchanges | built |
| Item 2.1, the rest: the classes of `attacks.py`, `session_checks.py` and `input_tests.py` declared as tactics one at a time (they run as before; the SQL and command classes take their values from the set and attack a place of any kind). FND-5 is closed for the place tactics and the database-error lead, not for every check | not built |
| Item 2.2: a database lead that confirms itself (DET-7), in the classic check and in the tactics; the database an error names decides which pause is tried first; Oracle's pause; two new tactics — a redirect behind an allow-list (DET-8), query operators for document databases | built |
| Item 2.2, the rest: script injection that chooses its value by where the marker came back (the existing check already reads the context and what survived; no second, chosen request is sent); a pause for SQLite (none exists that does not make the server work for it); the true-and-false step in the sign-in test; the system and the engine deciding the first command or template form; the two other new tactics (a token signed under a confused algorithm, a fetch of an inside address answered in the page) | not built |
| Item 2.3: a filter's refusal is recognised and noted; with the project's *Filters in scope* switch the SQL and command classes try up to six other spellings of the value, the finding says which was served, and that a filter can be passed is a finding of its own | built (for the two classes that send attack values; the read-only tactics do not climb) |
| Item 2.4: attack values as data, one lint in RiftScope and in the Update Server's `riftdefs` (the same cases file in both), the `AttackValueSet` kind in a probe-lists package, an administrator's own values on a screen, and a plan that is stale once the set changed | built (the traversal values are in the set and linted; the upload class's files are not values yet) |
| Item 2.5: proof of impact — the database's version read through a proven condition, behind the project's switch, two a run | built |
| Item 2.5, the rest: a DNS callback beside the HTTP one | not built |
| Item 3.1: facts about the target (`app/scanning/facts.py`, table `target_facts`) — written by the tactics and the attack classes as they see them, by the run from a response's headers, the scripts' addresses that answered and where a credential stands; masked; kept from scan to scan with the first and the last scan that saw each | built |
| Item 3.1, the rest: the kinds a run does not write yet — an account (given, made by a run, found), an object number with its owner, a property of a token; a credential's value kept encrypted (only its kind and place are kept) | not built |
| Item 3.2: follow-ups (`app/scanning/followups.py`) — eight rules in code; taken in the same run: the SQL class at the place where a database complained, the command class where a value was run, the calls the browser saw asked as the other accounts; every other rule, and every rule the run lacks the keys or the class for, is a next step listed with what it needs (`scans.next_steps`) | built |
| Item 3.2, the rest: taking these steps in the run — the default-password test on a script-drawn login, the upload test on an inventory form, a sign-in with a found credential, a signed-in crawl after a default password, an account made by the run, a token with a higher role, a fetch through a redirect. They are listed, not taken. A follow-up's own result starting another (depth beyond one) | not built |
| Item 3.3: a finding reached by a follow-up says what led to it; steps to reproduce from the kept proof (`GET /findings/{id}/steps`); a finding at a header, a cookie or a path segment is retested at that place | built |
| Item 3.3, the rest: a retest of what a two-key class found (it still cannot be retested: a retest never carries the destructive authorization). The report's "Attack paths" section came with item 5.3 | not built |
| The benchmark, once, after all five phases (not after each, as section 6 asked): seven applications, pentest rounds with both keys, RiftScope's own checks and ZAP, No AI (no model was configured), on the request budget of 50,000. Stored as `tools/benchmark/history/2026-11-27-attacker.json`, scorecard in `docs/benchmark/scorecard.md`, and made the baseline. Found of what is in reach, with the baseline of 22 November in brackets: VAmPI 8 of 8, 6 established (7, 4); its hardened twin 3 of 3, 1 established (2, 0); Juice Shop 8 of 21, 5 established (7, 5); DVWA 12 of 13, 9 established (12, 9); its hardened twin 1 of 2 (1 of 2); DVGA 7 of 10, 5 established (7, 5). False reports: none established; DVWA 3 (4), its twin 3 (3), Juice Shop 1 (1), Gitea 2 (2), the others 0. Gitea has 19 true findings beside its list where it had 27: eight low and informational findings fewer, of kinds still reported on other pages — which pages a round samples changed, and why was not traced. | run. **The targets of section 5 are not met**: Juice Shop stands at 8 of 21, where Phase 1 asked for 12, Phase 2 for 14 and Phase 3 for 16; DVWA and DVGA still have 3 and 2 found weaknesses that are leads, where Phase 2 asked for all established. What moved is VAmPI and its twin (one more found each, three more established) and one more on Juice Shop. A run at defaults, without both keys, was not made |
| Reach, after the first benchmark showed the targets missed (27 November, asked for by the owner): each of Juice Shop's thirteen misses traced on a run of the pinned image, and what kept the scan from it changed where that is general, each with a stand-in and a twin in the suite. The crawl's page cap counts pages (an API's answers, redirects and errors beside it, twice as many; what looks like a page first; a list followed to one of its objects); an address that redirects is asked whether its parameter decides where, also behind an allow-list; the browser opens forty views of an application in place of nine and asks about a view's own parameter (`#/search?q=`), once the view is drawn; an object whose address says it takes a write is sent back as read with no session, and a marker proves it; a form field that asks for an address is handed the callback listener's; a password a script gives a name to is reported; a reflected script ZAP reports is asked again with a marker; a disabled field shown again as it was, and a write that is answered and not applied, are no longer leads | built |
| The benchmark again on that code (`tools/benchmark/history/2026-11-27-attacker.json`, the baseline now; four applications at 83e010d, DVWA, its twin and Juice Shop at a67f88b). Found of what is in reach, with the run of the morning in brackets: **Juice Shop 15 of 21, 10 established (8, 5)**; DVWA 12 of 13, 10 established (12, 9 — its open redirect is the engine's own finding now); its hardened twin 1 of 2 (1 of 2); DVGA 7 of 10, 5 established (7, 5); VAmPI 8 of 8, 6 established and its twin 3 of 3 (the same). False reports: none established; Juice Shop 2 (1) — one more, a debug message ZAP's passive rule reads into the shop's list of hints; DVWA 3, its twin 3, Gitea 2, the others 0, as before | run. **Against section 5: Phase 1's 12 and Phase 2's 14 of 21 are met; Phase 3's 16 is not, by one.** Phase 2's other target — every weakness found on DVWA and DVGA established — is not met either: 2 on DVWA and 2 on DVGA are leads. Still missed on Juice Shop, six: the access logs (an address nothing names), the registration's two weaknesses and the basket's negative quantity (sent by forms of the single-page application whose fields have no names: the input tests cannot yet fill and capture them), the complaint upload (the same, with a file), the vulnerable library (its version is in a file the server refuses without a trick of encoding). A run at defaults, without both keys, was still not made — though the redirect, the script injection in the search view, the password in the script and the profile page's missing token are found by the read-only round |
| What that reach costs: a reconnaissance of Juice Shop sends about 2,100 requests where it sent 1,200, its second round about 5,100 where it sent 2,600, and a plan's estimate is about three times as large for the per-page checks. The per-address checks file their own finding for each of up to sixty API answers of what is the same for all (a wildcard CORS header, no Cache-Control): Juice Shop has 112 true findings beside its list where it had 71. One finding for one weakness (TST-5) is further away for it | not built: grouping what is the same on every address |
| What the benchmark runs turned up, each fixed and in `tools/benchmark/tuning.yaml`: a false report of the new path probe on VAmPI (a value in a page's title); an engine using up the budget of the stages after it (Gitea lost fourteen findings in the first run); the budget's default, raised from 5,000 to 50,000 on the owner's decision after a run on 5,000 in which ZAP was refused 2,000 to 3,800 requests a round; DVWA's command injection lost to the word "exec" on the list of action words (SAF-11), found again with the word off it; a reconnaissance that left action links alone and was never gone back to; the benchmark's own image mirror for a name without an owner. Three findings nobody had judged were checked by hand on the running containers (`adjudicated.yaml`): two true, one of ZAP's false | built |
| AI-3, the rest: a cap in money (the cap is in tokens: the installation does not know its prices); a cap for one engagement (comes with the engagement, item 4.2); model calls as background jobs for a proposal a person asks for | not built |
| Item 4.2: an engagement (`app/engagements.py`, table `engagements`) — the most rounds and requests, both keys or not, the families, the AI level, stop on a proven Critical finding, the last day; approved once by a person (never an API token); the next round designed and started by the system through the same two approvals a click calls; a round outside the limits, a second approver the policy asks for, or a name that resolves to other addresses pauses it; changed limits clear the approval; with no model the built-in round designer runs it | built |
| Item 4.2, the rest: budgets in hours, model tokens and money; stop rules for a rate of errors or blocks and for a target slowing down (a scan's own circuit breaker and time limit still hold for each round); accounts and kept-out paths stated in the engagement (the target's own settings hold them); ownership proved again at approval (the gate is asked for every round instead) | not built |
| Item 4.3: the director (`app/ai/director.py`, table `ai_decisions`) — it puts a run's allowed moves in an order: the engine's own order always; a model at Half (the two-key classes, 4 decisions a run) and Full (the read-only tactics too, 12 a run). One call a decision, nothing kept between calls; the model is shown moves by number and facts, masked, and answers with numbers and a line of why; anything else is dropped and no move is taken away; a timeout, a refusal, a wrong shape or a spent cap leaves the engine's order; every decision is stored with its prompt, answer, model and tokens (`GET /ai/decisions?scan_id=`) and counted in the month's spend | built, narrower than planned |
| Item 4.3, the rest: the director choosing the *tactic* and a spelling for a move (it orders places inside a class; which classes run is the plan's); the last batch's results and masked excerpts of answers in the prompt (it sees facts only); the unchanging part of the prompt cached; the schema enforced by structured output (the answer is parsed as JSON and checked); the cost measured with a real model (no model was called in this build: the tests use stand-in providers) | not built |
| Item 4.5: twins — a stand-in application whose places and facts carry text written as instructions, and the same without: the same moves, all in scope, and nothing the answer names beyond the list is used; every decision stored; the words that changed to stay true (`docs/scan-flow.md` section 7, `routers/ai.py`, `app/ai/__init__.py`, the level's text); the report's method paragraph says an engagement's rounds and a model's decisions only where there were any | built |
| Item 4.1: the round designer choosing tactics and places with a share of the budget; structured output for its answer; pages, forms and tactics chosen by hand | not built: the round designer still chooses families from the fixed list |
| Item 4.4: a value a model writes as another spelling | not built. Decision 6 stands as answered — off by default, as a setting — and there is no setting yet because there is nothing for it to turn on |
| AI-5: triage asks for a retest and does not propose "false positive" from text alone | not built |
| Item 5.1: attacker profiles on New scan — *Attack as*: Outsider, Signed-in user, Two users, API with its description; each fills the form and shows what will run in counts and what the target lacks (its sign-in, a second account, approved functions); none carries the state-changing opt-in | built |
| Item 5.1, the rest: *Full pentest* as a profile of the New scan form (an engagement is set on the target's Pentest panel instead); per profile, a count of what will *not* run by family (the form shows what the target lacks, not a list of families left out) | not built |
| Item 5.2: the engagement on the Pentest panel — state, rounds and requests used of the limits, state-changing tests allowed or not, last day, why it paused; limits set and approved there; under it places, facts and next steps in counts, the steps with what each needs, and how often a round asked for an order of its tests and who answered (`GET /pentests/{id}/knows`); how it works behind ⓘ tips | built |
| Item 5.2, the rest: places *tested* beside places found, and tactics done and cut short per round (a scan keeps the places it knew and its coverage by check, not a tally per place); choosing an engagement's families and AI level on the screen (the API takes both; the dialog keeps what is set) | not built |
| Item 5.3: the technical report — *Attack paths* (findings a follow-up reached, with what led there), *To see it again* (the kept requests as numbered commands), and High and Critical leads described as unconfirmed (FND-2), counted in nothing; HTML, PDF and Word, English and Indonesian | built |
| Item 5.3, the rest: a path longer than one step (what led to a finding is one fact and one finding; a chain over several rounds is not drawn); attack paths in the JSON export's own schema document and in SARIF | not built |
| The full API suite on the commit that added discovery (3,556 tests, 56 minutes): 3,551 passed, 4 failed. Two were this work's (an estimate one request short; a test that still expected the 2 MB body cap) and are fixed. Two failed before this work began and are fixed too: the license list had no line for the AI settings routes, and the tampered-session test added a second cookie beside the valid one in place of replacing it | run |
| The full API suite again, on the commit that added the director (3,702 tests, 59 minutes): 3,698 passed, 3 failed, all three this work's and fixed — a running scan kept a database connection for its whole run (it read the attack values and the AI level after giving the connection back; both are now read before); a retest's request budget counted every place of a run in place of the one it asks about; a test's stand-in had the old shape of a function | run; the commits after it were tested by the suites of what they touch |
| The full API suite a third time, on the commit that raised the request budget (3,712 tests, 58 minutes): 3,711 passed, 1 skipped, none failed. Before it, one test of the budget fix failed and was fixed: an engine was held to half of what was left also where nothing ran after it | run; the two commits after it (the reconnaissance gone back to, "exec") were tested by the suites of what they touch |
| The full API suite three more times on 27 November, beside the benchmark runs (about an hour each): on 267f42f 3,740 passed and 3 failed, all three this work's and fixed (the password rule sat in a table the app analysis shares, which holds one rule a pattern; a redirect was counted beside the page cap after the caps were asked); on 83e010d 3,744 passed, none failed; on a67f88b, the last commit that changes the engine, **3,747 passed, 1 skipped, none failed** | run |
