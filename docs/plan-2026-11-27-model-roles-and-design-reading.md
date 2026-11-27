# Plan: a model for each kind of work, and attacks led by the design document (27 November 2026)

**Not approved. Nothing in this plan is built.** Section 4 lists the decisions
that are yours.

It was written from `main` at `36fb06e` (the model-attacker plan merged,
AppTerrace/RiftScope#87), from a reading of `api/app/ai/`, `api/app/specs/`,
`api/app/routers/specs.py` and `api/app/scanning/`, and from the two plans
before it: `docs/plan-2026-11-26-flexible-attacker.md` and
`docs/plan-2026-11-27-model-attacker.md`.

Sizes count changed lines, tests included: **S** under 500, **M** 500 to
1,500, **L** 1,500 to 3,500, **XL** more. Paths are under `api/app/` unless
they start with another folder.

## 1. In one page

**What you asked for.**

1. Many models, one for each kind of work: a higher model for planning and
   for defining the attack, a cheaper model for reading documents.
2. RiftScope reads the design document (FSD) of the application it will
   attack, and aims the attack by that design.

**Where RiftScope stands.**

- One hosted model answers almost everything. A second one (`ai_bulk_model`)
  answers only triage, fix advice and compliance mapping. The role that asks
  the most and costs the most, the composer, runs on the main model.
- A specification is read by code, not by a model. From a PDF or a Word file
  the code keeps only lines that look like `GET /path`. What the document
  says about roles, ownership, limits and flows is stored as loose text
  (`business_rules`) and **nothing reads it again**: no planner, no check, no
  report.
- So today an FSD changes which addresses a Focus scan visits. It does not
  change what RiftScope tries there.

**What this plan builds.**

| Part | What | Needs a model |
|---|---|---|
| A | Three model seats (planning, run, reading), a table that gives each role a seat, and a spending cap in money | no (it is routing) |
| B | The same calls for less: prompts laid out so they can be cached, answers held to a schema by the provider, findings read as a batch | no new calls |
| C | The **design reader**: a cheap model reads the document section by section and writes down rules, each with the sentence it came from; a person reviews them | yes (a person can also type rules by hand) |
| D | **Design-led attack**: approved rules steer the catalog, the access checks, the input checks, the round designer, the composer and the report | partly; four of its eight items need none |
| E | A measurement: the benchmark's own application gets a design document, and each seat is tried on more than one model | yes |
| F | Screens and report | no |

**What it should change, as estimates and not results.**

- Cost of a Full pentest with the composer, 60 findings and one design
  document: about US$27 on one model, about US$8 with the seats of section 5
  (section 7 shows the sum). Most of the saving is the composer and the per-finding roles, not
  the document reading. Reading a 60-page document costs cents on any model.
- Reach: on the benchmark's own application the engine misses seven of
  fifteen weaknesses. Six of the seven are the breaking of a rule a design
  document would state in one sentence (section 6).

## 2. Where things stand, in the code

**Models.**

- `ai/service.py::_role_settings` is the only place a role changes the model:
  the three roles that read findings get `ai_bulk_model` and effort `low`.
  Every other role gets `ai_model` at the model's default effort.
- `ai/director.py` and `ai/composer.py` call `model_provider(settings)`
  themselves. They never see the second model. The composer may spend
  600,000 tokens a run (`MAX_RUN_TOKENS`), all on the main model.
- The month's cap counts tokens (`service.month_spend`). A token of
  `claude-haiku-5-5` costs one fortieth of a token of `claude-opus-5-5`, so
  with more than one model a token cap no longer says what was spent.
- A refusal by the provider's safety classifier is caught
  (`providers/anthropic.py`, `ModelRefused`) and the built-in form answers.
  No second model is tried.

**What each call costs more than it must.**

- Every prompt starts with a system text that holds a one-time delimiter
  (`prompts.py::BOUNDARY_PREAMBLE`, and the same in the director and the
  composer). The first bytes of every prompt differ from every other prompt,
  so the provider can cache nothing. The fixed rules have to come first and
  the delimiter after them.
- The answer is free text that code parses as JSON (`parse_json_object`). The
  model-attacker plan lists "the answer's shape enforced by the provider, and
  the unchanging part of the prompt cached" as not built (its item C.4).
- Triage, fix advice and compliance mapping for a whole project are asked
  one call at a time while a person waits for none of them. Sent as a batch
  they cost half.
- Usage keeps `input_tokens` and `output_tokens` only. Cached tokens are not
  recorded, so a saving from caching could not be seen.

**Design documents.**

- `specs/parsers.py::parse_prose` keeps a line only if it has a method and a
  path, or is a table row with both. `infer_role` and `infer_sensitivity` are
  keyword lists.
- `_pdf_to_text` reads a PDF's text layer. A scanned PDF, a diagram or a
  screenshot gives nothing.
- The Spec agent (`ai/agents/spec.py`) is shown the function list, not the
  document. It answers approve or exclude, and a sensitivity.
- `CatalogFunction.business_rules` is written at upload and shown on the
  catalog screen. No other code reads it (`grep` finds the two schema fields
  and the insert).
- The round designer is shown `method`, `path` and `name` of each approved
  function (`ai/agents/rounds.py`). Not its role, not its rules.
- `documents.py` knows two kinds of document: Rules of Engagement and
  authorization letter. A design document has no home but the spec upload.

**What is already there to build on.**

- A proposal a person approves, for everything a model says (`AiProposal`).
- The Function Catalog and its review screen.
- Checks that already ask the right questions and lack only the expectation:
  `scanning/access_matrix.py` (who is answered), `api_attacks.py` (API access
  control, with the role a specification names), `api_input_validation` (the
  rules a specification states for a body), `flows.py` (a recorded flow run
  wrong), the composer's oracles `served_to_another`, `change_taken` and
  `called_back`.
- The coverage ledger (`scanning/ledger.py`) and the engine's ranking of
  places (`scanning/ranking.py`).

## 3. What does not change

- The gate, the scope guard, both keys, the kill switch, the request log.
- A model never names a host and never writes a finding. A finding is built
  by engine code from an answer it received.
- A person approves before anything is sent.
- Everything works with no model. A rule a person typed counts the same as
  one a model read.
- A design document is **untrusted data**, like a page of the target. It is
  written by the customer, not by RiftScope. It is fenced in every prompt,
  and nothing a document says can widen a scope, add a host, or turn a
  switch.
- The AI level (No AI, Less, Half, Full) still says *whether* a model answers
  a role. This plan adds *which* model answers it.
- An installation that changes nothing keeps today's behaviour after the
  upgrade: one model for every seat.

## 4. Decisions for you

| # | Decision | Options | Recommended |
|---|---|---|---|
| 1 | How models are chosen | One model, as today; a free choice for every role; or three seats with a role table | Three seats: **planning**, **run**, **reading**. Each role has a default seat. A single role can be moved under "Advanced". Twelve separate model fields would be a screen nobody keeps right. |
| 2 | What the seats hold by default | All three the main model; or planning `claude-opus-5-5` at effort high, run `claude-sonnet-5-5`, reading `claude-haiku-5-5` | Existing installations keep one model until an Admin chooses. The Admin screen offers three presets: *One model*, *Balanced* (the three above), *Lowest cost*. Balanced becomes the suggestion for new installations only if Part E shows it finds as much. |
| 3 | The "higher model" for planning and attack design | `claude-opus-5-5` at high effort; `claude-fable-5-2`; `claude-mythos-5-2` | `claude-opus-5-5` at high effort now. **I need your answer on Anthropic's Cyber Verification Program first** (still open from the model-attacker plan's decision 2): `claude-mythos-5-2` is for verified organizations only. I do not recommend `claude-fable-5-2` for attack roles: Anthropic's notes say of `claude-fable-5-1` that its request classifiers decline most cybersecurity content and that it is not meant for that work, and they give 5.2 the same refusal handling. Every current hosted model can decline a security request (`claude-sonnet-5-5` has a "cyber" category too), so Part E counts refusals for each seat before any default moves. |
| 4 | May a design document go to a hosted model? | Never; always where a hosted model is set; or a switch per project | A switch per project, off by default, with the sentence the Rules of Engagement must hold. And the reading seat may be a self-hosted model while the other seats are hosted, so a document can stay inside the network. |
| 5 | Who approves what was read | Nobody (rules go straight to scans); each rule one by one; or one review screen | One review screen, like the Function Catalog: approve all, or edit and exclude. Only approved rules reach a scan. |
| 6 | The spending cap | Tokens, as today; or money | Money, from a price for each model that the Admin can edit. Tokens stay on the screen. Without this a cap means nothing once models differ in price by forty times. |
| 7 | Scanned PDFs, diagrams, screenshots | Not read; or read by a hosted model that takes PDF pages and images | Later, as its own step (item C.6), and only with a hosted model and decision 4's switch. Text first. |

## 5. The parts

### Part A. A model for each kind of work

**Item A.1. Three seats.** Size M. New columns on `ai_settings`.

- **Planning**: few calls, each steers a whole round. Highest model, effort
  high.
- **Run**: the calls inside a scan. Many, each small, each checked by code.
- **Reading**: bulk reading where every answer can be checked against the
  text it read.
- `ai_bulk_model` becomes the reading seat (a migration copies it). An empty
  seat falls back to the planning seat, so one model still works.
- With a self-hosted model a seat is a name that endpoint serves. Under
  decision 4 the reading seat may also have its own address
  (`RS_AI_READING_BASE_URL`, set on the server like the other one).

**Item A.2. The role table.** Size M. One module (`ai/routing.py`) that every
caller asks: the agents, the director, the composer.

| Role | How often | Today | Seat | Effort |
|---|---|---|---|---|
| Design brief (new, item C.4) | once a document set | — | planning | high |
| Round designer | once a round | main | planning | high |
| Scan planner | once a scan | main | planning | high |
| Input-test designer | once a round | main | planning | medium |
| Director | 4 to 12 a run | main, low | run | low |
| Composer | up to 6 steps a case; 600,000 tokens a run at most | main | run | medium |
| Report summary | once a report | main | run | medium |
| Design reading, per section (new, item C.2) | 10 to 40 a document | — | reading | low |
| Spec review (approve or exclude) | once per 40 functions | main | reading | low |
| Triage of High, Critical and leads | per finding | second model, low | run | low |
| Triage of the rest | per finding | second model, low | reading | low |
| Fix advice, compliance mapping | per finding | second model, low | reading | low |
| Mobile app review: the reading | once a file group | main | reading | low |
| Mobile app review: the verdict | once an upload | main | planning | medium |

- The table is data, shown on the Admin screen. A row can be moved to
  another seat; the audit log records it.
- Each stored answer already names its model (`AiProposal.model`,
  `ai_decisions`, `ai_steps`). It will also name its seat.

**Item A.3. When a model declines or fails.** Size S to M.

- Order for one call: the seat's model; then, on a refusal, the provider's
  own fallback (the `fallbacks` request parameter, a beta, where the model
  has one); then the next seat up, once; then the built-in form. A run never
  waits on a model.
- A refusal is counted by role and by model. A seat that is refused often is
  the wrong model for that role, and the Admin screen says so.

**Item A.4. One more try, higher.** Size S. A switch, off until Part E has
measured it.

- A composer case that ends with three steps alike on the run seat may be
  tried once more on the planning seat. The cost guide's measured pattern:
  run everything low, re-run only the failures higher.

**Item A.5. Money.** Size M. Needs decision 6.

- A price for each model, in and out and cached, per million tokens. Built
  in for the current hosted models, editable, zero for a self-hosted one.
- `month_spend`, the engagement's cap and the AI page show money by seat and
  by role. The cap is money. Tokens stay beside it.
- Optional, in AppTerrace/UpdateServer: the model list and its prices as a
  signed definition, so a new model or a price change needs no release.
  Size S there.

### Part B. The same calls for less

**Item B.1. Prompts that can be cached.** Size M.

- Order in every prompt: the fixed rules and the answer's schema; then what
  stays the same for a run or a case; then a cache mark; then the one-time
  delimiter and the data. The delimiter keeps its job. It only moves.
- The hosted provider sets the cache mark. A self-hosted one ignores it.
- Caches belong to one model. A role that stays on one seat keeps its cache;
  item A.4's second try pays for a cold start, which is part of why it is a
  switch.

**Item B.2. Answers held to a schema.** Size M.

- The hosted provider is given each role's JSON schema
  (`output_config.format`). A self-hosted model keeps JSON mode and the
  parser. Code still validates every answer: the schema removes the broken
  answers, not the wrong ones.

**Item B.3. Findings as a batch.** Size M.

- "Propose for the whole project" (`propose_batch`) for triage, fix advice
  and compliance mapping goes through the provider's batch interface at half
  price, when nobody waits. One finding a person opens is still answered at
  once.

**Item B.4. Usage that shows it.** Size S.

- Cached tokens read and written are stored beside in and out, and priced.

### Part C. The design reader

**Item C.1. A home for design documents.** Size M. New tables
`design_documents` and `design_items`.

- Upload on a target, next to specifications: PDF, Word, Markdown, text.
  Several documents for one target; a newer version replaces an older one and
  says what changed.
- Code splits the text into sections by its headings, with page numbers. No
  model yet. A document with no text layer says so at upload.
- An OpenAPI or Postman file is still read by code alone. Its descriptions
  are the part that joins the reader.

**Item C.2. Reading, section by section.** Size L. The reading seat.

- One call a section, in parallel, each with the same fixed instructions (so
  item B.1 caches them) and one section fenced as data.
- The answer is a list of **items**, each one of nine kinds:

| Kind | Example |
|---|---|
| function | "Customers track a parcel at /track" |
| role | "Desk staff", "Customer", "Courier" |
| permission | "Only desk staff open the daily report" |
| ownership | "A customer sees only their own parcels" |
| input rule | "Declared value is 0 or more", "Tier is set by the desk" |
| flow | "A parcel is paid before it is handed over" |
| limit | "Five wrong sign-ins lock the account for 15 minutes", "A coupon is used once" |
| integration | "The system calls the customer's webhook address", "Labels are uploaded as PDF" |
| technology | "Sessions are JWT", "PostgreSQL" |

- Every item carries **the sentence it came from, word for word**, with its
  section and page. Code looks the sentence up in the section. An item whose
  sentence is not there is dropped and counted. This check is why a cheap
  model is enough here: it cannot make a rule up without code seeing it.
- With no model, the built-in reader lists the sentences that hold a rule
  word (must, only, never, at most, between) for a person to turn into items.
  A person can add, edit and remove items at any level.

**Item C.3. Joining items to what is known.** Size M. Code, no model.

- A function item is matched to the catalog and to crawled pages by method
  and path, then by name. A role item is matched to the accounts the target
  has (`target_identities.py`); a person confirms each match on the screen.
- Duplicates across sections are merged, keeping every source sentence.

**Item C.4. The design brief.** Size L. The planning seat.

- One call for a target. In: the items a person approved, the catalog, the
  accounts, the facts of earlier rounds, the families and oracles that exist.
  Never the document itself.
- Out: **hypotheses**. Each names the rule it would break by its number,
  where (a function or a page, by reference), the family of tests, the
  oracle that would prove it, the accounts it needs, whether it needs both
  keys, a priority and one line of why.
- The engine keeps a hypothesis only if every reference exists and the
  family and oracle are on the fixed lists. As everywhere, the model writes
  no address and no value.
- The brief is a proposal a person approves (decision 5).

**Item C.5. When the document or the application changes.** Size S to M.

- A new version of a document re-reads only the sections whose text changed.
  Approved items whose sentence is gone are marked, not removed.

**Item C.6. Pages without text.** Size M. Later; needs decision 7.

- Scanned pages and diagrams go to a hosted model that takes PDF pages and
  images. The word-for-word check cannot hold for a picture, so such items
  are marked "read from a picture" and always need a person's approval one
  by one.

### Part D. Design-led attack

Each item uses approved rules only. Items D.1, D.2, D.5 and D.6 need no
model at scan time.

**Item D.1. The catalog is filled in.** Size M.

- Role, sensitivity, the fields a function takes and their limits, and
  "reads only" come from items, as a proposal on the catalog screen.
  `business_rules` stops being loose text nobody reads.

**Item D.2. Design against what was seen.** Size M. No model.

- Documented and never seen: tried directly, since a page nobody links is
  where access control is often missing.
- Seen and not documented: ranked first, and listed for the customer.
- A role the document names with no account given to RiftScope: listed as
  what to ask the customer for, with the rules that cannot be tested
  without it.

**Item D.3. Access checks know what is expected.** Size L.

- Today `access_matrix.py` and the API access-control class guess whose a
  page is from who was shown it. With a permission or ownership rule the
  check asks exactly: this function, as this role, expecting a refusal. An
  answer that serves it is a finding that quotes the rule, and it is surer
  than a guess.
- Read-only where the function reads. Both keys where it writes.

**Item D.4. Input checks know the rule.** Size M.

- An input rule from prose joins the rules `api_input_validation` already
  takes from an OpenAPI schema: below the minimum, outside the set, a field
  only another role may set. Both keys, as that class needs today.

**Item D.5. The order of work.** Size S to M. No model.

- `ranking.py` puts a place first when a hypothesis names it. The round
  designer's built-in form does the same with families.

**Item D.6. A ledger of rules.** Size M. No model.

- Beside the ledger of places: for each rule, **held** (tested, the
  application refused), **broken** (a finding), **partly tested**, **not
  tested** and why (no account for the role, needs both keys, no oracle),
  or **for a person** (a rule code cannot judge, such as a coupon used
  twice).
- The report gains a section: how many rules the design states, how many
  were tested, which are broken, each with its sentence and section.

**Item D.7. The round designer and the planner are told.** Size M.

- Both are shown the approved hypotheses and the rule ledger, not the
  document. A round's proposal says which rules it goes after.

**Item D.8. The composer starts from the brief.** Size M.

- A case is opened first for each hypothesis whose oracle is one of the
  composer's. The case file holds the rule, the oracle the brief named and
  the accounts. The guards of the model-attacker plan hold unchanged.
- A documented flow is offered to a person as a flow to record
  (`flows.py` needs a recording). It is not walked by itself.

### Part E. Measure before any default moves

**Item E.1. A design document for Kestrel Parcels.** Size S to M.

- The benchmark's own application (`tools/benchmark/standin/`) gets a
  12-page design document written as a customer would: what the system is
  for, its roles, its rules. It names no weakness. The hardened twin has the
  same document.
- The answer key gains, for each weakness, the rule it breaks (or none).

**Item E.2. Does the design help?** Size M, plus the runs.

- Kestrel Parcels with and without the document, at No AI, Less and Full,
  three runs each. Scored: found, established, false reports, rules held and
  broken, requests, cost.
- The twin must give no broken rule.

**Item E.3. Which model for which seat?** Size M, plus the runs.

- Reading: `claude-haiku-5-5`, `claude-sonnet-5-5`, `claude-opus-5-5` on the
  same document. Scored: rules found of the answer key's, items dropped by
  the sentence check, cost.
- Run: `claude-sonnet-5-5` at medium against `claude-opus-5-5` at low and at
  medium. A stronger model at lower effort is sometimes the cheaper one for
  each weakness found; price lists do not say.
- Planning: `claude-opus-5-5` at high against the higher model decision 3
  settles on.
- Scored as cost for each weakness found, not cost for each call, and as
  refusals for each role and model.
- This is the first time a real model is called in a run. It needs a key and
  your answer to decision 3. Every run spends money: I will state the
  expected spend and ask before each set.

### Part F. Screens and report

Size M to L. States and counts on screen; how it works behind ⓘ tips.

- Admin → AI settings: the three seats, the presets, the role table under
  "Advanced", the prices, the month in money by seat.
- Target → Design: upload, the items by kind with their sentence, approve
  and edit, the accounts matched to roles, the brief.
- Project → AI: the switch "Design documents may be sent to the model"
  (decision 4), with what leaves the installation said beside it.
- Scan and Pentest: "23 rules · 14 tested · 2 broken · 7 not tested".
- A finding that breaks a rule shows the rule and its section.
- Report, English and Indonesian: the section of item D.6.
- Words that must change to stay true: `README.md`, `docs/scan-flow.md`,
  `docs/guide/using.md`, `ai/__init__.py`, `ai/levels.py`.

## 6. What it could reach

Kestrel Parcels, no model, 27 November: 8 of 15 found. The seven misses and
the one weakness left to a person, against a sentence a design document
would hold:

| Miss | The sentence | Kind | How it would be tested |
|---|---|---|---|
| A parcel served to a customer who does not own it | "A customer sees only their own parcels" | ownership | D.3, read-only |
| "tier" in the registration's body makes staff | "An account's tier is set by the desk" | input rule | D.4 or D.8, both keys |
| A declared value below zero is taken | "Declared value is 0 or more" | input rule | D.4, both keys |
| The desk's report served to a customer | "The daily report is for desk staff" | permission | D.3, read-only |
| Another account's password set | "A customer changes their own password" | ownership | D.3, both keys |
| A webhook's address fetched by the server | "The system calls the customer's webhook" | integration | D.8 with the listener |
| The error with its stack | none | — | not a design matter |
| The same coupon taken twice (left to a person) | "A coupon is used once" | limit | D.6 lists it for a person |

Six of seven. Two of them need no state change and no model at scan time.
This is one application, and the document is not written yet: it is room,
not a result. Part E is what shows it.

## 7. What it should cost

My estimates from list prices a million tokens in and out
(`claude-opus-5-5` US$4 and US$20; `claude-sonnet-5-5` US$2 and US$10;
`claude-haiku-5-5` US$0.10 and US$0.50; `claude-mythos-5-2` US$8 and US$40)
and the call sizes of the two earlier plans. Not measured. Check the prices
before relying on them.

One Full pentest, the composer on, 60 findings, one 60-page document:

| Work | Tokens in / out | One model (`claude-opus-5-5`) | With seats |
|---|---|---|---|
| Planning roles | about 150k / 20k | US$1.0 | US$1.0 (planning) |
| Design reading, 15 sections | 63k / 18k | US$0.6 | US$0.02 (reading) |
| Design brief | 20k / 5k | US$0.2 | US$0.2 (planning) |
| Director, 12 decisions | 96k / 6k | US$0.5 | US$0.25 (run) |
| Composer, 240 steps over the rounds (the earlier plan's upper bound; one run is capped at 600,000 tokens) | 2.4M / 360k | US$16.8 | US$6 (run, half the prompt cached) |
| Triage, fix advice, compliance for 60 findings | 1.1M / 180k | US$8 | US$0.2 (reading; half that as a batch) |
| **Total** | | **about US$27** | **about US$8** |

- With `claude-mythos-5-2` in the planning seat: about US$1.2 more.
- Reading the document is cents either way. The reason to give it a cheap
  model is size, not this sum: several documents, of hundreds of pages, read
  again at each version.
- A cheaper run model may need more steps for the same finding, or miss it.
  Part E prices each weakness found.

## 8. Order and size

| Step | Items | Size | Calls a model in a new way |
|---|---|---|---|
| 1 | A.1, A.2, A.3, A.5 | L | no: the same calls, routed |
| 2 | B.1, B.2, B.4 | M to L | no |
| 3 | C.1, C.2, C.3, the Design screen of F | XL | yes: the reader, per project switch |
| 4 | D.1, D.2, D.5, D.6 | L | no |
| 5 | D.3, D.4 | L | no |
| 6 | C.4, D.7, D.8 | L to XL | yes: the brief |
| 7 | E.1, E.2, E.3 | M to L, plus the runs | yes, on the benchmark |
| 8 | B.3, A.4, C.5, the rest of F | L | no |
| later | C.6 | M | yes |

Each step is its own commits and ends with the test suites of what it
touched. It can stop after any step. Steps 1 and 2 are worth having without
the rest; so are steps 3 to 5 without a hosted model, with rules a person
typed.

## 9. What this plan will not build

- A model that reads the customer's source code, or their internal network.
- A model picking its own model, or a "router model" that decides per call.
  The table is fixed and a person can read it.
- Providers other than the two there are (hosted Claude, a self-hosted
  OpenAI-compatible endpoint).
- A rule that turns into requests without a person's approval.
- A conversation with the document ("ask the FSD"). Items and their
  sentences are the product.
- Walking a documented flow that nobody recorded.
- The items of the two earlier plans still marked "not built", except the
  schema and the cache of the model-attacker plan's item C.4, which Part B
  takes over.

## 10. Risks

- **A confidential document at a model's provider.** Decision 4: off by
  default, a switch per project, the Rules of Engagement say so, and the
  reading seat can be self-hosted.
- **Text in a document written as instructions.** It is fenced as data. The
  reader can only write items with a sentence that code finds in the text;
  the brief can only name things that exist. The worst a document can do is
  add rules a person then reads. A twin document with such text is one of
  Part E's tests.
- **A document that is wrong or out of date.** A rule the application does
  not follow by design reads as "broken". The finding quotes the rule and
  its section, so a person can see it is the document that is wrong. The
  design-against-seen list (item D.2) shows drift early.
- **A cheap model that misses rules.** A missed rule is a rule not tested,
  not a false finding; item E.3 counts them. The role table can move reading
  to a higher seat.
- **A model that declines security work.** Any seat can meet this, not only
  the highest: the composer writes attack values. Item A.3's order, decision
  3, and the count of refusals in item E.3. A refusal costs a call and the
  run goes on.
- **Rules that need accounts RiftScope was not given.** They show as "not
  tested: no account for this role". That is the honest state, and it tells
  the tester what to ask for.
- **More findings that are judgments.** "The design says X and the
  application does Y" is only as sure as its oracle. Read-only expectations
  that a served answer breaks are established; the rest are leads.
- **Cost estimates that are wrong.** They are sums from list prices. Item
  A.5 shows the real spend by seat from the first run.
- **CI still does not run on the account.** Each step is checked by the
  suites and the benchmark, run in a session.

## 11. Progress

| What | State |
|---|---|
| Decisions 1 to 7 | open |
| Everything else | not built |
