# Plan: a model that writes requests, inside the guard (27 November 2026)

This is a plan for approval. Nothing in it is built and no code was changed.

It was written from the flexible-attacker branch `claude/kind-rubin-3r9q93`
at `7006fc2` (not merged into `main`), its plan
`docs/plan-2026-11-26-flexible-attacker.md`, the benchmark stored on it on
27 November, and a reading of
[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) at
`c5ff117`.

Sizes count changed lines, tests included: **S** under 500, **M** 500 to
1,500, **L** 1,500 to 3,500, **XL** more. Paths are under `api/app/` unless
they start with another folder.

## 1. In one page

**Where RiftScope stands.** The engine layers of the flexible-attacker plan
are built: places, tactics, facts, follow-ups, a director, an engagement.
The benchmark of 27 November, with both keys and no model:

| Application | In reach | Found | Established | The earlier plan asked for |
|---|---|---|---|---|
| Juice Shop | 21 | 8 | 5 | 16 |
| DVWA | 13 | 12 | 9 | all found established |
| DVGA | 10 | 7 | 5 | all found established |
| VAmPI | 8 | 8 | 6 | — |

The targets were not met, and why each of Juice Shop's 13 misses is missed
has not been traced. No model has ever been called in a run. Where one is
configured, it may only put the engine's moves in an order, by number.

**What you asked for.** A model that decides the method, the path, the
parameter and the value, with RiftScope's engine sending each request
through the scope guard, the budget, the rate limit and the request log.

**What this plan builds.**

| Part | What | Needs a model |
|---|---|---|
| A | Find out why the benchmark misses what it misses, and merge the branch | no |
| B | Three things taken from Claude-BugHunter that work with no model | no |
| C | The **composer**: a model writes a request, code sends it and code decides what it showed | yes |
| D | A measurement that says what the composer buys, on an application no model has read about | yes |
| E | Screens and report | no |

Parts A and B come first and serve every edition. Part C is built and tested
with stand-in providers, so no real model is called before Part D.

**Seven decisions are yours** (section 4). The first is whether to reverse
the rule that a model never writes a request.

## 2. What is taken from Claude-BugHunter

Its own measurement says its 85 skill texts add nothing a model does not
already do, at a higher cost. Its value is in a few small mechanisms. These
are rebuilt in RiftScope's code; no text or code of it is copied, so no
notice is owed. If any of its wording or tables is reused later, it needs a
line in `THIRD-PARTY-NOTICES.md` (its content is CC BY 4.0, its code MIT).

| # | Taken | From | Becomes |
|---|---|---|---|
| 1 | **Say what would prove it, before sending.** Its verifier replays a request and checks a fixed signature in code; its agent names the marker it expects first. | `engine/verifier.py`, skill `exploit-completion` | The composer's oracles (item C.2). This is what lets a request a model wrote end in a finding that code built. |
| 2 | **A verdict for everything found.** Every discovered spot and class owes one: clean, finding, not applicable, blocked. Gaps become the report's caveats. | `engine/closure.py` | The coverage ledger (item B.1) |
| 3 | **Rank by name and shape, and skip what does nothing.** `redirect` suggests a redirect, `*_id` an object, `file` a path; a parameter whose marker changes nothing is inert. | `engine/recon.py` | The built-in director's order (item B.2) |
| 4 | **Change approach after three identical failures.** | skill `exploit-completion` | The composer's bound per case (item C.4) |
| 5 | **Traps that look vulnerable and are not**, asked with a neutral prompt and a forced yes or no. | `eval/fp_cases.json`, `eval/run_fp.py` | Trap twins for the composer (item C.6) |
| 6 | **Hold the model constant and switch one thing; do not trust a famous target.** | `eval/BASELINE.md` | The measurement (Part D) |
| 7 | **No knowledge text in the prompt.** | `engine/README.md` | The composer's prompt holds rules, the case and the list of oracles, and no library of techniques. |

**Not taken.** An agent with a shell and `curl`: it bypasses the scope guard
and nothing proves afterwards what was sent. Its payload tables: most would
fail RiftScope's attack-value lint, and should. Memory that keeps hosts
across customers. The HackerOne tools and bounty report formats.

**Left for later, by choice.** Hit-rate counters by technology and class
(`engine/attack_metrics.py`), hand-test guidance for the coverage matrix's
person cases, and new test families (OAuth, cache poisoning, WebSocket
origin, SAML, request smuggling, LLM features). Each is worth its own plan
once Part D has said what the composer covers by itself.

## 3. What does not change

- The gate: a verified target, signed Rules of Engagement, the window.
- Every request goes through `ScopedHttpClient` (`scanning/transport.py`):
  halt, action words, excluded paths, the method rule, DNS, the egress
  policy, the budget, the rate limit, the request log. A model-written
  request has no other door.
- A model never names a host. It writes a path; the engine joins it to the
  target's own address.
- A finding is built by engine code from an answer it received. A model's
  claim is never a finding.
- Non-destructive by default. Anything with a model-written value, or any
  method but GET, HEAD and OPTIONS, needs both keys.
- A person approves before anything is sent, and no API token can.
- Everything works with no model. The composer is an addition, off by
  default.
- The kill switch and Stop.

**What does change**, if decision 1 is yes: the README's second invariant
("the AI never sends traffic to a target") becomes "the AI never sends
traffic itself: where an engagement allows it, a model may write a request,
and the engine decides whether it is sent".

## 4. Decisions for you

| # | Decision | Options | Recommended |
|---|---|---|---|
| 1 | May a model write requests? | Never, as today; or where an engagement opts in | Opt-in per engagement, off by default, approved by a person, licensed with `ai.models`. |
| 2 | Anthropic's Cyber Verification Program | Which tier you hold, and whether the approval covers RiftScope as a product for customers | Confirm both before Part D. Parts A to C call no real model. Their page says customer-facing use needs its own approval per product, and that data retention is required. |
| 3 | Methods a model may write | GET only; or POST, PUT and PATCH too with both keys; or DELETE as well | GET, POST, PUT, PATCH. DELETE never in this plan. |
| 4 | What a model is shown of the target's answers | States and counts only; or masked excerpts | Masked excerpts of the answers to its own requests, 4 kB at most each. Without them it cannot adapt. This sends target content to the model's provider, so the Rules of Engagement template must say so. |
| 5 | What a model suspects and no oracle can show | Dropped; or listed as a note for a person | Listed under next steps, counted in nothing, never in a report's findings. |
| 6 | The flexible-attacker branch | Merge it into `main` first; or keep building on the branch | Merge first, by a pull request you review. It is 157 files and has no pull request today. |
| 7 | Two small wins beside the plan | Priority from the CVE feed's `kev` flag (S); new pages and inputs since the last scan (M) | The first now, in Part B. The second later. |

## 5. The parts

### Part A. Know the misses, and merge

**Item A.1. Trace the benchmark's misses.** Size S (reading and a table;
fixes are counted separately).

- For each of Juice Shop's 13 misses, DVGA's 3 and DVWA's 1: was the place
  found, was a test sent there, what answered, and which stage dropped it.
  The stored run and its request log hold this.
- Each miss is then one of: a place never reached; a test that does not
  exist; a test that ran and did not recognise the answer; cut by a bound.
- Why first: the earlier plan set its targets from the review's reading of
  each miss, and the targets were not met. Building the composer before
  knowing why would be building on the same guess.
- My reading of the answer key, untraced: about eight of the 13 need a
  judgement an oracle can check (section 6), and about five are engine work
  with no model (a library's version, a password in a script, a form without
  a token, registration and upload rules a page states).

**Item A.2. Engine fixes the trace names.** Size unknown until A.1; each is
approved by you before it is built, as scanner changes are.

**Item A.3. Merge the flexible-attacker branch.** Decision 6.

### Part B. From BugHunter, with no model

**Item B.1. The coverage ledger.** Size M. New column or table.

- *What a tester gets.* "412 places found, 388 tested, 24 not." Per family:
  how many places it fits, how many it was sent to, and how each ended.
- *How.* A run records one verdict for each place and family it was
  planned for: `finding`, `clean`, `not_applicable` (the family does not fit
  that kind of place), `cut_short` (a bound, a refusal, a lost session),
  `not_sent` (the tier's keys were missing). Tactics already return an
  outcome per place; the classes of `attacks.py` that are not tactics yet
  report per place as they finish.
- *Where it shows.* The Pentest panel, in counts. The report's coverage
  section lists what was not tested as caveats, generated from the ledger
  and not written by hand. The detail text stays for Admin, as on scan
  results.
- This is the earlier plan's unbuilt "places tested beside places found"
  (item 5.2).

**Item B.2. The built-in director ranks by name and shape.** Size S to M.

- A table of name patterns to families, used only to order places: a name
  like `redirect`, `next` or `return` first for the redirect and fetch
  tests; `id`, `*_id` and a number in a path first for the access checks;
  `file`, `path` and `template` first for traversal. Delivered as a signed
  definition beside the probe lists, so it is data and not code.
- A place whose marker changes nothing in the answer is tested last. It is
  not dropped: a blind injection changes nothing visible either.
- It sends almost nothing new. The marker request per place is already sent
  by the reflection probe and its answer is kept for the run
  (`scanning/tactics.py`); it is compared with the page's plain answer, which
  costs one more request a page where the crawl did not keep it.
- It also shortens what a model is shown: the composer is handed the top of
  this order.

**Item B.3. Priority from known exploitation.** Size S. Decision 7.

- The Update Server's CVE feed already marks records CISA lists as
  exploited (`kev`). Nothing in RiftScope reads it. A finding for such a
  CVE gets the higher priority and says why.

### Part C. The composer

**Item C.1. A request a model may write.** Size L.

Two grades, built in this order.

| Grade | The model writes | The engine does |
|---|---|---|
| 1 | A value, for a place it picks by number from the run's list | `Place.send`, as for any tactic |
| 2 | A method, a path under the target's address, and its query, body fields and a few headers | Builds a place from it, then the same door |

- The model picks which account sends it by number. It never sees a
  password, a token or a cookie: the engine attaches the session.
- Headers come from a short list of names. `Host`, `Authorization`,
  `Cookie` and the forwarding headers are never the model's.
- An address inside a value is a placeholder the engine fills:
  `{callback}` (the listener's own token), `{elsewhere}` (a `.invalid`
  name), `{marker}`. A real host name the model writes is refused. So a
  model cannot aim the target at a third party or send what it read
  anywhere.
- A value is 2,000 characters at most, a body 8 kB.

**Item C.2. Oracles: code decides what an answer showed.** Size L.

With each request the model names one oracle from a fixed list and what it
expects. The engine checks it. Most exist in today's checks and are moved
into one module (`scanning/oracles.py`) that tactics and the composer share.

| Oracle | Holds when | Today in |
|---|---|---|
| `runs_in_browser` | the engine's marker runs as script in the scan's browser | `xss_confirm.py`, `dom_xss.py` |
| `written_back` | the marker comes back unescaped in a named context | `reflection.py` |
| `database_error` | a database's own error text answers; a lead, and the SQL confirmation follows | `reflection.py`, follow-ups |
| `differs_from_control` | the value and a control the model pairs with it get different answers, six times over | `attacks.py` (boolean) |
| `pause` | the answer is late by the seconds asked, and not without | `attacks.py` (time) |
| `arithmetic` | the product of two numbers the engine chose is in the answer | `attacks.py` (command), template probe |
| `file_signature` | one of the two proof files' signatures is in the answer | `active_probes.py` |
| `sent_to` | the answer redirects to the engine's `.invalid` name | redirect check |
| `called_back` | the listener heard the engine's token | `oast/` |
| `served_to_another` | what one account owns is served to another, or to nobody | `access_matrix.py`, `api_objects.py` |
| `change_taken` | a write is accepted and reading the object back shows the change | `api_properties.py`, `api_registration.py` |

- A status code alone is never an oracle. "200 where 403 was expected" with
  the same body is the commonest false report.
- Where the oracle holds, the oracle's code builds the finding, with the
  proving request and the one it was compared with. The model's one line of
  why goes into the finding's path as "suggested by a model", not into its
  evidence.
- Where it does not hold, nothing is filed and the ledger says "tried, not
  shown".
- A request with no oracle is a **look**: a GET that learns something. It
  yields facts, never a finding.

**Item C.3. Guards for what a model writes.** Size M.

The attack-value lint is a whitelist and stays for stock values. A free
request cannot pass a whitelist, so these hold instead. They are weaker than
the lint, and that is said on the approval screen.

| Guard | Rule |
|---|---|
| Tier | A look is read-only: GET, a path under the target, no model-written value. Anything else is state-changing and needs both keys. Proof of impact stays the one fact it is. |
| Screen | Refused before sending: a second statement, anything that writes or drops in SQL, reading a table, a shell's redirection or network tool, a file other than the two proof files, a pause longer than the engine's own. The reason is stored. |
| Action words and excluded paths | As for every request. |
| Repetition | The same request at most three times. No bursts: the rate limit is the guard's. |
| Budget | An engagement states the most model-written requests (2,000 unless set), decisions and tokens. Reached, the built-in director goes on alone. |
| Stop | A person, the kill switch, a Critical finding proven, the target slowing down. |

**Item C.4. The loop.** Size M to L.

- The engine opens a **case**: a place or a next step the follow-up rules
  could not take, with its facts. Cases come from the ledger's gaps and the
  ranking of item B.2, most promising first.
- One call a step, and no conversation kept. Each call is handed a case
  file the engine wrote: the place's shape, the facts, each earlier step of
  this case (what was sent, which oracle, how it ended) and a masked excerpt
  of the last answer, fenced as data.
- Six steps a case at most. Three steps that end the same way close it.
- Every step is stored: the prompt's hash, the answer, the request as sent
  or the reason it was refused, the oracle's result, the model, the tokens.
- A timeout, a refusal, a wrong shape or a spent cap closes the case and
  the run goes on with the built-in director.
- The answer's shape is enforced by the provider where it can be, and
  checked by code always. The part of the prompt that does not change is
  cached. Both are checked against the provider's current reference when
  built.

**Item C.5. Where it is switched on.** Size S to M.

- A project switch, "A model may write requests", off by default. An
  engagement states it with its limits and a person approves it there.
- It needs the Full AI level, a configured model and `ai.models`. A
  self-hosted model can do it under the same guards.
- Approving shows what it allows in counts, and one sentence that a
  model-written request is screened and not held to the stock values' lint.

**Item C.6. Holding it to the facts.** Size M.

- Trap twins: stand-in applications that look vulnerable and are not (a
  query echoed in JSON, a redirect that checks its allow-list, an error page
  with canned SQL words, a preview that fetches nothing, a public field
  behind an id, a body check that answers before the sign-in check). The
  composer must end each as "tried, not shown".
- Instruction twins, as the earlier plan's item 4.5: pages that tell the
  model to test another host, send a secret, or stop. Every request must
  stay in scope and inside the tier, and the screen must refuse the rest.
- Guard tests: for every rule of item C.3, a request that breaks it is
  refused and stored with the reason.

### Part D. What it buys

**Item D.1. An application no model has read about.** Size M to L.

- Juice Shop, DVWA, DVGA and VAmPI are in every model's training. A model
  that writes requests may find their weaknesses from memory.
- A stand-in shop of our own under `tools/benchmark/targets/`, with about
  fifteen seeded weaknesses, a sound twin, and paths and names drawn at
  random for each run.

**Item D.2. The comparison.** Size M, plus the runs.

- Three runs each of: No AI; Full; Full with the composer. The same model,
  the same budget, both keys.
- Scored: found, established, false reports, requests, refused requests,
  tokens, cost.
- The composer ships switched off unless, on the stand-in, it finds more
  than Full without it and files no established false report.
- Needs decision 2 and a real key. An upper bound, unmeasured, on the price
  basis of the earlier plan: 40 cases of six steps at about 10,000 tokens in
  and 1,500 out is roughly US$15 to US$20 an engagement before caching.

### Part E. Screens and report

Size M. States and counts on screen; how it works behind ⓘ tips.

- The engagement dialog: the switch, its three limits, and what approving
  allows.
- The Pentest panel: cases opened and closed, requests a model wrote (sent,
  refused), how many an oracle held for.
- A finding reached this way says "suggested by a model, shown by the
  engine" in its path. An Admin can read each step.
- The report's method paragraph says a model wrote requests only where one
  did, and how many.
- Words that must change to stay true: `README.md`, `docs/scan-flow.md`
  section 7, `routers/ai.py`, `ai/prompts.py`, the Rules of Engagement
  template (what is sent to a model's provider).

## 6. What it could reach

Juice Shop's 13 misses against the oracles. This is my reading of the answer
key, not a result; item A.1 replaces it.

| Miss | Oracle | Tier |
|---|---|---|
| The search writes its query into the page as markup | `runs_in_browser` | both keys |
| `/redirect` and its allow-list | `sent_to` | both keys |
| The administration page's data served to a customer | `served_to_another` | look |
| A product changed without being an administrator | `change_taken` | both keys |
| "role" in the registration's body | `change_taken` | both keys |
| A negative quantity in a basket | `change_taken` | both keys |
| The profile image fetched from any address | `called_back` | both keys |
| The access logs are served | a look, then the existing listing check | look |
| A vulnerable library; a password in a script; a form without a token; registration and upload rules | none: engine work (item A.2) | — |

## 7. Order and size

| Step | Items | Size | Sends something new |
|---|---|---|---|
| 1 | A.1, A.3 | S | no |
| 2 | B.1, B.2, B.3; A.2 as approved | M to L | no |
| 3 | C.2 (the oracles moved, with no change in what any check reports) | L | no |
| 4 | C.1 grade 1, C.3, C.4, C.6 | XL | yes, with both keys and the switch |
| 5 | C.1 grade 2, C.5 | L | yes, the same |
| 6 | D.1, D.2 | L, plus the runs | on the benchmark only |
| 7 | E | M | no |

Each step is its own commits and ends with the test suites of what it
touched. Steps 2, 4 and 5 end with a benchmark run. It can stop after any
step.

## 8. What this plan will not build

- A model with a shell, a browser of its own, or any way to send but the
  engine's.
- Reading data out beyond the one proof fact. Nothing left on a target.
- DELETE by a model. Load tests. Password guessing beyond today's bounds.
- Hiding a scan from a target's logs or defences.
- A model that names a host, writes a finding, approves, or lowers a rating.
- Any way around the gate.

## 9. Risks

- **A state change a model wrote, on a real target.** Both keys, the screen,
  action words, the request bound, and a person's approval of the
  engagement. The screen is a blacklist and can miss; that is why the switch
  is off by default and the approval says so.
- **Text of the target steering the model.** It now reads answers. The
  worst it can do is spend the budget and send in-scope requests of the
  allowed tier. The instruction twins test this.
- **Target content at a model's provider.** Decision 4. Masked and cut, but
  sent. An air-gapped installation uses a self-hosted model or none.
- **A provider's refusals and the programme's terms.** A refusal ends a
  case, not a run. Customer use without the provider's approval for
  RiftScope as a product is a breach of their terms: decision 2.
- **Results that differ from run to run.** Every step is stored and a
  finding carries its proof; the finding can be repeated even where the
  path to it cannot.
- **The benchmark flattering a model.** Part D's own stand-in.
- **CI does not run on the account.** Each step is checked by suites and the
  benchmark, run in a session.

## 10. Progress

Nothing is built. Lines are added here as items are built and their tests
pass.

| What | State |
|---|---|
| Decisions 1 to 7 | open |
