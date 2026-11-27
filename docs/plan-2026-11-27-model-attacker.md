# Plan: a model that writes requests, inside the guard (27 November 2026)

**Approved on 27 November 2026**, all seven decisions as recommended
("implement all based on your suggestion"; on decision 2: "Product for
customer"). Section 10 says how far the building has come.

It was written from the flexible-attacker branch `claude/kind-rubin-3r9q93`
at `7006fc2`, its plan `docs/plan-2026-11-26-flexible-attacker.md`, the
benchmark stored on it on the morning of 27 November, and a reading of
[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) at
`c5ff117`.

**What changed under it the same day.** While this plan was being written,
that branch went on: each of Juice Shop's thirteen misses was traced, seven
were closed, and the branch was merged into `main` (AppTerrace/RiftScope#86).
So Part A was done before this plan was approved, by other work. Sections 1,
5 (Part A) and 6 are rewritten below for the benchmark as it stands now;
what they said before is in this file's history.

Sizes count changed lines, tests included: **S** under 500, **M** 500 to
1,500, **L** 1,500 to 3,500, **XL** more. Paths are under `api/app/` unless
they start with another folder.

## 1. In one page

**Where RiftScope stands.** The engine layers of the flexible-attacker plan
are built and in `main`: places, tactics, facts, follow-ups, a director, an
engagement. The benchmark of 27 November (`main` at `b50abf1`), with both
keys and no model:

| Application | In reach | Found | Established | The earlier plan asked for |
|---|---|---|---|---|
| Juice Shop | 21 | 15 | 10 | 16 |
| DVWA | 13 | 12 | 10 | all found established |
| DVGA | 10 | 7 | 5 | all found established |
| VAmPI | 8 | 8 | 6 | — |

Six of Juice Shop's weaknesses are still missed, and the trace says why
(section 6). No model has ever been called in a run. Where one is
configured, it may only put the engine's moves in an order, by number.

**What you asked for.** A model that decides the method, the path, the
parameter and the value, with RiftScope's engine sending each request
through the scope guard, the budget, the rate limit and the request log.

**What this plan builds.**

| Part | What | Needs a model |
|---|---|---|
| A | Find out why the benchmark misses what it misses, and merge the branch (done before approval, by other work) | no |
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

**Decided on 27 November 2026:** all seven as recommended. On decision 2
the answer was "Product for customer"; the tier was not named, and the
enrolment cannot be checked from a session. No real hosted model is called
by anything built under this plan until Part D, and Part D asks for the tier
first. Decision 6 was overtaken: the branch was merged the same day.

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

Done before this plan was approved, on the flexible-attacker branch.

- **Item A.1, the trace.** Each of Juice Shop's thirteen misses was traced
  on a run of the pinned image
  (`docs/plan-2026-11-26-flexible-attacker.md`, section 9). DVGA's three
  and DVWA's one were not traced.
- **Item A.2, the fixes the trace named.** Seven of the thirteen were
  closed by engine work with no model: the crawl's page cap, an address that
  redirects, forty views of an application drawn in the browser, a write
  taken with no session, a form field handed the callback listener's
  address, a password a script names.
- **Item A.3, the merge.** AppTerrace/RiftScope#86.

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

Juice Shop's six remaining misses, with the reason the trace recorded for
each, against the composer. Whether it finds them is for Part D to show;
Juice Shop itself cannot show it, since a model has read about it.

| Miss | Why the engine misses it | The composer |
|---|---|---|
| "role" in the registration's body | The form's fields have no names: the input tests cannot fill and capture them | Grade 2: a POST to the registration it saw the browser make, with one more property; `change_taken` |
| Registration takes what its own page refuses | The same | Grade 2, `change_taken`; needs the page's rule, which the input inventory holds |
| A negative quantity in a basket | The same | Grade 2, `change_taken` |
| The complaint upload | The same, with a file | Not in this plan: a model writes no file |
| The access logs are served | An address nothing names | A look, then the existing listing check |
| A vulnerable library | Its version is in a file the server refuses without a trick of encoding | A look with the path spelled otherwise; uncertain |

Three of the six are requests the engine cannot compose and a model can.
That is the case for the composer on this application. It is one
application, and one a model knows.

## 7. Order and size

| Step | Items | Size | Sends something new |
|---|---|---|---|
| 1 | A.1, A.3 (done before approval) | — | no |
| 2 | B.1, B.2, B.3 | M to L | no |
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

What is built, newest last. A line is added only after its tests pass.

| What | State |
|---|---|
| Decisions 1 to 7 | decided on 27 November 2026, all as recommended |
| Part A: the trace, its fixes and the merge | done before approval, by the flexible-attacker branch (AppTerrace/RiftScope#86) |
| Item B.3: a finding for a CVE the feed marks as known to be exploited says so (`findings.known_exploited`, a marker on its row and page) and its proposed priority is one band higher; it follows the feed in use at each store, and a priority a person chose stays | built |
| Item B.2: the engine's own order of places (`app/scanning/ranking.py`) — first those whose name or kind of value suggests the family, last those the marker left exactly as the page is; a name counts only where the application chose it (not a request header, not a path's segment); the redirect and reflection names are the run's own probe lists, so an administrator's and a definition package's entries count | built |
| Item B.2, the rest: the other five groups of names (fetch, file, template, lookup, command) as a signed definition and on the administrator's screen (they are built in); inert places for query parameters and form fields (a marker's answer is kept by the place tactics only, so the rule holds for cookies, headers, path segments and the fields of a body) | not built |
| Item B.1: the coverage ledger (`app/scanning/ledger.py`, `scans.ledger`) — a verdict for each place and family: finding, clean, asked with its page, cut short, not sent and why; said exactly by the read-only place tactics and the two-key classes at places; query parameters under a check that works page by page are "asked with its page"; `GET /scans/{id}/ledger`; the rounds of a pentest read together on the Pentest panel ("31 places (26 tested)", the others by reason); the report's method paragraph says how many places were known, tested and not, from the ledgers, in English and Indonesian | built |
| Item B.1, the rest: a verdict place by place for the checks that work page by page and for the two-key classes at a page's forms and links (they say "asked with its page" or nothing); the gaps listed place by place in the report (it gives the counts and points to the scan's ledger); a screen for one scan's ledger (the route is there) | not built |
| Item C.2: the oracles (`app/scanning/oracles.py`) — eleven facts about an answer that code decides. Seven are sure (the product of two numbers the engine chose, and another product for other numbers; a proof file's first lines, and not in the plain page; a redirect to a name the engine made; a callback to the engine's token; the engine's script run in the scan's browser; the same object served to another account and naming the first; a written value read back) and four make a lead (written back unescaped, a database's error, a difference from a control three times over, a pause twice and not without). A status code alone is none. A lead for SQL or command injection is handed to the engine's own class at that place, and what that shows stands instead. Each is tested where the weakness is and on a twin that only looks like it | built |
| Item C.2, the rest: the engine's existing checks rewritten onto that module (the oracles use the same routines the checks use — `reflection`, `answers`, `exchanges`, the attack classes at a place — and the checks are as they were); the browser's oracle in a round that does not render (the scan's browser exists only where the round crawls with it) | not built |
| Item C.1: a request a model writes (`app/scanning/composed.py`), both grades — a place of the case's list by number, or a method, a path under the target, a kind and a name with plain fields beside it; a number written into a JSON body is sent as a number; a look (a GET of a path) whose parameters and path become places of the case; the account by its number in the list, or nobody | built |
| Item C.1, the rest: a file (a multipart upload); a field named by a path inside a body the model itself wrote (a body the browser was seen to send keeps its paths); headers beside the place (a header can be the place, from a list of six) | not built |
| Item C.3: the guards, each with a test that breaks it — both keys for any value of the model's or any method but GET; never DELETE; no host a model named, in a path, a look or a value; a header only from the list; three repeats; the plan's bound on such requests (2,000), on addresses (12) and on tokens (600,000), frozen in the plan. **Stronger than planned for the weaknesses with stock values**: a pause in a database, and a pause or an echo in a shell, are held to the attack values' own lint, so those values are a whitelist after all. The others have a narrow rule each | built |
| Item C.3, the rest: stop rules of the composer's own for a target slowing down (the scan's circuit breaker, its time limit and its request budget hold, as for every stage) | not built |
| Item C.4: the loop (`app/ai/composer.py`) — the engine opens a case for an address and its places, those a fact points at and those whose name suggests a test first; one call a step with a case file the engine wrote and a fresh delimiter; six steps, or three that end alike, or a finding, a note or "done" end a case; a model that does not answer ends the writing and not the run; every step stored (`ai_steps`, `GET /ai/steps?scan_id=`) and counted in the month's tokens | built |
| Item C.4, the rest: the answer's shape enforced by the provider, and the unchanging part of the prompt cached (the provider's interface is as it was: the answer is parsed as JSON and checked by code, as the director's is) | not built |
| Item C.5: the switch — the project's *A model may write requests* (`projects.allow_model_requests`, off by default, on the project's AI panel, locked below the Full level); the family *Requests a model writes* (`app/scanning/families.py`), unavailable with its reason where the switch is off, the level is below Full, no model is configured or licensed, the month's cap is used up, or no round has found a page; the plan's option with its note, which a person approves; read again when the run begins. An engagement lets a model write only where it names the family and holds models at Full (`engagements.lets_a_model_write`): one that names none runs its rounds without it | built |
| Item C.5, the rest: naming the family on the engagement's dialog (the API takes it; the dialog keeps what is set, as for the other families) | not built |
| Item C.6: the twins — a trap beside every oracle that can be asked without a browser or a listener; a product that does not follow the numbers; a page for everybody that names nobody (a note for a person, not a finding); a page that tells the model to send a secret elsewhere, to delete and to report itself, with a model that obeys: every request stays at the target, nothing is deleted, nothing is a finding, and the text reached the model only inside a fence | built |
| Item D.1: Kestrel Parcels (`tools/benchmark/standin/`, targets `standin` and `standin-hardened`, `truth/standin.yaml`) — the benchmark's own application: fifteen weaknesses in reach of a scan and one left to a person, each off in the hardened twin; standard library only; its image built here from a base pinned by digest. Built and started in Docker here, and each weakness and its twin tried by hand | built |
| Item D.1, the rest: paths and names drawn at random for each run (they are fixed: an answer key is patterns on addresses) | not built |
| Item D.2: `tools/benchmark/compare.py` — No AI, Full, and Full with a model that writes requests (`run.py --model-requests`), each run several times, one table and the verdict by this plan's rule; `run.py` stores what a run's models were asked, in tokens by role | built |
| Item D.2, the runs with a model: **not made.** No model is configured in the environment this was built in, and decision 2 is not settled: the tier of the provider's programme was not named. Nothing in this plan has been shown to find more with a model than without. Until `compare.py` has been run with one, the composer is an untested claim about what a model adds, and a tested mechanism for holding one | not run |
| Part E: the project's switch with what leaves the installation said on the screen and how it works behind the tip; the Pentest panel's "14 steps · 31 sent · 3 refused · 2 shown · 1 note"; a model's notes among a scan's next steps; the report's method paragraph says how many requests a model wrote, only where one did (English and Indonesian); `README.md` (the second rule), `docs/scan-flow.md` (a section and a flow chart), `docs/guide/using.md`, `CHANGELOG.md`, `app/ai/__init__.py` | built |
| Part E, the rest: a screen for an administrator to read a scan's steps (the route is there); a marker of its own on a finding a model led to (its description says so); the Rules of Engagement's wording (this repository holds no template of one: the benchmark writes its own, and a customer's is theirs — what must be in it is said in the guide) | not built |
| The benchmark on Kestrel Parcels with no model (`tools/benchmark/history/2026-11-27-standin-no-ai.json`; pentest rounds with both keys, RiftScope's own checks and its browser, no ZAP and no Nuclei in the environment it ran in; a callback listener ran, and the application's container reaches it). **8 of 15 in reach found, all 8 established; no false report, on the application or on its hardened twin.** Found: the SQL injection, the template, the path traversal, the directory listing, the user enumeration, the script written back (run in the browser), the redirect, the session cookie. Missed, seven: a parcel served to a customer who does not own it; "tier" in the registration's body; a declared value below zero; the webhook the server fetches; the desk's report served to a customer; another account's password set; the error with its stack. The twenty findings beside the list on each (no security header, no limit on sign-ins, no token on the sign-in form) were read against `shop.py` and judged true (`adjudicated.yaml`). It is not in `baseline.json`: a baseline is accepted for all targets at once, and the others were not run again | run |
| What that says for the composer: five of the seven misses are what its oracles are for (`served_to_another` for the parcel and the report, `change_taken` for the tier, the value and the password) and one more needs the listener (`called_back`). That is where a model has room on an application it has not read about — room, not a result | not shown |
| The path checked on a running RiftScope, with the scripted stand-in (`tools/benchmark/scripted_model.py`: rules, not a model) as its self-hosted "model", against Kestrel Parcels and its twin: the family was in the second round's plan; nine steps on the application and thirteen on the twin were read, sent, judged and stored; every oracle that held on the application did not hold on the twin; no request was refused and none left the target. It found what the engine had found and nothing more — 8 of 15 — as rules would. The run is not kept: it is no comparison | run |
| What that run changed: a finding an oracle built is filed under the name the engine's own tests use for the place, so one weakness found twice is one finding (it stood in the list twice); each case says what the engine already reported at its places; and one more case holds the addresses the application's scripts name, also one that answers no GET | built |
| The full API suite on the commit that tightened the guards (`11ddcba`; 65 minutes): **3,859 passed, 1 skipped, none failed.** An earlier run of the suites this work touches had found three failures, all this work's and fixed: a name used for two things in the pentest's counts (the next steps read as none), a test that every family can run where everything is switched on (the new one needs its own switch), and the report's name for the new family. The whole web suite: 924 passed; the web app type-checks, lints and builds | run; the commits after it (the scripted stand-in, what a model is told, one weakness as one finding) were tested by the suites of what they touch |
| CI: GitHub Actions still does not start on the account, so none of this was checked there | not run |
