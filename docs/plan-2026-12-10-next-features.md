# Plan: the next features, after a comparison with Artex (10 December 2026)

**Asked for on 10 December 2026** ("write plan comprehensively whats the next
features"), after comparing RiftScope with Artex (artex.lol), an autonomous
pentesting console in which a model plans the attack and runs the tools.
Nothing here is built. Section 9 lists the decisions that are yours, each
with a recommendation; section 11 is the table that will say how far the
building has come.

Written from `main` at `50a1fe2` (AppTerrace/RiftScope#105 merged). Paths are
under `api/app/` unless they start with another folder. What is said of
Artex comes from its public site as read on 10 December 2026 (the home page,
the pricing page and three product pages), not from running it.

## 1. Why

Artex and RiftScope sell into the same budget with opposite designs. In
Artex a planner turns a goal into objectives and parallel worker agents pick
tools and run them; sensitive actions wait for an approval. In RiftScope a
deterministic engine acts, a model proposes, and a person approves every
round. The comparison showed five things a buyer sees in Artex and does not
see in RiftScope:

| Artex shows | RiftScope today | The gap |
|---|---|---|
| MCP and skills: an outside agent can work with the console | API tokens for CI (`api_tokens.py`); no MCP | An agent a tester already uses cannot read RiftScope |
| An asset graph and an exploration graph | The data: `target_facts`, `scans.site_map`, `scans.seen_api`, `scans.places`, `scans.ledger`, the Function Catalog, follow-ups | No page shows it as one picture |
| Chat | The AI Console: a review queue of proposals | Nobody can ask "what is still untested here?" in words |
| A Traffic page | A request log per scan (`GET /scans/{id}/requests`), full exchanges only for findings (`scanning/exchanges.py`) | No view across the scans of a target or a pentest, no filter |
| Continuous scanning and monitoring | Schedules, what changed between scans, regressions reopened, notifications | The parts exist; nothing ties them into "watch this target" |

A sixth thing is Artex's whole pitch: **autonomy**. RiftScope's answer to it
is built and unmeasured: the composer (`ai/composer.py`), a model that
writes requests the engine screens, sends and judges. No run with a real
model has been made (the review of 27 November, item M1).

**What is taken and what is not.** The ideas are taken, built from nothing
in RiftScope's own code. No code is taken: Artex's site says its source is
AGPL-3.0, which RiftScope's proprietary licence cannot absorb, and the
public copy is a mirror of a repository its own site says was removed after
reports of malicious use. Section 8 lists what is deliberately left out.

## 2. The rules every part keeps

The four invariants of the README hold for every feature below. In terms of
this plan:

1. **Nothing here approves, grants or sends.** An agent, a chat or a watch
   can read and can propose. Approving a plan, a letter or a proposal,
   granting destructive testing, resuming after the kill switch and
   managing users stay with a signed-in person (`deps.require_human`).
2. **A model's word is never a finding.** What an agent or a chat writes is
   a proposal or a draft a person confirms.
3. **Text from a target is data.** Whatever a target wrote (a page, an
   error, a title) reaches a model, RiftScope's own or an outside agent's,
   fenced as data, after the redactor (`ai/redaction.py`) has masked
   secrets, credentials and personal values.
4. **Leaving the installation is a switch a person sets, and it is
   recorded.** Every feature that can carry project data to a model outside
   is off until an administrator turns it on, is refused where
   `RS_AIR_GAPPED=true` forbids it, and writes the audit log.
5. **One set of rights.** A feature acts as a user with that user's role
   and organization scoping (`rbac.py`, `scoping.py`, `findings_scope.py`).
   No second permission model.

Screens follow the two standing rules for the web app: how-it-works text
goes behind an ⓘ tip and not under a control, and a run's outcome is shown
as states and counts, not as the raw text a run recorded about itself.

## 3. Part A: agent access (an MCP server)

**What it is.** RiftScope answers the Model Context Protocol, so that an
agent a tester or a developer already works with (Claude Code, Claude
Desktop, an IDE's assistant) can read a project and prepare work in it.
RiftScope is the server. It does not become a client of other MCP servers
(section 8).

### 3.1 The tool layer

One module, `app/agent_tools/`, holds the tools. Each tool is a typed
function that takes the acting user and arguments, calls the same queries
and service functions the routers call, and returns a small typed result.
Two fronts use it: the MCP endpoint (this part) and the built-in chat (Part
C). A tool is declared once, with its name, what it reads or writes, the
permission it needs and the licence feature it needs.

**Read tools** (need the permission the matching route needs):

| Tool | Returns | From |
|---|---|---|
| `list_projects`, `get_project` | Projects the user may see, with window and authorizations | `routers/projects.py` |
| `list_targets`, `get_target` | Targets, their state at the gate, their settings without secrets | `routers/targets.py`, `gate.py` |
| `list_findings`, `get_finding` | Findings with severity, status, class, redacted evidence, fix advice | `routers/findings.py`, `reporting/mitigation.py` |
| `list_scans`, `get_scan` | Scans and pentest rounds: plan, state, counts per check | `routers/scans.py`, `routers/pentests.py` |
| `get_coverage` | The ledger of a scan or pentest: tested, clean, cut short, not sent and why | `scanning/ledger.py`, `methodology.py` |
| `get_facts`, `get_catalog` | What the scans learned of a target; its approved functions | `scanning/facts.py`, `routers/specs.py` |
| `compare_scans` | New, reopened and no longer observed | `scanning/changes.py` |
| `list_requests` | The request log, filtered (Part D's query) | `ScanRequest` |
| `list_proposals` | Proposals waiting for a decision | `routers/ai.py` |

**Propose tools** (refused to a read-only token):

| Tool | Does | Ends as |
|---|---|---|
| `plan_scan` | Plans a scan of a target from a profile or a preset | A plan waiting for a person's approval, as a plan made in CI does today |
| `request_proposal` | Asks one of the propose-only agents (triage, fix advice, compliance, next round) | A proposal in the review queue |
| `draft_finding` (decision 4) | Records something the tester found by hand, with steps and evidence | A draft marked *written through an agent*, shown to its owner to confirm or discard, counted in nothing until confirmed |

**No tool exists** for: approving or rejecting anything, verifying
ownership, target credentials (reading or writing), the destructive or port
scan authorizations, the kill switch, users, tokens, licences, scan
configuration, releasing a report. A test walks the tool list and fails
where a tool can reach a route that carries `HumanOnly`.

### 3.2 The endpoint

- **Where:** `POST /api/mcp`, the protocol's HTTP transport, served by the
  API process. No state between requests, so it works behind the reverse
  proxies the install guide describes. No local helper program to install.
- **Who:** `Authorization: Bearer rs_…`, the personal API tokens that exist
  (`api_tokens.py`). A token acts as its owner with the owner's current
  role; a read-only token gets the read tools only; revoking the token or
  deactivating the user ends access at once. Staff roles only in the first
  version: a client viewer's token is refused.
- **Switch:** **System → Agent access**, off by default, Admin only,
  audited. The page says in one line that what a tool returns goes to the
  model of whoever connects, and shows the address and a ready configuration
  snippet. `RS_MCP_ENABLED=false` holds it off whatever the page says.
- **Licence:** a new feature key `agent_access` in `entitlements.py`
  (decision 3). `tests/test_entitlements.py` must see a licence decision on
  the endpoint.
- **Limits:** calls per token per minute, a size cap on every result with a
  cursor for the rest, and the existing body limit (`body_limit.py`).
- **Record:** every tool call is in the audit log with the user, the token's
  prefix, the tool and the subject, never the arguments' secrets. The AI
  oversight record (`GET /ai/oversight`) gains rows for agent reads, so an
  auditor sees what left through an agent as they see what left to a hosted
  model.

### 3.3 What a target's text can do to an agent

A finding's evidence can hold text an attacker put on a page to steer the
agent that reads it. Three things stand between: the redactor runs on every
result; text from a target is returned in a field named as untrusted and
fenced, never mixed into the tool's own words; and the propose tools take
ids the read tools returned, not free addresses, so an agent that was
steered still cannot name a host. The worst an agent can do through
RiftScope is fill a review queue, which the rate limit bounds.

### 3.4 Building it

| Step | Work | Size |
|---|---|---|
| A.1 | The tool layer with the read tools, each tested against the matching route's answer for each role and for a client-pinned user | M |
| A.2 | The endpoint, token authentication, the switch, the licence key, limits, audit rows | M |
| A.3 | The propose tools, the `HumanOnly` reachability test, the redaction and fencing tests with a hostile target text | M |
| A.4 | System → Agent access page; a section in `docs/guide/using.md` with the set-up for one client; README entry | S |
| A.5 | A run by hand from a real client against the benchmark's stack: connect, read a pentest, plan a scan, see it wait for approval | S |

Before A.2, read the protocol's current revision and the Python SDK's
current release: both move quickly, and what this plan says of the transport
and of authorization is from memory of earlier revisions.

## 4. Part B: assets and the map

**What it is.** One picture of what a project knows, in two views built
from data RiftScope already stores.

- **Assets** (a project's page): a table, one row per thing found: a host,
  a service on a port, an application, an API, a mobile app, a storage
  address. Columns: what it is, where it was first and last seen, by which
  scan, what technology the facts name, open findings by severity, whether
  it is a registered target. Search, sort and filters live in the URL like
  every other list. A host or a service a scan saw that is **not** a
  registered target is marked *seen, not in scope*; nothing is sent to it,
  and adding it as a target goes through ownership verification as ever.
- **Map** (a tab on a target): the target as a tree that opens level by
  level: origin → pages and API functions → places (a parameter, a field, a
  header) → findings. Each node carries the ledger's state for the newest
  pentest: tested and clean, finding, cut short, not sent and why. A filter
  shows only what is untested. A finding a follow-up reached shows the line
  from what led to it (`scanning/followups.py`), the attack path the
  technical report already prints.

**How.** A read model, no new scan behaviour:
`GET /api/projects/{id}/assets` and `GET /api/targets/{id}/map`, assembled
from `target_facts`, the newest completed scans' `site_map`, `seen_api`,
`places` and `ledger`, the network scan's findings and the Function
Catalog. Assembled on request and cached per scan id; a table only if
measurement on the benchmark's Juice Shop run says the assembly is slow.
The first step of the build is to read those stored shapes and write down
which fields each view takes, since this plan has not.

| Step | Work | Size |
|---|---|---|
| B.1 | The assembly and its two routes, tested on stored runs of the stand-in and Juice Shop | M |
| B.2 | The Assets page | M |
| B.3 | The Map tab, tree first; a drawn graph only if the tree proves not enough | M |
| B.4 | The map's untested list and attack paths in the technical report's method section, where they are not printed already | S |

Not in this part: importing an inventory from another system (Artex's
"Asset Sync"). Targets are pasted in bulk today; a CSV import can follow if
a customer asks.

## 5. Part C: Ask

**What it is.** A panel on a project and on a target where a person asks a
question in words and gets an answer made from the stored records, with a
link to every record it rests on. "Which functions were never asked as the
second account?", "What changed since the October round?", "Draft the
client's summary of the three High findings."

- **How it answers:** the installation's own model (the hosted one or a
  self-hosted one, by AI settings) is given the read tools of the tool
  layer, acting as the person who asked, and nothing else. It cannot plan,
  approve or send. Where an answer suggests work, the panel offers the
  matching proposal ("Propose the next round") which goes to the review
  queue like any other.
- **What it shows:** the answer, the records it read as links, which model
  answered and whether the data left the installation. An answer that names
  a record the tools did not return is shown without that claim; the check
  is code, as the composer's oracles are.
- **Level and cost:** a new role *Answers* in `ai/levels.py`, off at No AI
  and Less, on at Half and Full. Tokens count toward the month's cap
  (`ai/pricing.py`); a cap that is reached says so and answers nothing.
- **Without a model:** no panel. The command menu's search is what there
  is, and the panel's place says which setting would turn it on.
- **Kept:** conversations per user and project (`ai_conversations`,
  `ai_messages`), in the oversight record, deleted with the project.
- **Licence:** `ai.models`, which Professional and Enterprise have.

| Step | Work | Size |
|---|---|---|
| C.1 | The answering loop over the tool layer with the scripted model of the benchmark (`tools/benchmark/scripted_model.py`), the citation check, caps | M |
| C.2 | Storage, oversight rows, the preview of what a question would send (`GET /ai/preview`'s rule) | S |
| C.3 | The panel on the project and target pages | M |
| C.4 | Twenty fixed questions against the stand-in's stored run, answered by a real model and judged by hand; the result written into this document | S, after decision 7 |

Part C depends on Part A's tool layer and on nothing else.

## 6. Part D: requests across scans, and Part E: watching a target

### 6.1 Part D: the request view

The request log holds, for every request a scan sent or the egress policy
refused, the check, method, address, status, reasons and time
(`ScanRequest`). It is read one scan at a time, in send order.

- **A Requests tab** on a target and on a pentest: every request of its
  scans, filtered by scan or round, check, method, status band, allowed or
  refused, and a path prefix; paged by cursor; the filters in the URL. A
  request that is a finding's proof links to that proof.
- **Refused requests first-class:** a filter and a count for what the scope
  proxy refused and why, which is what a client asks about after a test.
- **Export:** the filtered list as CSV, for the client who asks what was
  sent to their system.
- **The route:** `GET /api/targets/{id}/requests` and
  `GET /api/pentests/{id}/requests`, with an index on `(scan_id, check)` if
  the query plan asks for one.

Full requests and answers stay as they are: kept for findings only, masked
(decision 6). Size: M for the routes and the tab, S for the export.

### 6.2 Part E: Watch

Three pieces that turn schedules into "this target is watched":

- **Watch on a target:** one switch that creates the schedules of a named
  recipe (the default: Passive weekly, Active monthly, both read-only), with
  a notification on new and reopened findings. It is a front on
  `scanning/schedules.py`; every run is still a plan checked at the gate
  and at the licence when it starts, and a schedule that would change the
  target still asks as it does today.
- **Something new appeared:** when a scheduled run's assets differ from the
  last run's (a host, an open port, an API function not seen before), the
  run's change summary says so and a notification goes out. Built on Part
  B's assembly and `scanning/changes.py`.
- **Re-matching when definitions arrive:** when a newer CVE feed is
  installed, the versions RiftScope already knows (a target's technology
  facts, the libraries of each app's newest build) are matched against it
  with no request to any target. A new match is a finding marked *from the
  feed, not re-observed*, with the known-exploited mark where the feed has
  it, and a notification. Today a new CVE reaches an app only when someone
  analyses it again.
- **Chat tools:** the webhook's body already carries one readable line. Add
  a **format** to a channel (plain, Slack, Teams) so the message arrives
  laid out, with a link to the finding.

| Step | Work | Size |
|---|---|---|
| E.1 | The Watch switch and its recipe, on the target page and in the project's list | S |
| E.2 | Re-matching on a feed update, for APK and IPA components first, then web banners | M |
| E.3 | New-asset detection in the change summary and its notification | S, after B.1 |
| E.4 | Channel formats | S |

## 7. Part F: the measured answer to autonomy

Artex's claim is that a model finds what a scanner does not. RiftScope has
the mechanism for the same claim inside its guard and no number for it. The
work is a measurement, not a feature:

- Run `tools/benchmark/compare.py`: each benchmark application twice, once
  with the engine alone and once with the round *Requests a model writes*,
  on the stand-in no model has read about as well as the public ones.
- Report, per application: weaknesses found with and without, false reports
  with and without, requests sent, tokens and cost. Written by the run into
  `docs/benchmark/`, with the rule about tuning unchanged.
- From the result, one of three ends: the composer stays opt-in as it is;
  it becomes a default of the Full AI level; or it is shown to add too
  little and is said so in the README.

This needs a real model and therefore decision 7. It cannot be done in a
cloud session with a local model: none could be installed there and there
is no GPU. Size: M once a model is available.

## 8. What is not taken from Artex

| Artex has | Why RiftScope does not |
|---|---|
| A model that picks tools and runs commands on its own | It ends "AI proposes, human approves, engine acts", which is what a regulated customer buys RiftScope for. The composer is the bounded form of it. |
| A command runner and shell tools for workers | Every request goes through the scan's client and the scope proxy; a shell has no such boundary. |
| RiftScope as a client of outside MCP servers and skills | It would let content from outside decide what a run does. Extension stays where it is: Nuclei templates, probe lists, header rules, attack values, each linted. |
| A hosted console with monthly AI credits | One installation is for one testing firm (decided on 27 November). Editions and seats stay the price unit. |
| Any of its source code | AGPL-3.0, and a mirror of unclear origin. |

## 9. Decisions that are yours

Each has a recommendation; the plan above assumes it.

1. **The MCP implementation.** The official Python SDK, pinned and loaded
   only while agent access is on, or a small implementation of our own over
   the few messages needed. *Recommended: the SDK*, since the protocol
   moves and a client's quirks are the SDK's to follow; revisit if it pulls
   in more than the API should carry.
2. **How an agent signs in.** The API tokens that exist, or the protocol's
   OAuth flow. *Recommended: tokens first.* OAuth follows if a customer's
   client cannot send a header.
3. **Which edition has agent access.** *Recommended: Standard and above*,
   beside API tokens, which it rests on. See decision 8 for the free
   version.
4. **May an agent record a finding.** *Recommended: yes, as a draft only*
   (`draft_finding`), in step A.3, shown to its owner to confirm. A tester
   working by hand beside an assistant is the case for it. Left out, the
   server is read and propose only.
5. **May Ask use a hosted model.** *Recommended: yes, under the rules the
   other agents keep*: the installation's AI settings say which model, the
   project's own AI level (`projects.ai_level`) must be Half or above, and
   what a target's design document says stays out of an answer unless the
   project's `allow_design_to_model` is set. The stricter choice is a
   switch of its own per project, off by default, since Ask reads more of
   a project than any one agent does.
6. **Keep every request and answer of a scan, not only a finding's.**
   *Recommended: no.* It multiplies what is stored of a client's system and
   what must be masked. If a customer needs it, a per-scan option with a
   size cap and a retention period is a later step.
7. **Which model measures the composer (Part F) and judges Ask (C.4).** A
   hosted model needs the tier of Anthropic's programme for security work
   that RiftScope's use falls under, which has been asked before and not
   answered; a self-hosted one needs a machine with a GPU. *Recommended:
   tell me the tier, and the hosted model is measured first.*
8. **What the free version holds.** The free version for general use is
   the next milestone you named on 5 December. Community today has 2
   seats, 5 targets, 1 scan at a time, the built-in checks and watermarked
   reports. *Recommended:* Assets, the Map, the Requests view and the Watch
   switch are in every edition, since they show what the engine already
   did; re-matching needs `content.updates` (Standard); agent access is
   Standard; Ask is Professional. The alternative worth weighing is
   read-only agent access in the free version, as the reason to try it.

## 10. Order

| Order | Part | Why here | Depends on |
|---|---|---|---|
| 1 | A: agent access | The one feature buyers ask for by name; its tool layer is Part C's base | Decisions 1 to 4 |
| 2 | D: requests across scans | Small, visible, no decision needed beyond 6 | — |
| 3 | B: assets and the map | The largest visible change; feeds E.3 | — |
| 4 | E: Watch | Mostly a front on what exists | B.1 for E.3 |
| 5 | C: Ask | Needs A's tool layer; needs a model to be judged | A.1, decisions 5 and 7 |
| 6 | F: the composer measured | Blocked only on a model | Decision 7 |

Parts A, B and D do not touch each other and can be built side by side. F
can run whenever decision 7 is settled and is the one item that changes how
RiftScope is described against Artex.

**Checks for every part:** `ruff`, `mypy` and the API suite in shards on
their own databases; `pnpm lint`, `tsc`, the web tests and a build; the
entitlement test for every new route; a browser check of each new page
against the benchmark's stack. As of the last look (27 November) GitHub
Actions did not start on the account, so these are run in the session and
not taken from CI.

## 11. Progress

As of 10 December 2026, on the branch `claude/determined-pascal-6s2rcn`.

| Item | State | Notes |
|---|---|---|
| A.1 | built | `api/app/agent_tools/`: 14 read tools (the 13 planned and `list_requests`, added once Part D was in) |
| A.2 | built | `POST /api/mcp`, stateless, JSON answers; the SDK `mcp` pinned `>=2.3,<3`; licence key `agent_access` (Standard and above; the licence server knows it) |
| A.3 | built | 3 propose tools; a draft of a finding is kept in a table of its own (`finding_drafts`) until its owner confirms it |
| A.4 | built, differs | The page is **Admin → Agent access**: there is no System menu |
| A.5 | not done | The SDK's own client connects, reads and proposes in the tests, in three protocol modes. No run by hand from a real client yet, and the set-up line in the guide has not been run |
| B.1 | built, part untested | `api/app/assets/`, two routes. Tested on runs stored by the tests at the engine's caps; not on a stored run of Juice Shop or the stand-in |
| B.2 | built | The Assets tab of a project |
| B.3 | built | The Map tab of a target, as a tree. No drawn graph |
| B.4 | built | *Places not tested* in the technical report (HTML and Word, both languages). Attack paths were printed already |
| C.1 | built | `api/app/ai/ask/`: the loop over 13 read tools (`list_projects` is not offered), pinned to one project in code, the citation check, caps of 8 turns, 24 readings, 200,000 tokens and 120 seconds. The providers gained a tool exchange (`converse`), which the plan had not counted |
| C.2 | built, differs | `ai_conversations`, `ai_messages` (migration `0076c`). The preview is `POST /ai/ask/preview`, the question in the body. One oversight row a question, read from the audit log, so deleting a conversation takes nothing from the record |
| C.3 | built | A tab on the project page and on the target page, not a drawer. No streaming |
| C.4 | not started | waits for decision 7. Until then the hosted provider's tool exchange has only met a mocked transport |
| D | built | A target's Requests tab and a pentest's, filters, CSV export. No new index was needed (measured on two million rows). A token that is a path segment is still not masked |
| E.1 | built | `scanning/watch.py`. "Monthly" is every 720 hours: a schedule has no calendar-month cadence |
| E.2 | built, narrower | Android libraries and the `Server` and `X-Powered-By` banners. Not iOS frameworks (their analysis does not match them either), catalogue products or page scripts: what is stored of them is not enough to match without guessing |
| E.3 | built, differs | Every completed scan, not only a scheduled one, and against the target's last ten completed scans read together, not the one before: a retest or a narrower run saw less, and the next full run would have called everything new |
| E.4 | built, untested outside | Slack and Teams. Neither body has been posted to the real service |
| F | not started | waits for decision 7 |
