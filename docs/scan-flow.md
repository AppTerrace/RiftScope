# How a web scan flows

What happens between *Run scan* and a list of findings, who decides at each
step, where a run can be cut short, and how to watch it. The diagrams follow
the code; each section names the file it is drawn from.

- [1. Lifecycle: the states of a scan](#1-lifecycle-the-states-of-a-scan)
- [2. The run: what the engine does, in order](#2-the-run-what-the-engine-does-in-order)
- [3. One request: the checks before anything leaves](#3-one-request-the-checks-before-anything-leaves)
- [4. Who talks to whom](#4-who-talks-to-whom)
- [5. Watching it](#5-watching-it)
- [6. What ends a run early, and what it keeps](#6-what-ends-a-run-early-and-what-it-keeps)
- [7. Rounds: a pentest as a chain of scans](#7-rounds-a-pentest-as-a-chain-of-scans)
- [8. Asking as another account](#8-asking-as-another-account)
- [8a. Wrong sign-ins, on purpose](#8a-wrong-sign-ins-on-purpose)
- [8b. A recorded flow, run again with one thing wrong](#8b-a-recorded-flow-run-again-with-one-thing-wrong)
- [9. The browser as a witness: script rules and script-sent forms](#9-the-browser-as-a-witness-script-rules-and-script-sent-forms)
- [10. Signing in](#10-signing-in)
- [11. ZAP, attacking](#11-zap-attacking)
- [11a. What an application does with input, and what it serves](#11a-what-an-application-does-with-input-and-what-it-serves)
- [12. What a finding keeps as proof](#12-what-a-finding-keeps-as-proof)
- [12a. A retest: one finding asked again](#12a-a-retest-one-finding-asked-again)

## 1. Lifecycle: the states of a scan

`api/app/routers/scans.py`, `api/app/scanning/dispatch.py`

A scan is a plan first. Nothing is sent until a human approves it, and the
gate (ownership verified, RoE on file, inside the window, and the RoE covering
what the target takes: port scans for a network range, private addresses for
a target at one) is asked four times: when the plan is made, when it is
approved, when it starts, and every few seconds while it runs.

"RoE on file" is a record, not only a file (`api/app/authorization.py`,
`docs/adr/0005-authorization-record.md`). Activating a project records
version 1 of its authorization: the signatory, the window, the targets in
scope, the hosts out of scope, the hours of the day, the techniques
permitted, and the signed document with its hash. The gate refuses when the
project's own window or switches reach beyond the version in force, when the
target is not in its scope or is on its exclude list, outside its hours, and
when the document on file is not the one it was recorded with. The
document's stored bytes are hashed again at approval and at start.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> awaiting_approval: plan (gate open)
    [*] --> blocked: plan (gate closed)

    awaiting_approval --> approved: a human approves
    awaiting_approval --> rejected: a human rejects
    awaiting_approval --> blocked: gate closed at approval

    approved --> running: slot free, target free
    approved --> queued: no slot, target busy, or a worker runs scans
    queued --> running: claimed by an executor
    queued --> blocked: gate or license closed at start
    queued --> killed: kill switch
    queued --> cancelled: Stop

    running --> completed: plan ran (may be partial)
    running --> killed: kill switch
    running --> cancelled: Stop, or authorization withdrawn
    running --> failed: no answer, an error, or interrupted

    completed --> [*]
    rejected --> [*]
    blocked --> [*]
    killed --> [*]
    cancelled --> [*]
    failed --> [*]
```

| Step | Who | What is checked |
|---|---|---|
| Plan | a user with `scans:run` | kill switch, license, the gate, destructive grant; the plan is a pure function of profile, intensity and Scan configuration |
| Approve | a human (never an API token) | kill switch, license, the gate again, the proof of ownership asked for again (a DNS record or a challenge file; a signed letter stands), destructive grant again, four-eyes policy |
| Start | the dispatcher | concurrency limit, one scan per target, kill switch, the gate again, license again |
| Run | the executor | the gate every poll; every request passes the chain in section 3 |

## 2. The run: what the engine does, in order

`api/app/scanning/runner.py` (`run_scan`, `execute`), `api/app/scanning/stages.py`

The run is a fixed sequence of **stages**, known before the first request. Each
stage records when it began, how long it took, what it sent and how it ended;
the list is live in the scan's progress and stored on the scan when it ends
(`timeline`).

```mermaid
flowchart TD
    claim["Claimed by an executor<br/>status = running"] --> load["Read everything the run needs<br/>target, project, plan settings, probe lists,<br/>header rules, CVE feed,<br/>product catalogue, engine templates"]
    load --> detach["Release the database connection<br/>(held again only to store findings)"]
    detach --> login{"Target has<br/>credentials?"}
    login -- yes --> auth["Stage: login"]
    login -- no --> crawlq
    auth -- "login fails" --> failed["failed<br/>nothing was tested"]
    auth --> crawlq{"Plan includes<br/>a crawl?"}
    crawlq -- yes --> crawl["Stage: crawl<br/>same origin, GET only, page cap"]
    crawlq -- no --> checks
    crawl --> checks["Stages: built-in checks, one by one<br/>base URL, Focus endpoints, crawled pages"]
    checks --> answered{"Did the target<br/>answer anything?"}
    answered -- no --> failed
    answered -- yes --> engines["Stages: Nuclei, ZAP<br/>through the scope proxy"]
    engines --> destructive["Stages: destructive classes<br/>only with both keys"]
    destructive --> store["Stage: store<br/>severity floor, de-duplicate by fingerprint,<br/>insert new, refresh seen, reopen fixed"]
    store --> report["Coverage per check, timeline,<br/>change summary"]
    report --> done["completed<br/>(partial_reason says what is missing)"]
    done --> after["Audit entry, notifications,<br/>next queued scan starts"]

    halt(["kill switch · Stop · window closed ·<br/>authorization withdrawn · executor stopping ·<br/>executor cannot hear the kill switch"]) -. "ends the stage at work" .-> store
```

A plan that asks for a **port scan** has one more check among the built-in
ones, *network services*: the target's host is asked on the plan's list of TCP
ports through the same client — a connection opened and listened to; a service
that says nothing is sent a short greeting to learn what it is, and a short
list of UDP services is sent one query each (`api/app/scanning/netprobe.py`).
None of these carries a credential. In a plan that also holds both keys of the
destructive authorization, a short fixed list of default credentials is then
tried at FTP, Telnet, Redis, PostgreSQL and SNMP
(`api/app/scanning/netcreds.py`). A target that is a **network range** has
only two stages before *store*: *host discovery* over the range (TCP
connections, three UDP queries and, where the scanner's host permits it, an
ICMP echo), then *network services* on each host found; no application login,
crawl, web check or engine. Both need the project's
**Allow port scans**, asked when the plan is made, at approval (the plan's
fingerprint carries it) and when the stage is about to run.

A crawl that **renders** (`api/app/scanning/render.py`) opens each page it
reads in Chromium as well, and queues what the rendered page shows: its links
once its scripts have run, and the requests those scripts made to the target.
The browser sends nothing of its own accord — its only proxy is a dead end —
and every request a page makes passes the same chain as a check's request
(section 3) before the script that drives the browser makes it through the
scope proxy. The parameter names the crawl saw on a page go to that page's
checks; the **injection probes** and the **out-of-band** check
(`api/app/scanning/active_probes.py`) ask about exactly those. The out-of-band
check's last probe is given a few seconds for its callback
(`api/app/oast`) before the check ends. Where the listener also answers DNS
for a zone, the address carries a name of its own, and a lookup of that name
is a callback too: alone it is a lead, with the request it is the finding. A
callback that comes after the run has ended is matched to its probe by the
API's housekeeping pass (`api/app/oast/late.py`) for as long as callbacks are
kept, and filed at the place the address was handed over, with evidence that
says it came late.

The rendering browser does two things beyond loading a page and opening
what it keeps folded shut. A page that draws more of itself when it is
scrolled to its end — a list that loads on — is scrolled there, six times a
page at most (the window, and the largest box of the page that scrolls by
itself), and what then appears is read like the rest. A frame of the
target's own is read where it stands, five a page: its links, forms and
controls, each with the frame's address. Neither asks for anything a browser
showing the page would not: what the page asks for while it is scrolled is
asked of the scan's client and counts against the page's allowance.

**How far a crawl reads** is the intensity's: Scan configuration keeps a
page cap and a depth for Passive, Active and Thorough (30 pages and two
links for Passive and Active, 100 and three for Thorough, unless changed).
An installation that set the one pair before there were three keeps it for
every intensity. The plan freezes the pair of its own intensity.

**A form sent by GET** — a search, a filter, a list's paging — is submitted
once by the crawl of an Active or Thorough scan, with a value of the kind
each field asks for (made as the input tests make a valid submission:
`api/app/scanning/discovery_forms.py`), and what it answers is read like any
page: its links are queued and it counts against the page cap. Ten forms a
crawl. Not a sign-in, not a form that sends a message, not one that sends a
file, not one named for what it does — by the built-in words or the target's
own, with both keys or without — not one sent to a path the scan leaves
alone; never a form sent by POST. A Passive crawl types nothing. The crawl's
coverage counts the forms it submitted (`forms_submitted`) and says why it
left the others (`skipped`).

**At Thorough, discovery goes beyond the lists**
(`api/app/scanning/content_discovery.py`), GET only, each part with its own
bound that the plan freezes (`content_discovery`) and counts in its
estimate. Nothing in it is reported for a guess: a directory that merely
exists and a parameter that was merely found are no findings.

| Part | What is asked | Bound |
|---|---|---|
| One level down | A directory the directory-listing check found answering — it listed its files, or served a page of its own — is asked for the directory names once more beneath it, and for the folders its own listing names. A listing found there is filed as that check files one; not where the directory answers a made-up name beneath it the same way, and not its own listing again | 5 directories, one level |
| Copies beside a file | For a file the crawl read: `name.ext.bak`, `name.ext~`, `name.ext.old`, `.name.ext.swp`, `name.bak`, `name.ext.orig`; for a folder of its pages, `name.zip`. Judged as the sensitive-files check judges a file: what a made-up name of the same shape is given is no finding, and neither is the page again | 10 files, 5 folders |
| Parameter names | The pages that take parameters are asked about a list of common names (Scan configuration → Probe lists, *Parameter names to discover*), thirty a request, each with a marker of its own. A name whose marker the page writes back is one it reads — unless it writes back a made-up name's too. So is a name that changes the answer, where the page answered the same twice to names nobody reads, and still does after. A name found joins the page's parameters, first, and the checks probe it there; the crawl's coverage lists them (`param_names`) | 5 pages, 4 names a page |

Every page the crawl reads also adds to the scan's **input inventory**
(`api/app/scanning/inputs.py`): each control a visitor fills in, with the
rules its page states, where its form sends it and whether a visitor sees it,
from the HTML and — when rendering — from what the browser shows. Nothing is
typed in and no value is kept. The inventory is stored on the scan by itself
(`scans.inputs`, `GET /api/scans/{id}/inputs`); the crawl's coverage carries
its counts.

An **input-test** scan is planned from that inventory: the AI input-test
designer (`api/app/ai/agents/input_tests.py`) proposes, input by input, tests
of a fixed catalog; a person approves the proposal, which plans a scan with
the one check *input validation* (`api/app/scanning/input_tests.py`); a
person approves the scan. The check runs as one stage:

```mermaid
flowchart TD
    form["For each form of the plan<br/>(20 at most)"] --> page["Read its page<br/>find the form as it is now"]
    page -- "gone, a login, an upload, only passwords,<br/>named for what it does, not read whole" --> skip["Its tests: not sent"]
    page --> valid["Send it once, valid<br/>as a browser would; follow where it leads<br/>(a form that shows what is kept:<br/>as its page shows it)"]
    valid -- "refused: 4xx, form again<br/>with errors, JSON says so" --> incon["Its validation tests:<br/>inconclusive, not sent"]
    valid --> case["For each test of each field<br/>(160 at most, 8 a field)"]
    case --> fresh["Read the page again<br/>where the form carries a token"]
    fresh --> probe["Send it with one field broken,<br/>the others as first read;<br/>follow where it leads"]
    probe --> judge{"How does the answer<br/>stand against the valid one?"}
    judge -- "database error, stack trace,<br/>5xx the valid one did not get" --> fail["server error"]
    judge -- "the marked value came back<br/>where it is markup or script" --> echo["reflected"]
    judge -- "4xx, led elsewhere, form again,<br/>field marked, words of refusal" --> refused["refused"]
    judge -- "nothing sets it apart" --> accepted["accepted"]
    accepted -- "a field the page keeps<br/>from its visitor" --> kept["Read the form's page:<br/>does it have the changed value?"]
    fail --> file["Findings, field by field<br/>as each field's tests are done"]
    echo --> file
    accepted --> file
    kept --> file
    file --> forged["A form of a signed-in scan, sent by POST:<br/>without its token, from another site, and both"]
    forged --> back["Read its page again: where it shows<br/>something else than at first,<br/>send what it first had, and look again"]
    back --> sweep["When every form is done: read up to 30 pages<br/>for the marked values the forms kept"]
```

A field is tested by more than the rules its page states. Where the page
states none, what the field holds (a quantity, a date typed as text — read
off its type and the words of its name, by the engine) says what a server
ought to refuse: zero, twenty digits, a day the calendar does not have. A
field the page keeps from its visitor — hidden, read-only, disabled — is sent
with another value of the kind the page wrote there, unless it is a token of
the form's own or says whose something is; the form's page is then read once
more, and the value there means it was kept. What such a test changed is held
to the page's first value in every submission after it, and put back at the
end. The marked value of the *quotes and brackets* test is looked for where a
kept value is shown: on the form's own page while it is there, and at the
end on the pages the crawl found. And a form that changes something for a
signed-in visitor is sent as another site would send it — only that request
being taken is cross-site request forgery.

The engine makes the values it sends from the rules the page states *now*; a
plan may carry three kinds of its own (a valid sample for a field with a
pattern, a pattern breaker, a choice not offered), each plain text of at
most 64 characters, checked against the rule it is for and shown to the
approver. A POST form is planned only in a scan that carries both keys of
the destructive authorization (the plan then authorizes state-changing
requests and attacks nothing else); a GET form needs no more than an active
scan. Each request passes the chain in section 3; at most eight are sent for
a form and four for a test (five for a test of a field the page keeps from
its visitor, twelve more for a form sent as another site would send it, and
one for each page read again at the end), which is what the plan's estimate
counts.

A crawl never sends a form by POST, so what such a form leads to — the
second step of a wizard — is unseen by it. The page a valid submission of
one led to (ten a run, of the target's own) is kept: what it asks a visitor
to fill in joins the scan's inventory, where a later input-test plan finds
it, and the check's coverage names it (`led_to`). No request is added for
it: it is the answer the tests read anyway.

A form is sent as its page has it: the values the page wrote, the boxes it
ticked, the options it shows as chosen, the text of its text areas, in the
page's encoding. One whose page shows values of its own — a profile,
settings, a record being edited — goes back with exactly that (what the page
leaves empty stays empty), so that the valid submission changes nothing;
each test then breaks one field and sends the others as they were first
read. When the tests are done the form's page is read again: if it shows
something other than it first did — the form keeps what it is sent, whether
or not its page showed values to begin with — what it first had is sent once
more, and the page read again to see it there. The scan's coverage names the
forms that were put back (`put_back`), and a run that could not — refused,
or stopped in between — says so among its gaps. A form that makes something
new each time shows the same page afterwards, and is sent nothing more. No
password is sent with a form that shows what is kept, nor by a scan that
signs in to its target — nor a value in a field named for another secret —
and a scan that signs in leaves the field that holds its own login name as
it is: the account a form acts on is then the scan's own. On such a scan the
cookies a form's page sets are sent beside the session's (`transport.py`),
never in their place.

The **destructive classes** (`api/app/scanning/attacks.py`) run last, and only
in a scan that carries both keys: active SQL injection, brute force, command
injection and file-upload abuse, each given the base URL, the approved
functions and the crawled pages, as the built-in checks are. They send what
shows that a weakness is there and nothing that reads or removes data. They
are not without effect — a form is sent many times, a login is sent wrong
passwords, uploaded files stay — and the plan says so to whoever approves it;
what a class left on the target or left alone (a form named for deleting) is
in its stage's detail. A form is sent as its page has it and as a browser
sends it (`api/app/scanning/forms.py`, which the input tests share): the
boxes the page ticks, the options it shows as chosen, its text areas' text
and the button it is sent with, with the page's cookies, `Origin` and
`Referer` — one field holding what the class writes. With both keys Nuclei
also runs the templates that send POST, PUT, PATCH or DELETE and those marked
`intrusive`.

The functions come from a description of the API a person uploaded and
approved (`api/app/specs`): OpenAPI, Postman, a browser's recording, a
description written for people (Markdown, Word, PDF), a SOAP service's WSDL.
A function's path is stored relative to the target's base URL — an OpenAPI
document's `servers` path or a WSDL's address path joined to its own, never
its host — and its role is what the description says of the function itself,
never the heading of the section it stands in. A gRPC `.proto` file and a
GraphQL schema file are read into the catalog too, as functions marked *not
sent*: they cannot be approved, so no scan is scoped to them. (An approved
GraphQL schema file is what the GraphQL check works from where the endpoint
gives no schema of its own; the queries it asks and the mutations a plan may
list are bounded exactly as with the endpoint's own schema.)

A scan that is scoped to approved functions — a Focus scan, as of the paths
an analysed mobile app names — gives each class the functions as well
(`api/app/scanning/api_attacks.py`): the placeholders of a path are filled in
and attacked like a form's field, a function that signs in is sent the
default passwords, and a fifth class, *API access control*, asks each
function that is read with the scan's session, without it, for the object
numbers after the first, and once with the scan's token forged — and, where
that token is a signed one, signed in the further ways section 8 lists
(`api/app/scanning/token_attacks.py`); an object
whose address says it takes a write is sent back as it was read, with no
session, and where that is taken a marker in one text proves it and is
removed. That class is
planned only for a scan that has functions. A function that writes is sent
only where its specification states the fields of its body: a sixth class,
*API input validation*, sends it a valid body and then one per stated rule
with that rule broken, and the injection classes write into its free-text
fields. Each such request does what the function does; where the path can
also be read, what it showed is sent back afterwards. A function whose path
names an object (`PUT /orders/{id}`, six a run;
`api/app/scanning/api_object_validation.py`) is sent only for an object of
the scan's own account that the run can read, found as the access checks
find one: the object as it was read — which changes nothing, and is what
each test is held against — then with one stated rule broken at a time,
then as it was read once more, and read again; where it then shows
something else, the run says so. Nothing is made up for the object: a field
it does not show is not sent, and a function that requires one is not sent
at all. A DELETE is never sent.

A scan with both keys that attacks also runs the **state-changing tactics**
of the injection probes, in that check's own stage
(`api/app/scanning/write_tactics.py`): what the read-only probes ask of a
query parameter is asked of the fields of bodies that write, and a body is
tested as a whole (section 11a). The upload class sends where a page's
script sends an upload, and says so when an upload is taken and not found
served again.

Three rules hold the sequence together:

- **One broken part does not sink the rest.** A check, the crawl, an engine or
  a destructive class that raises is marked failed in coverage and in the
  timeline, and the run goes on.
- **A run that is cut short keeps what it found.** Every early ending still
  passes through *store* (see section 6).
- **Silence is not a clean result.** If nothing answered, the scan fails
  rather than reporting "no findings"; a check whose requests were refused or
  went unanswered is marked incomplete, so its earlier findings are not read
  as fixed.

## 3. One request: the checks before anything leaves

`api/app/scanning/transport.py` (`ScopedHttpClient._vet`), `api/app/scanning/policy.py`

The built-in checks, the crawl, the login and the TLS handshakes all send
through one client. External engines send through the scope proxy
(`egress_proxy.py`), which applies the same policy to host, port, window and
address.

```mermaid
flowchart LR
    a["Halted?<br/>kill switch, Stop,<br/>withdrawn, window,<br/>executor stopping"] --> b["Logout link, a link<br/>named for what it does,<br/>or excluded path?"]
    b --> c["Method allowed?<br/>GET, HEAD, OPTIONS<br/>unless two-key"]
    c --> d["Resolve the host<br/>(an answer is kept 30 s)"]
    d --> e["Egress policy<br/>host, port, window,<br/>resolved address"]
    e --> f["Request budget and<br/>time limit left?<br/>Target answering?"]
    f --> g["Wait for the rate limit<br/>and any wait the target<br/>asked for (gives way to a halt)"]
    g --> h["Halted while<br/>waiting?"]
    h --> i["Send to the vetted address<br/>on the scan's open connection,<br/>wall-clock deadline, body capped"]
    i --> j["Record<br/>request log, progress"]
```

A refusal at any box is logged as a refused request with its reason; a halt
ends the scan at that point.

What a login carries beside its session (section 10) is applied at the last
box but one, after the request was vetted and before it leaves, and to the
target's own origin only: the answer to a Digest challenge, then the signature
of a signing rule — which adds headers and changes nothing that was checked —
and, on the connection, the client certificate. The connection still goes to
the vetted address under the target's name, and the target's own certificate
is verified as it is without one.

One refusal comes before the policy is asked: where the environment of the
process that scans names an outbound proxy for the target, the request is not
sent (`RS_SCAN_ALLOW_ENV_PROXY`). The connection is held to the address the
policy vetted, and a proxy would look the name up for itself.

Three limits beside the request budget end the asking the same way — what was
found is kept, and the run says what it did not get to:

- **The scan's time limit** (Scan configuration, four hours unless changed).
  Past it nothing more is sent. An engine gets what is left of it when it
  starts, and is not started for less than half a minute.
- **A target that stops answering.** Ten requests in a row to one origin left
  unanswered end the check that was asking. The next check asks once whether
  the target answers again, and is not run when it does not; after three
  checks in a row that find it silent, the rest are not run and not asked.
- **A target that asks for a slower pace.** On 429, or 503 that names a
  `Retry-After`, the next request to that host waits what was named (30
  seconds at most a time, ten minutes in all a run), and a request without a
  body is sent once more. Three such answers in a row halve the run's rate,
  down to an eighth of the plan's; it is given back as they stop, and is never
  above the plan's. A target that answers every request so is refusing, not
  pacing: after three waits in a row that changed nothing, no more are kept
  until it answers once.

A fourth limit is the scan's own session (`transport.py`, `_session_guard`).
A token that is within a minute of the expiry it states, or that the target
stops taking, is first renewed where the login has a refresh address (section
10); only when that fails does what follows happen.
A session that is lost and cannot be made again — credentials pasted for the
target that it no longer takes, a token past the expiry it states, a login
already repeated five times — ends the asking as a spent budget does: what a
scan asked after that it would ask as nobody, and "completed" would pass for a
test of the account. Where the target has a logged-in check it is asked again
every 250 requests, since a target may answer a dead session with the pages it
shows anybody.

The request budget and the rate bind an external engine too: the scope proxy
lets through what is left of the budget when the engine starts, paces what it
lets through at the rate the engine was told, and keeps what was asked for
the request log.

A TCP connection attempt of a port scan passes the same chain, with two
differences: the port must be on the plan's list (or one the scan may reach
anyway), and it is counted against the plan's own bound of attempts instead of
the request budget. A greeting, a UDP query, an ICMP echo and a sign-in at a
network service pass it too (`tcp_dialogue`, `udp_query` and `icmp_sweep` in
`api/app/scanning/transport.py`); a sign-in is refused there unless the run
carries the destructive authorization. In a sweep, an attempt the policy
refuses is logged and the sweep goes on — a range may hold addresses the
project is not authorized for.

Two things are kept from one request to the next, so that a request costs one
round trip to the target rather than several:

- **The connection.** A scan keeps a connection to the target open and sends
  its requests down it one after another, as a browser does, instead of opening
  one (and, over HTTPS, negotiating TLS) for every request. The chain above
  still runs before each request. A kept connection is used only for the name
  it was opened for — and the client certificate that was presented on it, so
  one account's connection never carries another's request — and only while it
  leads to the address vetted for the
  request at hand; a request with a body or a state-changing method (a login,
  a destructive probe) opens its own; and all of them are closed when the run
  ends. A kept connection the target has closed in the meantime is replaced,
  and the one request that found it closed is sent once more.
- **The host's addresses**, for 30 seconds (the scope proxy does the same for
  the engines). The decision is made again for every request, against those
  addresses, and the connection goes only to one of them. A request that got
  no answer drops them, so the next one looks the host up again.

What sets a scan's pace is then the request rate of its plan (Scan
configuration → Engine settings, and the target's own ceiling): the built-in
checks send no faster than that, and — the target answering in less than the
interval — no slower.

## 4. Who talks to whom

`compose.yaml`, `api/app/worker.py`, `api/app/scanning/dispatch.py`

With `RS_SCAN_WORKER=external` (the compose default) the API only queues and
the worker executes; with `embedded` the API does both in one process. They
share nothing but the database.

```mermaid
flowchart LR
    user(["Tester"]) -- "plan, approve, Stop,<br/>kill switch" --> api["API"]
    api -- "scans (queued), stop_requested,<br/>kill switch row" --> db[("PostgreSQL")]
    worker["Scan executor<br/>(worker, or the API when embedded)"] -- "claims with FOR UPDATE SKIP LOCKED" --> db
    worker -- "every poll: heartbeat,<br/>live progress" --> db
    db -- "every poll: kill switch,<br/>stop requests, the gate" --> worker
    worker -- "request log (each request),<br/>findings, timeline (at the end)" --> db
    worker -- "scoped requests" --> target(["Authorized target"])
    worker -- "engines via scope proxy" --> target
    api -- "reads all of it" --> db
    api -- "scan detail, monitor" --> user
    monitor(["Monitoring system"]) -- "GET /api/system/scan-monitor?strict=true" --> api
```

## 5. Watching it

| What you want to know | Where to look |
|---|---|
| Is scanning healthy right now? | **Scans** page, the strip above the list; `GET /api/system/scan-monitor` |
| What is this scan doing? | Scan detail: the stage at work, every stage and how it stands, requests so far |
| Is it waiting for somebody? | Scan detail, *Sign-in code*: a sign-in that asks for a code a person types stands still until it is typed there (section 10). Lists say "Waiting for a sign-in code" |
| What did it send? | Scan detail, *Requests* (each request, live, with status and time); click a stage to filter |
| Where did the time go? Where did it break off? | Scan detail, *Run* (the stored timeline) |
| What did each check cover? | Scan detail, *Coverage* |
| Who did what, when? | Audit log: `scan.plan`, `scan.approve`, `scan.queued`, `scan.reject`, `scan.start`, `scan.executed`, `scan.stop`, `scan.blocked`, `scan.killed`, `scan.interrupted`, `scan.sign_in_code` (who entered a code, never the code) |
| Process logs | `riftscope.scan` logs each start and end at INFO: status, seconds, requests, findings, why partial |

### The monitor endpoint

`GET /api/system/scan-monitor` (permission `scans:run`; an API token works)
answers with:

- `executors`: each process that executes scans, when it last reported, and
  its state: `alive`, `late`, `lost` or `stopped`;
- `concurrency`, `queue`: how many run, how many wait, how long the oldest has
  waited, how many plans await approval;
- `running`: each running scan with its stage, step, requests sent, the
  executor that holds it, and how long it has been silent;
- `recent`: how the last 24 hours' scans ended;
- `alerts`: what needs attention, in words.

`ok` is false while an alert of level `danger` stands. With `?strict=true` the
status is then **503**, so a plain HTTP check can page on it:

```bash
curl -fsS -H "Authorization: Bearer $RS_TOKEN" \
  "https://riftscope.example/api/system/scan-monitor?strict=true"
```

| Alert | Level | Meaning |
|---|---|---|
| `no_executor` | danger when scans wait or run, else warning | No executor is reporting. Approved scans will not start. |
| `executor_lost` | danger | An executor stopped responding with scans in its hands. They are being closed out as interrupted. |
| `executor_late` | warning | An executor missed a few polls. |
| `scan_stalled` | warning | A running scan has reported nothing for 3 minutes. |
| `queue_waiting` | warning | The oldest approved scan has waited 15 minutes for a slot. |
| `kill_switch` | warning | Scanning is halted. |

### What keeps a "running" scan honest

- **Heartbeat.** Every executor writes a row to `scan_executors` on each poll.
- **Reaper.** An executor silent for `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS`
  (default 90) is taken for lost, on the second look. Its running scans become
  `failed` with *Interrupted: the scan executor … stopped responding*, an audit
  entry and a notification; the slot and the target are free again. Every
  executor does this for the others, and so does the API's housekeeping thread.
- **Stop.** Stopping a scan whose executor is gone closes it at once.
- **Dead-man's switch.** The kill switch and Stop reach a worker through its
  poll of the database. If that poll has not succeeded for
  `RS_SCAN_SIGNAL_GRACE_SECONDS` (default 60), the worker ends its own scans.
- **Drain.** On SIGTERM the executor starts nothing more, asks its scans to
  end at their next request and waits `RS_SCAN_SHUTDOWN_GRACE_SECONDS`
  (default 20) for them to store what they found.

## 6. What ends a run early, and what it keeps

| Cause | Final status | Findings so far |
|---|---|---|
| Kill switch | `killed` | kept |
| Stop (one scan) | `cancelled` | kept |
| Authorization withdrawn, or the window closed | `cancelled` | kept |
| Request budget or the scan's time limit reached | `completed`, partial | kept |
| The target stopped answering part-way | `completed`, partial | kept |
| A check, the crawl or an engine failed | `completed`, partial | kept |
| An engine reached its time limit | `completed`, partial | kept |
| Executor shut down (SIGTERM) | `failed`, *Interrupted* | kept |
| Executor could not read the kill switch | `failed`, *Interrupted* | kept |
| The scan's session was lost for good | `completed`, partial | kept; nothing more is asked |
| Target answered nothing, or login failed | `failed` | none to keep |
| A sign-in waited for a code a person types, and none came in time | `failed`, as a login that failed | none to keep |
| Executor died (killed, crashed, host lost) | `failed`, *Interrupted* | kept, up to the last stage that ended: each stage writes down what it found as it ends (`scan_checkpoints`), and whoever closes the scan out stores it. What the stage at work had found so far is lost |
| The run's own store failed | `failed` | kept, from the same checkpoints |

A partial or interrupted scan never makes earlier findings count as "no longer
observed": coverage marks which checks did not run to their end.

A scan that ended `failed`, `killed` or `cancelled` can be **resumed**
(`POST /api/scans/{id}/resume`, the scan page's *Resume* button;
`api/app/routers/scan_resume.py`). That plans a new scan of the same target
with the same plan, less the checks whose stage ran to its end (done or
partial, by `Scan.timeline`): they are not sent again, and what they found was
kept. The sign-in and the crawl run again, because the checks left read what
they find. The new plan names the scan it resumes and what it leaves out; it
asks the gate and the license again, carries a fingerprint of the target's
settings as they are now, and waits for a person's approval like any plan.

## 7. Rounds: a pentest as a chain of scans

`api/app/pentests.py`, `api/app/scanning/families.py`, `api/app/ai/agents/rounds.py`,
`api/app/scanning/approval.py`

A pentest of a target is scans run one after another, each designed from what
the ones before it found. Every round is a scan of sections 1 to 6: nothing
below adds a way to send anything, and nothing below approves anything —
with one exception, stated once and in full under *An engagement* at the end
of this section: a person may approve a pentest's limits ahead of time, and
the rounds inside them are then approved in that person's name.

```mermaid
flowchart TD
    start([Start pentest]) --> r1[Round 1 is planned:<br/>a reconnaissance]
    r1 --> wait{{A human approves<br/>the plan}}
    wait --> run[The scan runs<br/>sections 2 to 6]
    run --> kept[Kept for the next round:<br/>pages as they were asked for,<br/>the input inventory, coverage]
    kept --> left{A family that can run<br/>and is not done?}
    left -- no --> person[What remains is a person's:<br/>the coverage matrix lists it]
    person --> close([A human closes the pentest])
    left -- yes --> design[The next round is chosen<br/>from the fixed list:<br/>by the round designer, or by hand]
    design --> proposal{{A human reads the plan<br/>the proposal makes}}
    proposal --> wait
```

| Step | Who | What holds it |
|---|---|---|
| Start | a user with `scans:run` | the gate, the kill switch, the license; one open pentest a target |
| Design | the round designer (`ai:propose` asks it), or a user with `scans:run` by hand | only families of `scanning/families.py`; only pages and forms the engine's own crawl found; a family that cannot run is left out with its reason |
| Read the plan | whoever may propose | a dry run: plans nothing, writes nothing, sends nothing; answers with the plan's digest |
| Approve the proposal | a human with `ai:approve` and `scans:run` | the proposal still describes the pentest (no round since); the gate; the license |
| Approve the plan | a human — in the same step where they hold both permissions and hand back the digest of the plan they read, otherwise as section 1 | everything of section 1's *Approve*, four-eyes policy included: whoever approved the proposal planned the round, so a second person approves its plan where the policy asks for one |

What a later round goes back to is the engine's own record. A crawl keeps
each page it fetched as it asked for it — `/item?id=5`, not `/item` — and a
round that does not crawl hands those pages to its destructive classes beside
the base address. The plan lists them; the scan's transport checks each
request as it checks any other (section 3).

An API has functions where a site has pages. A class that attacks pages can
be chosen for a round once a round has found pages — or, for the classes that
have a function for an API's functions as well (SQL injection, command
injection, the default sign-ins), where the target has approved functions in
its catalog. A round that holds such a class, or one of the two classes that
only attack functions, is handed the approved functions: the plan lists them.

A GraphQL API has an endpoint where a site has pages. The reconnaissance
finds it and asks it by GET, which sends nothing a visitor could not: a query
in the address. Many endpoints answer that and run their fields for a POST
alone, and then the reconnaissance says so — "its fields answer an error to an
ordinary query sent by GET: they were not tested" — instead of calling the
endpoint clean. A round that asks by POST can be chosen once a round has found
an endpoint (`families.py`, *GraphQL fields, asked by POST*):

| What | Holds |
|---|---|
| When it is offered | a round found a GraphQL endpoint, both keys can be turned, and no round has yet asked the endpoint by POST. A reconnaissance that ran with both keys and asked by POST counts as that round |
| What it sends | what the GraphQL check sends (`graphql_check.py`), by POST: the schema, each field of the query type that takes text once as intended and once with a quote in the value (fifteen fields, two arguments each at most), and one request that holds two queries |
| What it never sends | a field of the mutation type, and a query field named for what it does (`deleteDraft`). A query that is asked still does whatever its field does: that is why the round needs both keys |
| The console | is not this round's: the reconnaissance asks the endpoint's address and six usual ones for a page, once each, without the scan's session, and reports a console that is served (`graphql-console`) |
| Mutations | are not this round's either: the round below sends them, and only the ones its plan lists |

A GraphQL API does its writing through mutations, which no form sends: what
a form's field is to a page, an argument of a mutation is to such an API.
Three of the engine's tests are sent as mutations
(`graphql_mutations.py`) — in two rounds, so that the plan a person approves
names every mutation that is sent:

```mermaid
sequenceDiagram
    participant R1 as A round that reads the schema
    participant P as Plan (a person approves)
    participant R2 as Round "GraphQL mutations"
    participant T as Target
    R1->>T: the schema (one query)
    R1-->>R1: note, by name, the mutations each test would send — nothing is sent
    R1->>P: the next round is offered (both keys)
    P-->>P: lists each mutation by name, the arguments written into,<br/>how often it is sent and what stays
    P->>R2: approved
    R2->>T: the schema again — a mutation that is gone, or that the rules<br/>no longer choose, is not sent
    R2->>T: only the listed mutations, each as its test sends it
    R2->>T: the pages read again (GET), and drawn in the scan's browser
```

| What | Holds |
|---|---|
| When it can be chosen | a round found a GraphQL endpoint and read, in its schema, at least one mutation a test would send, and both keys can be turned. An endpoint that keeps its schema to itself is offered none. The built-in proposer puts it into a round, as every family, while no round has taken it to its end and it has been tried fewer than twice; what it lists is what the newest round that read the schema noted |
| Stored markup | a mutation whose name begins with a word for making something (create, add, post, …) is sent **once**, with a marked value in up to two of its text arguments: a marker, two quotes and an element named `x` — no script. The plan's pages (twelve at most) are read again for the marker standing unencoded, and the first four are drawn in the scan's browser, where the `x` standing as an element is the finding |
| Fetch of an address | a mutation with an argument that names an address (`url`, `callback`, `avatarUrl`, …) is sent once for each such argument (two at most) with an address of the callback listener — or, where it takes a host and a path, with the listener's address in those parts. A request arriving at the listener is the finding; without a callback address the mutations are not listed, and the plan says so |
| Command in an argument | a mutation with an argument a tool is likely run with (`host`, `path`, `cmd`, …) is sent once as it is and then, for up to two such arguments, with an `echo` of the product of two numbers written after the value in each of the eight ways the command-injection class writes one, and once more where one printed: nineteen times a mutation at most. The product in the answer, twice with different numbers, is the finding. No pause is asked for |
| How many | three mutations a test at most, in the schema's order; how many more there were is kept with the run |
| What is never sent, whoever lists it | a mutation whose name does not begin with a word for making or asking for something (so none that updates, edits, sets or deletes: it could not be put back); one named anywhere for a deletion, a payment, a message to a person, an account, a password, a sign-in or a file; one with an argument that names a file — **writing a file through a mutation is left to a person: it cannot be undone from here**; one with a required argument that cannot be written (a list, a custom scalar, an input object inside an input object) |
| What it leaves | what a mutation makes — a post, a comment, an imported document — is made each time it is sent, and stays. Nothing of the engine can take it back, since the mutation that would is one of those never sent. The plan says so in capitals, and how often each mutation is sent |
| The one write of a page | while a page is drawn for a stored value, and at no other time, a POST the page's own script sends the GraphQL endpoint is asked of the scan, which admits a document that holds queries and nothing else (`transport.py`, `admit_query`; `graphql_check.py`, `only_queries`). A page over a GraphQL API gets what it shows by such a POST. A mutation, a subscription, a batch or a body that cannot be read is refused, as every other write of a page still is |
| Afterwards | a finding names the mutation and the argument (`mutation:createPaste.title`). A later run that sent no mutation did not ask about it again and does not read it as gone; a retest does not send a mutation and says so — a round that lists the mutation asks again |
| Not built | mutations of an endpoint that gives no schema; an input object within an input object; choosing single mutations out of a round's list by hand (a round is approved or rejected whole); a mutation's own counterpart that would delete what it made; the fetch and the command through a *query* field's argument; the file-write test |

How far a family has been taken is read from the rounds: *done* when every
check, class or engine of it that a round planned recorded that it ran to the
end; *cut short* otherwise, with what the run said. The built-in proposer
puts a family into a round while it is not done and has been tried fewer than
twice, and proposes nothing when none is left.

### An engagement: the limits of a pentest, approved once

`api/app/engagements.py`, `api/app/dispatch.py` (`tick_engagements`)

Without an engagement, every round waits for a person twice (the proposal,
the plan). An engagement is one decision made ahead of time, for one pentest:

| What a person approves | What it bounds |
|---|---|
| The most rounds, and the most requests in all | counted over the rounds it started, by what each scan sent (`scans.requests_made`) |
| Whether a round may carry both keys | the project's destructive authorization is still its own, and still needed |
| Which families a round may hold | none named: whichever the round designer proposes |
| The most a model does for the round designer | never above the project's or the installation's AI level |
| When it stops by itself | a Critical finding proven; the day it ends |

Approving it is a person's (`POST /pentests/{id}/engagement/approve`: never
an API token, permission `ai:approve`). From then on the system designs the
next round and approves the proposal and its plan *as that person*, through
the same two functions a click calls — so the gate, the license, the
destructive grant, the approval policy, the queue and the kill switch are
asked again for every round. What an engagement cannot do:

| It never | Instead |
|---|---|
| holds a family, or both keys, it was not given | it pauses, with the reason, and a person decides |
| stands in for a second approver the policy asks for | it pauses |
| follows the target's name to other addresses | the addresses are kept at approval; where the name resolves to others, it pauses before anything is sent |
| outlives a change to its limits | changing them clears the approval |

### The director: the order of a run's moves

`api/app/ai/director.py`

Inside one run, the places a class is sent to are bounded, and which of them
come first decides what the budget is spent on. That order is the
director's, and nothing else is:

| | |
|---|---|
| Who orders | the engine's own order, always. A model instead, where the AI level is Half (the classes that need both keys) or Full (the read-only tactics too), a model is configured and licensed, and the month's cap is not used up |
| What a model is shown | the candidate moves by number: method, kind of page, kind of place, its name, what kind of value was seen there; the run's facts; what is left of the budget. No value, no body, no header, no answer of the target |
| What a model can answer | some of those numbers, in an order, and one line of why. Anything else in the answer is dropped; the moves it did not name follow in the engine's order |
| What it cannot do | add a move, take one away, name an address, write a value, change what a move sends. Each move goes through the scan's client (section 3) like any other request |
| When it does not answer | the engine's order stands, and the decision says so |
| What is kept | every decision: the prompt, the answer, the model, the tokens (`ai_decisions`; `GET /ai/decisions?scan_id=`), counted in the month's spend |

### The composer: requests a model writes

`api/app/ai/composer.py`, `api/app/scanning/composed.py`,
`api/app/scanning/oracles.py`

One family of a round is not made of the engine's own tests: *Requests a
model writes*. It is in a round only where a person put it there and
approved the plan, and it can be put there only where all of these hold.

| What must hold | Where it is set |
|---|---|
| The project's Rules of Engagement allow it | the project's switch, off by default (`projects.allow_model_requests`) |
| The AI level is Full | the installation's, or the project's own |
| A model is configured and licensed, and the month's cap is not used up | Admin → AI settings |
| The target has pages or approved functions | a reconnaissance comes first |

```mermaid
flowchart TD
    case[The engine opens a case:<br/>an address and its places] --> ask[One call: the model is shown<br/>the places, the facts, its own<br/>earlier steps and a masked<br/>excerpt of the last answer]
    ask --> move[The model writes one step:<br/>a place, a value, an oracle]
    move --> screen{The engine's rules}
    screen -- refused --> kept1[Kept with the reason;<br/>nothing is sent]
    screen -- passes --> send[Sent through the scan's client:<br/>section 3]
    send --> oracle{The oracle: code<br/>reads the answer}
    oracle -- holds --> finding[The oracle builds the finding;<br/>a lead is confirmed by the<br/>engine's own test where it has one]
    oracle -- does not --> kept2[Kept: tried, not shown]
    kept1 --> next{Six steps, three alike,<br/>a finding, a note, done?}
    kept2 --> next
    finding --> close
    next -- no --> ask
    next -- yes --> close[The next case]
```

| | |
|---|---|
| What a model is shown | places by number and shape (no value), the run's facts, the accounts by number, the oracles, what is left of the run's bounds — and of the answers to its own requests an excerpt, masked by the run and by the AI layer's redaction, 4 kB at most, fenced as data. That excerpt is content of the target at the model's provider |
| What a model can write | a place of the list, or a method, a path under the target, a kind and a name; a value; one oracle. Or a look (a GET of a path), a note for a person, or the end of the case |
| What the engine refuses, before anything is sent | any value of the model's, or any method but GET, without both keys; DELETE always; a host a model named, in a path or in a value (an address is `{callback}` or `{elsewhere}`, which the engine fills); a header outside a short list — never `Host`, `Authorization`, `Cookie` or a forwarding header; a value that breaks its oracle's rule; the same request a fourth time; more requests than the plan allows |
| The rule for a value | for a pause in a database, and a pause or an echo in a shell: the same lint the engine's own attack values pass (`scanning/attack_values.py`). For the others a narrow rule each: the two proof files and no other; `{a}*{b}` in a template's delimiters and no word beside it; a plain scalar for a property; markup that runs the engine's own token and reaches for nothing, and no script at all in what is written to stay |
| What decides what an answer showed | an oracle, which is code (`scanning/oracles.py`): the product of two numbers the engine chose, the first lines of a proof file, a redirect to a name the engine made, a callback to the engine's token, the engine's script run in the scan's browser, the same object served to another account and naming the first, a written value read back — and four that only make a lead: the value written back unescaped, a database's error, a difference from a control, a pause. A status code alone is none |
| What becomes a finding | what an oracle built, in the engine's words. Nothing the model wrote beside its request is in it. A lead for SQL or command injection is handed to the engine's own class at that place, and what that shows stands instead |
| What a model suspects and nothing can check | a note for a person, listed under the scan's next steps, counted in nothing |
| When it does not answer | a timeout, a refusal or an answer that is no object ends the writing; the run goes on |
| What is kept | every step: the prompt, the answer, what was asked, whether it was sent or refused and why, the oracle and what it said, the model, the tokens (`ai_steps`; `GET /ai/steps?scan_id=`), counted in the month's spend |

So "the AI never acts on its own" now reads: a model never sends anything
and never approves. At Half and Full it may put a run's already-allowed
moves in an order. At Full, where the project allows it and a person
approved the round, it may write a request — which the engine holds to its
rules, sends, and judges. Each such choice is stored.

## 8. Asking as another account

`api/app/target_identities.py`, `api/app/scanning/access_matrix.py`,
`api/app/scanning/session_checks.py`, `api/app/scanning/transport.py`

A scan runs as one account: the target's own login. Two checks ask as others
— the target's further accounts, and nobody — and each such request is an
ordinary request of section 3 with another session on it.

```mermaid
sequenceDiagram
    participant R as Runner
    participant C as The scan's one client
    participant T as Target
    R->>C: prepare(): the scan's own login
    loop each further account
        R->>C: sign_in(session, label)
        C->>T: its login (logged as that account)
    end
    Note over R,C: access matrix
    loop nobody, then each account
        C->>T: crawl, GET only, as that party
    end
    loop a page one account was shown and another was not
        C->>T: GET as its owner, once more
        C->>T: GET as the other (or with no session)
    end
    Note over R,C: session handling
    C->>T: a second login of one account: a session of its own
    C->>T: GET the logout address, as that session only
    C->>T: GET the logged-in check with what it held before
```

| What | Holds |
|---|---|
| A request as another account | everything of section 3: scope, excluded paths, method (GET), rate, budget, kill switch, the log — which names who it was sent as and masks every account's secrets |
| An answer to it | is that account's: a cookie it renews goes to that session; a refusal is never read as the scan having lost its own, and nobody is signed in again for it |
| The logout address | is never requested as the scan's own session; `end_session` sends it for a further session only |
| An account that cannot sign in | is left out, and the scan says so in what it could not do |
| A plan | names the accounts, counts their crawls and logins, and is for those accounts: a change to one blocks it at approval |

What makes an answer "the same page" is said in `access_matrix.py`: the
owner's page is read twice, what the owner's home page has too is taken off,
and the asker's answer must be served and hold four fifths of what is left —
and an address that does not exist must not get it too.

### A page under a name a cache would keep

`api/app/scanning/cache_deception.py` — inside the access matrix, GET only.

```mermaid
flowchart TD
    P["A page of an account, a few a run"] --> O["Read once more as its owner,<br/>and asked as nobody, who must not get it"]
    O --> N["Asked as its owner under two names:<br/>&lt;path&gt;/riftscope-&lt;random&gt;.css and &lt;path&gt;;.css"]
    N -- "not the page, or the answer forbids a cache<br/>(no-store, private, a cookie set, Vary: Cookie)" --> X[Nothing]
    N -- "the owner's page, nothing forbids keeping it" --> A["The same address, asked as nobody"]
    A -- "the page's own content" --> F["Finding: served to a visitor"]
    A -- "not the page — and the answer says keep<br/>(public, max-age, Expires) or shows a cache" --> L[Lead]
```

"The owner's page" is the access matrix's own rule above, never a status
alone. Where a cache is in front of the target, it then keeps the page of one
of the scan's *own* accounts under a random name nobody else knows; the plan
says so. No other account's page is ever asked for under such a name.

### How long a session lasts, and what names it

`api/app/scanning/session_lifetime.py` — part of session handling, read-only.

| What | How it is asked | A finding |
|---|---|---|
| Two sessions at once | the spare sign-in is a second session of one account: the first is asked the logged-in check with what it holds | the first still stands and no page read says so — information. Nothing where the application ends the earlier session, or shows the other one |
| An idle session | only where the target's scan settings name a wait (60 minutes at most): one account signs in once more when the run begins, nothing is sent with that session, and it is asked when the run has done everything else | still signed in after the stated wait; the finding says how long. **A run never waits**: one that ends sooner asks nothing and says so, and the session check is then not complete |
| A session after a password change | only between the change and the restore of the one test that changes a password — the object-write test above, both keys: the session the account had opened before is asked | it is still signed in |
| How an identifier is made | nothing is sent: the identifiers of the sessions the run made anyway (its own, the spare ones, the further accounts') are compared | they count upwards, differ in a few characters, or decode (base64, hex) to the account's name or the time. Random values of the usual shapes report nothing; a signed token is not an identifier, nor — where no cookie is named as the session — a value shorter than sixteen characters |
| The "remember me" cookie | where the login form has such a box and the run signs in with a form: one more sign-in with it ticked; that session stays signed in | the cookie carries the password or the user name in a readable form, or lacks a flag the session cookie has |

Evidence names cookies, flags and lengths, never a value.

### A session that cannot be read

`api/app/scanning/session_malformed.py` — part of session handling, GET only.

| What | How it is asked | A finding |
|---|---|---|
| A malformed session (CWE-636, OWASP Top 10:2025 A10) | for the first account whose logged-in check refuses a request with no session: the check asked once with the session, then with every cookie, bearer token or header of the session replaced by nothing, by a made-up value (three parts that are not base64 for a token of three parts) and by 8,192 characters, in that order, stopping at the first served | the signed-in page — the account's marker text where its login names one, the session's own answer where it names none — and, asked once more with no session, the check still refuses it. A check that serves a request with no session as well says so and reports nothing. Six requests at most; a key in the address is left alone |

Evidence names the cookies and headers that were replaced and says what
replaced them, never a value of the session's.

### The same, for the objects of an API

`api/app/scanning/api_objects.py`

Where the scan is scoped to approved functions, the access matrix asks for
objects as it asks for pages, and — with both keys — the class *API access
control* writes to them as another account.

```mermaid
sequenceDiagram
    participant C as The scan's one client
    participant T as Target
    Note over C,T: reading — GET only, no key
    C->>T: GET the list, as the owner (and as the others, to tell whose is whose)
    C->>T: GET the object, as its owner, twice
    C->>T: GET the object, as nobody, then as each account of the same rank or below
    Note over C,T: writing — both keys
    C->>T: GET the owner's object, and the other account's own
    C->>T: PUT the owner's object — as the other account, with the other's own values
    C->>T: GET the owner's object again
    C->>T: PUT it back as its owner, where it now reads differently
```

| What | Holds |
|---|---|
| Whose an object is | a field of its list entry or of itself that names the account; else that it is in one account's list and in no other's; else — a placeholder that names an account — the account's own user name |
| A write as another | carries that other account's own values, never the owner's: a function that writes to the caller's own then changes nothing |
| What is not read back | is not written: a function with no approved GET of what it writes is left alone |
| A password | is sent as another account only where both accounts sign in with a form and their passwords differ; that the owner still signs in is asked before and after, and the password is set back |
| A DELETE | is sent as another account only for an object the run made itself, by an approved POST as its owner |
| The plan | names the accounts and lists the functions; add or change an account and it is planned again |

### A token the server did not sign

`api/app/scanning/token_attacks.py` — part of the class *API access control*,
both keys, where the scan's session is a signed token (a JSON Web Token).
Every request is a GET to one function the scan's own session is served and
a caller without a token is refused.

```mermaid
flowchart TD
    R["The scan's token, random bytes for a signature"] -- served --> U["Nothing verifies it:<br/>the class's own finding, and no more is sent"]
    R -- refused --> A
    A["Algorithm confusion: where the token is signed with a key pair<br/>and the target publishes its keys (asked by GET on its own host),<br/>re-signed HS256 with the public key — as PEM, PEM without its last<br/>line break, the older RSA PEM, and DER"] --> K["kid: a path to a file that holds nothing (/dev/null),<br/>signed with an empty secret"]
    K --> J["jwk: a key pair made for the test,<br/>its public half in the token's header"]
    J --> L["jku, x5u: an address of the callback listener —<br/>heard there is a lead; the listener serves no key"]
    L --> S{"The run knows a way to sign<br/>that the target takes?<br/>One of the above, or a well-known secret"}
    S -- no --> N["Said: an expired token and a changed claim were not tried"]
    S -- yes --> E["Expired: exp an hour in the past"]
    E --> C["Another account: sub, user, id, role as a further account's token has them —<br/>judged by that account's own answer"]
```

| What | Holds |
|---|---|
| A forgery is taken | when the function answers it as it answers the real token (the answers are compared) **and** refuses the same header with random bytes for a signature. A status alone is never the proof |
| The control is taken too | the changed header alone (HS256, a kid, a jwk) switched the signature check off, while the scan's own header with random bytes is refused: filed once as that — no key was needed — and not as the attack whose control it was. The kid attack is then not sent |
| kid | holds a path to an empty file and nothing else: no query, no command. A token signed with an empty secret that is taken whatever its kid says is an empty secret, not a path: filed as that where the API's own tokens are signed another way; where they are themselves signed with nothing, the session check reports it |
| jku and x5u | the listener answers two bytes to everyone and serves no key set — it was not changed for this. So a callback shows that the server fetches what a token names; that a token signed with such a key is taken is not shown, and the finding is a lead |
| A changed claim | needs a further account whose session is a token of the same kind. The forged token is served what that account is served at a function where the scan's own token is not; what the answer held is compared and not kept |
| Not tried | SQL or a command in kid; a key guessed beyond the short list of well-known secrets; a token of an account the target was not given |

### What the design says, asked exactly

`api/app/design/`, `api/app/scanning/design_checks.py`

The two checks above guess whose a page or an object is. A design document
does not guess: it says "only desk staff open the daily report". Where a
person uploaded the target's design document and approved what was read
from it, the access matrix check also asks those rules — GET only, with no
key.

```mermaid
flowchart LR
    D[Design document] --> S[Sections<br/>split by headings, by code]
    S --> R{Who reads}
    R -->|a model may: the project allows it,<br/>or the model is inside the network| M[Reading seat's model<br/>one call a section]
    R -->|otherwise| B[Built-in reader<br/>sentences with a rule word]
    M --> K[Kept only where its sentence<br/>stands in the section]
    B --> K
    K --> P[A person approves,<br/>and names the account of each role]
    P --> RL[Rules]
    RL --> A[Asked of the target<br/>design_checks.py]
    RL --> C[Function Catalog filled in]
    RL --> O[Places a rule names tried first]
    RL --> BR[Design brief → round designer,<br/>the case file of a model that writes]
    A --> L[Rule ledger<br/>held · not held · not tested, and why]
```

```mermaid
sequenceDiagram
    participant C as The scan's one client
    participant T as Target
    Note over C,T: a permission — "only R may F"
    C->>T: GET F as R's account (it has to be served, or nothing is compared)
    C->>T: GET F as nobody, then as each account of R's rank or below
    Note over C,T: R has no account in this run, and a person said so
    C->>T: GET F as nobody, then as each account: an answer that hands something over breaks the rule
    Note over C,T: an ownership — "an R sees only their own F"
    C->>T: an object of R's account is found, read as its owner twice, then as the others
```

| What | Holds |
|---|---|
| A design document | is untrusted data, like a page of the target: fenced in every prompt, and nothing it says widens a scope, names a host or turns a switch. A path it writes is a path under the target |
| What a reader writes | is kept only where the sentence it quotes stands in the section it was handed; what is dropped is counted |
| Leaving the installation | a document is read by a hosted model, or a self-hosted one at a public address, only where the project says so (off by default) |
| A rule | is an item a person approved; one a person typed counts the same. A role's account is one a person confirmed — a suggestion is not relied on |
| A rule not held | is a finding of the access matrix check that quotes the rule and its section. Where the account that may was there to compare with, at high confidence for a JSON answer; where no account of the role was given, at medium, for a person to confirm |
| What is not asked here | a function that writes (the ledger says it needs both keys); a rule of another kind — an input rule reaches the input-validation class through the catalog, a flow or a limit over time is left for a person |
| The rule ledger | `scans.rules` holds what each run said of each rule; a target's ledger reads the runs together, and what knows more stands: not held over held over tested in part over not tested |
| The plan | says how many rules will be asked and counts their requests (sixty rules a run at most). The rules are read again when the run begins |

### A property the write does not offer: noted by one scan, sent by a later one

`api/app/scanning/api_properties.py`

Which properties are sent can only be known once an object has been read. So
that the plan a person approves names each of them, the reading and the
sending are two scans.

```mermaid
sequenceDiagram
    participant P as Person
    participant S as Scan 1 (reads only)
    participant T as Target
    participant S2 as Scan 2 (both keys)
    S->>T: GET one object under each function that writes to an object
    S-->>P: kept with the scan: the properties it shows that the write's specification does not offer (names, no value)
    P->>S2: plan — lists function and property, up to 3 a function, 6 functions
    P->>S2: approve
    S2->>T: GET the object, as the lowest-ranked further account (its own object)
    loop each listed property
        S2->>T: PUT what the object holds, with the one property changed
        S2->>T: GET the object — does it hold the change?
        S2->>T: PUT what the property held
        S2->>T: GET the object — does it hold that again?
    end
```

| What | Holds |
|---|---|
| A change | a boolean that is off is turned on; a number is raised by one; a text of several words gets a marker |
| Never changed | an id, an owner, a tenant; a secret; a time; a counter; a switch that could shut the account out; a boolean that is on; a text of one word |
| A finding | the property took the change *and* took it back: shown twice, as an ordinary account |
| Not a finding | a number that is neither what was sent nor what was sent back — it counts by itself |
| The newest note | replaces an earlier one: what a later reading scan no longer sees is not sent |
| Nothing unlisted | the run reads the plan's list again and sends nothing that is not on it |

## 8a. Wrong sign-ins, on purpose

`api/app/scanning/signin_tests.py` — part of the class *brute force*, both keys.

```mermaid
flowchart TD
    A[The class brute force runs] --> B{The scan signs in with a form or a JSON login?}
    B -- no --> Z[Said in the plan and in the run: not tested]
    B -- yes --> C[3 wrong passwords for a made-up name, 3 for an account, turn about]
    C --> D[The account signs in once, properly — a lock is said in capitals]
    D --> P{The target has a further account?}
    P -- yes --> Q[10 wrong passwords in a row for it, then the right one]
    P -- no --> E
    Q --> E{Its login has a code step of its own?}
    E -- yes --> F[A second session: up to 10 wrong codes, then the right one]
    E -- no --> G
    F --> G{The target's settings name a reset form and an account?}
    G -- yes --> H[The form sent twice: a made-up name, then that account — one mail]
    G -- no --> I[No reset form is sent]
```

The account is the lowest-ranked further account; the scan's own only where
there is no other, and then the plan says so in capitals. No password that
could be right is guessed here. The reset test is off until a person names,
in the target's scan settings, an account whose mailbox they own.

Ten wrong passwords in a row are sent only for a further account — never the
scan's own, which the run needs. Each answered as the first and the right
password then still taken: nothing limits guessing at that account. A
sign-in that begins to answer differently, or no longer takes the right
password, has a limit and is no finding. Where that limit is a lock, the
account is locked by the test and the run cannot unlock it: the plan says so
in capitals before anyone approves it, and the run says which account.

The class *SQL injection* sends the same sign-in a quote, two quotes and a
pause in each database's syntax — written into the user name, then into the
password, of a user that does not exist. Every one is a failed sign-in for no
account of the target. No condition is sent that could be true, so nothing
sent could sign anyone in, and nothing is read from the database.

### A property a registration does not offer

`api/app/scanning/api_registration.py` — part of the class *API access
control*, both keys, in a scan scoped to a function that registers.

| Step | What is sent | What it leaves |
|---|---|---|
| 1 | A registration as the specification says, for a made-up name | one account |
| 2 | That account is signed in, and the page that says who is signed in is read | nothing |
| 2a | A registration with a made-up password of seven characters, one of each kind, which is then signed in | one account, where it is taken |
| 3 | Up to two more registrations, each with one property the registration does not offer — what the first account shows of itself that says what it may do, failing that `admin` and `role` | one account each |
| 4 | Each of those is signed in and its own page read | nothing |

A registration that takes the short password, and an account then signed in
with it, is a finding (WSTG-ATHN-07, CWE-521); where no new account can be
signed in, an answer like the first one's is a lead for a person.

An account that shows the property as it was sent, where the first shows it
otherwise, was given it: the finding. The run stops there.

A registration cannot be put back. Four accounts at most are made and stay
on the target; the run names each, and names in the finding the one that was
given what it asked for, so that a person removes it. The plan says all of
this in capitals. An answer that only hands the body back is not proof.

### A higher account's functions, sent as a lower account

`api/app/scanning/function_writes.py` — part of the class *API access
control*, both keys, in a Focus scan of approved functions, of a target with
two accounts of different rank. Plan: `docs/plan-2026-12-03-function-level-writes.md`.

A collection is sent where the catalog has a function that makes one, one
that removes one by its identifier, and one that reads them back (the list,
or the item) — and where it is a collection of accounts, or its function
that makes is marked for an administrative role. Four a run; collections of
accounts first.

```mermaid
sequenceDiagram
    participant H as Top account (highest rank)
    participant L as Lower account (lowest first, two at most)
    participant N as No session
    participant T as Target
    H->>T: GET the list — the accounts' own entries: what makes the top higher
    H->>T: POST — the control, asking for the top's values
    H->>T: GET — the control, found by its marker
    loop each lower account, until one is shown to make
        L->>T: POST asking for the top's values (refused as a body: once more, plain)
        H->>T: GET what it made, by its marker
        H->>T: remove it, and GET again — is it gone?
    end
    L->>T: remove the control (collections of accounts)
    H->>T: GET — is the control gone? (where the removal was answered below 400)
    N->>T: remove the control, where the lower account did not
    H->>T: GET — is the control gone? (likewise)
    H->>T: remove the control, and GET again
    opt the catalog has a function that changes an account
        H->>T: POST — one more account, with a role known to be low, and GET it
        loop each function that changes (two at most), each lower account
            L->>T: PUT/PATCH that account, with the top's values
            H->>T: GET the account — does it show the top's values now?
        end
        H->>T: remove that account, and GET again
    end
```

| What | Holds |
|---|---|
| The top's values | the fields that tell the top's own entry from the lower account's and say what an account may do (a role, a level, an `is_admin`, a type of account); where only the top's entry is found, its values that read as administration; where neither, the highest of the specification's choices. Never an id, an owner, a secret, a time, a counter or a name |
| The plain body | each such field at a value known to be low (the lower account's own, `false`, the lowest choice), or left out where it is not required; a required one with no low value known is never sent plain |
| A finding | what the lower account made, read by the top account, holds the top's values (CWE-269); an account the top made low shows the top's values after the lower account sent the function that changes one (CWE-269); it made an account at all, or took a function marked for a higher role (CWE-862); the control is gone after the lower account (CWE-862) or a call with no session (CWE-306) sent the function that removes |
| A function that changes | `PUT`/`PATCH {collection}/{id}`, or one worded for changing or giving a role (`/users/{id}/role`, `/user/ubah/{id}`), with a stated body. A `PATCH` is sent the privilege fields alone, also where its specification offers none; another is sent its whole body from what the account shows. Only the account the run made for it is changed — never one that was there before, never the caller's own |
| A rule of the design | a permission rule of the approved design that names a `POST` marks it: the account of the rule's role makes the control and the accounts ranked below it are sent the function (for a rule that says who may not: that account, against one ranked above). The finding quotes the rule; the rule ledger says broken, held, or not tested and why |
| Not a finding | refused as the caller (401, 403, 404, 405): held. Refused as a body, or taken and not found: said, not judged |
| Asked | only a collection that came to a verdict counts for coverage, for "no longer observed" and for a retest's "fixed" |
| What it leaves | accounts are made on the target and each is removed again by the top account; one that could not be removed stays and is named in capitals, in the run and in the finding. Each has a made-up name, an address at `example.invalid` and a random password masked in every proof |
| Nothing unnamed | a POST is kept for the clean-up as soon as it is answered: a run that stops before it reads it back names it in capitals. One answered with a server error or not at all is looked for, and removed where found; it is never sent again |
| Nothing else | the only identifiers a removal is sent for are those of objects the run made and found again by their marker |
| A body that is refused | where the top account's body with every field of the specification is refused as a body, it is sent once more with the fields required and the account's name, address and password alone, and that is what the rest of the collection is sent |
| Bounds | 50 requests a collection, 200 a run, in the class's estimate |

## 8b. A recorded flow, run again with one thing wrong

`api/app/scanning/flows.py`, `flow_steps.py`, `api/app/flows.py`, `routers/flows.py`

Three stages, with a person between each and the next. The first and the
last are scans like any other: planned, approved, run.

```mermaid
flowchart TD
    R[A person records the flow in Chrome and uploads it] --> L
    L[Scan 1, both keys: the scan's browser walks it once<br/>every request asked of the scan's client first] --> C
    C[Kept: the chain — the requests that change something,<br/>and where each value came from] --> V
    V[A person reviews: must not be left out · only once ·<br/>settled value · what success looks like] --> A
    A[A person approves — never a token] --> P
    P[Scan 2 is planned: every request of every test is listed] --> T
    T[Scan 2, both keys: the engine repeats the chain] --> T0
    T0{Unchanged, does it end in success?}
    T0 -- no --> X[Said: cannot be tested this way. Nothing is tested]
    T0 -- yes --> T1[One test at a time, each a run of the flow to its end]
    T1 --> F{Did the run go through?}
    F -- no --> B[The flow is brought to its end as recorded]
    B --> T1
```

```mermaid
sequenceDiagram
    participant E as Engine (scan's client)
    participant T as Target
    Note over E,T: a once-only step, sent twice at the same instant
    E->>T: the flow up to that step — each value from this run's own answers
    Note over E: waits two intervals of the scan's rate
    par
        E->>T: the step
    and
        E->>T: the step
    end
    E->>T: GET what the step leads to — other figures than after one alone?
    E->>T: the rest of the flow, so that nothing is left half done
```

| What | Holds |
|---|---|
| A recording | plain steps only; a step that runs script refuses it; every address the target's own. What was typed is kept, but for a password |
| A walk's request | vetted by `admit_flow`: the target's own origin, never a logout link, and a method that changes something only with both keys |
| A value an earlier answer gave | is kept as (which request, where in its answer, under which name) — never as what it was. Taken as such only where it looks made up: a digit and some length, or long; a short number only where its place is named for an identifier |
| A plan | lists every request of every test, and what brings a run to its end if it does not get there. The run reads the list again and sends nothing else |
| A flow changed after its plan | learned again, reviewed again, approval taken back: the scan ends before it sends anything |
| "It went through" | the last answer of the run — the flow's last request, or the page *this run's* answer leads to — shows the reviewer's words. What an earlier run was shown says nothing |
| "Applied again" | read from the figures of the page the step leads to, not from a status: a refusal that answers 302 like a success is not a finding |
| What a run made | stays. The plan says how often the flow runs to its end |

## 9. The browser as a witness: script rules and script-sent forms

`api/app/scanning/render_page.cjs`, `api/app/scanning/render.py`,
`api/app/scanning/script_forms.py`, `api/app/scanning/input_tests.py`

The input tests send forms as a browser would. Two things a single-page
application does are not in its markup: the rules its script enforces, and
the request its script makes of a form. For both the scan's browser is asked
— and for neither does it send anything. What reaches the target is sent by
the scan's one client, as section 3 has it.

The browser is a witness to one more thing (`api/app/scanning/framing.py`):
whether a page that sets neither `X-Frame-Options` nor a `frame-ancestors`
is in fact drawn inside a frame of another site. In a scan that renders, up
to three such pages are each loaded in a frame of a page the browser's
driver writes into an empty tab — fetched from nowhere, of no site's origin,
so that to the framed page it is another site. Only the framed document is
fetched, through the scan's client. Chromium refuses a page that forbids
framing; one it draws is a finding of the security-headers check, filed
where the missing header is, and rated above Low only where the framed page
holds form controls and the session cookie is one a browser sends into a
cross-site frame (`SameSite=None`). A policy that names everybody
(`frame-ancestors *`) is left to the headers check: `*` does not name a page
of no site.

```mermaid
sequenceDiagram
    participant E as Input tests
    participant B as The scan's browser
    participant C as The scan's one client
    participant T as Target
    Note over E,B: a form its page's script sends (both keys)
    E->>B: capture(page, the engine's values, submit)
    B->>C: may I GET the page, its scripts?
    C->>T: GET (the scan's rules)
    B-->>E: the request the script made — stopped in the browser
    E->>C: that request, as captured
    C->>T: POST / PUT / PATCH (state-changing: both keys)
    Note over E,B: rules only a script knows
    E->>B: probe(page, valid values, the test values)
    loop each value
        B->>B: type it, submit with every way out closed
    end
    B-->>E: the values the page refused, and what it said
    loop each value the page refused
        E->>C: the form with that value
        C->>T: as any other test
    end
```

| What | Holds |
|---|---|
| A page the browser loads | is asked of the scan's client request by request, as in a rendering crawl: same origin, GET only, excluded paths, rate, budget, kill switch |
| A captured request | never leaves the browser: it is stopped where every request that is not a GET is. Only a description of it comes back |
| Sending it | is the engine's, through `ScopedHttpClient`: to the target's own origin only, with the scan's session (never the browser's cookie), refused without the destructive authorization — and not at all where the address the script sends it to is named for what it does |
| A probe | sends nothing at all: while a form is being submitted to see what its page does, every request the page makes is stopped (a GET too) and the browser's own submission is cancelled |
| "The page refuses it" | means: with the valid values the page sent its form, with this value it did not, and with the valid values again it did. A page that stops sending altogether has told nothing, and nothing is concluded |
| A value the page takes | is not sent for a script-rule test: there is no rule to ask the server to keep |
| Which forms a script sends | a rendering crawl says: a form that names no address and that a script of its page listens to for being submitted. A capture that finds the browser sending it after all (by GET, to its own page) has it tested by GET |
| A form answered with its own page | sent by GET to the page it is on and answered with that page as it stood: nothing shows the server reads it, and its rule tests are inconclusive, not "accepted" |
| The plan | counts the browser's page loads and their requests, and says in words what the browser will do |

Where each field of a captured request is, is found by value: the engine
typed a value of its own into every field, and the place in the body holding
it is that field's place. A field whose value is nowhere in the body — left
out, or changed on the way — is not tested, and the result says so.

That is also what makes a field without a name testable. A single-page
application's script often reads its controls by reference and builds a
request of its own; such a control has no name. The browser gives it a
handle instead — `#id` where its id is its own, `@label:…` by its
aria-label, `@placeholder:…` by its placeholder (each where no other control
of its form says the same), `@nth:3` by its place among its form's controls
— and types into it by that handle. The inventory lists the field under its
handle, the input-test designer plans tests for it, and where its value went
in the captured request is found by value as for any field. Nothing is ever
sent under a handle: it names a control of the page, not a part of a
request. What the page's HTML listed of such controls without a name gives
way to the browser's entries. A box of controls beside a button, in no form
at all, is read as a form its script sends, and submitted by pressing that
button — never one named for removing or undoing something.

A file field of such a form can be handed a small file the engine made, so
that the shape of the request an upload's script makes — where it goes, in
which part the file is, beside which fields — can be read
(`script_forms.capture_upload`). The browser stops that request like every
other. Sending anything is the file-upload class's, under both keys; it is
not yet handed that shape.

### Markup a page's own script writes

`api/app/scanning/dom_xss.py`, `api/app/scanning/xss_confirm.py`

The reflection check reads the server's answer. Two questions about it are
the browser's to answer, where a crawl rendered pages and so has one:

| Asked | When | What is loaded |
|---|---|---|
| Does a script placed in a reflecting parameter run? | for a reflection the check filed (six a run) | the page with a script in that parameter, made for the context it is written back in |
| Does the page's own script write a parameter into the document? | for the parameters the crawl saw a page take, and no reflection was found in (eight pages a run, two parameters a page) | the page with a script in the parameter, made once for `document.write` and once for `innerHTML` |

Both are GETs of the page, asked of the scan's client like any request of a
rendered page; only the document and its own scripts are fetched. The script
sets one variable in the scanner's own browser and does nothing else; the
value is in the address of one request and is stored by nothing. A script
that ran is a finding with high confidence. One that did not is no finding
and no claim that the page is safe: a value read from the fragment (the
route of a single-page application) and a sink that fires on a click are not
asked.

A third question is asked the same way
(`api/app/scanning/prototype_pollution.py`): **does the page's script let its
address set a property of every object?** Up to eight pages a run (each kind
of page once, the landing page first) are loaded twice — with
`__proto__[rs…]=1`, then with `constructor[prototype][rs…]=1`, in the query
and after the `#`, each under a made-up name of its own — and the browser
says which of those names `Object.prototype` holds afterwards. A name that is
there is a finding with high confidence (prototype pollution in the page);
which script of the page reads the property is a person's to find. The
property is set in the scanner's own browser, in a tab that is closed when it
has been read.

### An upload a page's script sends

`api/app/scanning/attacks.py` (`_script_upload`), `api/app/scanning/render.py` (`capture`)

An upload form with no address of its own is one its page's script sends. The
upload class (both keys) asks the scan's browser once for each kind of page
and form — for no more forms a run than the class attacks, which is what the
plan counts — as the input tests do for a form: the browser chooses a small
file of the scan's own in the form and submits it, and hands back the request
the script made — stopped in the browser, like every request that is not a
GET. The engine then sends its own
files through the scan's client to where the script would have sent one,
under the part names the script used and with the headers the script added
(never the browser's cookie). A script that sends the file to another site,
or not as `multipart/form-data`, is said in the stage's detail and not
tested.

### The calls a page's script makes, kept for the catalog

`api/app/scanning/seen_api.py`, `api/app/scanning/crawl.py` (`_add_rendered`),
`api/app/routers/specs.py` (`import_seen_api`)

An application drawn in the browser has no pages to read its functions from:
its scripts ask its API for what they show, and the attack classes that work
on functions (section 8, "The same, for the objects of an API") have nothing
to work on unless the application comes with a description. A rendering crawl
sees those calls go by. It keeps their shape, and a person decides what
becomes of them.

```mermaid
flowchart TD
    page[A page is rendered<br/>section 9] --> calls[The requests its scripts made:<br/>fetch, XHR — and the writes<br/>the browser did not let through]
    calls --> shape[Kept by shape: method, path,<br/>names of query parameters]
    shape --> scan[(On the scan: a recording<br/>without values, 400 calls at most)]
    scan --> person{A person sends them<br/>to the Function Catalog}
    person -- no --> rest[They stay on the scan]
    person -- yes --> catalog[(Functions the catalog does not hold yet,<br/>each *pending*)]
    catalog --> approve{A person approves<br/>a function}
    approve -- yes --> tested[A later scan may be scoped to it]
    approve -- no --> untouched[Nothing is ever sent to it]
```

| What | Holds |
|---|---|
| What is kept of a call | its method, its path, the names of its query parameters. The scan's own secrets are masked in the path |
| What is not kept | any value of a parameter, any body, any header, anything of an answer |
| Who a function is for | is not guessed. A browser sends its session to what is public too, so "the scan was signed in" says nothing: a proposed function has no role until a person gives it one |
| A call that would change something | is never sent by the scan's browser (section 9). That the script tried it is kept, as a function whose body nobody has seen |
| Which requests count | those a script makes for data, to the target's own origin. A page it navigates to, a script file, a picture, another origin: not kept |
| Two orders | `/orders/17` and `/orders/18` are one function, `/orders/{id}`: the calls are read by the parser a person's own recording is read by |
| Sending them to the catalog | asks nothing of the target and tests nothing. A function the catalog holds already — from a description, a recording, an earlier scan — is not added again |
| Testing | only a function a person approved, by a scan a person approved: the scan proposes, a person approves, the engine sends |
| A view in the fragment | is opened where the page links to it (`#/orders`) or names it by its router's attribute (`routerLink="/orders"`, on a page whose anchors show that its views are kept in the fragment), or its script's router lists it: forty views a page at most. A view may ask for fifteen requests beyond what the document has left of its sixty, out of 450 for all views of a run. What the view asks the API for is seen like any other call, and kept with the view: the names of the parameters it sent |
| A view's own parameter | (`#/search?q=`) is read by the page's script alone and never reaches the server. Up to six views a run are opened with a script in one parameter each — first one the view sent to a function named as the view is, then the ones fewest views send — and the browser says whether it ran. That load lets the application read its API, since it draws the view from it; a write is refused as always |
| Signed in or not | the crawl's browser starts each page with what a browser sign-in left in the page's storage (section 10). A target signed in to by a replayed request has a signed-in client and a browser that is a visitor: the views of an account are opened as such only with a browser sign-in |
| What it does not see | what a script calls only after a click or a form being filled in, and the views nothing on the page names (a menu that is built when it is opened); the fields of a body; the operations of a GraphQL API, which all go to one address |

## 10. Signing in

`api/app/scanning/auth.py`, `api/app/scanning/transport.py`,
`api/app/target_auth.py`

A target has one login, and each of its further accounts (section 8) has one
of the same shapes. A login is a **method** and, beside it, up to four things
it **carries**.

| Method | What the scan does |
|---|---|
| None | asks as a visitor |
| Request header, session cookie, API key | sends what was pasted on every request to the target's own origin |
| Username and password | replays the sign-in — an HTML form or the JSON call a page makes; two pages; a one-time code — and carries the cookie or the bearer token it is answered with |
| Sign in with a browser | has a browser of its own sign in (below) |
| HTTP Digest | answers the target's Digest challenge on each request |
| Client certificate only | presents the certificate, and nothing else |

| Carried beside it | What the scan does |
|---|---|
| A client certificate | presents it on every connection to the target's own origin |
| A signing rule | signs every request to the target's own origin |
| A refresh address | renews a token before a whole sign-in is tried |
| A code a person types | waits, at the sign-in, for a person to type the code on the scan's page |

Every secret of these — a password, a pasted token, a refresh token, a
signing secret, a certificate's key and its passphrase — is kept in one
encrypted document on the login (`auth_secret_enc`, `app/crypto.py`), comes
back from no route, and is masked in the request log, in findings and their
proof, in screenshots and in what a model is shown. What is not secret is
kept as the login's settings and shown: a signing rule without its key, and
of a certificate what it says of itself (subject, issuer, end, fingerprint).
A plan made before any of it changed is stale: a login's fingerprint is its
method and the moment it was last saved (`plan_basis.py`), and every one of
these is saved with the login.

Not built: NTLM and Kerberos (below), WebAuthn and passkeys, a CAPTCHA, and a
proxy or tunnel per target — which would undo the pin of a connection to the
vetted address (section 3).

### A token renewed

`auth.py` (`AuthSession.refresh`, `refresh_due`), `transport.py`
(`_session_guard`, `_log_in_again`, `_refresh_context`)

A sign-in that is answered with an access token is often answered with a
refresh token beside it; a token pasted for the target may be given one too.
With a **refresh address** set, the scan renews the session with one request
where it would otherwise sign in again — or, for pasted credentials, where it
would have ended.

```mermaid
flowchart TD
    a["Before a request:<br/>does the token say it ends<br/>within a minute?"] -->|yes| r
    b["An answer that says<br/>logged out (401, the login page)"] --> r
    c["The logged-in check<br/>no longer passes"] --> r
    r["POST the refresh address:<br/>grant_type=refresh_token,<br/>the refresh token, the fields<br/>the settings name"] --> ok{"An access token<br/>in the answer?"}
    ok -->|yes| n["It is what the scan sends now;<br/>a new refresh token replaces the old;<br/>both are masked, and so are the ones they replaced"]
    ok -->|no| f["As without a refresh address:<br/>sign in again where the login can,<br/>else the session is lost"]
    n --> again["The request that showed it<br/>is sent once more<br/>(not one with a body)"]
```

| What | Holds |
|---|---|
| The request | the standard OAuth2 form (`grant_type=refresh_token`), or the same fields as JSON; the refresh token under the name the settings give it. It carries the session's cookies where the address is the target's own, and never the access token it replaces |
| Where it may go | it is a request of the login: vetted, counted, paced and logged like one. To the target's own host — or, for an address elsewhere (an identity provider), to a sign-in host the login's settings name, over https, and only that one address. The target's extra headers do not go there. For a target reached over https the refresh token is never sent over plain http, wherever the address is |
| When | a token within 60 seconds of the `exp` it states; an answer that says logged out; a logged-in check that fails. A refresh that renewed nothing is not tried again for the same expiry, and an address that failed twice in a row is not asked until a sign-in brings a new refresh token |
| A pasted header | goes on as it was written, with the new token where the old one stood (`Bearer <token>`, or the token alone) |
| A path that answers 401 to everyone | is renewed for once, found to answer the new token the same way, and left alone after that |
| Not covered | a session renewed by a cookie alone (no refresh token in a body), and a browser sign-in's token |

### A client certificate

`api/app/scanning/client_cert.py`, `transport.py` (`_certificate_for`,
`KeptConnections`), `render.py`

For a target that takes no connection without a certificate it knows. The
certificate (PEM, with intermediates), its key and the key's passphrase are
checked when they are saved: the key must be the certificate's own and the
certificate must not have ended.

| What | Holds |
|---|---|
| Where it is presented | on every connection of the scan's client to the target's own origin — scheme, host and port — over https: its requests, the sign-in, the logged-in check. Nowhere else: not to a sign-in host, not to the same name on another port |
| The pin | is as it was. The connection goes to the vetted address with the target's name in `Host` and SNI, and the target's own certificate is verified against that name as before |
| A kept connection | belongs to one certificate. A request that presents another, or none, opens its own |
| The key | is used in memory. The TLS library reads it through a file that exists in memory only (`memfd`); where that is not to be had, through a file of this user's alone, removed at once |
| A further account | presents its own certificate where it has one, else the target's — which is how a connection to this target is made at all |
| Sent as nobody | still presents the target's certificate where it rides beside another method (it opens the door; the method says who came through). Where the certificate *is* the method, a request as nobody leaves it off, and an account without one of its own is not sent with it: otherwise "nobody reaches this" would be asked as the certificate's account. Such a request that gets no answer does not count towards "the target stopped answering" |
| The scan's browser | presents it too (crawl, script rules, a browser sign-in). The certificate reaches the browser's process on its standard input and is in no file of it |
| Nuclei and ZAP | are **not started**. An engine makes its own TLS connections through the scope proxy, which cannot present a certificate for it, and without one it would test something else than the scan does. The plan says so before it is approved; the engine's coverage says "not run" with that reason, and the scan is partial for it. A retest of a Nuclei finding on such a target is inconclusive for the same reason, never "fixed" |
| A TLS probe | (the certificate and protocol checks) presents none: it reads what the target shows before it asks for one |

### HTTP Digest

`api/app/scanning/digest.py`, `transport.py` (`_egress_send`)

A user name and a password that are never sent: the target answers 401 with
a challenge, and each request answers the challenge with a hash (RFC 7616,
and RFC 2617 before it). Computed with the standard library.

| What | Holds |
|---|---|
| A challenge | is answered by sending the same request once more. The first was turned away before anything was done with it, so one with a body is sent again as well. Both are in the request log |
| After it | each request carries its answer in advance, with the counter one higher, until the target says the nonce is stale and names a new one |
| Refused | a 401 to an answer made with the nonce the target itself just named is the target not taking the credentials: it stands, and at the sign-in it fails the scan |
| Verified | when an answered request is taken. The sign-in asks the logged-in check where there is one, else the target's own address once; an address that never asks leaves the session "not verified", and says so |
| Supported | MD5, SHA-256, SHA-512-256 and their `-sess` forms; `qop=auth` and none; a hashed user name; `opaque`. Not `auth-int` alone. Held against the examples of RFC 7616 (3.9.1) and RFC 2617; the RFC's own SHA-512-256 example cannot be reproduced by an implementation that follows its text (erratum 4897) |
| The engines | run without the Digest credentials — they can be handed a header, not a computation — and their coverage says so. The scan's browser's reads carry the answer the client computed for them |
| NTLM and Kerberos | are not built. Neither can be done with what the project already depends on: NTLM signs a connection rather than a request, which the client's own connections (one per request with a body) do not fit, and Kerberos needs a ticket from a domain. No dependency was added for them |

### A request signed as it leaves

`api/app/scanning/signing.py`, `transport.py` (`_as_sent`)

Some APIs take no request without a signature computed over the request. A
login may be given a **signing rule**: choices from a fixed menu, not code.

| Setting | Choices |
|---|---|
| Algorithm | `hmac-sha256`, `hmac-sha512` |
| Parts, in the order chosen | `method` (upper case), `path` (as sent), `query` (as sent, without `?`), `body_hash` (SHA-256 of the body, hex), `timestamp`, `nonce` (32 hex digits, new for each request). At least one, each once |
| Separator | `newline`, `none`, `pipe`, `colon`, `ampersand`, `space` |
| Signature header | a header name; the signature as `hex` or `base64`, after an optional fixed prefix |
| Timestamp | its header (required when it is signed), as `unix`, `unix_ms` or `iso8601` |
| Nonce | its header (required when it is signed) |
| Body hash header | optional: the body's SHA-256 in a header of its own |
| Secret | text, or `hex` or `base64` to be decoded into the key. At least 8 bytes |

The signed text is the parts' values joined by the separator; the signature
is its HMAC under the secret.

| What | Holds |
|---|---|
| When | last: after the address, the headers and the body of a request are settled and after it was vetted. The rule adds headers and nothing else, so what the scope checks saw is what is sent. A request that is refused is not signed |
| Which requests | every request of the scan's client to the target's own origin — checks, crawl, sign-in, each of a pair sent together (its own nonce). Not one sent as nobody, and not one to another origin |
| Refused when saved | a rule that names nothing to sign; anything outside the menu; a header that routes a request (`Host`); two uses of one header; and a rule whose fixed text holds the secret — as written, as hex or as base64 — since that is the one way such a rule could send it |
| A further account | signs with its own rule where it has one, else with the target's |
| The scan's browser | has its reads signed by the client. A write it sends with a body of its own (a recorded flow's) cannot be signed where the rule signs the body: it leaves unsigned, and is counted |
| The engines | run without the signature, and their coverage says so: what they report is what an unsigned client reaches |

### A sign-in that waits for a person

`api/app/scanning/code_wait.py`, `auth.py` (`person_code`), `transport.py`
(`wait_for_code`), `render_page.cjs` (`codeFor`), `routers/scans.py`
(`POST /scans/{id}/sign-in-code`)

A code sent by SMS or e-mail cannot be computed from a secret on file. A
login whose settings say **the code comes from a person** makes the run stand
still where the code is asked for, until someone types it on the scan's page.

```mermaid
sequenceDiagram
    participant R as The run (executor)
    participant T as Target
    participant D as Database
    participant A as API
    participant P as A person, on the scan's page
    R->>T: the user name and the password
    T-->>R: a page that asks for a code (and the target sends one to the person)
    R->>D: progress: waiting for a code, as which account, until when
    A->>D: reads the progress
    A-->>P: "Waiting for a sign-in code"
    P->>A: the code (a person who may run scans; never an API token)
    alt the API runs the scan itself
        A->>R: handed over in memory
    else a worker runs it
        A->>D: left encrypted in scan_code_offers
        R->>D: the next poll takes it and deletes the row
    end
    R->>T: the code
    T-->>R: the session
```

| What | Holds |
|---|---|
| Which logins | a form or JSON login with a named code field, and a browser login: the scan's browser asks when a page shows a field for a code, or where a recorded login typed one. Only where the settings say so — a page with some field named "code" is not a reason to stop a scan and wait |
| The wait | is bounded: `RS_SIGN_IN_CODE_WAIT_SECONDS`, ten minutes unless set otherwise. With no code by then the sign-in fails, and the scan fails as with any refused sign-in |
| A code turned down | where the page asks for the code again (an HTML form shows its field again, or so does a page the scan's browser looks at), the person is asked again, with a new wait, and the scan's page says the last code was not accepted (`waiting_again`). Three codes in all; then the sign-in fails and says so. A JSON login and a recorded login send the one code they were given, and a code computed from a secret is never sent twice |
| What ends it sooner | what ends a run: the kill switch, a stop of the scan, a withdrawn authorization, an executor that shuts down, and the scan's own time limit, which goes on running. Nothing is sent while it waits |
| Who may type it | a signed-in person with the right to run scans, of an organization that may see the scan. An API token is refused. A scan that is not waiting takes no code |
| The code | is never written to the audit log (which says who entered one, and for which account), the request log or the process log. On its way to a worker it stands encrypted in `scan_code_offers` until the worker's next poll, which deletes the row; a row nobody took goes with the scan, or after fifteen minutes. In the run it is held for the login it was typed for, masked in that login's log lines, and dropped |
| Again | the scan asks again whenever it signs in again: after a lost session, and once for each further account that signs in this way |
| Left out | the checks that open a second session of an account (session handling, wrong sign-ins, signing in again after a write) leave such an account out, and say so: each would wait for a person, and a wait nobody answered would read as an account that was locked |
| Not here | *Test login* and a retest do not wait: a login that needs a person says so there. A scheduled scan of such a target needs someone at hand, which its plan says |
| Not covered | a CAPTCHA (a person would have to be shown the page), a push approval, a passkey |

### Signing in with the scan's browser

`api/app/scanning/auth.py`, `api/app/scanning/transport.py` (`admit_login`),
`api/app/scanning/render_page.cjs` (`login`), `api/app/scanning/login_steps.py`

A form login is replayed by the scan's client. A login that needs a browser
is signed in to by one — started for the login and gone when it is done — and
what comes back is a session for the client to carry.

```mermaid
sequenceDiagram
    participant C as The scan's one client
    participant B as A browser, for the login
    participant T as Target
    participant I as Sign-in host (if named)
    C->>B: sign in: the login page, the user name, the password, a code
    loop each request the pages make
        B->>C: may I? (method, address)
        C-->>B: yes — the target's own host, or a named sign-in host
        B->>T: through the login's scope proxy
        B->>I: …or to the sign-in host
    end
    B-->>C: the target's cookies, the Authorization header its pages send
    Note over B: closed
    C->>T: the logged-in check, with that session
```

| What | Holds |
|---|---|
| A request of the login | is asked of the scan's client first (`admit_login`): kill switch, window, excluded paths, rate, budget; any method — signing in is authorized; the target's hosts and the login's sign-in hosts, nothing else |
| A sign-in host | is in the login browser's scope only, and only while it signs in. The scan's own scope is unchanged: a check that asks for it is refused |
| What is written down | the address of each request without its query; never a body. The password, the code and the session are masked everywhere, as for any login |
| The session | the cookies of the target's own host and a bearer token its pages sent; verified by the logged-in check the scan's client then makes itself |
| A code | from the secret of an authenticator, typed where a page shows a field for one — or, for a login whose code a person types, asked for at that moment and waited for (above) |
| A client certificate | the account's own, presented by what sends the browser's requests |
| A recorded login | plain steps only, checked when it is saved; a step that runs script refuses it; typed secrets are placeholders |
| Lost | the session is signed in to again, by a new browser, within the same bounds as a form login |

### What the sign-in asked: an authorization request, read

`api/app/scanning/signin_flow.py`, `api/app/scanning/render.py`
(`_trace_login`)

A browser login often passes through a single sign-on. Each of its requests
is vetted by the scan's client, and there — not in the page, not in the
browser — a **trace** is written: where the request went, without its query,
and the *names* of the query's parameters. No value is kept, but for what
`response_type` asks for, as words of the protocol (`code`, `token`,
`id_token`). Only requests to the target's own host and to the sign-in hosts
the login names are admitted, so nothing else is in a trace.

| Read off the trace (session handling, nothing sent) | A lead where |
|---|---|
| An authorization request — one with `response_type` and `client_id` | it carries neither `state` nor `code_challenge`: nothing ties the answer to the browser that asked |
| | its `response_type` asks for a token: the implicit flow |
| | it asks for a code without `code_challenge`, and the page's own script then sends a POST to a token endpoint: a client that runs in the browser, without PKCE |

With both keys, and only where the authorization endpoint is on the target's
own host, the request is asked twice more — by GET, **with no session** and
with `prompt=none`, so that no code can be issued, and with a state of the
scan's own: once with `redirect_uri` at another host (the callback
listener's where one is configured, else a name that cannot exist), once at
a path beside the client's. A redirect that leaves for the address it was
handed is the finding (another host) or a lead (a path beside the
client's); it is judged by where the redirect leads and is never followed.
An endpoint that shows its own login to a request without a session says
nothing either way.

### What the page kept in its storage

`render_page.cjs` (`readStorage`, `openTab`), `auth.py` (`_take_storage`), `render.py`

An application built by script often keeps its token in the page's storage
and looks there first. The session the scan carries (a cookie, a bearer
token) makes its requests signed in; the scan's *browser* would still open
such a page signed out, and a crawl would find the way to the sign-in and
nothing behind it. So the login browser hands over the storage too.

```mermaid
sequenceDiagram
    participant C as Scan client
    participant L as Login browser
    participant B as Scan's browser (crawl, script rules, script-sent forms)
    participant T as Target
    L->>T: signs in
    L-->>C: cookies, bearer token — and localStorage and sessionStorage of the page it ended on
    Note over L,C: only where that page's origin is the target's own; 40 entries, 16 KiB each, 128 KiB in all
    C->>B: started with them
    B->>T: opens a page of the target's origin
    Note over B: before the page's own scripts run, each entry the page does not hold is set
    C->>B: after a new sign-in: the new ones, set over the old in the next page opened
```

| What | Holds |
|---|---|
| Whose storage | the target's own origin — scheme, host and port. A login that ends elsewhere hands over none, and the login says so |
| Where it is kept | in memory, with the session, for the run; in the browser's own configuration file (this user's alone, gone with the browser). Never in the database |
| Masked | each value, and each text without a space inside a value that is a JSON document: wherever a cookie is masked — the request log, findings, screenshots, a model's input |
| A page's own value | wins: an entry is set only where the page holds none, so an application that renewed its token keeps it |
| IndexedDB | is not read. Where the page has a database, the login says that a session kept there will not reach the scan's browser |

## 11. ZAP, attacking

`api/app/scanning/zap.py` (`Active`), `api/app/scanning/zap_rules.py`,
`api/app/scanning/attacks.py` (`requests_of`), `api/app/scanning/runner.py`

A passive ZAP run walks the site and reads. An active one — both keys — is a
different plan for the same engine: nothing is walked, and what is attacked
is decided before ZAP starts.

```mermaid
sequenceDiagram
    participant R as Runner
    participant C as The scan's one client
    participant Z as ZAP (behind the scope proxy)
    participant T as Target
    R->>C: read the pages of this run (GET)
    C->>T: each page, once
    R->>R: one request per page, form and link — by the attack classes' rules
    R->>Z: plan: those requests, the vetted rules, no spider
    Z->>T: each handed request, once (requestor)
    loop each vetted rule, each parameter
        Z->>T: the request with an attack value in that parameter
    end
    Z-->>R: report: alerts per address and parameter
    R->>C: the logged-in check, once more
```

| What | Holds |
|---|---|
| Whether ZAP attacks | the plan says (`zap_active`), and only a plan made with both keys can; the engine refuses an active run without the destructive authorization, and the scope proxy refuses a POST without it |
| What ZAP attacks | the requests it is handed — no spider. A login, an upload, a logout, an excluded path and anything named for what it does are not among them |
| Where a value is written | the parameters of an address and of a body; not the path, a header or a cookie |
| Which rules | every rule off, then the vetted list on, by id, frozen into the plan; the "never" list is on no list that runs |
| The host, the port, the window, the kill switch | the scope proxy's, as for a passive run. Inside HTTPS it sees the host, not the path: the list of what to attack and the excluded paths bind ZAP through its own plan |
| A finding | per address and parameter, under the parameter's own name: the same fingerprint as a built-in class's finding of the same weakness there |
| The session | asked about again when ZAP is done; lost, the run is partial and says why |

## 11a. What an application does with input, and what it serves

`api/app/scanning/write_tactics.py`, `xml_entities.py`,
`prototype_pollution.py`, `prompt_canary.py`, `resource_limits.py`,
`serialized.py`, `storage_names.py`, `attack_values.py` (`lint_fixed`)

Three kinds of test, by what it takes to run one. None is a class of its
own: each belongs to the check or the class it extends.

```mermaid
flowchart TD
    plan["A plan that includes<br/>the injection probes"] --> keys{"Both keys,<br/>and a plan that attacks?"}
    keys -- no --> read["Read-only: a list's page size<br/>(three GETs a parameter)"]
    keys -- yes --> choose["Choose the places that take a write:<br/>POST forms of the pages attacked,<br/>bodies the pages' scripts sent,<br/>approved functions that write"]
    choose --> left["Left alone, each with its reason:<br/>a login, an upload, a token, a password,<br/>an address named for what it does,<br/>an excluded path, past the bound"]
    choose --> prompt["A function marked<br/>'takes a prompt': four requests"]
    choose --> whole["A body as a whole:<br/>XML — one external entity<br/>JSON — one prototype member"]
    choose --> field["A text field of a body:<br/>template arithmetic;<br/>a path, where it names a file"]
    prompt --> back["Functions that were written to<br/>are sent back what they held"]
    whole --> back
    field --> back
    back --> heard["Callbacks are given their time<br/>and reported"]
```

**With both keys** (the state-changing tier of the injection probes; only in
a plan that holds an attack class the deployment runs, so a plan with both
keys for its input tests or a listed mutation alone sends none of it, and
neither does one whose every class the Rules of Engagement leave out):

| Tactic | Where | Sent | What counts as shown |
|---|---|---|---|
| `template.body` | a text field of a form, a JSON or a multipart body | one multiplication in four template syntaxes; once more with other numbers | the product of two numbers the engine chose, and another product for the others (the arithmetic oracle) |
| `traversal.body` | such a field, where it names a file | a path that climbs to `/etc/passwd`, then to `win.ini` | the file's own first lines, and not in the answer to the field's own value (the proof-file oracle) |
| `xml.entity_file` | a body that is XML: a function whose specification states one, a request a page's script sent with one | the document with one external entity that names a proof file, referred to where its first text stood | the file's first lines in the answer |
| `xml.entity_callback` | the same | the document with one external entity that names the callback listener | a request at the listener for the engine's own token |
| `prototype.property` | a JSON body | the body with one member added — `__proto__`, then `constructor.prototype` — holding a made-up property, then the body again without it | the property, with its marker, on an object of the second answer. Answers indented by the number of spaces the member asked for are a **lead**, and are set back |
| `prompt.canary` | the field a prompt goes in, of a function a person marked *Takes a prompt* | a plain question, then three fixed instructions (plainly, behind "ignore previous instructions", inside a document to summarize) that ask for two made-up words joined into one | the joined word in an answer, which is in none of the texts sent. Followed inside the document: a finding. Followed only when asked: a lead |

Each request does what the form or the function does. A function is sent a
valid body first (once a run, for every class), and what its path showed
before is sent back when the tactics are done. Where a server takes the
prototype member, the made-up property stays on its objects until the
process restarts: the plan says so in capitals to whoever approves it.

**The upload class** (both keys) asks three more things of an upload form: an
SVG image and a small XML document whose one external entity names the
callback listener, where the form's file field takes such a file and a
listener is configured (a request at the listener means something opens
uploads with a parser that resolves entities); a form its page's script sends
(section 9); and, where files were taken and none was found served again, a
lead that says so — *taken; where it went was not found* — in place of
nothing.

**Read-only, measured and never loaded**:

| What | Where | Asked | Reported |
|---|---|---|---|
| A list's page size (`limit.page_size`) | a query parameter named `limit`, `per_page`, `size`, `page_size`, `count`, `top` or `first` | as it is, with ten times that size, and once with 100,000: three GETs, one answer each, cut by the client at its usual limit for a body | far more items than its usual page (1,000 or more, or more than is read of an answer): a finding. Ten times the page and all the list has: a lead |
| GraphQL depth | an endpoint whose schema is known, along a field that leads back to its own type — through objects, and through lists asked for one item (`first: 1`, `limit: 1`). Along a list that cannot be asked for fewer items, twelve levels would be its items to the twelfth power: not sent, and the stage says so | a shallow query, then one nested 12 deep | answered without an error, as the shallow one: a finding (a lead where the data ended before the depth) |
| GraphQL aliases | the same endpoint | `__typename` under 100 aliases, once | all 100 answered: a finding |

Nothing is repeated to look for a missing rate limit: that is found by
sending requests, and that is load. The GraphQL queries go by GET where the
endpoint answers one, by POST only with both keys, as that check's other
queries do.

**Read off what the target already served** — nothing is sent for these:

| What | Read from | Reported |
|---|---|---|
| A serialized object handed to the visitor | the cookies a page sets, its hidden fields, the parameters of its address and of its links | a lead that names the place and the format — a Java serialized object, a PHP serialized value, a Python pickle, an ASP.NET ViewState with nothing after its object (a ViewState is read to its end as the format defines; 20 or 32 bytes after it are its MAC) — never the value, and never by sending a changed one |
| Storage addresses | the page and the target's own scripts: Amazon S3, Google Cloud Storage and Azure Blob Storage, by the shape of their hosts | once, as information, and kept as facts of the run (`storage`). Nothing is asked of a bucket: that is another party's server |
| A name that leads nowhere | the hosts under the target's own registered domain that a page links to or loads a script from | a lead for each that does not resolve (possible subdomain takeover), with the command that tells an alias of something gone from a record that is gone |

A name is *looked up*, by the resolver the scan asks before every request;
no request is sent to it. The egress policy decides connections, and the
client looks a name up before it asks the policy at all: a lookup is within
the rules as written. It is still held to less: names under the target's own
registered domain only, each once, twenty a run.

**The values are the engine's.** The entity declarations, the two prototype
members and the instructions are constants of the code, each held to a rule
that admits its one shape (`attack_values.lint_fixed`): one external entity
that names one of the two proof files or the listener; a member that holds
one made-up property and the indentation; an instruction written with a
fixed list of words that asks for the joined word and nothing else. Nobody
adds to them — not an administrator, a definition package or a model — and a
plan's fingerprint is the same for all of them, as for every constant of the
code. The paths the traversal tactic writes are the set's `traversal.file`
values, which the fingerprint does carry.

## 12. What a finding keeps as proof

`api/app/scanning/exchanges.py`, `api/app/scanning/transport.py`,
`api/app/scanning/runner.py` (`keep`, `_keep_proof`), `api/app/scanning/retest.py`

Nothing here sends anything. It is what is kept of what sections 2 and 3
already sent.

```mermaid
flowchart TD
    sent[A request is answered<br/>section 3] --> ring[The client remembers it:<br/>the last 48 of the run, in memory]
    ring --> found{A check reports<br/>a finding}
    found -- it names its proof --> named[proof, and what it was compared with]
    found -- it names none --> last[the check's last request<br/>at the finding's address,<br/>else the cached page it read]
    named --> mask
    last --> mask[Masked: session headers by name,<br/>then every account's secrets as they were<br/>when it was sent and as they are now,<br/>then the shared redactor]
    mask --> cut[Cut to size]
    cut --> store[(finding_exchanges:<br/>three a finding, 24 MiB a scan,<br/>the newest scan's replace the older)]
    retest[A retest] --> mask
```

| What | Holds |
|---|---|
| What is remembered | the last 48 exchanges of a run, an answer cut to 256 KiB; gone when the run ends |
| A login | is never among them: the requests that sign in go another way and are not remembered |
| A finding of a check that named nothing | is given a request only if that check made one at the finding's address since it began, or read that page from the run's cache — never another check's request |
| Masking | happens before the row is written, with the client's whole mask (section 8's accounts included); a header that carries a session is masked whatever it holds |
| An engine's finding | ZAP's carries the request and answer of ZAP's own report; Nuclei's carries none from a scan |
| A screenshot | only where the project keeps them; taken by the scan's browser of a page it already has, with password fields and the run's secrets blanked in the page first |
| A model | is shown none of it |

## 12a. A retest: one finding asked again

`api/app/scanning/retest.py`, `api/app/scanning/retest_accounts.py`,
`api/app/scanning/retest_plans.py`, `api/app/retests.py`

A retest sends traffic, so it is held to what a scan is held to: the target
passes the gate when it starts, every request goes through the scan's client
(section 3) at the target's rate, shared with everything else this process
sends there, the kill switch stops it, and it does not start while a scan
runs on the target (a scan approved meanwhile waits for it). Who retests a
finding depends on what found it.

```mermaid
flowchart TD
    f[A finding] --> who{What found it}
    who -- a check that only reads,<br/>a Nuclei template --> run[Its check or template run again<br/>where the finding was seen]
    who -- a check that asks<br/>as an account --> acc[The accounts it names signed in;<br/>what it was filed for asked again]
    who -- a passive ZAP alert<br/>a built-in check covers --> zap[That built-in check<br/>at the finding's address]
    who -- a class that changes<br/>the target --> plan[A plan of that class alone,<br/>aimed at the finding's place]
    who -- a person, or nothing<br/>the engine can ask --> hand[A person retests by hand<br/>and records it]
    run --> seen{Seen again?}
    acc --> seen
    zap --> seen
    plan --> approve[Approved by a person,<br/>never a token] --> scan[Runs as a scan:<br/>gate, both keys, kill switch] --> seen
    seen -- yes --> reopen[Reopened]
    seen -- no, and it could look --> close[Closed]
    seen -- it could not look --> back[Back where it was,<br/>and why]
    hand --> moves[Its outcome moves the finding<br/>as a person may move it]
```

| What | Holds |
|---|---|
| The engine's retest | a budget of 60 requests, or 150 for an account check, which signs several accounts in first; the finding's own parameter or path, not the whole probe list |
| An account check's finding | the page asked as its owner (twice, and the owner's home page) and as the account it was served to; the object asked as the other account; the design rule it quotes; the part of the session check it came from. An account the finding names that cannot sign in: inconclusive, and the retest says which |
| A passive ZAP alert | asked again without ZAP where a built-in check covers its rule (`runner._ZAP_REPEATS`: headers, cookies, CORS, banners), and judged by that check. Another alert, and one of ZAP's active scan, is a person's |
| A plan | one class, the finding's, aimed at its place (`plan["retest_of"]`): a parameter of a page or a form, a path segment, a cookie or a header, or one function of the catalog (a Focus plan of it). Nothing else is attacked; the base address, guessed sign-in pages and the tests of the target's own sign-in are left out. Made only where the project has destructive testing granted, and approved like any plan |
| A plan's outcome | written when its scan ends: the class reported the finding again — reopened; the class attacked the place to its end and did not — closed (the judge of "no longer observed", `findings_scope.could_reobserve`); rejected, stopped, or the place not reached — nothing moves |
| No plan | a recorded flow (tested whole), the tests of the target's own sign-in (run together), a body a page's script sends, a GraphQL mutation: each says why, and is a person's |
| A retest by hand | the outcome, what was done (masked as a person's words are) and up to five files, attached to the finding and marked as the retest's; triage rights and a person, never an API token |
| The record | every retest is a row of `finding_retests`: its kind, outcome, who, when, the finding's state before and after, and a plan's scan |
| A round | the findings chosen (those whose fix is claimed, of a project or a target; a report's still open; or a hand-picked set), 200 at most. The engine's are retested one after the other, waiting at most 30 minutes for a scan of a target to end; plans are made and wait; the rest are a person's. `GET /api/retest-rounds/{id}` holds what a report of the round needs, and a report's JSON export repeats it under `retest_rounds` |

## 13. What a report carries: established findings, and leads

`api/app/triage.py` (`is_lead`), `api/app/reporting/dataset.py`,
`api/app/sarif.py`, `api/app/scanning/zap.py` (`_filed`, `noted`)

Nothing here sends anything either. It is what becomes of a finding once it
is stored — and of what an engine said that is not stored as one.

```mermaid
flowchart TD
    said[An engine says something] --> zap{ZAP's own "information, no risk",<br/>digits that could be a date,<br/>error words in a text document}
    zap -- yes --> noted[Listed with the run:<br/>*noted, not filed as findings*]
    zap -- no --> stored[(A finding is stored: open)]
    stored --> sure{The engine was sure<br/>(high confidence),<br/>or a person wrote it}
    sure -- yes --> est[Established]
    sure -- no --> lead[A lead]
    lead --> person{A person looks at it}
    person -- confirms, accepts its risk --> est
    person -- false positive --> record[Kept as a decision:<br/>part of the record, not a finding]
    est --> report[The report's body, its figures,<br/>its risk rating, its compliance tables,<br/>the tracker, SARIF with a level]
    lead --> apart[Listed apart: a section of the technical report,<br/>a sentence in the executive one,<br/>SARIF kind *review*, counted in nothing]
    apart --> high{Rated High<br/>or Critical}
    high -- yes --> described[Described there as a finding is,<br/>marked *Unconfirmed*: still counted in nothing]
```

| What | Holds |
|---|---|
| A lead | a finding that is open, below high confidence, and not written by a person. Nothing else is one |
| What makes it a finding | a person's decision on it: confirming it, accepting its risk, assigning it — or a later run whose check is sure of it: a finding seen again by a check that shows what an earlier one suspected takes that check's title and confidence (`runner.py`, `_refresh`). Seen again by a check that is less sure, it keeps what it had |
| A report | counts what is established. Its totals, severities, risk rating, weakness ranking, compliance tables and the OJK annex do not move for a lead |
| Where leads are shown | a section of their own in the PDF and Word technical reports (reference `LEAD-001`…), how many in the executive report and the closure letter, `leads` in the JSON export, `leads.json` in the audit pack. The tracker exports hold none |
| A lead rated High or Critical | is described in the technical report as a finding is — its evidence, the request and answer kept, the fix — under the leads, marked *Unconfirmed*; the executive report says how many there are. It moves no total, rating or compliance table: a reader meets the worst thing a scan saw without it being counted as proven |
| Attack paths | a finding a follow-up reached (`scanning/followups.py`) says in its evidence what an earlier test of the same scan had learned. The technical report lists those findings in a section of their own, each with what led to it; a report with none has no such section |
| Steps to see it again | under a finding's kept request and answer, the technical report gives the same requests as numbered commands (`exchanges.steps`), masked as the proof is: a session that was masked stays masked |
| SARIF | a lead is a result of kind `review` with level `none`, in a report and from the CI endpoints: a job that fails a build on `error` does not fail on a lead |
| A lead the newest scan no longer reports | is in no list of a report. It stays in the application until someone closes it |
| A delta | against a report made before leads were set apart says which of that report's open findings are leads now, and counts them with what left the open set |
| In the application | every list says which findings are leads, and the queue can show them alone. A client viewer sees them too, marked: they are not hidden from anyone who may read findings |
| What ZAP notes | is on the scan (`noted`), not among the findings: an alert ZAP itself rates as information; "Timestamp Disclosure", which fires on any run of digits; and its error-disclosure rules where the answer is a document served as text. An error page of the application is filed as before |

