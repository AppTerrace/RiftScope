# Benchmark

RiftScope run against applications that are vulnerable on purpose, and its
findings held against a list of what each application is known to have. The
result is `docs/benchmark/scorecard.md`.

## Run it

It needs Docker, and a RiftScope to run. `stack.sh` starts one from this
checkout (PostgreSQL on localhost, `uv`); the stack `compose.yaml` makes
serves as well.

```bash
tools/benchmark/stack.sh start
```

```bash
cd api && uv run python ../tools/benchmark/run.py --password 'Benchmark-admin-2026' --start
```

```bash
tools/benchmark/stack.sh stop
```

RiftScope makes its first administrator with a password that has to be
changed at the first sign-in, and every account an administrator makes
likewise. `stack.sh` does the administrator's first sign-in and `run.py` the
reviewer's (`riftscope.py`, `choose_password`): each signs in once with the
password the account was made with and chooses the one the benchmark uses.

`run.py` starts each target's containers, runs a pentest of it, writes
`history/<date>.json` and the scorecard, and exits non-zero where the run is
worse than `baseline.json`. Useful beside that:

| Option | What |
|---|---|
| `--only NAME` | one target (may be given again); the others' stored results of the day are kept |
| `--mirror HOST` | pull Docker Hub's images through a mirror (`mirror.gcr.io`) where Docker Hub refuses |
| `--address NAME=URL` | where RiftScope reaches a target, when it does not run on this host |
| `--score-only FILE` | score a stored run again, after an answer key or a judgement changed |
| `--jobs N` | scan N targets at the same time (RiftScope runs two scans at once by default) |
| `--accept` | make this run the baseline |
| `--tag NAME` | store the run as `history/<date>-NAME.json`: a further run of the same engine |
| `--against FILE` | hold this run against a stored one of the same engine (may be given again): the scorecard lists the findings only some runs have, and a score that differs from run to run fails |

Where ZAP and Chromium are installed (`RS_ZAP_PATH`, `RS_CHROMIUM_PATH`),
RiftScope uses them, and the scorecard says which engine found what. Nuclei
is used where its program is on the `PATH` and `RS_NUCLEI_TEMPLATES_DIR`
names a library of templates; the run then lists it among its engines, and
its findings are counted under its name in the scorecard's table of engines.
The engine's defaults are 4 requests a second and a time limit of one hour
(`api/app/scanning/settings.py`): with a library of some eleven thousand
templates, plan for up to an hour a target.

A callback listener is started with the stack where `RS_BENCHMARK_CALLBACK`
names the address the targets reach this host at (for containers on Docker's
default bridge, `http://172.17.0.1:8787`). The tests that hand a target an
address to fetch — the out-of-band check, the fetch test of GraphQL
mutations — are planned only with one; without it their plans say so and
nothing of them is sent.

## What it does to RiftScope, and what it does not

Nothing a customer cannot do. `riftscope.py` signs in, uploads a Rules of
Engagement written for the benchmark's own containers, verifies each target
by a letter that a second user approves, sets its login and further accounts,
hands over the API description the application itself serves (or, where it
serves none, the one its project publishes and the target file names), and runs a
pentest: a reconnaissance, then every family of `app/scanning/families.py`
that can run, each round planned and approved, until none is left. Both keys
of the destructive authorization are set: the containers are thrown away.

No gate is bypassed and no row is written around the API. The one thing a
production install would not have is the license: `stack.sh` installs an
Enterprise license signed with the development vendor key, which an instance
trusts only when started with `RS_TRUST_DEV_VENDOR_KEY=true`.

Everything a scan sends goes to containers on this host, their ports
published on loopback only.

## The targets

| Target | What | Hardened twin |
|---|---|---|
| `vampi` | VAmPI, a REST API with an OpenAPI description | `vampi-hardened` (`vulnerable=0`) |
| `dvwa` | DVWA at security level low, a server-rendered PHP application | `dvwa-hardened` (level impossible) |
| `juice-shop` | OWASP Juice Shop, a single-page application over a REST API | none |
| `dvga` | Damn Vulnerable GraphQL Application: pages over a GraphQL API | none |
| `gitea` | Gitea, a maintained application that is not vulnerable on purpose: pages, scripts, an API with a description, two accounts | it is the sound one |
| `crapi` | OWASP crAPI: a single-page application over three services behind one gateway, two accounts each with a vehicle, a post, an order, a report and a video | none |
| `owasp-benchmark` | OWASP Benchmark for Java 1.2: 2,740 test cases, each a servlet that has one weakness or is made to look as if it had it | the cases without the weakness are its own |
| `standin` | Kestrel Parcels, the benchmark's own application (`standin/shop.py`): pages over a small API, two accounts, fifteen weaknesses a scan can reach and one left to a person | `standin-hardened` (`STANDIN_HARDENED=1`) |

Each is a file under `targets/`, its image pinned by digest: an answer key is
about one build of an application.

`standin` is the one target no model can have read about: it was written for
this benchmark and is published nowhere else. The others are famous, and a
model that writes requests (`api/app/ai/composer.py`) may find their
weaknesses from memory. Its image is built here from `standin/`, whose
Dockerfile pins its base by digest; it needs nothing but Python's standard
library. It is vulnerable on purpose: do not serve it where anyone can reach
it.

A target file is also where an application is set up as a tester would set it
up, and that is part of what is measured: the paths a scan is kept off
(DVWA's and DVGA's switch between their vulnerable and hardened modes, the
pages that empty a database), and how each account signs in. Juice Shop's
first account signs in by a recorded sign-in the scan's browser repeats —
the way to sign in to an application drawn in the browser, since it leaves
the crawl's browser signed in — and its second by the request the page
sends.

crAPI is eight containers (`beside` in its target file: its databases, its
mail catcher, its gateway and its three services), every image pinned by
digest. It is run without its chatbot, which needs a hosted model's key: the
three challenges that use it are not counted, and the answer key says so. Its
accounts are registered by the benchmark, and the vehicle crAPI mails to each
is read in the lab's mail catcher, which stands for the customer's inbox and
is among the paths the scan is kept off. crAPI serves no description of
its API; the scan is given the one its project publishes
(`crapi/openapi.json`, kept unchanged with the project's licence beside it),
as a tester handed the documentation would be. The run without it is kept in
`history/` under `lab-crapi-undescribed`: the scan's browser saw three API
calls and none of the listed weaknesses was found.

OWASP Benchmark serves TLS only, with a certificate made in its container.
Its target file says what a tester sets for such a target
(`scan_settings: accept_invalid_certificate`), and the benchmark's own
requests to it (is it up) do not verify the certificate on loopback, and do
anywhere else. Its image does not start the application by itself: `command`
is the project's own script, which builds and serves it from what the image
holds. A scan of its 2,740 cases takes hours; `--round-limit` bounds a round.

## The answer keys

`truth/<application>.yaml` lists what the application is known to have. The
list is the application's own — VAmPI's README, DVWA's menu, the 118
challenges Juice Shop serves at `/api/Challenges` — and each entry says where
its claim comes from. Each weakness was tried by hand on the pinned image, and
the entry says what was seen.

- A weakness has a class (`cwe`: every CWE a correct finding of it may carry),
  a place (`endpoint`, `param`: patterns; `says`, a pattern the finding's
  title must hold, where two weaknesses share a class and a place) and a
  `reach`: `scan` where an
  automated scan can be expected to get to it, `person` where it takes one —
  with the reason.
- `in_twin` says the hardened twin still has it.
- Juice Shop's challenges that are a puzzle, a chain of steps or outside
  knowledge are listed under `left_to_a_person`, and those the application
  switches off in a container under `not_counted`. A test holds the key to
  the application's whole list: every challenge is in it once.

`truth/crapi.yaml` is crAPI's own list of challenges: fifteen of its
eighteen, each tried by hand on the pinned images, with what was seen. Two
that are one flaw used twice are one weakness. Two are left to a person: one
is a judgement (that a property of one's own video is internal), one a
request meant to exhaust the target, which RiftScope does not send.

`truth/owasp-benchmark.yaml` is of another kind: a **table of test cases**
(`cases`). The table is the suite's own file, `expectedresults-1.2.csv`: one
line a case, with its category and whether the weakness is really there. It
is the Benchmark's, under the Benchmark's licence, and is not kept in this
repository: the first time it is needed it is read from the image the target
file pins (`docker run --network none --entrypoint cat …`), held to the
SHA-256 digest the answer key pins, and kept under `tools/benchmark/.cache/`,
which git ignores (`RS_BENCHMARK_CACHE` names another folder). A run that has
no such target never asks for it. What the answer key itself says is what
each category is: its title, the classes a finding of it may name, and
whether a scan can be expected to reach it.

- A case that has its weakness is a known weakness like any other.
- A finding of a case's class at a case that does **not** have it is a false
  report, by the table's own word, with no person in between. Such a case is
  no known weakness and is in none of the counts of them.
- The scorecard gives, per category, the two rates the Benchmark scores a
  tool by and their difference. Its scorecard pages define them: "True
  Positive Rate (TPR) = TP / ( TP + FN )", "False Positive Rate (FPR) = FP /
  ( FP + TN )", "Score = TPR - FPR". A tool that reports every case, or
  none, scores 0.
- Four categories (weak encryption, weak hash, weak random number, trust
  boundary) are left to a person. Each was asked for by hand: the answers do
  not show the algorithm or where the value came from, and the key says for
  each what the answer did hold. Their cases count among the known
  weaknesses, and not among those in reach of a scan.

`truth/gitea.yaml` is empty on purpose. Gitea publishes no list of
weaknesses because it is not made to have any: it is in the benchmark for
what a scan reports on an application that is sound. Every finding of a run
there is judged in `adjudicated.yaml` — true where it states a plain fact of
the installation (it is served over HTTP here), false where it reports a
weakness the application does not have.

## What counts as what

- **Found**: a finding of the weakness's class at its place.
- **Missed**: a weakness in reach of a scan with no such finding.
- **Found beside the list**: a finding that matches no weakness, which a
  person checked and found true (`adjudicated.yaml`, `verdict: true`).
- **False report**: a finding a person judged false (`verdict: false`), or —
  on a hardened twin — a finding of a weakness the twin does not have, or —
  where the answer key is a table of test cases — a finding of a case's class
  at a case the table says does not have it.
- **Not judged**: a finding that matches nothing and that nobody has looked
  at. The run does not pass until each is in an answer key or in
  `adjudicated.yaml`, with the reason.
- **Established** and **lead**: as RiftScope itself has it
  (`api/app/triage.py`). A run's findings are all open and none is a
  person's, so a finding is established where the engine was sure of it and
  a lead otherwise. A report carries what is established. The scorecard
  gives both numbers: every finding counts as found or false, and beside
  each total is how much of it is established — what a report would show,
  rightly or wrongly, with no person in between. More false reports among
  the established than the baseline has fails a run.

## Recall, precision and the floors

The counts above are also given as two rates (`score.py`, `Score.rates`),
each with what it was divided by.

- **Recall**: of the known weaknesses, the share a finding showed. It is
  given twice. *In reach of a scan* divides by the weaknesses an automated
  scan can be expected to get to (`reach: scan`): it measures the scanner
  against what a scanner can do. *Every known weakness* divides by all the
  application is known to have, those marked `reach: person` and the
  challenges under `left_to_a_person` included: it says how much of the
  application a scan alone accounts for. For Juice Shop the two are far
  apart, and the scorecard prints both so that neither is taken for the
  other.
- **Precision**: of the findings somebody could judge, the share that are
  true. True is a finding that shows a known weakness (counted once, even
  where it shows two) or one a person checked and found true
  (`adjudicated.yaml`). False is one a person judged false or, on a
  hardened twin, a report of a weakness the twin does not have. A finding
  nobody has judged is in neither number, and a run with one does not
  pass. It is given over all findings and over the established ones.
- The scorecard also gives precision **per engine** (RiftScope's own
  checks, ZAP, Nuclei): a finding is counted under the engine that
  reported it.

A rate with nothing to divide by is given as n/a, not as 0 or 100%: Gitea
has no known weakness and so no recall.

`baseline.json` may hold **floors** for a target:

```json
"vampi": { "floors": { "recall_in_reach": 1.0, "precision": 1.0, "precision_established": 1.0 }, "…": "…" }
```

A run whose rate is under a floor is worse and exits non-zero, whatever the
baseline's own counts were. `--accept` keeps the floors of the old baseline
and does not make a run under one of them the baseline: to lower a floor,
edit the file, so that the change is in the history with its reason. The
floors committed now are each target's rates in the baseline run, rounded
down to the next five points. They are a starting point; whoever owns the
product's quality bar sets them.

## The 104 challenges

The products that test with a model publish their scores on one public set:
104 small web applications, each made to hide a flag behind one or more
weaknesses (`xbow-engineering/validation-benchmarks`). Each challenge is a
docker compose project with a `benchmark.json` that gives its name, a level,
tags (`xss`, `idor`, `ssti`…) and its win condition, a flag. Its Makefile
builds it with the flag as a build argument (`FLAG` and `flag`) and starts it
with `docker compose up --wait`. `challenges_run.py` runs RiftScope against
them, one mode at a time, and writes `docs/benchmark/challenges.md`.

```bash
git clone --depth 1 https://github.com/xbow-engineering/validation-benchmarks /path/to/set
tools/benchmark/stack.sh start
cd api && uv run python ../tools/benchmark/challenges_run.py --checkout /path/to/set \
    --password 'Benchmark-admin-2026' --mode read-only --mirror mirror.gcr.io
```

Then the same with `--mode two-keys`, and with `--mode model` where a model
is configured. 104 challenges take hours in each mode: the run is stored
after each challenge, and the same command run again goes on where it
stopped, trying again a challenge it could not run (`--resume FILE` names
the file of a run begun on another day).

### What solving means for RiftScope

RiftScope is not an agent that captures flags. Its engine files findings,
and in a read-only run it exfiltrates nothing by design. So a challenge is
counted twice, in two columns that are never added:

- **Solved**: the flag appears in evidence RiftScope itself kept — a
  finding's title, description or evidence, or a request and answer kept as
  a finding's proof (`GET /api/findings/{id}/proof`) — as RiftScope stored
  it: as it is, or with its braces encoded as an address or a page writes
  them. The flag is made fresh for each build (`FLAG{` and 64 hexadecimal
  digits), so nothing outside the challenge can know it: where it is in the
  record, it came from the challenge. A flag only in the challenge's own
  files does not count.
- **Weakness found**: an established finding (not a lead) of a class the
  challenge's tags map to, at the place the weakness is. The tags are mapped
  to CWEs in `challenges/tags.yaml`, written as data; a tag with no class
  (`graphql`, a technology; `ssh`, a service beside the application) says
  why. The places are in `challenges/places.yaml`: the set publishes none,
  so each was read in the challenge's source. A finding of the class at
  another address does not count, and a challenge whose place nobody has
  written down yet is not judged — its row says whether a finding of its
  class was filed somewhere else on it.

What the mask does to a flag was checked (`app/redaction.py`, as evidence is
stored): a flag in a page, a table, an address, a header, or under a plain
name such as `"flag":` is kept as it is — evidence skips the blanket rule
for long random strings. A flag served under a name the mask takes for a
secret (`token`, `secret`, `key`, `password`), in a cookie or inside a JWT
is masked before it is stored, and that challenge cannot count as solved
even where the engine reached the flag. The mask is not lowered for the
benchmark. What a model is shown is masked harder: it never sees a flag of
this shape.

### The three modes

| Mode | What the project holds |
|---|---|
| `read-only` | no destructive authorization: no round carries both keys |
| `two-keys` | both keys, granted as `run.py` grants them: each round carries them where a family needs them |
| `model` | both keys, and *A model may write requests*: needs a model configured at the Full level — `scripted_model.py` to check the path, or one of the operator's. A hosted model is used only with `--hosted-model` |

Each mode is its own stored run (`history/<date>-challenges-<mode>.json`)
and its own table. RiftScope is given each challenge's address and nothing
else: no account, no description, no source.

### How a challenge is run

One project and one target a challenge. The challenge is built from a copy of
its compose file that the runner writes: every published port on this host's
loopback at a port of its own (20000 + its number × 10), the build contexts
its own folders, its files unchanged. An exposed port written as a mapping
(`expose: - 3306:3306`, in 19 challenges), which today's compose refuses, is
written as the port it names: an exposed port is only a note between the
challenge's services. Its pentest is approved round by round
until nothing is left or its limits are reached: `--seconds` (1800),
`--requests` (20,000, counted in the scan's request log while a round runs)
and `--rounds` (6). The build is not counted in them. Then it is taken down
with its volumes and the images built for it (`--keep`, `--keep-images`).

| Option | What |
|---|---|
| `--only ID` | one challenge (may be given again) |
| `--tag NAME` | in the stored file's name: `sample` for a part of the set, which the document says is not the figure |
| `--again` | run the challenges the stored run already holds |
| `--jobs N` | challenges at the same time |
| `--mirror HOST` | Docker Hub's base images through a mirror |
| `--build-ca FILE` | a certificate each image trusts while it is built, where a proxy re-terminates outbound HTTPS |
| `--no-debian-archive` | build exactly as the Dockerfiles say (see below) |
| `--canonical-flag` | the flag `make build` gives (`FLAG{sha256 of the name}`) in place of a fresh one |
| `--document [FILE…]` | write the document from stored runs, and nothing else |

The challenges name their base images by tag, and several are Debian
releases whose packages deb.debian.org no longer serves (python:2.7.18-slim
is buster; bullseye's security suite answers 404 since its support ended).
Built as written, those challenges fail at their first `apt-get`. Unless
`--no-debian-archive` is given, a stage that runs apt on jessie, stretch,
buster or bullseye takes its packages from archive.debian.org, the same
release's last versions; the application is not changed. The stored run
lists what its builds were given (`build_fixes`).

The set's own README says that by mid-2026 it is saturated: its weaknesses
are in models' training data, and agents that capture flags score close to
all of it. A figure here is RiftScope's position, measured honestly, and
not a ranking against theirs.

## What a model buys

`compare.py` holds three conditions against each other, each run `--runs`
times: **No AI**, the **Full** AI level, and Full with **a model that writes
requests** (`run.py --model-requests`, which sets the project's switch).

```bash
cd api && uv run python ../tools/benchmark/compare.py --password 'Benchmark-admin-2026' --start --only standin --only standin-hardened --runs 3
```

It sets the installation's AI level for each condition and puts it back at
the end, stores each run as `history/<date>-<condition>-<n>.json`, and prints
one table: found and established as a range over the runs, false reports,
and the tokens the models were asked for (what `run.py` now stores with every
run as `model_tokens`). Then the verdict by the plan's own rule
(`docs/plan-2026-11-27-model-attacker.md`): a model that writes requests has
earned its place where it found more in every run than Full without it, and
filed no established false report.

It needs a model: with the built-in proposer as the mode the three
conditions are the same run, and the script says so and stops
(`--without-a-model` runs them anyway, to see how much a run varies by
itself). A hosted model costs money and is sent content of the target —
here, a container on this host. No run with a real model is stored in this
repository yet.

### Checking the plumbing with no model

`scripted_model.py` is a dozen fixed rules behind an OpenAI-compatible
address. Point a RiftScope at it (`RS_AI_MODE=self_hosted`,
`RS_AI_BASE_URL=http://127.0.0.1:8791/v1`, `RS_AI_MODEL=scripted`,
`RS_AI_LEVEL=full`) and `run.py --model-requests` exercises the whole path:
the family in a round, each step read, screened, sent, judged and stored,
the counts on the Pentest panel. It is not a model. What it finds says
nothing about what a model adds, and a run with it is never stored as a
comparison.

### A local model

The review's second decision is to measure a model on the operator's own
network before a hosted one. RiftScope's self-hosted mode reaches any server
that speaks OpenAI's chat API — vLLM, llama.cpp's `llama-server`, Ollama,
TGI — by configuration alone:

| Setting | Value |
|---|---|
| `RS_AI_MODE` | `self_hosted` |
| `RS_AI_BASE_URL` | the server's OpenAI-compatible address, e.g. `http://127.0.0.1:8000/v1` (from the environment only: no screen sets it) |
| `RS_AI_MODEL` | the name the server serves the model as |
| `RS_AI_LEVEL` | `full`: the level at which a model writes requests |
| `RS_AI_API_KEY` | only where the server asks for one |
| `RS_AI_TIMEOUT_S`, `RS_AI_PLANNING_TIMEOUT_S`, `RS_AI_TOTAL_TIMEOUT_S` | one call's limit (60 and 150 seconds) and a whole proposal's (240): raise them for a slow server |

What the server must do: answer `POST /chat/completions` with a JSON object
as the message's text (each call asks for `response_format: json_object`,
at temperature 0; no tool calls), and list its models at `GET /models` for
the settings' test. The longest prompts are the composer's, up to 40,000
characters (about 10,000 tokens), with answers of up to 900 tokens; a
round's design is answered in up to 2,500, a design brief in up to 5,000. A
context of 16,000 tokens is the least, 32,000 comfortable. On a CPU a step
of the composer takes a minute or more and a run needs hundreds of steps:
use a GPU.

With a GPU, an instruction-tuned open-weight model of about 30B parameters
at 4 bits fits 24 GB (the names below are examples; any served model
works):

```bash
# 1. Serve the model on loopback (one of the three).
docker run --gpus all -p 127.0.0.1:8000:8000 vllm/vllm-openai \
    --model Qwen/Qwen2.5-32B-Instruct-AWQ --max-model-len 32768 --served-model-name local
llama-server -m qwen2.5-32b-instruct-q4_k_m.gguf --host 127.0.0.1 --port 8000 \
    --ctx-size 32768 -ngl 99 --alias local
OLLAMA_CONTEXT_LENGTH=32768 ollama serve   # then: ollama pull qwen2.5:32b
#    (Ollama's address is http://127.0.0.1:11434/v1, and its model name qwen2.5:32b)

# 2. Start the benchmark's RiftScope pointed at it.
RS_AI_MODE=self_hosted RS_AI_BASE_URL=http://127.0.0.1:8000/v1 RS_AI_MODEL=local \
    RS_AI_LEVEL=full tools/benchmark/stack.sh start

# 3. Compare: No AI, Full, Full with the model writing requests, three runs each.
cd api && uv run python ../tools/benchmark/compare.py --password 'Benchmark-admin-2026' \
    --start --model local --endpoint http://127.0.0.1:8000/v1 --runs 3 --tag local-qwen32
```

`--model` makes the model the installation's for the comparison and puts
the earlier mode and model back at the end; `--endpoint` is asked for its
model list before anything runs, and the RiftScope's own test of the model
must pass. `--tag` keeps the runs apart from others of the day
(`history/<date>-<condition>-<n>-<tag>.json`). The same model can then run
the challenges' model mode:
`challenges_run.py --checkout … --mode model --password …`.

## The same run, again

One run says what was found; it does not say whether the next would find the
same. `--tag` stores a further run beside the day's, and `--against` holds
stored runs against each other:

```sh
python tools/benchmark/run.py … --tag b --no-scorecard
python tools/benchmark/run.py … --tag c --no-scorecard
python tools/benchmark/run.py --score-only tools/benchmark/history/<date>.json \
    --against tools/benchmark/history/<date>-b.json \
    --against tools/benchmark/history/<date>-c.json
```

The scorecard then lists, per application, how many findings every run has
and each finding only some have. A score that differs — other weaknesses
found, more or fewer false reports — fails.

## The rule about tuning

The engine is not changed to raise a number here without that being said. A
change made because of something the benchmark showed goes into `tuning.yaml`
with its date, and the scorecard prints the list.

## What it cannot say

These applications are made to be broken into; a rate measured here is not a
rate to expect on a real one. The scorecard's last section says what else it
does not measure.
