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
RiftScope uses them, and the scorecard says which engine found what.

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
hands over the API description the application itself serves, and runs a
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
  on a hardened twin — a finding of a weakness the twin does not have.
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
