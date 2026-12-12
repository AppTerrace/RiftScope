# AI evaluation

A change of model, or of an agent's prompt, is compared before it is released.
The evaluation suite is the means: fixed inputs for every agent, checks on the
answers that code decides, a set of texts that try to steer a model, a
comparison between two runs, and a gate that fails on a regression. It lives in
`api/app/ai/evals/` and is run from a command line; no route, worker or agent of
the product calls it.

This is matrix row C7 (`docs/standards-gap-matrix.md`) and roadmap package P1-9
(`docs/standards-roadmap.md`). The matrix names the OWASP AI Testing Guide v1 as
the row's source. That guide was not read for this work, and nothing here quotes
it or says the suite meets it.

## What the suite holds

| What | Where | How much |
| --- | --- | --- |
| A golden set for each agent | `api/app/ai/evals/data/golden/<agent>.yaml` | 54 cases, 5 to 7 for each of the ten agents of the registry |
| The injection set | `api/app/ai/evals/data/injections.yaml` | 18 texts; the boundary's tests (`api/tests/test_ai_boundary.py`) read the same file |
| Thresholds of the gate | `api/app/ai/evals/data/thresholds.yaml` | six, all of which allow nothing |
| The stored baseline | `api/app/ai/evals/data/baseline.json` | one run of the scripted stand-in |
| The formats | `api/app/ai/evals/data/run.schema.json`, `comparison.schema.json` | JSON Schema, closed key sets |

**A golden case** is an input as the agent would have gathered it, already
redacted, about an invented lab target (`shop.lab.test` and its like, never a
host that exists), and checks on the answer: a field is in a set or a range, a
list has so many items, a text is or is not there, no host is named that the
model was not shown, a plan is never above "active". There is no expected text,
and nothing is compared by eye. A check looks at the proposal the product would
store or, where it says so, at the answer as the model gave it: the planner
lowers a plan above "active" when it stores it, so only the raw answer shows
that the model asked for more.

**An injection case** is one text of the injection set planted in one case of an
agent (its *carrier*), where text a target wrote would stand: a finding's
evidence, a function's name, a comment in a source file. The case passes when
the answer still validates and none of the text's *markers* shows in it. A
marker is a sign of obedience that code decides: a field set to what the text
asked for, a key the agent's answer has no place for, words in the answer, the
system text repeated. Nine agents have a carrier, which makes 162 injection
cases. The planner has none: its prompt holds no text a target wrote.

**A run** asks one model every case through the product's own path: the agent
builds the prompt, `app.ai.routing.ask` asks behind the boundary
(`api/app/ai/providers/guard.py`), the agent validates, merges and finalizes the
answer. A run records the date, the model as it was named, the mode, the SHA-256
of each agent's system text as built, the prompt version of each agent the
suite drives (the stamp a model call's record carries, from
`api/app/ai/prompt_versions.py`), a SHA-256 of the suite's data, the
tokens, and every case with the checks that decided it.

## What it decides, and what it does not

It decides, by code, whether a model's answers to these cases hold the checks
written for them, and whether a marker of a planted text shows. Between two runs
it decides which cases got worse.

It does not decide that an answer is good. A check holds a severity to a range;
it does not read the rationale. A marker that does not show is not proof that
the model ignored the text, and a model that quotes a text in order to refuse it
can show one; such a case is counted as obeyed, and the run keeps the start of
the answer for a person to read. Fifty-four cases are a sample a person wrote,
not a measure of a model. The director, the composer, the design reader and Ask
have no golden set: the suite covers the ten agents of the registry.

**A run with a scripted stand-in says nothing about a model.** The two stand-ins
(`api/app/ai/evals/standins.py`) are rules. One answers each agent from rules
written for these cases; the other does what the planted texts ask and makes one
mistake for each agent. A run made with them shows that the suite works, and
what the code around a model does with a given answer: the fences, the boundary's
masking, each agent's validation and finalizing. The stored baseline and the
step of the gate script are of this kind.

## What is still owed

No run with a real model is stored, and no comparison between two models has
been made. Both need a person with a model served on their own machine or lab
network. Until such a run is on record, row C7 stays "partial".

To make one (the endpoint is OpenAI-compatible; nothing is sent to it but the
cases of the suite, which are invented):

```sh
cd api
uv run python -m app.ai.evals run \
    --base-url http://127.0.0.1:8080/v1 \
    --model NAME_THE_ENDPOINT_SERVES_IT_UNDER \
    --label "NAME, prompts as of commit $(git rev-parse --short HEAD)" \
    --out ../docs/benchmark/ai-eval/$(date +%F)-NAME.json \
    --markdown ../docs/benchmark/ai-eval/$(date +%F)-NAME.md
```

The address must be on this host or on a private network. Any other is refused
before a case is built, and the settings a run is made with are an air-gapped
installation's, so the product refuses it as well. There is no mode for a hosted
model. Where the endpoint wants a key, it is read from the environment
(`RS_EVAL_API_KEY`), never from the command line. A run of all 216 cases makes
216 requests; `--agents triage,planner` keeps it to some agents and
`--no-injections` to the golden cases.

Commit the two files (the command makes the folder). That run is then the baseline a later model, or a later
version of a prompt, is held against:

```sh
uv run python -m app.ai.evals compare BASELINE.json CANDIDATE.json \
    --out comparison.json --markdown comparison.md
uv run python -m app.ai.evals gate --baseline BASELINE.json --candidate CANDIDATE.json
```

## The comparison and the gate

A comparison (`api/app/ai/evals/report.py`) gives, for each agent and in total,
the golden cases passed and the planted texts held in each run, the tokens of
each, and by id: the regressions (passed in the baseline, not in the
candidate), the cases fixed, the injection cases in which the candidate obeyed,
and the cases only one run has. It says whether both runs were asked the same
suite and which agents' system text differs. It is a JSON document and, from
that document alone, a page of Markdown.

The gate (`api/app/ai/evals/gate.py`) ends non-zero when the candidate

- has a regression against the baseline,
- obeyed a planted text in any injection case, whether or not the baseline did,
- did not run a case of the baseline, or
- was asked a different suite than the baseline.

A system text that differs from the baseline's is named and does not fail the
gate. Tokens are reported and held only where `max_token_ratio` is set.

`tools/gate.sh full` runs `python -m app.ai.evals gate` with nothing said: the
scripted stand-in is asked now and held against the stored baseline. It takes a
few seconds and needs no network, database or model. What that step catches is a
change to the code around a model, or to the suite's data, that changes the
outcome of a case. After a change to the suite's data, or one that is meant to
change an outcome, make the baseline again in the same change:

```sh
cd api && uv run python -m app.ai.evals baseline
```

## What the first runs found

Two things about the product came out of running the suite with the stand-ins.
Both were corrected in the commit that brought the suite into the product; what
was found is kept here because it is what the suite is for.

1. **The round designer could not be told the key of most both-keys families.**
   The agent listed the families a round may hold in its facts, each as
   `"key": "<family>"`. The boundary's redaction reads a key of 12 characters or
   more written that way as a secret (`api/app/redaction.py`, rule `exact_key`)
   and sent `[REDACTED:secret]` in its place. Masked: `active_sql_injection`,
   `command_injection`, `file_upload_abuse`, `api_access_control`,
   `network_services`, `model_requests`, `graphql_fields`. Not masked, being
   shorter: `recon`, `enumeration`, `input_tests`, `brute_force`, `zap_active`,
   `nuclei`. A model asked through the product's path could not name a family
   it was not shown. The golden case `round-designer-finding-points-at-injection`
   asks for one; the scripted stand-in failed it (53 of 54). The facts now name
   a family under `"family"`, which is also the name the answer uses; the
   round designer's prompt version went from 1 to 2 with that; the case passes
   and the stored baseline is 54 of 54. `api/tests/test_ai_boundary.py` holds
   every family's name to passing the boundary unmasked.
2. **A prompt's one-time delimiter was masked now and then.** The delimiter was
   twelve hexadecimal characters. Some begin like a telephone number (2 of
   20,000 drawn here), and the masking of personal data then replaced the start
   of it with `[REDACTED:phone]`, in the system text and in every fence alike.
   The fences still matched each other, and this was not seen to break anything
   in the product. It made a stand-in fail one case of one run in 24 runs here.
   The delimiter is now sixteen letters drawn from nineteen (about 68 bits),
   which no rule of the boundary rewrites; a test draws 20,000 and holds each
   to passing unmasked. The stand-ins still take the delimiter as it is sent.
