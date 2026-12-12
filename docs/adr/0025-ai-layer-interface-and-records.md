# 0025. The hosted mode names no provider; models and prices are data; every model call's record says which prompt asked; a project has a month's cap of its own

- Status: accepted (roadmap package P1-9)
- Date: 2026-12-12
- Matrix rows: C4, C6, C8 (C7, the evaluation suite, is recorded in `docs/ai-evaluation.md`)

## Context

Three rows of the gap matrix were open on the AI layer's own plumbing.

- **C4.** The provider's SDK was imported in one file, and its name was in many: the mode a hosted model runs under carried the provider's name, the model ids of that provider stood in the routing presets, the settings screen's suggestions, the price list and the configuration default, and the settings screen spoke of that provider by name. A second hosted backend, or a provider's next model, was a change to the engine. Only the reading seat could have an address of its own.
- **C6.** A director's decision and a composer's step held the prompt, its digest, the answer and the model. A proposal held neither the prompt nor the answer. Nothing said which version of a prompt had asked, and a decision or a step did not say whose scan it was made in.
- **C8.** The month's caps, in tokens and in money, were the installation's. One project could spend the whole month.

The owner's requirement C is the source of C4 and C6: one interface with a local model for the air-gapped build, and prompts and outputs on record. For C8 the matrix names OWASP's list for LLM applications, the entry on unbounded consumption; its wording was not read again for this record and nothing below rests on a clause of it.

## Decision

### 1. The mode is `hosted` (`app/ai/providers/base.py`, `app/ai/providers/__init__.py`)

1. The four modes are `disabled`, `heuristic`, `self_hosted` and `hosted`. The older name of the last one, which was its first backend's name, is still read wherever a mode is read (the environment, a saved setting, a request to the settings API, a stored record) and means `hosted`. A setting saved under the older name is stored under the new one. Stored records are not rewritten: a proposal made before the rename says the older name in the database and is shown, counted and summed as `hosted`.
2. Which backend the hosted mode asks is named by data: `hosted.backend` in the model catalog, or `RS_AI_HOSTED_BACKEND`. `HOSTED_BACKENDS` maps that name to a provider class. This table and the backend's own file are the only places in the product's code where a provider is named. A name the build has no backend for is a configuration error, said when the mode is read.
3. The settings screen says "Hosted model" and shows the backend's name as data, in the sentence that says where content is sent. A person choosing the mode still reads who the other party is.

### 2. Models and prices are a catalog (`app/ai/catalog.yaml`, `app/ai/catalog.py`)

1. One file holds the hosted backend's name, the model a fresh installation starts on, the model ids the settings screen suggests, a model for each seat in each preset, and list prices. The routing presets, the price list, the suggestions and the configuration default read it. A test reads the product's source for any model id of the catalog outside the catalog and the backend's file.
2. An installation can name a file of its own in the same form (`RS_AI_CATALOG_FILE`). It is read once, at start; a file that cannot be taken stops the start with the reason.
3. The prices were moved as they stood. They were not held against the provider's price list on the day of the move, and the file says so. An administrator's own price for a model still comes first.

### 3. Every seat can have an address of its own (`app/ai/routing.py`)

`RS_AI_PLANNING_BASE_URL`, `RS_AI_RUN_BASE_URL` and `RS_AI_READING_BASE_URL`, each with its key, make that seat a self-hosted one at that address whatever answers the others. The addresses are the operator's, in the environment only, for the reason `RS_AI_BASE_URL` is. A route built for such a seat passes the same checks as any self-hosted route: an air-gapped installation refuses an address outside its network, and a request a model inside declined is not put to one outside unless the project allows that data out (record 0015).

### 4. Prompt versions (`app/ai/prompt_versions.py`, `app/ai/prompt_versions.yaml`)

1. Every role that asks a model has a version, in a file, with the SHA-256 of the role's instructions as they are in code: the rules, the task, the shape of the answer. The data of a call is not part of a version.
2. A call's record carries `<version>@<first twelve characters of the digest>`. The digest in the stamp is computed from the code, never copied from the file, so a prompt that was changed without its version being raised still stamps a digest of its own.
3. A test holds the file against the code. A changed prompt with an unchanged version fails the gate and the message says what to write.
4. Version `1` is each prompt as it stood on 2026-12-12. Nothing is known about the prompts that asked before.

### 5. What a call leaves on record (migration 0091, roadmap M11)

1. `ai_decisions` and `ai_steps` gain `prompt_version` and `triggered_by`, the account that asked for the scan.
2. `ai_proposals` gains `prompt`, `answer`, `prompt_sha256` and `prompt_version`. `prompt` is the text the backend was handed, taken inside the one step every call passes (`app/ai/providers/guard.py`) after it masked secrets and personal data: never what the caller handed in. `answer` is the model's text. For a proposal that took several calls the texts are joined with a line between them, and the digest is of the calls' digests.
3. The two texts are read at `GET /ai/proposals/{id}/exchange` by whoever may read a run's decisions and steps (`system:manage`), for a proposal they may see, and each read is an audit entry. A proposal's own answer says only whether an exchange is held, and the prompt version.
4. The AI log's retention period (record 0019) now covers the two texts: when it has passed they are emptied, and the proposal, the digest and the version stay.
5. Ask's audit entry carries its prompt version.

### 6. A project's cap (`app/ai/service.py`)

`RS_AI_PROJECT_MONTHLY_TOKEN_CAP` and `RS_AI_PROJECT_MONTHLY_COST_CAP` hold any one project to that figure in a calendar month (UTC). Every check of the month's cap now also sums the project's own spend, from the same stored records: proposals, decisions, steps, design sections read by a model, and questions asked. A project that reaches its cap is answered by the built-in forms until the month ends, and the reason on the proposal says it is the project's cap. Other projects go on. The installation's caps hold as before.

## What this does not do

- **One hosted backend.** The table has one entry. A second backend is a class and a line in the table; nothing else in the engine names the first.
- **A design section has no prompt version.** `design_sections` records the seat, the model and the tokens of a reading, and a column for the version would be a migration that was not asked for.
- **One figure for every project.** The project caps are set on the server and are the same for each project. A figure per project, set on the project's page, needs a column on `projects`: a migration to ask about.
- **No proof of the past.** Records stored before migration 0091 have no prompt version and no exchange, and none is invented for them.
- **The exchange is as large as the call.** A text is cut at 200,000 characters with a note; its digest is of the whole. Storage grows with model use until the AI log's retention period is set; every installation starts with no period.
- **A local model was not run.** What a real model answers under these prompts is the evaluation's question (row C7), and no run with a real model is stored yet.

## Checks

`api/tests/test_ai_catalog.py`, `api/tests/test_prompt_versions.py`, `api/tests/test_ai_call_records.py`; additions to `test_director.py`, `test_composer.py` and `test_retention.py`.
