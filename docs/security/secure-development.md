# Security requirements for development

What is required of the way RiftScope is built, changed and released, and what holds each requirement. It is written against NIST SP 800-218, *Secure Software Development Framework (SSDF) Version 1.1*, whose tasks are quoted where a section answers one. It records requirements and the evidence for them. It makes no statement that the product satisfies the SSDF or any other standard; that judgement belongs to an assessor (`docs/standards-gap-matrix.md`, rows PO.1 to RV.3).

- Set on 12 December 2026 (roadmap package P1-11). Changed by a pull request, like code; `.github/CODEOWNERS` names who reads the change.
- Read again at least once a year, and whenever a root-cause note (`root-cause-note.md`) says a rule here failed or was missing. **[OWNER TO FILL: who does the yearly reading, and in which month]**
- Where a field needs a fact only AppTerrace has, it is marked **[OWNER TO FILL]** and listed in section 10. Nothing in those fields was guessed.

"Held by" in the tables below is one of three things: a **check** (a step of `tools/gate.sh` and of the CI workflow, or a test, which fails when the requirement is broken), a **person** (a rule nobody enforces by machine), or **not held** (written here and not yet done).

## 1. Roles

> PO.2.1: "Create new roles and alter responsibilities for existing roles as needed to encompass all parts of the SDLC. Periodically review and maintain the defined roles and responsibilities, updating them as needed."

| Role | Responsible for | Who |
|---|---|---|
| Owner | Commits the organisation to these requirements (SSDF PO.2.3); decides what is accepted as a risk; decides the fields marked for the owner | **[OWNER TO FILL: name]** |
| Security contact | Receives vulnerability reports (`SECURITY.md`), triages them within the times given there, writes the advisory | **[OWNER TO FILL: name and the address in `SECURITY.md`]** |
| Release manager | Holds the vendor's release key and the license key; tags a release; signs the release's files where the key is kept; publishes the public key's identifier | **[OWNER TO FILL: name]** |
| Maintainer | Reviews changes to the paths `.github/CODEOWNERS` gives them; keeps the gate green; triages the daily audit | **[OWNER TO FILL: GitHub handles, in `.github/CODEOWNERS`]** |
| Standards watch | Keeps the list of standards and their versions current | See matrix row F5 |

One person may hold several roles. A release is not tagged and signed by a person who is the only reviewer of what it contains, once there are two people to choose from. **[OWNER TO FILL: whether that is so today]**

Training (PO.2.2: "Provide role-based training for all personnel with responsibilities that contribute to secure development.") is **not held**: there is no record of who was trained in what. **[OWNER TO FILL: what each role is expected to have read or done, and where that is recorded]**

## 2. How the software is built

> PO.1.1: "Identify and document all security requirements for the organization's software development infrastructures and processes, and maintain the requirements over time."

| ID | Requirement | Held by |
|---|---|---|
| SD-1 | All code, configuration and workflows live in the one repository; nothing that ships is built from a file outside it, except the components named by hash or digest in SD-9 | Person |
| SD-2 | `main` changes only through a pull request that passed the gate and was read by a second person | **Not held.** `main` is not protected (matrix row PS.1) and GitHub runs no job (CI-0). Until then: the gate is run locally and its result recorded in row CI-0 |
| SD-3 | No credential is committed. Samples used by tests are listed with their reason | Check: `tools/secret_scan.py`, `tools/secret-scan-allow.txt` |
| SD-4 | A workflow's token reads the repository and nothing else; the one job that publishes is given the writes it needs, and they are named | Check: `tools/static_checks.py` (W1) |
| SD-5 | No workflow runs with secrets on a change from outside (`pull_request_target`, `workflow_run`), and no value an outsider writes is put into a command line | Check: `tools/static_checks.py` (W2, W4) |
| SD-6 | Every action a workflow uses is named by a commit | Check: `tools/static_checks.py` (W3); Dependabot proposes the next |
| SD-7 | Secrets of the build (the release key, the registry token) are GitHub secrets, read by one step each, written to a file only that step reads, and removed | Check: `api/tests/test_release_integrity.py`, `api/tests/test_release_files.py` |
| SD-8 | The vendor's private keys never enter an image, the repository or a host that runs RiftScope | Check: `python -m app.offline.trust release-check` at build and on the built image (`docs/adr/0020-release-integrity.md`) |
| SD-9 | What a build takes from outside is named exactly: base images by tag and digest, Debian packages from one dated snapshot, engines by SHA-256, Python and JavaScript packages from lock files with hashes | Check: `api/tests/test_release_integrity.py`; `uv sync --frozen`, `pnpm install --frozen-lockfile` in the Dockerfiles |
| SD-10 | A design choice with a security consequence is written as an ADR that quotes the clause that drove it | Person; `docs/adr/README.md` |

## 3. What the software itself must do

> PO.1.2: "Identify and document all security requirements for organization-developed software to meet, and maintain the requirements over time."

The product's own security requirements are the rows of `docs/standards-gap-matrix.md`, each with its source, its status, its evidence and what is still open:

- Section 3 of the matrix (rows A1a to A10): what makes a test authorized, in scope and stoppable.
- Section 5 (rows C1 to C9): what a model may and may not do.
- Section 12 (rows E1a to E7c and V1 to V17): the platform's own security against OWASP ASVS 5.0.0, chapter by chapter.
- Section 13 (rows E6 to E12): secrets, components, releases, updates and licensing.

A requirement is added, changed or dropped by changing its row in the same commit as the code, with the date in the matrix's change log. That is also how requirements, risks and design decisions are tracked (PW.1.2: "Track and maintain the software's security requirements, risks, and design decisions."): the matrix for requirements, `threat-model.md` for risks, `docs/adr/` for decisions.

## 4. Components from others

> PW.4.1: "Acquire and maintain well-secured software components (e.g., software libraries, modules, middleware, frameworks) from commercial, open-source, and other third-party developers for use by the organization's software."
>
> PW.4.4: "Verify that acquired commercial, open-source, and all other third-party software components comply with the requirements, as defined by the organization, throughout their life cycles."

| ID | Requirement | Held by |
|---|---|---|
| CP-1 | A new component is added only with: a license that `THIRD-PARTY-NOTICES.md` can carry (copyleft that reaches the product's own code is not taken); a maintained upstream (a release in the last 12 months, or a stated reason); no known vulnerability with a fix at the version taken | Person, in the review of the pull request that adds it. The notices file is regenerated (`tools/third_party_notices.py`) |
| CP-2 | A component is taken at an exact version with a hash or digest (SD-9) | Check |
| CP-3 | Every component is asked of the vulnerability databases on every change and every day: `pip-audit` on the locked Python packages, `pnpm audit --prod`, Trivy on both images | Check: CI jobs `audit` and `images`; `.github/workflows/audit.yml` daily |
| CP-4 | A vulnerable component is dealt with inside the times in `SECURITY.md` ("Vulnerable components"). An exception is written down with a reason someone else can check and an end date no more than 90 days ahead | Check for image findings: `deploy/image-scan-exceptions.yaml`, held by `api/tests/test_release_integrity.py`. Person for the rest |
| CP-5 | A release says what it is made of, in CycloneDX 1.7, signed (PS.3.2) | Check: `tools/sbom.py`, `deploy/sign-release.sh`, `api/tests/test_release_files.py` |
| CP-6 | Updates are proposed weekly for every ecosystem the repository uses | Dependabot: `.github/dependabot.yml` |

PO.1.3 ("Communicate requirements to all third parties who will provide commercial software components to the organization for reuse by the organization's own software.") does not apply today: RiftScope takes no commercial component. Every component is open source, taken as published. If one is bought, CP-1 to CP-4 go into its contract.

Programs run beside the application (Nuclei, ZAP, jadx, Apktool, Chromium, MobSF) are components too: they are in the image lists, in the image scan, and in the exceptions file where their newest release still carries a known finding.

## 5. The toolchain and what its checks require

> PO.3.1: "Specify which tools or tool types must or should be included in each toolchain to mitigate identified risks, as well as how the toolchain components are to be integrated with each other."
>
> PO.4.1: "Define criteria for software security checks and track throughout the SDLC."

The gate is one list of checks, written twice and held together by a test: the CI workflow (`.github/workflows/ci.yml`) and `tools/gate.sh`, which runs the same commands where GitHub does not (`docs/adr/0003-a-gate-run-outside-the-ci-service.md`; `api/tests/test_gate_script.py`). A change is ready when every check below passes on it. A check is never skipped, quarantined or made to pass by loosening it; a finding that will not be fixed now is recorded where the table says.

| Check | Command | It fails when | A finding that stays is recorded in |
|---|---|---|---|
| Lint, with the security rules | `ruff check .` (rule sets E, F, I, B, UP, S, SIM; `api/pyproject.toml`) | Any rule is broken | A `# noqa` with the rule and a reason on the line; for the injection rules also `tools/static-suppressions.txt` |
| Format | `ruff format --check .` | A file is not formatted | Nowhere |
| Types | `mypy app` | A type error | A `# type: ignore[code]`; unused ones fail |
| Migrations | `alembic upgrade head`, `alembic downgrade base` | The schema does not go up and back down | Nowhere |
| Secret scan | `tools/secret_scan.py` | A tracked file holds something shaped like a credential | `tools/secret-scan-allow.txt`, with the reason |
| Static checks | `tools/static_checks.py` | A workflow breaks W1 to W4, or an injection rule is suppressed without a listed reason | `tools/static-suppressions.txt`; `ALLOWED_WRITES` in the script |
| Tests | `pytest` (API), `pnpm test` (web) | Any test fails | Nowhere: a test is fixed or the code is |
| Web lint, types, build | `pnpm lint`, `tsc -b` (strict), `pnpm build` | Any error | An `eslint-disable` with the rule and a reason |
| Dependency audit | `pip-audit` on `uv export --no-dev`; `pnpm audit --prod` | Any known vulnerability in a locked package | A dated note in the pull request and `SECURITY.md`'s times; there is no ignore file today |
| Image scan | `deploy/image-scan.sh` | A vulnerability rated high or critical with a fix, not excepted | `deploy/image-scan-exceptions.yaml`: reason and end date, 90 days at most |
| Stack smoke tests | the `compose` job of CI | The stack does not start, an engine does not run, the system check shows a problem | Nowhere |
| Detection benchmark | `tools/benchmark` (short set per change, whole set nightly) | A known weakness is no longer found, a new false report appears, or a floor is missed | `tools/benchmark` baseline, changed in a reviewed commit |
| AI evaluation | `python -m app.ai.evals gate` (a step of `tools/gate.sh full`; in CI the test suite runs the same, `api/tests/test_ai_evals_gate.py`) | The scripted stand-in, asked the evaluation suite's cases, has a regression against the stored baseline, shows a marker of a planted injection text, or was asked a different suite. It says what the code around a model does, not what a model does (`docs/ai-evaluation.md`) | `api/app/ai/evals/data/baseline.json`, made again in a reviewed commit; `api/app/ai/evals/data/thresholds.yaml` |
| Release check | `python -m app.offline.trust release-check` | The image lacks the vendor's key, holds a private key or the signing tools | Nowhere |

Where the evidence of a check is kept (PO.4.2: "Implement processes, mechanisms, etc. to gather and safeguard the necessary information in support of the criteria."): the logs of a CI run on GitHub, once jobs run; until then each run of the gate writes `summary.txt` and its logs to a directory outside the repository, and the result is recorded with the commit in matrix row CI-0. **[OWNER TO FILL: how long CI logs are kept, once GitHub runs jobs]**

A release adds to the gate: CI and the short benchmark on the tagged commit, the image scan, the release check, and the CycloneDX lists held to the schema, all before anything is pushed (`.github/workflows/release.yml`).

## 6. Environments

> PO.5.1: "Separate and protect each environment involved in software development."

| ID | Requirement | Held by |
|---|---|---|
| EN-1 | Build, test and release run on GitHub's hosted runners, each job on a new machine; nothing is built for release on a developer's machine | Person, until a release has been made by the workflow |
| EN-2 | Tests never touch a host outside the lab: targets are containers or processes on the same machine | Check: the scope proxy in the tests; the benchmark's targets are local images |
| EN-3 | The production signing keys are not on any build or development machine; the release job is given the release key as a secret or the set is signed where the key is kept (`--sign-only`) | Person; the key's custody is **[OWNER TO FILL]** |
| EN-4 | The development key in the repository (`deploy/dev-keys`) is refused by a released image | Check: release-check |
| EN-5 | Everyone with write access to the repository signs in with a second factor, and the organisation requires it | **[OWNER TO FILL: whether the GitHub organisation requires two-factor sign-in, and who has write access]** |
| EN-6 | Development machines (PO.5.2: "Secure and harden development endpoints (i.e., endpoints for software designers, developers, testers, builders, etc.) to perform development-related tasks using a risk-based approach.") have disk encryption, a screen lock and current patches | **[OWNER TO FILL: the rule for developers' machines and how it is checked]** |

## 7. Code

### Coding rules (PW.5)

> PW.5.1: "Follow all secure coding practices that are appropriate to the development languages and environment to meet the organization's requirements."

| ID | Requirement | Held by |
|---|---|---|
| CD-1 | SQL is built from bound parameters. Text put into a statement is a constant of the code, and the suppression says so | Check: ruff S608 and `tools/static-suppressions.txt` |
| CD-2 | No shell is given a string built from input; programs are started with a list of arguments | Check: ruff S602, S604, S605 |
| CD-3 | Nothing from outside is unpickled, evaluated or loaded with a YAML loader that builds objects | Check: ruff S301, S307, S506 |
| CD-4 | An archive from outside is unpacked only with its member names checked | Check: ruff S202 and the register |
| CD-5 | Every outbound request of the scanner goes through the scoped client or the egress proxy; no other code opens a connection to a target | Matrix rows A2a, A2b |
| CD-6 | What a target sent is data: escaped in every report and page, never an instruction to a model | Matrix rows D5c, C1 |
| CD-7 | A route checks who is asking and for which organization before it reads anything | Matrix rows E1a, E4, V8 |
| CD-8 | Secrets and personal data are not logged, and are redacted before any call to a hosted model | Matrix rows C5, V16 |
| CD-9 | A cryptographic algorithm is named in one place per purpose, not at each use | Matrix row F2 |

### Build configuration (PW.6)

> PW.6.2: "Determine which compiler, interpreter, and build tool features should be used and how each should be configured, then implement and use the approved configurations."

Python is run as shipped by the base image, with the environment installed from the lock file (`uv sync --frozen --no-dev`) and pip removed. TypeScript is compiled with `strict`, `noUnusedLocals`, `noUnusedParameters` and `noFallthroughCasesInSwitch` (`web/tsconfig.app.json`). mypy runs with `strict_optional` and `warn_unused_ignores`. The images run as an unprivileged account (uid 10001), carry no package manager that the running product does not need, and are built from the pinned inputs of SD-9. These are held by `api/tests/test_release_integrity.py` and by the CI job that starts the image with no network.

### Review and analysis (PW.7)

> PW.7.1: "Determine whether code review (a person looks directly at the code to find issues) and/or code analysis (tools are used to find issues in code, either in a fully automated way or in conjunction with a person) should be used, as defined by the organization."

Both are required. **Analysis**: the lint with its security rules, the type checkers, the secret scan and the static checks of section 5, on every change. **Review**: every change is read by a second person before it reaches `main` (SD-2), and a change to a path in `.github/CODEOWNERS` by the person named there. Whole-codebase reviews are written up under `docs/` (`docs/REVIEW.md`, `docs/review-2026-11-12.md`, `docs/pentest-readiness-review-2026-11-27.md`) and listed in `design-reviews.md`.

What is **not held**: the second reader (no branch protection), and analysis that follows data across functions (CodeQL or a comparable tool), which needs GitHub's code scanning to run.

### Tests (PW.8)

> PW.8.2: "Scope the testing, design the tests, perform the testing, and document the results, including recording and triaging all discovered issues and recommended remediations in the development team's workflow or issue tracking system."

Every change runs the API and web test suites, the stack smoke tests against the real engines, and the short detection benchmark; the whole benchmark runs nightly. A security control has a test that shows it refusing what it should refuse, not only accepting what it should accept; the two tests that walk every route for a permission and for a closed project are the pattern (`docs/adr/0018-access-control.md`).

RiftScope has not been tested by an outside party. **[OWNER TO FILL: whether a penetration test of the product by someone else is planned, and when]**

**Fuzzing is not done.** No parser of hostile input (archives, API descriptions, engine output, bundles) is fuzzed; the tests give them chosen hostile cases. It is the first addition to make to this section.

### Defaults (PW.9)

> PW.9.1: "Define a secure baseline by determining how to configure each setting that has an effect on security or a security-related setting so that the default settings are secure and do not weaken the security functions provided by the platform, network infrastructure, or services."

The baseline is what the compose files and `deploy/offline.env.example` set, documented setting by setting in `deploy/README.md` and `docs/guide/install.md`, and checked at start and in **Admin → System check**: outside development the application refuses to start with a placeholder, development or short session key (`api/app/config.py`), scans are in safe mode unless a project says otherwise (matrix row A5), a database password from the example files and an egress that is not closed are warned about at start (`api/app/config.py`, `api/app/system_check.py`), and the system check shows what does not work or is not set up.

Two defaults are **not** the secure choice, and are recorded in matrix row PW.9: the code's own default for `RS_ENV` is `development` (the compose files set `production`), and a known database password is a warning and not a refusal. Changing either changes how existing installations start, so it is a decision for the owner and a release note, not a silent change.

## 8. Releases

> PS.2.1: "Make software integrity verification information available to software acquirers."
>
> PS.3.1: "Securely archive the necessary files and supporting data (e.g., integrity verification information, provenance data) to be retained for each software release."

| ID | Requirement | Held by |
|---|---|---|
| RL-1 | A release is a tag `vX.Y.Z` on a commit of `main` that equals the version the code names; nothing is published unless CI and the short benchmark pass on it | Check: `.github/workflows/release.yml`, `api/tests/test_gate_script.py` |
| RL-2 | A released image is closed: it trusts only the vendor's key and holds no signing tools | Check: release-check (`docs/adr/0020-release-integrity.md`) |
| RL-3 | A release carries four CycloneDX 1.7 lists and a `RELEASE` file naming each image by its digest, signed as one set with the vendor's key | Check: `api/tests/test_release_files.py` (`docs/adr/0023-release-description.md`) |
| RL-4 | The image file for installations without a network is signed with the same key and checked before it is loaded | Check: `api/tests/test_image_scripts.py` |
| RL-5 | The signed set is attached to the tag as a GitHub release and is not deleted while the version is supported; images stay in the registry under their version | The release job's last step. Retention: **[OWNER TO FILL: how long a release and its images are kept after its support ends, and where a second copy of what was handed to customers is kept]** |
| RL-6 | An unsigned set is never handed to a customer: its name says `-UNSIGNED` and its GitHub release is a draft | Check: the release job |
| RL-7 | The vendor's public key and its sixteen-character identifier are published where a customer can compare them, by a way other than the release's own files | **[OWNER TO FILL: where the key and its identifier are published]** |
| RL-8 | The tag is signed by the release manager | **Not held**: needs the release manager's key |

## 9. Vulnerabilities

> RV.1.3: "Have a policy that addresses vulnerability disclosure and remediation, and implement the roles, responsibilities, and processes needed to support that policy."

The policy is `SECURITY.md`: how to report, what happens to a report and by when, how a vulnerable component is dealt with and by when, and how a fix is announced. Its times bind the roles of section 1.

Sources that are read without anyone reporting (RV.1.1): the dependency audit and the image scan on every change and every day, Dependabot's alerts and weekly updates, and the publishers' advisories for the engines.

Every confirmed vulnerability in RiftScope's own code, and every vulnerable component that reached a release, gets a root-cause note from `root-cause-note.md` before its fix is merged (RV.3.1: "Analyze identified vulnerabilities to determine their root causes."). The notes are kept under `docs/security/root-causes/`; once a quarter they are read together for a pattern (RV.3.2), and a pattern becomes a check in section 5 or a rule in section 7 (RV.3.4). **[OWNER TO FILL: who does the quarterly reading]**

## 10. Fields only the owner can fill

| Field | Where |
|---|---|
| The names behind the roles | Section 1; `.github/CODEOWNERS` |
| The security contact's address; the time to acknowledge a report; the support period | `SECURITY.md` |
| Confirmation or change of the remediation times | `SECURITY.md`, "Vulnerable components" and "What happens to a report" |
| Training expected of each role | Section 1 |
| Two-factor sign-in and write access on GitHub; the rule for developers' machines | Section 6 |
| Custody of the release key and the license key | Section 6, EN-3 |
| Retention of releases and CI logs; where the public key is published | Sections 5 and 8 |
| Who reads this document yearly and the root-cause notes quarterly | The head of this document; section 9 |
| Sign-off of each design review | `design-reviews.md` |
| Acceptance of each residual risk | `threat-model.md`, section 6 |
| Branch protection on `main`, and GitHub running jobs at all | Matrix rows PS.1, CI-0 |
| Who does the quarterly standards review; confirmation or change of the notice period of 180 days | `docs/standards-watch.md`; `docs/deprecation-policy.md`, section 1 |
