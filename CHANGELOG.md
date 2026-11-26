# Changelog

What changed in each released version, for the people who install and use
RiftScope. The version is the one *About RiftScope* shows. How the product was
built before versions were released is in `README.md`, *Build phases*.

## Unreleased

### Added
- **Admin → AI settings**: an administrator chooses which model answers the
  AI agents — the built-in proposer, hosted Claude with a model and an API
  key, a self-hosted model, or off — and it applies at the next proposal with
  no restart. The key is stored encrypted and never shown again; *Test
  connection* says whether it is valid and the model is there. What is saved
  is used in place of `RS_AI_MODE`, `RS_AI_MODEL` and `RS_AI_API_KEY`;
  `RS_AI_ENABLED=false`, `RS_AIR_GAPPED=true` and the self-hosted address
  (`RS_AI_BASE_URL`) stay the server's. Upgrading adds one table
  (`ai_settings`).
- **Admin → System check**: whether the installation can do what a scan asks
  of it — the database, the process that runs scans, the scan's browser and
  whether it runs with its sandbox, the engines, the callback listener, mail,
  updates, the address and the disk. Also `GET /api/system/checks`
  (`?strict=true` answers 503 while a problem stands).
- `deploy/seccomp-chromium.json`: the Docker profile that lets the scan's
  browser keep its sandbox. `RS_SECCOMP_PROFILE` names it for the root
  `compose.yaml`; the offline compose file uses it.
- `RS_RENDER_SANDBOX` (`auto`, `required`, `off`).
- A schedule's time of day is in a **time zone** you choose (the browser's
  own when a schedule is made). Schedules that exist keep meaning UTC.
- `deploy/backup.sh` and `deploy/restore.sh`, and *Backup, restore and
  upgrade* in the deployment guide.
- Released images: a tag builds `riftscope-api` and `riftscope-web` with every
  engine required, and publishes them with a bill of materials.

### Changed
- The scan's browser now starts on a fresh install: with its sandbox where
  the host allows it, and without where it does not (`RS_RENDER_SANDBOX=auto`).
  Before, it did not start until an operator set `RS_RENDER_NO_SANDBOX=true`,
  and a scan's input tests ended incomplete.
- A scan's page shows, for each check, a state and its numbers. What the run
  recorded in its own words (an engine's error, what was left out) opens
  behind an ⓘ for an administrator only.
- The Coolify compose file passes the settings for single sign-on, mail,
  notifications, the browser and the callback address.

### Fixed
- **A hosted or self-hosted AI model could not be switched on from `.env`.**
  `compose.yaml` did not hand `RS_AI_MODE`, `RS_AI_MODEL`, `RS_AI_API_KEY` or
  `RS_AI_BASE_URL` to the API or the worker (the Coolify file handed over the
  mode alone), and the API image did not hold the `anthropic` package that
  `RS_AI_MODE=anthropic` asks for. Both compose files now pass the four
  through, the image installs the package, and `.env.example` lists them.
  `RS_AI_MINUTES_SAVED` is passed to the API the same way.
- `RS_AI_MODE=anthropic` with no key: the AI Console says the AI layer is
  misconfigured and why. It used to say nothing until a proposal was asked
  for, which then failed with a server error.

### Security
- dnspython 2.9.2, opentelemetry-api 1.45.2 and pypdf 6.21.4, for the
  advisories against the versions before them.
- CI asks the advisory databases about the locked dependencies on every push.

### Upgrading
- Migrations `0056` (a column on `scan_executors`) and `0057` (a schedule's
  time zone); the api applies them when it starts.
- `RS_RENDER_NO_SANDBOX=true` keeps meaning what it meant.
