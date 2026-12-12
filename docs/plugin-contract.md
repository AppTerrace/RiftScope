# The plugin contract

- Contract version: **1**
- Set on: 2026-12-12
- Decision record: `docs/adr/0060-plugin-contract.md`
- Matrix rows: PL2, PL3, PL4 (PL1 is not built: section 5)

What can be added to RiftScope without changing its engine, and what each such thing may and may not do. There are two kinds, and they are held apart on purpose:

| | A check as data (part 1) | An engine adapter (part 2) |
|---|---|---|
| What it is | An entry of the check registry, for a Nuclei template delivered beside it | Code that runs a scanner RiftScope did not write |
| How it arrives | In a signed definition package, online or in an offline bundle | With the build. Never in a package, never over the network |
| Who can add one | The vendor, by publishing a release of the `nuclei-templates` package | Whoever builds the product, by a change to its code that a person reviews |
| Can it run code? | No | It is code |
| Where it is read | `api/app/offline/checks_package.py`, `api/app/scanning/delivered_checks.py` | `api/app/scanning/engine_contract.py`, `api/app/scanning/engines.py` |

The reason for the split: data can be held to a schema before it is used, and code cannot. So what a package can deliver is a description of something the engine already knows how to run, and nothing a package holds is ever imported, evaluated or started as a program by this contract. A test reads the three modules above and fails if one of them gains a way to load code (`api/tests/test_engine_contract.py`).

## Part 1: a check as data

### 1.1 What it is

Every finding names the **check** that filed it, and the check registry says of each check what it files: its weakness (CWE), its CVSS vectors, the OWASP WSTG test cases it tests, and its references. The checks that ship are `api/app/scanning/check_registry.yaml`, written out as `docs/checks.md`.

Until this contract, a result of a delivered Nuclei template was filed under one shipped check for all of them, `nuclei.template`, which says "the weakness and the vector are the template's" and names the three test cases the Nuclei engine is given. A release of the templates can now say more about its own templates: it carries **check entries**, each tied to the templates it describes. A result of a tied template is filed under that entry.

The engine runs from data exactly one kind of thing today (`delivered_checks.RUN_FROM_DATA`):

- **`nuclei`**: a Nuclei template of the HTTP protocol, carried in the same package, which the Nuclei engine runs behind the template screen (`api/app/scanning/nuclei_screen.py`) and the scope proxy.

A delivered entry describes one of those and nothing else. Every other stage of a scan is code (a built-in check, a destructive class, ZAP's rules, the analysis of an app's file), and an entry for one of them is refused.

### 1.2 Where it travels

In the `nuclei-templates` package (`riftdef/1`), beside the archive:

```
content/templates.tar.gz    the templates, as before
content/checks.yaml         the check entries (this part)
```

The file's format is named `riftscope-checks/1`. A release may name it in its manifest's `schema` list beside `defs.riftscope/v1`; no other package may. What the name is for: a RiftScope from before this contract ignores a `checks.yaml` it does not know (it installs the templates and files their results under `nuclei.template`), and refuses a package whose `schema` list names a format it does not know, with a message to upgrade first. So a release that must not be installed without its entries names the format, and one that may be leaves it out.

Only this package carries entries. A `CheckRegistry` file in another package refuses that package (`schema`: the kind is not one that package's reader knows).

The existing kind `CheckCatalog` was not used for this. In the Update Server it is the display text of the built-in checks, by test class: a title, a description, references and translations (`libs/riftdefs/src/riftdefs/definitions.py`, `CheckInfo`; `server/app/guides.py`: "Display text of the baseline checks"), carried in `web-rules`. It names no CWE, vector, test case or version, and it describes checks that are code. RiftScope still recognises it and leaves it alone.

### 1.3 The file

One YAML document with the envelope of a definition file. `spec.checks` is the shipped registry's own form, read by the shipped registry's own reader (`check_registry.parse`); `spec.templates` is the one part a delivered file adds.

```yaml
apiVersion: defs.riftscope/v1
kind: CheckRegistry
metadata:
  id: nuclei-templates/checks
  version: "2026.12.1"
  description: Checks for the templates of this release
spec:
  checks:
    - id: nuclei.pkg.sample_admin_console
      version: 1
      test_class: nuclei
      title: An administration console answers without a sign-in
      cwe: [CWE-306]
      cvss:
        - CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
      wstg: [WSTG-CONF-05]
      references:
        - https://cwe.mitre.org/data/definitions/306.html
  templates:
    - id: sample-admin-console
      check: nuclei.pkg.sample_admin_console
```

The envelope:

| Field | Required | Rule |
|---|---|---|
| `apiVersion` | yes | `defs.riftscope/v1`. Another value refuses the package with code `schema` |
| `kind` | yes | `CheckRegistry` |
| `metadata.version` | yes | The file's own version, `YYYY.M.N`. Kept for the vendor's use; a finding does not store it (1.6) |
| `metadata.id`, `metadata.description` | no | Text for people |
| `spec.checks` | yes | 1 to 500 entries (below) |
| `spec.templates` | yes | 1 to 5000 ties (below) |
| any other key at the top or in `spec` | | Refused with code `schema`: a part a later version of this contract added |

An entry of `spec.checks`. An unknown field refuses the package.

| Field | Required | Rule |
|---|---|---|
| `id` | yes | `nuclei.pkg.<what it reports>`, where what it reports is one word, or two joined by a dot, of lower-case letters, digits and underscores; at most 120 characters in all. The second part, `pkg`, is the namespace of delivered checks; no shipped check has it, and a test holds the shipped registry to that. Never reused for something else |
| `version` | yes | A whole number from 1 to 9999. Raised whenever what the templates send, what they take as proof, or what the entry files changes |
| `test_class` | yes | `nuclei` |
| `title` | yes | What it reports, at most 200 characters |
| `cwe` | one of the two | At most 40 CWE ids (`CWE-306`), each in the CWE list this installation reads |
| `cwe_from` | one of the two | Where the weakness comes from when the entry does not fix it, in words (at most 300 characters): "the template" |
| `cvss` | one of the two | At most 40 base vectors of CVSS 3.1 or 4.0, each one its version's specification accepts |
| `cvss_from` | one of the two | Where the vector comes from, in words |
| `wstg` | no | At most 12 test cases of the OWASP WSTG (`WSTG-CONF-05`). Each is a case of the testing guide this installation reads **and** one the table of test sources (`riftscope_test_sources`) names the Nuclei engine for. A check claims no test case by itself: on 12 December 2026 the table gives the Nuclei engine WSTG-INFO-09, WSTG-CONF-02 and WSTG-CONF-05 |
| `references` | no | At most 12 `https://` addresses |
| `note` | no | At most 600 characters |

What the other lists say of the check (the OWASP Top 10, the API Security Top 10, the lists for AI applications, MITRE ATT&CK, the control frameworks) is not written in an entry, as it is not in the shipped registry: it follows from the CWE through the tables of `api/app/standards`, the way every finding is filed.

A tie of `spec.templates`:

| Field | Required | Rule |
|---|---|---|
| `id` | yes | The id a template of the archive gives itself, at most 120 characters. Each template is tied once |
| `check` | yes | The id of an entry of this file |

Every entry describes at least one template, and several templates may share an entry.

### 1.4 What is checked, and when

At import, after the package's signature and before anything of it is put in use (`api/app/offline/packages.py`, `_validate`). A file that fails any step refuses the **whole package**, its templates included, with the reason; the release in use stays in use.

1. The file is at most 512 KB, one YAML document, read by the safe loader, with no anchors or aliases and at most 40 levels deep, and has no part this reader does not know.
2. `spec.checks` passes `check_registry.parse`, the reader of the shipped registry, and has at most 500 entries.
3. No entry has the id of a shipped check: "is a check this RiftScope ships; a package cannot replace or change it". Every id is in the namespace of delivered checks.
4. Every entry's `test_class` is `nuclei`.
5. Its weaknesses, vectors and test cases are held to the standards this installation reads, as the tests hold a shipped entry (`api/tests/test_check_registry.py`).
6. The ties are as the table above says.
7. Every tied template is in the archive, once; is one the template screen lets run in some scan (with both keys of the destructive authorization, so a template marked intrusive may be tied; one of another protocol, one marked `dos` or `fuzz`, a self-contained one may not); and does not name another weakness or vector than its entry fixes.

Refusal codes are the importer's own: `validation`, or `schema` where the file was written for a newer RiftScope.

### 1.5 What a delivered entry may and may not do

It may:

- give a result of its templates a check of its own, with a version, test cases and references;
- fix the weakness and the vector such a result is filed under, where the template names the same or none.

It may not:

- replace, shadow or change a shipped check, or take an id a shipped check could ever have;
- describe anything but a Nuclei HTTP template of its own package: not a built-in check, not a ZAP rule, not a template an operator uploaded;
- make the engine run something it would not run anyway. Which templates run is decided by the template screen and the scan's plan, as before; a tie adds none and exempts none;
- claim a test case the table of test sources does not give the Nuclei engine;
- change a scan's scope, rate, methods or impact class: an entry has no field for any of them. The impact class of a delivered check is its stage's (`docs/impact-classes.md`);
- carry code. No field of the file is imported, evaluated or run.

### 1.6 In use, and what a finding keeps

- **In use with its release.** The entries of the release in use describe the templates of that release. A newer release is the whole set: an entry it no longer has is gone. A release the vendor withdraws takes its entries with it, and the release before it, if one is still on disk, is in use again with its own.
- **Only the vendor's templates.** A scan on templates an operator uploaded or mounted is described by no delivered entry, whatever ids those templates have: its results are filed under `nuclei.template`.
- **Which process knows.** The process that imported or withdrew a package is in step at once. A process that runs scans is in step each time a scan resolves the templates it runs. Reading the entries never costs a scan its templates: a failure is logged, and that scan's results are filed under `nuclei.template`.
- **Held to the standards read now.** At those same moments the entries are held again to the standards the process reads, which follow a `taxonomy` release within half a minute (`standards_package.keep_in_step`). A release whose entries no longer hold under a newer table of test sources or CWE list describes nothing, which is logged, for as long as they do not hold; its results are filed under `nuclei.template`.
- **What is stored.** A finding of a delivered check stores the check's id, its version, and as its definitions version the package and release: `nuclei-templates@2026.12.01.1`. (A shipped check's definitions version is the shipped registry's, `2026.12.1`.) Its weakness and vector are filed as section 1.5 says, its references begin with the entry's, and its Top 10 and ATT&CK mappings are issued from that weakness (`docs/adr/0014-traceability.md`).
- **What stays readable.** The finding keeps those three values when the release is withdrawn or replaced. `checks_package.describe` reads the entry they name: from the release in use, or from a copy of `checks.yaml` kept for every release that was in use on the installation (under the offline data directory, `packages/checks-filed-under/`), and says whether the check is still in use. The copy is as protected as the installed releases beside it, and no more.
- **A later scan.** As for every finding, a scan that reports the same finding again writes the check it was reported under that time. After a release is withdrawn that is `nuclei.template`.
- **`docs/checks.md`** lists the shipped checks only.

When an entry fixes a weakness for a template that names none, the first scan after the release reports the finding under a new fingerprint, because a fingerprint covers the weakness. That scan finds the finding it has on file by its template and its place, as it does when a template update adds a weakness (`runner._find_existing`), and moves it: the same finding, with its triage, now under the delivered check and the entry's weakness. It is not filed a second time. After the release is withdrawn, the next scan moves it back the same way.

### 1.7 The sample

`api/tests/fixtures/check_package/`: a `checks.yaml` with two entries (one that fixes its weakness and vector, one that leaves both to the template) and three templates, one of them tied to nothing. `api/tests/test_checks_package.py` builds a signed package from it, imports it on a test instance, lets a program in Nuclei's place print results, and reads the stored findings.

## Part 2: an engine adapter

### 2.1 What it is

An engine is a scanner RiftScope did not write, run for one scan: Nuclei and ZAP today (`docs/adr/0040-external-engines.md`). An adapter is the code between the engine loop of a scan (`api/app/scanning/runner.py`, `_run_engines`) and that scanner. The contract is `api/app/scanning/engine_contract.py`.

An adapter has:

| | |
|---|---|
| `contract` | The version of this contract it was written to: `1` |
| `engine` | The name its findings are stored under, a value of `app.enums.ScanEngine`; `None` where there is none (2.5) |
| `is_available()` | Whether the engine can run on this host. Sends nothing |
| `run(base_url, proxy_url, **plan)` | Runs the engine once and returns an `EngineResult` |

### 2.2 What `run` is given

| | |
|---|---|
| `base_url` | The target's address. The gate opened it for this scan before the adapter was called |
| `proxy_url` | The scope proxy started for this run: the adapter's only way to the target |
| `templates_dir` | The Nuclei templates the scan resolved (another adapter ignores it) |
| `timeout` | The engine's time limit in seconds, never longer than what is left of the scan's |
| `halt_check` | A function that says whether the run was halted |
| `on_progress` | A function the adapter may call with its own counters |
| `auth_headers` | The headers of the scan's session and the target's extra headers |
| `rate_limit` | Requests a second, from the plan |
| `urls` | Further addresses of the same target: the approved functions a scan is scoped to |
| `excluded_paths` | The paths the target's settings exclude |
| `user_agent` | The plan's |
| `allow_unsafe_methods` | Whether the scan carries both keys of the destructive authorization. It tells the adapter; it grants nothing |
| `request_timeout`, `severity_floor` | The plan's |

Nothing else. An adapter is not given the database, the scan, the project, the scope context, the client the built-in checks send through, or the gate. A later version of the contract may add a keyword; an adapter written to version 1 is then not registered until it is raised (section 3).

### 2.3 What it hands back

An `EngineResult` (`api/app/scanning/engines.py`): whether the engine was available, its findings as `RawFinding` (the shape every built-in check uses), a sentence of detail, its own count of requests and errors where it keeps one, whether it stopped at its time limit, and what it left out on purpose. Each finding names no check, or a check the shipped registry holds for the adapter's own stage (`nuclei.template`, `zap.alert`, `zap.attack_alert`). The adapter bounds its own output: core takes what it is handed.

### 2.4 What stays in core, whatever an adapter does

| | Where it is held |
|---|---|
| The authorization gate | Asked at plan, approval, start and while a scan runs (`docs/adr/0032-one-gate.md`). An adapter is started only inside a run the gate opened, and is handed no way to ask it |
| Scope | The proxy asks the scan's own policy for every request and refuses a host, port, time or path outside it (`docs/adr/0034-one-client-one-policy.md`) |
| The safe-mode rules | Without both keys the proxy lets GET, HEAD and OPTIONS through and nothing else, for every adapter (`docs/adr/0035-two-keys.md`). Over HTTPS the proxy sees a tunnel and no method: there the shipped adapters hold their engines by configuration, and a new adapter must do the same (2.6) |
| Rate and request budget | The proxy holds the run to the plan's rate and to what is left of its budget; core counts what was sent (`docs/adr/0007-rate-ceiling.md`) |
| The kill switch and the time limit | The proxy lets nothing through once the run is halted. Core does not start an adapter in a run that is over, out of budget or out of time |
| What is filed | Core writes the stage and the engine's name on every finding, refuses a result that names a check of another stage or one nobody registered (the engine is then reported as failed and none of its findings is taken), decides which delivered check a result is filed under, and stores nothing for an adapter without a stored name |
| Normalizing, fingerprints, evidence, sign-off | Every finding passes the one normalizing step (`docs/adr/0041-findings-normalized-and-fingerprinted.md`) |

### 2.5 Registration

```python
from app.scanning import engine_contract
engine_contract.register(MyAdapter())            # under its stored name
engine_contract.register(SampleAdapter(), name="sample")   # a name of its own
```

- Registration is an explicit call from code that ships with the build. `api/app/scanning/engines.py` makes it for Nuclei and ZAP. Nothing reads an entry point of an installed Python package, a setting, a file or a delivered package to find adapters, and a test holds the code to that.
- `register` refuses an adapter that does not keep the contract (it says what is missing), a name that is taken (an adapter is never replaced by registering another), and an adapter that would file under a stored name that is not its own.
- The table is `engines.ENGINES`, by name.

**What a name without a stored value can do.** The database keeps a finding's engine as the enum `scan_engine` (baseline, nuclei, zap, apk). An adapter registered under another name runs behind the same proxy and limits and its findings are handed to whoever asked for the engine's results, but none is stored, and a scan's plan cannot name it: the plan's stages are `app.enums.TestClass`. That is the state of the sample. A new engine in production needs, beside its adapter: a value of `ScanEngine` and of the database enum (a schema migration, not made here), a `TestClass` value and its impact class (`api/app/scanning/impact.py`), a license feature, at least one entry in the shipped check registry for its stage, and rows in the table of test sources. Of those only the last two are data.

### 2.6 What an adapter must do itself

The contract can hold what passes the proxy. It cannot hold code in the same process that opens a socket of its own. So:

- Every request to the target goes to `proxy_url`. An adapter that starts a program wraps its command with `engine_hold.command`, which starts the program in a network whose only way out is the proxy where the host allows it (`docs/adr/0009-engine-hold.md`), and gives the program an environment without this process's secrets (`engines.child_environment`).
- Over HTTPS, hold the engine to safe methods and excluded paths by its own configuration, as the Nuclei adapter does with the template screen and the ZAP adapter with its plan.
- Stop when `halt_check` says so, and at `timeout`.
- Treat everything the target sends as untrusted, and bound what is kept of it.
- Never write a credential to a command line or a log.

These are held by review of the adapter's code, and for the two that ship by their own tests. That is why an adapter is never data.

### 2.7 The sample

`api/tests/sample_adapter.py`: an adapter of about a hundred lines whose engine asks the target for the addresses it was handed and reports the answers that hold a marker. `api/tests/test_engine_contract.py` registers it with no change to a core file, runs it through the engine loop against a server on the loopback interface, and shows the proxy refusing an address outside the scope, a POST without the destructive authorization, a request past the budget and every request after a halt.

## 3. Versions of this contract

The contract has one version number for both parts. Part 1's is also in the format's name, `riftscope-checks/1`; part 2's is `engine_contract.CONTRACT`.

- **What does not need a new version:** a new delivered entry, a new release, a new shipped adapter, a new stage in `RUN_FROM_DATA`, a rule made stricter because a file that passed was unsafe (`docs/deprecation-policy.md`, section 1, point 4).
- **A new version of part 1** is a new format name, read beside this one. `docs/deprecation-policy.md`, section 3, applies as it does to a bundle: the reader of `riftscope-checks/1` stays for at least the notice period of 180 days after the release that carries the notice, because a package may be carried by hand to an installation without a network and be weeks old. A file with a part version 1 does not know is refused with a message to upgrade RiftScope first; nothing is half read.
- **A new version of part 2** changes what `run` is given or must hand back. Adapters ship with the build, so there is no adapter in the field to keep working: the adapters in the repository are raised in the same change, and `register` refuses one written to another version. The notice period applies only if adapters are ever distributed apart from the build, which this contract does not allow.
- **What a finding stored is never reread under a new version.** The id, the version and the definitions version a finding was filed under stay what they were (`docs/deprecation-policy.md`, section 1, point 5).

A change to this file that changes a rule raises the version at its head and is recorded in a decision record.

## 4. Where each rule is held

| Rule | Test |
|---|---|
| A signed package with entries is imported and a finding of a tied template names the delivered check, with its test case and weakness | `test_checks_package.py::test_a_finding_of_a_delivered_template_names_the_delivered_check` |
| The id of a shipped check is refused, and the package with it | `…::test_an_entry_with_the_id_of_a_shipped_check_is_refused` |
| An entry that does not validate refuses the whole package | `…::test_an_entry_that_does_not_validate_refuses_the_whole_package`, `…::test_a_file_that_does_not_hold_is_refused_with_the_reason` |
| A tie is held to the package's templates | `…::test_a_tie_is_held_to_the_templates_of_the_package` |
| A template's classification is read as text and nothing else | `…::test_a_templates_classification_is_read_as_text_and_nothing_else` |
| A withdrawn release takes its entries; a filed finding keeps its values and still reads | `…::test_a_withdrawn_release_takes_its_entries_and_a_filed_finding_still_reads` |
| A finding filed before the release is moved, not filed again | `…::test_a_finding_filed_before_the_release_is_the_one_its_entry_files` |
| Reading the entries never costs a scan its templates | `…::test_a_scan_keeps_its_templates_when_the_entries_cannot_be_read` |
| The entries in use are held again to standards that changed | `…::test_the_entries_in_use_are_held_again_to_standards_that_changed` |
| An operator's templates are described by no entry | `…::test_an_operators_own_templates_are_described_by_no_delivered_entry` |
| The shipped registry and `docs/checks.md` are unchanged by a delivery | `…::test_the_shipped_registry_is_not_changed_by_what_was_delivered` |
| The shipped adapters keep the contract | `test_engine_contract.py::test_the_adapters_that_ship_keep_the_contract_and_are_registered_through_it` |
| A sample adapter is added by registering it | `…::test_a_sample_adapter_runs_behind_the_scope_proxy_by_being_registered` |
| Scope, safe methods, budget and the kill switch stay in core | `…::test_scope_safe_methods_the_budget_and_the_switch_stay_in_core` |
| A result that breaks the contract files nothing | `…::test_a_result_that_breaks_the_contract_fails_the_engine_and_files_nothing` |
| No adapter arrives as data | `…::test_registration_is_by_code_that_ships_and_nothing_delivered_reaches_it` |

## 5. What this contract does not cover

- **Target types.** A target's type is still a closed enum in the code and in the database (matrix row PL1). A registry of target types needs migration M13 of the roadmap, which is not approved, and is not part of version 1.
- **A new stored engine name.** Section 2.5.
- **Checks as data for any stage but `nuclei`.** Header rules, probe lists, attack values, APK rule classification and the product catalogue already arrive as data (`api/app/offline/defs.py`) and are filed under the shipped checks of their stages; they do not get entries of their own here.
- **A check as a code module.** Not offered, by decision: section "The reason for the split" at the head.
- **The Update Server.** Its library does not build or lint a `checks.yaml` yet; until it does, a release with entries can be made only by the test helpers of this repository.
